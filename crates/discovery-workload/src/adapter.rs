//! Application-local DNS. Reserve capacity for ordinary queries while slow
//! discovery questions wait for native evidence or a DNS64 result.
use super::{Config, accept, check};
use anyhow::{Context, Result, ensure};
use discovery_core::Name;
use discovery_dns::{self as dns, AdapterRoute, Request};
use discovery_policy::Resolver;
use discovery_state::Store;
use discovery_transport::{Client, Operation, View, wall};
use serde::Deserialize;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout_at};

const DISCOVERY_LIMIT: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    workload: Config,
    listen: SocketAddr,
    ordinary: SocketAddr,
    private: SocketAddr,
    managed: Vec<String>,
    zones: Vec<String>,
    timeout_ms: u64,
}

fn zones(v: &[String]) -> Result<Vec<Name>> {
    v.iter().map(|s| Name::parse(s)).collect()
}

fn fail(request: Request, code: u16) {
    let data = dns::error(&request, code);
    let _ = request.response.send(data);
}

type LookupResult = Option<(Request, Option<View>)>;

async fn lookup(mut request: Request, peer: Client, nonce: String) -> LookupResult {
    let q = &request.msg.questions[0];
    let operation = Operation::Lookup {
        name: q.name.clone(),
        kind: q.kind,
    };
    let deadline = request.started + Duration::from_secs(7);
    let result = tokio::select! {
        _ = request.response.closed() => return None,
        reply = timeout_at(deadline, peer.call(nonce, operation)) => reply,
    };
    let view = result
        .ok()
        .and_then(Result::ok)
        .and_then(|reply| reply.view);
    Some((request, view))
}

fn local_answer(
    store: &mut Store,
    workload: &Config,
    request: &Request,
    view: Option<View>,
) -> Result<Vec<u8>> {
    let now = wall()?;
    let expiry = check(workload, now)?;
    let mut facts = accept(
        store,
        view.context("reader unavailable")?,
        &workload.peer.scope,
        now,
    )?;
    for fact in &mut facts {
        fact.until = fact.until.min(expiry);
    }
    Ok(dns::adapter_answer(request, &facts, now + 5))
}

pub async fn run(path: &Path, store: &mut Store) -> Result<()> {
    let settings: Settings = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        settings.listen.ip().is_loopback()
            && settings.listen != settings.ordinary
            && settings.listen != settings.private
            && (1..=30000).contains(&settings.timeout_ms),
        "invalid adapter binding"
    );
    let managed = zones(&settings.managed)?;
    let private = zones(&settings.zones)?;
    let (server, mut queue) = dns::Service::new();
    let mut listener = std::pin::pin!(server.adapter_service().listen(Resolver {
        id: settings.workload.identity.audience.clone(),
        listen: settings.listen,
        also_listen: vec![],
        clients: vec![],
        ns: String::new()
    }));
    let mut ordinary = JoinSet::new();
    let mut discovery = JoinSet::<LookupResult>::new();
    let mut serial = 0u64;
    loop {
        tokio::select! {
            result = &mut listener => return result,
            Some(_) = ordinary.join_next() => {}
            Some(result) = discovery.join_next() => {
                if let Some((request, view)) = result? {
                    let data = local_answer(store, &settings.workload, &request, view)
                        .unwrap_or_else(|_| dns::error(&request, 2));
                    let _ = request.response.send(data);
                }
            }
            Some(request) = queue.recv() => {
                if request.msg.questions.len() != 1
                    || request.msg.flags & !0x0130 != 0
                    || !request.client.is_loopback()
                {
                    fail(request, 5);
                    continue;
                }
                let route = dns::adapter(&request.msg.questions[0], &managed, &private);
                match route {
                    AdapterRoute::Refuse => fail(request, 5),
                    AdapterRoute::Ordinary if ordinary.len() >= 64 => fail(request, 2),
                    AdapterRoute::Ordinary => {
                        let budget = Duration::from_millis(settings.timeout_ms);
                        ordinary.spawn(dns::forward(request, settings.ordinary, budget));
                    }
                    _ if discovery.len() >= DISCOVERY_LIMIT => fail(request, 2),
                    AdapterRoute::AdmittedHost => {
                        if check(&settings.workload, wall()?).is_err() {
                            fail(request, 5);
                            continue;
                        }
                        serial += 1;
                        let nonce = format!("{}-{serial}", store.generation);
                        discovery.spawn(lookup(request, settings.workload.peer.clone(), nonce));
                    }
                    AdapterRoute::Discovery => {
                        discovery.spawn(async move {
                            dns::forward(request, settings.private, Duration::from_secs(31)).await;
                            None
                        });
                    }
                }
            }
        }
    }
}
