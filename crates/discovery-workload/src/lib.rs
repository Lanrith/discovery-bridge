//! A trusted admission issuer supplies a short-lived, read-only file. The
//! responder owns its UDP sockets for the full lifetime of this attachment.
pub mod adapter;
pub mod broker;
use anyhow::{Result, ensure};
use discovery_core::{Data, Fact, MAX_RECORDS};
use discovery_mdns::{History, linux, packets, parse};
use discovery_state::Store;
use discovery_transport::{Client, Operation, View, wall};
use nix::{ifaddrs::getifaddrs, net::if_::if_nametoindex};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{task::JoinSet, time};

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub uid: String,
    pub node: String,
    pub sandbox: String,
    pub namespace_inode: u64,
    pub interface: String,
    pub index: u32,
    pub addresses: Vec<IpAddr>,
    pub audience: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub identity: Identity,
    pub issued: u64,
    pub expires: u64,
    pub allowed: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub process: Option<broker::Process>,
    pub peer: Client,
    pub admission: PathBuf,
    pub identity: Identity,
}
fn check(c: &Config, now: u64) -> Result<u64> {
    let a: Admission = serde_json::from_slice(&std::fs::read(&c.admission)?)?;
    let id = &c.identity;
    if let Some(process) = &c.process {
        process.verify(id)?;
    }
    ensure!(
        a.allowed
            && a.identity == *id
            && id.audience == c.peer.scope
            && !id.uid.is_empty()
            && !id.sandbox.is_empty()
            && !id.node.is_empty(),
        "admission denied"
    );
    ensure!(
        a.issued <= now && a.expires > now + 250 && a.expires - a.issued <= 30000,
        "admission expired"
    );
    ensure!(
        std::fs::metadata("/proc/thread-self/ns/net")?.ino() == id.namespace_inode
            && if_nametoindex(id.interface.as_str())? == id.index,
        "attachment replaced"
    );
    let addresses: BTreeSet<_> = getifaddrs()?
        .filter(|a| a.interface_name == id.interface)
        .filter_map(|a| {
            let s = a.address?;
            s.as_sockaddr_in()
                .map(|v| IpAddr::V4(v.ip()))
                .or_else(|| s.as_sockaddr_in6().map(|v| IpAddr::V6(v.ip())))
        })
        .collect();
    ensure!(
        (1..=2).contains(&id.addresses.len())
            && id.addresses.iter().all(|ip| addresses.contains(ip)),
        "address changed"
    );
    Ok(a.expires - 250)
}
pub fn accept(store: &mut Store, view: View, scope: &str, now: u64) -> Result<Vec<Fact>> {
    ensure!(
        view.audience == scope
            && view.origin == "router"
            && view.issued <= now + 250
            && view.expires > now + 250
            && view.expires > view.issued
            && view.expires - view.issued <= 30000
            && view.records.len() <= MAX_RECORDS,
        "invalid view"
    );
    let mut facts = vec![];
    for (origin, mut f) in view.records {
        ensure!(
            !origin.is_empty()
                && f.received <= view.issued
                && f.until <= view.expires
                && f.until > view.issued
                && f.record.name.below(&discovery_core::Name::local()),
            "invalid fact"
        );
        match &f.record.data {
            Data::Txt(v) => ensure!(
                !v.is_empty() && v.iter().all(|x| x.len() <= 255),
                "invalid TXT"
            ),
            Data::Srv { target, port, .. } => ensure!(target.host() && *port != 0, "invalid SRV"),
            Data::Ptr(target) => ensure!(target.base() || target.instance(), "invalid PTR"),
            Data::Ip(ip) => ensure!(
                !ip.is_multicast() && !ip.is_loopback() && !ip.is_unspecified(),
                "invalid address"
            ),
        }
        f.until = f.until.saturating_sub(250);
        if f.until > now {
            facts.push(f)
        }
    }
    store.advance(&format!("reader/{scope}"), &view.version)?;
    Ok(facts)
}
pub async fn run(path: &Path, store: &mut Store) -> Result<()> {
    let c: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    let start = Instant::now();
    let issued = wall()?;
    check(&c, issued)?;
    let mut sockets = vec![];
    for ip in &c.identity.addresses {
        sockets.push((
            linux::join(&c.identity.interface, c.identity.index, *ip)?,
            *ip,
            History::default(),
        ));
    }
    check(&c, wall()?)?;
    let mut tick = time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut tasks =
        JoinSet::<Result<Result<discovery_transport::Reply>, time::error::Elapsed>>::new();
    let mut records: Vec<Fact> = vec![];
    let mut next_refresh = 0;
    let mut next_demand = 0;
    loop {
        tick.tick().await;
        let now = wall()?;
        ensure!(
            now.abs_diff(issued + start.elapsed().as_millis() as u64) < 250,
            "clock discontinuity"
        );
        let admission = check(&c, now)?;
        if let Some(Ok(Ok(Ok(reply)))) = tasks.try_join_next()
            && let Some(view) = reply.view
            && let Ok(next) = accept(store, view, &c.peer.scope, now)
        {
            records = next;
        }
        records.retain(|f| f.until > now);
        let mut operation = None;
        if now >= next_refresh {
            operation = Some(Operation::Catalog);
        }
        let mut view = records.clone();
        for f in &mut view {
            f.until = f.until.min(admission);
        }
        for (socket, address, history) in &mut sockets {
            for _ in 0..16 {
                let Ok(Some(d)) = linux::receive(socket, store.generation, now) else {
                    break;
                };
                if d.index != c.identity.index
                    || d.sender.ip() != *address
                    || d.hop != 255
                    || (d.destination != *address
                        && d.destination != linux::group(address.is_ipv4()))
                    || d.bytes.len() > 8952
                {
                    continue;
                }
                let Ok(message) = parse(&d.bytes) else {
                    continue;
                };
                if message.flags != 0 {
                    continue;
                }
                let legacy = d.sender.port() != 5353;
                let selected = history.select(&message, &view, now + 5, legacy);
                if now >= next_demand
                    && let Some(q) = message
                        .questions
                        .iter()
                        .find(|q| !view.iter().any(|f| q.matches(&f.record)))
                {
                    operation = Some(Operation::Lookup {
                        name: q.name.clone(),
                        kind: q.kind,
                    });
                }
                for (i, keys) in selected.iter().enumerate() {
                    let peer = if i == 0 {
                        linux::destination(address.is_ipv4(), d.index)
                    } else {
                        d.sender
                    };
                    for (bytes, sent) in packets(
                        keys,
                        &view,
                        wall()? + 5,
                        legacy.then_some(&message),
                        false,
                        false,
                        1280,
                    ) {
                        if socket.try_send_to(&bytes, peer).is_ok() && i == 0 {
                            history.sent(&sent, now)
                        }
                    }
                }
            }
        }
        if tasks.is_empty()
            && let Some(op) = operation
        {
            let peer = c.peer.clone();
            let nonce = format!("{}-{now}", store.generation);
            tasks.spawn(async move {
                time::timeout(Duration::from_secs(4), peer.call(nonce, op)).await
            });
            next_refresh = now + 5000;
            next_demand = now + 500;
        }
    }
}

pub struct Pod<'a> {
    pub identity: &'a Identity,
    pub opted_in: bool,
    pub running: bool,
    pub terminating: bool,
    pub host_network: bool,
    pub namespace: &'a str,
    pub account: &'a str,
    pub labels: &'a [(String, String)],
}
pub fn admitted(
    pod: &Pod<'_>,
    namespace: &str,
    account: &str,
    labels: &[(String, String)],
    before: &Identity,
    after: &Identity,
) -> bool {
    pod.opted_in
        && pod.running
        && !pod.terminating
        && !pod.host_network
        && pod.namespace == namespace
        && pod.account == account
        && !labels.is_empty()
        && labels.iter().all(|l| pod.labels.contains(l))
        && before == after
        && pod.identity == after
}
