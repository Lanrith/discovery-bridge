use super::{Config, accept, check};
use anyhow::{Context, Result, ensure};
use discovery_core::Name;
use discovery_dns::{self as dns, AdapterRoute};
use discovery_policy::Resolver;
use discovery_state::Store;
use discovery_transport::{Operation, wall};
use serde::Deserialize;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{task::JoinSet, time::timeout};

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

pub async fn run(path: &Path, store: &mut Store) -> Result<()> {
    let s: Settings = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        s.listen.ip().is_loopback()
            && s.listen != s.ordinary
            && s.listen != s.private
            && (1..=30000).contains(&s.timeout_ms),
        "invalid adapter binding"
    );
    let managed = zones(&s.managed)?;
    let private = zones(&s.zones)?;
    let (server, mut queue) = dns::Service::new();
    let mut listener = std::pin::pin!(server.adapter_service().listen(Resolver {
        id: s.workload.identity.audience.clone(),
        listen: s.listen,
        also_listen: vec![],
        clients: vec![],
        ns: String::new()
    }));
    let mut tasks = JoinSet::new();
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<(dns::Request, Option<discovery_transport::View>)>(16);
    let mut serial = 0u64;
    loop {
        tokio::select! {
            result=&mut listener=>return result,
            Some(_)=tasks.join_next()=>{}
            Some((r,view))=rx.recv()=>{
                let now=wall()?;
                let result=check(&s.workload,now).and_then(|expiry|{
                    let mut facts=accept(store,view.context("reader unavailable")?,&s.workload.peer.scope,now)?;
                    for f in &mut facts{f.until=f.until.min(expiry)}
                    Ok(dns::adapter_answer(&r,&facts,now+5))
                }).unwrap_or_else(|_|dns::error(&r,2));
                let _=r.response.send(result);
            }
            Some(r)=queue.recv()=>{
                if r.msg.questions.len()!=1 || r.msg.flags & !0x0130!=0 || !r.client.is_loopback(){let data=dns::error(&r,5);let _=r.response.send(data);continue}
                let q=r.msg.questions[0].clone();
                let route=dns::adapter(&q,&managed,&private);
                match route{
                    AdapterRoute::Refuse=>{let data=dns::error(&r,5);let _=r.response.send(data);}
                    AdapterRoute::AdmittedHost=>{
                        if check(&s.workload,wall()?).is_err(){let data=dns::error(&r,5);let _=r.response.send(data);continue}
                        let tx=tx.clone();let peer=s.workload.peer.clone();serial+=1;
                        let nonce=format!("{}-{serial}",store.generation);
                        tasks.spawn(async move{
                            let view=timeout(Duration::from_secs(7),peer.call(nonce,Operation::Lookup{name:q.name,kind:q.kind})).await.ok().and_then(Result::ok).and_then(|v|v.view);
                            let _=tx.send((r,view)).await;
                        });
                    }
                    AdapterRoute::Discovery|AdapterRoute::Ordinary=>{
                        let (upstream,budget)=if route==AdapterRoute::Discovery{(s.private,31000)}else{(s.ordinary,s.timeout_ms)};
                        tasks.spawn(async move{
                            let data=timeout(Duration::from_millis(budget),dns::forward(&r,upstream)).await.ok().and_then(Result::ok).unwrap_or_else(||dns::error(&r,2));
                            let _=r.response.send(data);
                        });
                    }
                }
            }
        }
    }
}
