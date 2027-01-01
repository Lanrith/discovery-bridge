use anyhow::{Result, ensure};
use discovery_registration::{Entry, Read, Replacement, kubernetes, reconcile};
use discovery_state::{Revision, Store};
use discovery_transport::{Client, Operation, wall};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};
use tokio::{task::JoinSet, time};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Selection {
    namespace: String,
    name: String,
    template: Entry,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    peer: Client,
    services: Vec<Selection>,
}
pub async fn run(path: &Path, store: &mut Store) -> Result<()> {
    let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut keys = BTreeSet::new();
    ensure!(
        config.services.len() <= 128
            && config
                .services
                .iter()
                .all(|s| keys.insert((&s.template.resource, &s.template.port_id))),
        "invalid selection"
    );
    let cluster = kube::Client::try_default().await?;
    let mut timer = time::interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let generation = store.generation;
    let mut revision = 0;
    let mut entries = vec![];
    loop {
        timer.tick().await;
        let mut reads = JoinSet::new();
        let issued = wall()?;
        for item in config.services.iter().cloned() {
            let api = cluster.clone();
            reads.spawn(async move {
                let key = format!("{}/{}", item.template.resource, item.template.port_id);
                let result = time::timeout(
                    Duration::from_secs(3),
                    kubernetes::read(api, &item.namespace, &item.name, item.template, issued),
                )
                .await;
                (
                    key,
                    result
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or(Read::Inconclusive),
                )
            });
        }
        let mut outcomes = BTreeMap::new();
        while let Some(result) = reads.join_next().await {
            let (id, outcome) = result?;
            outcomes.insert(id, outcome);
        }
        entries = reconcile(entries, outcomes, wall()?);
        revision += 1;
        let message = Replacement {
            producer: config.peer.scope.clone(),
            version: Revision {
                generation,
                session: format!("kube-{generation}"),
                revision,
                policy: 1,
            },
            entries: entries.clone(),
        };
        if !matches!(
            time::timeout(
                Duration::from_secs(2),
                config.peer.call(
                    format!("{generation}-{revision}"),
                    Operation::Register(message)
                )
            )
            .await,
            Ok(Ok(_))
        ) {
            eprintln!(r#"{{"event":"registration_unavailable"}}"#);
        }
    }
}
