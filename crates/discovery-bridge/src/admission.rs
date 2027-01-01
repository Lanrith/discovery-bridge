//! Runs inside an operator-managed pod. Only this container receives a
//! projected Kubernetes token. The responder mounts the output read-only.
use anyhow::{Context, Result, ensure};
use discovery_transport::{Client, wall};
use discovery_workload::{Admission, Config, Identity, Pod, admitted};
use k8s_openapi::api::core::v1::Pod as KubePod;
use kube::Api;
use nix::net::if_::if_nametoindex;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    env, fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    namespace: String,
    account: String,
    labels: Vec<(String, String)>,
    application: String,
    interface: String,
    peer: Client,
    output: PathBuf,
}

#[derive(PartialEq, Debug)]
struct Attachment {
    inode: u64,
    index: u32,
    addresses: BTreeSet<IpAddr>,
}
fn attachment(interface: &str) -> Result<Attachment> {
    let addresses = nix::ifaddrs::getifaddrs()?
        .filter(|a| a.interface_name == interface)
        .filter_map(|a| {
            let addr = a.address?;
            addr.as_sockaddr_in()
                .map(|v| IpAddr::V4(v.ip()))
                .or_else(|| addr.as_sockaddr_in6().map(|v| IpAddr::V6(v.ip())))
        })
        .filter(|ip| !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified())
        .collect();
    Ok(Attachment {
        inode: fs::metadata("/proc/thread-self/ns/net")?.ino(),
        index: if_nametoindex(interface)?,
        addresses,
    })
}
fn identify(rule: &Rule, p: &KubePod, uid: &str, node: &str, a: &Attachment) -> Result<Identity> {
    let spec = p.spec.as_ref().context("pod spec")?;
    let status = p.status.as_ref().context("pod status")?;
    let app = status
        .container_statuses
        .iter()
        .flatten()
        .find(|s| {
            s.name == rule.application
                && s.state
                    .as_ref()
                    .is_some_and(|state| state.running.is_some())
        })
        .context("inactive application")?;
    let addresses = status
        .pod_ips
        .iter()
        .flatten()
        .map(|v| v.ip.parse::<IpAddr>())
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    ensure!(
        !uid.is_empty()
            && p.metadata.uid.as_deref() == Some(uid)
            && !node.is_empty()
            && spec.node_name.as_deref() == Some(node)
            && (1..=2).contains(&addresses.len())
            && addresses.is_subset(&a.addresses),
        "replaced attachment"
    );
    let identity = Identity {
        uid: uid.to_owned(),
        node: node.to_owned(),
        sandbox: app
            .container_id
            .clone()
            .filter(|v| !v.is_empty())
            .context("application identity")?,
        namespace_inode: a.inode,
        index: a.index,
        addresses: addresses.into_iter().collect(),
        interface: rule.interface.clone(),
        audience: rule.peer.scope.clone(),
    };
    let labels: Vec<_> = p
        .metadata
        .labels
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let observed = Pod {
        identity: &identity,
        opted_in: p
            .metadata
            .annotations
            .as_ref()
            .and_then(|v| v.get("discovery.lanrith.io/reader"))
            .is_some_and(|s| s == "true"),
        running: status.phase.as_deref() == Some("Running"),
        terminating: p.metadata.deletion_timestamp.is_some(),
        host_network: spec.host_network.unwrap_or(false),
        namespace: p.metadata.namespace.as_deref().unwrap_or_default(),
        account: spec.service_account_name.as_deref().unwrap_or_default(),
        labels: &labels,
    };
    ensure!(
        admitted(
            &observed,
            &rule.namespace,
            &rule.account,
            &rule.labels,
            &identity,
            &identity
        ),
        "denied pod"
    );
    Ok(identity)
}
fn write(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let pending = path.with_extension("pending");
    fs::write(&pending, serde_json::to_vec(value)?)?;
    fs::rename(pending, path)?;
    Ok(())
}

pub async fn run(path: &Path) -> Result<()> {
    let rule = fs::read(path)?;
    let r: Rule = serde_json::from_slice(&rule)?;
    let pod = env::var("POD_NAME")?;
    let uid = env::var("POD_UID")?;
    let node = env::var("NODE_NAME")?;
    let file = r.output.join("admission.json");
    write(&file, &serde_json::Value::Null)?;
    let api: Api<KubePod> = Api::namespaced(kube::Client::try_default().await?, &r.namespace);
    let mut tick = time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if !fs::read(path).is_ok_and(|v| v == rule) {
            write(&file, &serde_json::Value::Null)?;
            anyhow::bail!("admission policy changed");
        }
        let issued = wall()?;
        let before = attachment(&r.interface);
        let Ok(Ok(observed)) = time::timeout(Duration::from_secs(4), api.get_opt(&pod)).await
        else {
            // An unavailable API cannot renew a previous lease.
            continue;
        };
        let next = before.and_then(|a| {
            ensure!(attachment(&r.interface)? == a, "attachment changed");
            identify(&r, &observed.context("pod deleted")?, &uid, &node, &a)
        });
        match next {
            Ok(identity) => {
                let config = Config {
                    process: None,
                    peer: r.peer.clone(),
                    admission: file.clone(),
                    identity: identity.clone(),
                };
                write(&r.output.join("responder.json"), &config)?;
                write(
                    &file,
                    &Admission {
                        identity,
                        issued,
                        expires: issued + 30000,
                        allowed: true,
                    },
                )?;
            }
            Err(_) => write(&file, &serde_json::Value::Null)?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn pod_binding_requires_both_opt_in_and_operator_selector() {
        let r = serde_json::from_value(json!({
            "namespace": "lab",
            "account": "reader",
            "application": "app",
            "interface": "eth0",
            "output": "/run",
            "labels": [
                [
                    "app",
                    "sensor"
                ]
            ],
            "peer": {
                "scope": "lab",
                "address": "192.0.2.1:9000",
                "hostname": "router.test",
                "tls": {
                    "ca": "ca",
                    "certificate": "cert",
                    "key": "key"
                }
            }
        }))
        .unwrap();
        let mut p: KubePod = serde_json::from_value(json!({
            "metadata": {
                "namespace": "lab",
                "uid": "uid",
                "labels": {
                    "app": "sensor"
                },
                "annotations": {
                    "discovery.lanrith.io/reader": "true"
                }
            },
            "spec": {
                "nodeName": "node",
                "serviceAccountName": "reader",
                "containers": []
            },
            "status": {
                "phase": "Running",
                "podIPs": [
                    {
                        "ip": "2001:db8::1"
                    }
                ],
                "containerStatuses": [
                    {
                        "name": "app",
                        "state": {
                            "running": {}
                        },
                        "containerID": "runtime://42",
                        "image": "",
                        "imageID": "",
                        "ready": true,
                        "restartCount": 0
                    }
                ]
            }
        }))
        .unwrap();
        let a = Attachment {
            inode: 42,
            index: 2,
            addresses: BTreeSet::from(["2001:db8::1".parse().unwrap()]),
        };
        let permitted = |pod: &KubePod| identify(&r, pod, "uid", "node", &a).is_ok();
        assert!(permitted(&p));
        assert!(identify(&r, &p, "reused", "node", &a).is_err());
        assert!(identify(&r, &p, "uid", "other", &a).is_err());
        p.spec.as_mut().unwrap().host_network = Some(true);
        assert!(!permitted(&p));
        p.spec.as_mut().unwrap().host_network = Some(false);
        let labels = p.metadata.labels.take();
        assert!(!permitted(&p));
        p.metadata.labels = labels;
        p.metadata.annotations = None;
        assert!(!permitted(&p));
    }
}
