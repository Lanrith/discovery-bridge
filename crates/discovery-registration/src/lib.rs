use anyhow::{Context, Result, ensure};
use discovery_core::{Data, Fact, MAX_BYTES, Name, Record};
use discovery_policy::{Producer, endpoint, service};
use discovery_state::{Revision, Store};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

pub mod kubernetes;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub resource: String,
    pub port_id: String,
    pub label: String,
    pub service: String,
    pub subtypes: Vec<String>,
    pub host: String,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
    pub txt: Vec<Vec<u8>>,
    pub ready: bool,
    pub issued: u64,
    pub expires: u64,
    pub dns_expires: Option<u64>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    pub producer: String,
    pub version: Revision,
    pub entries: Vec<Entry>,
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
fn service_id(s: &str) -> bool {
    let Some(id) = s.split('.').next().and_then(|s| s.strip_prefix('_')) else {
        return false;
    };
    (1..=15).contains(&id.len())
        && !id.starts_with('-')
        && !id.ends_with('-')
        && !id.contains("--")
        && id.bytes().any(|b| b.is_ascii_alphabetic())
        && id.bytes().all(|b| b == b'-' || b.is_ascii_alphanumeric())
}
impl Entry {
    fn facts(&self, p: &Producer, now: u64, wall: u64, uncertainty: u64) -> Result<Vec<Fact>> {
        ensure!(
            identifier(&self.resource)
                && identifier(&self.port_id)
                && self.ready
                && self.port != 0
                && service_id(&self.service),
            "invalid registration"
        );
        let base = service(&self.service)?;
        let owner = base.prepend(self.label.as_bytes())?;
        let host = Name::parse(&self.host)?;
        ensure!(owner.instance() && host.host(), "invalid name");
        ensure!(
            (1..=16).contains(&self.addresses.len())
                && self.addresses.iter().all(|ip| endpoint(&p.prefixes, *ip)),
            "invalid VIP"
        );
        ensure!(
            self.subtypes.len() <= 16
                && !self.txt.is_empty()
                && self.txt.iter().all(|t| t.len() <= 255)
                && self.txt.iter().map(|t| 1 + t.len()).sum::<usize>() <= 4096,
            "registration size"
        );
        let end = self.expires.min(self.dns_expires.unwrap_or(u64::MAX));
        ensure!(
            self.issued <= wall.saturating_add(uncertainty)
                && self.expires > self.issued
                && self.expires - self.issued <= 15000
                && end > wall.saturating_add(uncertainty),
            "lease"
        );
        let until = now
            .checked_add(end - wall - uncertainty)
            .context("deadline overflow")?;
        let mut facts = vec![];
        let mut add = |name: Name, data: Data| {
            facts.push(Fact {
                record: Record { name, data },
                received: now,
                until,
            })
        };
        add(base.clone(), Data::Ptr(owner.clone()));
        add(
            owner.clone(),
            Data::Srv {
                priority: 0,
                weight: 0,
                port: self.port,
                target: host.clone(),
            },
        );
        add(owner.clone(), Data::Txt(self.txt.clone()));
        for subtype in &self.subtypes {
            ensure!(
                subtype.starts_with('_') && identifier(subtype),
                "invalid subtype"
            );
            add(
                base.prepend(b"_sub")?.prepend(subtype.as_bytes())?,
                Data::Ptr(owner.clone()),
            );
        }
        for ip in &self.addresses {
            add(host.clone(), Data::Ip(*ip));
        }
        Ok(facts)
    }
}
#[derive(Default)]
pub struct Registrations(BTreeMap<String, BTreeMap<String, Vec<Fact>>>);
impl Registrations {
    pub fn replace(
        &mut self,
        store: &mut Store,
        p: &Producer,
        request: Replacement,
        now: u64,
        wall: u64,
        uncertainty: u64,
    ) -> Result<()> {
        ensure!(
            p.id == request.producer
                && request.entries.len() <= 128
                && serde_json::to_vec(&request)?.len() <= MAX_BYTES,
            "invalid producer or size"
        );
        let mut next = BTreeMap::new();
        for entry in request.entries {
            let key = format!("{}/{}/{}", p.id, entry.resource, entry.port_id);
            let facts = entry.facts(p, now, wall, uncertainty)?;
            ensure!(next.insert(key, facts).is_none(), "duplicate registration");
        }
        store.advance(&format!("writer/{}", p.id), &request.version)?;
        self.0.insert(p.id.clone(), next);
        Ok(())
    }
    pub fn active(&self, producer: &str, now: u64) -> impl Iterator<Item = (&String, &Vec<Fact>)> {
        self.0
            .get(producer)
            .into_iter()
            .flatten()
            .filter(move |(_, v)| {
                v.first()
                    .is_some_and(|f| f.until > now && f.received <= now)
            })
    }
}
pub enum Read {
    Ready(Box<Entry>),
    Revoked,
    Inconclusive,
}
pub fn reconcile(previous: Vec<Entry>, updates: BTreeMap<String, Read>, now: u64) -> Vec<Entry> {
    let mut by_id: BTreeMap<_, _> = previous
        .into_iter()
        .filter(|e| e.expires > now && e.dns_expires.is_none_or(|v| v > now))
        .map(|e| (format!("{}/{}", e.resource, e.port_id), e))
        .collect();
    for (key, read) in updates {
        match read {
            Read::Ready(e) => {
                by_id.insert(key, *e);
            }
            Read::Revoked => {
                by_id.remove(&key);
            }
            Read::Inconclusive => {}
        }
    }
    by_id.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn entry(id: &str, now: u64) -> Entry {
        serde_json::from_value(json!({
            "resource": id,
            "port_id": "http",
            "label": "Speed Test",
            "service": "_http._tcp",
            "subtypes": [],
            "host": "speed.local.",
            "port": 80,
            "addresses": ["2001:db8:3::22"],
            "txt": [[112, 97, 116, 104, 61, 47]],
            "ready": true,
            "issued": now,
            "expires": now + 15000
        }))
        .unwrap()
    }
    #[test]
    fn inconclusive_does_not_renew() {
        let updates = BTreeMap::from([
            ("A/http".into(), Read::Ready(Box::new(entry("A", 5000)))),
            ("B/http".into(), Read::Inconclusive),
        ]);
        let next = reconcile(vec![entry("A", 0), entry("B", 0)], updates, 5000);
        assert_eq!(next[0].expires, 20000);
        assert_eq!(next[1].expires, 15000);
        let revoked = reconcile(
            next,
            BTreeMap::from([("B/http".into(), Read::Revoked)]),
            5000,
        );
        assert_eq!(revoked.len(), 1);
    }
    #[test]
    fn external_port_and_slice_ownership() {
        let svc = serde_json::from_value(json!({
            "metadata": {
                "uid": "A",
                "namespace": "lab",
                "name": "speed"
            },
            "spec": {
                "type": "LoadBalancer",
                "ports": [
                    {
                        "name": "http",
                        "port": 80,
                        "targetPort": 3000
                    },
                    {
                        "name": "https",
                        "port": 443
                    }
                ]
            },
            "status": {
                "loadBalancer": {
                    "ingress": [
                        {
                            "ip": "2001:db8:3::22"
                        }
                    ]
                }
            }
        }))
        .unwrap();
        let mut slice = json!({
            "metadata": {
                "namespace": "lab",
                "labels": {
                    "kubernetes.io/service-name": "speed"
                },
                "ownerReferences": [
                    {
                        "name": "speed",
                        "uid": "A",
                        "kind": "Service",
                        "apiVersion": "v1"
                    }
                ]
            },
            "addressType": "IPv6",
            "ports": [
                {
                    "name": "http",
                    "port": 3000
                }
            ],
            "endpoints": [
                {
                    "addresses": [
                        "2001:db8:4::12"
                    ],
                    "conditions": {
                        "ready": true
                    }
                }
            ]
        });
        let evaluate = |s| {
            kubernetes::evaluate(
                "lab",
                "speed",
                &svc,
                &[serde_json::from_value(s).unwrap()],
                entry("A", 3000),
                3000,
            )
            .unwrap()
        };
        let Read::Ready(e) = evaluate(slice.clone()) else {
            panic!("ready path")
        };
        assert_eq!((e.port, e.issued), (80, 3000));
        slice["endpoints"][0]["conditions"]["terminating"] = json!(true);
        assert!(matches!(evaluate(slice.clone()), Read::Revoked));
        slice["endpoints"][0]["conditions"]["terminating"] = json!(false);
        slice["metadata"]["ownerReferences"][0]["uid"] = json!("B");
        assert!(matches!(evaluate(slice), Read::Revoked));
    }

    use proptest::prelude::*;
    proptest! {
        #[test]
        fn registration_limits(lease in 0u64..40_000, label in ".{0,96}", size in 0usize..300, port in any::<u16>()) {
            let producer = Producer{id:"lab".into(),prefixes:vec!["2001:db8:3::/64".parse().unwrap()]};
            let mut e = entry("A", 1000);
            e.expires = 1000 + lease;
            e.port = port;
            e.label = label;
            e.txt = vec![vec![255;size]];
            if let Ok(facts) = e.facts(&producer, 20, 1000, 250) {
                prop_assert!((251..=15000).contains(&lease));
                prop_assert!((1..=63).contains(&e.label.len()));
                prop_assert!(size<=255 && port>0);
                prop_assert!(facts.iter().all(|f| f.until == 20 + lease - 250));
            }
        }
    }
}
