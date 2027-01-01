//! Avahi retains probing and collision detection. Probe-only groups must never
//! emit a positive answer on their own, even when the client is suspended.
use anyhow::{Result, bail, ensure};
use discovery_core::{Data, Fact, MAX_BYTES, MAX_RECORDS, Name, Record};
use discovery_mdns::Question;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use zbus::{Connection, OwnedObjectPath};

const SERVICE: &str = "org.freedesktop.Avahi";
const SERVER: &str = "org.freedesktop.Avahi.Server";
const GROUP: &str = "org.freedesktop.Avahi.EntryGroup";
const PROBE: u32 = 512 | 256 | 8 | 1;

fn escaped(name: &Name) -> String {
    let mut s = String::new();
    for label in name.labels() {
        for b in label {
            if b.is_ascii_alphanumeric() || b"_-".contains(b) {
                s.push(*b as char)
            } else {
                s.push_str(&format!("\\{b:03}"))
            }
        }
        s.push('.');
    }
    s
}
#[derive(Serialize)]
pub struct Batch<'a> {
    pub revision: u64,
    pub generation: u64,
    pub views: Vec<&'a [Fact]>,
}
impl Batch<'_> {
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            self.views.iter().map(|v| v.len()).sum::<usize>() <= MAX_RECORDS,
            "copy limit"
        );
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_BYTES, "encoded batch limit");
        Ok(bytes)
    }
}
struct Claim {
    path: OwnedObjectPath,
    records: Vec<Record>,
    established: bool,
}
pub struct Backend {
    bus: Connection,
    owner: String,
    groups: BTreeMap<(u32, Name), Claim>,
    watches: Vec<OwnedObjectPath>,
}
impl Backend {
    async fn owner(bus: &Connection) -> Result<String> {
        Ok(bus
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &(SERVICE,),
            )
            .await?
            .body()
            .deserialize()?)
    }
    pub async fn connect() -> Result<Self> {
        let bus = Connection::system().await?;
        let owner = Self::owner(&bus).await?;
        let version: String = bus
            .call_method(
                Some(owner.as_str()),
                "/",
                Some(SERVER),
                "GetVersionString",
                &(),
            )
            .await?
            .body()
            .deserialize()?;
        ensure!(
            version.ends_with(" discovery-probe-v2"),
            "Avahi lacks probe-only capability"
        );
        Ok(Self {
            bus,
            owner,
            groups: BTreeMap::new(),
            watches: vec![],
        })
    }
    pub async fn check_owner(&self) -> Result<()> {
        ensure!(
            Self::owner(&self.bus).await? == self.owner,
            "Avahi generation changed"
        );
        Ok(())
    }
    pub async fn watch(&mut self, index: u32, proto: i32, q: &Question) -> Result<()> {
        ensure!(
            index > 0 && self.groups.len() + self.watches.len() < 1024,
            "browser limit"
        );
        let path = self
            .bus
            .call_method(
                Some(self.owner.as_str()),
                "/",
                Some(SERVER),
                "RecordBrowserNew",
                &(index as i32, proto, escaped(&q.name), 1u16, q.kind, 2u32),
            )
            .await?
            .body()
            .deserialize()?;
        self.watches.push(path);
        Ok(())
    }
    async fn release(&self, path: &OwnedObjectPath) -> Result<()> {
        self.bus
            .call_method(
                Some(self.owner.as_str()),
                path.as_str(),
                Some(GROUP),
                "Free",
                &(),
            )
            .await?;
        Ok(())
    }
    async fn probe(&self, index: u32, proto: i32, records: Vec<Record>) -> Result<Claim> {
        let path: OwnedObjectPath = self
            .bus
            .call_method(
                Some(self.owner.as_str()),
                "/",
                Some(SERVER),
                "EntryGroupNew",
                &(),
            )
            .await?
            .body()
            .deserialize()?;
        let result = async {
            for r in &records {
                self.bus
                    .call_method(
                        Some(self.owner.as_str()),
                        path.as_str(),
                        Some(GROUP),
                        "AddRecord",
                        &(
                            index as i32,
                            proto,
                            PROBE,
                            escaped(&r.name),
                            1u16,
                            r.data.kind(),
                            1u32,
                            r.data.wire(),
                        ),
                    )
                    .await?;
            }
            self.bus
                .call_method(
                    Some(self.owner.as_str()),
                    path.as_str(),
                    Some(GROUP),
                    "Commit",
                    &(),
                )
                .await
        }
        .await;
        if let Err(e) = result {
            self.release(&path).await?;
            return Err(e.into());
        }
        Ok(Claim {
            path,
            records,
            established: false,
        })
    }
    pub async fn reconcile(
        &mut self,
        index: u32,
        proto: i32,
        facts: &[Fact],
        now: u64,
    ) -> Result<(Vec<Fact>, Vec<Name>)> {
        ensure!(index > 0, "invalid index");
        let mut wanted = BTreeMap::<Name, Vec<Record>>::new();
        for f in facts
            .iter()
            .filter(|f| f.until > now && f.record.data.kind() != 12)
        {
            wanted
                .entry(f.record.name.clone())
                .or_default()
                .push(f.record.clone());
        }
        let mut collisions = vec![];
        let keys: Vec<_> = self
            .groups
            .keys()
            .filter(|(i, _)| *i == index)
            .cloned()
            .collect();
        for key in keys {
            let claim = &self.groups[&key];
            if wanted.get(&key.1) != Some(&claim.records) {
                self.release(&claim.path).await?;
                self.groups.remove(&key);
                continue;
            }
            let state: i32 = self
                .bus
                .call_method(
                    Some(self.owner.as_str()),
                    claim.path.as_str(),
                    Some(GROUP),
                    "GetState",
                    &(),
                )
                .await?
                .body()
                .deserialize()?;
            match state {
                0..=2 => self.groups.get_mut(&key).unwrap().established = state == 2,
                3 | 4 => {
                    self.release(&claim.path).await?;
                    self.groups.remove(&key);
                    wanted.remove(&key.1);
                    if state == 3 {
                        collisions.push(key.1)
                    }
                }
                _ => bail!("unknown entry group state"),
            }
        }
        let mut ready = BTreeSet::new();
        for host_pass in [true, false] {
            for (name, set) in &wanted {
                if name.host() != host_pass
                    || set
                        .iter()
                        .any(|r| matches!(&r.data,Data::Srv{target,..} if !ready.contains(target)))
                {
                    continue;
                }
                let key = (index, name.clone());
                if let Some(c) = self.groups.get(&key) {
                    if c.established {
                        ready.insert(name.clone());
                    }
                } else if self.groups.len() + self.watches.len() < 1024
                    && facts
                        .iter()
                        .filter(|f| f.record.name == *name)
                        .all(|f| f.ttl(now, 5).is_some())
                {
                    let claim = self.probe(index, proto, set.clone()).await?;
                    self.groups.insert(key, claim);
                }
            }
        }
        let types: BTreeSet<_> = facts
            .iter()
            .filter_map(|f| match &f.record.data {
                Data::Ptr(target) if ready.contains(target) && target.instance() => {
                    Some(target.tail(1))
                }
                _ => None,
            })
            .collect();
        let visible = facts
            .iter()
            .filter(|f| match &f.record.data {
                Data::Ptr(n) if f.record.name == Name::enumeration() => types.contains(n),
                Data::Ptr(n) => ready.contains(n),
                _ => ready.contains(&f.record.name),
            })
            .cloned()
            .collect();
        Ok((visible, collisions))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_budget() {
        let sample = Fact {
            record: Record {
                name: Name::parse("a.local").unwrap(),
                data: Data::Txt(vec![vec![]]),
            },
            received: 0,
            until: 1000,
        };
        let v = vec![sample; 410];
        for n in [409, 410] {
            assert_eq!(
                Batch {
                    views: vec![&v[..n]; 10],
                    revision: 1,
                    generation: 1
                }
                .encode()
                .is_ok(),
                n == 409
            )
        }
    }
}
