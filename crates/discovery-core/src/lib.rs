//! DNS identity and collector state. All times are milliseconds on one elapsed clock.
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

pub const MAX_RECORDS: usize = 4096;
pub const MAX_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Scope {
    pub source: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "Vec<Vec<u8>>")]
pub struct Name(Vec<Vec<u8>>);

impl TryFrom<Vec<Vec<u8>>> for Name {
    type Error = anyhow::Error;
    fn try_from(labels: Vec<Vec<u8>>) -> Result<Self> {
        ensure!(
            labels.iter().all(|x| (1..=63).contains(&x.len())),
            "invalid DNS label"
        );
        let n = Self(labels);
        ensure!(n.len_wire() <= 255, "name too long");
        Ok(n)
    }
}

impl Name {
    pub fn parse(s: &str) -> Result<Self> {
        if s == "." {
            return Ok(Self(vec![]));
        }
        ensure!(
            !s.contains('\\') && !s.is_empty(),
            "expected unescaped DNS labels"
        );
        Self::try_from(
            s.strip_suffix('.')
                .unwrap_or(s)
                .split('.')
                .map(|s| s.as_bytes().to_vec())
                .collect::<Vec<_>>(),
        )
    }
    pub fn local() -> Self {
        Self(vec![b"local".to_vec()])
    }
    pub fn enumeration() -> Self {
        Self::parse("_services._dns-sd._udp.local.").unwrap()
    }
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.0
    }
    pub fn prepend(&self, label: &[u8]) -> Result<Self> {
        let mut labels = self.0.clone();
        labels.insert(0, label.to_vec());
        Self::try_from(labels)
    }
    pub fn tail(&self, n: usize) -> Self {
        Self(self.0[n.min(self.0.len())..].to_vec())
    }
    pub fn below(&self, zone: &Self) -> bool {
        self.0.len() >= zone.0.len()
            && self
                .0
                .iter()
                .rev()
                .zip(zone.0.iter().rev())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
    pub fn replace(&self, from: &Self, to: &Self) -> Result<Self> {
        ensure!(self.below(from), "foreign suffix");
        let mut labels = self.0[..self.0.len() - from.0.len()].to_vec();
        labels.extend_from_slice(&to.0);
        Self::try_from(labels)
    }
    pub fn len_wire(&self) -> usize {
        1 + self.0.iter().map(|l| l.len() + 1).sum::<usize>()
    }
    pub fn wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len_wire());
        for l in &self.0 {
            out.push(l.len() as u8);
            out.extend(l);
        }
        out.push(0);
        out
    }
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = self.wire();
        w.make_ascii_lowercase();
        w
    }
    pub fn from_wire(mut w: &[u8]) -> Result<Self> {
        let mut labels = vec![];
        while let Some((&n, tail)) = w.split_first() {
            if n == 0 {
                ensure!(tail.is_empty(), "trailing bytes");
                return Self::try_from(labels);
            }
            ensure!(n <= 63 && tail.len() >= n as usize, "bad label");
            labels.push(tail[..n as usize].to_vec());
            w = &tail[n as usize..];
        }
        bail!("unterminated name")
    }
    pub fn host(&self) -> bool {
        self.0.len() == 2 && self.below(&Self::local()) && !self.0[0].starts_with(b"_")
    }
    pub fn base(&self) -> bool {
        self.0.len() == 3
            && self.below(&Self::local())
            && self.0[0].starts_with(b"_")
            && self.0[0].len() > 1
            && (self.0[1].eq_ignore_ascii_case(b"_tcp") || self.0[1].eq_ignore_ascii_case(b"_udp"))
    }
    pub fn instance(&self) -> bool {
        self.0.len() == 4 && self.tail(1).base() && *self != Self::enumeration()
    }
    pub fn subtype(&self) -> bool {
        self.0.len() == 5
            && self.0[0].starts_with(b"_")
            && self.0[1].eq_ignore_ascii_case(b"_sub")
            && self.tail(2).base()
    }
    pub fn reverse(&self) -> Option<IpAddr> {
        let labels = self.labels();
        if labels.len() == 6 && self.below(&Self::parse("in-addr.arpa").ok()?) {
            let mut octets = [0; 4];
            for (i, l) in labels[..4].iter().rev().enumerate() {
                let s = std::str::from_utf8(l).ok()?;
                octets[i] = s.parse::<u8>().ok()?;
                if s != octets[i].to_string() {
                    return None;
                }
            }
            return Some(IpAddr::from(octets));
        }
        if labels.len() == 34 && self.below(&Self::parse("ip6.arpa").ok()?) {
            let mut v = 0u128;
            for l in labels[..32].iter().rev() {
                if l.len() != 1 {
                    return None;
                }
                v = (v << 4) | char::from(l[0]).to_digit(16)? as u128;
            }
            return Some(std::net::Ipv6Addr::from(v).into());
        }
        None
    }
}
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .iter()
            .map(|s| s.iter().map(u8::to_ascii_lowercase))
            .zip(&other.0)
            .map(|(a, b)| a.cmp(b.iter().map(u8::to_ascii_lowercase)))
            .find(|x| !x.is_eq())
            .unwrap_or_else(|| self.0.len().cmp(&other.0.len()))
    }
}
impl PartialOrd for Name {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl PartialEq for Name {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o).is_eq()
    }
}
impl Eq for Name {}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Data {
    Ip(IpAddr),
    Ptr(Name),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Txt(Vec<Vec<u8>>),
}
impl Data {
    pub fn kind(&self) -> u16 {
        match self {
            Self::Ip(IpAddr::V4(_)) => 1,
            Self::Ip(_) => 28,
            Self::Ptr(_) => 12,
            Self::Srv { .. } => 33,
            Self::Txt(_) => 16,
        }
    }
    pub fn wire(&self) -> Vec<u8> {
        match self {
            Self::Ip(IpAddr::V4(v)) => v.octets().to_vec(),
            Self::Ip(IpAddr::V6(v)) => v.octets().to_vec(),
            Self::Ptr(n) => n.wire(),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let mut w = Vec::new();
                for k in [priority, weight, port] {
                    w.extend(k.to_be_bytes());
                }
                w.extend(target.wire());
                w
            }
            Self::Txt(strings) => {
                let mut w = Vec::new();
                for s in strings {
                    w.push(s.len() as u8);
                    w.extend(s);
                }
                if w.is_empty() {
                    w.push(0)
                }
                w
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: Name,
    pub data: Data,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub record: Record,
    pub received: u64,
    pub until: u64,
}
impl Fact {
    pub fn ttl(&self, now: u64, cap: u32) -> Option<u32> {
        let seconds = self.until.saturating_sub(now) / 1000;
        (seconds > 0 && now >= self.received).then_some(seconds.min(cap as u64) as u32)
    }
}
#[derive(Debug, Clone)]
pub struct Input {
    pub record: Record,
    pub ttl: u32,
    pub flush: bool,
}

#[derive(Default)]
pub struct Graph {
    facts: BTreeMap<Record, Fact>,
    retiring: BTreeSet<Record>,
    // A link drains observations in receive order. Keep the high-water mark even after expiry.
    watermark: u64,
}
impl Graph {
    pub fn ingest(
        &mut self,
        received: u64,
        now: u64,
        packet: &[Input],
        capacity: usize,
    ) -> Result<()> {
        ensure!(
            received >= self.watermark && received <= now,
            "stale observation"
        );
        self.watermark = received;
        self.expire(now);
        let present: BTreeSet<_> = packet
            .iter()
            .filter(|i| i.ttl > 0)
            .map(|i| &i.record)
            .collect();
        let flush: BTreeSet<_> = packet
            .iter()
            .filter(|i| i.flush && i.ttl > 0 && i.record.data.kind() != 12)
            .map(|i| (&i.record.name, i.record.data.kind()))
            .collect();
        let removed: BTreeSet<_> = packet
            .iter()
            .filter(|i| i.ttl == 0)
            .map(|i| &i.record)
            .collect();
        for (r, f) in &mut self.facts {
            if !present.contains(r)
                && (removed.contains(r)
                    || (flush.contains(&(&r.name, r.data.kind()))
                        && received.saturating_sub(f.received) >= 1000))
            {
                f.until = f.until.min(received.saturating_add(1000));
                self.retiring.insert(r.clone());
            }
        }
        let mut full = false;
        for i in packet.iter().filter(|i| i.ttl > 0) {
            let until = received.saturating_add(i.ttl as u64 * 1000);
            if until <= now {
                continue;
            }
            if self.facts.len() >= capacity.min(MAX_RECORDS) && !self.facts.contains_key(&i.record)
            {
                full = true;
                continue;
            }
            self.retiring.remove(&i.record);
            self.facts.insert(
                i.record.clone(),
                Fact {
                    record: i.record.clone(),
                    received,
                    until,
                },
            );
        }
        self.expire(now);
        ensure!(!full, "source record capacity");
        Ok(())
    }
    pub fn expire(&mut self, now: u64) {
        self.facts.retain(|_, f| f.until > now);
        self.retiring.retain(|k| self.facts.contains_key(k));
    }
    pub fn count(&self) -> usize {
        self.facts.len()
    }
    /// Keep already probed claims through the rescue interval without allowing a positive TTL.
    pub fn ownership(&self, now: u64) -> impl Iterator<Item = Fact> {
        self.facts
            .values()
            .filter(move |f| f.received <= now && f.until > now)
            .map(move |f| {
                let mut f = f.clone();
                if self.retiring.contains(&f.record) {
                    f.until = f.until.min(now.saturating_add(999));
                }
                f
            })
    }
    pub fn active(&self, now: u64) -> impl Iterator<Item = &Fact> {
        self.facts.values().filter(move |f| {
            f.received <= now && f.until > now && !self.retiring.contains(&f.record)
        })
    }
}

pub fn normalize(facts: impl IntoIterator<Item = Fact>) -> Vec<Fact> {
    let mut unique = BTreeMap::<Record, Fact>::new();
    for f in facts {
        unique
            .entry(f.record.clone())
            .and_modify(|prev| prev.until = prev.until.max(f.until))
            .or_insert(f);
    }
    let mut ends = BTreeMap::new();
    for (r, f) in &unique {
        let end = ends
            .entry((r.name.clone(), r.data.kind()))
            .or_insert(f.until);
        *end = (*end).min(f.until);
    }
    unique
        .into_values()
        .map(|mut f| {
            f.until = ends[&(f.record.name.clone(), f.record.data.kind())];
            f
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn label_round_trip(label in prop::collection::vec(any::<u8>(),1..=63)){
            let name=Name::local().prepend(&label).unwrap();
            prop_assert_eq!(Name::from_wire(&name.wire()).unwrap(),name);
        }
    }
    #[test]
    fn independent_expiry_and_rescue() {
        let mut g = Graph::default();
        let mut i = Input {
            record: Record {
                name: Name::parse("a.local").unwrap(),
                data: Data::Ip("192.0.2.1".parse().unwrap()),
            },
            ttl: 12,
            flush: true,
        };
        g.ingest(0, 4000, &[i.clone()], 1).unwrap();
        assert_eq!(g.active(4000).next().unwrap().ttl(4000, 10), Some(8));
        i.ttl = 0;
        g.ingest(5000, 5000, &[i.clone()], 1).unwrap();
        assert_eq!(g.active(5001).count(), 0);
        i.ttl = 2;
        g.ingest(5900, 5900, &[i.clone()], 1).unwrap();
        assert_eq!(g.active(6900).next().unwrap().ttl(6901, 5), None);
        g.expire(8000);
        assert!(g.ingest(4900, 8000, &[i], 1).is_err());
        assert_eq!(g.count(), 0);
    }

    proptest! {
        #[test]
        fn reordered_state_transitions(steps in prop::collection::vec((0u64..3000,0u64..5000,0u32..4,any::<bool>()),1..60)) {
            let mut graph=Graph::default();
            let mut now=0u64;
            for (advance,delay,ttl,flush) in steps {
                now+=advance;
                let received=now.saturating_sub(delay);
                let input = Input {record:Record{name:Name::parse("host.local").unwrap(),
                    data:Data::Ip("192.0.2.42".parse().unwrap())},ttl,flush};
                let before = graph.active(now).next().cloned();
                if graph.ingest(received,now,&[input],1).is_err() {
                    prop_assert_eq!(graph.active(now).next().cloned(),before);
                } else if ttl==0 {
                    prop_assert_eq!(graph.active(now).count(),0);
                }
                for f in graph.active(now) {
                    prop_assert!(f.received<=now && now<f.until);
                    prop_assert!(f.ttl(now,5).unwrap_or_default() as u64*1000<=f.until-now);
                }
                prop_assert!(graph.count()<=1);
            }
        }
    }
}
