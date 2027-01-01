use anyhow::{Result, ensure};
use discovery_core::{Data, Fact, Name, Record, normalize};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    V4,
    V6,
}
impl Family {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Self::V4 } else { Self::V6 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub id: String,
    pub interface: String,
    pub families: Vec<Family>,
    pub prefixes: Vec<IpNet>,
    #[serde(default)]
    pub exclude: Vec<IpNet>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub reverse: Vec<String>,
}

pub fn endpoint(prefixes: &[IpNet], ip: IpAddr) -> bool {
    if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    match ip {
        IpAddr::V4(v) if v.is_link_local() || v.octets()[0] == 0 || v.octets()[0] >= 240 => {
            return false;
        }
        IpAddr::V6(v)
            if v.is_unicast_link_local()
                || v.to_ipv4().is_some()
                || !(v.is_unique_local() || v.segments()[0] & 0xe000 == 0x2000) =>
        {
            return false;
        }
        _ => {}
    }
    prefixes.iter().any(|net| {
        net.contains(&ip)
            && (!ip.is_ipv4()
                || net.prefix_len() >= 31
                || (net.network() != ip && net.broadcast() != ip))
    })
}
impl Link {
    pub fn allows(&self, ip: IpAddr) -> bool {
        !self.exclude.iter().any(|p| p.contains(&ip)) && endpoint(&self.prefixes, ip)
    }
    pub fn sender(&self, ip: IpAddr) -> bool {
        self.families.contains(&Family::of(ip))
            && !self.exclude.iter().any(|p| p.contains(&ip))
            && (matches!(ip,IpAddr::V6(a) if a.is_unicast_link_local()) || self.allows(ip))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolver {
    pub id: String,
    pub listen: SocketAddr,
    #[serde(default)]
    pub also_listen: Vec<SocketAddr>,
    pub clients: Vec<IpNet>,
    pub ns: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub id: String,
    pub prefixes: Vec<IpNet>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: String,
    pub to: String,
    pub endpoints: Vec<Family>,
    #[serde(default)]
    pub services: Option<Vec<String>>,
    #[serde(default)]
    pub hosts_only: bool,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub deny_ports: Vec<u16>,
    #[serde(default)]
    pub deny_addresses: Vec<IpNet>,
    #[serde(default)]
    pub nat64: bool,
    #[serde(default)]
    pub nat46: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    pub socket: std::path::PathBuf,
    pub uid: u32,
    pub sources: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub diagnostics: Option<Diagnostics>,
    #[serde(default)]
    pub peers: Option<std::path::PathBuf>,
    #[serde(default)]
    pub translators: Option<std::path::PathBuf>,
    pub revision: u64,
    pub links: Vec<Link>,
    pub sharing: Vec<Rule>,
    #[serde(default)]
    pub browse: Vec<String>,
    #[serde(default)]
    pub dns: Vec<Resolver>,
    #[serde(default)]
    pub workloads: Vec<String>,
    #[serde(default)]
    pub producers: Vec<Producer>,
}
#[derive(Debug)]
pub struct Policy(Config);
impl std::ops::Deref for Policy {
    type Target = Config;
    fn deref(&self) -> &Config {
        &self.0
    }
}

pub fn service(s: &str) -> Result<Name> {
    let name = Name::parse(&format!("{s}.local"))?;
    ensure!(name.base(), "invalid service");
    Ok(name)
}
fn checked_zone(s: &str) -> Result<Name> {
    let z = Name::parse(s)?;
    ensure!(
        z.labels().len() >= 2
            && !z.below(&Name::local())
            && z.labels()
                .iter()
                .all(|x| x.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')),
        "invalid zone"
    );
    Ok(z)
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
fn families(f: &[Family]) -> bool {
    !f.is_empty() && f.len() <= 2 && (f.len() == 1 || f[0] != f[1])
}
impl Policy {
    pub fn parse(json: &[u8]) -> Result<Self> {
        ensure!(
            json.len() <= discovery_core::MAX_BYTES,
            "configuration size"
        );
        let c: Config = serde_json::from_slice(json)?;
        ensure!(
            c.revision > 0 && c.links.len() <= 64 && c.sharing.len() <= 512 && c.browse.len() <= 64,
            "configuration limit"
        );
        let mut ids = BTreeSet::new();
        let mut interfaces = BTreeSet::new();
        let mut zones = Vec::<Name>::new();
        let mut nets = Vec::<IpNet>::new();
        for id in c
            .links
            .iter()
            .map(|x| &x.id)
            .chain(c.workloads.iter())
            .chain(c.producers.iter().map(|x| &x.id))
            .chain(c.dns.iter().map(|x| &x.id))
        {
            ensure!(valid_id(id) && ids.insert(id), "invalid or duplicate id");
        }
        for list in c
            .links
            .iter()
            .map(|x| &x.prefixes)
            .chain(c.producers.iter().map(|x| &x.prefixes))
        {
            ensure!(!list.is_empty() && list.len() <= 128, "prefix count");
            for p in list {
                ensure!(
                    p.prefix_len() > 0
                        && *p == p.trunc()
                        && !nets.iter().any(|n| n.contains(p) || p.contains(n)),
                    "ambiguous network"
                );
                nets.push(*p);
            }
        }
        let mut interests = BTreeSet::new();
        for b in &c.browse {
            ensure!(interests.insert(service(b)?), "duplicate watch")
        }
        for link in &c.links {
            ensure!(
                interfaces.insert(&link.interface)
                    && link.interface.len() < 16
                    && !link.interface.is_empty()
                    && link
                        .interface
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
                    && families(&link.families),
                "invalid attachment"
            );
            ensure!(
                link.reverse.is_empty() || link.zone.is_some(),
                "missing forward zone"
            );
            for z in link.zone.iter().chain(&link.reverse) {
                let zone = checked_zone(z)?;
                let reverse = zone.below(&Name::parse("in-addr.arpa")?)
                    || zone.below(&Name::parse("ip6.arpa")?);
                ensure!(
                    reverse == link.reverse.contains(z) && (!reverse || zone.labels().len() > 2),
                    "invalid delegation"
                );
                ensure!(
                    !zones.iter().any(|v| zone.below(v) || v.below(&zone)),
                    "overlapping DNS zones"
                );
                zones.push(zone);
            }
        }
        let mut listeners = BTreeSet::new();
        for d in &c.dns {
            let ns = checked_zone(&d.ns)?;
            ensure!(
                !zones.iter().any(|z| ns.below(z))
                    && d.also_listen.len() < 16
                    && std::iter::once(&d.listen)
                        .chain(&d.also_listen)
                        .all(|bind| {
                            !bind.ip().is_unspecified()
                                && bind.port() != 0
                                && listeners.insert(*bind)
                        })
                    && !d.clients.is_empty()
                    && d.clients.iter().all(|p| p.prefix_len() > 0),
                "invalid DNS listener"
            );
        }
        let mut paths = BTreeSet::new();
        for r in &c.sharing {
            let link = c.links.iter().find(|l| l.id == r.from);
            let producer = c.producers.iter().any(|p| p.id == r.from);
            ensure!(link.is_some() || producer, "unknown source");
            ensure!(
                r.to != r.from
                    && ids.contains(&r.to)
                    && !c.producers.iter().any(|p| p.id == r.to)
                    && paths.insert((&r.from, &r.to)),
                "invalid or duplicate path"
            );
            ensure!(
                families(&r.endpoints) && !(r.hosts_only && r.services.is_some()),
                "invalid rule"
            );
            if producer {
                ensure!(r.services.is_some(), "unscoped producer")
            }
            if c.dns.iter().any(|d| d.id == r.to) {
                ensure!(
                    link.is_some_and(|l| l.zone.is_some()) && !r.nat46 && !r.nat64,
                    "DNS requires native zoned source"
                );
            }
            if let Some(list) = &r.services {
                ensure!(
                    !list.is_empty() && list.len() <= 128,
                    "empty or excessive services"
                );
                for s in list {
                    service(s)?;
                }
            }
            for d in &r.deny {
                denied_name(d)?;
            }
        }
        if let Some(d) = &c.diagnostics {
            ensure!(
                d.socket.is_absolute()
                    && !d.sources.is_empty()
                    && d.sources.iter().all(|s| c.links.iter().any(|l| l.id == *s)),
                "invalid diagnostic authority"
            );
        }
        Ok(Self(c))
    }
    pub fn rule(&self, source: &str, audience: &str) -> Option<&Rule> {
        self.sharing
            .iter()
            .find(|r| r.from == source && r.to == audience)
    }
    pub fn link(&self, id: &str) -> Option<&Link> {
        self.links.iter().find(|l| l.id == id)
    }
    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({"revision":self.revision,"paths":self.sharing,"links":self.links,
        "attachment_pairs":self.links.iter().map(|l|l.families.len()).sum::<usize>(),
        "limits":{"records":4096,"copies":4096,"bytes":1048576,"backend":1024,"cold_per_source":16,
        "dns_requests":64,"tcp_connections":64,"per_connection":16,"packets_per_second":20,
        "aliases":32,"registrations":128,"addresses":16,"subtypes":16,"txt_bytes":4096,"pending":1024}})
    }
}
fn denied_name(s: &str) -> Result<Name> {
    let n = Name::parse(s)?;
    if n.below(&Name::local()) {
        Ok(n)
    } else {
        Name::parse(&format!("{s}.local"))
    }
}
impl Rule {
    pub fn denies(&self, n: &Name) -> bool {
        self.deny
            .iter()
            .any(|s| denied_name(s).is_ok_and(|d| *n == d))
    }
    pub fn permits_type(&self, n: &Name) -> bool {
        !self.hosts_only
            && n.base()
            && !self.denies(n)
            && self
                .services
                .as_ref()
                .is_none_or(|list| list.iter().any(|s| service(s).is_ok_and(|v| v == *n)))
    }
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        !self.deny_addresses.iter().any(|p| p.contains(&ip))
    }
    pub fn permits_srv(&self, instance: &Name, port: u16, target: &Name) -> bool {
        port != 0
            && !self.deny_ports.contains(&port)
            && instance.instance()
            && !self.denies(instance)
            && self.permits_type(&instance.tail(1))
            && target.host()
            && !self.denies(target)
    }
    pub fn lookup(&self, name: &Name, kind: u16, live: &[Fact]) -> bool {
        if self.denies(name) {
            return false;
        }
        if name.host() && matches!(kind, 1 | 28 | 255) {
            if (kind == 1 && !self.endpoints.contains(&Family::V4) && !self.nat64)
                || (kind == 28 && !self.endpoints.contains(&Family::V6) && !self.nat46)
            {
                return false;
            }
            // A service-only path may query a host only once a single,
            // permitted SRV establishes that host as a dependency.
            return self.services.is_none()
                || live.iter().any(|fact| {
                    let Data::Srv { port, target, .. } = &fact.record.data else {
                        return false;
                    };
                    target == name
                        && self.permits_srv(&fact.record.name, *port, target)
                        && live
                            .iter()
                            .filter(|other| {
                                other.record.name == fact.record.name
                                    && matches!(other.record.data, Data::Srv { .. })
                            })
                            .take(2)
                            .count()
                            == 1
                });
        }
        if name.instance() {
            return matches!(kind, 33 | 16 | 255) && self.permits_type(&name.tail(1));
        }
        if !matches!(kind, 12 | 255) {
            return false;
        }
        if let Some(ip) = name.reverse() {
            return self.services.is_none()
                && self.allows_ip(ip)
                && self.endpoints.contains(&Family::of(ip));
        }
        if *name == Name::enumeration() {
            return !self.hosts_only && self.services.is_none();
        }
        self.permits_type(name) || (name.subtype() && self.permits_type(&name.tail(2)))
    }

    /// Render only facts from a single origin and attachment generation.
    pub fn render(&self, live: &[Fact], admitted: impl Fn(IpAddr) -> bool) -> Vec<Fact> {
        let mut hosts = BTreeMap::<&Name, Vec<&Fact>>::new();
        let mut srvs = BTreeMap::<&Name, Vec<&Fact>>::new();
        let mut txt = BTreeMap::<&Name, Vec<&Fact>>::new();
        let mut ptrs = BTreeMap::<&Name, Vec<&Fact>>::new();
        let mut out = vec![];
        for f in live {
            let name = &f.record.name;
            if self.denies(name) {
                continue;
            }
            match &f.record.data {
                Data::Ip(ip)
                    if name.host()
                        && admitted(*ip)
                        && self.allows_ip(*ip)
                        && self.endpoints.contains(&Family::of(*ip)) =>
                {
                    hosts.entry(name).or_default().push(f);
                    if self.services.is_none() {
                        out.push(f.clone());
                    }
                }
                Data::Srv { .. } => srvs.entry(name).or_default().push(f),
                Data::Txt(_) => txt.entry(name).or_default().push(f),
                Data::Ptr(target) => ptrs.entry(target).or_default().push(f),
                _ => {}
            }
        }
        if self.services.is_none() {
            for (name, ips) in &hosts {
                for f in ptrs.get(name).into_iter().flatten() {
                    if let Some(ip) = f.record.name.reverse()
                        && let Some(a) = ips.iter().find(|a| a.record.data == Data::Ip(ip))
                    {
                        out.push(Fact {
                            until: a.until.min(f.until),
                            ..(*f).clone()
                        });
                    }
                }
            }
        }
        for (name, values) in srvs {
            let [srv] = values.as_slice() else { continue };
            let Data::Srv { target, port, .. } = &srv.record.data else {
                continue;
            };
            if !self.permits_srv(name, *port, target) {
                continue;
            }
            let (Some(ips), Some(meta)) = (hosts.get(target), txt.get(name)) else {
                continue;
            };
            let end = srv
                .until
                .min(ips.iter().map(|x| x.until).max().unwrap())
                .min(meta.iter().map(|x| x.until).min().unwrap());
            for f in values.iter().chain(meta) {
                out.push(Fact {
                    until: end,
                    ..(*f).clone()
                });
            }
            if self.services.is_some() {
                for f in ips {
                    out.push(Fact {
                        until: end.min(f.until),
                        ..(*f).clone()
                    });
                }
            }
            let base = name.tail(1);
            for ptr in ptrs.get(name).into_iter().flatten() {
                let owner = &ptr.record.name;
                if *owner != base && !(owner.subtype() && owner.tail(2) == base) {
                    continue;
                }
                let until = end.min(ptr.until);
                out.push(Fact {
                    until,
                    ..(*ptr).clone()
                });
                if !self.denies(&Name::enumeration()) {
                    out.push(Fact {
                        record: Record {
                            name: Name::enumeration(),
                            data: Data::Ptr(base.clone()),
                        },
                        received: ptr.received,
                        until,
                    });
                }
            }
        }
        normalize(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LAB: &[u8] = include_bytes!("../../../examples/lab.json");
    fn printer() -> Vec<Fact> {
        let base = service("_ipp._tcp").unwrap();
        let owner = base.prepend(b"Studio.A").unwrap();
        let host = Name::parse("studio.local").unwrap();
        vec![
            (base.clone(), Data::Ptr(owner.clone())),
            (
                base.prepend(b"_sub").unwrap().prepend(b"_print").unwrap(),
                Data::Ptr(owner.clone()),
            ),
            (
                owner.clone(),
                Data::Srv {
                    priority: 2,
                    weight: 3,
                    port: 631,
                    target: host.clone(),
                },
            ),
            (owner, Data::Txt(vec![vec![255, 0, 1], vec![]])),
            (host, Data::Ip("192.0.2.127".parse().unwrap())),
        ]
        .into_iter()
        .map(|(name, data)| Fact {
            record: Record { name, data },
            received: 0,
            until: 120000,
        })
        .collect()
    }
    #[test]
    fn explicit_paths_and_subnet_boundaries() {
        let p = Policy::parse(LAB).unwrap();
        assert!(p.rule("office", "devices").is_none());
        let l = p.link("devices").unwrap();
        for last in [0, 127, 128, 255] {
            assert_eq!(
                l.allows(format!("192.0.2.{last}").parse().unwrap()),
                last == 127
            );
        }
        let sender = "fe80::1".parse().unwrap();
        assert!(l.sender(sender) && !l.allows(sender));
        let mut denied = l.clone();
        denied.exclude.push("fe80::/10".parse().unwrap());
        assert!(!denied.sender(sender));
    }
    #[test]
    fn service_only_dependencies_and_denials() {
        let p = Policy::parse(LAB).unwrap();
        let mut r = p.sharing[0].clone();
        r.services = Some(vec!["_ipp._tcp".into()]);
        let mut facts = printer();
        let host = facts[4].record.name.clone();
        assert!(!r.lookup(&host, 1, &facts[..2]));
        assert!(r.lookup(&host, 1, &facts[..3]));
        assert!(r.render(&facts[..3], |_| true).is_empty());
        assert_eq!(r.render(&facts, |_| true).len(), 6);
        assert_eq!(r.render(&facts[2..], |_| true).len(), 3);
        r.deny.push("_print._sub._ipp._tcp".into());
        assert_eq!(r.render(&facts, |_| true).len(), 5);
        r.deny.push("studio".into());
        assert!(r.render(&facts, |_| true).is_empty());
        r.deny.clear();
        let mut invalid = facts[2].clone();
        if let Data::Srv { port, .. } = &mut invalid.record.data {
            *port = 0;
        }
        facts.push(invalid);
        assert!(r.render(&facts, |_| true).is_empty());
        assert!(!r.lookup(&host, 1, &facts));
        r.services = None;
        r.hosts_only = true;
        assert_eq!(r.render(&facts, |_| true).len(), 1);
    }
    #[test]
    fn invalid_revision_is_not_a_partial_policy() {
        let text = std::str::from_utf8(LAB).unwrap();
        for change in [
            text.replace("\"revision\": 1", "\"revision\":1,\"revision\":2"),
            text.replace("\"to\":\"office\"", "\"to\":\"devices\""),
            text.replace("\"browse\"", "\"unknown\""),
            text.replace("198.51.100.0/24", "192.0.2.0/25"),
        ] {
            assert!(Policy::parse(change.as_bytes()).is_err());
        }
    }
    #[test]
    fn alternative_expiry_and_rrset_floor() {
        let mut facts = printer();
        facts[4].until = 4000;
        let mut second = facts[4].clone();
        second.record.data = Data::Ip("192.0.2.42".parse().unwrap());
        second.until = 6000;
        facts.push(second);
        let view = Policy::parse(LAB).unwrap().sharing[0].render(&facts, |_| true);
        assert_eq!(view.len(), 7);
        for f in view {
            assert_eq!(
                f.until,
                if f.record.data.kind() == 1 {
                    4000
                } else {
                    6000
                }
            );
        }
    }
}

#[cfg(test)]
mod fuzz {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn mutated_configuration_is_checked(index in any::<usize>(), data in prop::collection::vec(any::<u8>(),0..64)) {
            let mut bytes = include_bytes!("../../../examples/lab.json").to_vec();
            let offset = index % bytes.len();
            bytes.splice(offset..offset+1,data);
            if let Ok(p) = Policy::parse(&bytes) {
                prop_assert!(p.revision > 0);
                prop_assert!(p.links.len() <= 64);
                for path in &p.sharing {
                    prop_assert!(path.from != path.to);
                    prop_assert!(p.rule(&path.from,&path.to).is_some());
                }
            }
        }
    }
}
