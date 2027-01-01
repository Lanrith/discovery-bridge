use anyhow::{Result, ensure};
use discovery_core::{Data, Fact};
use discovery_policy::{Family, Rule, endpoint};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub instance: String,
    pub interface: String,
    pub generation: u64,
    pub pool: IpNet,
    pub inputs: Vec<IpNet>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub instance: String,
    pub interface: String,
    pub generation: u64,
    pub pool: IpNet,
    pub routes: Vec<IpNet>,
    pub mappings: Vec<(Ipv6Addr, Ipv4Addr)>,
    pub reserved: Vec<Ipv4Addr>,
    pub observed: u64,
}
pub struct Ready {
    inputs: Vec<IpNet>,
    prefix: Option<Ipv6Net>,
    map: BTreeMap<Ipv6Addr, Ipv4Addr>,
    until: u64,
}
fn valid_alias(net: Ipv4Net, ip: Ipv4Addr) -> bool {
    endpoint(&[net.into()], ip.into())
}
impl Profile {
    pub fn verify(&self, s: Sample, now: u64) -> Result<Ready> {
        ensure!(
            !self.instance.is_empty()
                && self.instance == s.instance
                && !self.interface.is_empty()
                && self.interface == s.interface
                && self.generation > 0
                && self.generation == s.generation
                && self.pool == s.pool,
            "translator identity"
        );
        ensure!(
            now.checked_sub(s.observed).is_some_and(|age| age < 10000)
                && s.pool.prefix_len() > 0
                && s.routes
                    .iter()
                    .any(|r| r.prefix_len() > 0 && r.contains(&s.pool)),
            "sample or route"
        );
        ensure!(
            !self.inputs.is_empty()
                && self
                    .inputs
                    .iter()
                    .all(|p| p.prefix_len() > 0 && p.addr().is_ipv4() != s.pool.addr().is_ipv4()),
            "input pool"
        );
        let mut used: BTreeSet<_> = s.reserved.into_iter().collect();
        let mut map = BTreeMap::new();
        let prefix = match s.pool {
            IpNet::V6(net) => {
                ensure!(
                    net.prefix_len() == 96
                        && net.network() == net.addr()
                        && net != "64:ff9b::/96".parse::<Ipv6Net>()?,
                    "network-specific /96 required"
                );
                Some(net)
            }
            IpNet::V4(net) => {
                for (v6, v4) in s.mappings {
                    ensure!(
                        valid_alias(net, v4)
                            && endpoint(&self.inputs, v6.into())
                            && used.insert(v4)
                            && map.insert(v6, v4).is_none(),
                        "ambiguous mapping"
                    );
                }
                None
            }
        };
        Ok(Ready {
            inputs: self.inputs.clone(),
            prefix,
            map,
            until: s.observed.saturating_add(10000),
        })
    }
}
impl Ready {
    pub fn derive(&self, rule: &Rule, native: &[Fact], now: u64) -> Vec<Fact> {
        if now >= self.until {
            return vec![];
        }
        let mut derived = vec![];
        for f in native {
            let Data::Ip(ip) = f.record.data else {
                continue;
            };
            if f.until <= now
                || !endpoint(&self.inputs, ip)
                || !rule.allows_ip(ip)
                || rule.denies(&f.record.name)
            {
                continue;
            }
            let address = match (self.prefix, ip) {
                (Some(net), IpAddr::V4(v)) if rule.nat64 => IpAddr::V6(Ipv6Addr::from(
                    u128::from(net.network()) | u32::from(v) as u128,
                )),
                (None, IpAddr::V6(v)) if rule.nat46 => {
                    let Some(mapped) = self.map.get(&v) else {
                        continue;
                    };
                    IpAddr::V4(*mapped)
                }
                _ => continue,
            };
            let has_native = native.iter().any(|candidate| {
                candidate.until > now
                    && candidate.record.name == f.record.name
                    && matches!(candidate.record.data, Data::Ip(v)
                        if v.is_ipv4() == address.is_ipv4() && rule.allows_ip(v))
            });
            if !rule.endpoints.contains(&Family::of(address))
                || !rule.allows_ip(address)
                || has_native
            {
                continue;
            }
            let mut v = f.clone();
            v.record.data = Data::Ip(address);
            v.until = v.until.min(self.until);
            derived.push(v);
        }
        derived
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use discovery_core::{Name, Record};
    #[test]
    fn specific_route_and_independent_deadline() {
        let pool = "2001:db8:64::/96".parse().unwrap();
        let p = Profile {
            instance: "nat64".into(),
            interface: "tun0".into(),
            generation: 1,
            pool,
            inputs: vec!["192.0.2.0/24".parse().unwrap()],
        };
        let mut sample = Sample {
            instance: p.instance.clone(),
            interface: p.interface.clone(),
            generation: 1,
            pool,
            routes: vec!["::/0".parse().unwrap()],
            mappings: vec![],
            reserved: vec![],
            observed: 1000,
        };
        assert!(p.verify(sample.clone(), 2000).is_err());
        sample.routes.push(pool);
        let ready = p.verify(sample, 2000).unwrap();
        let config =
            discovery_policy::Policy::parse(include_bytes!("../../../examples/lab.json")).unwrap();
        let mut rule = config.sharing[0].clone();
        rule.nat64 = true;
        let mut facts = vec![Fact {
            record: Record {
                name: Name::parse("a.local").unwrap(),
                data: Data::Ip("192.0.2.42".parse().unwrap()),
            },
            received: 0,
            until: 60000,
        }];
        let output = ready.derive(&rule, &facts, 3000);
        assert_eq!(
            output[0].record.data,
            Data::Ip("2001:db8:64::c000:22a".parse().unwrap())
        );
        assert_eq!(output[0].until, 11000);
        assert!(ready.derive(&rule, &facts, 11000).is_empty());
        let mut native = facts[0].clone();
        native.record.data = Data::Ip("2001:db8:1::1".parse().unwrap());
        facts.push(native);
        assert!(ready.derive(&rule, &facts, 3000).is_empty());
    }
}
