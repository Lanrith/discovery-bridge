pub mod linux;
pub mod scheduler;
use anyhow::{Context, Result, bail, ensure};
use discovery_core::{Data, Fact, Input, Name, Record};
use discovery_policy::Link;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Question {
    pub name: Name,
    pub kind: u16,
    pub qu: bool,
}
impl Question {
    pub fn new(name: Name, kind: u16) -> Self {
        Self {
            name,
            kind,
            qu: false,
        }
    }
    pub fn matches(&self, r: &Record) -> bool {
        self.name == r.name && (self.kind == 255 || self.kind == r.data.kind())
    }
    pub fn wire(&self) -> Vec<u8> {
        let mut w = self.name.wire();
        w.extend(self.kind.to_be_bytes());
        w.extend(if self.qu { 0x8001u16 } else { 1 }.to_be_bytes());
        w
    }
    pub fn query(&self) -> Vec<u8> {
        let mut w = header(0, 0, [1, 0, 0, 0]);
        w.extend(self.wire());
        w
    }
}
pub fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    [id, flags]
        .into_iter()
        .chain(counts)
        .flat_map(u16::to_be_bytes)
        .collect()
}
pub fn rr(r: &Record, ttl: u32, flush: bool) -> Vec<u8> {
    let mut w = r.name.wire();
    w.extend(r.data.kind().to_be_bytes());
    w.extend(
        if flush && r.data.kind() != 12 {
            0x8001u16
        } else {
            1
        }
        .to_be_bytes(),
    );
    w.extend(ttl.to_be_bytes());
    let data = r.data.wire();
    w.extend((data.len() as u16).to_be_bytes());
    w.extend(data);
    w
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let s = self
            .buf
            .get(self.pos..self.pos + len)
            .context("truncated field")?;
        self.pos += len;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn name(&mut self) -> Result<Name> {
        let mut labels = vec![];
        let mut next = None;
        let mut bound = self.pos;
        let mut length = 1;
        for _ in 0..=255 {
            let n = self.take(1)?[0];
            if n == 0 {
                if let Some(p) = next {
                    self.pos = p
                }
                return Name::try_from(labels);
            }
            if n & 192 == 192 {
                let p = usize::from(n & 63) * 256 + usize::from(self.take(1)?[0]);
                ensure!(p >= 12 && p < bound, "compression cycle");
                next.get_or_insert(self.pos);
                bound = p;
                self.pos = p;
            } else {
                length += 1 + usize::from(n);
                ensure!(n <= 63 && length <= 255, "label bounds");
                labels.push(self.take(n.into())?.to_vec());
            }
        }
        bail!("compression depth")
    }
}
#[derive(Default, Debug)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Input>,
    pub authority: Vec<Input>,
    pub additional: Vec<Input>,
    pub edns: Option<usize>,
}
pub fn parse(buf: &[u8]) -> Result<Message> {
    ensure!(buf.len() <= 65535, "oversize DNS");
    let mut c = Cursor { buf, pos: 0 };
    let mut m = Message {
        id: c.u16()?,
        flags: c.u16()?,
        ..Default::default()
    };
    let counts = [c.u16()?, c.u16()?, c.u16()?, c.u16()?];
    ensure!(
        counts[0] <= 64 && counts.iter().map(|x| usize::from(*x)).sum::<usize>() <= 4096,
        "message counts"
    );
    for _ in 0..counts[0] {
        let name = c.name()?;
        let kind = c.u16()?;
        let class = c.u16()?;
        ensure!(class & 0x7fff == 1, "question class");
        m.questions.push(Question {
            name,
            kind,
            qu: class > 32767,
        });
    }
    for (section, count) in counts.into_iter().enumerate().skip(1) {
        for _ in 0..count {
            let name = c.name()?;
            let kind = c.u16()?;
            let class = c.u16()?;
            let ttl = u32::from_be_bytes(c.take(4)?.try_into()?);
            let len = usize::from(c.u16()?);
            let end = c.pos + len;
            ensure!(end <= buf.len(), "truncated record");
            if kind == 41 {
                ensure!(
                    section == 3 && m.edns.is_none() && name.labels().is_empty() && ttl >> 16 == 0,
                    "invalid OPT"
                );
                m.edns = Some(usize::from(class).clamp(512, 1232));
                while c.pos < end {
                    c.u16()?;
                    let n = c.u16()?;
                    c.take(n.into())?;
                }
                ensure!(c.pos == end, "bad OPT length");
                continue;
            }
            ensure!(class & 0x7fff == 1, "record class");
            let data = match kind {
                1 => Data::Ip(Ipv4Addr::from(<[u8; 4]>::try_from(c.take(len)?)?).into()),
                28 => Data::Ip(Ipv6Addr::from(<[u8; 16]>::try_from(c.take(len)?)?).into()),
                12 => Data::Ptr(c.name()?),
                33 => Data::Srv {
                    priority: c.u16()?,
                    weight: c.u16()?,
                    port: c.u16()?,
                    target: c.name()?,
                },
                16 => {
                    let mut items = vec![];
                    while c.pos < end {
                        let n = c.take(1)?[0];
                        items.push(c.take(n.into())?.to_vec());
                    }
                    if items.is_empty() {
                        items.push(vec![]);
                    }
                    Data::Txt(items)
                }
                _ => {
                    c.take(len)?;
                    continue;
                }
            };
            ensure!(c.pos == end, "record length");
            let i = Input {
                record: Record { name, data },
                ttl,
                flush: class > 32767,
            };
            match section {
                1 => m.answers.push(i),
                2 => m.authority.push(i),
                _ => m.additional.push(i),
            }
        }
    }
    ensure!(c.pos == buf.len(), "trailing data");
    Ok(m)
}

pub struct Datagram {
    pub sender: SocketAddr,
    pub destination: IpAddr,
    pub index: u32,
    pub generation: u64,
    pub hop: i32,
    pub received: u64,
    pub bytes: Vec<u8>,
}
impl Datagram {
    pub fn validate(
        &self,
        link: &Link,
        index: u32,
        generation: u64,
        local: &[IpAddr],
        qu: Option<(&Question, u64)>,
    ) -> Result<Message> {
        ensure!(
            self.index == index
                && index != 0
                && self.generation == generation
                && self.hop == 255
                && self.sender.is_ipv4() == self.destination.is_ipv4(),
            "wrong attachment"
        );
        ensure!(
            self.bytes.len() + if self.sender.is_ipv4() { 28 } else { 48 } <= 9000,
            "datagram size"
        );
        ensure!(
            link.sender(self.sender.ip()) && !local.contains(&self.sender.ip()),
            "sender"
        );
        let multicast = self.destination == linux::group(self.sender.is_ipv4());
        ensure!(
            multicast || local.contains(&self.destination),
            "destination"
        );
        let mut msg = parse(&self.bytes)?;
        if msg.flags & 0x8000 != 0 {
            ensure!(
                self.sender.port() == 5353 && msg.flags == 0x8400,
                "invalid response"
            );
            if !multicast {
                ensure!(
                    qu.is_some_and(|(q, t)| q.qu
                        && self.received.checked_sub(t).is_some_and(|d| d <= 2000)
                        && msg.answers.iter().any(|a| q.matches(&a.record))),
                    "unsolicited unicast"
                );
            }
            msg.answers.append(&mut msg.additional);
            msg.answers.retain(|i| match &i.record.data {
                Data::Ip(ip) => i.record.name.host() && link.allows(*ip),
                Data::Ptr(t) => {
                    (i.record.name == Name::enumeration() && t.base())
                        || (t.instance()
                            && (i.record.name == t.tail(1)
                                || (i.record.name.subtype() && i.record.name.tail(2) == t.tail(1))))
                        || (i.record.name.reverse().is_some_and(|ip| link.allows(ip)) && t.host())
                }
                _ => i.record.name.instance(),
            });
        } else {
            ensure!(msg.flags & !0x0200 == 0, "query flags");
            if !multicast {
                for q in &mut msg.questions {
                    q.qu = true;
                }
            }
        }
        Ok(msg)
    }
}

/// History belongs to one attachment generation and transport only.
#[derive(Default)]
pub struct History(BTreeMap<Record, u64>);
impl History {
    pub fn sent(&mut self, records: &[Record], now: u64) {
        self.0.retain(|_, t| now.saturating_sub(*t) < 2000);
        for r in records {
            if self.0.len() < 4096 {
                self.0.insert(r.clone(), now);
            }
        }
    }
    pub fn select(&self, m: &Message, facts: &[Fact], now: u64, legacy: bool) -> [Vec<Record>; 2] {
        let mut result = [vec![], vec![]];
        for f in facts {
            let Some(ttl) = f.ttl(now, 5) else { continue };
            let r = &f.record;
            let mut matching = m.questions.iter().filter(|q| q.matches(r)).peekable();
            if matching.peek().is_none() {
                continue;
            }
            let qu = matching.all(|q| q.qu);
            let age = self.0.get(r).map_or(u64::MAX, |t| now.saturating_sub(*t));
            let unicast = legacy || (qu && (!m.authority.is_empty() || age < ttl as u64 * 250));
            if !unicast
                && (age < 1000
                    || m.answers
                        .iter()
                        .any(|a| a.record == *r && a.ttl >= ttl.div_ceil(2)))
            {
                continue;
            }
            result[usize::from(unicast)].push(r.clone());
        }
        result
    }
}
pub fn packets(
    records: &[Record],
    facts: &[Fact],
    now: u64,
    legacy: Option<&Message>,
    unique: bool,
    goodbye: bool,
    mtu: usize,
) -> Vec<(Vec<u8>, Vec<Record>)> {
    let mut prefix = header(
        legacy.map_or(0, |m| m.id),
        0x8400,
        [legacy.map_or(0, |m| m.questions.len() as u16), 0, 0, 0],
    );
    if let Some(m) = legacy {
        for q in &m.questions {
            prefix.extend(q.wire());
        }
    }
    let mut out = vec![];
    let mut data = prefix.clone();
    let mut keys = vec![];
    for r in records {
        let ttl = if goodbye {
            0
        } else {
            let Some(t) = facts
                .iter()
                .find(|f| f.record == *r)
                .and_then(|f| f.ttl(now, 5))
            else {
                continue;
            };
            t
        };
        let bytes = rr(r, ttl, unique && legacy.is_none());
        if bytes.len() + prefix.len() > 8952 {
            continue;
        }
        if !keys.is_empty() && data.len() + bytes.len() > mtu.saturating_sub(48) {
            out.push((data, keys));
            data = prefix.clone();
            keys = vec![];
        }
        data.extend(bytes);
        keys.push(r.clone());
        data[6..8].copy_from_slice(&(keys.len() as u16).to_be_bytes());
    }
    if !keys.is_empty() {
        out.push((data, keys))
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn arbitrary_packet_is_bounded(v in prop::collection::vec(any::<u8>(), 0..=9001)) {
            let _ = parse(&v);
        }
    }
    #[test]
    fn compression_loop() {
        let mut buf = header(0, 0, [1, 0, 0, 0]);
        buf.extend([192, 12, 0, 1, 0, 1]);
        assert!(parse(&buf).is_err());
    }
    #[test]
    fn known_answer_threshold() {
        let record = Record {
            name: Name::parse("x.local").unwrap(),
            data: Data::Ip("192.0.2.42".parse().unwrap()),
        };
        let facts = [Fact {
            record: record.clone(),
            received: 0,
            until: 4000,
        }];
        let mut history = History::default();
        for ttl in 1..=3 {
            let msg = Message {
                questions: vec![Question::new(record.name.clone(), 1)],
                answers: vec![Input {
                    record: record.clone(),
                    ttl,
                    flush: false,
                }],
                ..Default::default()
            };
            assert_eq!(
                history.select(&msg, &facts, 0, false)[0].len(),
                usize::from(ttl == 1)
            );
        }
        history.sent(&[record], 0);
    }
}
