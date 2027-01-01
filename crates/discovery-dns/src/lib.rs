//! Authoritative private DNS. Sockets deliver requests to the sole owner of discovery state.
use anyhow::{Result, ensure};
use discovery_core::{Data, Fact, Name, Record};
use discovery_mdns::{Message, Question, header, parse, rr};
use discovery_policy::{Policy, Resolver};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::{Instant, timeout},
};

pub struct Request {
    pub view: String,
    pub client: IpAddr,
    pub msg: Message,
    pub packet: Vec<u8>,
    pub tcp: bool,
    pub started: Instant,
    pub response: oneshot::Sender<Vec<u8>>,
}
pub struct Lookup {
    pub source: String,
    pub zone: Name,
    pub forward: Name,
    pub ns: Name,
    pub question: Question,
    pub apex: bool,
}
pub fn route(p: &Policy, r: &Request) -> Option<Lookup> {
    let resolver = p
        .dns
        .iter()
        .find(|d| d.id == r.view && d.clients.iter().any(|n| n.contains(&r.client)))?;
    if r.msg.questions.len() != 1 || r.msg.flags & !0x0130 != 0 {
        return None;
    }
    let query = &r.msg.questions[0];
    if query.qu || matches!(query.kind, 251 | 252) {
        return None;
    }
    for l in &p.links {
        if p.rule(&l.id, &r.view).is_none() {
            continue;
        }
        let forward = Name::parse(l.zone.as_ref()?).ok()?;
        for z in l.zone.iter().chain(&l.reverse) {
            let zone = Name::parse(z).ok()?;
            if !query.name.below(&zone) {
                continue;
            }
            let name = if zone == forward {
                query.name.replace(&zone, &Name::local()).ok()?
            } else {
                query.name.clone()
            };
            return Some(Lookup {
                source: l.id.clone(),
                zone,
                forward,
                ns: Name::parse(&resolver.ns).ok()?,
                question: Question::new(
                    name,
                    if matches!(query.kind, 47 | 50) {
                        255
                    } else {
                        query.kind
                    },
                ),
                apex: query.name == Name::parse(z).ok()?,
            });
        }
    }
    None
}
fn soa(l: &Lookup) -> Vec<u8> {
    let mut data = l.ns.wire();
    data.extend(
        l.ns.tail(1)
            .prepend(b"hostmaster")
            .unwrap_or_else(|_| l.ns.clone())
            .wire(),
    );
    for n in [0u32, 60, 30, 600, 10] {
        data.extend(n.to_be_bytes());
    }
    raw(&l.zone, 6, 10, &data)
}
fn raw(n: &Name, kind: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut w = n.wire();
    w.extend(kind.to_be_bytes());
    w.extend([0, 1]);
    w.extend(ttl.to_be_bytes());
    w.extend((data.len() as u16).to_be_bytes());
    w.extend(data);
    w
}
fn format_response(
    m: &Message,
    tcp: bool,
    rcode: u16,
    answers: &[Vec<u8>],
    authority: Option<Vec<u8>>,
) -> Vec<u8> {
    let flags = 0x8000 | (m.flags & 0x0100) | if rcode == 0 { 0x400 } else { 0 } | rcode;
    let mut data = header(m.id, flags, [m.questions.len().min(1) as u16, 0, 0, 0]);
    if let Some(q) = m.questions.first() {
        data.extend(q.wire());
    }
    let max = if tcp { 65535 } else { m.edns.unwrap_or(512) };
    let length =
        answers.iter().map(Vec::len).sum::<usize>() + authority.as_ref().map_or(0, Vec::len);
    if data.len() + length + if m.edns.is_some() { 11 } else { 0 } > max {
        data[2] |= 2;
    } else {
        data[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for a in answers {
            data.extend(a);
        }
        if let Some(a) = authority {
            data[9] = 1;
            data.extend(a);
        }
    }
    if m.edns.is_some() {
        data[11] = 1;
        data.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    data
}
pub fn error(r: &Request, code: u16) -> Vec<u8> {
    format_response(&r.msg, r.tcp, code, &[], None)
}
pub fn answer(r: &Request, l: &Lookup, facts: &[Fact], now: u64) -> Vec<u8> {
    let query = &r.msg.questions[0];
    let mut answers = vec![];
    if l.apex {
        if matches!(query.kind, 6 | 255) {
            answers.push(soa(l))
        }
        if matches!(query.kind, 2 | 255) {
            answers.push(raw(&l.zone, 2, 10, &l.ns.wire()))
        }
    }
    let mut types = [0; 8];
    let mut ttl = 10;
    for f in facts.iter().filter(|f| l.question.matches(&f.record)) {
        let Some(t) = f.ttl(now, 10) else { continue };
        let rewrite = |n: &Name| n.replace(&Name::local(), &l.forward);
        let data = match &f.record.data {
            Data::Ptr(n) => {
                let Ok(target) = rewrite(n) else { continue };
                Data::Ptr(target)
            }
            Data::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let Ok(target) = rewrite(target) else {
                    continue;
                };
                Data::Srv {
                    priority: *priority,
                    weight: *weight,
                    port: *port,
                    target,
                }
            }
            d => d.clone(),
        };
        if matches!(query.kind, 47 | 50) {
            let k = data.kind() as usize;
            types[k / 8] |= 0x80 >> (k % 8);
            ttl = ttl.min(t);
        } else {
            answers.push(rr(
                &Record {
                    name: query.name.clone(),
                    data,
                },
                t,
                false,
            ));
        }
    }
    if let Some(last) = types.iter().rposition(|&i| i != 0) {
        let mut data = query.name.wire();
        data.extend([0, last as u8 + 1]);
        data.extend(&types[..=last]);
        answers.push(raw(&query.name, 47, ttl, &data));
    }
    format_response(
        &r.msg,
        r.tcp,
        0,
        &answers,
        answers.is_empty().then(|| soa(l)),
    )
}

#[derive(Clone)]
pub struct Service {
    budget: Duration,
    queue: mpsc::Sender<Request>,
    connections: Arc<Semaphore>,
    requests: Arc<Semaphore>,
}
impl Service {
    pub fn new() -> (Self, mpsc::Receiver<Request>) {
        let (queue, rx) = mpsc::channel(64);
        (
            Self {
                budget: Duration::from_millis(6250),
                queue,
                connections: Arc::new(Semaphore::new(64)),
                requests: Arc::new(Semaphore::new(64)),
            },
            rx,
        )
    }
    pub fn sender(&self) -> mpsc::Sender<Request> {
        self.queue.clone()
    }
    pub fn adapter_service(mut self) -> Self {
        self.budget = Duration::from_secs(32);
        self
    }
    async fn resolve(&self, view: String, client: IpAddr, packet: Vec<u8>, tcp: bool) -> Vec<u8> {
        let started = Instant::now();
        let Ok(msg) = parse(&packet) else {
            return header(packet_id(&packet), 0x8001, [0; 4]);
        };
        let fail = format_response(&msg, tcp, 2, &[], None);
        let Ok(_permit) = self.requests.try_acquire() else {
            return fail;
        };
        let (response, rx) = oneshot::channel();
        if self
            .queue
            .try_send(Request {
                view,
                client,
                msg,
                packet,
                tcp,
                started,
                response,
            })
            .is_err()
        {
            return fail;
        }
        timeout(self.budget, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(fail)
    }
    pub async fn listen(self, resolver: Resolver) -> Result<()> {
        let mut bindings = JoinSet::new();
        for addr in std::iter::once(resolver.listen).chain(resolver.also_listen.iter().copied()) {
            let mut binding = resolver.clone();
            binding.listen = addr;
            bindings.spawn(self.clone().serve_binding(binding));
        }
        bindings.join_next().await.expect("primary listener")?
    }
    async fn serve_binding(self, resolver: Resolver) -> Result<()> {
        let udp = Arc::new(UdpSocket::bind(resolver.listen).await?);
        let tcp = TcpListener::bind(resolver.listen).await?;
        let mut buf = [0; 65535];
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                data = udp.recv_from(&mut buf) => {
                    let (n, peer) = data?;
                    if n < 12 || buf[2] & 128 != 0 {
                        continue;
                    }
                    if tasks.len() >= 128 {
                        let fail = header(packet_id(&buf), 0x8002, [0; 4]);
                        let _ = udp.try_send_to(&fail, peer);
                        continue;
                    }

                    let socket = udp.clone();
                    let service = self.clone();
                    let view = resolver.id.clone();
                    let packet = buf[..n].to_vec();
                    tasks.spawn(async move {
                        let reply = service.resolve(view, peer.ip(), packet, false).await;
                        let _ = socket.try_send_to(&reply, peer);
                    });
                }
                result = tcp.accept() => {
                    let (stream, peer) = result?;
                    let Ok(permit) = self.connections.clone().try_acquire_owned() else {
                        continue;
                    };
                    let service = self.clone();
                    let view = resolver.id.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = service.connection(stream, view, peer.ip()).await;
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    }
    async fn connection(&self, stream: TcpStream, view: String, client: IpAddr) -> Result<()> {
        let (mut reader, mut writer) = stream.into_split();
        let mut pending = JoinSet::<Vec<u8>>::new();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1);
        // Frame reads may span multiple answer completions. Never cancel a half-read frame.
        let read = async move {
            loop {
                let n = reader.read_u16().await?;
                ensure!(n >= 12, "short DNS frame");
                let mut data = vec![0; n as usize];
                reader.read_exact(&mut data).await?;
                ensure!(data[2] & 128 == 0, "unexpected response");
                if tx.send(data).await.is_err() {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        };
        tokio::pin!(read);
        loop {
            let response = tokio::select! {
                biased;
                result = &mut read => return result,
                Some(result) = pending.join_next() => result?,
                Some(packet) = rx.recv() => {
                    if pending.len() >= 16 {
                        header(packet_id(&packet), 0x8002, [0; 4])
                    } else {
                        let service = self.clone();
                        let destination = view.clone();
                        pending.spawn(async move {
                            service.resolve(destination, client, packet, true).await
                        });
                        continue;
                    }
                }
                _ = tokio::time::sleep(self.budget + Duration::from_secs(5)) => return Ok(()),
            };
            timeout(Duration::from_secs(1), async {
                writer.write_u16(response.len() as u16).await?;
                writer.write_all(&response).await
            })
            .await??;
        }
    }
}
fn packet_id(buf: &[u8]) -> u16 {
    buf.get(..2).map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

#[derive(PartialEq, Debug)]
pub enum AdapterRoute {
    Ordinary,
    Discovery,
    AdmittedHost,
    Refuse,
}
pub fn adapter(q: &Question, managed: &[Name], discovery: &[Name]) -> AdapterRoute {
    if q.name.below(&Name::parse("cluster.local").unwrap())
        || managed.iter().any(|n| q.name.below(n))
    {
        return AdapterRoute::Ordinary;
    }
    if discovery.iter().any(|n| q.name.below(n)) {
        return AdapterRoute::Discovery;
    }
    if q.name.below(&Name::local()) {
        return if q.name.host() && matches!(q.kind, 1 | 28) {
            AdapterRoute::AdmittedHost
        } else {
            AdapterRoute::Refuse
        };
    }
    AdapterRoute::Ordinary
}

pub fn adapter_answer(r: &Request, facts: &[Fact], now: u64) -> Vec<u8> {
    let Some(q) = r.msg.questions.first() else {
        return error(r, 1);
    };
    let answers: Vec<_> = facts
        .iter()
        .filter(|f| q.matches(&f.record))
        .filter_map(|f| f.ttl(now, 5).map(|ttl| rr(&f.record, ttl, false)))
        .collect();
    format_response(&r.msg, r.tcp, 0, &answers, None)
}
/// Stop waiting on the upstream when the local client has disconnected.
/// Measure the forwarding budget from receipt, including time spent queued.
pub async fn forward(mut r: Request, upstream: std::net::SocketAddr, budget: Duration) {
    let deadline = r.started + budget;
    let query = forward_packet(&r.packet, r.tcp, upstream);
    let result = tokio::select! {
        _ = r.response.closed() => return,
        reply = tokio::time::timeout_at(deadline, query) => reply,
    };
    let data = result
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| error(&r, 2));
    let _ = r.response.send(data);
}

async fn forward_packet(
    packet: &[u8],
    tcp: bool,
    upstream: std::net::SocketAddr,
) -> Result<Vec<u8>> {
    let mut reply;
    if tcp {
        let mut stream = TcpStream::connect(upstream).await?;
        stream.write_u16(packet.len().try_into()?).await?;
        stream.write_all(packet).await?;
        reply = vec![0; stream.read_u16().await? as usize];
        stream.read_exact(&mut reply).await?;
    } else {
        let s = UdpSocket::bind(if upstream.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        s.connect(upstream).await?;
        s.send(packet).await?;
        reply = vec![0; 65535];
        let n = s.recv(&mut reply).await?;
        reply.truncate(n);
    }
    ensure!(
        reply.len() >= 12 && packet_id(&reply) == packet_id(packet) && reply[2] & 128 != 0,
        "invalid upstream reply"
    );
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn application_routes_managed_suffixes_first() {
        for (name, expected) in [
            ("a.svc.cluster.local", AdapterRoute::Ordinary),
            ("a.local", AdapterRoute::AdmittedHost),
            ("a.foreign.local", AdapterRoute::Refuse),
            ("a.devices.test", AdapterRoute::Discovery),
            ("example.com", AdapterRoute::Ordinary),
        ] {
            assert_eq!(
                adapter(
                    &Question::new(Name::parse(name).unwrap(), 1),
                    &[],
                    &[Name::parse("devices.test").unwrap()]
                ),
                expected
            )
        }
    }
    #[test]
    fn edns_truncation_and_tcp_retry() {
        let mut msg = parse(&Question::new(Name::parse("a.test").unwrap(), 16).query()).unwrap();
        let large = vec![vec![0; 800]];
        assert_eq!(format_response(&msg, false, 0, &large, None)[2] & 2, 2);
        msg.edns = Some(1232);
        assert_eq!(format_response(&msg, false, 0, &large, None)[2] & 2, 0);
        let larger = vec![vec![0; 1300]];
        assert_eq!(format_response(&msg, false, 0, &larger, None)[2] & 2, 2);
        assert_eq!(format_response(&msg, true, 0, &larger, None)[2] & 2, 0);
    }
}
