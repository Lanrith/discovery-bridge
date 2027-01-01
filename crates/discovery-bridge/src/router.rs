use anyhow::{Context, Result, ensure};
use discovery_avahi::Backend;
use discovery_core::{Data, Fact, Graph, MAX_RECORDS, Name, Record};
use discovery_dns::{self as dns, Request};
use discovery_mdns::{History, Message, Question, linux, packets, scheduler::Scheduler};
use discovery_policy::{Family, Link, Policy, service};
use discovery_registration::Registrations;
use discovery_state::Revision;
use discovery_state::{Names, Store};
use discovery_translation::{Profile, Ready, Sample};
use discovery_transport::{Job, Listener, Operation, Reply, View, wall};
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_nametoindex},
};
use serde::Deserialize;
use std::path::PathBuf;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime},
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{self, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Translator {
    profile: Profile,
    sample: PathBuf,
}
fn peers(p: &Policy) -> Result<Vec<Listener>> {
    let Some(path) = &p.peers else {
        ensure!(
            p.producers.is_empty() && p.workloads.is_empty(),
            "remote credentials required"
        );
        return Ok(vec![]);
    };
    let list: Vec<Listener> = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut certificates = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    for peer in &list {
        let granted = if peer.writer {
            p.producers.iter().any(|v| v.id == peer.scope)
                && p.sharing.iter().any(|r| r.from == peer.scope)
        } else {
            p.workloads.contains(&peer.scope) && p.sharing.iter().any(|r| r.to == peer.scope)
        };
        ensure!(
            granted
                && certificates.insert(peer.fingerprint.to_lowercase())
                && bindings.insert(peer.listen)
                && scopes.insert(peer.scope.clone()),
            "ambiguous or denied peer"
        );
        peer.acceptor()?;
    }
    ensure!(
        scopes.len() == p.workloads.len() + p.producers.len(),
        "missing peer"
    );
    Ok(list)
}
fn translators(p: &Policy) -> Result<Vec<Translator>> {
    let list: Vec<Translator> = match &p.translators {
        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
        None => vec![],
    };
    let mut families = BTreeSet::new();
    for t in &list {
        let pool = t.profile.pool;
        ensure!(
            families.insert(pool.addr().is_ipv4())
                && !p
                    .links
                    .iter()
                    .flat_map(|l| &l.prefixes)
                    .chain(p.producers.iter().flat_map(|p| &p.prefixes))
                    .any(|n| n.contains(&pool) || pool.contains(n)),
            "overlapping translator pool"
        );
    }
    for r in &p.sharing {
        ensure!(
            (!r.nat64 || families.contains(&false)) && (!r.nat46 || families.contains(&true)),
            "missing translator profile"
        );
    }
    Ok(list)
}
pub fn supported(p: &Policy) -> Result<()> {
    peers(p)?;
    translators(p)?;
    Ok(())
}
fn sample(t: &Translator, now: u64) -> Result<Ready> {
    let mut s: Sample = serde_json::from_slice(&std::fs::read(&t.sample)?)?;
    let age = wall()?.checked_sub(s.observed).context("future sample")?;
    s.observed = now.checked_sub(age).context("pre-start sample")?;
    t.profile.verify(s, now)
}

#[derive(Default)]
struct Inventory {
    local: Vec<IpAddr>,
    attachments: BTreeMap<String, (u32, Vec<IpAddr>)>,
}
fn inventory(p: &Policy) -> Result<Inventory> {
    let mut result = Inventory::default();
    for a in getifaddrs()? {
        let Some(addr) = a.address else { continue };
        let Some(ip) = addr
            .as_sockaddr_in()
            .map(|v| IpAddr::V4(v.ip()))
            .or_else(|| addr.as_sockaddr_in6().map(|v| IpAddr::V6(v.ip())))
        else {
            continue;
        };
        result.local.push(ip);
        if !a
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_MULTICAST)
        {
            continue;
        }
        if let Some(l) = p
            .links
            .iter()
            .find(|l| l.interface == a.interface_name && l.sender(ip))
        {
            result
                .attachments
                .entry(l.id.clone())
                .or_insert((if_nametoindex(l.interface.as_str())?, vec![]))
                .1
                .push(ip);
        }
    }
    for (_, ips) in result.attachments.values_mut() {
        ips.sort();
        ips.dedup_by_key(|ip| Family::of(*ip));
    }
    Ok(result)
}
struct Pending {
    message: Message,
    peer: SocketAddr,
    due: u64,
    continuations: u8,
}
struct Socket {
    socket: UdpSocket,
    group: SocketAddr,
    history: History,
    pending: Vec<Pending>,
    announced: BTreeMap<Record, (u8, u64)>,
}
impl Socket {
    fn queue(&mut self, peer: SocketAddr, mut message: Message, now: u64) {
        let continued = message.flags & 0x0200 != 0;
        if let Some(i) = self
            .pending
            .iter()
            .position(|p| p.peer == peer && p.continuations > 0)
        {
            let p = &mut self.pending[i];
            if p.continuations >= 8 || message.answers.len() + p.message.answers.len() > 256 {
                self.pending.remove(i);
                return;
            }
            p.message.answers.append(&mut message.answers);
            p.continuations += 1;
            p.due = now + 450;
        } else if self.pending.len() < 64 && !message.questions.is_empty() {
            let delay = if continued {
                450
            } else if peer.port() != 5353 {
                0
            } else {
                20 + now % 90
            };
            self.pending.push(Pending {
                peer,
                message,
                due: now + delay,
                continuations: continued as u8,
            });
        }
    }
    fn send(
        &mut self,
        keys: &[Record],
        view: &[Fact],
        now: u64,
        peer: SocketAddr,
        legacy: Option<&Message>,
        bye: bool,
    ) {
        for (data, sent) in packets(keys, view, now + 5, legacy, true, bye, 1280) {
            if self.socket.try_send_to(&data, peer).is_ok() && peer == self.group && !bye {
                self.history.sent(&sent, now);
                for r in sent {
                    let entry = self.announced.entry(r).or_insert((0, now));
                    if entry.0 < 2 && now >= entry.1 {
                        entry.0 += 1;
                        entry.1 = now + 1000;
                    }
                }
            }
        }
    }
    fn reconcile(&mut self, view: &[Fact], now: u64, local: &BTreeSet<Name>) {
        let current: BTreeSet<_> = view
            .iter()
            .filter(|f| f.until > now)
            .map(|f| f.record.clone())
            .collect();
        let mut removed: Vec<_> = self
            .announced
            .keys()
            .filter(|r| !current.contains(*r) && !local.contains(&r.name))
            .cloned()
            .collect();
        removed.sort_by_key(|r| match r.data {
            Data::Ptr(_) => 0,
            Data::Ip(_) => 2,
            _ => 1,
        });
        self.send(&removed, &[], now, self.group, None, true);
        self.announced.retain(|r, _| current.contains(r));
        let mut due: Vec<_> = current
            .into_iter()
            .filter(|r| {
                self.announced
                    .get(r)
                    .is_none_or(|(n, t)| *n < 2 && now >= *t)
            })
            .collect();
        due.sort_by_key(|r| match r.data {
            Data::Ip(_) => 0,
            Data::Ptr(_) => 2,
            _ => 1,
        });
        self.send(&due, view, now, self.group, None, false);
        for p in std::mem::take(&mut self.pending) {
            if p.due > now {
                self.pending.push(p);
                continue;
            }
            let legacy = p.peer.port() != 5353;
            let [multi, uni] = self.history.select(&p.message, view, now + 5, legacy);
            self.send(&multi, view, now, self.group, None, false);
            self.send(&uni, view, now, p.peer, legacy.then_some(&p.message), false);
        }
    }
}
struct Attachment {
    index: u32,
    addresses: Vec<IpAddr>,
    generation: u64,
    sockets: Vec<Socket>,
    graph: Graph,
    scheduler: Scheduler,
    backend: Backend,
    owner: Option<crate::local::Owner>,
    names: Names,
    conflicts: BTreeMap<Name, u64>,
}
fn interests(p: &Policy, l: &Link) -> Vec<Question> {
    let mut watches = BTreeSet::new();
    for rule in p.sharing.iter().filter(|r| r.from == l.id && !r.hosts_only) {
        if rule.services.is_none() {
            watches.insert(Name::enumeration());
        }
        for s in &p.browse {
            if let Ok(n) = service(s)
                && rule.permits_type(&n)
            {
                watches.insert(n);
            }
        }
    }
    watches
        .into_iter()
        .map(|name| Question::new(name, 12))
        .collect()
}
impl Attachment {
    async fn open(
        p: &Policy,
        l: &Link,
        index: u32,
        addresses: Vec<IpAddr>,
        generation: u64,
        split: bool,
    ) -> Result<Self> {
        let mut sockets = vec![];
        let mut scheduler = Scheduler::default();
        let mut browser = Backend::connect().await?;
        for address in &addresses {
            let socket = linux::join(&l.interface, index, *address)?;
            let group = linux::destination(address.is_ipv4(), index);
            sockets.push(Socket {
                socket,
                group,
                history: History::default(),
                pending: vec![],
                announced: BTreeMap::new(),
            });
            for q in interests(p, l) {
                browser
                    .watch(index, if address.is_ipv4() { 0 } else { 1 }, &q)
                    .await?;
                scheduler.watch(q);
            }
        }
        Ok(Self {
            index,
            addresses,
            generation,
            sockets,
            graph: Graph::default(),
            scheduler,
            backend: browser,
            owner: if split && p.sharing.iter().any(|r| r.to == l.id) {
                Some(crate::local::Owner::connect(p.revision, generation).await?)
            } else {
                None
            },
            names: Names::default(),
            conflicts: BTreeMap::new(),
        })
    }
    fn local(&self, now: u64) -> BTreeSet<Name> {
        self.graph
            .active(now)
            .filter(|f| f.record.data.kind() != 12)
            .map(|f| f.record.name.clone())
            .chain(
                self.conflicts
                    .iter()
                    .filter(|(_, t)| **t > now)
                    .map(|(name, _)| name.clone()),
            )
            .collect()
    }
    fn withdraw(&mut self, now: u64) {
        let local = self.local(now);
        for s in &mut self.sockets {
            s.pending.clear();
            s.reconcile(&[], now, &local);
        }
    }
}
struct Waiter {
    id: u64,
    request: Request,
    lookup: dns::Lookup,
    generation: u64,
}
pub struct Router<'a> {
    p: &'a Policy,
    store: &'a mut Store,
    links: BTreeMap<String, Attachment>,
    inventory: Inventory,
    clock: Instant,
    wall: SystemTime,
    serial: u64,
    waiters: Vec<Waiter>,
    registrations: Registrations,
    jobs: mpsc::Receiver<Job>,
    reader_names: BTreeMap<String, Names>,
    translators: Vec<Translator>,
    ready: Vec<Ready>,
    diagnostics: mpsc::Receiver<crate::status::Query>,
    listeners: JoinSet<Result<()>>,
    dns: mpsc::Receiver<Request>,
    last_status: u64,
    split: bool,
}
impl<'a> Router<'a> {
    pub async fn start(p: &'a Policy, store: &'a mut Store, split: bool) -> Result<Self> {
        let (service, dns) = dns::Service::new();
        let mut listeners = JoinSet::new();
        if !p.sharing.is_empty() {
            Backend::connect().await?;
        }
        if split && !p.dns.is_empty() {
            listeners.spawn(crate::local::native(p.revision, service.sender()));
        }
        for d in p
            .dns
            .iter()
            .filter(|d| !split && p.sharing.iter().any(|r| r.to == d.id))
        {
            listeners.spawn(service.clone().listen(d.clone()));
        }
        let (tx, jobs) = mpsc::channel(64);
        for peer in peers(p)? {
            listeners.spawn(peer.serve(tx.clone()));
        }
        let (tx, diagnostics) = mpsc::channel(4);
        if let Some(config) = p.diagnostics.clone() {
            listeners.spawn(crate::status::serve(config, tx));
        }
        let mut this = Self {
            p,
            store,
            diagnostics,
            registrations: Registrations::default(),
            jobs,
            reader_names: BTreeMap::new(),
            translators: translators(p)?,
            ready: vec![],
            links: BTreeMap::new(),
            inventory: Inventory::default(),
            clock: Instant::now(),
            wall: SystemTime::now(),
            serial: 0,
            waiters: vec![],
            listeners,
            dns,
            last_status: 0,
            split,
        };
        this.attach().await?;
        Ok(this)
    }
    fn now(&self) -> u64 {
        self.clock.elapsed().as_millis() as u64
    }
    async fn attach(&mut self) -> Result<()> {
        self.inventory = inventory(self.p)?;
        let now = self.now();
        for l in self.p.links.iter().filter(|l| {
            self.p
                .sharing
                .iter()
                .any(|r| r.from == l.id || r.to == l.id)
        }) {
            let candidate = self.inventory.attachments.get(&l.id);
            if let Some(link) = self.links.get_mut(&l.id) {
                if candidate.is_some_and(|(i, a)| *i == link.index && *a == link.addresses)
                    && link.backend.check_owner().await.is_ok()
                {
                    continue;
                }
                link.withdraw(now);
                self.links.remove(&l.id);
            }
            if let Some((index, addresses)) = candidate {
                self.serial += 1;
                if let Ok(link) = Attachment::open(
                    self.p,
                    l,
                    *index,
                    addresses.clone(),
                    self.serial,
                    self.split,
                )
                .await
                {
                    self.links.insert(l.id.clone(), link);
                }
            }
        }
        if self.last_status == 0 || now >= self.last_status + 60000 {
            self.last_status = now.max(1);
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "status",
                    "revision": self.p.revision,
                    "attached": self.links.len(),
                    "records": self.links.values().map(|l| l.graph.count()).sum::<usize>(),
                    "dns_active": self.waiters.len()
                })
            );
        }
        Ok(())
    }
    pub async fn run(&mut self) -> Result<()> {
        let mut tick = time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut next_sample = 0;
        let mut next_attach = 500;
        let mut next_view = 0;
        loop {
            tokio::select! {
                Some(result) = self.listeners.join_next() => {
                    result??;
                    anyhow::bail!("listener stopped");
                }
                Some(query) = self.diagnostics.recv() => self.status(query),
                Some(job) = self.jobs.recv() => self.remote(job),
                Some(request) = self.dns.recv() => self.request(request),
                _ = tick.tick() => {
                    let now = self.now();
                    if self.wall.elapsed().map_or(true, |d| (d.as_millis() as u64).abs_diff(now) > 250) {
                        self.links.clear();
                        self.registrations = Registrations::default();
                        self.ready.clear();
                        self.wall = SystemTime::now();
                        self.clock = Instant::now();
                        self.last_status = 0;
                        next_sample = 0;
                        next_attach = 0;
                        next_view = 0;
                        continue
                    }
                    if now >= next_attach {
                        self.attach().await?;
                        next_attach = now + 500;
                    }
                    let now = self.now();
                    if now >= next_sample {
                        self.ready = self.translators.iter().filter_map(|t| sample(t, now).ok()).collect();
                        next_sample = now + 2000;
                    }
                    let changed = self.collect(now);
                    self.resolve(now);
                    if now >= next_view || changed {
                        self.publish().await?;
                        next_view = now + 50;
                    }
                }
            }
        }
    }
    fn collect(&mut self, now: u64) -> bool {
        let mut changed = BTreeSet::new();
        let mut demand = vec![];
        let mut used = self.links.values().map(|l| l.graph.count()).sum::<usize>();
        for (id, a) in &mut self.links {
            let link = self.p.link(id).unwrap();
            let before = a.graph.count();
            a.graph.expire(now);
            used -= before - a.graph.count();
            let mut observations = vec![];
            for socket in &mut a.sockets {
                for _ in 0..64 {
                    let Ok(Some(packet)) = linux::receive(&socket.socket, a.generation, now) else {
                        break;
                    };
                    let Ok(msg) =
                        packet.validate(link, a.index, a.generation, &self.inventory.local, None)
                    else {
                        continue;
                    };
                    if msg.flags & 0x8000 != 0 {
                        observations.push((packet.received, msg.answers));
                    } else {
                        for q in &msg.questions {
                            if !a.names.is_alias(&q.name)
                                && !socket.announced.keys().any(|r| q.matches(r))
                            {
                                demand.push((id.clone(), Question::new(q.name.clone(), q.kind)));
                            }
                        }
                        socket.queue(packet.sender, msg, now);
                    }
                }
            }
            if !observations.is_empty() || before != a.graph.count() {
                changed.insert(id.clone());
                observations.sort_by_key(|(receipt, _)| *receipt);
                used -= a.graph.count();
                for (receipt, answers) in observations {
                    let _ = a.graph.ingest(receipt, now, &answers, MAX_RECORDS - used);
                }
                used += a.graph.count();
            }
        }
        for (to, q) in demand {
            for rule in self.p.sharing.iter().filter(|r| r.to == to) {
                let Some(a) = self.links.get_mut(&rule.from) else {
                    continue;
                };
                if let Some(ip) = q.name.reverse()
                    && !self.p.link(&rule.from).unwrap().allows(ip)
                {
                    continue;
                }
                let facts: Vec<_> = a.graph.active(now).cloned().collect();
                if rule.lookup(&q.name, q.kind, &facts) {
                    let _ = a.scheduler.demand(q.clone(), 0, now);
                }
            }
        }
        for (id, a) in &mut self.links {
            if changed.contains(id) {
                let facts: Vec<_> = a.graph.active(now).cloned().collect();
                let rules: Vec<_> = self.p.sharing.iter().filter(|r| r.from == *id).collect();
                let allowed =
                    |q: &Question| rules.iter().any(|r| r.lookup(&q.name, q.kind, &facts));
                let mut needs = BTreeSet::new();
                for r in &rules {
                    let mut require = |name: &Name, kind| {
                        if r.lookup(name, kind, &facts) {
                            needs.insert(Question::new(name.clone(), kind));
                        }
                    };
                    for f in &facts {
                        match &f.record.data {
                            Data::Ptr(n) if n.base() && r.lookup(&f.record.name, 12, &facts) => {
                                require(n, 12)
                            }
                            Data::Ptr(n)
                                if n.instance() && r.lookup(&f.record.name, 12, &facts) =>
                            {
                                require(n, 33);
                                require(n, 16);
                            }
                            Data::Srv { target, port, .. }
                                if r.permits_srv(&f.record.name, *port, target) =>
                            {
                                require(&f.record.name, 16);
                                require(target, 1);
                                require(target, 28);
                            }
                            Data::Txt(_) if f.record.name.instance() => require(&f.record.name, 33),
                            _ => {}
                        }
                    }
                }
                let active = facts.iter().filter(|f| {
                    allowed(&Question::new(f.record.name.clone(), f.record.data.kind()))
                        && rules.iter().any(|r| match &f.record.data {
                            Data::Ip(ip) => {
                                r.allows_ip(*ip)
                                    && r.lookup(&f.record.name, f.record.data.kind(), &facts)
                            }
                            Data::Ptr(target) => {
                                !r.denies(target) && r.lookup(&f.record.name, 12, &facts)
                            }
                            Data::Srv { target, port, .. } => {
                                r.permits_srv(&f.record.name, *port, target)
                            }
                            Data::Txt(_) => r.lookup(&f.record.name, 16, &facts),
                        })
                });
                a.scheduler.sync(needs, active, allowed);
            }
            while let Some(q) = a.scheduler.next(now, a.sockets.len() as u64) {
                let w = q.query();
                for s in &a.sockets {
                    let _ = s.socket.try_send_to(&w, s.group);
                }
            }
        }
        !changed.is_empty()
    }
    fn request(&mut self, r: Request) {
        let Some(l) = dns::route(self.p, &r) else {
            let data = dns::error(&r, 5);
            let _ = r.response.send(data);
            return;
        };
        if l.apex {
            let data = dns::answer(&r, &l, &[], 0);
            let _ = r.response.send(data);
            return;
        }
        self.serial += 1;
        let generation = self.links.get(&l.source).map_or(0, |a| a.generation);
        self.waiters.push(Waiter {
            id: self.serial,
            request: r,
            lookup: l,
            generation,
        });
    }
    fn resolve(&mut self, now: u64) {
        for waiter in std::mem::take(&mut self.waiters) {
            let r = &waiter.request;
            let l = &waiter.lookup;
            let Some(a) = self
                .links
                .get_mut(&l.source)
                .filter(|a| a.generation == waiter.generation)
            else {
                let data = dns::error(r, 2);
                let _ = waiter.request.response.send(data);
                continue;
            };
            if r.response.is_closed() {
                a.scheduler.cancel(waiter.id);
                continue;
            }
            let rule = self.p.rule(&l.source, &r.view).unwrap();
            let link = self.p.link(&l.source).unwrap();
            let q = &l.question;
            let facts: Vec<_> = a.graph.active(now).cloned().collect();
            let permitted = q.name.reverse().is_none_or(|ip| link.allows(ip))
                && rule.lookup(&q.name, q.kind, &facts);
            // A restricted audience can enumerate complete admitted services
            // but must never generate a general enumeration query upstream.
            let enumerate = q.name == Name::enumeration() && matches!(q.kind, 12 | 255);
            let view = if permitted || enumerate {
                rule.render(&facts, |ip| link.allows(ip))
            } else {
                vec![]
            };
            let data = if !permitted
                || r.started.elapsed() >= Duration::from_secs(6)
                || view
                    .iter()
                    .any(|f| q.matches(&f.record) && f.ttl(now + 5, 10).is_some())
            {
                dns::answer(r, l, &view, now + 5)
            } else if a.scheduler.demand(q.clone(), waiter.id, now).is_err() {
                dns::error(r, 2)
            } else {
                self.waiters.push(waiter);
                continue;
            };
            a.scheduler.cancel(waiter.id);
            let _ = waiter.request.response.send(data);
        }
    }
    fn inputs(&self, to: &str, now: u64, hold: bool) -> BTreeMap<String, Vec<Fact>> {
        let mut inputs = BTreeMap::new();
        for rule in self.p.sharing.iter().filter(|r| r.to == to) {
            let mut add = |key: String, mut facts: Vec<Fact>| {
                let native = facts.len();
                for sample in &self.ready {
                    facts.extend(sample.derive(rule, &facts[..native], now));
                }
                // Packet and registration admission precede synthesis. Never feed derived data back into a source.
                inputs.insert(key, rule.render(&facts, |_| true));
            };
            if let Some(a) = self.links.get(&rule.from) {
                let observations = if hold {
                    a.graph.ownership(now).collect()
                } else {
                    a.graph.active(now).cloned().collect()
                };
                add(rule.from.clone(), observations);
            }
            for (key, view) in self.registrations.active(&rule.from, now) {
                add(key.clone(), view.clone());
            }
        }
        inputs
    }
    fn status(&self, (nonce, tx): crate::status::Query) {
        let Some(config) = &self.p.diagnostics else {
            return;
        };
        let now = self.now();
        let Ok(issued) = wall() else { return };
        let mut rows = vec![];
        for source in &config.sources {
            let Some(a) = self.links.get(source) else {
                continue;
            };
            let facts: Vec<_> = a.graph.active(now).cloned().collect();
            for f in &facts {
                let Data::Srv { port, target, .. } = &f.record.data else {
                    continue;
                };
                if *port == 0 || !target.host() {
                    continue;
                }
                let addresses: Vec<_> = facts
                    .iter()
                    .filter_map(|v| match v.record.data {
                        Data::Ip(ip) if v.record.name == *target => Some(ip),
                        _ => None,
                    })
                    .collect();
                for destination in &config.sources {
                    if destination == source {
                        continue;
                    }
                    let result = match self.p.rule(source, destination) {
                        None => "policy_denied",
                        Some(rule) if !rule.permits_srv(&f.record.name, *port, target) => {
                            "service_denied"
                        }
                        Some(_)
                            if !facts.iter().any(|v| {
                                v.record.name == f.record.name && v.record.data.kind() == 16
                            }) =>
                        {
                            "missing_txt"
                        }
                        Some(_) if addresses.is_empty() => "missing_address",
                        Some(rule)
                            if !rule
                                .render(&facts, |_| true)
                                .iter()
                                .any(|v| v.record == f.record) =>
                        {
                            "filtered_or_incomplete"
                        }
                        Some(_)
                            if self.links.get(destination).is_some_and(|link| {
                                link.sockets
                                    .iter()
                                    .any(|s| s.announced.contains_key(&f.record))
                            }) =>
                        {
                            "established"
                        }
                        _ => "ownership_pending",
                    };
                    rows.push(serde_json::json!({
                        "source": source,
                        "destination": destination,
                        "service": crate::status::name(&f.record.name),
                        "host": crate::status::name(target),
                        "addresses": addresses,
                        "port": port,
                        "result": result,
                        "observed": issued.saturating_sub(now - f.received),
                        "until": issued + (f.until - now).min(30000)
                    }));
                    if rows.len() > 4096 {
                        return;
                    }
                }
            }
        }
        let _ = tx.send(serde_json::json!({
            "schema": 2,
            "nonce": nonce,
            "generation": self.store.generation,
            "revision": self.p.revision,
            "issued": issued,
            "rows": rows,
            "attached": self.links.len(),
            "active_dns": self.waiters.len()
        }));
    }
    fn remote(&mut self, (request, reply): Job) {
        let now = self.now();
        let Ok(issued) = wall() else { return };
        let scope = request.scope;
        let mut response = Reply {
            schema: 2,
            nonce: request.nonce,
            accepted: false,
            view: None,
        };
        match request.operation {
            Operation::Register(replacement) => {
                if let Some(p) = self.p.producers.iter().find(|p| p.id == scope) {
                    response.accepted = self
                        .registrations
                        .replace(self.store, p, replacement, now, issued, 250)
                        .is_ok();
                }
            }
            operation => {
                if !self.p.workloads.contains(&scope) {
                    return;
                }
                if let Operation::Lookup { name, kind } = operation
                    && !self
                        .reader_names
                        .get(&scope)
                        .is_some_and(|v| v.is_alias(&name))
                {
                    for r in self.p.sharing.iter().filter(|r| r.to == scope) {
                        if let Some(a) = self.links.get_mut(&r.from) {
                            let live: Vec<_> = a.graph.active(now).cloned().collect();
                            let q = Question::new(name.clone(), kind);
                            if name.reverse().is_none()
                                && r.lookup(&name, kind, &live)
                                && !live.iter().any(|f| q.matches(&f.record))
                            {
                                let _ = a.scheduler.demand(q, 0, now);
                            }
                        }
                    }
                }
                let inputs = self.inputs(&scope, now, false);
                let Ok(facts) = self.reader_names.entry(scope.clone()).or_default().resolve(
                    self.store,
                    &scope,
                    &inputs,
                    &BTreeSet::new(),
                ) else {
                    return;
                };
                let mut records = vec![];
                for (key, view) in facts {
                    let origin = key.split('/').next().unwrap_or_default();
                    let Some(rule) = self.p.rule(origin, &scope) else {
                        continue;
                    };
                    for mut f in rule.render(&view, |_| true) {
                        if f.ttl(now, 5).is_none() || f.record.name.reverse().is_some() {
                            continue;
                        }
                        f.received = issued.saturating_sub(now.saturating_sub(f.received));
                        f.until = issued + (f.until - now).min(30000);
                        records.push((origin.to_string(), f));
                    }
                }
                self.serial += 1;
                let generation = self.store.generation;
                let version = Revision {
                    generation,
                    session: format!("router-{generation}"),
                    revision: self.serial,
                    policy: self.p.revision,
                };
                response.view = Some(View {
                    origin: "router".into(),
                    audience: scope,
                    version,
                    issued,
                    expires: issued + 30000,
                    records,
                });
                response.accepted = true;
            }
        }
        let _ = reply.send(response);
    }
    async fn publish(&mut self) -> Result<()> {
        for dest in self
            .p
            .links
            .iter()
            .filter(|l| self.p.sharing.iter().any(|r| r.to == l.id))
        {
            let now = self.now();
            let inputs = self.inputs(&dest.id, now, true);
            let Some(a) = self.links.get_mut(&dest.id) else {
                continue;
            };
            a.conflicts.retain(|_, end| *end > now);
            let local = a.local(now);
            let named = a.names.resolve(self.store, &dest.id, &inputs, &local)?;
            let mut wanted =
                discovery_core::normalize(named.into_iter().flat_map(|(key, view)| {
                    let origin = key.split('/').next().unwrap_or_default();
                    self.p
                        .rule(origin, &dest.id)
                        .map(|rule| rule.render(&view, |_| true))
                        .unwrap_or_default()
                }));
            wanted.retain(|f| f.record.name.reverse().is_none());
            let proto = if a.sockets.len() == 2 {
                -1
            } else if a.addresses[0].is_ipv4() {
                0
            } else {
                1
            };
            let job = async {
                match &mut a.owner {
                    Some(owner) => owner.reconcile(a.index, proto, &wanted, now).await,
                    None => a.backend.reconcile(a.index, proto, &wanted, now).await,
                }
            };
            let result = time::timeout(Duration::from_secs(2), job).await;
            let Ok(Ok((visible, collisions))) = result else {
                a.withdraw(now);
                self.links.remove(&dest.id);
                continue;
            };
            for name in collisions {
                a.conflicts.insert(name, now + 30000);
            }
            let sent_at = self.clock.elapsed().as_millis() as u64;
            for s in &mut a.sockets {
                s.reconcile(&visible, sent_at, &local);
            }
        }
        Ok(())
    }
    pub async fn shutdown(&mut self) {
        self.listeners.shutdown().await;
        self.waiters.clear();
        let now = self.now();
        for a in self.links.values_mut() {
            a.withdraw(now);
        }
        self.links.clear();
    }
}
