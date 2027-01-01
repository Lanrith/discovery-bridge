//! The service-plane DNS frontend and the D-Bus probe owner have different
//! Unix identities. Each channel accepts exactly one operation.
use anyhow::{Context, Result, ensure};
use discovery_avahi::Backend;
use discovery_core::{Fact, MAX_RECORDS, Name};
use discovery_dns::{self as dns, Request};
use discovery_mdns::parse;
use discovery_policy::Policy;
use discovery_transport::{authorize_local, read, wall, write};
use nix::{net::if_::if_nametoindex, unistd::User};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, timeout},
};

const NATIVE: &str = "/run/discovery-bridge-native/query.sock";
const PROBES: &str = "/run/discovery-bridge-publisher/claims.sock";
const COLLECTOR: &str = "discovery-bridge-collector";
const DNS: &str = "discovery-bridge-dns";
const PUBLISHER: &str = "discovery-bridge-publisher";

fn uid(name: &str) -> Result<u32> {
    Ok(User::from_name(name)?
        .context("missing service account")?
        .uid
        .as_raw())
}
async fn bind(name: &str) -> Result<UnixListener> {
    let path = Path::new(name);
    if let Ok(m) = path.symlink_metadata() {
        ensure!(
            m.file_type().is_socket() && UnixStream::connect(path).await.is_err(),
            "socket in use"
        );
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}
async fn connect(path: &str, user: &str) -> Result<UnixStream> {
    let s = UnixStream::connect(path).await?;
    authorize_local(&s, uid(user)?)?;
    Ok(s)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Native {
    schema: u8,
    policy: u64,
    issued: u64,
    view: String,
    client: IpAddr,
    tcp: bool,
    packet: Vec<u8>,
}
async fn answer(mut s: UnixStream, policy: u64, tx: mpsc::Sender<Request>) -> Result<()> {
    let req: Native = read(&mut s).await?;
    let age = wall()?.checked_sub(req.issued).context("future request")?;
    ensure!(
        req.schema == 2 && req.policy == policy && age <= 6000,
        "stale DNS request"
    );
    let (response, rx) = oneshot::channel();
    let request = Request {
        view: req.view,
        client: req.client,
        msg: parse(&req.packet)?,
        packet: req.packet,
        tcp: req.tcp,
        started: Instant::now() - Duration::from_millis(age),
        response,
    };
    tx.try_send(request)
        .map_err(|_| anyhow::anyhow!("DNS capacity"))?;
    tokio::select! {
        reply = rx => write(&mut s, &reply?).await,
        _ = s.read_u8() => anyhow::bail!("DNS client disconnected"),
    }
}
pub async fn native(policy: u64, tx: mpsc::Sender<Request>) -> Result<()> {
    let listener = bind(NATIVE).await?;
    let expected = uid(DNS)?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next() => {}
            stream = listener.accept() => {
                let (s, _) = stream?;
                if tasks.len() < 64 && authorize_local(&s, expected).is_ok() {
                    tasks.spawn(timeout(Duration::from_millis(6250), answer(s, policy, tx.clone())));
                }
            }
        }
    }
}
async fn forward(mut r: Request, policy: u64) {
    let job = async {
        let mut s = connect(NATIVE, COLLECTOR).await?;
        let issued = wall()?.saturating_sub(r.started.elapsed().as_millis() as u64);
        write(
            &mut s,
            &Native {
                schema: 2,
                policy,
                issued,
                view: r.view.clone(),
                client: r.client,
                tcp: r.tcp,
                packet: r.packet.clone(),
            },
        )
        .await?;
        let data: Vec<u8> = read(&mut s).await?;
        ensure!(
            (12..=65535).contains(&data.len()) && data[..2] == r.msg.id.to_be_bytes(),
            "wrong response"
        );
        Ok::<_, anyhow::Error>(data)
    };
    let data = tokio::select! {
        _ = r.response.closed() => return,
        result = timeout(Duration::from_millis(6250), job) => {
            result.ok().and_then(Result::ok).unwrap_or_else(|| dns::error(&r, 2))
        }
    };
    let _ = r.response.send(data);
}
pub async fn frontend(p: &Policy) -> Result<()> {
    let (service, mut queue) = dns::Service::new();
    let mut servers = JoinSet::new();
    let mut requests = JoinSet::new();
    for d in &p.dns {
        if p.sharing.iter().any(|r| r.to == d.id) {
            servers.spawn(service.clone().listen(d.clone()));
        }
    }
    ensure!(!servers.is_empty(), "no granted DNS listeners");
    loop {
        tokio::select! {
            Some(r) = queue.recv() => {
                requests.spawn(forward(r, p.revision));
            }
            Some(result) = servers.join_next() => return result?,
            Some(_) = requests.join_next() => {}
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    schema: u8,
    policy: u64,
    serial: u64,
    generation: u64,
    index: u32,
    proto: i32,
    issued: u64,
    now: u64,
    facts: Vec<Fact>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u8,
    policy: u64,
    serial: u64,
    generation: u64,
    index: u32,
    visible: Vec<Fact>,
    collisions: Vec<Name>,
}
pub struct Owner {
    stream: UnixStream,
    serial: u64,
    policy: u64,
    generation: u64,
}
impl Owner {
    pub async fn connect(policy: u64, generation: u64) -> Result<Self> {
        Ok(Self {
            stream: connect(PROBES, PUBLISHER).await?,
            serial: 0,
            policy,
            generation,
        })
    }
    pub async fn reconcile(
        &mut self,
        index: u32,
        proto: i32,
        facts: &[Fact],
        now: u64,
    ) -> Result<(Vec<Fact>, Vec<Name>)> {
        self.serial += 1;
        let lease = Lease {
            schema: 2,
            policy: self.policy,
            serial: self.serial,
            generation: self.generation,
            index,
            proto,
            issued: wall()?,
            now,
            facts: facts
                .iter()
                .cloned()
                .map(|mut f| {
                    f.until = f.until.min(now + 30000);
                    f
                })
                .collect(),
        };
        write(&mut self.stream, &lease).await?;
        let r: Receipt = read(&mut self.stream).await?;
        ensure!(
            r.schema == 2
                && r.policy == self.policy
                && r.generation == self.generation
                && r.index == index
                && r.serial == self.serial,
            "stale probe receipt"
        );
        ensure!(
            r.visible.iter().all(|f| lease.facts.contains(f)),
            "unexpected probe receipt"
        );
        Ok((r.visible, r.collisions))
    }
}
async fn probes(mut s: UnixStream, policy: u64, interfaces: Vec<String>) -> Result<()> {
    let mut backend = Backend::connect().await?;
    let mut serial = 0;
    let mut attachment = None;
    let mut deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let l: Lease = tokio::time::timeout_at(deadline, read(&mut s)).await??;
        let age = wall()?.checked_sub(l.issued).context("clock step")?;
        ensure!(
            l.schema == 2
                && l.policy == policy
                && l.serial == serial + 1
                && l.generation > 0
                && age < 30000
                && (-1..=1).contains(&l.proto)
                && l.facts.len() <= MAX_RECORDS
                && interfaces
                    .iter()
                    .any(|n| if_nametoindex(n.as_str()) == Ok(l.index)),
            "invalid probe lease"
        );
        let key = (l.index, l.generation, l.proto);
        ensure!(
            *attachment.get_or_insert(key) == key,
            "probe attachment changed"
        );
        serial = l.serial;
        deadline = Instant::now() + Duration::from_millis(30000 - age);
        let now = l.now.checked_add(age).context("invalid receipt time")?;
        ensure!(
            l.facts
                .iter()
                .all(|f| f.received <= l.now && f.until <= l.now.saturating_add(30000)),
            "invalid authority"
        );
        let (visible, collisions) = tokio::time::timeout_at(deadline, async {
            backend.check_owner().await?;
            backend.reconcile(l.index, l.proto, &l.facts, now).await
        })
        .await??;
        let r = Receipt {
            schema: 2,
            policy,
            serial,
            generation: l.generation,
            index: l.index,
            visible,
            collisions,
        };
        tokio::time::timeout_at(deadline, write(&mut s, &r)).await??;
    }
}
pub async fn publisher(p: &Policy) -> Result<()> {
    Backend::connect().await?;
    let listener = bind(PROBES).await?;
    let expected = uid(COLLECTOR)?;
    let interfaces: Vec<_> = p
        .links
        .iter()
        .filter(|l| p.sharing.iter().any(|r| r.to == l.id))
        .map(|l| l.interface.clone())
        .collect();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next() => {}
            stream = listener.accept() => {
                let (s, _) = stream?;
                if tasks.len() < 64 && authorize_local(&s, expected).is_ok() {
                    tasks.spawn(probes(s, p.revision, interfaces.clone()));
                }
            }
        }
    }
}
