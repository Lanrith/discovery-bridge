//! One bounded, length-prefixed JSON request per mutually authenticated TLS connection.
use anyhow::{Context, Result, ensure};
use discovery_core::{Fact, MAX_BYTES, Name};
use discovery_registration::Replacement;
use discovery_state::Revision;
use ipnet::IpNet;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const ALPN: &[u8] = b"discovery-bridge/2";
pub fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
pub fn authorize_local(stream: &UnixStream, expected: u32) -> Result<()> {
    ensure!(stream.peer_cred()?.uid() == expected, "IPC identity");
    Ok(())
}
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub ca: PathBuf,
    pub certificate: PathBuf,
    pub key: PathBuf,
}
impl Credentials {
    fn roots(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&self.ca)? {
            store.add(c?)?;
        }
        ensure!(!store.is_empty(), "empty CA");
        Ok(store)
    }
    fn chain(&self) -> Result<Vec<CertificateDer<'static>>> {
        Ok(CertificateDer::pem_file_iter(&self.certificate)?.collect::<Result<Vec<_>, _>>()?)
    }
    fn key(&self) -> Result<PrivateKeyDer<'static>> {
        Ok(PrivateKeyDer::from_pem_file(&self.key)?)
    }
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub listen: SocketAddr,
    pub tls: Credentials,
    pub clients: Vec<IpNet>,
    pub scope: String,
    pub fingerprint: String,
    pub writer: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: u8,
    pub scope: String,
    pub nonce: String,
    pub operation: Operation,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Operation {
    Catalog,
    Lookup { name: Name, kind: u16 },
    Register(Replacement),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub origin: String,
    pub audience: String,
    pub version: Revision,
    pub issued: u64,
    pub expires: u64,
    pub records: Vec<(String, Fact)>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub schema: u8,
    pub nonce: String,
    pub accepted: bool,
    pub view: Option<View>,
}
pub type Job = (Request, oneshot::Sender<Reply>);
pub async fn read<T: DeserializeOwned>(s: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let n = s.read_u32().await? as usize;
    ensure!(n > 0 && n <= MAX_BYTES, "frame size");
    let mut data = vec![0; n];
    s.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}
pub async fn write<T: Serialize>(s: &mut (impl AsyncWrite + Unpin), v: &T) -> Result<()> {
    let data = serde_json::to_vec(v)?;
    ensure!(data.len() <= MAX_BYTES, "frame size");
    s.write_u32(data.len() as u32).await?;
    s.write_all(&data).await?;
    s.flush().await?;
    Ok(())
}
impl Listener {
    pub fn acceptor(&self) -> Result<TlsAcceptor> {
        ensure!(
            !self.clients.is_empty()
                && self.clients.iter().all(|p| p.prefix_len() > 0)
                && self.fingerprint.len() == 64
                && self.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
                && self.listen.port() != 0
                && !self.listen.ip().is_unspecified(),
            "invalid peer"
        );
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(self.tls.roots()?),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()?;
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(self.tls.chain()?, self.tls.key()?)?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        Ok(TlsAcceptor::from(Arc::new(cfg)))
    }
    pub async fn serve(self, jobs: mpsc::Sender<Job>) -> Result<()> {
        let tls = self.acceptor()?;
        let listener = TcpListener::bind(self.listen).await?;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next() => {}
                result = listener.accept() => {
                    let (stream, addr) = result?;
                    if tasks.len() >= 64 || !self.clients.iter().any(|n| n.contains(&addr.ip())) {
                        continue;
                    }
                    let (tls, peer, jobs) = (tls.clone(), self.clone(), jobs.clone());
                    tasks.spawn(async move {
                        let request = peer.handle(tls, stream, jobs);
                        let _ = timeout(Duration::from_secs(8), request).await;
                    });
                }
            }
        }
    }
    async fn handle(
        &self,
        tls: TlsAcceptor,
        stream: TcpStream,
        jobs: mpsc::Sender<Job>,
    ) -> Result<()> {
        let mut s = tls.accept(stream).await?;
        let session = s.get_ref().1;
        ensure!(session.alpn_protocol() == Some(ALPN), "protocol mismatch");
        let cert = session
            .peer_certificates()
            .and_then(|v| v.first())
            .context("missing peer")?;
        let hash: String = Sha256::digest(cert.as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        ensure!(hash.eq_ignore_ascii_case(&self.fingerprint), "peer denied");
        let r: Request = read(&mut s).await?;
        ensure!(
            r.schema == 2
                && r.scope == self.scope
                && (1..=128).contains(&r.nonce.len())
                && matches!(&r.operation, Operation::Register(_)) == self.writer,
            "operation denied"
        );
        let (tx, rx) = oneshot::channel();
        ensure!(jobs.try_send((r, tx)).is_ok(), "overload");
        write(&mut s, &rx.await?).await?;
        s.shutdown().await?;
        Ok(())
    }
}
#[derive(Deserialize, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub address: SocketAddr,
    pub hostname: String,
    pub tls: Credentials,
    pub scope: String,
}
impl Client {
    pub async fn call(&self, nonce: String, operation: Operation) -> Result<Reply> {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(self.tls.roots()?)
        .with_client_auth_cert(self.tls.chain()?, self.tls.key()?)?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        let tls = TlsConnector::from(Arc::new(cfg));
        let mut s = tls
            .connect(
                ServerName::try_from(self.hostname.clone())?,
                TcpStream::connect(self.address).await?,
            )
            .await?;
        ensure!(
            s.get_ref().1.alpn_protocol() == Some(ALPN),
            "protocol mismatch"
        );
        write(
            &mut s,
            &Request {
                schema: 2,
                scope: self.scope.clone(),
                nonce: nonce.clone(),
                operation,
            },
        )
        .await?;
        let reply: Reply = read(&mut s).await?;
        ensure!(
            reply.schema == 2 && reply.nonce == nonce && reply.accepted,
            "reply rejected"
        );
        Ok(reply)
    }
}
