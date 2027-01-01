//! One trusted supervisor invocation per sandbox. No descriptors, PIDs,
//! commands or paths are accepted from a worker.
use super::{Config, Identity};
use anyhow::{Context, Result, ensure};
use discovery_state::Store;
use serde::Deserialize;
use std::{fs::File, os::unix::fs::MetadataExt, path::PathBuf};

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pid: u32,
    start_ticks: u64,
}
impl Process {
    fn namespace(&self) -> String {
        format!("/proc/{}/ns/net", self.pid)
    }
    pub fn verify(&self, id: &Identity) -> Result<()> {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.pid))?;
        let ticks = stat
            .rsplit_once(')')
            .and_then(|(_, s)| s.split_whitespace().nth(19))
            .context("process start")?
            .parse::<u64>()?;
        ensure!(
            ticks == self.start_ticks
                && std::fs::metadata(self.namespace())?.ino() == id.namespace_inode,
            "sandbox identity changed"
        );
        Ok(())
    }
}
pub fn run(path: PathBuf, state: PathBuf) -> Result<()> {
    std::thread::spawn(move || {
        let c: Config = serde_json::from_slice(&std::fs::read(&path)?)?;
        let p = c.process.context("trusted process binding required")?;
        p.verify(&c.identity)?;
        let net = File::open(p.namespace())?;
        ensure!(
            net.metadata()?.ino() == c.identity.namespace_inode
                && net.metadata()?.ino() != std::fs::metadata("/proc/thread-self/ns/net")?.ino(),
            "invalid isolated namespace"
        );
        nix::sched::setns(net, nix::sched::CloneFlags::CLONE_NEWNET)?;
        p.verify(&c.identity)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(super::run(&path, &mut Store::open(&state)?))
    })
    .join()
    .map_err(|_| anyhow::anyhow!("broker terminated"))?
}
