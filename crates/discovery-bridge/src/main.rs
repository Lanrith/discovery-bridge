mod admission;
mod local;
mod publisher;
mod router;
mod status;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use discovery_policy::Policy;
use discovery_state::Store;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(version, about = "Directional mDNS and authoritative discovery DNS")]
struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "/etc/discovery-bridge/router.json"
    )]
    config: PathBuf,
    #[arg(
        long,
        global = true,
        default_value = "/var/lib/discovery-bridge/discovery.db"
    )]
    state: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Check,
    DryRun,
    /// Create a new trust database. Refuses to overwrite existing state.
    Enroll,
    /// Import only saved aliases from a stopped v0.1.18 database copy.
    Migrate {
        backup: PathBuf,
    },
    Run,
    Collector,
    Publisher,
    Dns,
    Version,
    Responder,
    Adapter,
    Broker,
    Kubernetes,
    /// Issue pod-bound leases from a read-only Kubernetes client.
    Admit,
    Status {
        socket: PathBuf,
        uid: u32,
    },
    Register {
        replacement: PathBuf,
    },
}
fn policy(path: &Path) -> Result<Policy> {
    Policy::parse(&fs::read(path).context("read router configuration")?)
}
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.command, Command::Version) {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Command::Status { socket, uid } = &cli.command {
        return status::fetch(socket, *uid).await;
    }
    if matches!(cli.command, Command::Adapter) {
        return discovery_workload::adapter::run(&cli.config, &mut Store::open(&cli.state)?).await;
    }
    if matches!(cli.command, Command::Broker) {
        return discovery_workload::broker::run(cli.config, cli.state);
    }
    if matches!(cli.command, Command::Admit) {
        return admission::run(&cli.config).await;
    }
    if matches!(cli.command, Command::Kubernetes) {
        return publisher::run(&cli.config, &mut Store::open(&cli.state)?).await;
    }
    if matches!(cli.command, Command::Responder) {
        return discovery_workload::run(&cli.config, &mut Store::open(&cli.state)?).await;
    }
    if let Command::Register { replacement } = &cli.command {
        let client: discovery_transport::Client = serde_json::from_slice(&fs::read(&cli.config)?)?;
        let body = serde_json::from_slice(&fs::read(replacement)?)?;
        client
            .call(
                discovery_transport::wall()?.to_string(),
                discovery_transport::Operation::Register(body),
            )
            .await?;
        return Ok(());
    }
    if matches!(cli.command, Command::Enroll) {
        Store::enroll(&cli.state)?;
        return Ok(());
    }
    let mut p = policy(&cli.config)?;
    if matches!(cli.command, Command::Dns) {
        return local::frontend(&p).await;
    }
    if matches!(cli.command, Command::Publisher) {
        return local::publisher(&p).await;
    }
    router::supported(&p)?;
    match cli.command {
        Command::Publisher
        | Command::Dns
        | Command::Adapter
        | Command::Broker
        | Command::Admit
        | Command::Kubernetes => unreachable!(),
        Command::Check => println!("valid revision {}", p.revision),
        Command::DryRun => println!("{}", serde_json::to_string_pretty(&p.report())?),

        Command::Migrate { backup } => {
            let paths = p
                .sharing
                .iter()
                .map(|r| (r.from.clone(), r.to.clone()))
                .collect::<Vec<_>>();
            let count = Store::open(&cli.state)?.migrate(&backup, &paths)?;
            println!("imported {count} reservations");
        }
        Command::Run | Command::Collector => {
            let split = matches!(cli.command, Command::Collector);
            let mut store = Store::open(&cli.state)?;
            let mut hup = signal(SignalKind::hangup())?;
            let mut term = signal(SignalKind::terminate())?;
            let mut interrupt = signal(SignalKind::interrupt())?;
            loop {
                router::supported(&p)?;
                let mut router = router::Router::start(&p, &mut store, split).await?;
                let next = {
                    let mut running = std::pin::pin!(router.run());
                    loop {
                        tokio::select! {
                            _ = term.recv() => break None,
                            _ = interrupt.recv() => break None,
                            _ = hup.recv() => {
                                let update = policy(&cli.config).and_then(|candidate| {
                                    ensure!(candidate.revision > p.revision,"policy rollback");
                                    router::supported(&candidate)?;
                                    Ok(candidate)
                                });
                                match update {
                                    Ok(candidate) => break Some(candidate),
                                    Err(_) => eprintln!("{}",serde_json::json!({
                                        "event":"reload_rejected",
                                        "revision":p.revision
                                    })),
                                }
                            }
                            result = &mut running => {
                                result?;
                                break None
                            }
                        }
                    }
                };
                router.shutdown().await;
                drop(router);
                if let Some(next) = next {
                    store.restart()?;
                    p = next
                } else {
                    break;
                }
            }
        }
        Command::Status { .. }
        | Command::Version
        | Command::Responder
        | Command::Register { .. }
        | Command::Enroll => unreachable!(),
    }
    Ok(())
}
