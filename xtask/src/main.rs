use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}
#[derive(Subcommand)]
enum Task {
    Verify,
    Package {
        #[arg(long)]
        cross_arm64: bool,
    },
    Qualify {
        #[arg(long, value_enum)]
        tier: Tier,
        #[arg(long, default_value = "qualification/evidence")]
        evidence: PathBuf,
    },
}
#[derive(Clone, Copy, ValueEnum)]
enum Tier {
    Standalone,
    Lanrith,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    status: String,
    case: String,
    regressions: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultFile {
    id: String,
    status: String,
    revision: String,
    architecture: String,
    topology: String,
    policy: u64,
    clients: String,
    resolvers: String,
    expected: String,
    observed: String,
    timing: String,
    peaks: String,
    regressions: Vec<String>,
    artifact: String,
    sha256: String,
    report: String,
    report_sha256: String,
}
fn sha(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn file_hash(path: impl AsRef<Path>) -> Result<String> {
    Ok(sha(&fs::read(path)?))
}
fn run(cmd: &mut Command) -> Result<String> {
    let result = cmd.output()?;
    ensure!(
        result.status.success(),
        "{cmd:?} failed {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?.trim().into())
}
fn verify() -> Result<Vec<Case>> {
    let version = run(Command::new("rustc").arg("-V"))?;
    ensure!(
        version.starts_with("rustc 1.101.0 (4fe83d837 "),
        "toolchain mismatch"
    );
    let registry: serde_json::Value = serde_json::from_slice(&fs::read("registry/manifest.json")?)?;
    for name in ["iana.csv", "service-types", "COPYING.avahi"] {
        let entry = &registry["files"][name];
        let data = fs::read(Path::new("registry").join(name))?;
        ensure!(
            entry["bytes"] == data.len() && entry["sha256"] == sha(&data),
            "registry integrity"
        );
    }
    let matrix: Vec<Case> = serde_json::from_slice(&fs::read("qualification/matrix.json")?)?;
    let spec = fs::read_to_string("docs/DISCOVERY_AGENT.md")?;
    check_matrix(&matrix, &spec)?;
    Ok(matrix)
}

// Section 14 assigns several regressions to more than one criterion. A union
// of the regression IDs would miss an accidental deletion from a single row.
const REGRESSIONS: [&[usize]; 15] = [
    &[4, 17],
    &[8, 12, 13, 14, 16],
    &[12, 17, 27],
    &[7, 18],
    &[16],
    &[23],
    &[26],
    &[4],
    &[7, 14],
    &[10, 12, 27],
    &[10, 21],
    &[19, 22],
    &[13, 14],
    &[12],
    &[19, 22],
];

fn check_matrix(matrix: &[Case], spec: &str) -> Result<()> {
    ensure!(matrix.len() == 35, "incomplete matrix");
    for (i, c) in matrix.iter().enumerate() {
        let expected = REGRESSIONS
            .iter()
            .enumerate()
            .filter(|(_, ids)| ids.contains(&(i + 1)))
            .map(|(index, _)| format!("R{:02}", index + 1));
        ensure!(
            c.id == format!("AC{:02}", i + 1)
                && matches!(c.status.as_str(), "unverified" | "pass" | "fail")
                && spec.contains(&format!("| {} | {} |", c.id, c.case)),
            "invalid matrix row {}",
            c.id
        );
        ensure!(
            c.regressions.iter().cloned().eq(expected),
            "incorrect regression assignments for {}",
            c.id
        );
    }
    Ok(())
}

fn check_file(root: &Path, name: &str, digest: &str) -> Result<()> {
    ensure!(
        Path::new(name).file_name().and_then(|n| n.to_str()) == Some(name),
        "invalid evidence path"
    );
    let meta = root.join(name).symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() > 0,
        "empty or non-file evidence"
    );
    ensure!(file_hash(root.join(name))? == digest, "digest mismatch");
    Ok(())
}

fn qualify(tier: Tier, root: &Path) -> Result<()> {
    let cases = verify()?;
    let revision = run(Command::new("git").args(["rev-parse", "HEAD"]))?;
    let mut blocked = 0;
    for c in cases.iter().take(match tier {
        Tier::Standalone => 28,
        Tier::Lanrith => 35,
    }) {
        let mut status = "pass";
        if c.status == "fail" {
            println!("{} fail", c.id);
            blocked += 1;
            continue;
        }
        for arch in ["amd64", "arm64"] {
            let path = root.join(format!("{}-{arch}.json", c.id));
            if !path.try_exists()? {
                status = "unverified";
                continue;
            }
            ensure!(path.symlink_metadata()?.is_file(), "invalid result file");
            let r: ResultFile = serde_json::from_slice(&fs::read(path)?)?;
            ensure!(
                r.id == c.id && r.revision == revision && r.architecture == arch,
                "candidate mismatch"
            );
            if r.status == "fail" {
                status = "fail";
                break;
            }
            if r.status == "unverified" {
                status = "unverified";
                continue;
            }
            ensure!(
                r.status == "pass"
                    && r.artifact != r.report
                    && r.sha256 != r.report_sha256
                    && r.policy > 0
                    && r.regressions == c.regressions
                    && [
                        &r.topology,
                        &r.clients,
                        &r.resolvers,
                        &r.expected,
                        &r.observed,
                        &r.timing,
                        &r.peaks
                    ]
                    .iter()
                    .all(|s| !s.trim().is_empty()),
                "incomplete evidence"
            );
            check_file(root, &r.artifact, &r.sha256)?;
            check_file(root, &r.report, &r.report_sha256)?;
        }
        println!("{} {status}", c.id);
        if status != "pass" {
            blocked += 1;
        }
    }
    if blocked == 0 {
        ensure!(
            run(Command::new("git").args([
                "status",
                "--porcelain",
                "--untracked-files=normal",
                "--",
                ".",
                ":!qualification/evidence"
            ]))?
            .is_empty(),
            "uncommitted candidate"
        );
    }
    if blocked != 0 {
        bail!("{blocked} criteria block qualification")
    }
    Ok(())
}
fn package(cross_arm64: bool) -> Result<()> {
    verify()?;
    let arch = match if cross_arm64 {
        "aarch64"
    } else {
        std::env::consts::ARCH
    } {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => bail!("unsupported architecture"),
    };
    let (binary, avahi) = if cross_arm64 {
        (
            "target/aarch64-unknown-linux-gnu/release/discovery-bridge",
            "target/aarch64-unknown-linux-gnu/release/avahi-daemon",
        )
    } else {
        ("target/release/discovery-bridge", "dist/avahi-daemon")
    };
    for input in [binary, avahi] {
        let elf = fs::read(input)?;
        ensure!(
            elf.len() >= 20
                && elf[..6] == *b"\x7fELF\x02\x01"
                && elf[18..20] == if arch == "arm64" { [183, 0] } else { [62, 0] },
            "wrong candidate architecture"
        );
    }
    let version = env!("CARGO_PKG_VERSION");
    let root = PathBuf::from(format!("dist/{arch}"));
    fs::create_dir_all(&root)?;
    let stage = root.join(format!("stage-{}", std::process::id()));
    fs::create_dir(&stage)?;
    fs::create_dir(stage.join("control"))?;
    let deb = format!("discovery-bridge_{version}_{arch}.deb");
    for (file, target) in [
        (binary, "usr/bin/discovery-bridge"),
        (avahi, "usr/lib/discovery-bridge/avahi-daemon"),
        (
            "packaging/rust/discovery-bridge-collector.service",
            "usr/lib/systemd/system/discovery-bridge-collector.service",
        ),
        (
            "packaging/rust/discovery-bridge-publisher.service",
            "usr/lib/systemd/system/discovery-bridge-publisher.service",
        ),
        (
            "packaging/rust/discovery-bridge-dns.service",
            "usr/lib/systemd/system/discovery-bridge-dns.service",
        ),
        (
            "packaging/rust/discovery-bridge.service",
            "usr/lib/systemd/system/discovery-bridge.service",
        ),
        (
            "packaging/rust/discovery-bridge.conf",
            "usr/lib/sysusers.d/discovery-bridge.conf",
        ),
        (
            "packaging/rust/avahi-override.conf",
            "usr/lib/systemd/system/avahi-daemon.service.d/50-discovery.conf",
        ),
        (
            "registry/COPYING.avahi",
            "usr/share/doc/discovery-bridge/COPYING.avahi",
        ),
        ("LICENSE", "usr/share/doc/discovery-bridge/copyright"),
    ] {
        let path = stage.join("data").join(target);
        fs::create_dir_all(path.parent().context("path")?)?;
        fs::copy(file, path)?;
    }
    fs::write(stage.join("debian-binary"), "2.0\n")?;
    fs::write(
        stage.join("control/control"),
        format!(
            "Package: discovery-bridge\nVersion: {version}\nArchitecture: {arch}\nMaintainer: Lanrith <maintainers@lanrith.invalid>\nDepends: avahi-daemon, libdaemon0, libdbus-1-3, libexpat1, libc6, libcap2, libsystemd0\nDescription: Directional discovery bridge\n"
        ),
    )?;
    for dir in ["control", "data"] {
        run(Command::new("tar").current_dir(&stage).args([
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "-czf",
            &format!("{dir}.tar.gz"),
            "-C",
            dir,
            ".",
        ]))?;
    }
    run(Command::new("ar").current_dir(&stage).args([
        "rcD",
        &deb,
        "debian-binary",
        "control.tar.gz",
        "data.tar.gz",
    ]))?;
    let listing = run(Command::new("ar").current_dir(&stage).args(["t", &deb]))?;
    ensure!(
        listing == "debian-binary\ncontrol.tar.gz\ndata.tar.gz",
        "invalid Debian archive"
    );
    fs::rename(stage.join(&deb), root.join(&deb))?;
    fs::copy(
        stage.join("data/usr/bin/discovery-bridge"),
        root.join("discovery-bridge"),
    )?;
    fs::remove_dir_all(&stage)?;
    let hash = file_hash(root.join(&deb))?;
    let metadata = serde_json::json!({
        "architecture":arch,
        "cross_compiled":cross_arm64,
        "version":version,
        "commit":run(Command::new("git").args(["rev-parse","HEAD"]))?,
        "dirty":!run(Command::new("git").args(["status","--porcelain","--untracked-files=normal"]))?.is_empty(),
        "lock":file_hash("Cargo.lock")?,
        "artifact":deb,
        "sha256":hash,
        "binary_sha256":file_hash(root.join("discovery-bridge"))?,
        "avahi_sha256":file_hash(avahi)?,
        "avahi_patch_sha256":file_hash("packaging/avahi/probe-only.patch")?,
        "rustc":run(Command::new("rustc").arg("-V"))?
    });
    fs::write(
        root.join("release.json"),
        serde_json::to_vec_pretty(&metadata)?,
    )?;
    fs::write(
        root.join("SHA256SUMS"),
        format!(
            "{hash}  {deb}\n{}  release.json\n{}  discovery-bridge\n",
            file_hash(root.join("release.json"))?,
            file_hash(root.join("discovery-bridge"))?
        ),
    )?;
    Ok(())
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Task::Verify => {
            verify()?;
            Ok(())
        }
        Task::Qualify { tier, evidence } => qualify(tier, &evidence),
        Task::Package { cross_arm64 } => package(cross_arm64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_regression_must_cover_each_assigned_case() {
        let spec = include_str!("../../docs/DISCOVERY_AGENT.md");
        let mut matrix: Vec<Case> =
            serde_json::from_str(include_str!("../../qualification/matrix.json")).unwrap();
        check_matrix(&matrix, spec).unwrap();
        // R15 still exists on AC22. Dropping it from AC19 must fail verification.
        assert_eq!(matrix[18].regressions.pop().unwrap(), "R15");
        assert!(check_matrix(&matrix, spec).is_err());
        matrix[18].regressions.push("R12".into());
        assert!(check_matrix(&matrix, spec).is_err());
    }

    #[test]
    fn evidence_is_bound_to_a_nonempty_local_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let digest = sha(include_bytes!("../Cargo.toml"));
        check_file(root, "Cargo.toml", &digest).unwrap();
        assert!(check_file(root, "Cargo.toml", &sha(b"edited")).is_err());
        assert!(check_file(root, "../xtask/Cargo.toml", &digest).is_err());
        assert!(check_file(root, "src", &digest).is_err());
    }
}
