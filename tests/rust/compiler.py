"""Check the two review branches together, without installing files or starting a service."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def declarations(checkout):
    source = """
import json
from tests.support.discovery.declarations import declaration, sharing_declaration
print(json.dumps([declaration(), sharing_declaration()]))
"""
    legacy, lan = json.loads(
        subprocess.check_output([sys.executable, "-c", source], cwd=checkout)
    )
    disabled = copy.deepcopy(lan)
    disabled["services"]["discovery"]["enabled"] = False
    yield "disabled", disabled, set()
    yield "lan", lan, set()

    scoped = copy.deepcopy(lan)
    settings = scoped["services"]["discovery"]
    settings["sharing"].append({"from": "infra", "to": "dns"})
    yield "dns", scoped, set()

    scoped["networks"]["infra"]["ipv4"] = "10.17.44.0/24"
    settings["revision"] = 2
    settings["exclude"] = ["10.17.44.64/26", "10.17.44.80/28"]
    settings["sharing"][0].update(
        deny=["blocked.local"], deny_ports=[8080], deny_addresses=["10.17.30.42/32"]
    )
    yield "renumber", scoped, set()

    settings = legacy["services"]["discovery"]
    writer = settings.pop("external_publishers")["cluster"]
    writer["fingerprint"] = "b" * 64
    reader = dict(
        network=writer["network"], clients=writer["clients"], fingerprint="a" * 64
    )
    for roles in ({"reader"}, {"writer"}, {"reader", "writer"}):
        value = copy.deepcopy(legacy)
        settings = value["services"]["discovery"]
        settings["sharing"] = []
        if "reader" in roles:
            settings["workload_readers"] = {"reader": reader}
            settings["sharing"].append({"from": "home", "to": "reader"})
        if "writer" in roles:
            settings["external_publishers"] = {"cluster": writer}
            settings["sharing"].append(
                {"from": "cluster", "to": "home", "services": ["_http._tcp"]}
            )
        yield "-".join(sorted(roles)), value, roles


def install_fixture_tls(folder, router, roles):
    """Relocate only absolute installation paths into the private fixture."""
    assert router["peers"] == "/etc/discovery-bridge/peers.json"
    peer_file = folder / "peers.json"
    peers = json.loads(peer_file.read_bytes())
    assert {"writer" if peer["writer"] else "reader" for peer in peers} == roles
    assert len(peers) == len(roles)
    tls = folder / "tls"
    tls.mkdir()
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=fixture",
            "-keyout",
            "key.pem",
            "-out",
            "certificate.pem",
        ],
        check=True,
        cwd=tls,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # The offline configuration check loads a keypair and a trust anchor.
    # The namespace lab separately exercises mutually authenticated connections.
    (tls / "ca.pem").write_bytes((tls / "certificate.pem").read_bytes())
    for peer in peers:
        for key in ("ca", "certificate", "key"):
            assert peer["tls"][key] == f"/etc/discovery-bridge/tls/{key}.pem"
            peer["tls"][key] = str(tls / f"{key}.pem")
    peer_file.write_text(json.dumps(peers))
    router["peers"] = str(peer_file)


def check(checkout, bridge, tmp):
    cli = [sys.executable, "-m", "lanrith"]
    for name, owner, roles in declarations(checkout):
        config = tmp / "config.yaml"
        config.write_text(json.dumps(owner))
        output = tmp / name
        for command in (["validate", config], ["render", config, "--output", output]):
            subprocess.run(
                cli + command, check=True, cwd=checkout, stdout=subprocess.DEVNULL
            )
        folder = output / "etc/discovery-bridge"
        path = folder / "router.json"
        if name == "disabled":
            assert not path.exists()
            print("disabled produced no router manifest")
            continue
        router = json.loads(path.read_bytes())
        assert ("peers" in router) == bool(roles)
        assert (folder / "dns.json").exists() == (name in ("dns", "renumber"))
        if roles:
            install_fixture_tls(folder, router, roles)
            path.write_text(json.dumps(router))
        cmd = [bridge, "--config", path]
        subprocess.run(cmd + ["check"], check=True, stdout=subprocess.DEVNULL)
        effective = json.loads(subprocess.check_output(cmd + ["dry-run"]))
        assert effective["revision"] == router["revision"]
        assert [(p["from"], p["to"]) for p in effective["paths"]] == [
            (p["from"], p["to"]) for p in owner["services"]["discovery"]["sharing"]
        ]
        print(name, "validated and rendered by Lanrith, checked by Rust")


if __name__ == "__main__":
    checkout = Path(sys.argv[1] if len(sys.argv) > 1 else "../lanrith-rust").resolve()
    bridge = Path(
        os.environ.get("BRIDGE_BINARY", "target/debug/discovery-bridge")
    ).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        check(checkout, bridge, Path(tmp))
