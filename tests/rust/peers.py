"""Synthetic mTLS credentials and scoped reader/writer checks for the private lab."""

import hashlib
import json
import socket
import ssl
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/run")
CA = ROOT / "ca.pem"


def credentials(name):
    return dict(ca=str(CA), certificate=f"/run/{name}.pem", key=f"/run/{name}.key")


def openssl(*args):
    subprocess.run(["openssl", *args], cwd=ROOT, check=True, capture_output=True)


def provision():
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-nodes",
        "-subj",
        "/CN=fixture-ca",
        "-days",
        "1",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    peers = []
    for name in ("router", "apps", "reader", "companion"):
        openssl(
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            f"/CN={name}",
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
        )
        (ROOT / "ext").write_text(
            f"subjectAltName=DNS:{name}\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
        )
        openssl(
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
        )
        if name == "router":
            continue
        der = ssl.PEM_cert_to_DER_cert((ROOT / (name + ".pem")).read_text())
        peers.append(
            dict(
                scope=name,
                writer=name == "apps",
                tls=credentials("router"),
                listen="127.0.0.1:" + ("9444" if name == "apps" else "9443"),
                clients=["127.0.0.1/32"],
                fingerprint=hashlib.sha256(der).hexdigest(),
            )
        )
    peers[-1].update(listen="203.0.113.1:9443", clients=["203.0.113.42/32"])
    (ROOT / "peers.json").write_text(json.dumps(peers))
    p = json.loads((ROOT / "lab.json").read_text())
    p.update(
        peers="/run/peers.json",
        workloads=["reader", "companion"],
        diagnostics=dict(
            socket="/run/status.sock", uid=0, sources=["devices", "office"]
        ),
        producers=[dict(id="apps", prefixes=["2001:db8:3::/64"])],
    )
    for source, dest, service in (
        ("devices", "reader", "_ipp._tcp"),
        ("devices", "companion", "_ipp._tcp"),
        ("apps", "reader", "_http._tcp"),
    ):
        p["sharing"].append(
            {
                "from": source,
                "to": dest,
                "endpoints": ["v4", "v6"],
                "services": [service],
            }
        )
    (ROOT / "lab.json").write_text(json.dumps(p))


def call(name, op, port, scope):
    ctx = ssl.create_default_context(cafile=CA)
    ctx.set_alpn_protocols(["discovery-bridge/2"])
    ctx.load_cert_chain(f"/run/{name}.pem", f"/run/{name}.key")
    with socket.create_connection(("127.0.0.1", port), 2) as stream:
        with ctx.wrap_socket(stream, server_hostname="router") as sock:
            body = json.dumps(
                dict(schema=2, nonce="fixture", operation=op, scope=scope)
            ).encode()
            sock.sendall(struct.pack("!I", len(body)) + body)
            with sock.makefile("rb") as reader:
                try:
                    prefix = reader.read(4)
                except ConnectionResetError:
                    return None
                if not prefix:
                    return None
                return json.loads(reader.read(struct.unpack("!I", prefix)[0]))


def check():
    now = int(time.time() * 1000)
    entry = dict(
        resource="speed-42",
        port_id="http",
        label="Speed Test",
        service="_http._tcp",
        subtypes=[],
        host="speed.local.",
        port=80,
        addresses=["2001:db8:3::22"],
        txt=[list(b"path=/")],
        ready=True,
        issued=now,
        expires=now + 15000,
    )
    version = dict(generation=1, session="writer", revision=1, policy=1)
    registration = {"Register": dict(producer="apps", version=version, entries=[entry])}
    assert not call("reader", registration, 9443, "reader")
    assert not call("reader", registration, 9444, "apps")
    assert not call("reader", "Catalog", 9443, "other")
    assert call("apps", registration, 9444, "apps")["accepted"]
    assert not call("apps", registration, 9444, "apps")["accepted"]

    def ports():
        reply = call("reader", "Catalog", 9443, "reader")
        assert reply["nonce"] == "fixture" and reply["view"]["audience"] == "reader"
        return sorted(
            f["record"]["data"]["Srv"]["port"]
            for _, f in reply["view"]["records"]
            if "Srv" in f["record"]["data"]
        )

    assert ports() == [80, 631]
    version["revision"] = 2
    registration["Register"]["entries"].append(
        dict(entry, resource="bad", addresses=["198.51.100.20"])
    )
    assert not call("apps", registration, 9444, "apps")["accepted"]
    assert ports() == [80, 631]
    registration["Register"]["entries"] = []
    assert call("apps", registration, 9444, "apps")["accepted"]
    assert ports() == [631]
    print("authenticated replacement, denial, replay and withdrawal passed")


if __name__ == "__main__":
    provision() if sys.argv[1] == "provision" else check()
