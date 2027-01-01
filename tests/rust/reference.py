"""Read-only client probes for a provisioned, isolated reference lab."""

import argparse
import ipaddress
import json
import socket
import struct
import subprocess
import time


def encode(name):
    return (
        b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    )


def sample(client, target, ident, label, kind):
    wire = (
        struct.pack("!6H", ident, 0, 1, 0, 0, 0)
        + encode(label)
        + struct.pack("!HH", kind, 1)
    )
    start = time.monotonic_ns()
    client.sendto(wire, target)
    while True:
        remaining = 1 - (time.monotonic_ns() - start) / 1e9
        assert remaining > 0, "late response"
        client.settimeout(remaining)
        reply, peer = client.recvfrom(65535)
        if peer[1] != target[1] or (peer[0] != target[0] and target[1] != 5353):
            continue
        seq, flags, count, answers, _, _ = struct.unpack_from("!6H", reply)
        if seq != ident:
            continue
        assert flags & 0x8000 and not flags & 0x020F and count == 1 and answers
        assert reply[12 : len(wire)] == wire[12:]
        offset = len(wire)
        assert (
            reply[offset : offset + len(encode(label))].lower() == encode(label).lower()
        )
        rrtype, rrclass, ttl, size = struct.unpack_from(
            "!HHIH", reply, offset + len(encode(label))
        )
        assert (
            rrtype == kind
            and rrclass == 1
            and 0 < ttl <= (5 if target[1] == 5353 else 10)
        )
        offset += len(encode(label)) + 10
        data = reply[offset : offset + size]
        assert len(data) == size
        if kind in (1, 28):
            assert len(data) == (4 if kind == 1 else 16)
        if kind == 33:
            assert struct.unpack_from("!H", data, 4)[0] == 631
        return (time.monotonic_ns() - start) / 1e6


def warm(mode, local, server, cycle):
    mdns = mode == "mdns"
    suffix = "local" if mdns else "devices.example.test"
    target = ("224.0.0.251", 5353) if mdns else (server, 53)
    timings = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((local, 0))
        if mdns:
            client.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local)
            )
            client.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        for number in range(30):
            for kind in [1, 28, 33, 16] if number < 10 else [1, 28, 33]:
                label = f"unit{number:02d}"
                if kind in (33, 16):
                    label += "._ipp._tcp"
                ident = 1 + len(timings) + 100 * cycle
                timings.append(
                    sample(client, target, ident, label + "." + suffix, kind)
                )
    assert len(timings) == 100
    timings.sort()
    print(
        json.dumps(
            dict(
                path=mode,
                cycle=cycle,
                p50_ms=timings[49],
                p95_ms=timings[94],
                max_ms=timings[-1],
            )
        ),
        flush=True,
    )
    assert timings[94] <= (250 if mdns else 100)


def cluster():
    def get(resource):
        data = subprocess.check_output(
            [
                "kubectl",
                "--context",
                "discovery-lab",
                "-n",
                "discovery-lab",
                "get",
                resource,
                "-o",
                "json",
            ]
        )
        return json.loads(data)["items"]

    pods = get("pods")
    controllers = [
        p for p in pods if p["metadata"]["labels"].get("app") == "controller"
    ]
    assert len(controllers) == 1
    pod = controllers[0]
    assert pod["status"]["phase"] == "Running" and not pod["spec"].get("hostNetwork")
    containers = {c["name"]: c for c in pod["spec"]["containers"]}
    assert set(containers) == {"controller", "responder", "admission"}
    assert all(c["ready"] for c in pod["status"]["containerStatuses"])
    assert not containers["controller"].get("volumeMounts")
    assert pod["spec"]["securityContext"]["runAsNonRoot"]
    for c in containers.values():
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert not c["securityContext"]["allowPrivilegeEscalation"]
    assert len(get("ciliumnetworkpolicies")) >= 2
    print("Pod readiness, isolation settings and policy presence checked")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("job", choices=("wifi", "warm", "endurance", "cluster"))
    p.add_argument("--local", type=ipaddress.IPv4Address)
    p.add_argument("--dns", type=ipaddress.IPv4Address)
    p.add_argument("--interface")
    args = p.parse_args()
    if args.job == "cluster":
        cluster()
    else:
        assert args.local and args.dns
        if args.job == "wifi":
            link = subprocess.check_output(["iw", "dev", args.interface, "link"])
            assert b"Connected to" in link
            route = subprocess.check_output(
                ["ip", "route", "get", str(args.dns), "from", str(args.local)]
            )
            assert b"dev " + args.interface.encode() + b" " in route
        start = time.monotonic()
        for cycle in range(60 if args.job == "endurance" else 1):
            warm("dns", str(args.local), str(args.dns), cycle)
            warm("mdns", str(args.local), str(args.dns), cycle)
            if args.job == "endurance":
                deadline = start + 60 * (cycle + 1)
                assert time.monotonic() < deadline
                time.sleep(deadline - time.monotonic())
