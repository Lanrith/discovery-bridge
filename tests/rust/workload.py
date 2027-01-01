"""Fixture authority for two isolated attachment modes."""

import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

from peers import credentials


def configure(pid):
    identity = dict(
        uid="fixture",
        node="local",
        sandbox="isolated",
        interface="eth0",
        index=socket.if_nametoindex("eth0"),
        namespace_inode=os.stat("/proc/self/ns/net").st_ino,
        addresses=["203.0.113.42"],
        audience="companion",
    )
    now = int(time.time() * 1000)
    lease = dict(identity=identity, issued=now, expires=now + 30000, allowed=True)
    Path("/run/admission.json").write_text(json.dumps(lease))
    peer = dict(
        tls=credentials("companion"),
        hostname="router",
        scope="companion",
        address="203.0.113.1:9443",
    )
    workload = dict(identity=identity, admission="/run/admission.json", peer=peer)
    Path("/run/responder.json").write_text(json.dumps(workload))
    stat = Path(f"/proc/{pid}/stat").read_text()
    proc = dict(pid=int(pid), start_ticks=int(stat.rsplit(")", 1)[1].split()[19]))
    Path("/run/broker.json").write_text(json.dumps(dict(workload, process=proc)))
    adapter = dict(
        workload=workload,
        listen="127.0.0.1:10054",
        ordinary="203.0.113.1:10056",
        private="203.0.113.1:10055",
        managed=[],
        zones=["devices.example.test."],
        timeout_ms=2000,
    )
    Path("/run/adapter.json").write_text(json.dumps(adapter))
    # Hold precisely 16 private questions at a fixture socket. Keep the ordinary
    # route on the same CoreDNS instance as the live resolver test.
    adapter.update(private="127.0.0.1:10058")
    Path("/run/adapter-capacity.json").write_text(json.dumps(adapter))


def question(expect):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.settimeout(1)
        query = (
            struct.pack("!6H", 123, 0, 1, 0, 0, 0) + b"\x06studio\x05local\0\0\1\0\1"
        )
        s.sendto(query, ("224.0.0.251", 5353))
        try:
            data, _ = s.recvfrom(9000)
        except TimeoutError:
            assert not expect
            print("broker termination stopped answers")
            return
        assert (
            expect
            and data[:2] == query[:2]
            and data.endswith(socket.inet_aton("192.0.2.42"))
        )
        print("workload response received")


if sys.argv[1] == "config":
    configure(sys.argv[2])
else:
    question(sys.argv[1] == "answer")
