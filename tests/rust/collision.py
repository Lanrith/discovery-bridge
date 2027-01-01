"""A client link owns the original host name. Follow the imported SRV and A."""

import re
import socket
import struct
import time


def name(text):
    return b"".join(bytes([len(s)]) + s for s in text.split(b".")) + b"\0"


group = ("224.0.0.251", 5353)
local = name(b"studio.local")
remote = name(b"Studio._ipp._tcp.local")
answer = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
address = socket.inet_aton("198.51.100.42")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
    source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    source.bind(("", 5353))
    source.sendto(
        answer + local + struct.pack("!HHIH", 1, 0x8001, 120, 4) + address, group
    )
    time.sleep(0.25)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    client.settimeout(0.2)
    deadline = time.monotonic() + 5
    owner, kind = remote, 33
    while time.monotonic() < deadline:
        q = (
            struct.pack("!6H", 3201, 0, 1, 0, 0, 0)
            + owner
            + struct.pack("!HH", kind, 1)
        )
        client.sendto(q, group)
        try:
            wire, peer = client.recvfrom(9000)
        except TimeoutError:
            continue
        if peer[0] != "198.51.100.1" or wire[:2] != q[:2]:
            continue
        assert wire[12 : len(q)] == q[12:]
        assert wire[len(q) :].startswith(owner)
        pos = len(q) + len(owner)
        rrtype, rrclass, ttl, size = struct.unpack_from("!HHIH", wire, pos)
        assert rrtype == kind and rrclass == 1 and 0 < ttl <= 5
        data = wire[pos + 10 : pos + 10 + size]
        if kind == 33:
            assert data[:6] == struct.pack("!HHH", 0, 0, 631)
            assert re.fullmatch(rb"\x13studio-[a-f0-9]{12}\x05local\x00", data[6:]), (
                data
            )
            owner, kind = data[6:], 1
        else:
            assert data == socket.inet_aton("192.0.2.42")
            print(
                "collision preserved the instance, rewrote SRV and resolved its alias"
            )
            break
    else:
        raise AssertionError("alias did not resolve")
