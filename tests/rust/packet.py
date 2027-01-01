"""Self-contained synthetic wire fixture, executed in private namespaces."""

from contextlib import ExitStack
import select
import socket
import struct
import sys
import time


def name(s):
    return b"".join(bytes([len(x)]) + x.encode() for x in s.split(".")) + b"\0"


def record(n, kind, value):
    return name(n) + struct.pack("!HHIH", kind, 1, 120, len(value)) + value


def query(n, kind, seq=0, flags=0):
    return (
        struct.pack("!6H", seq, flags, 1, 0, 0, 0)
        + name(n)
        + struct.pack("!HH", kind, 1)
    )


def receive(stream, length):
    data = b""
    while len(data) < length:
        part = stream.recv(length - len(data))
        assert part
        data += part
    return data


if sys.argv[1] in ("capacity", "pressure"):
    server = ("127.0.0.1", 10054)

    def ask(host, ident, rcode, expected):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            start = time.monotonic()
            client.sendto(query(host, 1, ident, flags=0x0100), server)
            reply, peer = client.recvfrom(4096)
            elapsed = time.monotonic() - start
            seq, flags, _, answers, _, _ = struct.unpack("!6H", reply[:12])
            assert peer == server and seq == ident and flags & 0x8000
            assert flags & 15 == rcode and answers == int(expected is not None)
            if expected:
                assert socket.inet_aton(expected) in reply
            print("adapter", host, "rcode", rcode, "seconds", round(elapsed, 3))

    if sys.argv[1] == "pressure":
        with socket.create_connection(server, 2) as pending:
            for seq in range(16):
                wire = query(f"held{seq}.devices.example.test", 1, seq, flags=0x0100)
                pending.sendall(struct.pack("!H", len(wire)) + wire)
            readable, _, _ = select.select([pending], [], [], 0.3)
            assert not readable, "Unbound returned a cold question before the load test"
            print("16 private lookups pending through Unbound")
            ask("synthetic.default.svc.cluster.local", 18, 0, "203.0.113.27")
        sys.exit()

    with ExitStack() as sockets:
        upstream = sockets.enter_context(socket.create_server(("127.0.0.1", 10058)))
        upstream.settimeout(2)
        active = []
        with socket.create_connection(server, 2) as pending:
            for seq in range(16):
                wire = query(f"silent{seq}.devices.example.test", 1, seq, flags=0x0100)
                pending.sendall(struct.pack("!H", len(wire)) + wire)
                client, _ = upstream.accept()
                client = sockets.enter_context(client)
                client.settimeout(2)
                size = struct.unpack("!H", receive(client, 2))[0]
                assert receive(client, size) == wire
                active.append(client)
            print("held 16 private questions at the controlled upstream")
            ask("overflow.devices.example.test", 17, 2, None)
            ask("synthetic.default.svc.cluster.local", 18, 0, "203.0.113.27")
        # A disconnected client must release every upstream stream and slot.
        for client in active:
            assert client.recv(1) == b""
        ask("studio.local", 19, 0, "192.0.2.42")
    sys.exit()


if sys.argv[1] == "pipeline":
    with socket.create_connection(("127.0.0.1", 10053), 8) as stream:
        start = time.monotonic()
        for seq, host in enumerate(("missing", "studio"), 1):
            wire = query(host + ".devices.example.test", 1, seq)
            stream.sendall(struct.pack("!H", len(wire)) + wire)
        for expected in (2, 1):
            size = struct.unpack("!H", receive(stream, 2))[0]
            seq, flags, _, answers, auth, _ = struct.unpack(
                "!6H", receive(stream, size)[:12]
            )
            elapsed = time.monotonic() - start
            assert seq == expected and flags == 0x8400
            if seq == 1:
                assert 6 <= elapsed <= 6.25 and answers == 0 and auth == 1
            else:
                assert elapsed < 0.1 and answers == 1
            print("TCP", seq, round(elapsed, 3))
    sys.exit()

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("", 5353))
group = ("224.0.0.251", 5353)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
sock.setsockopt(
    socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group[0]) + bytes(4)
)
instance = "Studio._ipp._tcp.local"
address = socket.inet_aton("192.0.2.42")
service = struct.pack("!HHH", 0, 0, 631) + name("studio.local")
txt = b"\x08rp=queue\x03x=\xff"
records = [
    record("_ipp._tcp.local", 12, name(instance)),
    record(instance, 33, service),
    record(instance, 16, txt),
    record("studio.local", 1, address),
    record("42.2.0.192.in-addr.arpa", 12, name("studio.local")),
]
if sys.argv[1] == "cold":
    host = sys.argv[2] + ".local"
    deadline = time.monotonic() + 15
    first_aaaa = None
    while True:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        wire, peer = sock.recvfrom(9000)
        assert time.monotonic() <= deadline, "no cold lookup on the source LAN"
        if peer[0] != "192.0.2.1":
            continue
        if wire.endswith(query(host, 28)[12:]) and first_aaaa is None:
            first_aaaa = time.monotonic()
        if wire.endswith(query(host, 1)[12:]):
            if sys.argv[2] != "cold":
                assert first_aaaa is not None, "A arrived before the initial AAAA"
                elapsed = time.monotonic() - first_aaaa
                # The first mDNS packet follows the start of the native deadline.
                assert elapsed >= 5.75, "DNS64 bypassed the silent AAAA window"
                print("DNS64", host, "AAAA to A seconds", round(elapsed, 3))
            sock.sendto(
                struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + record(host, 1, address),
                group,
            )
            break
elif sys.argv[1] == "source":
    sock.sendto(
        struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records), group
    )
else:
    start = time.monotonic()
    needed = [name(instance), service, txt, address]
    sock.settimeout(0.2)
    while needed and time.monotonic() - start < 5.3:
        sock.sendto(query("_ipp._tcp.local", 12), group)
        try:
            wire, peer = sock.recvfrom(9000)
        except TimeoutError:
            continue
        if peer[0] == "198.51.100.1" and wire[2:4] == b"\x84\x00":
            needed = [value for value in needed if value not in wire]
        time.sleep(0.01)
    assert not needed, needed
    print("LAN printer resolved", round(time.monotonic() - start, 3))
