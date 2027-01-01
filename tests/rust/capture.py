"""Inspect synthetic outgoing mDNS in the private namespace, retaining only counts."""

from collections import Counter
from pathlib import Path
import socket
import struct
import time

counts = Counter()
tokens = 20
last = time.monotonic()
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as capture:
    capture.settimeout(0.1)
    Path("/run/checking").touch()
    while not Path("/run/finished").exists():
        try:
            data, (link, _, direction, *_) = capture.recvfrom(65535)
        except TimeoutError:
            continue
        if link not in ("devices", "office") or direction != socket.PACKET_OUTGOING:
            continue
        if data[12:14] != b"\x08\x00" or data[23] != 17:
            continue
        offset = 14 + (data[14] & 15) * 4
        source, dest, length = struct.unpack_from("!HHH", data, offset)
        if source != 5353 or dest != 5353:
            continue
        assert data[22] == 255 and length + offset - 14 <= 9000
        wire = data[offset + 8 : offset + length]
        _, flags, questions, answers, proposals, _ = struct.unpack_from("!6H", wire)
        if flags & 0x8000:
            assert link == "office" and answers
            counts["responses"] += 1
        elif proposals:
            assert link == "office"
            counts["probes"] += 1
        else:
            assert link == "devices" and questions
            now = time.monotonic()
            tokens = min(20, tokens + (now - last) * 20) - 1
            assert tokens >= -0.2
            last = now
            counts["queries"] += 1
assert all(counts[key] for key in ("queries", "responses", "probes"))
print("captured outgoing mDNS", dict(counts))
