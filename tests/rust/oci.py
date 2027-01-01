"""Assemble and verify a local multi-platform OCI layout from two Podman archives."""

import hashlib
from io import BytesIO
import json
from pathlib import Path
import tarfile


def write(archive, name, payload):
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    archive.addfile(info, BytesIO(payload))


def blob(archive, descriptor):
    digest = descriptor["digest"]
    algorithm, key = digest.split(":")
    assert algorithm == "sha256" and key.isalnum()
    payload = archive.extractfile(f"blobs/sha256/{key}").read()
    assert (
        hashlib.sha256(payload).hexdigest() == key
        and len(payload) == descriptor["size"]
    )
    if digest not in written:
        write(out, f"blobs/sha256/{key}", payload)
        written.add(digest)
    return payload


written = set()
index = {
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": [],
}
with tarfile.open("dist/discovery-bridge.oci.tar", "w") as out:
    for arch in ("amd64", "arm64"):
        root = Path("dist", arch)
        with tarfile.open(root / "image.oci.tar") as image:
            [descriptor] = json.load(image.extractfile("index.json"))["manifests"]
            body = json.loads(blob(image, descriptor))
            config = json.loads(blob(image, body["config"]))
            assert config["architecture"] == arch and config["os"] == "linux"
            assert config["config"]["User"] == "65532:65532"
            found = False
            for layer in body["layers"]:
                raw = blob(image, layer)
                with tarfile.open(fileobj=BytesIO(raw)) as files:
                    for item in files:
                        if item.name.lstrip("./") == "usr/bin/discovery-bridge":
                            assert item.isfile() and item.mode & 1
                            assert (
                                files.extractfile(item).read()
                                == (root / "discovery-bridge").read_bytes()
                            )
                            found = True
            assert found
            descriptor["platform"] = {"os": "linux", "architecture": arch}
            index["manifests"].append(descriptor)
            print(arch, descriptor["digest"])
    write(out, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    write(out, "index.json", json.dumps(index, separators=(",", ":")).encode())
