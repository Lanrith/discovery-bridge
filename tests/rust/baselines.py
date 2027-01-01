"""Verify the separate router integration and state migration inputs offline."""

import hashlib
import json
import tarfile
import tempfile
from io import BytesIO
from pathlib import Path
import subprocess
import sys


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


router = sys.argv[1] if len(sys.argv) == 2 else "../lanrith-rust"
release = "d4084c5cf44e33e70c110bccbedff5482f434824"
inputs = git(router, "show", release + ":build-inputs.json")
assert (
    hashlib.sha256(inputs).hexdigest()
    == "2c23deaf95a31486dc52e3f61344fb6cadfe0403c0cabcb7aedd0618059a7fa0"
)
bridge = json.loads(inputs)["component_releases"]["discovery-bridge"]
assert bridge["tag"] == "v0.1.17"
assert (
    bridge["source_commit"]
    == git(".", "rev-parse", "v0.1.17^{commit}").decode().strip()
)
assert (
    bridge["files"]["discovery-bridge_0.1.17_amd64.deb"]
    == "f8c6a72df4877e20f27a8c8ab57e5c28a22b7b02c65e59aa500630a48a56baea"
)
fixture = Path("tests/fixtures/identity-state.json")
assert git(".", "show", f"v0.1.18:{fixture}") == fixture.read_bytes()
print("Lanrith v0.1.58 build input pins v0.1.17, state fixture matches v0.1.18")

# Load exactly the pinned platform sources into an isolated tree so Python
# cannot silently import the feature branch or its working configuration.

with tempfile.TemporaryDirectory() as tmp:
    archive = git(
        router, "archive", release, "lanrith", "tests", "examples", "build-inputs.json"
    )
    with tarfile.open(fileobj=BytesIO(archive)) as sources:
        sources.extractall(tmp, filter="data")
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
from lanrith.compiler import render as compiler
from lanrith.contracts.release.release import ReleaseError
from tests.support.discovery.declarations import declaration

original = declaration()
compiler.normalize(original)
probe = declaration()
probe["services"]["discovery"]["sharing"] = [{"from":"home", "to":"dns"}]
try:
    compiler.normalize(probe)
except ReleaseError:
    print("pinned compiler accepted legacy intent and rejected sharing")
else:
    raise AssertionError("legacy compiler accepted scoped sharing")
""",
        ],
        cwd=tmp,
        check=True,
    )
