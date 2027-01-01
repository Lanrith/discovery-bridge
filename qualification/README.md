# Discovery qualification

[The matrix](matrix.json) follows AC01 through AC35 in the [specification](../docs/DISCOVERY_AGENT.md#12-acceptance-criteria). [The regression register](regressions.md) maps the fifteen groups from section 14. [Local results](local.json) identify the clean source revision used to build the unsigned candidate and the separate compiler revision. The evidence commit changes documentation only. A component test, a warm retry or a synthetic Pod cannot qualify a complete criterion.

## Reproduction

Run `make check test fuzz` with the pinned toolchain. The randomized suite uses 2,048 cases per property with seed 42676 and a three-minute process timeout. The isolated lab needs a Linux host supporting user, mount and network namespaces, iproute2, dbus-daemon, OpenSSL, Python 3 and dig. Install the development dependencies in the [build guide](../docs/RUST.md). The lab builds an Avahi binary for the root-mapped test namespace. Keep that binary out of distribution packages.

| Command | What it measures |
| --- | --- |
| `make lab` | Combined mode, private source, office and workload networks, D-Bus, Avahi, packet checks, scoped peers, DNS and reload |
| `make split-lab` | Same synthetic network with separate publisher, collector and DNS processes |
| `SPLIT=1 make resolver-lab` | CoreDNS cold A and reverse, first AAAA through Unbound, cached CoreDNS AAAA, then a fresh AAAA through the adapter and a concurrent load test |
| `SPLIT=1 COLD_COREDNS=1 make resolver-lab` | Require the very first AAAA through CoreDNS to succeed without warming Unbound |
| `make baselines` | Verify the pinned Lanrith build input, prior compiler behaviour and v0.1.18 state fixture |
| `make compiler-test` | Run the companion Lanrith CLI and Rust checker for disabled, LAN, DNS, renumbered, reader-only, writer-only and combined configurations |
| `kubectl kustomize examples/flux/discovery` | Render the suspended lab resources without contacting a cluster |

The resolver commands use unbound and coredns on PATH. UNBOUND, UNBOUND_LIBS and COREDNS can point to local isolated copies. Set BRIDGE_BINARY to the candidate executable to test a packaged build. The packet observer runs inside the new network namespace and retains counts only. It does not inspect the host's network. Each network run starts from empty state. The cold AAAA fixture uses a fresh hostname, withholds all AAAA data and verifies that the A question arrives after the native observation window. The stricter CoreDNS mode fails immediately on a failed first response. The successful cached lookup in the default mode cannot qualify AC19.

The Unbound fixture permits 64 incoming and outgoing TCP streams. The ordinary lookup is checked during 16 pending private lookups through Unbound. A separate controlled upstream counts all 16 requests, holds them open during an overflow and an ordinary query, and checks cancellation when the TCP client disconnects. These synthetic IPv4 results leave the IPv6 controller, real cluster and full overload trials open. Set LANRITH and LANRITH_PYTHON for a separate compiler checkout and virtual environment as described in the build guide.

The manual [lab workflow](../.github/workflows/qualification.yml) selects dedicated native Linux runners by architecture and trial. The reference client expects a preprovisioned isolated lab. Set DISCOVERY_LAB_CLIENT to its IPv4 address and DISCOVERY_LAB_DNS to the direct authority. For the Wi-Fi trial set DISCOVERY_LAB_WIFI to its associated interface. Populate unit00 through unit29 on the devices link, each with an identically labelled IPP instance on 631. The warm probe sends one hundred distinct questions per path. The endurance client repeats that series each minute for an hour. The lab must independently generate registration renewals and link churn, count withdrawals and measure resource use as specified in section 13. This client alone cannot qualify AC27. The cluster check uses a read-only discovery-lab kubectl context and inspects the synthetic controller, sidecars and Cilium policy presence. It does not install workloads or test their rescheduling. The workflow has not run on dedicated hardware.

## Evidence and release gates

`cargo xtask verify` checks rustc, shipped registry bytes, matrix titles and the exact regression assignments for every row. `make qualify` runs both tiers even when one fails. Standalone requires AC01 through AC28. Lanrith requires all 35. A known failure in the matrix must be resolved and reviewed before that row is eligible. Missing runs stay unverified. No command here publishes a release.

Supply reviewed reports in a separate directory with `cargo xtask qualify --tier standalone --evidence PATH` or use the lanrith tier. For each criterion supply ACnn-amd64.json and ACnn-arm64.json. Each document must specify id, status, revision (the candidate Git HEAD), architecture, a positive numeric policy revision, topology, clients, resolvers, expected, observed, timing, peaks and the regression IDs from the matrix. Include the basenames of two distinct, nonempty regular files for the artifact and report in that directory with their lowercase SHA-256 digests in sha256 and report_sha256. Do not include raw credentials, production names, TXT or packet dumps. A pass requires both matching files and a clean candidate tree. A hash verifies the bytes supplied. Independent review must verify the trial, environment and provenance. The local evidence summary cannot unlock these gates.
