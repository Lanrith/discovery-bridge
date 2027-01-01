# Rust Discovery Bridge candidate

The [discovery specification](DISCOVERY_AGENT.md) defines the release contract. This working tree is an unsigned development candidate. [Local evidence](../qualification/local.json) records partial checks and the cold CoreDNS failure. Keep the deployed bridge and its recovery artifacts until qualification and rollback are demonstrated.

## Build and inspect

Use Linux with Rust 1.101.0, Cargo, rustfmt, Clippy and a C toolchain. The build uses the checked-in Cargo.lock. The native package also needs GNU make, patch, tar, ar, pkg-config, curl, libtool, and the development headers for libcap, libdaemon, D-Bus, expat and systemd. The Debian 13 builder is in [packaging/rust](../packaging/rust/Containerfile.debian).

```sh
cargo fetch --locked
make check test fuzz
make build
target/release/discovery-bridge --config examples/lab.json check
target/release/discovery-bridge --config examples/lab.json dry-run
make artifacts
```

`make audit` requires cargo-audit with a current advisory database. `make baselines` reads the local v0.1.17 and v0.1.18 Git objects and the sibling Lanrith checkout. It exercises the old compiler in a temporary tree.

`make artifacts` builds a native candidate package. Check its manifest with `sha256sum -c SHA256SUMS` inside the architecture directory in dist. CI builds both architectures on native runners and assembles the OCI index with `make container`. The container has a numeric unprivileged user and contains the bridge executable for workload roles. The Avahi daemon belongs in the Debian package. The manual candidate workflow is separate from release qualification.

The managed Avahi build checks the upstream 0.8 tarball digest before applying [the patch](../packaging/avahi/probe-only.patch). Its D-Bus version suffix must advertise discovery-probe-v2. The dedicated daemon runs with DISCOVERY_PASSIVE_BROWSER set. Browsers are passive, the collector sends budgeted questions, and Avahi handles uniqueness probes and conflict state. Probe-only groups cannot schedule normal answers. The collector sends answers and withdrawals using the current graph and confirmed receipts. Do not enable this override on a general-purpose Avahi installation. The upstream source still needs a distribution security review and backport checks before use outside an isolated lab.

## Configuration and roles

[examples/lab.json](../examples/lab.json) declares a single path from devices to office. Names, addresses and interfaces are synthetic. An empty sharing list grants nothing. Add explicit source and destination pairs for DNS views, workloads and registration producers. A services list limits a grant to the listed types and their dependencies. A hosts_only rule omits services. Endpoints select eligible address families. A DNS listener belongs to one audience, including all its also_listen bindings. Clients are source prefixes. Use separate listener addresses and resolver caches for separate audiences.

`check` validates the router manifest and referenced peer credentials and translator profiles. `dry-run` prints the effective paths and limits. Neither command opens listeners. Enrol each role that owns mutable state exactly once on protected persistent storage. An example for a throwaway standalone lab follows.

```sh
state=$(mktemp -d)
target/release/discovery-bridge --state "$state/router.db" enroll
target/release/discovery-bridge --config examples/lab.json --state "$state/router.db" run
```

The last command needs the managed D-Bus service and the named test interfaces. Use the private namespace tests below on a development host. Standalone run combines collection, publication and DNS. SIGHUP checks a strictly increasing configuration revision and validates the files before stopping the old listeners. A valid change currently rebuilds all attachments. A malformed revision leaves the running policy active. A subsequent bind error can still interrupt service.

The packaged split roles use distinct system users. The collector owns the database at /var/lib/discovery-bridge-collector/discovery.db. The publisher owns the D-Bus entry groups. The DNS frontend uses /etc/discovery-bridge/dns.json in the service namespace. Each IPC server verifies the Unix peer UID. Both DNS and probe messages carry schema and policy revision. A probe channel is bound to its attachment generation and serial. A closed channel drops that session. Install matching router and DNS manifests before starting the split units. Stop the collector before replacing the publisher or changing the split configuration, then start the publisher, collector and DNS frontend in order. Keep the combined unit stopped. The systemd account separation and boot order still require an installed Debian image test.

Remote APIs are off without peers. [The lab provisioning code](../tests/rust/peers.py) shows separate certificate fingerprints, client ranges, scope names and listener roles. Use operator-managed credentials, explicit CA trust and a server name that matches its certificate. Each connection negotiates discovery-bridge/2 with mTLS, carries one four-byte big-endian length followed by a JSON request and receives a framed reply. The limit is 1 MiB. A schema mismatch, wrong role or TLS failure closes the request. The register command submits one full replacement. An empty valid replacement withdraws that producer. The kubernetes role reads configured Service and EndpointSlice evidence every five seconds. The selected Service UID and authorised VIP list are pinned in its configuration.

A trusted issuer must supply short-lived workload admission. The admit role uses the Pod API and local attachment checks, with separate credentials from the responder. The broker takes its PID and process start binding from a trusted local configuration. It enters the target namespace on a dedicated thread and retains every socket. The adapter binds loopback, sends admitted host questions to the scoped reader, and forwards managed and private zones to their own upstreams. It limits private and admitted host queries to 16 combined so ordinary DNS retains capacity. Each disconnected client releases its outstanding forwarding requests. See [workload fixtures](../tests/rust/workload.py). A deployment must restrict writes to all configuration, admission and translator sample files. Sample times use Unix milliseconds. The router polls the configured sample file every two seconds and checks the expected profile and mapping evidence. Actual TAYGA and return-route sampling must be supplied by a trusted observer.

To inspect authorised status use `discovery-bridge status /run/discovery-bridge/status.sock UID` with the actual configured path and collector UID. Socket permissions and peer identity must both admit the caller. The report includes scoped device details. Do not publish it as metrics or attach the raw response to qualification reports.

## Integration work

The companion Lanrith compiler change is `e6d9a613eec7d031277396954ba086bd32ed1580`, based on `7e0ce1151f3377d2eab5ab93b483b82350e8ec4c`. Check out that revision in a separate directory with its Python dependencies installed. Run `make compiler-test LANRITH=/path/to/checkout LANRITH_PYTHON=/path/to/venv/bin/python3` to validate and render seven synthetic owner configurations. The test runs the Rust checker on each enabled manifest. It relocates the peer file and provisions disposable TLS material inside a temporary directory. The namespace lab tests the actual wire protocol.

The compiler opts in with `services.discovery.sharing`. An empty list grants nothing. Omitting the key retains the legacy compiler path and requires the matching legacy package. The lab fixture uses `infra` for the network key because Lanrith limits it to 12 characters. Its DNS view is named `infrastructure`. The scoped compiler currently supports one DNS audience, one workload reader and one producer. The platform package pin remains unchanged. A signed image assembled from existing pins cannot exercise the new protocol.

[Flux lab resources](../examples/flux/lab.yaml) are suspended. Render locally with `kubectl kustomize examples/flux/discovery`. The isolated lab needs its own Git source, namespace, scoped reconciler, disposable IPv6 test network and registry mirror. Supply DISCOVERY_DIGEST and CLIENT_DIGEST as 64 hex digits and SPEED_SERVICE_UID as the UID of the test LoadBalancer Service named speed. The selected external port is named http. Provision separate reader and writer TLS secrets and pre-enrolled, single-writer persistent claims for reader.db and writer.db with UID 65532 access. The controller container has no mounted credentials. The admission container alone receives a projected Kubernetes token in that Pod. Cilium rules act at Pod scope. A real cluster still has to verify loopback, credential boundaries, readiness, rescheduling and denial paths.

## Migration and recovery

1. Preserve a verified copy of the prior executable, configuration, identities database and feed state. Quiesce every old publisher and take a consistent SQLite backup with its committed WAL data. Keep the originals offline and unchanged.
2. Enrol a separate empty v2 state file and run `discovery-bridge --config router.json --state new.db migrate stopped-copy.db`. The importer maps v0.1.18 reservations and counters to configured destinations. It imports no active records. Producer and reader replay history requires its own trusted enrolment or restore. The importer cannot convert the old feed generation file.
3. Test unique and colliding names, restart, replay rejection and withdrawal on an isolated canary. Never start both publishers on one multicast domain. Missing or damaged state must block startup. Restore trusted files with all writers stopped. Do not automatically create a replacement database.
4. Rehearse stopping the new roles and restoring the prior matching package, policy and preserved state before enabling any wider change. Reverse conversion of new reservations and watermarks is incomplete. A rollback with live producers is unqualified.

The original Go sources remain available. Run `make legacy-test` for the fallback race suite. The historical container recipe is in [packaging/legacy](../packaging/legacy/Containerfile). Use the archived v0.1.18 tree for its original release process. The Rust entry points do not require Go. Removal requires all 35 criteria, state migration and verified rollback without duplicate publication.

## Verification

See [the qualification guide](../qualification/README.md). Outstanding implementation work includes complete continuation and QU handling, isolation and fair deferral at batch limits, local workload conflict reporting, complete translator observation, bounded diagnostic event aggregation and production credential rotation. The current candidate does not establish the full failure, latency or security properties in the specification.
