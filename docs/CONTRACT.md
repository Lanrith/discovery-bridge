# Compatibility contract

The Go port preserves DNS-SD behavior, the HTTP feed and the SQLite schema.
Installation configuration supplies network ranges, interface names, opt-in
labels, translation settings and filesystem locations.

## Discovery

Records have a source link and an independent expiry. Withdraw records when
their source lease expires or a goodbye arrives. Keep PTR/SRV/TXT/address chains
within one source. Withhold ambiguous original hostnames and incomplete service
instances. Unknown observed types and subtypes remain discoverable.

Avahi browser events are hints with no renewable TTL. Export requires matching
wire evidence on the same interface generation and transport family. A cached
hint cannot renew an expired packet observation. Lose all hints when Avahi's
D-Bus owner changes, its running state ends or a bounded event queue overflows.
Observe kernel-reassembled raw UDP copies without competing for Avahi's unicast
port. Require receive metadata, hop 255, UDP port 5353 and valid checksums.
Queued observations retain their receive timestamps. A delayed packet cannot
renew an expired observation or undo a newer cache flush on another family.

Retain known-answer suppression, cache-flush ownership, QU questions, legacy
unicast replies, family-specific multicast history and bounded packet sizes.
Questions and answers sent by pods never become LAN advertisements or catalog
observations. Pod access requires its configured opt-in label and an independent
operator rule matching namespace, service account and workload labels.

NAT64 synthesis requires a ready translator. NAT46 A records require an existing
ready mapping with matching installed and acknowledged generations. Discovery
never allocates mappings or changes application access policy. Native records
remain available when translation is unavailable.

## Feed and publication

Optional discovery DNS and its separate read-only native query protocol use
schema 1. These are advertised as `discovery_dns_schema` and
`native_query_schema` in release compatibility metadata. Neither changes the
leased pod catalog, publication protocol or persistent SQLite schema.
See [Discovery DNS](DISCOVERY_DNS.md) for authority, expiry and deployment scope.

HTTP catalog envelopes use schema 1 with `generation`, `policy_revision`,
`nonce`, `unique_rrsets` and `snapshot`. Snapshots carry `epoch`, `revision`,
`issued_at`, `valid_until` and `records`; snapshot schema 2 supports translated
records with `native_id`. Preserve source policy, byte/record bounds, replay
rejection and both wall-clock and monotonic expiry. A renewal must not extend an
already observed record beyond its actual source lifetime.

Keep catalog, lookup and Service publication as separate admitted operations.
Service publication requires explicit selection, ready endpoints, an admitted
LoadBalancer address and the external Service port. Ownership and lease loss
withdraw advertisements. The LAN publisher expires producer leases independently
of collector progress.

LAN publication IPC remains newline-delimited JSON with `boot`, `sequence`,
`issued` and complete `groups`. The Unix peer UID admits one local producer.
Each group carries an approved interface/family, an absolute monotonic deadline
and coherent records with persistent name ownership. Groups with at least ten
seconds of lease remaining use a five-second receiver cache TTL and withdraw
their registration six seconds before the absolute evidence deadline. Avahi
does not age its configured TTL when replying, so reserving that interval keeps
the last reply's expiry within the evidence lease, even if its goodbye is lost.
The additional second reserves time for supervisor and daemon scheduling.
Shorter leases retain a one-second TTL. A TTL change replaces the registration;
an unchanged renewal extends only its supervised deadline, without republishing.
Disconnect, invalid replacement or an expired lease withdraws ownership.
The publisher uses up to 1,024 Avahi objects on its dedicated connection and
issues up to twelve independent operations concurrently. An address RRset owns
one object. Each service instance owns its SRV, TXT and browse PTRs and waits
for its host object to establish. A shared type-enumeration PTR waits for a
live instance. A collision holds its unique owner on that interface and family.
The collector rotates a current, reserved alias once. A registration failure
can retry on fresh submission after one second. A stalled D-Bus writer closes
the epoch within the lease budget.

Before its first snapshot a receipt-aware producer sends
`RECEIPTS/1 <collector-generation>\n`. The owner echoes the generation and its
own topology fingerprint. Each subsequent JSON receipt carries both tokens,
the submitted sequence, the earliest supervised monotonic deadline in nanoseconds
(`until_ns`) and one state byte per submitted owner in `states`. Order is by
interface index, IP family, owner kind (address, instance, enumeration), then
canonical DNS name. Codes are E (established), P (pending), F (registration
failure) and C (isolated collision). A receipt observes existing ownership. It
cannot extend a lease. New peers reject stale, malformed and mismatched receipts.

A v0.1.11 publisher closes on the greeting. The collector reconnects and
verifies the legacy protocol with an empty snapshot before transmitting records.
It discards legacy group-wide conflict lists. A legacy producer receives
`OK` only for a fully established snapshot. Partial results close its session
without changing persistent names. A matched producer and publisher are required
to retain independent registrations during partial publication.
The collector and publisher capture their own topology generations. A link or
address notification closes captured sockets and withdraws the old epoch before
reopening. Send-only raw sockets reject incoming packets before receive enqueue;
the separate raw receivers still reassemble full IPv4/IPv6 UDP packets without
binding Avahi's port. Reconnecting a collector requires fresh wire evidence even while
Avahi retains its cache. The pod feed preserves original names as shared answers;
LAN publication probes stable aliases and original hosts on their other links.

Broker IPC remains bounded JSON over Unix `SOCK_SEQPACKET`, with at most two
socket descriptors per message. The broker owns namespace admission; the
unprivileged worker receives sockets and leases. Worker requests cannot choose
host PIDs, network namespaces or commands. Broker death terminates the worker,
including while that worker is stopped.

## Persistent state

Keep these SQLite tables and canonical DNS wire encodings:

- `identities(identity, source, original, alias, collision)`
- `reservations(name, identity)`
- `gateway_generation(id, generation)`

Alias identity hashes combine the source, a zero byte and the canonical original
DNS name. Existing reservations and aliases remain stable. WAL, synchronous
transactions and producer locks retain their current behavior. Fixtures check
stored rows, reserved wire names and reopening after an independent SQLite writer.
Live rollback must retain state and advance the gateway generation.

### Recovery after a gateway reinstall

Back up the collector state and its adjacent `.feed` database together
while the collector is stopped. Preserve any SQLite sidecars and ownership.
Restore only the latest trusted state for that gateway before starting it.
Startup increments the stored generation and existing brokers can resume
without dropping their replay checks.

A worker reports `generation_rollback` for a lower generation or policy
revision and `epoch_conflict` for a changed producer in the same generation.
Repeated failures are summarized once per minute. A successful refresh after
failure reports recovery. Logs omit endpoint names and catalog contents.

If the state was lost, first verify the replacement producer, admitted
endpoint, policy revision and expected catalog independently. Treat an
unexplained rollback as an incident. Only after an administrator confirms a
deliberate replacement should operators restart one broker to bootstrap its
in-memory state. Verify discovery and expiry from an admitted client before
rolling the remaining brokers one at a time. Never use a liveness restart to
clear a replay rejection automatically.
