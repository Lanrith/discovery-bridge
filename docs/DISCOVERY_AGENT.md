# Discovery agent specification

**Discovery Bridge makes LAN mDNS and DNS-SD devices discoverable across routed networks.**

**Status** — Target design for implementation and acceptance. The
[compatibility contract](CONTRACT.md) describes the existing implementation.
[Migration and release](#15-migration-and-release) identifies changes to it.

**Release gates** — A standalone Discovery Bridge release must pass
[AC01–AC28](#12-acceptance-criteria). Lanrith qualification requires those
results plus [AC29–AC35](#lanrith-platform-acceptance) for the integrated
deployment. Both gates use the [reference limits](#qualification-profile).

A person on one network should be able to open a printer picker, see a printer on
another approved network, select it and resolve its advertised host and port. A
controller should be able to find a sensor that appears after the controller starts.
The bridge must withdraw the device when it learns of its departure or its
evidence expires. A guest on a network with no sharing rule must learn
nothing about either device from the bridge.

On Lanrith, the router learns records on each selected link and applies the
operator's sharing rules. LAN clients use their existing mDNS browsers. DNS
clients use the existing resolver chain. An isolated application that sends
only local multicast needs a responder where those packets are visible.
Kubernetes supplies workload identity and service readiness. The same
discovery rules apply to workloads and services outside Kubernetes.

## Contents

1. [Product boundary](#1-product-boundary)
2. [Reference deployment](#2-reference-deployment)
   - [Lanrith integration](#lanrith-integration)
   - [Owner configuration](#owner-configuration)
   - [DNS and K3s request paths](#dns-and-k3s-request-paths)
   - [Discovery and the Policy Agent](#discovery-and-the-policy-agent)
3. [Sharing policy](#3-sharing-policy)
4. [Learning and resolving records](#4-learning-and-resolving-records)
5. [Names and collisions](#5-names-and-collisions)
6. [Publication and expiry](#6-publication-and-expiry)
7. [Ordinary DNS](#7-ordinary-dns)
8. [Isolated workloads and Kubernetes](#8-isolated-workloads-and-kubernetes)
9. [Publishing an application](#9-publishing-an-application)
10. [Address families and translation](#10-address-families-and-translation)
11. [Operations and failure handling](#11-operations-and-failure-handling)
    - [Qualification profile](#qualification-profile)
    - [Lanrith Console and monitoring](#lanrith-console-and-monitoring)
12. [Acceptance criteria](#12-acceptance-criteria)
    - [Lanrith platform acceptance](#lanrith-platform-acceptance)
13. [Test plan](#13-test-plan)
    - [Reproducible network lab](#reproducible-network-lab)
    - [Load trials](#load-trials)
    - [Lanrith integration lab](#lanrith-integration-lab)
14. [Regression history](#14-regression-history)
15. [Migration and release](#15-migration-and-release)
    - [Lanrith image and cluster rollout](#lanrith-image-and-cluster-rollout)
    - [Recording a release decision](#recording-a-release-decision)

## 1. Product boundary

Multicast DNS (mDNS) lets devices answer questions on their local link.
DNS-Based Service Discovery (DNS-SD) uses DNS records to let a client find
services by type, even when it does not know their names. It works over
both mDNS and ordinary DNS.

One logical agent runs on a router or host with an interface on every selected
LAN or VLAN. Each link is a separate multicast domain. The agent learns local
records, builds time-limited views for specific audiences and answers again on
the appropriate link. A routed client can also use ordinary DNS. No multicast
routing, second site agent, client-side LAN attachment or layer-2 bridge is required.

All four outcomes below are release requirements. Operators enable and authorise
each path independently. A LAN-only deployment must start without cluster
credentials, workload listeners, application publishers or address translators.

| Consumer or producer | Required outcome | Evidence of success |
| --- | --- | --- |
| Ordinary LAN client | Browse services and resolve `.local.` hosts from an approved source | An unchanged mDNS client receives the correct records on its own link |
| Routed DNS client | Use an ordinary resolver for link-qualified host, service and reverse lookups | A cold and a cached lookup work through the actual resolver chain |
| Isolated application, including a pod | Use ordinary DNS or its existing mDNS library without joining the device LAN | DNS obeys the resolver audience's grant. An admitted mDNS responder stops answering by admission expiry. |
| Service operator, including a Kubernetes operator | Keep existing DNS names and opt selected endpoints into DNS-SD browsing | An approved browser sees the external endpoint while the registration is valid |

**Discovery succeeds** when a client can obtain the right name, service metadata,
port and policy-eligible address. A permitted test connection checks that the
record leads to the intended endpoint. Authentication, routing, firewall rules,
device sleep and application behaviour can independently prevent a connection.
Report discovery and connection results separately.

### Out of scope

- Forwarding original multicast packets, extending broadcast domains, relaying
  SSDP, WS-Discovery, LLMNR or vendor broadcast protocols, or federating routers.
- Scanning address ranges, guessing names for silent DHCP or SLAAC clients,
  inventorying every device, waking devices or probing application ports for health.
- Opening a firewall, routing application traffic, allocating translation mappings,
  operating a load balancer or granting access based on a discovery response.
- Owning general DNS, editing existing service records, registering every pod or
  making an application support an IP family or discovery protocol it lacks.
- Authenticating an mDNS device by its name or TXT data. An on-link participant
  can impersonate another one. Applications remain responsible for peer identity.

## 2. Reference deployment

```mermaid
flowchart TB
    LAN["Device LAN"] <-->|"Local mDNS"| Observe
    Producer["Approved service producer"] -->|"Leased endpoint"| Register
    subgraph Router["One discovery agent"]
        Observe["Observe and query each link"] --> Facts["Records with source and expiry"]
        Register["Validate registration"] --> Facts
        Facts --> Rules["Apply rules for each destination"]
        Rules --> Publish["Probe and publish"]
        Rules -->|"Observed LAN sources only"| DNS["Authoritative discovery DNS"]
        Rules --> Read["Read-only workload view"]
    end
    Publish <-->|"Local mDNS"| Client["Client on another LAN"]
    DNS <-->|"Private zones"| Resolver["Existing resolver"]
    Resolver <--> App["DNS client or pod"]
    Read <-->|"Authenticated unicast"| Listener["Local responder"]
    Listener <-->|"Local mDNS"| Workload["Isolated application"]
```

These are responsibilities. Implementations can use Avahi, separate processes,
a shared library or a different mDNS engine. Each must preserve the same
observation, policy, isolation and withdrawal guarantees. Only the router owns
the cross-network view. A workload responder can answer for one destination
without acquiring authority to collect or publish for the site.

### A profile based on Lanrith and K3s

The standalone lab uses the topology and workloads below with test equivalents
of the router and cluster services. It includes a real Kubernetes cluster,
resolvers and translators. Only Lanrith qualification requires the owner
compiler, signed router image, Flux deployment and Console.
Names, addresses and permissions are illustrative. Keep real inventories,
traffic, application data and access decisions in deployment repositories.

| Dimension | Reproduce in the lab |
| --- | --- |
| Router | Five selected dual-stack links (ten interface and family pairs), three source zones for DNS and an additional excluded link. Include a secondary address outside the allowed ranges. |
| Discovery | Continuous type enumeration and explicit browsing for `_esphomelib._tcp` and `_home-assistant._tcp`. Include devices that never answer enumeration. |
| Workloads | Ten Linux nodes across AMD64 and ARM64, two opted-in IPv6 workloads of the ESPHome and Home Assistant kinds, and a denied control. Exercise rescheduling across architectures. |
| DNS | Cluster DNS forwards private discovery and reverse zones to a router resolver. Test native resolution, private DNS64, a second DNS64 stage and an application-local resolver. Preserve ordinary cluster names. |
| Exposure | One IPv6 LoadBalancer with two ports, a pre-existing ordinary DNS name and one HTTP browse export. The advertised port is 80, the backend port is 3000 and 443 is unselected. |
| Translation | A configured NAT64 path, one existing NAT46 mapping and a second unmapped IPv6 service. Include a client-side translator as a separate interface. |

Readiness of a pod, an address in ordinary DNS and a successful DNS-SD browse
are three different observations. Verify them separately. The lab includes the
current node-based delivery path for migration testing. Its privileges and
replica count are deployment details.

### Lanrith integration

On Lanrith, Discovery Bridge runs as a native router service. **Lanrith owns
the network and access rules. Discovery Bridge decides which observed names
and services each authorised audience can see.** The router can serve LAN
clients while the cluster, Console or an application publisher is offline.

The integration baseline is [Lanrith v0.1.58](https://github.com/Lanrith/lanrith/blob/d4084c5cf44e33e70c110bccbedff5482f434824/build-inputs.json),
which pins Discovery Bridge v0.1.17. The [comparison with v0.1.18](#what-changes-from-v0118)
uses this repository's later release. Keep these versions distinct when
testing upgrades. The table describes the existing Lanrith wiring and the
responsibility each component should retain.

| System | How the components work together |
| --- | --- |
| Lanrith configuration compiler | Resolves owner-defined networks, address groups, service listeners and translation settings into generated files. The agent consumes the resulting configuration. |
| systemd-networkd | Brings up VLANs, interfaces and addresses. The agent waits for a usable attachment and tracks its lifetime without reconfiguring the link. |
| Avahi and D-Bus | Avahi browses, probes for conflicts and publishes records. D-Bus policy separates browsing from publication. The collector verifies observations against packets and the publisher limits how long Avahi can answer. Keep the reflector disabled. |
| nftables | Lanrith generates [input and output rules](https://github.com/Lanrith/lanrith/blob/d4084c5cf44e33e70c110bccbedff5482f434824/lanrith/compiler/firewall/firewall.py) for local mDNS and authorised listeners. These rules grant no forwarding permission to an advertised application. |
| TAYGA and DNS64 | Lanrith configures translators, routes and DNS64. The agent reads translator readiness for mDNS. Unbound handles DNS64 for ordinary DNS. [Section 10](#10-address-families-and-translation) defines the separate failure cases. |
| systemd and Lanrith health checks | The [runtime plan](https://github.com/Lanrith/lanrith/blob/d4084c5cf44e33e70c110bccbedff5482f434824/lanrith/compiler/runtime_plan.py) includes Avahi, the collector, the publisher and the DNS frontend when discovery is enabled. systemd orders startup, limits resources and supervises the processes. |

Avahi is the reference mDNS engine on Lanrith. An alternative implementation
must pass the same wire, ownership, expiry and recovery tests. There must be
one active owner for each publication, even during an upgrade.

### Owner configuration

Operators declare discovery under `services.discovery` in the existing Lanrith
`config.yaml`. The [discovery compiler](https://github.com/Lanrith/lanrith/blob/d4084c5cf44e33e70c110bccbedff5482f434824/lanrith/compiler/discovery/discovery.py)
already accepts network selection, browse interests, exclusions, DNS views
and publisher selectors. It requires the generated DNS service when discovery
is enabled.

**Target configuration fragment.** The new `sharing` field requires compiler
and agent support. This example grants LAN visibility only. The network
names refer to existing owner definitions in a lab.

```yaml
services:
  discovery:
    enabled: true
    domain: devices.example.test
    alias_prefix: bridge
    networks: [trusted, untrusted, infrastructure]
    browse: [_esphomelib._tcp, _home-assistant._tcp]
    views:
      trusted: trusted
      untrusted: untrusted
      infrastructure: infrastructure
    default_view: untrusted
    sharing:
      - from: untrusted
        to: trusted
      - from: infrastructure
        to: trusted
        services: [_ipp._tcp, _smb._tcp]
```

The first rule shares eligible services and host lookups from `untrusted`
with the `trusted` LAN. The second exposes only printing and file sharing
from `infrastructure` and their required host records. Neither permits a
reverse path. `browse` controls what to seek continuously. `views` maps DNS
zone labels to source networks. A DNS audience is a separate resolver view
with its own permissions. Neither a zone label nor `default_view` authorises
a reader. This fragment alone must yield no DNS, workload or producer grants.

The compiler must derive the following from one validated owner configuration.

| Generated output | Inputs and checks |
| --- | --- |
| `/etc/discovery-bridge/router.json` | Resolve network keys to interfaces, families and native ranges. Subtract excluded ranges, unselected networks, workload sources and translation pools. Supply browse interests, state paths, translator profiles and effective sharing rules. |
| `/etc/discovery-bridge/dns.json` | Derive listener addresses, allowed resolvers, optional direct readers, source-qualified forward and reverse zones and the read-only collector socket. Reject overlapping delegations. |
| Avahi configuration and D-Bus policy | Select the same interfaces as the collector, disable reflection and automatic host advertisements, and restrict each account to its required operations. |
| Unbound configuration and optional BIND9 delegations | Generate exact discovery forwarding or stub zones, browse domains, timeouts and any explicitly selected parent delegations. Preserve existing records and authorised DNS writers. |
| Firewall rules and systemd units or drop-ins | Derive interface and source restrictions, destination ports, account permissions, namespace placement, service ordering and readiness dependencies. |

The target compiler must show the effective paths before installation. Reject
unknown references or unsupported rules before building the image. Operators
should never need to copy VLAN prefixes into a second hand-maintained router
inventory. A network selection from an older release must not silently become
an all-to-all sharing grant.

### DNS and K3s request paths

```mermaid
flowchart TB
    LAN["LAN DNS client"] --> Resolver["Lanrith Unbound"]
    Pod["Pod DNS client"] --> Core["CoreDNS"]
    Core -->|"Cluster names"| Cluster["Cluster DNS records"]
    Core -->|"Private zones"| Resolver
    Resolver -->|"Application zones"| Bind["BIND9"]
    External["ExternalDNS"] -->|"Selected DNS updates"| Bind
    Resolver -->|"Discovery and reverse zones"| Proxy["Discovery DNS"]
    Proxy -->|"Read-only local query"| Collector["Collector"]
    Collector <-->|"Scoped mDNS"| Device["Device LAN"]
    Resolver -->|"Public names"| Upstream["Upstream DNS"]
```

Follow one of four paths according to the request.

1. **Known application name.** ExternalDNS publishes selected application
   records into BIND9 through the existing authorised update path. A pod
   asks CoreDNS, which forwards the private application zone to Unbound.
   Unbound resolves the name independently of any browse registration. Withdrawing
   a DNS-SD export must leave those ordinary DNS records untouched.
2. **Discovered device name.** For `sensor.untrusted.devices.example.test.`,
   CoreDNS forwards the private zone to Unbound. A LAN client can use Unbound
   directly. Unbound sends the question through the configured private resolver
   chain to Discovery DNS, which asks the collector for `sensor.local.` on
   `untrusted` only. Discovery DNS runs in the `lanrith-services` network
   namespace, listens on its assigned addresses on UDP and TCP 53 and uses
   `/run/discovery-bridge-native/query.sock` for local queries. The collector
   owns multicast access. Preserve cluster-local names and static reverse
   overrides. A private miss must never fall through to public DNS.
3. **Workload mDNS.** An isolated browser sends UDP 5353 locally. The current
   broker DaemonSet opens sockets in admitted pod namespaces. Its worker reads
   `/v1/catalog` and submits scoped questions to `/v1/lookup` on TCP 9443.
   Prefer the [generic responder](#8-isolated-workloads-and-kubernetes) when
   it passes the same tests. DNS-only consumers need neither component.
4. **Application browse export.** The current Kubernetes publisher verifies
   selected Services and EndpointSlices and sends `/v1/publications` on TCP
   9444. In the target design it supplies a [generic registration](#9-publishing-an-application).
   The router applies the same sharing, name and expiry rules as for other
   producers. Cilium continues to provide cluster networking, routing and
   network policy. It must restrict each component to the required paths.

The existing compiler emits both HTTP listeners from one external publisher
declaration. Their port numbers do not imply TLS. The target must enable
readers and writers independently, authenticate each peer and protect the
transport as specified in [trust and state](#trust-and-state). A reader-only
deployment must work with the publication listener closed.

### Discovery and the Policy Agent

The two agents can use the same Lanrith network and device definitions.
Discovery rules govern visibility. The Policy Agent and the router's firewall
govern application access. Neither decision automatically grants the other.
For example, Home Assistant may discover an ESPHome device advertising TCP
6053 while the firewall denies the connection. Report both results separately.
The bridge must never derive a firewall grant from an advertised port.

The reference deployment has no dependency on the Policy Agent for visibility.
If an implementation offers an optional read-only policy check, it may only
narrow a grant for an identified audience. Test that extension separately.
Withdraw dependent results when the decision expires or becomes unavailable.
A multicast announcement is visible to the whole link. Enforce narrower
permissions through isolated workload views or separately authorised DNS
views with separate caches.

## 3. Sharing policy

A **source** is the link where the device answered or the authorised producer
that registered an application. A **destination** is the audience allowed to
learn the records. It can be a whole LAN, a DNS resolver view or an admitted
workload. An arrow goes from the device to its audience. Queries travel in the
opposite direction through the agent.

| Source | LAN mDNS | Admitted workload mDNS | Discovery DNS |
| --- | --- | --- | --- |
| Observed link | Explicit grant to another link | Explicit grant to the workload view | Explicit grant to a resolver audience for that source zone |
| Registered application | Explicit grant for the selected service | Separate explicit grant for the selected service | Never imported |

Reject unsupported paths during validation. Keep existing application DNS
under its current authority. A workload using a shared DNS resolver receives
only that resolver audience's view, even if it also has an mDNS admission.

### Example policy

This separate example uses `devices.example.test.` for one source. In the
Lanrith example above, that same domain is the parent of three source zones.
Here, `devices` uses `192.0.2.0/24` and `2001:db8:1::/64`.
`office` uses `198.51.100.0/24`
and `2001:db8:2::/64`. `apps` admits virtual addresses from
`2001:db8:3::/64`. Exclude `192.0.2.128/25` from device addresses.

| Source | Destination | Allowed data |
| --- | --- | --- |
| devices | office LAN | All valid services and direct host lookups |
| devices | automation workload | `_esphomelib._tcp` and its required host records only |
| devices | staff DNS view | Approved records below `devices.example.test.` and corresponding reverse zones |
| apps | office LAN | Explicitly registered `_http._tcp` instances only |

With these rules a sensor on `devices` can be found in `office`. The reverse
direction, a guest, another workload and an application export to the staff DNS
view have no grant. A LAN rule never implicitly exposes the same data through a
resolver, a workload feed or a third link.

### Evaluation order

1. Validate the entire configuration before opening listeners. Require stable
   source IDs, specific interfaces, enabled transport families, native prefixes,
   explicit destinations, permitted endpoint families and any translations.
   Reject unknown or duplicate fields, missing references, duplicate path rules,
   self-exports, ambiguous address realms, wildcard network admission, overlapping
   DNS zones and unbounded expansions. Provide a dry run that lists effective
   paths, exclusions, projected resource use and configuration errors.
2. Check incoming link and sender, then the origin and address of **each**
   record. Exclusions always win, including for nested subnets, additional records,
   reverse lookups and link-local senders. Keep the actual subnet boundaries
   when subtracting exclusions. Splitting a range must not create artificial
   broadcast addresses.
3. Find the exact source and destination rule. The default is deny. There is no
   implicit reverse direction, transitive sharing or automatic use of a new
   interface. A grant from an observed link covers all valid types and host
   lookups unless narrowed by an allowlist. A producer grant covers only
   selected services and their dependencies. A denylist overrides any match.
4. Apply filters to the original source identity, host, instance, base type,
   subtype, address and service port before choosing names or translating.
   Recheck the rendered result. No alias, subtype, additional section, `ANY`
   query, enumeration, inverse lookup or cache hit may bypass a denial.
5. Under a service-only rule, a host question cannot trigger source traffic
   until a live, unambiguous SRV for a permitted instance names that target.
   The agent may then fetch missing TXT and addresses internally. Answer only
   while a complete permitted service needs the host. When its last such use
   ends, cancel dependent work and withdraw the host unless another grant
   covers it. Suppress reverse lookups and unrelated services. Denying the
   target removes every dependent service. Denying one subtype removes that
   membership. Denying a base type removes all its subtypes. A host-only rule
   emits no service metadata.
6. Render each destination independently. A LAN multicast audience includes
   **every listener on that link**. A forwarding resolver can share cached data
   with all of its users. Use separate views and caches or the intersection of
   permissions when audiences cannot be distinguished. Never infer the original
   client from a shared resolver or a translated source address. A workload
   with narrower permissions must have no route to a wider resolver view.
7. Reject an invalid change as a unit and report which validated revision remains
   active. On a valid change, block revoked answers and cancel queued work before
   enabling additions. Invalidate affected views and issue withdrawals. Flush
   or isolate affected managed resolver caches before reusing them for another
   audience. On first start with invalid configuration, expose nothing.
   A disabled path has no listener, subscription or background traffic of
   its own.

Check authorisation before scheduling a lookup, joining existing work or
reading a cached answer. A permitted browse can discover an instance that
fails a later address or port check. Filter it before rendering. A question
already denied by the rule must cause no source query or renewal.

TXT can contain sensitive metadata and even embedded addresses. Permission to
browse includes the original TXT strings. Where this is inappropriate, deny the
service. The agent cannot safely find or rewrite secrets in arbitrary TXT data.

## 4. Learning and resolving records

### Getting from a browse to an endpoint

A client browsing for a service type receives pointers (PTR) to instances. Each
instance has a service location (SRV) and metadata (TXT). The SRV target resolves
to one or more IPv4 (A) or IPv6 (AAAA) addresses. A host can also answer directly
without offering a service. See [RFC 6763, sections 4–7 and 12](https://www.rfc-editor.org/rfc/rfc6763.html#section-4).

```text
_services._dns-sd._udp.local.  PTR   _ipp._tcp.local.
_ipp._tcp.local.               PTR   Studio._ipp._tcp.local.
_print._sub._ipp._tcp.local.   PTR   Studio._ipp._tcp.local.
Studio._ipp._tcp.local.        SRV   0 0 631 studio.local.
Studio._ipp._tcp.local.        TXT   "rp=queue" "note=Studio"
studio.local.                  A     192.0.2.42
studio.local.                  AAAA  2001:db8:1::42
```

The client must be able to resolve each step separately, even if the initial
answer contained helpful additional records. The subtype points to the **same**
instance. Type enumeration is a way to find browse types. It cannot establish
that a particular instance exists.

```mermaid
sequenceDiagram
    participant C as Office client
    participant B as Discovery agent
    participant D as Printer on device LAN
    C->>B: Browse for IPP printers
    B->>B: Check sharing rule and destination cache
    alt Complete published answer
        B-->>C: Browse PTR and available dependencies
    else Approved cache miss
        B->>D: New local PTR question
        D-->>B: Instance PTR and SRV
        B->>D: Ask for missing TXT and addresses
        D-->>B: TXT, A and AAAA
        B->>B: Validate, select names and probe on office LAN
        B-->>C: Announce or answer once established
    else No rule
        B->>B: Stop without a source query
    end
    opt Instance is visible
        C->>B: Resolve the instance and host
        B-->>C: Port 631, TXT and allowed addresses
        C->>D: Separate connection over the routed network
    end
```

### Observation rules

- On each source with active discovery, join the configured mDNS groups on the
  selected interfaces. Browse `_services._dns-sd._udp.local.` and explicitly
  configured types continuously. Keep empty configured watches alive for late
  arrivals. On a healthy idle link, cap the interval between on-wire questions
  for each explicitly watched type at 30 s, including jitter. Follow new
  types, instances, subtypes and host dependencies. Retain unknown valid
  service types. A registry provides descriptions only.
- Listen for unsolicited announcements, refresh active interests before expiry
  with jitter and backoff, and accept direct host or type questions on a cold
  cache. Issue a new, scoped query only on eligible source links. Forward only
  the required question semantics. Never replay the client's packet, address,
  known answers, proposed records or flags onto another link.
- Coalesce identical outstanding questions per source, link generation, name,
  class and type. Apply policy separately to each waiter. Joining a lookup
  does not restart its deadline. Cancellation releases only that caller's
  interest. Stop at the last cancellation or the deadline unless an independent
  browse still needs the question. A fresh answer requires no extra source
  query. Do not guess a list of silent hosts.
- Associate each packet with its receive timestamp, input interface, link
  generation (one lifetime of the attachment), transport family, sender and
  destination. Accept complete, well-formed on-link mDNS answers from UDP 5353
  to port 5353 on `224.0.0.251` or `ff02::fb`. Accept a unicast response only
  to the local address for a recent matching unicast-requesting question on that
  link, within two seconds. Require hop limit or IP TTL 255 for imported answers
  as a bridge admission rule. Validate transport integrity, message bounds,
  DNS compression, response flags, class, owner and structured targets. Transmit
  with IP TTL or hop limit 255. Reject mDNS messages larger than 9,000 bytes
  including IP and UDP headers. Accept properly reassembled messages within
  the limit.
- Reject malformed datagrams as a unit. Ignore unsupported records in an
  otherwise valid response. Never promote a query, known answer, tentative probe,
  local send, own alias or reflected export to evidence. Track local ownership
  and sender addresses on all interfaces. Do not suppress a genuine remote
  owner solely because its original name matches an import on a different link.
- Treat a browser callback or cached result as a hint. Only a validated remote
  answer can establish or renew a native record. Correlate any hints used by the
  implementation with the exact link generation, family and data. A local
  publication reset or an ambiguous removal callback must not erase independent
  remote evidence. Loss of trustworthy observation invalidates the affected
  generation and requires fresh packets.
- An observed endpoint must be unicast and inside its source ranges. Reject
  loopback, unspecified, multicast, link-local, mapped IPv6, zone-qualified,
  reserved, network and directed-broadcast addresses where applicable. Permit
  operator-routed private IPv4 and unique local IPv6 ranges. An on-link IPv6
  link-local **sender** may report eligible addresses. Never export its
  link-local address. Ignore deprecated or excluded secondary router addresses
  for binding when a usable address remains.

### Record identity and completeness

Store the canonical owner, class, type and canonical record data with source
ID, generation, receive time and expiry. Compare DNS labels with ASCII case
folding and preserve their wire boundaries, spelling and payload. Deduplicate
equivalent observations across transports without treating them as separate
devices. Retain ordering across both transports. A resource record set (RRset)
groups records with the same owner, class and type in that scope.

| Input | Eligible output |
| --- | --- |
| Host with an allowed address | Direct host lookup if the rule permits it, even without a PTR |
| Browse PTR only, or missing dependency | Keep bounded partial state, request missing records and withhold the instance |
| Instance | Require one unambiguous SRV with a local host target, port 1–65535, its TXT and at least one eligible target address in the same source generation |
| Direct instance question | Answer a complete permitted SRV/TXT/host chain. Advertise browse membership only with an observed or explicitly registered PTR. |
| Subtype or type enumeration | Preserve observed subtype memberships. Offer a type once while at least one browsable instance survives on that destination. |
| Multiple eligible addresses | Keep all permitted members. A rejected member cannot remove an independent eligible address. |
| Conflicting SRV targets, port zero, root target, foreign target or ambiguous owner | Withhold the affected service. Never borrow a matching host, TXT or address from another source. |
| TXT | Preserve the ordered length-prefixed strings byte for byte, including binary values and duplicate keys. A single zero-length string is a valid empty attribute list. Keep a missing TXT pending. Reject malformed string lengths. Preserve complete multi-TXT variants as a set where the service defines them. |

The bridge requires positive TXT evidence before exporting an instance.
This is stricter than the [DNS-SD client interpretation of absent TXT](https://www.rfc-editor.org/rfc/rfc6763.html#section-6.1).
Do not invent a record for a missing packet. Normalise a received zero-octet
TXT payload to one empty string on output. A partial chain cannot refresh a
missing member. Remove each partial record at its own expiry.

A response received over IPv6 can carry an A record. An AAAA record may arrive
in a separate IPv4 response. Require a coherent source and generation across the
chain. Packet family is evidence about transport, separate from endpoint family.

## 5. Names and collisions

The preferred mDNS name is the original host or instance label. Keep the service
type, subtype labels, SRV priority, weight, port and TXT unchanged. Probe before
claiming a unique name on a destination link and monitor for later conflicts.
Use the conflict and probing procedures in
[RFC 6762, sections 8–9](https://www.rfc-editor.org/rfc/rfc6762.html#section-8).

| Situation on one destination | Decision |
| --- | --- |
| One permitted import, no competing owner | Use the original after successful probing. No duplicate alias entry. |
| A local device already owns or starts using the name | Yield the import, never rename or suppress the local device. Move the import to a probed stable alias. |
| Two authorised sources want the same name | Withhold the ambiguous original for both. Assign each a distinct stable alias independently of arrival order. |
| Only a host collides | Rewrite every dependent SRV target and the corresponding address owners. Preserve unambiguous instance labels. |
| Only an instance collides | Rewrite its PTR targets and SRV/TXT owners together. Keep the shared host and other instances. |
| A conflict clears | Retain the active alias through that continuous advertisement to avoid flapping. On a new appearance try the original if unique. Reuse the reserved alias on a later collision. |
| A reserved alias also collides | Withdraw that claim and try the next persisted candidate with bounded backoff. If exhausted, suppress the affected import and report the conflict. |

Derive the alias from stable source ID, original wire name, owner kind and
destination scope. Use a short readable suffix and a stable disambiguator,
for example `studio-lab-a7c2.local.`. Persist the reservation and collision
counter atomically before use. Neither interface index, changing IP address nor
process order is a stable identity. A restart with the same conflict must select
the same alias. Preserve reservations across a restart without restoring liveness.

Respect the 63-octet label and mDNS wire-name limits. Shorten only the generated
label, leaving room for its suffix and keeping UTF-8 boundaries intact. Handle
dots inside an instance as label data. Use a safe generated label if necessary.
Never parse TXT as structured DNS names. Applications that embed hostnames in
TXT may still require a specific integration.

A conflict is local to the destination where it occurs. Keep a consistent name
on both transports of the same multicast domain when clients can hear both.
A transport outage alone does not rotate a name. Link-qualified DNS uses separate
zones and continues to resolve the original for each authorised source.

Compare identities using canonical wire labels. Two resources from the same
producer can also collide. Include the stable resource and port identity for
such registrations. A saved reservation confers no current ownership. Resolve
an alias only in the destination that currently uses it. Never send an alias
as a new source question.

## 6. Publication and expiry

The state diagram describes active LAN publication. A workload responder
follows the [responder contract](#responder-contract) for local ownership
and sends no unsolicited positive announcements. Ordinary DNS needs no
multicast claim on the destination. All paths enforce the same evidence,
permission and expiry checks.

```mermaid
stateDiagram-v2
    [*] --> Learning
    Learning --> Eligible: Complete and permitted
    Eligible --> Deferred: At capacity
    Deferred --> Eligible: Retry if still valid
    Eligible --> Probing: Capacity reserved
    Probing --> Visible: Ownership confirmed
    Visible --> Withdrawing: Change, denial or expiry
    Withdrawing --> Learning: Replacement
    Withdrawing --> [*]: Removed
```

Recheck evidence and permission at every transition. Drop a candidate if
either expires before publication. Release any pending claims. A retryable
failure returns to deferred work. A collision restarts probing with the selected
alias. Identical fresh evidence keeps an established owner visible without
another probe.

### One publication per destination

1. Reserve enough space for a complete service and its dependencies. Establish
   the host RRsets, then the instance and browse PTRs, then shared type enumeration.
   A request accepted by a backend remains pending until it confirms ownership.
   Report pending, established, failed, deferred and colliding owners separately.
2. Send two initial announcements one second apart while the claim remains
   valid. Answer only for the authorised, established view on that interface.
   Never advertise an import back onto its source. Multicast queries use normal
   mDNS timing, duplicate suppression and known-answer suppression.
   Keep successful-send history per interface,
   generation, family and record. A failed send does not earn suppression.
3. A refreshed deadline alone must not reset ownership, force a goodbye or
   restart probing. For a change, replace the smallest affected set coherently.
   Keep a shared host until its last permitted use ends. Remove the type PTR
   only when its final browsable instance disappears. Do not restart unrelated
   registrations to repair a single failure.
4. Recheck permission, dependencies and remaining lifetime **at send time**.
   Stop answering on revocation and cancel pending sends. Withdraw obsolete
   browse records and instances before releasing their last host. Send
   TTL-zero goodbyes for still-owned data on usable links. Never send a
   goodbye that purges a local device's continuing claim.

### What to send

The wire behaviour follows [RFC 6762, sections 5–7](https://www.rfc-editor.org/rfc/rfc6762.html#section-5)
and [cache coherency in section 10](https://www.rfc-editor.org/rfc/rfc6762.html#section-10).

| Question | Behaviour |
| --- | --- |
| Multicast response requested (QM) | Multicast on the receiving link and family with ID zero. Suppress an identical known answer with at least half the offered TTL. Delay ordinary shared responses by 20–120 ms and apply duplicate suppression. |
| Unicast response requested (QU) | Unicast if recently multicast within a quarter TTL, otherwise multicast to refresh peers. Always send the requested unicast when defending against a QU probe. Treat direct unicast as QU after verifying on-link origin. |
| Legacy query from a port other than 5353 | Reply only to the source address and port, repeat ID and questions, omit cache-flush bits, cap TTL at ten seconds and apply the tighter bridge bound. |
| Multiple questions, `ANY` or continued known answers | Match eligible records for the requested owners only. Merge duplicates. For a truncated known-answer list wait 400–500 ms after the last continuation and apply suppression to the combined list. Bound retained state and discard an over-limit sequence. |
| Unauthorised, malformed, unsupported or unknown name | No positive answer. Stay silent for a miss on a shared mDNS name. Do not fabricate an authoritative denial for another owner. |

Only probed, uniquely owned RRsets can carry the cache-flush bit. Send the
complete unique set together or in a tight conforming burst. Shared PTRs never
carry that bit. Omit optional additional data first to fit the egress MTU.
If fragmentation is required, send only one record per packet within the
[9,000-byte limit](https://www.rfc-editor.org/rfc/rfc6762.html#section-17).
Withhold a publication that depends on an unrepresentable record and report
the reason.

### Independent clocks

- **Source lifetime.** Start at packet receipt plus the wire TTL. A subsequent
  valid positive observation can refresh its own record. A cache read, browser
  hint, retransmission of the same snapshot, heartbeat or delayed queue entry
  cannot. Order replacements by receipt time even if processed out of order.
  Keep enough history to reject queued older data after a flush or removal.
- **Silent devices.** A short output TTL only bounds downstream caches. The
  device may disappear silently while its source record is still valid. For
  active interests schedule refresh attempts near 80%, 85%, 90% and 95% of
  the source lifetime with jitter as in
  [RFC 6762, section 5.2](https://www.rfc-editor.org/rfc/rfc6762.html#section-5.2).
  Without a reply, age out the record by its original deadline. For example,
  an unanswered 120-second observation must disappear by second 120 even
  while callers repeatedly read it. Stop refreshing unused interests.
- **Goodbye and flush.** On receipt of a TTL-zero goodbye, shorten the matching
  record's deadline to the earlier of its current expiry and receipt plus one
  second. Apply the same rule to older absent members of a unique cache flush,
  protecting members received in the preceding second of a split burst. During
  this window suppress new dependent positives. A fresh matching positive
  before the deadline rescues the member without an ownership reset. Apply
  this once per source generation across both transports. A repeated goodbye
  cannot extend the window.
- **Authority lifetime.** A service registration, workload admission, cache
  snapshot, publisher lease and translator sample each have their own deadline.
  A refresh of one cannot renew another. Use elapsed time locally, preserve
  remaining lifetime across process boundaries and reject inconsistent clocks.
  Deduct transit time and clock uncertainty. If the receiver cannot establish
  a safe remaining lifetime, withhold the data. Revalidate after suspend or
  a clock step. Never compare monotonic readings from different machines.
- **Response lifetime.** For each answer choose the earliest deadline among
  the facts required to support it, including its permitted path and any
  dependent lease. A browse PTR depends on its own membership and a complete
  instance. A type needs one surviving browse membership. A service-only host
  needs one surviving service. Recompute after removing an alternative. Give
  members of one output RRset the same conservative TTL. Suppress positive
  replies with less than one whole second left.

```text
remaining = floor((earliest_required_deadline - latest_possible_send_time) / 1 second)
if remaining < 1: suppress the positive answer
otherwise: positive_TTL = min(remaining, output_cap)
```

Use a five-second mDNS cap and a ten-second ordinary DNS cap in the reference
profile. A backend that answers with a fixed TTL must withdraw early enough
to cover that TTL and its worst-case withdrawal delay. For example, with
evidence ending at second 30, a fixed five-second reply and one second of
scheduling allowance, begin withdrawal by second 24. The last possible
positive send is at second 25. A fixed one-second TTL with the same allowance
requires withdrawal by second 28. Skip a claim if the backend cannot meet the
bound, including during a stall. Never round a subsecond remainder up to one.

The last reply cannot promise a lifetime beyond an already known deadline.
An unexpected revocation or goodbye can arrive earlier. A client that misses
the goodbye may retain the **previously issued** TTL. Measure the bridge's
last positive answer, the attempted withdrawal and client-cache disappearance
separately. Measure the advertised lifetime from send time and the client
cache lifetime from receipt. A bridge cannot invalidate an offline client's
cache on demand.

## 7. Ordinary DNS

Provide a read-only authoritative discovery service for explicitly delegated
private zones for observed LAN sources only. Use the ordinary-query model in
[RFC 8766, section 5](https://www.rfc-editor.org/rfc/rfc8766.html#section-5).
A resolver forwards only those names and the approved reverse zones. Maintain
one forward namespace per source so identical LAN names remain distinguishable.
If host and service zones are separate, map SRV targets into the host zone
and browse PTR targets into the service zone of that same source.

```mermaid
sequenceDiagram
    participant A as DNS client
    participant R as Recursive resolver
    participant B as Discovery DNS
    participant L as Selected LAN
    A->>R: AAAA studio.devices.example.test
    R->>B: Query delegated zone
    B->>B: Check audience, zone and native cache
    alt Usable evidence cached
        B-->>R: Native answer with bounded TTL
    else Cold eligible name
        B->>L: AAAA studio.local
        alt Matching answer
            L-->>B: Native record
            B-->>R: Rewrite suffix and bound TTL
        else Healthy six-second miss
            B-->>R: NOERROR, no data and SOA
        else Observation unavailable
            B-->>R: SERVFAIL
        end
    end
    opt DNS64 enabled and native AAAA returned NODATA
        R->>B: A for the same name
        B-->>R: Native IPv4 result if present
        R->>R: Apply resolver translation policy
    end
    R-->>A: Answer, no data or failure
```

- Translate suffixes on DNS label boundaries in owners and structured name
  fields. For example `Studio._ipp._tcp.devices.example.test.` resolves to
  `studio.devices.example.test.`. Preserve binary TXT and escaped dots.
  Do not forward arbitrary external names, recursively resolve a foreign SRV
  target or send `.local.` to public DNS. Withhold a chain that exceeds DNS
  name limits after rewriting. Never truncate an observed label.
- Support forward A/AAAA, service browse, subtype PTR, SRV, TXT, type enumeration
  and native reverse PTR for delegated ranges. Keep the reverse question intact
  on the selected link. Rewrite the returned local target. Preserve more-specific
  static reverse records at the resolver. Require an observed PTR and an
  eligible address in the delegated source range. Check exclusions inside
  a containing reverse zone before querying. Never search other links.
- Serve apex SOA (serial zero) and NS without multicast. Keep NS targets
  outside the child zones. At the resolver or parent, return only permitted
  browse domains for `b` and `lb` and the permitted default for `db` under
  `_dns-sd._udp`. Offer no registration domains. Apply the ten-second TTL cap
  to positives and negatives, including the SOA negative caching interval.
- Filter `ANY`, `NSEC` and `NSEC3` with the same policy as typed lookups.
  For type introspection use a scoped native `ANY` and construct the bitmap
  from this view for this name only. Never copy a multicast denial into DNS.
  See [RFC 8766 §5.5.3](https://www.rfc-editor.org/rfc/rfc8766.html#section-5.5.3).
- Allow six seconds **in total** for an eligible cold question, including
  retries and dependencies. A complete answer or validated native denial can
  finish earlier. A healthy miss at the deadline returns `NOERROR`, an empty
  answer and SOA (NODATA). A filtered name inside an admitted zone yields
  NODATA without disclosing the rejected data. Return `REFUSED` for a denied
  audience or zone, out-of-zone queries, updates and transfers. Neither
  refusal nor a precluded lookup may trigger multicast.
- Return `SERVFAIL` for unavailable observation, capacity rejection or an
  interrupted lookup while the client is connected. Never cache these as
  absence. No recursion, DNS Push, dynamic registration or public fallback.
- Support UDP and TCP, a 512-byte UDP default, EDNS up to 1232 bytes and
  truncation with TCP retry. Bound concurrent requests. A slow question must
  not block a warm answer on the same TCP connection. Match responses by ID.
  Cancel work on disconnect and release all outstanding resources.
- Keep this authority native. DNS64 and synthetic reverse handling belong to
  the resolver. Use separate private resolver views when necessary. Disable
  stale replies and TTL inflation on this path. Avoid intermediary label
  probes that turn a service browse into several unrelated cold misses.
  Test the actual chain with empty caches. A resolver that times out before
  the answer arrives fails compatibility even if its warm path works.

## 8. Isolated workloads and Kubernetes

### Choose by application behaviour

```mermaid
flowchart TD
    Q{"What does the client send?"}
    Q -->|"Ordinary DNS"| F{"Can it use a qualified name?"}
    F -->|"Yes"| Z["Use existing resolver and discovery zones"]
    F -->|"Only a fixed .local host"| S["Scoped local resolver adapter"]
    Q -->|"mDNS to UDP 5353"| M{"Can the authorised link responder hear it?"}
    M -->|"Yes"| L["Use the normal LAN path"]
    M -->|"No"| I{"Can a local responder hear and isolate it?"}
    I -->|"Yes"| R["Use a read-only responder in that network namespace"]
    I -->|"No"| U["Report unsupported attachment or client"]
```

An ordinary DNS lookup for a known service needs no bridge component in the
pod. A DNS-SD browser that accepts a delegated browse domain can also use
ordinary DNS. By contrast, a library that sends only link-local multicast will
never ask the cluster resolver that question. A route to the router's unicast
address alone cannot deliver it. See
[RFC 6762, section 3](https://www.rfc-editor.org/rfc/rfc6762.html#section-3)
and the [Kubernetes pod network model](https://kubernetes.io/docs/concepts/workloads/pods/#pod-networking).

**Recommended placement.** Use the existing responder on an authorised shared
link where multicast delivery and audience isolation are demonstrated. For
isolated mDNS clients, run the same read-only responder in the application's
network namespace. A non-root sidecar is the reference Kubernetes attachment.
It avoids node-wide runtime access and works equally as a companion process
for a container or a standalone Linux namespace. It costs one small process
per participating workload and requires changing its deployment template.

During migration the standalone release must qualify both the non-root
sidecar and the node broker. Run them separately under identical grants
and require equivalent results, isolation and expiry. A broker may pass
pre-opened sockets to an unprivileged worker. Choose one attachment per
workload. A cluster with only ordinary DNS consumers needs neither.

### Responder contract

- Bind only the admitted interface and available families. Support IPv4-only,
  IPv6-only and dual-stack clients. Verify multicast loopback, coexistence on
  UDP 5353, reply delivery and isolation from other workloads. If the client
  disables local loopback, the network suppresses delivery or another socket
  consumes replies, expose an attachment failure. Never silently widen the
  audience or require host networking.
- Receive a destination-scoped view over authenticated unicast. On a cache
  miss send only sanitised questions for that view. The router independently
  checks every request. It must never send a global catalog for client-side
  filtering. Run the same policy, completeness, suppression and expiry logic
  for a pod and an equivalent non-Kubernetes namespace.
- Answer local requests only. Never deliver LAN queries to the workload,
  advertise the workload, accept its announcements as evidence or reflect its
  packets. An unprobed answer is shared and carries no cache-flush bit.
  Suppress a conflicting name and its dependencies until the router supplies
  a destination-specific alias and the responder verifies it locally. Use
  [the same collision rules](#5-names-and-collisions). Send withdrawals where
  safe for data previously supplied. An application may announce independently,
  but the bridge never exports that announcement.
- A scoped resolver adapter for applications that use ordinary DNS to look up
  a hard-coded `.local.` host must first exclude cluster and other explicitly
  managed suffixes, including `cluster.local.`. Send only allowed local host
  questions to the admitted view. Apply the same admission and expiry rules
  to its local answers. Forward qualified discovery zones to the
  resolver with the cold-query budget. Preserve normal upstream behaviour,
  response codes and shorter timeouts for unrelated names. Never override
  `.local.` across the whole cluster.
- A client attempting only IPv4 multicast on an IPv6-only interface needs a
  client or attachment fix. A local translator interface for application traffic
  does not prove that multicast works. Keep device discovery, OS hostname
  resolution, dashboard state, API connections, callbacks and firmware updates
  as distinct checks.

An isolated responder that loses contact with the router may answer only
from its last validated view while its attachment and identity remain valid.
The earliest record, dependency, credential, view or admission deadline wins.
The 30-second maximum runs from issue, with no grace period at disconnect.
Do not renew on local reads. Stop immediately on known revocation, including
loss of attachment. After admission expiry require fresh admission and data
before resuming. Expiry of one record affects only that record and its
dependants. Broker death also ends socket authority immediately.

### What Kubernetes adds

Kubernetes supplies identity and lifecycle. A trusted controller or broker
matches a positive opt-in with an independent operator rule for namespace,
service account and workload labels. Bind admission to the live pod UID,
approved view, node, sandbox and verified attachment. A workload cannot assert
its own identity, select another view or turn its reader credential into a
publication credential. Scope a companion's credential to that workload and
keep the application container free of node and cluster credentials.

Require a running, non-terminating workload. A host-network pod cannot be
isolated by pod admission. Treat its link as a whole or deny that mode.
Revoke on removal, rule or identity change, rescheduling and lease expiry.
Recheck after opening sockets. For a node broker also check process start
time, namespace identity, interface index and addresses before handoff.
A reused PID, IP or pod name grants nothing. On broker death the worker must
lose the sockets, including after a pause. Never accept a worker-supplied
host PID, namespace path or command.

## 9. Publishing an application

**Keep ordinary DNS as the source for known application names.** If a user
opens `speed.example.test.` and the existing DNS and access path work, the
bridge has no job on that lookup. A service picker instead asks for a type,
for example `_http._tcp.local.`. An A or AAAA record does not identify the
instance, protocol, port, TXT or readiness. Standard
[Kubernetes DNS records](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/#services)
can point to a cluster address or individual pods. An explicit export supplies
the missing publication decision.

```mermaid
flowchart TB
    Name["Known application name"] --> DNS["Existing DNS"] --> IP["Existing address answers"]
    Service["Selected ready Service"] --> K["Kubernetes adapter"]
    Other["Approved non-cluster producer"] --> E["Leased service registration"]
    K --> E
    E --> A{"Identity, metadata, address and lease valid?"}
    A -->|"Yes"| P["Apply destination rules and check name ownership"]
    P --> B["LAN or workload mDNS browse and resolution"]
    A -->|"No"| H["Withhold or withdraw affected export"]
    B -->|"Readiness or lease lost"| H
```

### Generic registration

Accept a complete, bounded registration from an authorised producer. Apply
separate grants for each LAN and workload mDNS destination. A registration
never creates a Discovery DNS record, even for an authorised DNS reader.
A trusted producer can use existing DNS to obtain approved addresses or use
DNS-SD metadata in a configured private source zone. It must still supply the
explicit selection, identity, readiness and expiry. Do not enumerate arbitrary
DNS zones or import the bridge's own output. Do not infer readiness from a DNS
answer. Validate resolved addresses on every change and cap the registration
by the remaining DNS lifetimes when DNS was used.

| Field | Rule | Synthetic example |
| --- | --- | --- |
| Source and identity | Authenticated producer, stable resource ID and selected port identity | `apps`, `speed-42/http` |
| Presentation | One instance label, valid service type and optional subtypes | `Speed Test`, `_http._tcp` |
| Endpoint | Approved numeric external addresses, external port and preferred local target. The bridge controls final name selection. | `2001:db8:3::22`, `80`, `speed.local.` |
| Metadata | Bounded DNS-SD TXT strings, explicitly supplied | `path=/` |
| Authority | Producer session, generation, increasing revision, observed readiness and per-entry issue and expiry times | Ready, valid for 15 seconds, refresh every 5 seconds |
| Visibility | Applied by the router from operator policy. The producer cannot grant access. | `office` only |

Validate generated service identifiers against
[RFC 6335, section 5.1](https://www.rfc-editor.org/rfc/rfc6335.html#section-5.1).
Publish enumeration, browse PTR, requested subtype PTRs, SRV, TXT and admitted
addresses through the normal dependency and collision rules. Never copy private
producer metadata into TXT. Enforce the declared limits on entries, addresses,
subtypes, TXT and encoded bytes before accepting any part of a replacement.

A producer replaces its own set atomically. Omission withdraws an entry.
An empty replacement withdraws that producer's entire set. Ordinary DNS
stays intact.

| Result of a read | Next update |
| --- | --- |
| Complete, ready and permitted | Issue a fresh lease for that entry. |
| Confirmed readiness loss, deletion or loss of permission | Omit the entry and send the replacement immediately. |
| Inconclusive, including API failure or incomplete pagination | Grant no new lease. When updating other entries, retain the previously accepted entry only with its original issue time and expiry. Never reintroduce an expired or revoked entry. |

For AC24, issue A and B at second 0 with 15 s leases. At second 5, confirm
only A and fail the read of B. Stop further updates. B must expire by second
15 and A by second 20. In a second run, confirm B is unready at second 5.
The router must block B on receiving that withdrawal and retain A.

### Kubernetes adapter

Use only when Kubernetes owns the endpoint facts or their lifecycle. Read the
selected [LoadBalancer Service](https://kubernetes.io/docs/concepts/services-networking/service/#loadbalancer)
and [EndpointSlices](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/#conditions)
with scoped read-only credentials. The router does not need Kubernetes access.

1. Select namespace, Service, named external port and matching transport
   explicitly. Reject deletion, a changed UID during the read, ambiguous port,
   stale data, incomplete pagination and `publishNotReadyAddresses`.
2. Verify namespace, Service owner UID and Service label on each contributing
   slice. Match the port name and protocol to the selected Service port.
   Check a numeric `targetPort` against the slice port. For a named target
   use the matching slice's resolved port. Require a matching endpoint
   with an address, `ready=true`, `serving` true when supplied and no
   termination. Deduplicate overlapping slices. Check readiness for each
   advertised path. A different backend family requires an explicitly
   supported load-balancer path.
3. Use only approved numeric LoadBalancer virtual IPs (VIPs) and the external
   Service port. Exclude endpoint, pod, node, backend and ClusterIP addresses,
   hostname-only ingress, NodePorts and `targetPort`. Revalidate the submitted
   VIP at the router against a dedicated producer range.
4. Recheck the Service UID and selected fields after reading all slices.
   Reconcile consistent reads into the same registration as a non-cluster
   producer. Treat a confirmed deletion or changed UID as revocation of the
   old identity. Require a fresh complete read before accepting a replacement.

For the example, a browse must return `Speed Test._http._tcp.local.`, an SRV
pointing at `speed.local.` on port 80, TXT `path=/` and the approved VIP. Port
3000 is internal. Port 443 needs its own selection. Existing DNS may also have
an A record for a static NAT46 mapping. The ordinary record by itself cannot
authorise a translated mDNS answer.

## 10. Address families and translation

Support native IPv4 and IPv6 independently. Distinguish the family used for
the mDNS exchange, the address types carried in the answer and the address
families the destination can use. A dual-stack LAN may contain single-stack
clients. Do not infer the client's application capabilities from a multicast
packet. Configure the permitted endpoint families per destination.

| Evidence and destination | Result |
| --- | --- |
| Permitted native address in the requested family | Return native addresses. Suppress synthesis in that family. |
| IPv4-only device, IPv6 audience | If explicitly enabled and NAT64 is ready, derive AAAA using the designated prefix. Otherwise return no derived address. |
| IPv6-only device or VIP, IPv4 audience | Offer an A record only for an already installed, verified NAT46 mapping to that exact endpoint. |
| No eligible endpoint after filtering | Suppress the dependent service on that destination. Retain usable answers on other paths. |
| Both translators unavailable | Keep native discovery. Withdraw only the affected derived records and any services that lost their last usable address. |

Translation is off by default. Apply source admission and explicit denials
before translation. A destination accepting only IPv6 can use an admitted A
as NAT64 input without publishing that A. Reject a derived result if either
the input or output violates policy. The bridge reads existing translator state.
Verify the instance, configuration, admitted prefixes, actual interface,
relevant routes and current mapping generation. Reject ambiguous or stale
state, a default route as the only evidence for a required specific path,
reserved aliases, overlapping pools and duplicate mappings. Sample each
translator independently. Never modify a route, generate test traffic to
allocate a mapping, change a translator or translate an already derived record.

Use a network-specific prefix for private IPv4 destinations. With the example
prefix `2001:db8:64::/96`, `192.0.2.42` becomes `2001:db8:64::c000:22a`
under [RFC 6052](https://www.rfc-editor.org/rfc/rfc6052.html#section-2.3).
Bind each derived record to the native record and mapping or readiness sample.
The earliest expiry wins. An admitted sample cannot override a forbidden native
address. When a native answer appears, retire the derived answer for that family.

The ordinary DNS authority returns the native data to its approved resolver.
[DNS64 synthesis](https://www.rfc-editor.org/rfc/rfc6147.html#section-5)
is that resolver's decision. Validate that path separately from bridge-generated
mDNS answers. A client-side translator, a configured DNS64 prefix and a running
NAT64 service are different dependencies. None proves the return route works.

## 11. Operations and failure handling

### Process lifecycle

Start disabled until configured. Validate settings, open trusted state, acquire
exclusive ownership, bind the selected attachments and install permanent
interests. Mark each path ready independently once it can process requests.
Retry missing attachments with capped, jittered backoff. Reconcile on link,
policy, registration, observation and expiry events without relying on a query
to trigger cleanup.

On graceful shutdown, refuse new work, cancel outstanding lookups, revoke
reader and producer sessions, send applicable withdrawals, release sockets
and flush durable state. On a crash, independent leases and receiver TTLs
bound stale answers. A restart must reacquire evidence before serving.

### Trust and state

- Treat packets, client questions, registrations, browser events and peer
  responses as untrusted. Authenticate and authorise workload feed readers,
  remote lookup peers and registration writers separately over an
  integrity-protected, confidential channel, for example
  mutual TLS. Bind credentials to a source or audience. A network allowlist
  complements peer identity. Reader access must never imply write authority.
  Authorise local IPC peers by operating-system identity and operation.
  Restrict ordinary DNS listeners to configured resolvers and direct readers
  in their admitted network views. LAN multicast visibility is link-wide.
- Separate privileged attachment and observation from DNS serving, workload
  answering and registration. A DNS reader cannot open raw sockets or mutate
  ownership. A workload responder needs no runtime socket, host mounts or
  network administration capability. Prevent two active publishers from owning
  the same attachment. Disable competing multicast reflectors on managed links.
- A delivered view is an atomic replacement with a schema, audience, producer
  identity, generation, session ID, policy revision, content revision, issue
  time, maximum expiry and per-record origin and expiry. Bind a solicited reply
  to the request. Authenticate both endpoints before accepting it. Reject
  unknown ownership, mismatched audience, stale replies, time anomalies,
  revision rollback, same-revision mutations and a changed session reusing a
  generation. A duplicate does not extend validity.
- Track progress separately for each authenticated producer and scope on
  both the registration and view paths. A generation identifies a producer
  session, independent of transport reconnects. Within it, require a higher
  revision for any replacement or lease renewal, even with identical records.
  A new session must advance the generation before restarting the revision
  counter. Never decrease the policy revision of a delivered view. An older
  or duplicate message cannot restore authority after expiry or restart.
  Renewing a view grants no extra lifetime to the facts it contains.
- An accepted empty replacement clears that scope. A malformed or rejected
  message cannot partially alter a valid view, extend a lease or lower a
  replay watermark. A known revocation takes priority over the previous lease.
  Loss of the local ownership connection withdraws its publisher claims.
  Remote registrations and disconnected readers retain only their remaining
  [leases](#qualification-profile). Expiry must work without another message.
- Persist name reservations, producer identity and replay watermarks across
  restart. Never persist live authority to advertise. Use atomic state updates
  and a single writer per ownership scope. On state loss report a recovery
  fault. Require trusted restoration or deliberate operator re-enrolment.
  Automatic restart cannot silently accept older generations.

### Failure matrix

| Event | Required behaviour | Recovery evidence |
| --- | --- | --- |
| Selected link down, replaced, renumbered or index reused | Retire its sockets, queued events and evidence. Withdraw affected imports on surviving links. | New generation, usable binding, fresh observations and successful probes |
| Unrelated interface change or unusable secondary address | Keep healthy views and watches running | No reset count increase on the unaffected paths |
| Avahi restart, daemon owner change, socket loss or unaccounted event loss | Invalidate affected state, stop claims, discard stale callbacks and report degraded scope | Rejoin, restore permanent watches and obtain fresh wire answers |
| Publisher stalled or collector paused | An independent supervisor or expiring backend stops stale answers even while reconciliation is blocked | New session accepts only current ownership, evidence and deadlines |
| Backend rejects one registration | Isolate it, preserve established neighbours, retry with bounded backoff and fresh authority | Confirm establishment before reporting success |
| Clock goes backwards, machine resumes or a deadline becomes uncertain | Stop using affected leases. Keep the last accepted revision. | Re-establish timing and reacquire evidence |
| Credential expires, workload moves or policy changes | Revoke affected rights, cancel work and close invalid sockets | New admission and scoped replacement, never implicit fallback |
| Service API, producer or translator fails | Stop renewal, honour earlier explicit withdrawal and expire independently | New verified read or sample, no impact on unrelated sources |
| Sustained overload | Shed excess work, preserve withdrawals and existing complete answers, report exact bound reached | Drain fairly without restart or stale replay |

### Qualification profile

These are pass limits for the reference workload. Record any additional
profiles separately. Safety and expiry rules apply at every load. Measure
elapsed time on the observing component's clock. Use a common capture clock
or record the uncertainty when correlating different hosts.

| Item | Reference target |
| --- | --- |
| Single healthy LAN import | Establish and resolve within 5 s of receiving the last required record, with at least 30 s of source lifetime remaining, spare capacity and no conflict. |
| Late device | On a healthy idle link, send a matching browse within 30 s of arrival for an explicitly watched type. Apply the separate 5 s resolution limit from receipt of complete evidence. |
| Warm lookup | For each path, time 100 distinct, single-packet, unsuppressed questions from client send to usable reply. All 100 must succeed. The 95th fastest must take at most 250 ms for mDNS or 100 ms for direct DNS. |
| Cold native DNS | With no positive or negative evidence, complete a healthy miss 6.00–6.25 s after the authority starts the lookup. Client deadlines from send are 8 s direct, 30 s through chained DNS64 and 32 s through the application adapter. |
| Withdrawal | Enforce the [last-send bound](#independent-clocks) at known deadlines. On an unexpected invalidation, block new positives and queued replies when processed. Attempt safe withdrawals on working links within 1 s of that event. For an unrescued goodbye or flush, start this 1 s at the shortened expiry. |
| Leases | Local publisher authority, workload view and admission each last at most 30 s. Refresh workload view and admission every 5 s. Registration lasts at most 15 s with refresh every 5 s. Translation samples last at most 10 s with resampling every 2 s. Measure each from issue or observation. |
| Burst | Five dual-stack links, three DNS source zones, 30 dual-stack devices, 16 registrations and two isolated readers. Resolve every eligible instance within 25 s of the first input in the burst. |
| Capacity | 4,096 source records across the collector, 4,096 rendered record copies per publication batch, 1 MiB (1,048,576 bytes) per encoded batch and 1,024 backend objects per connection. Count the full encoded envelope and each copy per interface and family. |
| Demand | At most 64 active DNS lookups including coalesced waiters, 64 TCP connections across listeners, 16 requests in flight per connection and 16 distinct cold interests per source. Each waiter counts once against the request limit. Identical questions share one interest. |
| Query rate | One allowance per link across both families. Start with 20 packets, refill at 20 packets/s up to 20. Charge one per outgoing browse or lookup packet including retries. Exclude answers, probes and withdrawals. |
| Endurance | Run 60 min of churn on each architecture under the installed resource ceilings. No crash, lost withdrawal, unbounded queue growth or leaked sockets or retired objects after draining. |

Reserve capacity for enumeration, explicit browse interests, dependencies,
withdrawals and ongoing renewals. Count shared dependencies once per output
interface and family in each batch. Keep evidence, LAN publication,
ordinary DNS and workload delivery budgets independent.
Prefer established complete services over new ones at capacity. Give deferred
work a bounded, fair retry queue and recheck eligibility on dequeue. Release
an object slot only after confirmed release or termination of its owner.
A quiet source must make progress during a noisy neighbour's burst. Publish
the limits for pending work, retries, alias attempts, partial records and
registration fields in the dry run. Test the declared bounds and the first
item over each bound.
Reject excess DNS work with `SERVFAIL` on admitted connections. Reject
excess connections without acquiring a lookup slot. Do not queue either
for later replay.

### Operator visibility

Expose liveness, configuration revision and readiness per link, family and
delivery path. An empty healthy LAN is ready. A running process with a broken
reader or failed registrations must show the affected scope as degraded.
Expose counts of accepted and rejected observations by reason, incomplete
services, live owners, collisions, withdrawals, queue depth, deferrals, oldest
wait, query latency, remaining leases, last successful refresh and translation
readiness. Make successful DNS answers distinguishable from cache misses,
denials and upstream failures.

Report the first failure promptly, summarise repeats at most once per minute
and report recovery once with duration and failure count. Distinguish
`generation_rollback`, `epoch_conflict`, invalid data and transport failure.
Keep default logs and metric labels free of device names, addresses, workload
IDs, TXT, question bodies and credentials. Offer an authorised local diagnostic
that explains a specific path from last observation to rule, expiry and
publication status. Never make a replay rejection a liveness restart trigger.

### Lanrith Console and monitoring

Lanrith already checks the health of the enabled systemd units. The target
adds a read-only status interface so an authorised operator can investigate a
missing service without packet capture. Discovery must continue when the
Console or monitoring service is unavailable.

- **Device detail.** Show observed hostnames, services and ports, source
  network, native and translated addresses, last observation, expiry and
  destinations where publication is established. Distinguish a live
  observation from a saved alias. Never merge device identities solely
  because two links reported the same hostname.
- **Path diagnosis.** Given a source, service and destination, show each
  decision in order. Include evidence freshness, source admission, record
  completeness, rule and revision, address selection, translator readiness,
  name ownership and publication result. Show the first blocking reason and
  mark later steps as unevaluated. For example, an established service with
  no connection test has unknown application reachability.
- **Reporting and permissions.** Feed aggregate metrics and structured events
  into Lanrith's existing monitoring and logging paths. Use the Console's
  existing access controls for detailed reads. Restrict results to authorised
  networks, omit raw TXT and credentials, and mark stale or unavailable data.
  The interface cannot register services, change policy, refresh evidence or
  trigger a network probe.

## 12. Acceptance criteria

Use the [reference deployment](#2-reference-deployment) and
[qualification profile](#qualification-profile) unless a row changes a
condition. Each ID covers every case in its row, its assigned
[regressions](#14-regression-history) and the applicable lab steps in
[section 13](#13-test-plan). A pass requires all of them.

- Compare decoded answers, authority and additional sections, unsolicited
  announcements, probes, workload deliveries and resolver caches. Count only
  traffic attributable to the bridge. Check withdrawals separately.
- For each denial, prove the same fixture works with a grant on the same
  family. Use a clean client for the denial. Capture before the request and
  continue for at least 30 s and through a full positive control renewal and
  withdrawal, whichever finishes later. Use a unique name and trace the
  source lookup to separate client demand from continuous browsing.
- For revocation, keep the warm client and add an empty-cache client.
  Record the event, when each component learnt of it, last positive send,
  withdrawal attempt and client eviction. Apply the withdrawal and cache
  bounds independently. A safe goodbye for prior data is permitted.
- Run each fault from a working baseline. Restore healthy inputs, verify
  recovery and repeat the denied control. If the control fails, the denial
  proves nothing. A bridge failure on the permitted path fails the case.
  A broken fixture or incomplete capture leaves the affected check unverified.

### Visibility and record correctness

| ID | Arrange and exercise | Pass condition |
| --- | --- | --- |
| AC01 | Start LAN-only without cluster credentials, remote listeners or translation. Browse the [example printer](#getting-from-a-browse-to-an-endpoint) from `office`. Resolve SRV, TXT and each address separately. | One Studio instance resolves within 5 s of complete evidence, with port 631, exact TXT and both example addresses. No second copy on the source. Separately verify a connection reaches the test printer. |
| AC02 | Give `office` its own local service. Try the reverse path, a transitive path via `office`, an excluded link and an unapproved workload. Try direct names, subtype, enumeration, reverse and `ANY`. | Zero denied records, including in probes and workload feeds. No source traffic caused by a denied question. No client packet crosses a link unchanged. |
| AC03 | Restrict an active rule to IPP. On a fresh name query the host before SRV, then supply SRV, TXT and the address in stages. Deny the subtype, then the host. Repeat with an alias and a host-only grant. | No host query leaves before permitted SRV. Missing dependencies are fetched internally. Only a complete chain exposes the host. Subtype denial removes only that membership. Host denial clears dependants. Host-only yields no service data. |
| AC04 | Let an empty watch reach maximum backoff. Immediately after a browse, add a device that answers only that configured type. Separately add a host with no service and an unknown type that answers enumeration. | Empty link reports ready. Capture the next matching browse within 30 s of arrival and resolve within 5 s of complete evidence. A cold host query resolves without a service. Both types appear without restart or registry update. |
| AC05 | Deliver records out of order across transports. Move the only address to another source, omit TXT, set port zero, use a root or foreign target and send conflicting SRVs in separate trials. Also omit just the PTR. | No incomplete or cross-source chain. Without PTR a complete direct instance resolves but has no browse membership. Restoring the missing or invalid data restores the exact chain. |
| AC06 | Use binary TXT, an empty string, zero-octet TXT, duplicate keys, escaped dots, UTF-8, case variants, 63- and 64-octet labels, subtypes and multiple addresses. | Preserve label boundaries and valid TXT bytes. Normalise zero-octet TXT as specified. Deduplicate equivalent records. Reject the overlong label without corrupting an established neighbour. |
| AC07 | In the [example subnet](#example-policy) test IPv4 endings .0, .127, .128 and .255, plus a foreign address, loopback and a link-local IPv6 sender before and after exclusion. Repeat with additional records and delegated reverse DNS. | Only .127 of those four IPv4 addresses is eligible. Retain independent valid members. An allowed link-local sender can supply an eligible endpoint. Its link-local address and all evidence from an excluded sender remain hidden. |
| AC08 | Collide hosts only, instances only, then both on two sources. Add a local owner before and after imports. Reverse arrival order, restart, collide with a reserved alias and remove one source. | The [collision table](#5-names-and-collisions) holds on both families. Uncontested originals appear once. After convergence the same conflicts yield the same aliases. PTR, SRV, TXT and address owners agree. The local owner and unrelated names survive. |
| AC09 | Exercise each [question form](#what-to-send), including direct unicast, probes, legacy ports and continued known answers. Offer TTL 4 with known TTLs 1, 2 and 3. Fail one send. | For the isolated QM test only TTL 1 elicits a reply. Match destination, ID, questions, delay and cache-flush bits to the table. No suppression from a failed send or the other family. |

### Time, recovery and isolation

| ID | Arrange and exercise | Pass condition |
| --- | --- | --- |
| AC10 | Queue a 12 s record for 4 s. Repeat a hint and snapshot. Sample at 1 s and just below 1 s remaining. Exercise a silent 120 s record, suspend and a clock rollback separately. | At most 8 s remain on processing. No replay renewal, rounding up or answer past a known bound. Active refresh follows the four windows and stops by second 120. Uncertain leases stay unusable until revalidated. |
| AC11 | Send a goodbye on IPv6 for data also seen over IPv4. Rescue at 900 ms, then repeat without rescue. Split a flush burst and deliver an older packet late. | A 900 ms rescue preserves ownership. Without rescue the member expires by 1 s from receipt or its earlier deadline. Valid burst members survive. Superseded data never reappears. |
| AC12 | Share a host and enumeration PTR between instances. Reset one local registration while a matching remote enumeration is live. Repeat unchanged renewals. | Remaining instance, host and type stay visible. No false remote removal, loop, repeated reprobe or type churn. Last owner removal clears the type. |
| AC13 | Shut down cleanly, kill or pause the collector, stall the publisher and drop goodbyes separately. Probe around the [fixed TTL deadlines](#independent-clocks) and repeat with a shorter source lease. | Clean shutdown releases sockets and attempts safe goodbyes. With a 30 s deadline and 1 s allowance, a fixed 5 s reply stops by second 25 and a fixed 1 s reply by second 29. Cached answers expire within the issued TTL even during a stall. |
| AC14 | Restart the mDNS engine, overflow a required event queue, change a selected address and reuse an interface index. Also change an unrelated interface. | No old callback or cached hint repopulates a retired generation. Recovery needs fresh wire data. Unrelated changes do not reset healthy discovery. |
| AC15 | Try unknown and duplicate fields, a self-export and overlapping zones on first start and reload. Revoke an active rule with responses queued, then submit a valid addition. | Invalid startup exposes nothing. Invalid reload preserves the whole previous revision. Dry run reports each error. No queued answer escapes revocation. The new revision and effective paths match the valid change. |
| AC16 | On view and registration paths, replay an older generation, change session within a generation and mutate a revision. Also roll back a view's policy revision. Repeat after restart and simulated state loss. | Reject without renewal or lower watermark. Report each distinct failure and one recovery as specified. State loss blocks the affected scope until trusted restoration or re-enrolment. A verified newer generation restores only fresh data. |
| AC17 | Exercise each [capacity and demand limit](#qualification-profile) separately, including duplicate waiters and one cancellation. Hold backend release acknowledgements. Free one slot as newer work arrives. | No overrun, premature reuse, partial publication or loss of other views. One interest serves remaining waiters. Excess demand is shed as specified. The oldest eligible waiting publication that fits gets the released slot before newer arrivals. |

### DNS, workloads and application exports

| ID | Arrange and exercise | Pass condition |
| --- | --- | --- |
| AC18 | Put identical names on two links. Query the staff resolver, then a denied view with the first cache warm. Test forward, reverse, static overrides, browse, subtype, enumeration, `ANY`, `NSEC` and `NSEC3`. Try foreign zones, transfers and updates directly. | Only granted records, source suffixes and type bits appear. Static answers win. SOA, NS and domain enumeration cause no multicast. The authority returns `REFUSED` for denied views, foreign zones, transfers and updates. No cross-view cache reuse or public fallback. |
| AC19 | Run cold, warm, silent and link-loss cases directly and through the real chain. Pipeline warm behind cold on TCP, cancel a waiter, force UDP truncation with and without EDNS, and exercise DNS64. | Meet the [DNS budgets](#qualification-profile). A silent healthy source yields NODATA with SOA. Lost observation yields `SERVFAIL` without cached absence. The warm ID returns first. TCP retry gets the complete answer. Cancellation releases only that waiter. |
| AC20 | Give equivalent native grants to a DNS-only client, a standalone namespace and a pod. Test the same unmodified mDNS browser with each attachment. Break loopback, restore it, then introduce a local name conflict. | Same permitted native endpoints. DNS needs no responder. The namespace needs no cluster. A broken attachment reports failure without widening access. The local owner survives. No workload identity, original query packet or announcement reaches a device LAN. |
| AC21 | Revoke opt-in, identity, credentials and policy separately. Reuse PID, name or IP, move nodes and kill the broker with a paused worker. Separately isolate the reader and withhold view, admission and API refresh in turn. | Known revocation stops answers immediately. Broker death ends socket access even after resume. During isolation no answer outlives the earliest valid deadline or 30 s from issue. A replacement inherits no sockets, answers or lease. |
| AC22 | On an IPv6 controller run a fixed `.local.` host query, a cold qualified lookup, a real `svc.cluster.local.` name and an unrelated name through the application adapter. Saturate cold interests. | The adapter confines local host queries to the admitted view. Qualified cold queries meet the adapter budget when admitted. Cluster and unrelated queries retain their normal route, response code and configured timeout under load. No private name reaches public DNS. |
| AC23 | Resolve `speed.example.test.` with export disabled. Register [Speed Test](#kubernetes-adapter) first with a generic producer, then separately with Kubernetes. Grant LAN alone, add a workload grant, then send an empty replacement. Try a grant to Discovery DNS. | Both runs return the same instance, target, TXT, VIP and port 80 only on granted paths. No backend or port 443. Empty replacement removes only that producer. Reject the DNS grant. Existing application DNS remains unchanged throughout. |
| AC24 | Run the [two-entry renewal test](#generic-registration). Change Service UID mid-read and supply foreign, terminating, incomplete or stale slices. Try `publishNotReadyAddresses`, a mismatched port, an old replacement and a DNS-sourced registration with a shorter TTL. | No invalid export or renewal. Confirmed loss triggers withdrawal on observation. Inconclusive reads leave the old deadline intact. Silent loss expires by 15 s from issue or earlier DNS expiry. Only a fresh consistent read can restore the export. |
| AC25 | Try unprotected transport, a wrong peer, a reader attempting publication, a forged identity, a mismatched view or request, and an out-of-range VIP. Include a malformed entry in an otherwise valid replacement. | No mutation, renewal, cross-view read or partial registration. The previous authorised state expires normally. Diagnostics distinguish denial from transport failure without exposing request contents. |
| AC26 | Exercise the [address matrix](#10-address-families-and-translation) over each transport. Add a native address after synthesis. Test NAT64, mapped and unmapped NAT46, unequal generations, an invalid route and loss of each translator. | The permitted native family wins. Only verified mappings appear. A known invalidation blocks the derived record immediately. Without refresh it expires within 10 s of sampling. Independent native and translated answers survive. No mapping is created. |
| AC27 | Run the [load trials](#load-trials) on AMD64 and ARM64. Maintain reads, renewal and churn for 60 min on each. | Meet the [profile limits](#qualification-profile) on each architecture. Within 25 s resolve 46 instances per granted mDNS destination and 30 through DNS. During churn only affected paths change. No unaccounted resets, duplicate owners or stale positives. |
| AC28 | Block a test application port, then permit it in the harness. On a working translated path remove and restore only the downstream return route, keeping the router's sampled routes valid. | Browse and resolution stay correct. The connection fails while blocked or missing a return route and succeeds after restoration. The bridge changes neither network policy nor translator state. |

### Lanrith platform acceptance

| ID | Arrange and exercise | Pass condition |
| --- | --- | --- |
| AC29 | Render discovery disabled, the [LAN-only grant example](#owner-configuration) and then explicit DNS, workload and producer grants. Change a VLAN prefix, add a nested exclusion and try an unknown network. | Disabled means no active discovery units, listeners or grants. LAN grants imply no reverse, reader or writer rights. Generated consumers agree on effective interfaces and ranges. Invalid references block assembly. |
| AC30 | Boot with a delayed interface. Check Avahi reflection, D-Bus permissions and nftables counters. Remove and restore the selected link, first empty and then with a device. | Reflection is off. Only selected links participate. The collector cannot register and the DNS account cannot publish. The missing attachment is degraded. The empty usable link becomes ready. Publication resumes only after fresh evidence and probing. |
| AC31 | From a pod, resolve a cluster Service via CoreDNS and an ExternalDNS-managed name and cold sensor via CoreDNS and Unbound. Stop Discovery DNS, let caches expire and repeat. Restart it and query a fresh sensor name. | Only discovery fails during the outage. No private question reaches public upstreams. Both cold successes meet the resolver budget without changing ordinary records. |
| AC32 | Enable a workload reader alone, then a producer alone, then both. Test Cilium policy and router admission independently, including a reader attempting a write. Remove the producer. | Only enabled listeners open. Each peer needs both network access and the correct grant. Removing the producer withdraws its service and leaves authorised reading and ordinary DNS intact. |
| AC33 | Vary the discovery grant and the Policy Agent's application permission independently for an ESPHome test endpoint on TCP 6053. Test all four combinations. | Visibility follows the discovery grant. A direct connection to the known test address follows application policy. No discovery action changes a firewall rule. |
| AC34 | As an authorised operator inspect permitted and blocked paths. Repeat with a reader denied the source network. Expire translator readiness, disconnect monitoring and the Console, then restore them. | The operator sees freshness and the first blocking stage. The denied reader gets no device details. Diagnostic reads cause no probes or lease change. Metrics omit private data. Discovery continues through the monitoring and Console outage. |
| AC35 | Test router-first and cluster-first upgrades with a signed image and Flux-managed workloads. Exercise a name conflict, replay, canary rollback and broker removal after rescheduling. | Compatible pairs retain scoped results. Unsafe pairs fail closed with a documented safe order. Reservations and replay protections survive both directions. No duplicate publisher. Remove the broker only after every affected client passes on its replacement. |

## 13. Test plan

### Layers and evidence

The coverage column assigns checks to each layer. Run the parts of a case
that the layer can observe. For example, a clock test can prove the TTL
calculation for AC10. A capture must also prove the last actual send.

| Layer | How to exercise it | Coverage |
| --- | --- | --- |
| Deterministic unit and property tests | Inject receive time, processing time, lease clocks, ordering, policy and backend acknowledgements. Permute duplicate packets and source order. Compare canonical decoded RRsets and deadlines. | AC03–AC12, AC15–AC17, AC24–AC26 |
| Parser and state-machine fuzzing | Generate malformed compression, counts, flags, partial datagrams, oversized names, TXT strings, invalid registrations, duplicate fields and interleaved state transitions. Enforce memory and time limits. | AC05–AC07, AC09–AC12, AC16–AC17, AC25 |
| Isolated transport integration | Use real interfaces, independent clients, real mDNS sockets and an actual publication backend. Exercise loss, coalescing, collisions, stalled I/O, socket handoff and restarts. | AC01–AC04, AC07–AC17, AC20–AC21 |
| Resolver integration | Run the authority behind a real recursive resolver, then add DNS64, cluster DNS and the application adapter. Test UDP and TCP with empty and warm caches. | AC18–AC20, AC22, AC26 |
| Workload and producer integration | Test the generic reader and producer without Kubernetes. Repeat with a disposable K3s cluster, real Service and EndpointSlice updates, actual admission and a denied control. | AC20–AC26 |
| End-to-end and endurance | Run installed router and workload artifacts under deployment limits. Use Linux and a second independent mDNS client stack, wired and Wi-Fi clients, and routed test endpoints. | AC01–AC28, especially AC27–AC28 |
| Lanrith platform | Exercise the owner compiler, signed image, real DNS chain, firewall, cluster policies, Console access and independent upgrade paths in the integration lab. | AC29–AC35 |

For generated sequences, save the seed, limits and smallest failing input.
Every positive answer must have a live, authorised provenance chain. With
the same evidence, reducing permissions cannot authorise a new source fact.
Compare source identities before name selection. Compare final RRsets after
independent events converge with the same reservation history and capacity.
Advancing time without fresh evidence cannot extend a deadline. A publication
can never create fresh observations of itself.

For AC05–AC09, start with a valid packet and change one property per trial.
Include wrong interface or generation, hop limit 254 and 255, wrong ports,
bad checksums, invalid compression and mismatched unicast. Supply a matching
unicast reply just inside and outside the two-second window. Reassemble a
single-record 9,000-byte packet and reject one of 9,001 bytes, counting IP
and UDP headers. A malformed datagram contributes no records. An unsupported
record in a well-formed datagram leaves valid neighbours eligible.

Across AC12–AC17, AC21, AC24 and AC26, exercise every event and recovery in
the [failure matrix](#failure-matrix). Hold one backend acknowledgement through
expiry and reject another registration while its neighbour stays live. Check
that pending owners never count as established. For AC16, repeat each
failure for over a minute, verify the reason codes and reporting interval,
then count one recovery. Check logs and metrics for the synthetic names,
addresses, TXT, IDs and credentials used in the trial.

### Reproducible network lab

1. Build a router and isolated namespaces or VMs on five selected links
   (`devices`, `office`, a second source, a denied client and a third source)
   plus an excluded link. Use the [example policy](#example-policy) addresses
   for `devices` and `office`. Give the other links distinct native prefixes.
   Use distinct L2 segments and non-overlapping zones for the three sources.
   Allow routed unicast only as the case requires.
   Verify UDP 5353 cannot cross unaided and no other reflector is running.
   Disable checksum offload on synthetic links if it obscures wire validation.
2. Start independent packet capture on every test link before starting the
   bridge. Correlate harness event markers with captures. Record direction,
   interface, transport, flags, all DNS sections, TTL and time. Use only
   synthetic traffic. Do not commit raw captures.
3. With the bridge stopped, prove the printer works on its own link and cannot
   be browsed from the destination. Start with no rule and repeat. Then grant
   only `devices` to the `office` LAN. Give the printer records 120 s TTL
   and run these mDNS checks on `office` once publication is established.
   Measure AC01 separately with the browser open before arrival. Verify
   the same rule alone gives no DNS or workload access. Use a separate
   advertised test service for AC28.

   ```sh
   avahi-browse --resolve --terminate _ipp._tcp
   avahi-resolve-host-name -4 studio.local
   avahi-resolve-host-name -6 studio.local
   ```

   Now enable Discovery DNS and grant `devices` to the `staff` DNS view
   independently. Delegate `devices.example.test.` and `2.0.192.in-addr.arpa.`
   to the authority. Add a native PTR from `42.2.0.192.in-addr.arpa.` to
   `studio.local.` on the source. Use the staff resolver as the client's
   default on this native path.

   ```sh
   dig +time=8 +tries=1 _ipp._tcp.devices.example.test. PTR
   dig +tcp +time=8 +tries=1 Studio._ipp._tcp.devices.example.test. SRV
   dig +time=8 +tries=1 studio.devices.example.test. AAAA
   dig +time=8 +tries=1 -x 192.0.2.42
   ```

   Expect `Studio._ipp._tcp.devices.example.test.`, SRV port 631 with target
   `studio.devices.example.test.`, AAAA `2001:db8:1::42` and that same host
   as the reverse target. Repeat through the operating system and the real
   application. For AC18 add separate grants to the other source zones and
   test the same names with different addresses.
4. Repeat each permitted case with empty destination caches and a continuous
   browser already open. Replay a later unsolicited change. Verify all members
   and aliases in decoded DNS fields. Correlate an absent answer with a working
   control on the same family. Apply the [denial window](#12-acceptance-criteria).
5. Inject one failure at a time, then combine a source change with a queued
   answer, a clock change with renewal, and a backend stall with expiry.
   Check outstanding leases before and after each event. Verify recovery in
   the same run. Avoid fixed sleeps for readiness. Wait for a specific event
   with a hard deadline, then start the next assertion. Use the profile's
   deadlines where specified. For a restored idle LAN with a silent device
   on an explicit watch, repeat the AC04 timing checks. For steps without
   a profile limit, record the configured retry ceiling and test deadline
   before running the case. A timeout fails that step.
6. Run [capacity, burst and endurance](#load-trials) separately. Keep
   overload out of the reference latency measurements.
7. Test the real resolver chain without first looking up the test name. Use
   unique names for cold trials and the same names for warm trials. Confirm
   the collector also starts cold. Delay a **multicast** answer until second
   four. Withhold all AAAA evidence for six seconds before A succeeds. Test
   two successive DNS64 stages. Set the client timeout for the actual path.
   Fill the cold quota while querying a cluster Service. Check timeouts,
   TTLs and codes at each hop. For truncation, exceed 512 bytes without EDNS
   and 1,232 bytes with EDNS, require TC and retry over TCP. For cancellation
   join two callers to one lookup, disconnect one, then the last. Check the
   underlying interest count goes from one to one to zero.
8. For K3s, run both controller-like clients and a denied pod. Run AC20–AC22
   with the sidecar and broker in turn. Compare mDNS with a standalone
   namespace. Test IPv4-only, IPv6-only and dual-stack attachments. Move an
   admitted workload between architectures. Confirm no answers leak to a
   neighbouring namespace. Compare an ordinary cluster query with and
   without the local adapter using the same upstream and timeout.
9. For AC23–AC25 keep ordinary A and AAAA records live while withdrawing
   readiness. Restore it and repeat with one ready and one terminating
   endpoint. The ready endpoint must keep that path eligible. Include
   overlapping slices, pagination failure and a UID change between pages.
   Verify the external port by decoding SRV. For AC26 and AC28 use
   real translators and verify a harmless test connection and return path.
   A mocked readiness sample proves only selection.

### Load trials

- **Capacity (AC17).** Vary one limit at a time, holding other budgets below
  their ceilings. Test just below, at and above it. Count encoded bytes before
  transport framing. Use a controlled backend to isolate the record budget
  from the object budget. Repeat with a real backend for object exhaustion.
  For the [ten-pair regression](#14-regression-history), use a separate
  source outside the five dual-stack destinations to avoid self-export.
  Verify 4,090 copies fit and 4,100 exceed the record limit. Saturate one
  source while a quiet source requests a free slot. Confirm progress while
  the burst continues. Check the combined IPv4 and IPv6 packet allowance.
- **Burst (AC27).** Release 30 dual-stack devices on one source together
  with 16 distinct registered applications. Each device has one A, AAAA,
  browse PTR, SRV and TXT. All share one type PTR. Replay identical facts on
  both transports. Expect `30 × 5 + 1 = 151` unique native records. Give
  each application a distinct IPv6 VIP. Use long-lived native records
  and renew registrations and reader leases throughout the trial.
  Grant both sources to `office` and the two readers. Give staff DNS access
  only to the observed source. Start the clock on first receipt and stop
  when the last eligible endpoint resolves. Expect 46 instances on each
  granted mDNS destination and 30 in the corresponding DNS zone.
- **Warm queries (AC27).** With all records live, ask for A, AAAA and SRV
  for each of the 30 devices and TXT for the first ten. Use a dual-stack
  endpoint grant on `office` and the DNS view. Avoid known-answer suppression,
  continued queries and recently multicast duplicates. Run the series once
  per path, separately from link churn. Verify no new source lookup was
  caused by a warm request.
- **Endurance (AC27).** Record installed memory, task, CPU and descriptor
  limits before starting. Keep two readers active. Each minute repeat the
  warm series, withdraw and restore one device and one application, then
  cycle one selected link while another stays healthy. Rotate the affected
  devices and links. Keep a timed event log. After 60 cycles stop new demand,
  restore the baseline and let outstanding work expire or complete. Compare
  live owners, sockets, pending and retired objects with the initial settled
  state. Record p50, p95 and maximum latency, peak RSS, CPU, task and socket
  counts, queue peaks, retries and emitted packets. Check every withdrawal
  against the event log.

### Lanrith integration lab

1. Extend the [Lanrith compiler tests](https://github.com/Lanrith/lanrith/blob/d4084c5cf44e33e70c110bccbedff5482f434824/tests/unit/compiler/discovery/test_discovery.py)
   with a synthetic owner fixture. Run `python3 -m lanrith validate config.yaml`
   and `python3 -m lanrith render config.yaml --output rendered` in the platform
   checkout. Compare the generated manifests, resolver zones, D-Bus permissions,
   systemd dependencies and effective firewall ranges before and after the
   prefix change. First show that the pinned compiler accepts the fixture
   without `sharing` and rejects the new field. The target compiler must
   accept the valid rules and reject the invalid variants in AC29.
2. Boot the assembled image in an isolated lab. Inspect unit readiness and
   network namespace placement, then run the [native discovery checks](https://github.com/Lanrith/lanrith/tree/d4084c5cf44e33e70c110bccbedff5482f434824/tests/native/discovery).
   From separate client networks, record DNS answers at each hop, packet
   counts on excluded links and independent connection results. For AC33 use
   a known address, a fresh connection and no other grant to the same port.
3. Reconcile the test K3s manifests with Flux. Exercise reader-only,
   producer-only and combined deployments. Change one network policy at a
   time to distinguish cluster denial from router rejection. Compare Console
   results with observed wire data, then repeat the positive and negative
   controls after each upgrade and rollback. Record router and cluster
   versions independently.

### Existing repository entry points

These commands exercise current behaviour. The acceptance matrix includes new
requirements that need additional tests. Run privileged integration tests only
in a disposable Linux lab with the dependencies in the
[CI workflow](../.github/workflows/ci.yml). Run the native socket tests as a
non-root account. Supply real resolver binaries for the resolver-chain tests.
Set `UNBOUND_TEST_BINARY` and `COREDNS_TEST_BINARY` to the tested binaries
and check the verbose output for skips. See [resolver qualification](DISCOVERY_DNS.md#qualification)
for the known cold-query timeout and forwarding options.

```sh
make check
make test
go test -v -race -tags integration -count=1 ./internal/native ./internal/discoverydns
```

In the privileged lab, run the networking tests with the fixture accounts,
Avahi, D-Bus, network namespaces and translator test devices available.

```sh
go test -v -race -tags integration -count=1 ./internal/linuxnet ./internal/node \
  ./internal/avahi ./internal/observation ./internal/publication \
  ./internal/router ./internal/translation
```

Start with [the contract fixtures](../tests/fixtures/README.md). Add independent
expected outputs for the new policy, registration and workload cases. Assert
decoded owner names, targets, addresses, ports, TXT bytes, flags and expiry
times. Ignore coincidental substrings in timestamps and record identifiers.

## 14. Regression history

This repository started a new release history at `4274a72`. The first table
uses changes on its main branch through `54dac9f`. It distinguishes product
fixes from diagnostics and test failures. The linked tests are starting
points for reproductions. Extend them to check the full acceptance criteria.

| Change | Failure or lesson to reproduce | Required regression |
| --- | --- | --- |
| [17d7b03, publication and Avahi recovery](https://github.com/Lanrith/discovery-bridge/commit/17d7b0342c36589739ceee8d27b49e7f6b7c4af6) | Empty configured watches can miss late devices. A limited daemon can exhaust its object quota before dependencies are installed. | **AC04, AC17** — Reserve configured watches, reuse identical demand, queue excess work and hold a slot until release is acknowledged. [Browser integration](../internal/avahi/browser_integration_test.go) |
| Same change | One collision, slow writer or unconfirmed registration can disrupt an entire link. A stale receipt can misattribute a conflict. | **AC08, AC12–AC14, AC16** — Delay acknowledgements, fail one instance and keep its neighbour alive. Reject mismatched generation, topology, sequence or deadline without rotating unrelated aliases. [Publisher tests](../internal/avahi/publisher_integration_test.go) and [receipts](../internal/publication/receipt_test.go) |
| Same change | Destination fan-out multiplies record and byte costs. Equal-lifetime type pointers can change apparent owner with iteration order. | **AC12, AC17, AC27** — At ten output pairs, 409 single-record copies per pair fit a 4,096-record batch and 410 do not. Exercise bytes independently with large TXT, reverse the input order, free a slot and check the waiting service. [Budget fixtures](../internal/router/publication_budget_test.go) |
| Same change | A partial subnet exclusion can accidentally change address boundaries or leave a forbidden sender or reverse range eligible. | **AC07, AC18** — Check surviving native ranges, excluded link-local senders and reverse lookups around both edges. [Policy tests](../internal/policy/policy_test.go) |
| [54dac9f, broker diagnostics](https://github.com/Lanrith/discovery-bridge/commit/54dac9fb0cd564ac3a7a63760012a5a694d868b3) | A broker could reject a replaced catalog without explaining why. The repair retained replay protection. | **AC16** — Distinguish rollback and session conflict, rate-limit repeat messages, expire normally and report recovery without catalog contents. [Refresh tests](../internal/node/refresh_test.go) |
| [015a5cd, CI assertion](https://github.com/Lanrith/discovery-bridge/commit/015a5cdaf2513c0006bf72e3f81862c9d0510af3) | A timestamp containing `3000` looked like a leaked backend port. This was a false positive. | **AC23** — Include those digits in a timestamp and require SRV port 80. Then set the actual SRV port to 3000 and prove the assertion detects it. [Service tests](../internal/services/services_test.go) |
| [5c3c960, translator profiles](https://github.com/Lanrith/discovery-bridge/commit/5c3c9605eaba0ad7d222f2ac670a85e561b76c3e) | Valid static NAT46 profiles without allocation state and NAT64 profiles with fixed source maps need distinct validation. | **AC26** — Accept both valid profiles. Reject duplicate targets, reserved aliases, foreign pools and a wrong optional path. [Profile tests](../internal/translation/native_profiles_test.go) |
| [d32680a, registry integrity](https://github.com/Lanrith/discovery-bridge/commit/d32680a5ba00bbea5e999c2e0e88fe74793583b6) | Reformatting pinned data changed its bytes. | **AC04** — Verify the shipped registry byte-for-byte, detect tampering and test unknown valid types independently of descriptions. [Registry tests](../internal/registry/registry_test.go) |

### Earlier implementation and deployment evidence

The following short revisions refer to the predecessor Discovery Bridge history,
outside this repository's Git ancestry. The links point to corresponding tests
in this tree so the cases remain reproducible without that checkout.

| Earlier repair | Test obligation |
| --- | --- |
| `9a03b8b`, `4f54c72`, `7ab0132` — secondary addresses and unrelated topology changes | **AC07, AC14** — Vary the secondary address while verifying the chosen egress address, then recycle a selected interface. [Router lab](../internal/router/runtime_integration_test.go) |
| `ee26daa`, `aa3b001`, `78c79b9` — burst pressure, receive queues and publication churn | **AC10, AC12, AC27** — Keep the initial burst, avoid receive queues on send-only sockets and measure the last possible cached answer. [Socket tests](../internal/observation/socket_integration_test.go) and [lifetime tests](../internal/avahi/publication_lifetime_test.go) |
| `43cb419`, `8be4f60` — concurrent clock sampling | **AC10, AC21** — Make a query overtake queued ingestion and race admission with expiry. Order processing clocks under synchronisation while preserving wire receipt times. [Native tests](../internal/native/resolver_test.go) and [broker tests](../internal/node/broker_test.go) |
| `f7ceb27` — a slow TCP query delayed unrelated answers | **AC19, AC22** — Send a cold question and then a warm one on the same connection. Require the warm ID first. Repeat with cancellation and saturation. [DNS transport tests](../internal/discoverydns/server_integration_test.go) |
| `2b5f6fd` — recovery test timing | **AC13, AC14** — Confirm publication recovered before asserting that an unrelated link change leaves it intact. Test ordering must not conceal an actual outage. |

Two field cases also deserve permanent fixtures.

- **Shared enumeration feedback (AC12).** With a real Avahi browser, establish
  a local enumeration PTR and independent matching remote evidence. Reset the
  local publisher. An add may carry the local flag while the matching removal
  lacks it. The reproduced failure removed still-live data. Test both event
  orders and a real remote goodbye. This reproduction alone does not establish
  the cause of every live withdrawal.
- **Cold application DNS (AC19, AC22).** A workload resolver using a two-second
  timeout can fail before a valid six-second discovery lookup finishes. Use the
  real forwarding chain, with and without a local resolver adapter. A warm
  retry must not turn the original cold failure into a pass.

## 15. Migration and release

### What changes from v0.1.18

| Area | Current baseline | Target |
| --- | --- | --- |
| Visibility | [Router configuration](../internal/config/router.go) selects interfaces and sources | Explicit source-to-audience grants for every delivery path |
| Naming | [LAN view](../internal/router/view.go) compiles aliases and additional original host records | One original name when unique, with stable aliases only when necessary |
| Pod access | [Pod selection](../internal/node/inputs.go) requires IPv6 and the broker opens namespace sockets | A common responder for all native families, with a choice of verified attachment |
| External publication | [Service intents](../internal/services/records.go) describe a Kubernetes resource | Generic leased registrations with cluster-specific reads confined to an adapter |
| Remote access | [Current listeners](../README.md#avahi-and-network-requirements) use HTTP and source-address admission | Authenticated peers, separate rights, protected transport and audience-scoped data |
| Replay recovery | [Current broker](CONTRACT.md#recovery-after-a-gateway-reinstall) holds its watermark in memory | Retain trusted progress across restarts and require explicit re-enrolment after state loss |
| Final replies | [Short registrations](../internal/avahi/publication_lifetime_test.go) can retain a one-second TTL near expiry | Apply the last-send deadline even to the shortest replies |

On upgrade, preserve the [existing reservations](CONTRACT.md#persistent-state)
and collision counters. Match the stable source and canonical original to the
new destination scope. After fresh observation, serve only the original if
unique. On conflict try the old reservation first, subject to probing and the
[collision rules](#5-names-and-collisions). AC08 and AC35 must exercise both
cases with a copy of v0.1.18 state and verify the result after another restart.

### Lanrith image and cluster rollout

Discovery Bridge has its own repository and release lifecycle. Lanrith pins
the verified Debian package during platform assembly. The owner build combines
that platform with compiled configuration to produce the signed router image.
Flux reconciles the Kubernetes components from deployment manifests pinned to
a qualified multi-architecture OCI image digest. The router and cluster can
therefore run different releases during a transition.

```mermaid
flowchart TB
    Release["Qualified Discovery Bridge release"]
    Release --> Package["Debian package"]
    Release --> Image["Multi-architecture OCI image"]
    Package --> Platform["Lanrith platform build"]
    Config["Owner configuration"] --> Assembly["Owner image assembly"]
    Platform --> Assembly
    Assembly --> Router["Signed router update"]
    Image -->|"Pinned digest"| Manifests["Cluster manifests"]
    Manifests --> Flux["Flux reconciliation"]
    Flux --> Workloads["K3s readers and publishers"]
```

Keep the router's identity and generation state on persistent storage across
image replacements. Verify both upgrade orders with the actual interfaces in
use. If a pair cannot interoperate safely, publish its required rollout order
and a tested rollback path. Keep existing node delivery for workloads that
still require it. Removing the DaemonSet requires evidence that every admitted
application can resolve and browse through its replacement after rescheduling.

### Rollout sequence

1. **Compare effective policy.** Inventory sources, consumers, DNS zones,
   exclusions and registrations. Existing interface selection cannot establish
   permission for every pair. Generate a reviewable path list and keep missing
   grants closed. Document lost visibility before cutover.
2. **Compare answers without publishing twice.** Replay sanitised fixtures into
   the old and new designs. Explain differences in original names, aliases,
   TTLs, filters and readiness. Back up identity and generation state together.
   Rehearse upgrade and rollback using copies. Never regenerate fixture outputs
   solely to make an incompatible change pass.
3. **Separate deployment changes.** Check mixed router, broker and producer
   versions. Negotiate supported capabilities before sending data. A legacy
   peer unable to enforce a destination view must be isolated or upgraded first.
   Never silently downgrade authentication, grant a wider catalog or accept
   an unverified ownership receipt.
4. **Canary each path.** Use one permitted pair, one denied control, one DNS
   view, one workload and one explicit service. Run cold lookups, withdrawal
   and recovery before expansion. Preserve the existing DNS records, application
   resolver workaround and node delivery until the replacement passes the same
   application cases. Allow only one answering owner per scope during handover.
5. **Rollback on leakage, expiry failure or lost resolution.** Stop the new
   owner, revoke its leases and verify withdrawal. Restore the previous trusted
   configuration and compatible identity state with a forward-moving generation.
   Reacquire wire evidence. Confirm positive and negative controls before widening
   rollout. Treat unexplained generation rollback as an incident.

### Recording a release decision

| Claim | Required evidence |
| --- | --- |
| Standalone Discovery Bridge release | AC01–AC28 pass for the candidate artifacts, including both Kubernetes attachments during migration. |
| Lanrith qualification | All 35 IDs pass. Use the same qualified bridge artifacts and run AC29–AC35 on the named platform and cluster combination. Repeat affected standalone cases if packaging or configuration changes their behaviour. |

Record each ID as **pass**, **fail** or **unverified**. Any failed product
assertion fails the ID. Otherwise a skip, missing dependency or incomplete
trial leaves it unverified. Either outcome blocks the claim that requires it.
A passing rerun must identify the fix or the invalid test setup and retain
the original evidence. Require zero unauthorised answers, bounded expiry and
recovery without manual cache clearing. The state-loss test explicitly
requires trusted restoration or operator re-enrolment.

For every result record the revision, artifact digests, architecture, topology,
policy revision, client and resolver versions, expected and observed outputs,
timing distributions, resource peaks and sanitised evidence. A build, process
health check or passing unit suite alone cannot establish acceptance.

For current operational details see [Discovery DNS](DISCOVERY_DNS.md),
[Service publication](SERVICES.md), [translator readiness](TRANSLATORS.md)
and [historical worker measurements](PERFORMANCE.md).
