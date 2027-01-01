#!/bin/bash
# Run only in a fresh user, mount and network namespace.
set -euo pipefail
binary=${BRIDGE_BINARY:-target/debug/discovery-bridge}
[[ $(id -u) == 0 && $(ip -o link | wc -l) == 1 && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mkdir /run/avahi-daemon /run/checkout
# Python reopens scripts by absolute path. The mapped UID can read the
# checkout but may lack traversal rights on the runner's home directory.
mount --no-canonicalize --bind . /run/checkout
cd /run/checkout
ip link set lo up
ip netns add source
ip netns add client
ip netns add workload
for spec in devices:source:192.0.2 office:client:198.51.100 attachment:workload:203.0.113; do
    IFS=: read -r link peer subnet <<< "$spec"
    ip link add "$link" type veth peer name eth0 netns "$peer"
    ip addr add "$subnet.1/24" dev "$link"
    ip link set "$link" up
    ip -n "$peer" link set lo up
    ip -n "$peer" addr add "$subnet.42/24" dev eth0
    ip -n "$peer" link set eth0 up
    ip -n "$peer" route add 224.0.0.0/4 dev eth0
done
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/fixture-bus
unset XDG_RUNTIME_DIR
dbus-daemon --session --nofork --address="$DBUS_SYSTEM_BUS_ADDRESS" &
bus=$!
sleep 0.1
cat >/run/avahi.conf <<'EOF'
[server]
host-name=fixture
use-ipv4=yes
use-ipv6=no
allow-interfaces=devices,office
enable-dbus=yes
[publish]
publish-addresses=no
publish-hinfo=no
publish-workstation=no
publish-domain=no
[reflector]
enable-reflector=no
EOF
start_backend() {
    DISCOVERY_PASSIVE_BROWSER=1 target/lab-avahi-daemon --no-drop-root --no-chroot --no-rlimits --debug --file=/run/avahi.conf >/run/avahi.log 2>&1 &
    avahi=$!
}
start_backend
python3 tests/rust/capture.py &
capture=$!
router=""
cleanup() {
    exit_code=$?
    for pid in ${front:-} ${claims:-} ${resolver:-} ${core:-} ${cold:-} "$capture" ${sidecar:-} ${adapter:-} ${holder:-} ${broker:-}; do kill "$pid" 2>/dev/null || true; done
    if [[ -n $router ]]; then kill "$router" 2>/dev/null || true; wait "$router" || true; fi
    kill "$avahi" "$bus" 2>/dev/null || true
    if [[ ${exit_code} != 0 ]]; then tail -12 /run/avahi.log; fi
}
trap cleanup EXIT
sleep 1
python3 - <<'PY'
import json
p=json.load(open('examples/lab.json'))
for l in p['links']:
    l['families']=['v4']
p['dns']=[dict(id='staff',listen='127.0.0.1:10053',clients=['127.0.0.1/32'],ns='ns.example.test')]
p['sharing'].append(dict(p['sharing'][0],to='staff'))
json.dump(p,open('/run/lab.json','w'))
PY
python3 tests/rust/peers.py provision
bridge=("$binary" --config /run/lab.json --state /run/lab.db)
"${bridge[@]}" enroll
if [[ ${SPLIT:-0} == 1 ]]; then
    mkdir /run/discovery-bridge-native /run/discovery-bridge-publisher
    # A root-mapped user namespace contains only one UID. This exercises
    # the protocol and lifetimes, not the systemd account separation.
    cp /etc/passwd /run/lab-passwd
    for role in collector publisher dns; do
        echo "discovery-bridge-$role:x:0:0::/:/bin/false" >>/run/lab-passwd
    done
    mount --bind /run/lab-passwd /etc/passwd
    "${bridge[@]}" publisher &
    claims=$!
    sleep 0.3
    "${bridge[@]}" collector &
    router=$!
    "${bridge[@]}" dns &
    front=$!
else
    "${bridge[@]}" run &
    router=$!
fi
sleep 1
ip netns exec client python3 tests/rust/packet.py client &
client=$!
sleep 0.3
ip netns exec source python3 tests/rust/packet.py source
wait "$client"
[[ $(dig @127.0.0.1 -p 10053 +short +time=8 +tries=1 studio.devices.example.test A) == 192.0.2.42 ]]
[[ $(dig @127.0.0.1 -p 10053 +tcp +short +time=8 +tries=1 Studio._ipp._tcp.devices.example.test SRV) == "0 0 631 studio.devices.example.test." ]]
if [[ ${RESOLVERS:-0} == 1 ]]; then
    LD_LIBRARY_PATH="${UNBOUND_LIBS:-}" "${UNBOUND:-unbound}" -d -c "$PWD/tests/rust/unbound.conf" &
    resolver=$!
    "${COREDNS:-coredns}" -conf "$PWD/tests/rust/Corefile" &
    core=$!
    ip netns exec source python3 tests/rust/packet.py cold cold &
    cold=$!
    sleep 0.5
    lookup() {
        dig @127.0.0.1 -p "$1" +short +time=30 +tries=1 "$2" "$3" | grep -Fx "$4"
    }
    lookup 10056 synthetic.default.svc.cluster.local A 203.0.113.27
    lookup 10056 cold.devices.example.test A 192.0.2.42
    wait "$cold"
    cold=""
    lookup 10056 studio.devices.example.test A 192.0.2.42
    lookup 10056 42.2.0.192.in-addr.arpa PTR studio.devices.example.test.
    lookup 10056 b._dns-sd._udp.example.test PTR devices.example.test.
    # Use a new name on every path. No earlier A or AAAA may warm its cache.
    ip netns exec source python3 tests/rust/packet.py cold sensor &
    cold=$!
    sleep 0.2
    port=10055
    if [[ ${COLD_COREDNS:-0} == 1 ]]; then port=10056; fi
    dig @127.0.0.1 -p "$port" +time=30 +tries=1 +noall +comments +answer +stats \
        sensor.devices.example.test AAAA | tee /run/first-aaaa.log
    grep -q 'status: NOERROR' /run/first-aaaa.log
    grep -Eq 'IN[[:space:]]+AAAA[[:space:]]+64:ff9b::c000:22a$' /run/first-aaaa.log
    wait "$cold"
    cold=""
    lookup 10056 sensor.devices.example.test AAAA 64:ff9b::c000:22a
    echo "private forwarding, DNS64 and cluster fixture passed"
fi
python3 tests/rust/packet.py pipeline
python3 tests/rust/peers.py check
"$binary" status /run/status.sock 0 | python3 -c '
import sys,json
s=json.load(sys.stdin)
assert s["rows"][0]["result"]=="established" and "txt" not in str(s).lower()
'
ip netns exec workload sleep 60 &
holder=$!
ip netns exec workload python3 tests/rust/workload.py config "$holder"
for role in adapter responder broker; do
    "$binary" --state "/run/$role.db" enroll
done
ip netns exec workload "$binary" --config /run/adapter.json --state /run/adapter.db adapter &
adapter=$!
ip netns exec workload "$binary" --config /run/responder.json --state /run/responder.db responder &
sidecar=$!
sleep 0.5
ip netns exec workload python3 tests/rust/workload.py answer
ip netns exec workload dig @127.0.0.1 -p 10054 +short +tries=1 studio.local A | grep -x 192.0.2.42
if [[ ${RESOLVERS:-0} == 1 ]]; then
    ip netns exec source python3 tests/rust/packet.py cold adapter &
    cold=$!
    sleep 0.2
    ip netns exec workload dig @127.0.0.1 -p 10054 +tries=1 +time=30 adapter.devices.example.test AAAA | tee /run/result.log | grep -F 64:ff9b::c000:22a &
    slow=$!
    sleep 0.2
    ip netns exec workload dig @127.0.0.1 -p 10054 +short +tries=1 +time=2 synthetic.default.svc.cluster.local A | grep -Fx 203.0.113.27
    wait "$slow" || { cat /run/result.log; exit 1; }
    wait "$cold"
    cold=""
    echo "adapter served ordinary DNS during the initial DNS64 lookup"
    ip netns exec workload python3 tests/rust/packet.py pressure
    kill "$adapter"
    wait "$adapter" || true
    adapter=""
    ip netns exec workload "$binary" --config /run/adapter-capacity.json --state /run/adapter.db adapter &
    adapter=$!
    sleep 0.3
    ip netns exec workload python3 tests/rust/packet.py capacity
fi
kill "$sidecar"
wait "$sidecar" || true
sidecar=""
"$binary" --config /run/broker.json --state /run/broker.db broker &
broker=$!
sleep 0.5
ip netns exec workload python3 tests/rust/workload.py answer
kill -KILL "$broker"
wait "$broker" || true
broker=""
ip netns exec workload python3 tests/rust/workload.py silent
cp /run/lab.json /run/original.json
echo '{"revision":2,"unknown":true}' > /run/lab.json
kill -HUP "$router"
sleep 0.3
[[ $(dig @127.0.0.1 -p 10053 +short +tries=1 studio.devices.example.test A) == 192.0.2.42 ]]

kill "$avahi"
wait "$avahi" || true
sleep 0.7
dig @127.0.0.1 -p 10053 +time=2 +tries=1 studio.devices.example.test A | grep -q 'status: SERVFAIL'
start_backend
sleep 1.3
ip netns exec client python3 tests/rust/packet.py client &
client=$!
sleep 0.2
ip netns exec source python3 tests/rust/packet.py source
wait "$client"
echo "backend restart required fresh observations"
ip netns exec client python3 tests/rust/collision.py
python3 - <<'END'
import json
p=json.load(open('/run/original.json'))
p.update(revision=2,sharing=[r for r in p['sharing'] if r['to'] != 'office'])
json.dump(p,open('/run/lab.json','w'))
END
kill -HUP "$router"
sleep 1
"$binary" status /run/status.sock 0 | python3 -c '
import sys,json
s=json.load(sys.stdin)
assert s["revision"] == 2 and not s["rows"]
'
touch /run/finished
wait "$capture"
