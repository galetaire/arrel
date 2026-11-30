#!/usr/bin/env bash
# End-to-end test: Arrel (ns1) signs a zone, a Knot secondary set up from
# Arrel's ns2 kit (ns2) transfers it over TSIG, and validating resolvers
# (unbound) accept it with only the DS Arrel shows as trust anchor, from each
# nameserver alone. A wrong DS must fail. A change must reach ns2 by NOTIFY.
#
# MODE=router (default): ns2 copies from ns1's public address (the router
# forward). MODE=tunnel: ns1 is a hidden primary, ns2 copies over a second
# network standing in for Tailscale, and only ns2 is in the zone and on chain.
#
# Needs Docker. Run from the repository root:  test/e2e/run.sh  (or MODE=tunnel test/e2e/run.sh)
# (builds ghcr.io/galetaire/arrel:<version> first unless SKIP_BUILD=1)
set -eu
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: don't rewrite container paths

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(sed -n 's/^version: "\(.*\)"/\1/p' "$ROOT/arrel-dns/umbrel-app.yml")"
IMAGE="ghcr.io/galetaire/arrel:$VERSION"
SECONDARY_IMAGE="cznic/knot:v3.5.10"
NET=arrel-e2e
SUBNET=10.53.0.0/24
NS1_IP=10.53.0.10
NS2_IP=10.53.0.20
ZONE=arrele2e
MODE="${MODE:-router}"
# The "tailnet" for MODE=tunnel
TUN_NET=arrel-e2e-tun
TUN_SUBNET=10.54.0.0/24
NS1_TUN=10.54.0.10
NS2_TUN=10.54.0.20
WEB=127.0.0.1:14753
RUN="$ROOT/test/e2e/.run"
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

PASS=0
pass() { PASS=$((PASS + 1)); echo "  ok - $*"; }
fail() { echo "  FAIL - $*"; echo "--- ns1 log"; docker logs --tail 40 e2e-ns1 2>&1 || true; echo "--- ns2 log"; docker logs --tail 40 e2e-ns2 2>&1 || true; exit 1; }

cleanup() {
  docker rm -f e2e-ns1 e2e-ns2 e2e-res-ns1 e2e-res-ns2 e2e-res-bad e2e-res-new >/dev/null 2>&1 || true
  docker network rm "$NET" "$TUN_NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
rm -rf "$RUN" && mkdir -p "$RUN"

[ "${SKIP_BUILD:-}" = 1 ] || docker build -q -t "$IMAGE" "$(hostpath "$ROOT/docker")" >/dev/null
docker network create --subnet "$SUBNET" "$NET" >/dev/null
[ "$MODE" = tunnel ] && docker network create --internal --subnet "$TUN_SUBNET" "$TUN_NET" >/dev/null
echo "mode: $MODE"

api() { # method path [json]
  curl -sS -f -X "$1" -H 'X-Arrel: 1' -H 'Content-Type: application/json' ${3:+--data "$3"} "http://$WEB$2" \
    || fail "API $1 $2"
}
# kdig from inside ns1's container (it has Knot's tools and is on the test network)
kdig() { docker exec e2e-ns1 kdig "$@"; }
json() { node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const v=JSON.parse(s);console.log(eval('v'+process.argv[1]))})" "$1"; }

echo "ns1: Arrel $VERSION"
docker create --name e2e-ns1 --network "$NET" --ip "$NS1_IP" -p "$WEB:3000" \
  -e ARREL_ALLOW_ANY_SOURCE=true -e ARREL_ALLOW_PRIVATE_IPS=true "$IMAGE" >/dev/null
[ "$MODE" = tunnel ] && docker network connect --ip "$NS1_TUN" "$TUN_NET" e2e-ns1
docker start e2e-ns1 >/dev/null
for _ in $(seq 50); do curl -sf "http://$WEB/api/state" >/dev/null 2>&1 && break; sleep 0.3; done
[ "$(curl -sf "http://$WEB/api/state" | json .knot.running)" = true ] || fail "Knot runs in the Arrel container"
pass "Arrel and Knot are up"

if [ "$MODE" = tunnel ]; then
  # No home IP at all: ns2 copies from ns1's tunnel address, on Knot's port
  api PUT /api/settings "{\"reach\":\"tunnel\",\"vpsIp\":\"$NS2_IP\",\"umbrelTunnelIp\":\"$NS1_TUN\",\"vpsTunnelIp\":\"$NS2_TUN\",\"resolver\":\"10.53.0.31:53\"}" >/dev/null
else
  # In this test ns2 reaches ns1 directly on Knot's port (no router)
  api PUT /api/settings "{\"homeIp\":\"$NS1_IP\",\"vpsIp\":\"$NS2_IP\",\"primaryPort\":5354,\"resolver\":\"10.53.0.31:53\"}" >/dev/null
fi
ZONE_JSON="$(api POST /api/zones "{\"name\":\"$ZONE\"}")"
DS="$(echo "$ZONE_JSON" | json '.ds[0]' | tr -d '\n')"
DS_TEXT="$(echo "$ZONE_JSON" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const d=JSON.parse(s).ds[0];console.log([d.keyTag,d.algorithm,d.digestType,d.digest].join(' '))})")"
[ -n "$DS_TEXT" ] || fail "zone has a DS"
pass "zone $ZONE created, DS $DS_TEXT"
echo "$ZONE_JSON" | grep -q '"GLUE4"' || fail "the zone page lists the GLUE4 records"

api POST "/api/zones/$ZONE/records" '{"name":"@","type":"A","value":"203.0.113.7"}' >/dev/null
api POST "/api/zones/$ZONE/records" '{"name":"www","type":"CNAME","value":"@"}' >/dev/null
api POST "/api/zones/$ZONE/records" "{\"name\":\"_443._tcp\",\"type\":\"TLSA\",\"value\":\"3 1 1 $(printf 'ab%.0s' $(seq 32))\"}" >/dev/null
api POST "/api/zones/$ZONE/records" '{"name":"abc123._auth","type":"TXT","value":"v=1 key=example"}' >/dev/null
pass "records added"

echo "ns2: Knot secondary from Arrel's kit ($SECONDARY_IMAGE)"
api GET /api/ns2/download/conf > "$RUN/knot.conf"
api GET /api/ns2/download/compose > "$RUN/docker-compose.yml"
grep -q "image: $SECONDARY_IMAGE" "$RUN/docker-compose.yml" || fail "the kit's compose file uses $SECONDARY_IMAGE"
# The kit's compose file uses host networking on the server; here ns2 joins the test network instead
docker create --name e2e-ns2 --network "$NET" --ip "$NS2_IP" \
  -v "$(hostpath "$RUN/knot.conf"):/config/knot.conf:ro" "$SECONDARY_IMAGE" knotd -c /config/knot.conf >/dev/null
if [ "$MODE" = tunnel ]; then
  docker network connect --ip "$NS2_TUN" "$TUN_NET" e2e-ns2
  grep -q "address: $NS1_TUN@5354" "$RUN/knot.conf" || fail "the kit copies from ns1's tunnel address"
fi
docker start e2e-ns2 >/dev/null

serial() { kdig "@$1" -p "$2" "$ZONE." SOA +short +norec +time=2 +retry=0 2>/dev/null | awk '{print $3}'; }
NS1_SERIAL="$(serial "$NS1_IP" 5354)"
for _ in $(seq 60); do [ "$(serial "$NS2_IP" 53)" = "$NS1_SERIAL" ] && break; sleep 0.5; done
[ "$(serial "$NS2_IP" 53)" = "$NS1_SERIAL" ] || fail "ns2 transferred the zone (serial $NS1_SERIAL)"
pass "ns2 transferred the zone over TSIG (serial $NS1_SERIAL)"
if [ "$MODE" = tunnel ]; then
  docker logs e2e-ns2 2>&1 | grep -q "AXFR, incoming, remote $NS1_TUN@5354" || fail "ns2 copied the zone over the tunnel"
  [ "$(kdig "@$NS2_IP" "$ZONE." NS +short +norec)" = "ns2.$ZONE." ] || fail "only ns2 is in the zone"
  kdig "@$NS2_IP" "ns1.$ZONE." A +norec | grep -q 'status: NXDOMAIN' || fail "ns1 has no address in the zone"
  pass "hidden primary: copied over the tunnel, only ns2 in the zone"
fi

kdig "@$NS2_IP" "$ZONE." AXFR +time=2 +retry=0 2>&1 | grep -q 'REFUSED\|NOTAUTH\|failed' || fail "ns2 refuses zone transfers"
kdig "@$NS1_IP" -p 5354 "$ZONE." AXFR +time=2 +retry=0 2>&1 | grep -q 'REFUSED\|NOTAUTH\|failed' || fail "ns1 refuses transfers without the TSIG key"
pass "transfers refused to anyone else"
kdig "@$NS1_IP" -p 5354 example.com A +rec +time=2 | grep -q 'status: REFUSED' || fail "ns1 is not an open resolver"
kdig "@$NS2_IP" example.com A +rec +time=2 | grep -q 'status: REFUSED' || fail "ns2 is not an open resolver"
pass "neither nameserver recurses"

echo "resolvers: unbound, trusting only the DS"
resolver() { # name ip stub-address ds
  cat > "$RUN/$1.conf" <<EOF
server:
  interface: 0.0.0.0
  access-control: 0.0.0.0/0 allow
  username: ""
  chroot: ""
  do-ip6: no
  module-config: "validator iterator"
  trust-anchor: "$ZONE. DS $4"
  val-log-level: 2
  verbosity: 1
stub-zone:
  name: "$ZONE."
  stub-addr: $3
EOF
  docker run -d --name "$1" --network "$NET" --ip "$2" -v "$(hostpath "$RUN/$1.conf"):/etc/unbound/e2e.conf:ro" \
    --entrypoint sh alpine:3.24 -c 'apk add -q --no-cache unbound >/dev/null && exec unbound -d -c /etc/unbound/e2e.conf' >/dev/null
}
BAD_DS="$(echo "$DS_TEXT" | awk '{d=$4; c=substr(d,1,1); r=(c=="0")?"1":"0"; print $1" "$2" "$3" "r substr(d,2)}')"
resolver e2e-res-ns2 10.53.0.31 "$NS2_IP@53" "$DS_TEXT"
resolver e2e-res-ns1 10.53.0.32 "$NS1_IP@5354" "$DS_TEXT"
resolver e2e-res-bad 10.53.0.33 "$NS2_IP@53" "$BAD_DS"
for ip in 10.53.0.31 10.53.0.32 10.53.0.33; do
  for _ in $(seq 60); do kdig "@$ip" . SOA +time=1 +retry=0 >/dev/null 2>&1 && break; sleep 0.5; done
done

validated() { # resolver-ip name type -> the answer, with AD set
  local out; out="$(kdig "@$1" "$2" "$3" +dnssec +time=3)"
  echo "$out" | grep -q 'status: NOERROR' && echo "$out" | grep -Eq ';; Flags: [a-z ]*\bad\b' || { echo "$out"; return 1; }
  echo "$out"
}
for ip in 10.53.0.31 10.53.0.32; do
  validated "$ip" "abc123._auth.$ZONE." TXT | grep -q 'v=1 key=example' || fail "$ip validates the _auth TXT"
  validated "$ip" "_443._tcp.$ZONE." TLSA >/dev/null || fail "$ip validates the TLSA"
  validated "$ip" "www.$ZONE." A | grep -q '203.0.113.7' || fail "$ip validates the CNAME chain"
  validated "$ip" "nothing.$ZONE." A >/dev/null 2>&1 && fail "$ip: a missing name is NXDOMAIN"
  kdig "@$ip" "nothing.$ZONE." A +dnssec | grep -q 'status: NXDOMAIN' || fail "$ip: denial of existence for a missing name"
  kdig "@$ip" "nothing.$ZONE." A +dnssec | grep -Eq ';; Flags: [a-z ]*\bad\b' || fail "$ip: the NXDOMAIN is validated (NSEC)"
done
pass "a validating resolver accepts the zone from ns2 alone and from ns1 alone (AD), including NSEC denial"
kdig @10.53.0.33 "abc123._auth.$ZONE." TXT +dnssec | grep -q 'status: SERVFAIL' || fail "a wrong DS must fail validation"
pass "with a wrong DS the same answers fail (SERVFAIL)"

echo "a change reaches ns2 by NOTIFY"
api POST "/api/zones/$ZONE/records" '{"name":"fresh","type":"TXT","value":"after the transfer"}' >/dev/null
for _ in $(seq 40); do kdig "@$NS2_IP" "fresh.$ZONE." TXT +short +norec | grep -q 'after the transfer' && break; sleep 0.25; done
kdig "@$NS2_IP" "fresh.$ZONE." TXT +short +norec | grep -q 'after the transfer' || fail "ns2 got the change"
# A new resolver: the others cached the NSEC denial for "nothing", which also
# covers "fresh" until the negative TTL (SOA minimum, 300 s) runs out
resolver e2e-res-new 10.53.0.34 "$NS2_IP@53" "$DS_TEXT"
for _ in $(seq 60); do kdig @10.53.0.34 . SOA +time=1 +retry=0 >/dev/null 2>&1 && break; sleep 0.5; done
validated 10.53.0.34 "fresh.$ZONE." TXT | grep -q 'after the transfer' || fail "the change validates through ns2"
docker logs e2e-ns2 2>&1 | grep -q 'IXFR, incoming.*finished' || fail "ns2 updated by IXFR"
pass "ns2 picked up the new record by NOTIFY + IXFR within seconds, and it validates"

echo "Arrel's own checks"
CHECKS="$(api POST "/api/zones/$ZONE/checks")"
status_of() { echo "$CHECKS" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const c=JSON.parse(s).checks.find(c=>c.id===process.argv[1]);console.log(c?c.status:'missing')})" "$1"; }
if [ "$MODE" = tunnel ]; then
  IDS="knot key ns1-soa ns1-key ns1-closed ns2-soa ns2-key ns2-closed chain-validates"
  [ "$(status_of ns1-public)" = info ] || fail "the public ns1 check is an info note for a hidden primary"
else
  IDS="knot key ns1-soa ns1-key ns1-closed ns1-public-soa ns1-public-key ns2-soa ns2-key ns2-closed chain-validates"
fi
for id in $IDS; do
  [ "$(status_of "$id")" = ok ] || { echo "$CHECKS"; fail "check $id passes"; }
done
pass "Arrel's checks pass for ns1, ns2 and validation through the resolver"

echo "key backup"
curl -sf "http://$WEB/api/zones/$ZONE/key-backup" | grep -q 'BEGIN PRIVATE KEY' || fail "key backup"
pass "the key backup downloads"

echo
echo "e2e ($MODE): $PASS passed"
