#!/usr/bin/env bash
# Clau publishing into Arrel, with both real images on one Docker network and
# the container names umbrelOS gives them (arrel-dns_server_1, clau-id_web_1):
# pair, publish _idmanager, send a passkey from Clau's public port, check it
# waits until approved in Arrel, then that Knot serves it signed.
#
# Needs Docker. Run from the repository root:  test/e2e/clau.sh
#   CLAU_IMAGE  Clau's image (default: built from ../clau/docker, next to this repository)
set -euo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

NET=arrel-e2e-clau
ARREL_IMAGE=arrel-e2e-clau:arrel
CLAU_IMAGE="${CLAU_IMAGE:-arrel-e2e-clau:clau}"
ARREL_WEB=14853
CLAU_ADMIN=14849
CLAU_PUBLIC=14850
PASS=0
pass() { PASS=$((PASS + 1)); echo "ok $PASS - $1"; }
fail() { echo "not ok - $1"; docker logs arrel-dns_server_1 2>&1 | tail -20; exit 1; }
cleanup() {
  docker rm -f arrel-dns_server_1 clau-id_web_1 >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker build -q -t "$ARREL_IMAGE" "$(hostpath docker)" >/dev/null
if [ "$CLAU_IMAGE" = arrel-e2e-clau:clau ]; then
  [ -d ../clau/docker ] || { echo "Set CLAU_IMAGE, or check out galetaire/clau next to this repository."; exit 2; }
  docker build -q -t "$CLAU_IMAGE" "$(hostpath ../clau/docker)" >/dev/null
fi
docker network create "$NET" >/dev/null
docker run -d --name arrel-dns_server_1 --network "$NET" -p "$ARREL_WEB:3000" \
  -e ARREL_ALLOW_ANY_SOURCE=true -e ARREL_ALLOW_PRIVATE_IPS=true "$ARREL_IMAGE" >/dev/null
docker run -d --name clau-id_web_1 --network "$NET" -p "$CLAU_ADMIN:3000" -p "$CLAU_PUBLIC:3001" \
  -e CLAU_ALLOW_ANY_SOURCE=true -e CLAU_RESOLVER=127.0.0.1:9 "$CLAU_IMAGE" >/dev/null

arrel() { curl -sf -X "$1" -H 'X-Arrel: 1' -H 'Content-Type: application/json' "http://127.0.0.1:$ARREL_WEB$2" ${3:+-d "$3"}; }
clau() { curl -sf -X "$1" -H 'X-Clau: 1' -H 'Content-Type: application/json' "http://127.0.0.1:$2$3" ${4:+-d "$4"}; }
json() { node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const v=JSON.parse(s);console.log(eval('v'+process.argv[1]))})" "$1"; }
kdig() { docker exec arrel-dns_server_1 kdig @127.0.0.1 -p 5354 "$@"; }

for i in $(seq 60); do arrel GET /api/state >/dev/null 2>&1 && clau GET "$CLAU_ADMIN" /api/settings >/dev/null 2>&1 && break; sleep 1; done
arrel PUT /api/settings '{"homeIp":"203.0.113.7"}' >/dev/null
arrel POST /api/zones '{"name":"galetaire"}' >/dev/null

# Pair: the code from Arrel's Connection page, pasted into Clau's settings
CODE=$(arrel POST /api/apps/clau/pair | json .code)
clau PUT "$CLAU_ADMIN" /api/settings "{\"hostname\":\"id.galetaire\",\"arrelCode\":\"$CODE\"}" >/dev/null
[ "$(clau GET "$CLAU_ADMIN" /api/arrel | json '.zones.join()')" = galetaire ] || fail "Clau reaches Arrel by its container name"
pass "paired: Clau reaches arrel-dns_server_1:3001 and sees galetaire"

clau POST "$CLAU_ADMIN" /api/arrel/publish '{"name":"galetaire","record":"idmanager"}' >/dev/null
for i in $(seq 20); do kdig _idmanager.galetaire. TXT +short | grep -q 'v=0;url=https://id.galetaire' && break; sleep 0.5; done
kdig _idmanager.galetaire. TXT +dnssec | grep -q RRSIG || fail "_idmanager is served signed"
pass "_idmanager published from Clau, signed by Knot"

# A passkey record, as Clau's sign-in page makes it on a device
RECORD=$(docker exec clau-id_web_1 node -e "
const c=require('crypto'),a=require('/opt/clau/lib/auth');
const {publicKey}=c.generateKeyPairSync('ec',{namedCurve:'P-256'});
const pem=a.pemFromSpki(publicKey.export({format:'der',type:'spki'}));
console.log(a.authRecord({fingerprint:a.sha256hex(pem),keyId:c.randomBytes(16).toString('base64'),pubKey:pem.split('\n')[1]}))")
OWNER=$(docker exec clau-id_web_1 node -e "console.log(require('/opt/clau/lib/auth').authOwner('galetaire','id.galetaire'))")
SENT=$(curl -sf -X POST -H 'Content-Type: application/json' "http://127.0.0.1:$CLAU_PUBLIC/api/passkeys" -d "{\"name\":\"galetaire\",\"value\":\"$RECORD\"}")
[ "$(echo "$SENT" | json .status)" = pending ] || fail "the passkey waits in Arrel ($SENT)"
sleep 1
[ -z "$(kdig "$OWNER." TXT +short)" ] || fail "a pending passkey is not served"
pass "a passkey from the public page waits for approval, not served"

ID=$(arrel GET /api/zones/galetaire | json '.pending[0].id')
[ "$(arrel GET /api/zones/galetaire | json '.pending[0].label')" = "$(echo "$SENT" | json .code)" ] || fail "Arrel shows the code Clau's page showed"
arrel POST "/api/zones/galetaire/pending/$ID/approve" >/dev/null
for i in $(seq 20); do [ -n "$(kdig "$OWNER." TXT +short)" ] && break; sleep 0.5; done
kdig "$OWNER." TXT +dnssec | grep -q RRSIG || fail "the approved passkey is served signed"
pass "approved in Arrel: the passkey is served, signed"

# Out of Clau's names, with Clau's own code: refused
STATUS=$(docker exec clau-id_web_1 node -e "
fetch('http://arrel-dns_server_1:3001/v1/zones/galetaire/records/www',{method:'PUT',headers:{Authorization:'Bearer $CODE','Content-Type':'application/json'},body:JSON.stringify({value:'x'})}).then(r=>console.log(r.status))")
[ "$STATUS" = 400 ] || fail "Clau's code can't write www ($STATUS)"
pass "Clau's code can't write outside _idmanager, _nostr and _auth"

echo "e2e (Clau into Arrel): $PASS passed"
