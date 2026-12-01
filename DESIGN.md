# Arrel: design

Arrel ("root" in Catalan) is an umbrelOS app that keeps your Handshake names'
DNS zones on your Umbrel, signs them with a DNSSEC key that never leaves it,
and serves them. A public server you rent serves a signed copy. Your names'
on-chain records point at both, and carry the DS of your key, so **nobody but
you can publish a valid record for your names**: not your DNS host, not the
public server, not anyone who takes over an account.

Sibling apps: [Castell](https://github.com/galetaire/castell) (HTTPS sites),
[Dit](https://github.com/galetaire/dit) (resolver, DANE proxy),
[Clau](https://github.com/galetaire/clau) (Login with Handshake, Nostr
signer), Finestra. This document records the decisions made with the owner
on 29 Nov 2026 in the Clau session, and (last section) how the v0.1 build
settled the open points, the same day.

## Why

Today the zones live at Yeil (`a.ns.yeil.org`), which also holds the DNSSEC
key: the on-chain DS points at Yeil's key. DNSSEC protects the records on the
way, but whoever controls the Yeil account, or Yeil itself, can publish a
validly signed record. That includes `<prefix>._auth.<name>`, so they could
sign in as you anywhere that uses Login with Handshake (Clau). On-chain records
can't replace the zone: they only hold records for the bare name (not
`_idmanager.<name>` or `_auth`), about 512 bytes in all, and each change is a
transaction. Holding the key yourself gives the chain's guarantee without
those limits.

## Decisions

| Question | Decision |
|---|---|
| Name | **Arrel** |
| Where the key lives | On the Umbrel only. Never sent to the public server |
| Who answers queries | **Both**: the Umbrel as `ns1` (router forwards port 53 to it), a rented VPS as `ns2` with a signed copy. Names stay up when home is down |
| Home IP | **Fixed**, so it goes into the on-chain glue once |
| App | A **new sibling app**, its own repo and community store; Castell stays about sites |
| DNS software | **Knot DNS** (automatic DNSSEC signing, battle-tested), in the image. The first deliberate dependency in the family, because authoritative DNSSEC is security-critical: don't hand-write a signer |
| UI/API | Family conventions: dependency-free Node 22 server, Castell's sidebar layout, `lib/source.js` source check, an `X-Arrel` header on changes, multi-arch image built by GitHub Actions, image tag = app version |
| v0.1 scope | **Core first** (below). Clau/Castell publishing into the zone is v0.2 |

## Architecture

```
 Umbrel: Arrel                                         VPS: ns2
 ────────────                                          ────────
 web (Node, behind the Umbrel login, port 4753)
   zones + records, key status, on-chain records,
   ns2 setup kit, checks
 knot (authoritative only, no recursion)
   signs every zone (key in Arrel's data folder)  ── NOTIFY ──>  knot (secondary)
   answers as ns1 on host port 5354  <── AXFR/IXFR, TSIG ──     serves the signed copy
     ▲ router: WAN 53 (udp+tcp) → Umbrel 5354                    on its own port 53
 (Dit keeps its own port 53 on the LAN; the two never share a port)

 on chain, per name (Bob Wallet):
   GLUE4 ns1.<name>. <home IP>
   GLUE4 ns2.<name>. <VPS IP>
   DS <key tag> 13 2 <digest>
   (GLUE4 is the NS and its address in one: see "Settled in the build")
```

- **Knot** runs authoritative-only: no recursion, answers only for its zones,
  so forwarding port 53 to it doesn't make an open resolver (Dit's resolver
  must never be exposed; this keeps them apart). Turn on response rate
  limiting (`rrl`) against amplification abuse.
- **Signing**: Knot's automatic signing (`dnssec-signing: on`), algorithm 13
  (ECDSA P-256/SHA-256). Prefer a single combined key (CSK) or a KSK with
  automatic ZSK rollover, so the **DS on chain never has to change** unless
  you choose to roll it. NSEC is fine (walking the zone reveals only what is
  public anyway); decide NSEC vs NSEC3 in the build and record why.
- **Zone transfer**: AXFR/IXFR to `ns2` only, authenticated with a TSIG key
  Arrel generates; NOTIFY from ns1 so ns2 updates within seconds. ns2 never
  gets the DNSSEC key, so it can't change a record (it could only serve a
  stale copy until the signatures expire: keep signature lifetimes moderate).
- **The zone itself** must contain the apex SOA, the NS records for ns1/ns2
  and their A records (matching the on-chain glue).
- **Knot's control socket** stays inside the container. The web container
  talks to Knot through it (or a shared volume + `knotc`), never over the
  network.

## v0.1: what it does

1. **Zones**: add a Handshake name you own; Arrel creates its zone (SOA, NS,
   ns1/ns2 A records) and its key.
2. **Records**: add, edit and remove records (A, AAAA, CNAME, TXT, TLSA, MX,
   CAA at least) with validation; long TXT values split into 255-byte strings.
   **Import** the current records from Yeil, at least by listing the names the
   owner knows (`@`, `www`, `_443._tcp`, `_idmanager`, Clau's `_auth` prefix,
   `_nostr`) and querying `a.ns.yeil.org`; try AXFR first in case it's allowed.
3. **Key**: show the DS (and DNSKEY) to put on chain; key backup (export) and
   a clear warning that losing the key means an on-chain DS change.
4. **ns2 setup kit**: generate a ready `docker-compose.yml` + `knot.conf`
   (secondary of every zone, TSIG key, primary = home IP:53) to run on the VPS,
   with step-by-step instructions.
5. **On-chain records**: per name, the exact NS, GLUE4 and DS values for Bob
   Wallet's record editor, in its terms.
6. **Checks**: ns1 answers on the Umbrel; ns2 answers from the internet and
   has the current SOA serial; signatures validate against the DS; what the
   chain says now (NS/DS) versus what it should say, using Dit (its hnsd) to
   read the on-chain state. Note that checking ns1 from inside the home may
   fail without hairpin NAT: ask ns2 or say so.
7. **Router instructions**: forward WAN 53 udp+tcp to the Umbrel's 5354; a
   test that only answers for your zones.

## Moving a name from Yeil without downtime

1. In Arrel: create the zone, import the records, check them against Yeil's
   answers record by record.
2. Set up ns2 and check it serves the signed zone.
3. **One on-chain update**: the new NS + GLUE4 records, and the new DS
   **added next to Yeil's DS** (keep Yeil's). Resolvers with Yeil's NS still
   cached keep validating against Yeil's DS; new lookups go to ns1/ns2 and
   validate against yours.
4. Wait at least the old records' TTLs (and the on-chain TTL), then a
   **second update** removes Yeil's DS. Keep the Yeil zone until then.
5. Castell keeps working: its DNS checks ask `a.ns.yeil.org` by default, so
   point its DNS setting at ns1 (or ns2) after the move. Its stateless-DANE
   DNSSEC chain is built from that server, so it picks up the new key.

## Out of scope for v0.1 (v0.2 and later)

- Clau and Castell publishing their records into Arrel automatically (A,
  TLSA, `_idmanager`, `_auth`, `_nostr`) instead of copying them.
- Several VPSes, IPv6 glue, key rollover of the KSK/CSK.
- Serving names without a home connection at all (hidden primary).

## Open points for the build

As written before the build; each is settled in the next section.

- Ports: web UI 4753 (Castell 4747, Dit 4748, Clau 4749–4750, guestbook
  4751–4752); DNS host port 5354, check it's free on umbrelOS app stores.
- Store: its own `umbrel-app-store.yml` (id `arrel`) like Dit, or join one.
- Knot version and how it's installed (Alpine package vs. official image),
  arm64 for Raspberry Pi based Umbrels.
- Data layout: zones, keys (KASP DB), TSIG key, settings; Umbrel backups
  include the data folder, which then contains the private key: say so.
- Tests: unit tests for record validation and config generation; an end to
  end test with two Knot instances (primary + secondary) and a validating
  resolver checking the chain against a DS.

## Settled in the build (v0.1.0, 29 Nov 2026)

| Point | Decision | Why |
|---|---|---|
| Ports | UI 4753 (`port:` in the manifest, through app_proxy); DNS on host **5354** udp+tcp | Searched getumbrel/umbrel-apps: neither is used. 5353 is mDNS on the host, 53 is Dit's |
| Store | Its own store, id `arrel`, app id **`arrel-dns`**, image `ghcr.io/galetaire/arrel` | Like Castell (`castell-sites`), Dit (`dit-resolver`), Clau (`clau-id`): one repo per app family |
| Knot | Alpine package `knot~3.5` + `knot-utils` in `node:22-alpine3.24` (3.5.10); ns2 kit uses the official **`cznic/knot:v3.5.10`** | Same version on both ends. Alpine builds aarch64, so the arm64 image works (checked under emulation); the official image is Debian-based for both arches |
| Containers | **One** container: the Node server starts and supervises knotd (restart with backoff), as Dit does with hnsd | The control socket stays in the container's `/tmp` (no shared socket volume), and `knotc`/`keymgr`/`kdig` run next to it. A web crash restarts DNS too; `restart: on-failure` brings both back in seconds |
| Knot privileges | Listens on 5354 inside the container, runs as uid 1000 | No root or NET_BIND_SERVICE needed; the host maps 5354 directly |
| Key | **One combined key (CSK)**, ECDSA P-256, `ksk-lifetime: 0` (never rolled automatically), `cds-cdnskey-publish: none` | One DS that never changes, the smallest DNSKEY answers, and no rollover machinery that could stall while home is offline. P-256 keys don't need frequent rotation. A KSK+ZSK split would only add rollovers nobody sees |
| NSEC vs NSEC3 | **NSEC** | Walking the zone only reveals records that are public anyway (they're meant to be looked up), NSEC3 adds hashing work and RFC 9276 caveats for no gain here |
| Signature lifetime | `rrsig-lifetime: 14d`, `rrsig-refresh: 7d`; SOA expire 14 days | ns2 keeps answering validly for 7 to 14 days with home offline; a stale copy (e.g. an old `_auth`) stops validating within 14 days |
| Zone files | Arrel writes the **unsigned** zone file from `state.json`; Knot signs in memory, journal holds the signed zone (`zonefile-sync: -1`, `zonefile-load: difference-no-serial`, `journal-content: all`, `serial-policy: unixtime`) | Arrel never manages serials or signatures; Knot computes each change's diff, so ns2 gets IXFR. Each zone file is checked with `kzonecheck` before it replaces the old one |
| Abuse | `mod-rrl` 200 answers/s per network, `slip: 2`, on ns1 and ns2; empty `identity`/`version` | Against reflection; truncated answers let real clients retry over TCP |
| ns2 | Secondary with `zonefile-load: none` (journal only), `dnssec-validation: on`; NOTIFY accepted from the home IP with the TSIG key only; host networking, listen on 0.0.0.0:53, with the step that turns off systemd-resolved's stub listener | Validation refuses a broken transfer; host networking lets RRL see real client addresses and avoids docker-proxy on 53 |
| On-chain records | **GLUE4** for ns1 and ns2 and the DS (digest type 2). **No separate NS** | In hsd a GLUE4 record is a delegation with its address; NS as well would publish it twice. Shown as Bob fields and as hsd JSON for `sendupdate` |
| Move from Yeil | Running the checks reads the chain's DS through Dit and stores it; the name's page then shows a **first update** keeping the other DS, and the final one | Exactly the two updates of the move, with no DS to copy by hand |
| Import | AXFR first (Yeil refuses it: tested), then every supported type at `@ www * _443._tcp _443._tcp.www _idmanager _nostr _auth _dmarc _atproto` plus names the user adds (Clau's `<prefix>._auth`); preview with checkboxes, then add. **Compare** asks both servers per name and type | Tested against the real `a.ns.yeil.org` with belikebill: 3 records found, all *Same* |
| Reading the chain | Through **Dit** at `host.docker.internal:5300` (as Clau does), changeable in the UI: DS, NS, and SOA with the AD flag ("validates from the chain down") | Dit validates from the on-chain DS, so the AD flag is the end-to-end proof |
| Hairpin NAT | The ns1-at-public-IP check is a warning, not a failure, with the explanation; ns2 holding the current serial proves the forward | Many home routers don't loop back |
| Data layout | `/data`: `state.json` (settings, zones, records, TSIG secret), `zones/<name>.zone`, `knot/knot.conf`, `knot/keys/` (KASP DB, private keys as PEM), Knot's journal and timers in `knot/`. Folder mode 700 | The manifest, README and key card all say that Umbrel backups contain the private keys |
| Key backup | Download of the PEM key(s) with the DS and the restore command; restore = `keymgr import-pem` before adding the name (tested: same DS) | Portable to any Knot. A restore button can come later |
| Removing a name | The key stays in Knot's KASP DB; the zone file is renamed, not deleted | Adding the name again keeps the DS on chain valid |
| Addresses | Home and VPS IPs must be public IPv4s (private ones refused) | They go on chain; a LAN address there would break the name |
| Tests | 32 unit/API tests (with a real knotd in the image) and `test/e2e/run.sh`: Arrel as ns1, ns2 from Arrel's own downloaded kit, unbound resolvers whose only trust anchor is Arrel's DS (ns2 alone, ns1 alone, a wrong DS), NOTIFY/IXFR of a change | Both run in the GitHub workflow before the image is built |

### v0.1.1: hidden primary over Tailscale (29 Nov 2026)

The owner already runs a VPS in front of Castell, reached over Tailscale so
the router forwards nothing and the home IP stays private. Asked whether
Arrel needs a router port, the answer became a second mode (DESIGN had put
"hidden primary" out of scope for v0.1; it turned out to be small):

| Point | Decision | Why |
|---|---|---|
| Mode | `settings.reach`: `router` (as before) or `tunnel` | Same words as Castell's Connection page |
| Zone and chain | In `tunnel`, only ns2 is in the NS set, has an A record and goes on chain (GLUE4 ns2 + DS); SOA MNAME is ns2 | The home IP is never published. ns1 answers only ns2 (it would answer anyone reaching 5354, but nothing on the internet can) |
| Links | ns2 copies from `<Umbrel 100.x>:5354` (the published host port), NOTIFY goes to `<VPS 100.x>:53`; the transfer ACL and NOTIFY ACL use the 100.x addresses; TSIG as before | umbrelOS's Tailscale app is kernel TUN on the host network (checked in getumbrel/umbrel-apps), so 100.x reaches the published port and container traffic is masqueraded out of tailscale0 |
| Fallback | SOA refresh 600 s in `tunnel` (3600 in `router`) | If NOTIFY can't leave through the tunnel, ns2 still catches up within 10 minutes |
| Same VPS as Castell | Yes: Castell's proxy uses TCP 443, ns2 port 53 | One server; its outage already takes the sites down |
| Trade-off | One public nameserver | Accepted for a private home IP; a second public ns would need a second server |
| Tests | `MODE=tunnel test/e2e/run.sh`: an internal Docker network as the tailnet; ns2 must transfer from ns1's tunnel address; only ns2 in the zone; validation from ns2 and from ns1 alone; NOTIFY+IXFR over the tunnel. Unit tests for both configs, the zone, the chain plan and the kit | Both modes run in the workflow |

### v0.2.5: the Clau pairing removed (1 Dec 2026)

Decided with the owner: Arrel and Clau are no longer paired. The app API
(port 3001), pairing codes, pending passkeys and the "from Clau" marking are
gone; Clau's records are added in Arrel like any other. Records Clau already
published stay in the zone as ordinary records; an old `apps` entry or
`pending` list in `state.json` is ignored. The v0.2.0 notes below stay as
history.

### v0.2.1: the tunnel on a real Umbrel (30 Nov 2026)

The first real setup (Castell's VPS as ns2) failed: ns1 answered ns2's
transfers with NOTAUTH. umbrelOS's Tailscale app runs tailscaled in kernel
mode on the host, and with its default SNAT it masquerades traffic from
`tailscale0` that the host forwards to a container: Arrel's Knot sees the
transfer coming from its own gateway on the Docker network, not from ns2's
100.x address. The e2e test's stand-in tailnet (a plain Docker network) has
no such rewriting, so it passed.

| Point | Decision | Why |
|---|---|---|
| Transfer ACL in `tunnel` | ns2's 100.x address **and** the container's default gateway (read from `/proc/net/route`, as `lib/source.js` does), with the TSIG key as before | The key is what authenticates ns2; the address list stays narrow (only traffic the host forwards arrives from the gateway). `router` mode keeps ns2's public IP only: a router's DNAT keeps the source |
| NOTIFY | Unchanged | Leaving the container, Docker masquerades it to the Umbrel's `tailscale0` address, which is what ns2's ACL expects |
| Server step "Free port 53" | Only where `systemd-resolved`'s stub listens on 53 | With Tailscale's MagicDNS managing `/etc/resolv.conf` (as on that VPS) there is no stub, and the step's `ln -sf` would break the server's DNS |

### v0.2.0: Clau publishes its records (29 Nov 2026)

Decided with the owner: Clau's records reach Arrel with a pairing code, and a
new passkey waits for approval in Arrel.

| Point | Decision | Why |
|---|---|---|
| Approval | `_idmanager` and `_nostr` live at once; `<prefix>._auth` **pending** until approved on the name's page in Arrel; removals at once | A passkey signs in as the owner, and Clau's page that makes them is public: anyone can make one. Approval in Arrel (behind the Umbrel login, holder of the key) means a broken-into Clau can only suggest. `_idmanager` and `_nostr` are set from Clau's setup page, behind the Umbrel login; a broken-into Clau already holds the Nostr key |
| Recognising a passkey | Arrel and Clau's page both show the first 8 characters of its credential ID | The owner approves only the code their own device showed |
| Channel | A second listener in Arrel, `ARREL_APP_PORT` 3001, **not published on the host**; Clau calls `http://arrel-dns_server_1:3001` over umbrelOS's shared app network | No port opened; the UI's source check (only Umbrel's gateway) stays as it is |
| Pairing | Arrel makes a code (`arrel1_` + 32 random bytes), shows it once, stores its SHA-256; Clau stores the code (never shown back). New code or Unpair revokes | Both sides are behind the Umbrel login; nothing in the code is guessable |
| Scope | Per app, fixed owner patterns, TXT only: Clau `_idmanager`, `_nostr`, `^[0-9a-f]{16}\._auth$`. Never A, NS, DS or another owner | The code can't touch the delegation or other apps' records |
| API | `GET /v1/zones`; `PUT /v1/zones/<zone>/records/<owner>` {value} ("this owner should hold this value": replaces for `_idmanager`/`_nostr`, adds a suggestion for `_auth`); `POST …/<owner>/remove` | Idempotent: sending the same thing twice changes nothing |
| Limits | 10 pending per zone (oldest dropped), 7-day expiry; Clau's public endpoint sends at most 20 an hour and only well-formed records whose fingerprint matches their key | A stranger can't flood the list |
| Where records live | Ordinary records in `state.json` marked `source: 'clau'` ("from Clau" in the table), editable like any other; pending ones in `zone.pending`, never in the zone file | One place for records |
| Names | Only names that are zones in Arrel (top-level Handshake names); others fall back to copying | Arrel serves whole zones |
| Tests | `test/apps.test.js` (scope, pending, cap, expiry, removal), API tests with a real knotd, `test/e2e/clau.sh` with both real images and their Umbrel container names | Clau has its own test against a stand-in Arrel |

Not done in v0.1 (see README "Known limits"): catalog zones so ns2 picks up
new names by itself, IPv6 glue, a restore button, several ns2s.
