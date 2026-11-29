# Arrel: project context

Handoff notes. DESIGN.md holds the decisions (and how the build settled the
open points); README.md the user-facing description. This file records state
and next steps.

## What this is

Arrel is an umbrelOS community app by galetaire: it keeps the owner's
Handshake zones on the Umbrel, signs them with a DNSSEC key that never leaves
it (Knot DNS, algorithm 13, one CSK, never rolled automatically), serves them
as ns1 on host port 5354 (router: WAN 53 udp+tcp → 5354), and generates a
Knot secondary kit for a VPS as ns2. Reason: today the zones and the key are
at Yeil, so whoever controls that account could publish a signed `_auth`
record and sign in as the owner through Clau.

Sibling apps: Castell (4747), Dit (4748, owns port 53 on the Umbrel, never
exposed), Clau (4749-4750), Clau guestbook (4751-4752). Arrel's UI is 4753.

Conventions follow Castell: one image built from `docker/`, a
dependency-free Node 22 server, `lib/source.js` request-source check, an
`X-Arrel` header on changes, multi-arch GitHub workflow (here with a test job
first), image tag = app version. Knot DNS is the family's first deliberate
dependency (authoritative DNSSEC is security-critical: no hand-written signer).

## State: v0.2.0 (29 Nov 2026), on GitHub (galetaire/arrel)

- App id `arrel-dns`, store id `arrel`, image `ghcr.io/galetaire/arrel`.
- Two modes (Connection): `router` (ns1 public at the home IP, router forward
  53 → 5354) or `tunnel` (no forward; ns1 is a hidden primary, ns2 copies over
  Tailscale from <Umbrel 100.x>:5354; only ns2 in the zone and on chain). The
  owner uses Tailscale for Castell's VPS and will use the same VPS as ns2.
- Clau publishes into Arrel (v0.2.0, lib/apps.js): paired with a code from
  Connection, over an internal-only app port 3001 (`arrel-dns_server_1:3001`).
  `_idmanager`/`_nostr` live at once; a passkey (`<prefix>._auth`) waits in
  `zone.pending` until approved on the name's page. Clau's side:
  `clau/docker/web/lib/arrel.js`.
- One container: `server.js` supervises knotd (lib/knot.js), writes
  `knot.conf` and the unsigned zone files from `state.json`, runs
  knotc/keymgr/kdig/kzonecheck in the same container.
- Pages: Overview, Connection (IPs, import server, resolver, router),
  Public server (ns2 kit), Knot log, and per name: records, import/compare,
  checks, key (DS, DNSKEY, backup), on chain (GLUE4 + DS, first/second update).
- Colours, from the logo: olive accent (#4E6B26 light with white text, the
  logo's #A8C97A dark with dark text), sidebar #1C211A (the logo's dark) /
  #0B0E0A, soil #955C17 (dark mode #C27C33) as the current-section marker.
  Store icon `arrel-dns/arrel.svg` (the owner's logo: sprout and roots, a
  PNG inside an SVG); the pages use a 256 px PNG of it,
  `docker/web/public/icon.png` (regenerate it when the logo changes). Theme via `public/theme.js`
  (`arrel-theme` in localStorage, else the system setting); CSP forbids inline
  scripts and style attributes.

Tested: `test/run-in-docker.sh` (45 tests, real knotd), `test/e2e/clau.sh`
(both real images), `test/e2e/run.sh`
and `MODE=tunnel test/e2e/run.sh` (ns1 + ns2 from the kit + unbound
validating against the DS only; wrong DS fails; NOTIFY/IXFR), amd64 build, arm64 build under emulation, key backup
restore (same DS), import/compare against the real a.ns.yeil.org, UI in both
themes in the browser pane.

## To do before first release

1. ~~Create `galetaire/arrel` and push~~ (done 29 Nov 2026, the owner said
   yes; first workflow run green, ghcr package pullable anonymously).
2. Add gallery screenshots (4028x2475 like Castell/Dit) to the manifest.
3. Install from the community store on the Umbrel; choose Tailscale tunnel;
   enter the VPS public IP and both 100.x addresses.
4. On Castell's VPS: free port 53, run the kit, add the Tailscale rules if
   the tailnet restricts traffic; run the checks (watch that NOTIFY crosses
   tailscale0; otherwise ns2 still refreshes every 10 minutes).
5. Move one name from Yeil (README "Moving a name from Yeil"): import,
   compare, first Bob update keeping Yeil's DS, second update a day later.
   Then point Castell's DNS server at ns1/ns2.

## Roadmap

- Castell publishes its A and TLSA records into Arrel the same way (a second
  entry in lib/apps.js; A at a site's name is more sensitive than TXT: decide
  with the owner whether it waits for approval).
- Catalog zones (RFC 9432) so ns2 picks up new names without a new knot.conf.
- A restore-key button; IPv6 glue (GLUE6); several secondaries; a manual
  key rollover flow.
