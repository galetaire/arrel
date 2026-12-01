# Arrel 🌱

An [umbrelOS community app store](https://github.com/getumbrel/umbrel-community-app-store) with one app:

- **Arrel** (`arrel-dns`): keeps the DNS zones of your **Handshake (HNS)** names on your Umbrel, signs them with a **DNSSEC key that never leaves it**, and serves them. A small public server you rent serves a signed copy, fed either through a router port forward or over **Tailscale** (no port forward, home IP private).

Your names' records on chain point at your two nameservers and carry the DS of your key. So **nobody but you can publish a valid record for your names**: not a DNS host, not the public server, not anyone who takes over an account. That includes `<prefix>._auth.<name>`, the record [Clau](https://github.com/galetaire/clau) signs you in with.

"Arrel" is Catalan for "root". Sibling apps: [Castell](https://github.com/galetaire/castell) (HTTPS sites with DANE), [Dit](https://github.com/galetaire/dit) (resolver and DANE proxy), [Clau](https://github.com/galetaire/clau) (Login with Handshake, Nostr signer). [DESIGN.md](DESIGN.md) records why it exists and every decision.

## What Arrel does, and what stays manual

For each name, Arrel:

- creates its zone (SOA, NS for ns1/ns2 and their addresses) and its **key** (Knot DNS, ECDSA P-256, algorithm 13);
- lets you **add, edit and remove records**: A, AAAA, CNAME, TXT, TLSA, MX, CAA, SRV, validated, with long TXT values split into 255-byte strings for you. Every change is checked by Knot (`kzonecheck`) before it replaces the zone, then signed;
- **imports** the records from your current DNS host (`a.ns.yeil.org` by default; any nameserver works): a zone transfer if allowed, otherwise it asks for every type at the names Handshake sites and the sibling apps use (`@`, `www`, `*`, `_443._tcp`, `_idmanager`, `_nostr`, Clau's `<prefix>._auth`, …) and any you add. Then **compares** them record by record;
- shows the **DS and DNSKEY**, and a **key backup** download;
- shows the exact **on-chain records for Bob Wallet** (GLUE4 for ns1 and ns2, DS), also as hsd JSON, and during a move the first update that keeps the old DS;
- generates the **ns2 kit**: `docker-compose.yml` + `knot.conf` for a Knot secondary on a VPS, with the TSIG key and step-by-step instructions;
- takes **Clau's records** from Clau itself once you pair them: its sign-in address and Nostr key go live at once, a new passkey waits for your approval ([below](#clau-publishes-its-records));
- **checks** everything: Knot signing, ns1 here, ns1 at your public IP, ns2 (current serial, your key, signed), that neither answers for other names, and through Dit what the chain says (DS, delegation) and whether the zone **validates from the chain down**.

What stays manual:

| Step | Where | How often |
|---|---|---|
| Forward UDP+TCP 53 → Umbrel:5354, **or** connect the server over Tailscale | your router, or the server | once |
| Rent a VPS, copy the kit, `docker compose up -d` | the VPS | once (again after adding a name) |
| Enter the GLUE4 and DS records | Bob Wallet | once per name (twice during a move) |

## How it works

```
 Umbrel: Arrel (one container)                         VPS: ns2
 ─────────────────────────────                         ────────
 web UI/API (Node, behind the Umbrel login, port 4753)
   zones, records, key, on-chain records, ns2 kit, checks
 knotd (child of the web server; authoritative only)
   signs every zone (key in Arrel's data folder)  ── NOTIFY ──>  knotd (cznic/knot, secondary)
   answers as ns1 on host port 5354  <── AXFR/IXFR, TSIG ──     serves the signed copy on :53
     ▲ router: WAN 53 (udp+tcp) → Umbrel 5354
 (Dit keeps port 53 on the Umbrel for your home network; the two never share a port)

 on chain, per name (Bob Wallet → Manage → Records):
   GLUE4 ns1.<name>. <home IP>
   GLUE4 ns2.<name>. <VPS IP>
   DS    <key tag> 13 2 <digest>
```

- **Knot DNS 3.5** (Alpine package in the image; the kit uses the official `cznic/knot:v3.5.10` image, same version). Knot is authoritative only: it has no recursion at all, answers for its zones and refuses everything else, so forwarding port 53 to it does not make an open resolver. Response rate limiting (`mod-rrl`, 200 answers/s per network, `slip: 2`) on both servers against amplification.
- **One combined signing key (CSK)**, never rolled automatically, so the DS on chain never has to change. **NSEC**, not NSEC3. Signatures last **14 days** and are renewed with 7 days left; the SOA `expire` is 14 days too.
- **The zone file stays unsigned.** Arrel writes it from `state.json`; Knot signs in memory, keeps the signed zone and its serial in its journal (`zonefile-load: difference-no-serial`), sets the serial (`unixtime`) and sends IXFR diffs to ns2.
- **ns2 never has the key.** It can't change a record; at worst it serves a stale signed copy, which stops validating within two weeks. Its Knot also validates every transfer (`dnssec-validation: on`) and refuses a broken one.
- **Transfers** go to ns2's address only, authenticated with a TSIG key (HMAC-SHA256) Arrel generates; NOTIFY, signed with the same key, updates ns2 within seconds.
- **Knot's control socket** is in the container's `/tmp`; the web server runs `knotc`/`keymgr`/`kdig` in the same container. Nothing listens on the network but DNS (5354) and the UI (3000, behind the Umbrel login).

**Why GLUE4 and no NS records on chain?** On Handshake, a `GLUE4` record is a delegation and its IPv4 address in one (`ns1.<name>.` is a nameserver for `<name>`, at this address). Adding `NS ns1.<name>.` as well would publish the delegation twice.

## Without a router port: Tailscale

Like Castell's VPS tunnel, Arrel can work with **nothing forwarded on your router**. In **Connection** choose **Tailscale tunnel** and enter the server's public IP and both Tailscale addresses (100.x.y.z). Then ns1 is a **hidden primary**:

```
 Umbrel: Arrel (ns1, hidden)                 VPS: ns2 (public, on chain)
 knotd :5354 on the Umbrel's 100.x  <── AXFR/IXFR over Tailscale, TSIG ──  knotd :53
                                     ── NOTIFY over Tailscale ──>
 on chain: GLUE4 ns2.<name>. <VPS IP>, DS <key tag> 13 2 <digest>
```

- Only ns2 is in the zone's NS records and on chain; your home IP is in neither. The key still never leaves the Umbrel, and the copy is still authenticated with the TSIG key.
- The server can be the one already in front of Castell: Castell uses TCP 443, ns2 uses port 53.
- The cost is a single public nameserver: if that server is down, so are your names (as your Castell sites already are). If the Umbrel is offline, ns2 keeps answering validly for 7 to 14 days.
- ns2 checks for changes every 10 minutes (the SOA refresh), in case NOTIFY can't cross the tunnel; normally NOTIFY updates it within seconds.
- If your Tailscale access rules restrict traffic, allow the server to reach the Umbrel's 100.x on port 5354 and the Umbrel to reach the server's 100.x on port 53. The Public server page shows the two rules with your addresses.
- umbrelOS's Tailscale app runs in kernel mode on the host network, so the Umbrel's 100.x address reaches Arrel's published port 5354 directly.

**Why host port 5354?** Port 53 on the Umbrel belongs to Dit (your home's resolver, which must never be exposed), and 5353 is mDNS. The router maps the public port 53 to 5354, so the internet still asks on 53.

## Clau publishes its records

[Clau](https://github.com/galetaire/clau) (Login with Handshake, Nostr signer) needs TXT records in your name's zone. Paired with Arrel, it puts them there itself instead of you copying them:

1. In Arrel, **Connection → Apps that publish records → Pair** next to Clau. Arrel shows a code once (it keeps only its hash).
2. In Clau, **Settings → Arrel**: paste the code and save. Clau reaches Arrel at `arrel-dns_server_1:3001` on the Umbrel's internal Docker network; that port is never published on the host.
3. In Clau's **Names & passkeys** and **Nostr** pages, **Publish in Arrel** puts `_idmanager` and `_nostr` in the zone at once.
4. When you add a passkey on Clau's sign-in page, the page sends its `<prefix>._auth` record to Arrel and shows a short code. Arrel's overview and the name's page show it under **Waiting for your approval** with the same code: **Approve** signs and serves it, **Reject** drops it.

Why a passkey waits: it can sign in as you, and the page that makes passkeys is public, so anyone could make one. Arrel never publishes one without your click, so even a broken-into Clau can only suggest. Clau's code can write only `_idmanager`, `_nostr` and `<16 hex>._auth` TXT records, never A, NS or DS. Removing a passkey needs no approval (it only takes access away). Unapproved suggestions expire after 7 days, at most 10 per name, and Clau sends at most 20 an hour.

`test/e2e/clau.sh` runs both real images with their Umbrel container names: pairing, `_idmanager` live and signed, a passkey from Clau's public port held until approved, then served signed, and Clau's code refused for `www`.

## Moving a name to Arrel without downtime

From any DNS host. If the name is signed there, Arrel's DS joins the old one on chain first, and the old one leaves later.

1. Add the name in Arrel and **import** its records from your current nameserver. **Compare** them: every line should say *Same*.
2. Set up **ns2** (Public server page) and run the name's checks until ns1 and ns2 pass.
3. **First update in your Handshake wallet** (Bob Wallet, for example), the one the name's page lists under *First update*: GLUE4 for ns1 and ns2 (ns2 alone with Tailscale), your DS, and **the old host's DS kept**, if it has one (replacing its NS records). Resolvers that still have the old NS cached keep validating against the old DS; new lookups go to ns1/ns2 and validate against yours. Run the checks to have Arrel read the old DS from the chain first.
4. Wait at least a day (the old records' TTLs and the chain's), then a **second update** removes the old DS. Keep the zone at your old host until then.
5. Point apps that check your records (Castell's DNS server, for example) at ns2's public IP instead of the old nameserver.

Bob replaces all of a name's records with what you enter: keep any other on-chain records (like a TXT) you have there.

## Install on umbrelOS

In the umbrelOS App Store, open **Community App Stores**, add `https://github.com/galetaire/arrel`, and install **Arrel**. Then:

1. **Connection**: router forward (your home's fixed public IP) or Tailscale tunnel (the server's public IP and both Tailscale addresses).
2. **Router** (router mode only): forward UDP and TCP port 53 to the Umbrel's LAN address, port 5354.
3. **Add a name**, import or add its records, **download the key backup**.
4. **Public server**: follow the steps, run the checks.
5. **Bob Wallet**: the records from the name's *On chain* card.

## Security notes

- **The private keys** live in `~/umbrel/app-data/arrel-dns/data/knot/keys/` (mode 700, owner 1000). **Umbrel backups of this app contain them.** Download each name's key backup and keep it offline: whoever has it can sign records for the name. Losing it (or uninstalling the app) means a new key, so a new DS on chain.
- Restoring a backup into a fresh Arrel (tested): copy the file into the container, import it **before adding the name**, then add the name; Knot uses the imported key, so the DS stays the same. Not yet a button.

  ```sh
  docker cp <name>-dnssec-key.pem arrel-dns_server_1:/tmp/key.pem
  docker exec -u node arrel-dns_server_1 keymgr -c /data/knot/knot.conf <name>. import-pem /tmp/key.pem ksk=yes zsk=yes
  ```
- Removing a name keeps its key in Knot's database: adding it again keeps the same DS.
- `state.json` holds the ns2 TSIG secret, and `knot.conf` on the VPS too: keep that file private (`chmod 600`).
- The UI only accepts connections routed by Umbrel (`lib/source.js`, as in Castell), and changes need an `X-Arrel` header a cross-site form can't send. A strict Content-Security-Policy forbids inline scripts.
- Never forward Dit's ports (53, 5300 on the Umbrel). Only 5354, Arrel's.
- Apps on the Umbrel reach Arrel's app port (3001, internal only) with a pairing code; without one they get nothing. A code writes only its app's own TXT names, and a passkey from Clau always waits for your approval. **Unpair** or **New code** on the Connection page stops an old code at once.

## Known limits

- **IPv4 only** (GLUE4); no IPv6 glue yet.
- **One ns2.** With the Tailscale tunnel it is the only public nameserver. Adding a name means downloading `knot.conf` again for the VPS (catalog zones could remove this step).
- No automatic key rollover, by design; no rollover button yet either.
- Castell doesn't publish into Arrel yet: copy its A and TLSA records by hand or with the import. Clau does (above), for names that are zones of their own in Arrel.
- The chain checks need a validating Handshake resolver: Dit on the same Umbrel (`host.docker.internal:5300`) by default.
- A name added to a zone can stay "missing" for up to 5 minutes at resolvers that recently got an NSEC denial covering it (the SOA's negative TTL).

## Development

```sh
cd docker/web && npm test            # pure tests; the Knot ones skip without Knot installed
test/run-in-docker.sh                # all unit and API tests in the image, with a real knotd
test/e2e/run.sh                      # end to end (below)
MODE=tunnel test/e2e/run.sh          # the same with the Tailscale tunnel (hidden primary)
test/e2e/clau.sh                     # Clau publishing into Arrel (needs ../clau or CLAU_IMAGE)
```

The end-to-end test builds the image and starts, on a Docker network: Arrel as ns1; a Knot secondary from Arrel's own downloaded kit (`cznic/knot:v3.5.10`) as ns2; and three unbound resolvers whose **only trust anchor is the DS Arrel shows**, stubbed to ns2 alone, ns1 alone, and ns2 with a wrong DS. With `MODE=tunnel`, a second internal Docker network stands in for the tailnet: ns2 must copy the zone from ns1's address on it, only ns2 may be in the zone, and the resolver stubbed to ns1 alone shows the hidden primary still serves validly. It checks that: ns2 transfers over TSIG; transfers to anyone else and recursion are refused; both resolvers validate the TXT, TLSA, CNAME and an NSEC-signed NXDOMAIN (AD flag); the wrong DS gives SERVFAIL; a new record reaches ns2 by NOTIFY + IXFR within seconds and validates; Arrel's own checks pass; the key backup downloads.

Local UI preview: `docker run --rm -p 127.0.0.1:14760:3000 -e ARREL_ALLOW_ANY_SOURCE=true ghcr.io/galetaire/arrel:0.1.0`, then http://127.0.0.1:14760.

Images are built by `.github/workflows/build-image.yml` (tests first, then amd64 and arm64 natively, tag = app version).

## Tested and not tested

Tested (29 Nov 2026): unit and API tests with knotd 3.5.10 (37 passing); the end-to-end test above, in both modes; the image built for amd64 and arm64 (arm64 under emulation); restoring a key backup into a fresh Arrel (same DS); in the browser: adding a name, importing three records of a real name from `a.ns.yeil.org` (all *Same* on compare), checks, every page in light and dark.

Not tested yet: on an Umbrel; a real router forward; real Tailscale (its access rules, NOTIFY leaving the Umbrel through tailscale0); a real VPS; a real on-chain update.

## License

MIT. Knot DNS is GPL-3.0 (run as a separate program, unmodified).
