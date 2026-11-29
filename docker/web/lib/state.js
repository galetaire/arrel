'use strict';

// Arrel's data folder (/data in the container, ~/umbrel/app-data/arrel-dns/data on the Umbrel):
//   state.json        settings, the zones and their records (and pending ones from apps),
//                     the ns2 TSIG key, the paired apps (a hash of each one's code)
//   zones/<name>.zone the unsigned zone files, written from state.json (Knot signs them in memory)
//   knot/knot.conf    Knot's configuration, written from state.json
//   knot/keys/        Knot's KASP database: the DNSSEC private keys (keys/*.pem) and their timing
//   knot/             Knot's journal and timers (the signed zones and their serials)
// Umbrel backups include this folder, so they include the private keys.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.ARREL_DATA || '/data';
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const ZONES_DIR = path.join(DATA_DIR, 'zones');
const KNOT_DIR = path.join(DATA_DIR, 'knot');
const KASP_DIR = path.join(KNOT_DIR, 'keys');

const DEFAULT_SETTINGS = {
  // How the internet reaches ns1: 'router' (a port forward, ns1 public) or
  // 'tunnel' (no forward: ns1 is a hidden primary, ns2 copies over a tunnel)
  reach: 'router',
  // router: the home's fixed public IPv4, ns1's address on chain (GLUE4) and in the zones
  homeIp: '',
  // The rented server's public IPv4: ns2, once it is set up
  vpsIp: '',
  // router: the port ns2 reaches ns1 on; the router forwards it (WAN 53) to this Umbrel's DNS port
  primaryPort: 53,
  // tunnel: this Umbrel's and the server's addresses on the tunnel (Tailscale: 100.x.y.z),
  // and the port ns2 reaches ns1 on there (Arrel's DNS host port)
  umbrelTunnelIp: '',
  vpsTunnelIp: '',
  tunnelPort: Number(process.env.ARREL_DNS_HOST_PORT || 5354),
  // The current DNS host's nameserver, for importing and comparing records
  importServer: 'a.ns.yeil.org',
  // A validating Handshake resolver, to read the chain: Dit on this Umbrel
  resolver: process.env.ARREL_RESOLVER || 'host.docker.internal:5300',
};

function newTsig() {
  return {name: 'arrel-ns2', algorithm: 'hmac-sha256', secret: crypto.randomBytes(32).toString('base64')};
}

function load() {
  let raw = {};
  try {
    raw = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
  }
  return {
    settings: {...DEFAULT_SETTINGS, ...raw.settings},
    zones: raw.zones || [],
    tsig: raw.tsig || null,
    // Apps paired to publish records (lib/apps.js): {clau: {tokenHash, paired, lastUsed}}
    apps: raw.apps || {},
  };
}

// Write to a temporary file and rename it, so readers (Knot) never see half a file.
function writeAtomic(file, data, mode = 0o600) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, {mode});
  fs.renameSync(tmp, file);
}

function save(state) {
  writeAtomic(STATE_FILE, JSON.stringify(state, null, 2) + '\n');
}

// The TSIG key is made once, the first time it's needed, and kept
function ensureTsig(state) {
  if (!state.tsig) state.tsig = newTsig();
  return state.tsig;
}

// Changes run one at a time: they read state.json, await Knot, then write it back.
let chain = Promise.resolve();
function withLock(fn) {
  const run = chain.then(fn, fn);
  chain = run.catch(() => {});
  return run;
}

module.exports = {DATA_DIR, ZONES_DIR, KNOT_DIR, KASP_DIR, DEFAULT_SETTINGS, load, save, writeAtomic, ensureTsig, withLock};
