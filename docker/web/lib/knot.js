'use strict';

// Knot DNS: the configuration Arrel writes (for this Umbrel, ns1, and for the
// public server, ns2), and knotd itself, which runs in this container as a
// child of the web server so its control socket never leaves the container.
const {spawn, execFile} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const state = require('./state');
const {links} = require('./records');
const {UserError} = require('./errors');
const source = require('./source');

const KNOT_VERSION = '3.5.10';
// The official image for ns2 (Debian based, amd64 and arm64)
const SECONDARY_IMAGE = `cznic/knot:v${KNOT_VERSION}`;
// Inside the container; the host port comes from docker-compose.yml
const LISTEN_PORT = Number(process.env.ARREL_KNOT_PORT || 5354);
const RUN_DIR = process.env.ARREL_KNOT_RUNDIR || path.join(os.tmpdir(), 'arrel-knot');
const CONF_FILE = path.join(state.KNOT_DIR, 'knot.conf');
const SOCKET = path.join(RUN_DIR, 'knot.sock');
const KNOTD = process.env.ARREL_KNOTD || 'knotd';

// Signatures last two weeks and are renewed when one week is left: ns2 keeps
// serving valid answers for at least a week if this Umbrel is offline, and a
// copy it kept from before a change stops validating within two weeks.
const RRSIG_LIFETIME = '14d';
const RRSIG_REFRESH = '7d';
// Response rate limiting per client network, against reflection attacks
const RRL_RATE = 200;

const q = value => `"${String(value).replace(/["\\]/g, '\\$&')}"`;

function tsigBlock(tsig) {
  return [
    'key:',
    `  - id: ${tsig.name}`,
    `    algorithm: ${tsig.algorithm}`,
    `    secret: ${tsig.secret}`,
  ];
}

const RRL_BLOCK = [
  'mod-rrl:',
  '  - id: default',
  `    rate-limit: ${RRL_RATE}`,
  // Every second limited answer is sent truncated, so real clients retry over TCP
  '    slip: 2',
];

// ns1: authoritative only (Knot never recurses), signs every zone.
function primaryConfig(current, {dataDir = state.DATA_DIR, runDir = RUN_DIR, port = LISTEN_PORT, gateway = source.gatewayIp} = {}) {
  const {settings, zones, tsig} = current;
  // ns2's address for NOTIFY and transfers: public, or on the tunnel
  const {secondary: ns2, tunnel} = links(settings);
  const withNs2 = Boolean(ns2 && tsig);
  // Over Tailscale, the Umbrel's tailscaled rewrites the source of traffic it
  // passes on to a container (its SNAT, on by default), so ns2's transfers
  // reach Knot from this container's gateway, not from ns2's 100.x address.
  // The transfer key still has to match.
  const transferFrom = tunnel && gateway && gateway !== ns2 ? `[ ${ns2}, ${gateway} ]` : ns2;
  const lines = [
    '# Written by Arrel from its settings. Edits here are overwritten.',
    'server:',
    `  rundir: ${q(runDir)}`,
    `  listen: [ 0.0.0.0@${port}, ::@${port} ]`,
    // Don't tell the internet which server and version this is
    '  identity: ""',
    '  version: ""',
    '',
    'control:',
    `  listen: ${q(path.join(runDir, 'knot.sock'))}`,
    '',
    'database:',
    `  storage: ${q(path.join(dataDir, 'knot'))}`,
    `  kasp-db: ${q(path.join(dataDir, 'knot', 'keys'))}`,
    '',
    'log:',
    '  - target: stdout',
    '    any: info',
    '',
    ...RRL_BLOCK,
    '',
  ];
  if (withNs2) {
    lines.push(
      ...tsigBlock(tsig),
      '',
      'remote:',
      '  - id: ns2',
      `    address: ${ns2}@53`,
      `    key: ${tsig.name}`,
      '',
      'acl:',
      '  - id: ns2-transfer',
      `    address: ${transferFrom}`,
      `    key: ${tsig.name}`,
      '    action: transfer',
      '',
    );
  }
  lines.push(
    'policy:',
    '  - id: arrel',
    // ECDSA P-256 with SHA-256 (algorithm 13)
    '    algorithm: ecdsap256sha256',
    // One combined key (CSK) that is never rolled automatically: the DS on chain stays the same
    '    single-type-signing: on',
    '    ksk-lifetime: 0',
    '    nsec3: off',
    '    cds-cdnskey-publish: none',
    `    rrsig-lifetime: ${RRSIG_LIFETIME}`,
    `    rrsig-refresh: ${RRSIG_REFRESH}`,
    '    dnskey-ttl: 3600',
    '',
    'template:',
    '  - id: default',
    `    storage: ${q(path.join(dataDir, 'zones'))}`,
    '    file: "%s.zone"',
    '    semantic-checks: on',
    '    dnssec-signing: on',
    '    dnssec-policy: arrel',
    // The zone file stays unsigned and is never rewritten; the signed zone and its
    // serial live in the journal, and Knot works out each change's difference itself.
    '    zonefile-sync: -1',
    '    zonefile-load: difference-no-serial',
    '    journal-content: all',
    '    serial-policy: unixtime',
    '    global-module: mod-rrl/default',
  );
  if (withNs2) lines.push('    notify: ns2', '    acl: ns2-transfer');
  lines.push('');
  if (zones.length) {
    lines.push('zone:');
    for (const zone of zones) lines.push(`  - domain: ${zone.name}.`);
  }
  return lines.join('\n') + '\n';
}

// ns2: a secondary of every zone, fed by ns1 over TSIG. It never has the key,
// so it can't change or re-sign anything; it only serves the signed copy.
function secondaryConfig(current) {
  const {settings, zones, tsig} = current;
  // ns1: the home IP through the router's forward, or this Umbrel's tunnel address
  const {primary, tunnel} = links(settings);
  const lines = [
    `# ns2 for Arrel: a Knot DNS secondary of your Handshake zones.`,
    '# Generated by Arrel. Download it again after adding a zone in Arrel.',
    ...(tunnel ? ['# ns1 (your Umbrel) is a hidden primary: this server copies the zones over the tunnel.'] : []),
    'server:',
    '  rundir: "/rundir"',
    '  listen: [ 0.0.0.0@53, ::@53 ]',
    '  identity: ""',
    '  version: ""',
    '',
    'database:',
    '  storage: "/storage"',
    '',
    'log:',
    '  - target: stdout',
    '    any: info',
    '',
    ...RRL_BLOCK,
    '',
    ...tsigBlock(tsig),
    '',
    'remote:',
    '  - id: ns1',
    `    address: ${primary.ip}@${primary.port}`,
    `    key: ${tsig.name}`,
    '',
    'acl:',
    // ns1 tells ns2 about changes (NOTIFY), signed with the same key
    '  - id: ns1-notify',
    `    address: ${primary.ip}`,
    `    key: ${tsig.name}`,
    '    action: notify',
    '',
    'template:',
    '  - id: default',
    '    master: ns1',
    '    acl: ns1-notify',
    // Keep the zones in the journal only: no zone files to manage on the server
    '    zonefile-sync: -1',
    '    zonefile-load: none',
    '    journal-content: all',
    // Refuse a transferred zone whose signatures don't check out
    '    dnssec-validation: on',
    '    global-module: mod-rrl/default',
    '',
  ];
  if (zones.length) {
    lines.push('zone:');
    for (const zone of zones) lines.push(`  - domain: ${zone.name}.`);
  }
  return lines.join('\n') + '\n';
}

function secondaryCompose() {
  return [
    '# ns2 for Arrel: Knot DNS serving a signed copy of your Handshake zones.',
    '# Put this file and knot.conf in one folder on the server, then: docker compose up -d',
    'services:',
    '  knot:',
    `    image: ${SECONDARY_IMAGE}`,
    '    restart: unless-stopped',
    '    command: ["knotd", "-c", "/config/knot.conf"]',
    // Host networking: Knot sees each client\'s real address (rate limiting needs it)
    '    network_mode: host',
    '    volumes:',
    '      - ./knot.conf:/config/knot.conf:ro',
    '      - ./storage:/storage',
    '      - ./rundir:/rundir',
    '',
  ].join('\n');
}

// ---------- running knotd ----------

const LOG_LINES = 400;
const log = [];
let child = null;
let stopping = false;
let restarts = 0;
let startedAt = null;
let lastExit = null;

function remember(line) {
  if (!line.trim()) return;
  log.push(line);
  if (log.length > LOG_LINES) log.splice(0, log.length - LOG_LINES);
}

function pipeLines(stream, print) {
  let rest = '';
  stream.on('data', chunk => {
    const lines = (rest + chunk).split('\n');
    rest = lines.pop();
    for (const line of lines) {
      remember(line);
      print(`[knot] ${line}`);
    }
  });
}

function start() {
  fs.mkdirSync(RUN_DIR, {recursive: true});
  stopping = false;
  child = spawn(KNOTD, ['-c', CONF_FILE], {stdio: ['ignore', 'pipe', 'pipe']});
  startedAt = Date.now();
  pipeLines(child.stdout, line => console.log(line));
  pipeLines(child.stderr, line => console.error(line));
  child.on('error', e => remember(`could not start knotd: ${e.message}`));
  child.on('exit', (code, signal) => {
    child = null;
    lastExit = {code, signal, at: Date.now()};
    if (stopping) return;
    // Back off a little if it keeps failing
    restarts++;
    const delay = Math.min(30000, 1000 * restarts);
    remember(`knotd exited (${signal || code}), restarting in ${delay / 1000} s`);
    setTimeout(start, delay);
  });
}

function stop() {
  stopping = true;
  if (child) child.kill('SIGTERM');
}

function run(cmd, args, {timeout = 20000, input} = {}) {
  return new Promise(resolve => {
    const proc = execFile(cmd, args, {timeout, maxBuffer: 16 * 1024 * 1024}, (err, stdout, stderr) => {
      resolve({ok: !err, code: err ? err.code : 0, stdout: String(stdout), stderr: String(stderr)});
    });
    if (input !== undefined) proc.stdin.end(input);
  });
}

const knotc = (...args) => run('knotc', ['-c', CONF_FILE, '-s', SOCKET, '-t', '15', ...args]);
const keymgr = (...args) => run('keymgr', ['-c', CONF_FILE, ...args]);

async function status() {
  const result = await knotc('status');
  return {
    running: Boolean(child) && result.ok,
    pid: child ? child.pid : null,
    startedAt,
    restarts,
    lastExit,
    detail: (result.stdout || result.stderr).trim(),
  };
}

// Waits until knotd answers on its control socket (after a start)
async function waitReady(ms = 15000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if ((await knotc('status')).ok) return true;
    await new Promise(r => setTimeout(r, 300));
  }
  return false;
}

// Checks a zone file as Knot will load it, before it replaces the current one.
async function checkZoneFile(zone, text) {
  const tmp = path.join(os.tmpdir(), `arrel-check-${zone}-${process.pid}.zone`);
  fs.writeFileSync(tmp, text);
  try {
    const result = await run('kzonecheck', ['-o', `${zone}.`, '-d', 'off', tmp]);
    if (!result.ok) {
      const detail = (result.stdout + result.stderr).split('\n').filter(l => l.trim() && !/^Serious semantic checks/.test(l)).join(' ');
      throw new UserError(`Knot rejected the zone: ${detail.replace(tmp, `${zone}.zone`)}`);
    }
  } finally {
    fs.rmSync(tmp, {force: true});
  }
}

// Writes knot.conf, checks it, and has knotd reload it (which also reloads
// modified zone files). Returns false when the configuration didn't change.
async function applyConfig(text) {
  fs.mkdirSync(state.KNOT_DIR, {recursive: true});
  try {
    if (fs.readFileSync(CONF_FILE, 'utf8') === text) return false;
  } catch (e) {
    // no configuration yet
  }
  const tmp = `${CONF_FILE}.check`;
  fs.writeFileSync(tmp, text, {mode: 0o600});
  const check = await run('knotc', ['-c', tmp, 'conf-check']);
  if (!check.ok) {
    fs.rmSync(tmp, {force: true});
    throw new Error(`Knot rejected its configuration: ${(check.stdout + check.stderr).trim()}`);
  }
  fs.renameSync(tmp, CONF_FILE);
  if (child) {
    const result = await knotc('-b', 'reload');
    if (!result.ok) throw new Error(`knotc reload failed: ${(result.stdout + result.stderr).trim()}`);
  }
  return true;
}

async function reloadZone(zone) {
  if (!child) return;
  const result = await knotc('-b', 'zone-reload', `${zone}.`);
  if (!result.ok) throw new Error(`Knot could not reload ${zone}: ${(result.stdout + result.stderr).trim()}`);
}

// "[galetaire.] role: master | serial: 1795940128 | notify: ... | re-sign: +6D23h59m57s"
async function zoneStatus(zone) {
  const result = await knotc('zone-status', `${zone}.`);
  const text = (result.stdout || result.stderr).trim();
  const field = key => (new RegExp(`${key}: ([^|]+)`).exec(text) || [])[1]?.trim() || null;
  const serial = Number(field('serial'));
  return {ok: result.ok && Number.isFinite(serial) && serial > 0, serial: serial || null, resign: field('re-sign'), detail: text};
}

// ---------- keys ----------

// keymgr <zone> list: "<id> <tag> <type> <algorithm> created=... publish=... ready=... active=..."
async function listKeys(zone) {
  const result = await keymgr(`${zone}.`, 'list');
  if (!result.ok) return [];
  return result.stdout.trim().split('\n').filter(Boolean).map(line => {
    const [id, tag, role, algorithm, ...timers] = line.trim().split(/\s+/);
    return {id, tag: Number(tag), role, algorithm, timers: Object.fromEntries(timers.map(t => t.split('=')))};
  }).filter(key => /^[0-9a-f]{40}$/.test(key.id));
}

// The DS (SHA-256 only) and DNSKEY records of the zone's key, once Knot made it.
async function keyRecords(zone) {
  const [ds, dnskey, keys] = await Promise.all([keymgr(`${zone}.`, 'ds'), keymgr(`${zone}.`, 'dnskey'), listKeys(zone)]);
  const dsList = [];
  for (const line of ds.ok ? ds.stdout.trim().split('\n') : []) {
    const m = /\sDS\s+(\d+)\s+(\d+)\s+(\d+)\s+([0-9a-fA-F]+)\s*$/.exec(line);
    if (m && m[3] === '2') dsList.push({keyTag: Number(m[1]), algorithm: Number(m[2]), digestType: 2, digest: m[4].toLowerCase()});
  }
  const dnskeyList = [];
  for (const line of dnskey.ok ? dnskey.stdout.trim().split('\n') : []) {
    const m = /\sDNSKEY\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$/.exec(line);
    if (m) dnskeyList.push({flags: Number(m[1]), protocol: Number(m[2]), algorithm: Number(m[3]), publicKey: m[4]});
  }
  return {ds: dsList, dnskey: dnskeyList, keys};
}

// The private key files, for a backup. Knot keeps them as PEM in the KASP database folder.
function keyPem(id) {
  const file = path.join(state.KASP_DIR, 'keys', `${id}.pem`);
  return fs.readFileSync(file, 'utf8');
}

module.exports = {
  KNOT_VERSION, SECONDARY_IMAGE, LISTEN_PORT, CONF_FILE, RRSIG_LIFETIME, RRSIG_REFRESH,
  primaryConfig, secondaryConfig, secondaryCompose,
  start, stop, status, waitReady, knotc, keymgr, run,
  checkZoneFile, applyConfig, reloadZone, zoneStatus, listKeys, keyRecords, keyPem,
  log: () => [...log],
};
