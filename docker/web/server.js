'use strict';

// Arrel: keeps your Handshake names' zones on your Umbrel, signs them with a
// DNSSEC key that never leaves it (Knot DNS), and serves them as ns1.
// This server is the web UI and API, and it runs knotd (lib/knot.js).
const crypto = require('crypto');
const fs = require('fs');
const fsp = fs.promises;
const http = require('http');
const path = require('path');

const chain = require('./lib/chain');
const checks = require('./lib/checks');
const importer = require('./lib/importer');
const kit = require('./lib/kit');
const knot = require('./lib/knot');
const records = require('./lib/records');
const source = require('./lib/source');
const state = require('./lib/state');
const dig = require('./lib/dig');
const {sameDs} = require('./lib/dnssec');
const {UserError} = require('./lib/errors');

const PORT = Number(process.env.PORT || 3000);
// The host port Knot is published on (docker-compose.yml), for the router instructions
const DNS_HOST_PORT = Number(process.env.ARREL_DNS_HOST_PORT || 5354);
// Where this server asks Knot (same container)
const NS1_LOCAL = {host: '127.0.0.1', port: knot.LISTEN_PORT};
const START_KNOT = process.env.ARREL_START_KNOT !== 'false';
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_JSON = 1024 * 1024;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

// ---------- applying state to Knot ----------

function zoneText(current, zone) {
  return records.zoneFile(zone.name, current.settings, zone.records);
}

// Writes every zone file and knot.conf, and has Knot load them. Zone files are
// checked by kzonecheck first, so a bad one never replaces a good one.
async function apply(current, {changedZones = null} = {}) {
  fs.mkdirSync(state.ZONES_DIR, {recursive: true});
  const changed = [];
  for (const zone of current.zones) {
    if (changedZones && !changedZones.includes(zone.name)) continue;
    const text = zoneText(current, zone);
    const file = path.join(state.ZONES_DIR, `${zone.name}.zone`);
    let old = null;
    try {
      old = fs.readFileSync(file, 'utf8');
    } catch (e) {
      // a new zone
    }
    if (old === text) continue;
    await knot.checkZoneFile(zone.name, text);
    state.writeAtomic(file, text, 0o644);
    changed.push(zone.name);
  }
  // A new configuration reloads the modified zone files with it; otherwise reload them one by one
  if (await knot.applyConfig(knot.primaryConfig(current))) return;
  for (const name of changed) await knot.reloadZone(name).catch(e => console.error(`[Arrel] ${e.message}`));
}

function findZone(current, name) {
  const zone = current.zones.find(z => z.name === name);
  if (!zone) throw new UserError(`${name} is not in Arrel.`);
  return zone;
}

function optionalIp(input, label) {
  const ip = String(input || '').trim();
  if (ip && !IPV4_RE.test(ip)) throw new UserError(`${label} must be an IPv4 address, like 203.0.113.7.`);
  if (/^(10|127)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip) && process.env.ARREL_ALLOW_PRIVATE_IPS !== 'true') {
    throw new UserError(`${label} must be a public address: ${ip} is a private one, which the internet can't reach.`);
  }
  return ip;
}

// A tunnel address (Tailscale's are 100.64.0.0/10): any IPv4, private ones included
function tunnelIp(input, label) {
  const ip = String(input || '').trim();
  if (ip && !IPV4_RE.test(ip)) throw new UserError(`${label} must be an IPv4 address, like 100.101.102.103 for Tailscale.`);
  return ip;
}

// ---------- views ----------

async function zoneSummary(zone, status, keys) {
  if (!status || !keys) [status, keys] = await Promise.all([knot.zoneStatus(zone.name), knot.keyRecords(zone.name)]);
  return {
    name: zone.name,
    created: zone.created,
    recordCount: zone.records.length,
    serial: status.serial,
    signed: status.ok,
    ds: keys.ds,
    lastCheck: zone.lastCheck || null,
  };
}

async function zoneView(current, zone) {
  const [status, keys] = await Promise.all([knot.zoneStatus(zone.name), knot.keyRecords(zone.name)]);
  return {
    ...await zoneSummary(zone, status, keys),
    resign: status.resign,
    records: zone.records,
    managed: managedRecords(current, zone),
    dnskey: keys.dnskey,
    keys: keys.keys.map(({id, tag, role, algorithm, timers}) => ({id, tag, role, algorithm, created: Number(timers.created) || null})),
    chain: chain.plan(zone.name, current.settings, keys.ds, zone.chainDs || []),
    chainDs: zone.chainDs || [],
  };
}

// The records Arrel writes itself, shown read-only
function managedRecords(current, zone) {
  const list = [{name: '@', type: 'SOA', value: `ns1.${zone.name}. hostmaster.${zone.name}. (serial set by Knot)`}];
  for (const ns of records.nameservers(zone.name, current.settings)) {
    if (!ns.ip) continue;
    list.push({name: '@', type: 'NS', value: ns.fqdn});
    list.push({name: ns.name, type: 'A', value: ns.ip});
  }
  return list;
}

// ---------- HTTP helpers ----------

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_JSON) {
        reject(new UserError('Request is too large.'));
        req.destroy();
      } else {
        chunks.push(chunk);
      }
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch (e) {
        reject(new UserError('Invalid JSON.'));
      }
    });
    req.on('error', reject);
  });
}

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

function sendJson(res, status, body) {
  res.writeHead(status, {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS});
  res.end(JSON.stringify(body));
}

function sendDownload(res, filename, type, data) {
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Cache-Control': 'no-store',
    ...SECURITY_HEADERS,
  });
  res.end(data);
}

const STATIC_TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8'};

async function serveStatic(res, pathname) {
  const file = path.join(PUBLIC_DIR, pathname === '/' ? 'index.html' : pathname);
  if (!file.startsWith(PUBLIC_DIR + path.sep)) return sendJson(res, 404, {error: 'Not found'});
  try {
    const data = await fsp.readFile(file);
    res.writeHead(200, {'Content-Type': STATIC_TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache', ...SECURITY_HEADERS});
    res.end(data);
  } catch (e) {
    sendJson(res, 404, {error: 'Not found'});
  }
}

// ---------- routes ----------

const routes = [];
const route = (method, pattern, handler) => routes.push({method, pattern, handler});

route('GET', /^\/api\/state$/, async () => {
  const current = state.load();
  const {tsig, ...rest} = current;
  return {
    settings: rest.settings,
    dnsHostPort: DNS_HOST_PORT,
    knot: {...await knot.status(), version: knot.KNOT_VERSION},
    zones: await Promise.all(current.zones.map(zone => zoneSummary(zone))),
    kitReady: kit.missing(current.settings, current.zones).length === 0,
  };
});

route('PUT', /^\/api\/settings$/, async ({body}) => state.withLock(async () => {
  const current = state.load();
  const resolver = String(body.resolver ?? current.settings.resolver).trim();
  const importServer = String(body.importServer ?? current.settings.importServer).trim();
  try {
    dig.parseServer(resolver);
    dig.parseServer(importServer);
  } catch (e) {
    throw new UserError('Servers are written as host or host:port, like ns1.example.com or host.docker.internal:5300.');
  }
  const primaryPort = Number(body.primaryPort ?? current.settings.primaryPort);
  if (!Number.isInteger(primaryPort) || primaryPort < 1 || primaryPort > 65535) throw new UserError('The port must be from 1 to 65535.');
  const reach = (body.reach ?? current.settings.reach) === 'tunnel' ? 'tunnel' : 'router';
  const settings = {
    reach,
    homeIp: optionalIp(body.homeIp ?? current.settings.homeIp, 'The home IP'),
    vpsIp: optionalIp(body.vpsIp ?? current.settings.vpsIp, 'The server IP'),
    primaryPort,
    umbrelTunnelIp: tunnelIp(body.umbrelTunnelIp ?? current.settings.umbrelTunnelIp, 'The Umbrel tunnel address'),
    vpsTunnelIp: tunnelIp(body.vpsTunnelIp ?? current.settings.vpsTunnelIp, 'The server tunnel address'),
    tunnelPort: current.settings.tunnelPort,
    importServer,
    resolver,
  };
  if (reach === 'tunnel' && settings.umbrelTunnelIp && settings.umbrelTunnelIp === settings.vpsTunnelIp) throw new UserError('This Umbrel and the server need different tunnel addresses.');
  if (reach === 'router' && settings.homeIp && settings.homeIp === settings.vpsIp) throw new UserError('ns1 and ns2 need different addresses: that is the point of ns2.');
  const next = {...current, settings};
  if (settings.vpsIp) state.ensureTsig(next);
  // A new address or mode changes every zone (NS, ns1/ns2 A records)
  await apply(next);
  state.save(next);
  return settings;
}));

route('POST', /^\/api\/zones$/, async ({body}) => state.withLock(async () => {
  const current = state.load();
  const name = records.normalizeZone(body.name);
  if (current.zones.some(z => z.name === name)) throw new UserError(`${name} is already in Arrel.`);
  if (records.isTunnel(current.settings)) {
    if (!current.settings.vpsIp) throw new UserError('Enter the server public IP in Connection first: with a tunnel, ns2 is the only public nameserver of the zone.');
  } else if (!current.settings.homeIp) {
    throw new UserError('Enter your home IP in Connection first: the address of ns1 goes into the zone.');
  }
  const zone = {name, created: new Date().toISOString(), records: []};
  const next = {...current, zones: [...current.zones, zone]};
  await apply(next, {changedZones: [name]});
  state.save(next);
  // Knot makes the key when it loads the zone: wait a moment for it
  for (let i = 0; i < 20 && !(await knot.keyRecords(name)).ds.length; i++) await new Promise(r => setTimeout(r, 250));
  return zoneView(next, zone);
}));

route('GET', /^\/api\/zones\/([^/]+)$/, async ({params}) => {
  const current = state.load();
  return zoneView(current, findZone(current, params[0]));
});

route('DELETE', /^\/api\/zones\/([^/]+)$/, async ({params}) => state.withLock(async () => {
  const current = state.load();
  findZone(current, params[0]);
  const next = {...current, zones: current.zones.filter(z => z.name !== params[0])};
  await apply(next);
  state.save(next);
  // The key stays in Knot's KASP database, so adding the name again keeps its DS.
  // The zone file is kept too, renamed, in case it's wanted back.
  const file = path.join(state.ZONES_DIR, `${params[0]}.zone`);
  if (fs.existsSync(file)) fs.renameSync(file, `${file}.removed-${Date.now()}`);
  return {ok: true};
}));

// Records: changes go through Knot (checked first), then into state.json
async function changeRecords(zoneName, change) {
  return state.withLock(async () => {
    const current = state.load();
    const zone = findZone(current, zoneName);
    const result = change(zone);
    await apply(current, {changedZones: [zone.name]});
    state.save(current);
    return result;
  });
}

route('POST', /^\/api\/zones\/([^/]+)\/records$/, async ({params, body}) => changeRecords(params[0], zone => {
  const record = records.normalizeRecord({...body, id: crypto.randomUUID()}, zone.name, zone.records);
  zone.records.push(record);
  return record;
}));

route('PUT', /^\/api\/zones\/([^/]+)\/records\/([^/]+)$/, async ({params, body}) => changeRecords(params[0], zone => {
  const index = zone.records.findIndex(r => r.id === params[1]);
  if (index < 0) throw new UserError('That record is gone: reload the page.');
  const record = records.normalizeRecord({...body, id: params[1]}, zone.name, zone.records);
  zone.records[index] = record;
  return record;
}));

route('DELETE', /^\/api\/zones\/([^/]+)\/records\/([^/]+)$/, async ({params}) => changeRecords(params[0], zone => {
  const before = zone.records.length;
  zone.records = zone.records.filter(r => r.id !== params[1]);
  if (zone.records.length === before) throw new UserError('That record is gone: reload the page.');
  return {ok: true};
}));

// Import, step 1: what the old DNS host has (nothing changes yet)
route('POST', /^\/api\/zones\/([^/]+)\/import$/, async ({params, body}) => {
  const current = state.load();
  const zone = findZone(current, params[0]);
  const server = String(body.server || current.settings.importServer).trim();
  dig.parseServer(server);
  const extra = String(body.names || '').split(/[\s,]+/).filter(Boolean);
  const found = await importer.fetchRecords(server, zone.name, extra).catch(e => {
    throw new UserError(e.message);
  });
  // Mark what Arrel already has
  found.records = found.records.map(r => ({...r, exists: zone.records.some(o => o.name === r.name && o.type === r.type && o.value === r.value)}));
  return {server, ...found};
});

// Import, step 2: add the chosen records
route('POST', /^\/api\/zones\/([^/]+)\/import\/apply$/, async ({params, body}) => changeRecords(params[0], zone => {
  const added = [];
  const failed = [];
  for (const input of Array.isArray(body.records) ? body.records : []) {
    try {
      const record = records.normalizeRecord({...input, id: crypto.randomUUID()}, zone.name, zone.records);
      zone.records.push(record);
      added.push(record);
    } catch (e) {
      failed.push({...input, reason: e.message});
    }
  }
  return {added, failed};
}));

route('POST', /^\/api\/zones\/([^/]+)\/compare$/, async ({params, body}) => {
  const current = state.load();
  const zone = findZone(current, params[0]);
  const server = String(body.server || current.settings.importServer).trim();
  dig.parseServer(server);
  return {server, results: await importer.compare(zone.name, zone.records, server, NS1_LOCAL)};
});

route('POST', /^\/api\/zones\/([^/]+)\/checks$/, async ({params}) => {
  const current = state.load();
  const zone = findZone(current, params[0]);
  const [status, keys] = await Promise.all([knot.zoneStatus(zone.name), knot.keyRecords(zone.name)]);
  const {checks: results, chainDs} = await checks.run({
    zone: zone.name, settings: current.settings, serial: status.serial, resign: status.resign,
    knotDetail: status.detail, ourDs: keys.ds, ns1Local: NS1_LOCAL,
  });
  // Remember what the chain holds (for the two-step move) and the outcome
  await state.withLock(async () => {
    const latest = state.load();
    const z = latest.zones.find(x => x.name === zone.name);
    if (!z) return;
    if (chainDs) z.chainDs = chainDs;
    z.lastCheck = {at: new Date().toISOString(), worst: worst(results)};
    state.save(latest);
  });
  // Tell Knot the DS is on chain (it logs "KSK submission, waiting for
  // confirmation" until then; it matters only for a future key rollover)
  if (chainDs && chainDs.some(d => keys.ds.some(own => sameDs(own, d)))) {
    await knot.knotc('zone-ksk-submitted', `${zone.name}.`);
  }
  return {checks: results};
});

const worst = list => (list.some(c => c.status === 'fail') ? 'fail' : list.some(c => c.status === 'warn') ? 'warn' : 'ok');

// The signed zone as Knot serves it
route('GET', /^\/api\/zones\/([^/]+)\/signed$/, async ({params, res}) => {
  const current = state.load();
  const zone = findZone(current, params[0]);
  const result = await knot.knotc('zone-read', `${zone.name}.`);
  if (!result.ok) throw new Error((result.stdout + result.stderr).trim());
  const text = result.stdout.split('\n').map(l => l.replace(/^\[[^\]]+\] /, '')).join('\n');
  sendDownload(res, `${zone.name}-signed.zone`, 'text/plain; charset=utf-8', text);
});

// The private key backup
route('GET', /^\/api\/zones\/([^/]+)\/key-backup$/, async ({params, res}) => {
  const current = state.load();
  const zone = findZone(current, params[0]);
  const {keys, ds} = await knot.keyRecords(zone.name);
  if (!keys.length) throw new UserError('Knot has not made this zone\'s key yet.');
  const parts = [
    `# Arrel DNSSEC key backup for ${zone.name}, ${new Date().toISOString()}`,
    '# PRIVATE: whoever has this file can sign records for your name. Keep it offline.',
    `# DS on chain: ${ds.map(d => `${d.keyTag} ${d.algorithm} ${d.digestType} ${d.digest}`).join(' | ')}`,
    '# Restore into Arrel before adding the name again (see the README), or into any Knot DNS:',
    `#   keymgr -c /data/knot/knot.conf ${zone.name}. import-pem <this file> ksk=yes zsk=yes`,
    '',
  ];
  for (const key of keys) {
    parts.push(`# key ${key.id}, tag ${key.tag}, ${key.role}, ${key.algorithm}`);
    parts.push(knot.keyPem(key.id).trim(), '');
  }
  sendDownload(res, `${zone.name}-dnssec-key.pem`, 'application/x-pem-file', parts.join('\n'));
});

route('GET', /^\/api\/ns2$/, async () => {
  const current = state.load();
  const built = kit.build(current);
  const {primary, tunnel} = records.links(current.settings);
  return {...built, image: knot.SECONDARY_IMAGE, tunnel, primary, vpsIp: current.settings.vpsIp, vpsTunnelIp: current.settings.vpsTunnelIp};
});

route('GET', /^\/api\/ns2\/download\/(compose|conf|readme)$/, async ({params, res}) => {
  const built = kit.build(state.load());
  if (!built.ready) throw new UserError(`Fill in ${built.missing.join(', ')} first.`);
  const [file, type] = {compose: ['docker-compose.yml', 'text/yaml'], conf: ['knot.conf', 'text/plain'], readme: ['README.md', 'text/markdown']}[params[0]];
  sendDownload(res, file, `${type}; charset=utf-8`, built.files[file]);
});

route('GET', /^\/api\/log$/, async () => ({lines: knot.log()}));

// ---------- server ----------

const server = http.createServer(async (req, res) => {
  if (!(await source.isTrustedSource(req.socket.remoteAddress))) return sendJson(res, 403, {error: 'Forbidden'});

  const url = new URL(req.url, 'http://localhost');
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch (e) {
    return sendJson(res, 400, {error: 'Bad URL'});
  }

  if (!pathname.startsWith('/api/')) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, {error: 'Method not allowed'});
    return serveStatic(res, pathname);
  }

  // Changes need a header a cross-site form or image can't send, so another
  // website open in the same browser can't act on Arrel through the Umbrel login.
  if (req.method !== 'GET' && req.headers['x-arrel'] !== '1') return sendJson(res, 403, {error: 'Missing X-Arrel header'});

  for (const {method, pattern, handler} of routes) {
    const match = method === req.method && pattern.exec(pathname);
    if (!match) continue;
    try {
      const body = method === 'GET' || method === 'DELETE' ? {} : await readJson(req);
      const result = await handler({req, res, url, params: match.slice(1), body});
      if (!res.headersSent) sendJson(res, 200, result);
    } catch (e) {
      if (e instanceof UserError) return sendJson(res, 400, {error: e.message});
      console.error(`[Arrel] ${req.method} ${pathname}:`, e);
      return sendJson(res, 500, {error: e.message});
    }
    return;
  }
  sendJson(res, 404, {error: 'Not found'});
});

async function main() {
  fs.mkdirSync(state.ZONES_DIR, {recursive: true});
  fs.mkdirSync(state.KASP_DIR, {recursive: true});
  // Always rewrite knot.conf and the zone files on start, so a new Arrel version's config takes effect
  const current = state.load();
  for (const zone of current.zones) {
    state.writeAtomic(path.join(state.ZONES_DIR, `${zone.name}.zone`), zoneText(current, zone), 0o644);
  }
  await knot.applyConfig(knot.primaryConfig(current));
  if (START_KNOT) {
    knot.start();
    if (!(await knot.waitReady())) console.error('[Arrel] knotd did not come up; see the log page.');
  }
  server.listen(PORT, () => {
    console.log(`[Arrel] Listening on port ${PORT}. Data folder: ${state.DATA_DIR}`);
    console.log(`[Arrel] ${source.describe()}`);
  });
}

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    knot.stop();
    server.close();
    setTimeout(() => process.exit(0), 1500).unref();
  });
}

if (require.main === module) main().catch(e => {
  console.error('[Arrel] Could not start:', e);
  process.exit(1);
});

module.exports = {server, main, apply};
