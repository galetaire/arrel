'use strict';

// The API with a real knotd (skipped where Knot isn't installed: run
// test/run-in-docker.sh, or the tests inside the image).
const test = require('node:test');
const assert = require('node:assert');
const {spawn, execFileSync} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dig = require('../lib/dig');
const dnssec = require('../lib/dnssec');

let haveKnot = true;
try {
  execFileSync('knotd', ['--version'], {stdio: 'ignore'});
} catch (e) {
  haveKnot = false;
}

const WEB_PORT = 13000 + Math.floor(Math.random() * 1000);
const DNS_PORT = 15000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${WEB_PORT}`;
const APP_PORT = 14000 + Math.floor(Math.random() * 1000);

// As a paired app (Clau) calls Arrel
async function appCall(code, method, url, body) {
  const res = await fetch(`http://127.0.0.1:${APP_PORT}${url}`, {
    method,
    headers: {...(code ? {Authorization: `Bearer ${code}`} : {}), ...(body ? {'Content-Type': 'application/json'} : {})},
    body: body ? JSON.stringify(body) : undefined,
  });
  return {status: res.status, json: await res.json()};
}

async function waitFor(fn) {
  let last;
  for (let i = 0; i < 40; i++) {
    last = await fn();
    if (last) return last;
    await new Promise(r => setTimeout(r, 150));
  }
  return last;
}
const NS1 = {host: '127.0.0.1', port: DNS_PORT};

async function call(method, url, body, headers = {'X-Arrel': '1'}) {
  const res = await fetch(BASE + url, {
    method,
    headers: {...headers, ...(body ? {'Content-Type': 'application/json'} : {})},
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    // a download
  }
  return {status: res.status, json, text, headers: res.headers};
}

test('API with Knot', {skip: !haveKnot && 'Knot is not installed here'}, async t => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arrel-data-'));
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      ...process.env, PORT: String(WEB_PORT), ARREL_DATA: dataDir, ARREL_KNOT_PORT: String(DNS_PORT),
      ARREL_KNOT_RUNDIR: path.join(dataDir, 'run'), ARREL_RESOLVER: '127.0.0.1:9', ARREL_APP_PORT: String(APP_PORT),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  server.stdout.on('data', d => (output += d));
  server.stderr.on('data', d => (output += d));
  t.after(() => server.kill('SIGTERM'));
  for (let i = 0; i < 100; i++) {
    if (output.includes('Listening on port')) break;
    await new Promise(r => setTimeout(r, 100));
  }
  assert.match(output, /Listening on port/, output);

  await t.test('changes need the X-Arrel header', async () => {
    assert.strictEqual((await call('PUT', '/api/settings', {homeIp: '203.0.113.7'}, {})).status, 403);
  });

  await t.test('a zone needs the home IP first', async () => {
    const res = await call('POST', '/api/zones', {name: 'galetaire'});
    assert.strictEqual(res.status, 400);
    assert.match(res.json.error, /home IP/);
  });

  await t.test('settings refuse private addresses', async () => {
    const res = await call('PUT', '/api/settings', {homeIp: '192.168.1.27'});
    assert.strictEqual(res.status, 400);
    assert.match(res.json.error, /public address/);
  });

  let ds;
  await t.test('creating a zone makes its key and serves it signed', async () => {
    assert.strictEqual((await call('PUT', '/api/settings', {homeIp: '203.0.113.7'})).status, 200);
    const res = await call('POST', '/api/zones', {name: 'Galetaire'});
    assert.strictEqual(res.status, 200, res.text);
    assert.strictEqual(res.json.name, 'galetaire');
    assert.strictEqual(res.json.ds.length, 1);
    ds = res.json.ds[0];
    assert.strictEqual(ds.algorithm, 13);
    assert.strictEqual(ds.digestType, 2);
    assert.strictEqual(res.json.chain.final[0].value, 'ns1.galetaire. 203.0.113.7');

    const soa = await dig.query(NS1, 'galetaire.', 'SOA', {dnssec: true});
    assert.strictEqual(soa.status, 'NOERROR');
    assert.ok(soa.flags.includes('aa'));
    assert.ok(soa.answers.some(a => a.type === 'RRSIG'));
    const keys = await dig.query(NS1, 'galetaire.', 'DNSKEY');
    const served = keys.answers.filter(a => a.type === 'DNSKEY').map(a => dnssec.dsFromDnskey('galetaire', dnssec.parseDnskey(a.data)));
    assert.ok(served.some(d => dnssec.sameDs(d, ds)), 'the served DNSKEY matches the DS');
    const ns1 = await dig.query(NS1, 'ns1.galetaire.', 'A');
    assert.strictEqual(ns1.answers[0].data, '203.0.113.7');
  });

  await t.test('records are validated, signed and served', async () => {
    const bad = await call('POST', '/api/zones/galetaire/records', {name: 'www', type: 'A', value: 'nope'});
    assert.strictEqual(bad.status, 400);
    const long = 'x'.repeat(300);
    for (const record of [
      {name: '@', type: 'A', value: '203.0.113.7'},
      {name: 'www', type: 'CNAME', value: '@'},
      {name: '_auth', type: 'TXT', value: long},
      {name: '_443._tcp', type: 'TLSA', value: `3 1 1 ${'ab'.repeat(32)}`},
    ]) {
      const res = await call('POST', '/api/zones/galetaire/records', record);
      assert.strictEqual(res.status, 200, res.text);
    }
    // Knot re-signs asynchronously after the reload: wait for the record
    let txt;
    for (let i = 0; i < 40; i++) {
      txt = await dig.query(NS1, '_auth.galetaire.', 'TXT', {dnssec: true});
      if (txt.answers.length) break;
      await new Promise(r => setTimeout(r, 150));
    }
    const value = txt.answers.find(a => a.type === 'TXT');
    assert.ok(value, 'TXT served');
    assert.strictEqual(value.data, `"${'x'.repeat(255)}" "${'x'.repeat(45)}"`);
    assert.ok(txt.answers.some(a => a.type === 'RRSIG'), 'TXT signed');
    const cname = await dig.query(NS1, 'www.galetaire.', 'CNAME');
    assert.strictEqual(cname.answers[0].data, 'galetaire.');
  });

  await t.test('editing and removing a record', async () => {
    const zone = (await call('GET', '/api/zones/galetaire')).json;
    const a = zone.records.find(r => r.type === 'A');
    assert.strictEqual((await call('PUT', `/api/zones/galetaire/records/${a.id}`, {name: '@', type: 'A', value: '203.0.113.8', ttl: 300})).status, 200);
    let answer;
    for (let i = 0; i < 40; i++) {
      answer = await dig.query(NS1, 'galetaire.', 'A');
      if (answer.answers[0] && answer.answers[0].data === '203.0.113.8') break;
      await new Promise(r => setTimeout(r, 150));
    }
    assert.deepStrictEqual([answer.answers[0].data, answer.answers[0].ttl], ['203.0.113.8', 300]);
    assert.strictEqual((await call('DELETE', `/api/zones/galetaire/records/${a.id}`)).status, 200);
    assert.strictEqual((await call('GET', '/api/zones/galetaire')).json.records.length, 3);
  });

  await t.test('the key backup holds the private key', async () => {
    const res = await call('GET', '/api/zones/galetaire/key-backup');
    assert.strictEqual(res.status, 200);
    assert.match(res.headers.get('content-disposition'), /galetaire-dnssec-key\.pem/);
    assert.match(res.text, /-----BEGIN PRIVATE KEY-----/);
    assert.match(res.text, new RegExp(`DS on chain: ${ds.keyTag} 13 2 ${ds.digest}`));
  });

  await t.test('the signed zone download', async () => {
    const res = await call('GET', '/api/zones/galetaire/signed');
    assert.strictEqual(res.status, 200);
    assert.match(res.text, /RRSIG/);
    assert.match(res.text, /DNSKEY/);
  });

  await t.test('ns2 makes the kit and allows transfers to it only', async () => {
    assert.strictEqual((await call('GET', '/api/ns2')).json.ready, false);
    assert.strictEqual((await call('PUT', '/api/settings', {vpsIp: '198.51.100.20'})).status, 200);
    const kit = (await call('GET', '/api/ns2')).json;
    assert.strictEqual(kit.ready, true);
    assert.match(kit.files['knot.conf'], /address: 203\.0\.113\.7@53/);
    // A transfer from here (not ns2, no TSIG) is refused
    const transfer = await dig.axfr(NS1, 'galetaire');
    assert.strictEqual(transfer.ok, false);
    const ns2 = await dig.query(NS1, 'ns2.galetaire.', 'A');
    assert.strictEqual(ns2.answers[0].data, '198.51.100.20');
    const download = await call('GET', '/api/ns2/download/conf');
    assert.match(download.text, /key: arrel-ns2/);
  });

  await t.test('not an open resolver', async () => {
    const foreign = await dig.query(NS1, 'example.com.', 'A', {recursive: true});
    assert.strictEqual(foreign.status, 'REFUSED');
  });

  await t.test('checks run (no resolver, no ns2 here)', async () => {
    const res = await call('POST', '/api/zones/galetaire/checks');
    assert.strictEqual(res.status, 200, res.text);
    const byId = Object.fromEntries(res.json.checks.map(c => [c.id, c.status]));
    assert.strictEqual(byId.knot, 'ok');
    assert.strictEqual(byId.key, 'ok');
    assert.strictEqual(byId['ns1-soa'], 'ok');
    assert.strictEqual(byId['ns1-key'], 'ok');
    assert.strictEqual(byId['ns1-closed'], 'ok');
    assert.strictEqual(byId['ns2-soa'], 'fail');
    assert.strictEqual(byId.chain, 'skip');
  });

  await t.test('removing and adding a name again keeps its key', async () => {
    assert.strictEqual((await call('DELETE', '/api/zones/galetaire')).status, 200);
    const gone = await dig.query(NS1, 'galetaire.', 'SOA');
    assert.strictEqual(gone.status, 'REFUSED');
    const again = await call('POST', '/api/zones', {name: 'galetaire'});
    assert.strictEqual(again.status, 200, again.text);
    assert.deepStrictEqual(again.json.ds[0], ds);
  });

  await t.test('Clau publishes its records once paired; a passkey waits for approval', async () => {
    assert.strictEqual((await appCall(null, 'GET', '/v1/zones')).status, 401);
    assert.strictEqual((await appCall('arrel1_wrong', 'GET', '/v1/zones')).status, 401);
    // Pairing needs the Umbrel side (X-Arrel, trusted source)
    assert.strictEqual((await call('POST', '/api/apps/clau/pair', null, {})).status, 403);
    const {code} = (await call('POST', '/api/apps/clau/pair')).json;
    assert.match(code, /^arrel1_/);
    assert.doesNotMatch(fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8'), new RegExp(code), 'only a hash is stored');

    const zones = await appCall(code, 'GET', '/v1/zones');
    assert.strictEqual(zones.status, 200);
    assert.deepStrictEqual(zones.json.zones.map(z => z.name), ['galetaire']);

    // _idmanager: live at once, served signed
    const idm = await appCall(code, 'PUT', '/v1/zones/galetaire/records/_idmanager', {value: 'v=0;url=https://id.galetaire'});
    assert.strictEqual(idm.status, 200, JSON.stringify(idm.json));
    assert.strictEqual(idm.json.status, 'live');
    const served = await waitFor(async () => {
      const a = await dig.query(NS1, '_idmanager.galetaire.', 'TXT', {dnssec: true});
      return a.answers.some(x => x.type === 'TXT') && a;
    });
    assert.ok(served.answers.some(x => x.type === 'RRSIG'), '_idmanager is signed');

    // Outside Clau's names: refused
    for (const owner of ['www', '@', 'ns2', '_443._tcp']) {
      const bad = await appCall(code, 'PUT', `/v1/zones/galetaire/records/${owner}`, {value: 'x'});
      assert.strictEqual(bad.status, 400, owner);
    }

    // A passkey: pending, not served, until approved in Arrel
    const owner = '0123456789abcdef._auth';
    const value = `v=0;fingerprint=${'cd'.repeat(32)};keyId=XyZ12345abc=;pubKey=MFkwEwYHKoZIzj0CAQ==`;
    const sent = await appCall(code, 'PUT', `/v1/zones/galetaire/records/${owner}`, {value});
    assert.strictEqual(sent.json.status, 'pending');
    assert.strictEqual((await dig.query(NS1, `${owner}.galetaire.`, 'TXT')).answers.length, 0, 'not served yet');
    const state = (await call('GET', '/api/state')).json;
    assert.strictEqual(state.zones[0].pendingCount, 1);
    assert.deepStrictEqual(state.apps.map(a => [a.id, a.paired]), [['clau', true]]);
    const zone = (await call('GET', '/api/zones/galetaire')).json;
    assert.strictEqual(zone.pending[0].label, 'XyZ12345');
    assert.strictEqual(zone.pending[0].what, 'passkey');
    // Approving needs the Umbrel side too
    assert.strictEqual((await call('POST', `/api/zones/galetaire/pending/${zone.pending[0].id}/approve`, null, {})).status, 403);
    assert.strictEqual((await call('POST', `/api/zones/galetaire/pending/${zone.pending[0].id}/approve`)).status, 200);
    const live = await waitFor(async () => {
      const a = await dig.query(NS1, `${owner}.galetaire.`, 'TXT');
      return a.answers.length && a;
    });
    assert.strictEqual(live.answers[0].data, `"${value}"`);
    assert.deepStrictEqual((await appCall(code, 'GET', '/v1/zones')).json.zones[0].records.map(r => [r.owner, r.status]),
      [['_idmanager', 'live'], [owner, 'live']]);

    // Rejecting
    await appCall(code, 'PUT', `/v1/zones/galetaire/records/${owner}`, {value: value.replace('cd'.repeat(32), 'ef'.repeat(32))});
    const again = (await call('GET', '/api/zones/galetaire')).json.pending[0];
    assert.strictEqual((await call('DELETE', `/api/zones/galetaire/pending/${again.id}`)).status, 200);
    assert.strictEqual((await call('GET', '/api/zones/galetaire')).json.pending.length, 0);

    // Removing a passkey needs no approval
    assert.strictEqual((await appCall(code, 'POST', `/v1/zones/galetaire/records/${owner}/remove`, {value})).status, 200);
    assert.ok(await waitFor(async () => (await dig.query(NS1, `${owner}.galetaire.`, 'TXT')).answers.length === 0));

    // A new code replaces the old one; unpairing stops it
    const {code: second} = (await call('POST', '/api/apps/clau/pair')).json;
    assert.strictEqual((await appCall(code, 'GET', '/v1/zones')).status, 401);
    assert.strictEqual((await appCall(second, 'GET', '/v1/zones')).status, 200);
    await call('DELETE', '/api/apps/clau');
    assert.strictEqual((await appCall(second, 'GET', '/v1/zones')).status, 401);
  });

  await t.test('switching to a Tailscale tunnel makes ns1 a hidden primary', async () => {
    const bad = await call('PUT', '/api/settings', {reach: 'tunnel', umbrelTunnelIp: 'nope'});
    assert.strictEqual(bad.status, 400);
    const res = await call('PUT', '/api/settings', {reach: 'tunnel', umbrelTunnelIp: '100.64.1.10', vpsTunnelIp: '100.64.1.20'});
    assert.strictEqual(res.status, 200, res.text);
    let ns;
    for (let i = 0; i < 40; i++) {
      ns = await dig.query(NS1, 'galetaire.', 'NS');
      if (ns.answers.length === 1) break;
      await new Promise(r => setTimeout(r, 150));
    }
    assert.deepStrictEqual(ns.answers.map(a => a.data), ['ns2.galetaire.']);
    assert.strictEqual((await dig.query(NS1, 'ns1.galetaire.', 'A')).status, 'NXDOMAIN');
    const zone = (await call('GET', '/api/zones/galetaire')).json;
    assert.deepStrictEqual(zone.chain.final.map(r => r.type), ['GLUE4', 'DS']);
    const kit = (await call('GET', '/api/ns2')).json;
    assert.strictEqual(kit.tunnel, true);
    assert.match(kit.files['knot.conf'], /address: 100\.64\.1\.10@\d+/);
    const checks = (await call('POST', '/api/zones/galetaire/checks')).json.checks;
    assert.strictEqual(checks.find(c => c.id === 'ns1-public').status, 'info');
  });
});
