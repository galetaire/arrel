'use strict';

// Knot configuration, DS computation, kdig parsing, on-chain values and the ns2 kit.
// When Knot's tools are installed (the image, or test/run-in-docker.sh), the
// generated configurations are also checked by knotc conf-check.
const test = require('node:test');
const assert = require('node:assert');
const {execFileSync} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const chain = require('../lib/chain');
const dig = require('../lib/dig');
const dnssec = require('../lib/dnssec');
const importer = require('../lib/importer');
const kit = require('../lib/kit');
const knot = require('../lib/knot');

const TSIG = {name: 'arrel-ns2', algorithm: 'hmac-sha256', secret: Buffer.alloc(32, 7).toString('base64')};
const STATE = {
  settings: {homeIp: '203.0.113.7', vpsIp: '198.51.100.20', primaryPort: 53, importServer: 'a.ns.yeil.org', resolver: 'host.docker.internal:5300'},
  zones: [{name: 'galetaire', records: []}, {name: 'xn--ls8h', records: []}],
  tsig: TSIG,
};

let haveKnot = true;
try {
  execFileSync('knotc', ['--version'], {stdio: 'ignore'});
} catch (e) {
  haveKnot = false;
}

function confCheck(text) {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'arrel-conf-')), 'knot.conf');
  fs.writeFileSync(file, text);
  return execFileSync('knotc', ['-c', file, 'conf-check'], {encoding: 'utf8'});
}

test('primary config: signing policy, ns2 transfer and NOTIFY, every zone', () => {
  const conf = knot.primaryConfig(STATE, {dataDir: '/data', runDir: '/tmp/k', port: 5354});
  assert.match(conf, /listen: \[ 0\.0\.0\.0@5354, ::@5354 \]/);
  assert.match(conf, /algorithm: ecdsap256sha256/);
  assert.match(conf, /single-type-signing: on/);
  assert.match(conf, /ksk-lifetime: 0/);
  assert.match(conf, /nsec3: off/);
  assert.match(conf, /rrsig-lifetime: 14d/);
  assert.match(conf, /zonefile-load: difference-no-serial/);
  assert.match(conf, /address: 198\.51\.100\.20@53/);
  assert.match(conf, /action: transfer/);
  assert.match(conf, /notify: ns2/);
  assert.match(conf, new RegExp(`secret: ${TSIG.secret.replace(/[+/]/g, '\\$&')}`));
  assert.match(conf, /- domain: galetaire\.\n {2}- domain: xn--ls8h\./);
  assert.match(conf, /global-module: mod-rrl\/default/);
  // No recursion is configurable in Knot at all; make sure nothing pretends otherwise
  assert.doesNotMatch(conf, /recurs/);
});

test('primary config without ns2: no transfers allowed at all', () => {
  const conf = knot.primaryConfig({...STATE, settings: {...STATE.settings, vpsIp: ''}}, {dataDir: '/data', runDir: '/tmp/k'});
  assert.doesNotMatch(conf, /acl:|remote:|notify:|key:/);
});

test('secondary config: ns1 as master over TSIG, NOTIFY accepted only from it', () => {
  const conf = knot.secondaryConfig(STATE);
  assert.match(conf, /address: 203\.0\.113\.7@53\n {4}key: arrel-ns2/);
  assert.match(conf, /action: notify/);
  assert.match(conf, /master: ns1/);
  assert.match(conf, /zonefile-load: none/);
  assert.match(conf, /dnssec-validation: on/);
  assert.doesNotMatch(conf, /dnssec-signing|policy:|kasp/);
  assert.match(conf, /- domain: galetaire\./);
  assert.match(knot.secondaryCompose(), new RegExp(`image: ${knot.SECONDARY_IMAGE.replace(/[.:]/g, '\\$&')}`));
  assert.match(knot.secondaryCompose(), /network_mode: host/);
});

test('Knot accepts both configurations', {skip: !haveKnot && 'Knot is not installed here'}, () => {
  confCheck(knot.primaryConfig(STATE, {dataDir: os.tmpdir(), runDir: os.tmpdir()}));
  confCheck(knot.primaryConfig({...STATE, zones: [], settings: {...STATE.settings, vpsIp: ''}}, {dataDir: os.tmpdir(), runDir: os.tmpdir()}));
  confCheck(knot.secondaryConfig(STATE));
});

test('DS from DNSKEY matches keymgr', () => {
  // keymgr galetaire. dnskey / ds, from a Knot 3.5.10 run
  const key = dnssec.parseDnskey('257 3 13 G8+AXyprwaeLx07ydJHvlRwm1hVhDjeg16YUSVkv7QhvtyV3SU7fg3dPStSkrGhmMh+6Ka3Ds7pdePf6q8j3UQ==');
  const ds = dnssec.dsFromDnskey('galetaire.', key);
  assert.deepStrictEqual(ds, dnssec.parseDs('23504 13 2 438657595263779bea1d825ec456df97fe876505fdbd2352d8f58a2fbe32f9e7'));
  assert.ok(dnssec.sameDs(ds, dnssec.dsFromDnskey('GALETAIRE', key)));
  assert.strictEqual(dnssec.dsText(ds), '23504 13 2 438657595263779bea1d825ec456df97fe876505fdbd2352d8f58a2fbe32f9e7');
});

test('kdig output parsing', () => {
  const out = [
    ';; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 434',
    ';; Flags: qr aa; QUERY: 1; ANSWER: 2; AUTHORITY: 0; ADDITIONAL: 1',
    'galetaire.          \t3600\tIN\tTXT\t"hello" "world"',
    'galetaire.          \t3600\tIN\tRRSIG\tTXT 13 1 3600 20261213082005 20261129065005 25789 galetaire. Y5qr==',
  ].join('\n');
  const r = dig.parseOutput(out);
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.status, 'NOERROR');
  assert.deepStrictEqual(r.flags, ['qr', 'aa']);
  assert.deepStrictEqual(r.answers[0], {name: 'galetaire.', ttl: 3600, type: 'TXT', data: '"hello" "world"'});
  assert.strictEqual(r.answers[1].type, 'RRSIG');
  const fail = dig.parseOutput(';; WARNING: response timeout for 127.0.0.1@5399(UDP)\n;; ERROR: failed to query server 127.0.0.1@5399(UDP)\n');
  assert.strictEqual(fail.ok, false);
  assert.match(fail.error, /timeout/);
  assert.strictEqual(dig.soaSerial('ns1.x. hostmaster.x. 1795940128 3600 600 1209600 300'), 1795940128);
  assert.deepStrictEqual(dig.parseServer('a.ns.yeil.org'), {host: 'a.ns.yeil.org', port: 53});
  assert.deepStrictEqual(dig.parseServer('host.docker.internal:5300'), {host: 'host.docker.internal', port: 5300});
  assert.deepStrictEqual(dig.parseServer('[2001:db8::1]:5353'), {host: '2001:db8::1', port: 5353});
  assert.deepStrictEqual(dig.parseServer('2001:db8::1'), {host: '2001:db8::1', port: 53});
  assert.throws(() => dig.parseServer('a b'));
});

test('import keeps supported records and explains the rest', () => {
  const answers = [
    {name: 'galetaire.', ttl: 3600, type: 'SOA', data: 'a.ns.yeil.org. x. 1 2 3 4 5'},
    {name: 'galetaire.', ttl: 3600, type: 'NS', data: 'a.ns.yeil.org.'},
    {name: 'galetaire.', ttl: 3600, type: 'A', data: '203.0.113.7'},
    {name: 'galetaire.', ttl: 3600, type: 'A', data: '203.0.113.7'},
    {name: 'galetaire.', ttl: 300, type: 'TXT', data: '"v=spf1" " -all"'},
    {name: '_443._tcp.galetaire.', ttl: 3600, type: 'TLSA', data: `3 1 1 ${'AB'.repeat(32)}`},
    {name: 'galetaire.', ttl: 3600, type: 'RRSIG', data: 'A 8 1 ...'},
    {name: 'galetaire.', ttl: 3600, type: 'HINFO', data: '"a" "b"'},
    {name: 'ns1.galetaire.', ttl: 3600, type: 'A', data: '1.1.1.1'},
    {name: 'other.', ttl: 3600, type: 'A', data: '1.1.1.1'},
  ];
  const {records: found, skipped} = importer.toRecords(answers, 'galetaire');
  assert.deepStrictEqual(found.map(r => `${r.name} ${r.type} ${r.value} ${r.ttl}`), [
    '@ A 203.0.113.7 null',
    '@ TXT v=spf1 -all 300',
    `_443._tcp TLSA 3 1 1 ${'ab'.repeat(32)} null`,
  ]);
  assert.deepStrictEqual(skipped.map(s => `${s.name} ${s.type}`), ['@ HINFO', 'ns1 A']);
});

test('on-chain plan: GLUE4 for ns1/ns2 and the DS; the old DS kept in the first update', () => {
  const ours = [{keyTag: 23504, algorithm: 13, digestType: 2, digest: 'aa'.repeat(32)}];
  const yeil = {keyTag: 111, algorithm: 8, digestType: 2, digest: 'bb'.repeat(32)};
  const plan = chain.plan('galetaire', STATE.settings, ours, [ours[0], yeil]);
  assert.deepStrictEqual(plan.final.map(r => `${r.type} ${r.value}`), [
    'GLUE4 ns1.galetaire. 203.0.113.7',
    'GLUE4 ns2.galetaire. 198.51.100.20',
    `DS 23504 13 2 ${'aa'.repeat(32)}`,
  ]);
  assert.deepStrictEqual(plan.first.map(r => `${r.type} ${r.keyTag || r.ns}${r.keep ? ' keep' : ''}`), [
    'GLUE4 ns1.galetaire.', 'GLUE4 ns2.galetaire.', 'DS 23504', 'DS 111 keep',
  ]);
  const json = JSON.parse(plan.finalJson);
  assert.deepStrictEqual(json.records[0], {type: 'GLUE4', ns: 'ns1.galetaire.', address: '203.0.113.7'});
  assert.deepStrictEqual(json.records[2], {type: 'DS', keyTag: 23504, algorithm: 13, digestType: 2, digest: 'aa'.repeat(32)});
  assert.ok(!JSON.parse(plan.firstJson).records.some(r => 'keep' in r));
  // Only our DS on chain: one update, nothing to keep
  assert.strictEqual(chain.plan('galetaire', STATE.settings, ours, ours).first, null);
  assert.deepStrictEqual(chain.plan('galetaire', {homeIp: '', vpsIp: ''}, [], []).missing.length, 3);
});

test('ns2 kit needs both addresses and a zone', () => {
  assert.deepStrictEqual(kit.build({...STATE, zones: []}).missing, ['a zone']);
  const built = kit.build(STATE);
  assert.strictEqual(built.ready, true);
  assert.deepStrictEqual(Object.keys(built.files), ['docker-compose.yml', 'knot.conf', 'README.md']);
  assert.match(built.files['README.md'], /DNSStubListener=no/);
});

// Tailscale tunnel: no router forward, ns1 is a hidden primary
const TUNNEL = {
  ...STATE,
  settings: {...STATE.settings, reach: 'tunnel', homeIp: '', umbrelTunnelIp: '100.64.1.10', vpsTunnelIp: '100.64.1.20', tunnelPort: 5354},
};

test('tunnel: transfers and NOTIFY over the tunnel addresses, both ways', () => {
  const primary = knot.primaryConfig(TUNNEL, {dataDir: '/data', runDir: '/tmp/k', gateway: null});
  assert.match(primary, /- id: ns2\n {4}address: 100\.64\.1\.20@53/);
  assert.match(primary, /- id: ns2-transfer\n {4}address: 100\.64\.1\.20\n/);
  // On an Umbrel, tailscaled's SNAT makes ns2's transfers arrive from the container's gateway
  const umbrel = knot.primaryConfig(TUNNEL, {dataDir: '/data', runDir: '/tmp/k', gateway: '10.21.0.1'});
  assert.match(umbrel, /- id: ns2-transfer\n {4}address: \[ 100\.64\.1\.20, 10\.21\.0\.1 \]\n {4}key: arrel-ns2/);
  // With a router forward the source address is kept: ns2's public IP only
  assert.match(knot.primaryConfig(STATE, {dataDir: '/data', runDir: '/tmp/k', gateway: '10.21.0.1'}), /- id: ns2-transfer\n {4}address: 198\.51\.100\.20\n/);
  assert.doesNotMatch(primary, /198\.51\.100\.20/);
  const secondary = knot.secondaryConfig(TUNNEL);
  assert.match(secondary, /- id: ns1\n {4}address: 100\.64\.1\.10@5354/);
  assert.match(secondary, /- id: ns1-notify\n {4}address: 100\.64\.1\.10\n/);
  assert.match(secondary, /hidden primary/);
  assert.doesNotMatch(secondary, /203\.0\.113\.7/);
});

test('Knot accepts the tunnel configurations', {skip: !haveKnot && 'Knot is not installed here'}, () => {
  confCheck(knot.primaryConfig(TUNNEL, {dataDir: os.tmpdir(), runDir: os.tmpdir(), gateway: '10.21.0.1'}));
  confCheck(knot.secondaryConfig(TUNNEL));
});

test('tunnel: only ns2 in the zone and on chain', () => {
  const records = require('../lib/records');
  const text = records.zoneFile('galetaire', TUNNEL.settings, []);
  assert.match(text, /^@ SOA ns2 hostmaster 1 600 600 1209600 300$/m);
  assert.match(text, /^@ NS ns2$/m);
  assert.match(text, /^ns2 A 198\.51\.100\.20$/m);
  assert.doesNotMatch(text, /ns1/);
  const ours = [{keyTag: 1, algorithm: 13, digestType: 2, digest: 'cc'.repeat(32)}];
  const plan = chain.plan('galetaire', TUNNEL.settings, ours, []);
  assert.deepStrictEqual(plan.final.map(r => `${r.type} ${r.value}`), ['GLUE4 ns2.galetaire. 198.51.100.20', `DS 1 13 2 ${'cc'.repeat(32)}`]);
  assert.deepStrictEqual(plan.missing, []);
});

test('tunnel: the kit needs both Tailscale addresses and lists the access rules', () => {
  const gaps = kit.build({...TUNNEL, settings: {...TUNNEL.settings, umbrelTunnelIp: '', vpsTunnelIp: ''}}).missing;
  assert.deepStrictEqual(gaps, ['this Umbrel\'s Tailscale address', 'the server\'s Tailscale address']);
  const built = kit.build(TUNNEL);
  assert.strictEqual(built.ready, true);
  assert.match(built.files['README.md'], /"100\.64\.1\.10:5354"/);
  assert.match(built.files['README.md'], /"100\.64\.1\.20:53"/);
});
