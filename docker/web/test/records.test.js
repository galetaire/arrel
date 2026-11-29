'use strict';

const test = require('node:test');
const assert = require('node:assert');
const records = require('../lib/records');
const {UserError} = require('../lib/errors');

const Z = 'galetaire';
const norm = (r, others) => records.normalizeRecord(r, Z, others);

test('zone names are one Handshake label', () => {
  assert.strictEqual(records.normalizeZone(' Galetaire. '), 'galetaire');
  assert.strictEqual(records.normalizeZone('xn--ls8h'), 'xn--ls8h');
  assert.strictEqual(records.normalizeZone('💩'), 'xn--ls8h');
  for (const bad of ['', 'a.b', '-x', 'x-', 'a b', 'a_b']) assert.throws(() => records.normalizeZone(bad), UserError, bad);
});

test('owners: @, relative names, FQDNs, underscores, wildcards', () => {
  assert.strictEqual(records.normalizeOwner('', Z), '@');
  assert.strictEqual(records.normalizeOwner('@', Z), '@');
  assert.strictEqual(records.normalizeOwner('galetaire.', Z), '@');
  assert.strictEqual(records.normalizeOwner('WWW.galetaire.', Z), 'www');
  assert.strictEqual(records.normalizeOwner('_443._tcp', Z), '_443._tcp');
  assert.strictEqual(records.normalizeOwner('abc123._auth', Z), 'abc123._auth');
  assert.strictEqual(records.normalizeOwner('*', Z), '*');
  assert.strictEqual(records.normalizeOwner('*.blog', Z), '*.blog');
  for (const bad of ['a..b', 'www.*', 'a b', '-a', `${'a'.repeat(64)}`]) assert.throws(() => records.normalizeOwner(bad, Z), UserError, bad);
});

test('ns1 and ns2 belong to Arrel', () => {
  assert.throws(() => norm({name: 'ns1', type: 'A', value: '1.2.3.4'}), /nameserver/);
  assert.throws(() => norm({name: 'ns2.galetaire.', type: 'TXT', value: 'x'}), /nameserver/);
});

test('values are validated and normalised per type', () => {
  assert.strictEqual(norm({name: '@', type: 'A', value: ' 203.0.113.7 '}).value, '203.0.113.7');
  assert.throws(() => norm({name: '@', type: 'A', value: '256.1.1.1'}), UserError);
  assert.strictEqual(norm({name: '@', type: 'aaaa', value: '2001:DB8::1'}).value, '2001:db8::1');
  assert.throws(() => norm({name: '@', type: 'AAAA', value: '1.2.3.4'}), UserError);
  assert.strictEqual(norm({name: 'www', type: 'CNAME', value: '@'}).value, 'galetaire.');
  assert.strictEqual(norm({name: 'www', type: 'CNAME', value: 'Example.COM'}).value, 'example.com.');
  assert.strictEqual(norm({name: 'blog', type: 'CNAME', value: 'site.other.'}).value, 'site.other.');
  const hash = 'AB'.repeat(32);
  assert.strictEqual(norm({name: '_443._tcp', type: 'TLSA', value: `3 1 1 ${hash}`}).value, `3 1 1 ${hash.toLowerCase()}`);
  assert.strictEqual(norm({name: '_443._tcp', type: 'TLSA', value: `3 1 1 ${hash.slice(0, 32)} ${hash.slice(32)}`}).value, `3 1 1 ${hash.toLowerCase()}`);
  assert.throws(() => norm({name: '_443._tcp', type: 'TLSA', value: '3 1 1 abcd'}), /32-byte/);
  assert.throws(() => norm({name: '_443._tcp', type: 'TLSA', value: '4 1 1 ' + hash}), /usage/);
  assert.strictEqual(norm({name: '@', type: 'MX', value: '10  mail.example.com'}).value, '10 mail.example.com.');
  assert.strictEqual(norm({name: '@', type: 'CAA', value: '0 issue letsencrypt.org'}).value, '0 issue "letsencrypt.org"');
  assert.strictEqual(norm({name: '@', type: 'CAA', value: '0 ISSUE "letsencrypt.org"'}).value, '0 issue "letsencrypt.org"');
  assert.strictEqual(norm({name: '_x._tcp', type: 'SRV', value: '10 5 443 www'}).value, '10 5 443 www.');
  assert.strictEqual(norm({name: '@', type: 'TXT', value: '  spaces kept  '}).value, '  spaces kept  ');
  assert.throws(() => norm({name: '@', type: 'HINFO', value: 'x'}), /supports/);
});

test('TTLs', () => {
  assert.strictEqual(norm({name: '@', type: 'A', value: '1.2.3.4', ttl: ''}).ttl, null);
  assert.strictEqual(norm({name: '@', type: 'A', value: '1.2.3.4', ttl: '300'}).ttl, 300);
  assert.throws(() => norm({name: '@', type: 'A', value: '1.2.3.4', ttl: 10}), /TTL/);
  assert.throws(() => norm({name: '@', type: 'A', value: '1.2.3.4', ttl: 1.5}), /TTL/);
});

test('CNAME rules and duplicates', () => {
  const www = {id: '1', name: 'www', type: 'A', value: '1.2.3.4'};
  assert.throws(() => norm({name: '@', type: 'CNAME', value: 'x.y'}), /can't be a CNAME/);
  assert.throws(() => norm({name: 'www', type: 'CNAME', value: 'x.y'}, [www]), /share its name/);
  assert.throws(() => norm({name: 'www', type: 'TXT', value: 'a'}, [{id: '2', name: 'www', type: 'CNAME', value: 'x.'}]), /is a CNAME/);
  assert.throws(() => norm({name: 'www', type: 'A', value: '1.2.3.4'}, [www]), /already exists/);
  // Editing a record in place is not a duplicate of itself
  assert.strictEqual(norm({id: '1', name: 'www', type: 'CNAME', value: 'x.y'}, [www]).value, 'x.y.');
});

test('TXT values become quoted strings of at most 255 bytes', () => {
  assert.strictEqual(records.txtStrings('hello'), '"hello"');
  assert.strictEqual(records.txtStrings(''), '""');
  assert.strictEqual(records.txtStrings('say "hi" \\o/'), '"say \\"hi\\" \\\\o/"');
  assert.strictEqual(records.txtStrings('€'), '"\\226\\130\\172"');
  const long = 'a'.repeat(600);
  const strings = records.txtStrings(long).split(' ');
  assert.deepStrictEqual(strings.map(s => s.length - 2), [255, 255, 90]);
  // And back again
  assert.strictEqual(records.parseTxtRdata(records.txtStrings(long)), long);
  assert.strictEqual(records.parseTxtRdata(records.txtStrings('say "hi" € \\o/')), 'say "hi" € \\o/');
});

test('parseTxtRdata reads kdig output', () => {
  assert.strictEqual(records.parseTxtRdata('"v=spf1 -all"'), 'v=spf1 -all');
  assert.strictEqual(records.parseTxtRdata('"abc" "def"'), 'abcdef');
  assert.strictEqual(records.parseTxtRdata('"a\\"b" "\\195\\169"'), 'a"bé');
  assert.strictEqual(records.parseTxtRdata('unquoted'), 'unquoted');
});

test('fromRdata turns kdig answers into Arrel values', () => {
  assert.strictEqual(records.fromRdata('TLSA', '3 1 1 ABCD EF01'), '3 1 1 abcdef01');
  assert.strictEqual(records.fromRdata('MX', '10 mail.example.com.'), '10 mail.example.com.');
  assert.strictEqual(records.fromRdata('TXT', '"x" "y"'), 'xy');
});

test('zone file: SOA, NS and glue from settings, then the records', () => {
  const settings = {homeIp: '203.0.113.7', vpsIp: '198.51.100.20'};
  const text = records.zoneFile(Z, settings, [
    {name: 'www', type: 'CNAME', value: 'galetaire.', ttl: null},
    {name: '@', type: 'TXT', value: 'a"b', ttl: 300},
    {name: '@', type: 'A', value: '203.0.113.7', ttl: null},
  ]);
  const lines = text.trim().split('\n');
  assert.ok(lines.includes('$ORIGIN galetaire.'));
  assert.ok(lines.includes('@ SOA ns1 hostmaster 1 3600 600 1209600 300'));
  assert.ok(lines.includes('@ NS ns1'));
  assert.ok(lines.includes('@ NS ns2'));
  assert.ok(lines.includes('ns1 A 203.0.113.7'));
  assert.ok(lines.includes('ns2 A 198.51.100.20'));
  assert.ok(lines.includes('@ 300 TXT "a\\"b"'));
  // Apex records first
  assert.ok(lines.indexOf('@ A 203.0.113.7') < lines.indexOf('www CNAME galetaire.'));
  // No ns2 until its address is set
  const solo = records.zoneFile(Z, {homeIp: '203.0.113.7', vpsIp: ''}, []);
  assert.ok(!solo.includes('ns2'));
});
