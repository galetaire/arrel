'use strict';

const test = require('node:test');
const assert = require('node:assert');
const apps = require('../lib/apps');
const records = require('../lib/records');

const PASSKEY = `v=0;fingerprint=${'ab'.repeat(32)};keyId=AbCdEfGh123=;pubKey=MFkwEwYHKoZIzj0CAQ==`;
const opts = zone => ({normalize: (input, others) => records.normalizeRecord(input, zone.name, others), newId: () => Math.random().toString(36).slice(2)});
const newZone = () => ({name: 'galetaire', records: [], pending: []});

test('a code works only for its app, and is kept as a hash', () => {
  const code = apps.newToken();
  assert.match(code, /^arrel1_[A-Za-z0-9_-]{43}$/);
  const paired = {clau: {tokenHash: apps.hashToken(code)}};
  assert.strictEqual(apps.appForToken(paired, code), 'clau');
  assert.strictEqual(apps.appForToken(paired, apps.newToken()), null);
  assert.strictEqual(apps.appForToken(paired, ''), null);
  assert.strictEqual(apps.appForToken({stranger: {tokenHash: apps.hashToken(code)}}, code), null);
});

test('Clau may write only its own names', () => {
  for (const owner of ['_idmanager', '_nostr', '0123456789abcdef._auth']) assert.ok(apps.ruleFor('clau', owner));
  for (const owner of ['@', 'www', 'ns1', '_443._tcp', 'x._auth', '0123456789abcdef._auth.www', '_idmanager.www']) {
    assert.throws(() => apps.ruleFor('clau', owner), /may not write/, owner);
  }
});

test('_idmanager goes live at once and replaces the old value', () => {
  const zone = newZone();
  zone.records.push({id: 'old', name: '_idmanager', type: 'TXT', ttl: null, value: 'v=0;url=https://id.yeil'});
  zone.records.push({id: 'www', name: 'www', type: 'A', ttl: null, value: '203.0.113.7'});
  const first = apps.putRecord('clau', zone, '_idmanager', 'v=0;url=https://id.galetaire', opts(zone));
  assert.deepStrictEqual(first, {status: 'live', changed: true});
  const txt = zone.records.filter(r => r.name === '_idmanager');
  assert.strictEqual(txt.length, 1);
  assert.strictEqual(txt[0].value, 'v=0;url=https://id.galetaire');
  assert.strictEqual(txt[0].source, 'clau');
  assert.ok(zone.records.some(r => r.name === 'www'), 'other records stay');
  assert.deepStrictEqual(apps.putRecord('clau', zone, '_idmanager', 'v=0;url=https://id.galetaire', opts(zone)), {status: 'live', changed: false});
});

test('a passkey waits for approval, once, and never goes live by itself', () => {
  const zone = newZone();
  const owner = '0123456789abcdef._auth';
  assert.deepStrictEqual(apps.putRecord('clau', zone, owner, PASSKEY, opts(zone)), {status: 'pending', changed: true});
  assert.deepStrictEqual(apps.putRecord('clau', zone, owner, PASSKEY, opts(zone)), {status: 'pending', changed: false});
  assert.strictEqual(zone.records.length, 0);
  assert.strictEqual(zone.pending.length, 1);
  assert.strictEqual(apps.passkeyLabel(PASSKEY), 'AbCdEfGh');
  assert.deepStrictEqual(apps.appRecords('clau', zone).map(r => r.status), ['pending']);
  assert.throws(() => apps.putRecord('clau', zone, owner, 'v=0;url=https://evil', opts(zone)), /not a passkey/);
});

test('pending suggestions are capped and expire', () => {
  const zone = newZone();
  for (let i = 0; i < apps.MAX_PENDING + 5; i++) {
    apps.putRecord('clau', zone, '0123456789abcdef._auth', PASSKEY.replace('ab'.repeat(32), i.toString(16).padStart(64, '0')), opts(zone));
  }
  assert.strictEqual(zone.pending.length, apps.MAX_PENDING);
  zone.pending[0].at = new Date(Date.now() - apps.PENDING_TTL - 1000).toISOString();
  assert.strictEqual(apps.prunePending(zone).length, apps.MAX_PENDING - 1);
});

test('removing takes away a live or pending record', () => {
  const zone = newZone();
  apps.putRecord('clau', zone, '_nostr', `v=nostr1;pk=${'1'.repeat(64)}`, opts(zone));
  apps.putRecord('clau', zone, '0123456789abcdef._auth', PASSKEY, opts(zone));
  assert.deepStrictEqual(apps.removeRecord('clau', zone, '0123456789abcdef._auth', PASSKEY), {changed: true});
  assert.deepStrictEqual(apps.removeRecord('clau', zone, '_nostr'), {changed: true});
  assert.deepStrictEqual(apps.removeRecord('clau', zone, '_nostr'), {changed: false});
  assert.strictEqual(zone.records.length + zone.pending.length, 0);
  assert.throws(() => apps.removeRecord('clau', zone, 'www'), /may not write/);
});

test('values are checked', () => {
  const zone = newZone();
  assert.throws(() => apps.putRecord('clau', zone, '_nostr', '', opts(zone)), /1 to/);
  assert.throws(() => apps.putRecord('clau', zone, '_nostr', 'a\nb', opts(zone)), /control/);
  assert.throws(() => apps.putRecord('clau', zone, '_nostr', 'x'.repeat(3000), opts(zone)), /1 to/);
});
