'use strict';

// Other apps on this Umbrel publishing records into Arrel (v0.2: Clau).
//
// An app is paired with a code made on Arrel's Connection page (behind the
// Umbrel login) and pasted into the app's own settings. The code lets the app
// write only its own TXT records, at fixed names, and never A, NS or DS:
//   _idmanager           where sites send you to sign in      -> live at once
//   _nostr               the Nostr key Clau signs with        -> live at once
//   <16 hex>._auth       a passkey that can sign in as you    -> pending, until
//                        you approve it in Arrel
// A passkey comes from Clau's public sign-in page, which anyone can open, so
// Arrel never publishes one without the owner's click: even a broken-into Clau
// can only suggest one.
const crypto = require('crypto');
const {UserError} = require('./errors');

const APPS = {
  clau: {
    label: 'Clau',
    owners: [
      {re: /^_idmanager$/, approval: false, what: 'sign-in address'},
      {re: /^_nostr$/, approval: false, what: 'Nostr key'},
      {re: /^[0-9a-f]{16}\._auth$/, approval: true, what: 'passkey'},
    ],
  },
};

// Pending suggestions per zone: the oldest go when there are more, and all
// expire, so a stranger opening the sign-in page can't fill the list.
const MAX_PENDING = 10;
const PENDING_TTL = 7 * 24 * 3600 * 1000;
const MAX_VALUE = 2000;

const hashToken = token => crypto.createHash('sha256').update(String(token)).digest('hex');

function newToken() {
  return `arrel1_${crypto.randomBytes(32).toString('base64url')}`;
}

// The app a bearer token belongs to, or null
function appForToken(apps, token) {
  if (!token) return null;
  const given = Buffer.from(hashToken(token), 'hex');
  for (const [id, paired] of Object.entries(apps || {})) {
    if (!APPS[id] || !paired.tokenHash) continue;
    const stored = Buffer.from(paired.tokenHash, 'hex');
    if (stored.length === given.length && crypto.timingSafeEqual(stored, given)) return id;
  }
  return null;
}

// The rule for an owner name, or a UserError if the app may not write there
function ruleFor(appId, owner) {
  const app = APPS[appId];
  const name = String(owner || '').toLowerCase();
  const rule = app && app.owners.find(r => r.re.test(name));
  if (!rule) throw new UserError(`${app ? app.label : 'This app'} may not write records at ${name || 'that name'}.`);
  return {...rule, owner: name};
}

const inScope = (appId, owner) => APPS[appId].owners.some(r => r.re.test(owner));

function checkValue(value) {
  const text = String(value ?? '');
  if (!text || Buffer.byteLength(text, 'utf8') > MAX_VALUE) throw new UserError(`The value must be 1 to ${MAX_VALUE} bytes.`);
  if (/[\x00-\x1f\x7f]/.test(text)) throw new UserError('The value has control characters.');
  return text;
}

// A passkey record, as Clau writes it: v=0;fingerprint=<hex>;keyId=<b64>;pubKey=<b64>
function checkPasskey(value) {
  const fields = Object.fromEntries(value.split(';').map(p => p.trim().split('=')).filter(p => p.length >= 2).map(([k, ...v]) => [k, v.join('=')]));
  if (fields.v !== '0' || !/^[0-9a-f]{64}$/.test(fields.fingerprint || '') || !fields.keyId || !fields.pubKey) {
    throw new UserError('That is not a passkey record (v=0;fingerprint=…;keyId=…;pubKey=…).');
  }
  return fields;
}

// What the owner sees to recognise a passkey: the start of its credential ID,
// the same short code Clau's page shows on the device that made it
function passkeyLabel(value) {
  try {
    const keyId = checkPasskey(value).keyId.replace(/=+$/, '');
    return keyId.slice(0, 8);
  } catch (e) {
    return '';
  }
}

function prunePending(zone, now = Date.now()) {
  zone.pending = (zone.pending || []).filter(p => now - Date.parse(p.at) < PENDING_TTL);
  while (zone.pending.length > MAX_PENDING) zone.pending.shift();
  return zone.pending;
}

// The app's records in a zone, live and pending, by owner name
function appRecords(appId, zone) {
  const live = zone.records.filter(r => r.type === 'TXT' && inScope(appId, r.name))
    .map(r => ({owner: r.name, value: r.value, status: 'live'}));
  const pending = prunePending({...zone}).filter(p => p.from === appId)
    .map(p => ({owner: p.name, value: p.value, status: 'pending'}));
  return [...live, ...pending];
}

// Applies an app's "this owner should hold this value" to a zone (in place).
// Returns {status: 'live' | 'pending' | 'unchanged', changed: bool}.
function putRecord(appId, zone, owner, value, {normalize, newId, now = new Date()}) {
  const rule = ruleFor(appId, owner);
  const text = checkValue(value);
  if (rule.approval) {
    checkPasskey(text);
    if (zone.records.some(r => r.type === 'TXT' && r.name === rule.owner && r.value === text)) return {status: 'live', changed: false};
    prunePending(zone);
    if (zone.pending.some(p => p.name === rule.owner && p.value === text)) return {status: 'pending', changed: false};
    zone.pending.push({id: newId(), name: rule.owner, type: 'TXT', value: text, from: appId, at: now.toISOString()});
    prunePending(zone);
    return {status: 'pending', changed: true};
  }
  // One value at this name: it replaces whatever TXT records were there
  const others = zone.records.filter(r => !(r.type === 'TXT' && r.name === rule.owner));
  if (others.length === zone.records.length - 1 && zone.records.some(r => r.type === 'TXT' && r.name === rule.owner && r.value === text)) {
    return {status: 'live', changed: false};
  }
  const record = normalize({name: rule.owner, type: 'TXT', value: text, id: newId()}, others);
  zone.records = [...others, {...record, source: appId}];
  return {status: 'live', changed: true};
}

// Removes an app's record (live or pending). Without a value, every TXT
// record at the owner. Removing only ever takes access away, so it needs no approval.
function removeRecord(appId, zone, owner, value) {
  const rule = ruleFor(appId, owner);
  const match = r => r.name === rule.owner && (value === undefined || value === null || value === '' || r.value === String(value));
  const before = zone.records.length + (zone.pending || []).length;
  zone.records = zone.records.filter(r => !(r.type === 'TXT' && match(r)));
  zone.pending = (zone.pending || []).filter(p => !(p.from === appId && match(p)));
  return {changed: zone.records.length + zone.pending.length !== before};
}

module.exports = {
  APPS, MAX_PENDING, PENDING_TTL,
  newToken, hashToken, appForToken, ruleFor, checkPasskey, passkeyLabel,
  prunePending, appRecords, putRecord, removeRecord,
};
