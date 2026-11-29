'use strict';

// Importing a zone's records from its current DNS host (Yeil's a.ns.yeil.org
// by default), and comparing them with what Arrel serves.
//
// A zone transfer (AXFR) is tried first. DNS hosts usually refuse it, so
// Arrel then asks for every record type at the names Handshake sites and the
// sibling apps use, plus any names you add.
const dig = require('./dig');
const records = require('./records');

const KNOWN_NAMES = ['@', 'www', '*', '_443._tcp', '_443._tcp.www', '_idmanager', '_nostr', '_auth', '_dmarc', '_atproto'];
const CONCURRENCY = 8;

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({length: Math.min(limit, items.length)}, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]);
    }
  }));
  return results;
}

function ownerOf(fqdn, zone) {
  const name = fqdn.replace(/\.$/, '');
  if (name === zone) return '@';
  return name.endsWith(`.${zone}`) ? name.slice(0, -zone.length - 1) : null;
}

// Turns answers into Arrel records; returns {records, skipped}
function toRecords(answers, zone) {
  const found = [];
  const skipped = [];
  const seen = new Set();
  for (const answer of answers) {
    const name = ownerOf(answer.name, zone);
    if (name === null) continue;
    const key = `${answer.name} ${answer.type} ${answer.data}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (['SOA', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY', 'ZONEMD'].includes(answer.type)) continue;
    if (answer.type === 'NS' && name === '@') continue; // Arrel writes its own
    if (!records.TYPES.includes(answer.type)) {
      skipped.push({name, type: answer.type, value: answer.data, reason: `Arrel doesn't manage ${answer.type} records yet`});
      continue;
    }
    try {
      const value = records.fromRdata(answer.type, answer.data);
      const record = records.normalizeRecord({name, type: answer.type, value, ttl: answer.ttl === records.DEFAULT_TTL ? null : answer.ttl}, zone, found);
      found.push(record);
    } catch (e) {
      skipped.push({name, type: answer.type, value: answer.data, reason: e.message});
    }
  }
  return {records: found, skipped};
}

async function fetchRecords(server, zone, extraNames = []) {
  const transfer = await dig.axfr(server, zone);
  if (transfer.ok) return {method: 'axfr', ...toRecords(transfer.answers, zone)};

  const names = [...new Set([...KNOWN_NAMES, ...extraNames.map(n => records.normalizeOwner(n, zone))])];
  const questions = [];
  for (const name of names) for (const type of records.TYPES) questions.push({name, type});
  const answers = [];
  const errors = [];
  await mapLimit(questions, CONCURRENCY, async ({name, type}) => {
    const result = await dig.query(server, records.fqdn(name, zone), type);
    if (!result.ok) errors.push(result.error);
    else if (result.status === 'REFUSED') errors.push(`${server} refused to answer for ${zone}`);
    // Keep only the records of the asked type at the asked name (not a CNAME's target)
    else answers.push(...result.answers.filter(a => a.type === type && ownerOf(a.name, zone) === name));
  });
  if (!answers.length && errors.length) {
    throw new Error(`No answers from ${server}: ${errors[0]}`);
  }
  return {method: 'queries', axfrError: transfer.error, names, ...toRecords(answers, zone)};
}

// Each (name, type) Arrel holds, asked of both servers; values compared as kdig prints them.
async function compare(zone, ownRecords, otherServer, ns1) {
  const pairs = [...new Map(ownRecords.map(r => [`${r.name} ${r.type}`, {name: r.name, type: r.type}])).values()];
  const values = result => result.answers.filter(a => a.type !== 'RRSIG').map(a => `${a.type} ${a.data}`).sort();
  return mapLimit(pairs, CONCURRENCY, async ({name, type}) => {
    const fqdn = records.fqdn(name, zone);
    const [theirs, ours] = await Promise.all([dig.query(otherServer, fqdn, type), dig.query(ns1, fqdn, type)]);
    const a = theirs.ok ? values(theirs) : null;
    const b = ours.ok ? values(ours) : null;
    let status;
    if (!a) status = 'unreachable';
    else if (!b) status = 'ns1-down';
    else if (a.join('\n') === b.join('\n')) status = 'same';
    else if (!a.length) status = 'only-arrel';
    else status = 'different';
    return {name, type, status, theirs: a, ours: b, error: theirs.error || ours.error};
  });
}

module.exports = {fetchRecords, compare, toRecords, KNOWN_NAMES};
