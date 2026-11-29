'use strict';

// The records a name needs on chain, in Bob Wallet's terms (Manage name ->
// Records), and as hsd JSON for `hsw-rpc sendupdate`.
//
// On Handshake a GLUE4 record is a delegation and its address in one: it
// says "ns1.<name>. is a nameserver of <name>, at this IPv4". So the chain
// needs no separate NS records for ns1/ns2 (Bob would publish them twice).
const {nameservers, isTunnel} = require('./records');
const {sameDs, dsText} = require('./dnssec');

// keepDs: DS records found on chain that aren't Arrel's (Yeil's, during a move)
function records(zone, settings, ourDs, keepDs = []) {
  const list = [];
  for (const ns of nameservers(zone, settings)) {
    if (ns.ip) list.push({type: 'GLUE4', ns: ns.fqdn, address: ns.ip});
  }
  for (const ds of ourDs) list.push({type: 'DS', keyTag: ds.keyTag, algorithm: ds.algorithm, digestType: ds.digestType, digest: ds.digest});
  for (const ds of keepDs) {
    if (!ourDs.some(own => sameDs(own, ds))) list.push({type: 'DS', ...ds, keep: true});
  }
  return list;
}

// Bob's record editor: a type, then one value field
function bobValue(record) {
  if (record.type === 'GLUE4') return `${record.ns} ${record.address}`;
  if (record.type === 'DS') return dsText(record);
  return '';
}

function hsdJson(list) {
  return JSON.stringify({records: list.map(({keep, ...r}) => r)}, null, 2);
}

// What to put on chain, in the two updates of a move (see README "Moving from Yeil"):
// first next to the old DS, then without it.
function plan(zone, settings, ourDs, chainDs = []) {
  const others = chainDs.filter(ds => !ourDs.some(own => sameDs(own, ds)));
  const final = records(zone, settings, ourDs);
  const first = others.length ? records(zone, settings, ourDs, others) : null;
  return {
    final: final.map(r => ({...r, value: bobValue(r)})),
    first: first && first.map(r => ({...r, value: bobValue(r)})),
    finalJson: hsdJson(final),
    firstJson: first && hsdJson(first),
    missing: [
      !isTunnel(settings) && !settings.homeIp && 'the home IP (ns1)',
      !settings.vpsIp && 'the public server IP (ns2)',
      !ourDs.length && 'the key (Knot is still making it)',
    ].filter(Boolean),
  };
}

module.exports = {records, plan, bobValue, hsdJson};
