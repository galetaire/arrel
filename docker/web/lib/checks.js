'use strict';

// A zone's checks, from this Umbrel outwards: Knot, ns1 here, ns1 from the
// internet, ns2, and what the chain says (through Dit, a validating resolver).
// Each check is {id, title, status: ok | warn | fail | skip, detail}; run()
// returns {checks, chainDs} (the DS records the chain holds, or null).
const dig = require('./dig');
const dnssec = require('./dnssec');
const {isTunnel, nameservers} = require('./records');

// Out-of-zone name for the open-resolver test
const FOREIGN_NAME = 'example.com.';

const check = (id, title, status, detail) => ({id, title, status, detail});

function soaOf(result) {
  const soa = result.answers.find(a => a.type === 'SOA');
  return soa ? dig.soaSerial(soa.data) : null;
}

// Does the server's DNSKEY set contain a key matching one of our DS records?
async function keyMatches(server, zone, ourDs) {
  const result = await dig.query(server, `${zone}.`, 'DNSKEY', {dnssec: true});
  if (!result.ok) return {ok: false, detail: result.error};
  const keys = result.answers.filter(a => a.type === 'DNSKEY').map(a => dnssec.parseDnskey(a.data));
  const signed = result.answers.some(a => a.type === 'RRSIG');
  const match = keys.find(key => ourDs.some(ds => dnssec.sameDs(ds, dnssec.dsFromDnskey(zone, key))));
  return {ok: Boolean(match) && signed, keys: keys.length, signed, match};
}

async function serverChecks({prefix, label, server, zone, serial, ourDs, unreachableStatus, unreachableNote}) {
  const out = [];
  const soa = await dig.query(server, `${zone}.`, 'SOA', {dnssec: true});
  if (!soa.ok) {
    out.push(check(`${prefix}-soa`, `${label} answers`, unreachableStatus, `No answer from ${server.host}:${server.port} (${soa.error}).${unreachableNote ? ` ${unreachableNote}` : ''}`));
    return out;
  }
  const theirSerial = soaOf(soa);
  const authoritative = soa.flags.includes('aa') && soa.status === 'NOERROR' && theirSerial;
  const signed = soa.answers.some(a => a.type === 'RRSIG');
  if (!authoritative) {
    out.push(check(`${prefix}-soa`, `${label} answers`, 'fail', `It answered ${soa.status}${soa.flags.includes('aa') ? '' : ' without authority'}: it doesn't serve ${zone} yet.`));
    return out;
  }
  if (serial && theirSerial < serial) {
    out.push(check(`${prefix}-soa`, `${label} has the current zone`, 'warn', `Serial ${theirSerial}, behind ns1's ${serial}. It catches up after NOTIFY or within the hour (SOA refresh).`));
  } else {
    out.push(check(`${prefix}-soa`, `${label} has the current zone`, signed ? 'ok' : 'fail', signed ? `Serial ${theirSerial}, signed.` : `Serial ${theirSerial}, but the answer has no signatures.`));
  }
  if (ourDs.length) {
    const key = await keyMatches(server, zone, ourDs);
    out.push(check(`${prefix}-key`, `${label} serves your key`, key.ok ? 'ok' : 'fail',
      key.ok ? `DNSKEY tag ${key.match && dnssec.dsFromDnskey(zone, key.match).keyTag} matches your DS, and is signed.` : (key.detail || `${key.keys} DNSKEY records, none matching your DS${key.signed ? '' : ', unsigned'}.`)));
  }
  const foreign = await dig.query(server, FOREIGN_NAME, 'A', {recursive: true});
  if (foreign.ok) {
    const closed = !foreign.answers.length && !foreign.flags.includes('ra');
    out.push(check(`${prefix}-closed`, `${label} only answers for your zones`, closed ? 'ok' : 'fail',
      closed ? `Asked for ${FOREIGN_NAME}, it answered ${foreign.status}: not an open resolver.` : `It answered a question for ${FOREIGN_NAME}: it acts as an open resolver. Don't expose it.`));
  }
  return out;
}

// ctx: {zone, settings, serial, ourDs, ns1Local: {host, port}}
async function run(ctx) {
  const {zone, settings, ourDs} = ctx;
  const out = [];
  out.push(ctx.serial
    ? check('knot', 'Knot signs and serves the zone', 'ok', `Serial ${ctx.serial}${ctx.resign ? `, next re-signing in ${ctx.resign.replace(/^\+/, '')}` : ''}.`)
    : check('knot', 'Knot signs and serves the zone', 'fail', ctx.knotDetail || 'Knot has not loaded the zone.'));
  out.push(ourDs.length
    ? check('key', 'The zone has its key', 'ok', `DS ${dnssec.dsText(ourDs[0])}`)
    : check('key', 'The zone has its key', 'fail', 'Knot has not made the key yet.'));

  out.push(...await serverChecks({prefix: 'ns1', label: 'ns1 on this Umbrel', server: ctx.ns1Local, zone, serial: ctx.serial, ourDs, unreachableStatus: 'fail'}));

  // The outside checks wait on timeouts when a server is down: run them side by side
  const [ns1Public, ns2, chain] = await Promise.all([
    isTunnel(settings)
      ? [check('ns1-public', 'ns1 is a hidden primary', 'info', 'Through the tunnel nothing is forwarded on your router: ns1 serves only ns2, and only ns2 is public. ns2 having the current zone below shows the tunnel works.')]
      : settings.homeIp
      ? serverChecks({
        prefix: 'ns1-public', label: `ns1 at ${settings.homeIp}`, server: {host: settings.homeIp, port: settings.primaryPort},
        zone, serial: ctx.serial, ourDs, unreachableStatus: 'warn',
        unreachableNote: 'Seen from inside your home this can fail even when the port forward works: many routers do not loop back to their own public address (no hairpin NAT). If ns2 below has the current zone, ns2 reached ns1 from the internet.',
      })
      : [check('ns1-public', 'ns1 from the internet', 'skip', 'Enter your home IP in Connection.')],
    settings.vpsIp
      ? serverChecks({prefix: 'ns2', label: `ns2 at ${settings.vpsIp}`, server: {host: settings.vpsIp, port: 53}, zone, serial: ctx.serial, ourDs, unreachableStatus: 'fail'})
      : [check('ns2', 'ns2, the public server', 'skip', 'Set up ns2 on a public server (Public server page).')],
    chainChecks(ctx),
  ]);
  out.push(...ns1Public, ...ns2, ...chain.checks);
  return {checks: out, chainDs: chain.chainDs};
}

// What the chain says, through the resolver (Dit): the DS, the delegation, and
// whether the zone validates from the chain down.
async function chainChecks({zone, settings, ourDs, serial}) {
  const out = [];
  let resolver;
  try {
    resolver = dig.parseServer(settings.resolver);
  } catch (e) {
    return {checks: [check('chain', 'What the chain says', 'skip', `The resolver "${settings.resolver}" is not a valid address.`)], chainDs: null};
  }
  const ds = await dig.query(resolver, `${zone}.`, 'DS', {recursive: true, dnssec: true});
  if (!ds.ok) {
    return {checks: [check('chain', 'What the chain says', 'skip', `No answer from the resolver ${settings.resolver} (${ds.error}). Install Dit on this Umbrel, or set another Handshake resolver in Connection.`)], chainDs: null};
  }
  const chainDs = ds.answers.filter(a => a.type === 'DS').map(a => dnssec.parseDs(a.data));
  const ours = chainDs.filter(d => ourDs.some(own => dnssec.sameDs(own, d)));
  const others = chainDs.filter(d => !ourDs.some(own => dnssec.sameDs(own, d)));
  let dsStatus = 'warn';
  let dsDetail;
  if (ours.length && others.length) dsDetail = `Your DS is on chain, next to ${others.length} other (${others.map(d => `tag ${d.keyTag}`).join(', ')}). Remove the other once the move is done.`;
  else if (ours.length) [dsStatus, dsDetail] = ['ok', `Your DS (tag ${ours[0].keyTag}) is on chain, and only yours.`];
  else if (others.length) dsDetail = `The chain has ${others.map(d => `DS tag ${d.keyTag}`).join(', ')}, not yours yet.`;
  else dsDetail = ds.status === 'NXDOMAIN' ? `${zone} is not on chain (NXDOMAIN).` : 'No DS on chain yet.';
  out.push(check('chain-ds', 'DS on chain', dsStatus, dsDetail));

  const ns = await dig.query(resolver, `${zone}.`, 'NS', {recursive: true});
  const names = ns.answers.filter(a => a.type === 'NS').map(a => a.data.toLowerCase());
  const want = nameservers(zone, settings).filter(n => n.ip).map(n => n.fqdn);
  const delegated = want.every(n => names.includes(n));
  out.push(check('chain-ns', 'Nameservers resolvers use', names.length ? (delegated ? 'ok' : 'warn') : 'warn',
    names.length ? `${names.join(', ')}${delegated ? '' : ` (not yet ${want.join(' and ')})`}` : `The resolver found no NS for ${zone} (${ns.status || ns.error}).`));

  const soa = await dig.query(resolver, `${zone}.`, 'SOA', {recursive: true, dnssec: true});
  const theirSerial = soaOf(soa);
  const validated = soa.ok && soa.flags.includes('ad');
  let status = 'fail';
  let detail;
  if (!soa.ok) detail = soa.error;
  else if (soa.status === 'SERVFAIL') detail = 'The resolver answered SERVFAIL: the signatures don\'t match the DS on chain, or no nameserver answered.';
  else if (!validated) detail = `Answer not validated (no AD flag): the chain has no DS for ${zone}, or ${settings.resolver} doesn't validate.`;
  else if (serial && theirSerial !== serial) [status, detail] = ['warn', `Validated, but with serial ${theirSerial}, not Arrel's ${serial}: the resolver still reaches your old DNS host, or has the zone cached.`];
  else [status, detail] = ['ok', `${zone} validates from the chain down (AD flag), serial ${theirSerial}.`];
  out.push(check('chain-validates', 'Validates from the chain', status, detail));
  // The chain's DS records, when the resolver answered for them (for the two-step move)
  return {checks: out, chainDs: ['NOERROR', 'NXDOMAIN'].includes(ds.status) ? chainDs : null};
}

module.exports = {run, chainChecks, keyMatches};
