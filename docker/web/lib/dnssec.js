'use strict';

// DS records from DNSKEY records (RFC 4034 5.1.4, digest type 2 = SHA-256),
// to check that what a nameserver serves matches the DS on chain.
const crypto = require('crypto');

function nameWire(name) {
  const labels = String(name).toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  return Buffer.concat([...labels.map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')])), Buffer.from([0])]);
}

function dnskeyRdata({flags, protocol = 3, algorithm, publicKey}) {
  const head = Buffer.alloc(4);
  head.writeUInt16BE(flags);
  head[2] = protocol;
  head[3] = algorithm;
  return Buffer.concat([head, Buffer.from(publicKey.replace(/\s+/g, ''), 'base64')]);
}

// RFC 4034 Appendix B
function keyTag(rdata) {
  let sum = 0;
  for (let i = 0; i < rdata.length; i++) sum += i & 1 ? rdata[i] : rdata[i] << 8;
  sum += (sum >> 16) & 0xffff;
  return sum & 0xffff;
}

function dsFromDnskey(zone, dnskey) {
  const rdata = dnskeyRdata(dnskey);
  const digest = crypto.createHash('sha256').update(Buffer.concat([nameWire(zone), rdata])).digest('hex');
  return {keyTag: keyTag(rdata), algorithm: dnskey.algorithm, digestType: 2, digest};
}

// "257 3 13 base64..." (a kdig DNSKEY rdata) -> {flags, protocol, algorithm, publicKey}
function parseDnskey(data) {
  const [flags, protocol, algorithm, ...key] = String(data).trim().split(/\s+/);
  return {flags: Number(flags), protocol: Number(protocol), algorithm: Number(algorithm), publicKey: key.join('')};
}

// "23504 13 2 4386..." -> {keyTag, algorithm, digestType, digest}
function parseDs(data) {
  const [keyTag, algorithm, digestType, ...digest] = String(data).trim().split(/\s+/);
  return {keyTag: Number(keyTag), algorithm: Number(algorithm), digestType: Number(digestType), digest: digest.join('').toLowerCase()};
}

const sameDs = (a, b) => a.keyTag === b.keyTag && a.algorithm === b.algorithm && a.digestType === b.digestType && a.digest === b.digest;
const dsText = ds => `${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${ds.digest}`;

module.exports = {dsFromDnskey, dnskeyRdata, keyTag, parseDnskey, parseDs, sameDs, dsText, nameWire};
