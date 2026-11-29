'use strict';

// Zones and records: validation, and the unsigned zone file Knot loads and signs.
//
// A record is {id, name, type, ttl, value}:
// - name: the owner relative to the zone, '@' for the apex ('www', '_443._tcp');
// - value: the record data in a simple form, normalised here:
//     A 203.0.113.7 | AAAA 2001:db8::1 | CNAME target. | TXT any text (not quoted)
//     TLSA 3 1 1 <hex> | MX 10 mail.example. | CAA 0 issue "letsencrypt.org"
//     SRV 10 5 443 target.
//   Target names are absolute: "galetaire" means the Handshake name galetaire
//   (a trailing dot is added), '@' means the zone's own name.
// - ttl: seconds, or null for the zone's default.
const net = require('net');
const {domainToASCII} = require('url');
const {UserError} = require('./errors');

const TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'TLSA', 'MX', 'CAA', 'SRV'];
// Owners Arrel writes itself: the apex SOA/NS and the nameservers' addresses
const RESERVED_OWNERS = ['ns1', 'ns2'];
const DEFAULT_TTL = 3600;
const MIN_TTL = 60;
const MAX_TTL = 604800;

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const ZONE_RE = new RegExp(`^${LABEL}$`);
// Owner labels may also start with an underscore (_443, _tcp, _auth) and the
// first one may be a wildcard.
const OWNER_LABEL_RE = /^(?:_?[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?|_[a-z0-9])$/;
const TARGET_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

// A Handshake name you own on chain: one label ("galetaire"), Unicode allowed.
function normalizeZone(input) {
  const raw = String(input || '').trim().toLowerCase().replace(/\.$/, '');
  const ascii = raw && domainToASCII(raw);
  if (!ascii || !ZONE_RE.test(ascii)) {
    throw new UserError('Enter a Handshake name you own, like "mysite": one name, without dots.');
  }
  return ascii;
}

function normalizeOwner(input, zone) {
  let name = String(input ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (name === '' || name === '@' || name === zone) return '@';
  if (name.endsWith(`.${zone}`)) name = name.slice(0, -zone.length - 1);
  const labels = name.split('.');
  const ok = labels.every((label, i) => (label === '*' && i === 0) || OWNER_LABEL_RE.test(label));
  if (!ok || name.length + zone.length + 1 > 253) {
    throw new UserError(`"${input}" is not a valid name. Use labels like www, _443._tcp or _auth, or @ for ${zone} itself.`);
  }
  return name;
}

const fqdn = (owner, zone) => (owner === '@' ? `${zone}.` : `${owner}.${zone}.`);

function normalizeTarget(input, zone, what) {
  const raw = String(input || '').trim().toLowerCase();
  if (raw === '@') return `${zone}.`;
  const name = raw.replace(/\.$/, '');
  const ascii = name && domainToASCII(name);
  if (!ascii || ascii.length > 253 || !ascii.split('.').every(label => TARGET_LABEL_RE.test(label))) {
    throw new UserError(`${what} must be a full name, like www.${zone} or mail.example.com (or @ for ${zone}).`);
  }
  return `${ascii}.`;
}

function uint(text, max, what) {
  if (!/^\d+$/.test(text) || Number(text) > max) throw new UserError(`${what} must be a number from 0 to ${max}.`);
  return Number(text);
}

function normalizeTtl(input) {
  if (input === undefined || input === null || input === '') return null;
  const ttl = Number(input);
  if (!Number.isInteger(ttl) || ttl < MIN_TTL || ttl > MAX_TTL) {
    throw new UserError(`The TTL must be a whole number of seconds from ${MIN_TTL} to ${MAX_TTL}.`);
  }
  return ttl;
}

// CAA's value is a quoted string; accept it with or without the quotes.
function caaValue(text) {
  const inner = /^"(.*)"$/s.exec(text);
  const value = inner ? inner[1].replace(/\\(["\\])/g, '$1') : text;
  if (!/^[\x20-\x7e]*$/.test(value)) throw new UserError('A CAA value can only hold plain ASCII characters.');
  return value;
}

const VALUE = {
  A(value) {
    if (!IPV4_RE.test(value)) throw new UserError('An A record holds an IPv4 address, like 203.0.113.7.');
    return value;
  },
  AAAA(value) {
    if (!net.isIPv6(value) || value.includes('%')) throw new UserError('An AAAA record holds an IPv6 address, like 2001:db8::1.');
    return value.toLowerCase();
  },
  CNAME(value, zone) {
    return normalizeTarget(value, zone, 'A CNAME target');
  },
  TXT(value) {
    // Shown and stored as plain text: quotes, spaces and Unicode are fine.
    if (Buffer.byteLength(value, 'utf8') > 4000) throw new UserError('That TXT value is too long (at most 4000 bytes).');
    return value;
  },
  TLSA(value) {
    const parts = value.split(/\s+/);
    if (parts.length < 4) throw new UserError('A TLSA record is "usage selector type data", like 3 1 1 followed by the hash.');
    const usage = uint(parts[0], 3, 'The TLSA usage');
    const selector = uint(parts[1], 1, 'The TLSA selector');
    const matching = uint(parts[2], 2, 'The TLSA matching type');
    const data = parts.slice(3).join('').toLowerCase();
    if (!/^(?:[0-9a-f]{2})+$/.test(data)) throw new UserError('The TLSA data must be hexadecimal.');
    const expected = {1: 64, 2: 128}[matching];
    if (expected && data.length !== expected) {
      throw new UserError(`TLSA matching type ${matching} takes a ${expected / 2}-byte hash (${expected} hex characters).`);
    }
    return `${usage} ${selector} ${matching} ${data}`;
  },
  MX(value, zone) {
    const [pref, target, ...rest] = value.split(/\s+/);
    if (!target || rest.length) throw new UserError('An MX record is "preference mailserver", like 10 mail.example.com.');
    return `${uint(pref, 65535, 'The MX preference')} ${normalizeTarget(target, zone, 'The mail server')}`;
  },
  CAA(value) {
    const match = /^(\d+)\s+([A-Za-z0-9]+)\s+(.+)$/s.exec(value);
    if (!match) throw new UserError('A CAA record is "flags tag value", like 0 issue "letsencrypt.org".');
    const tag = match[2].toLowerCase();
    return `${uint(match[1], 255, 'The CAA flags')} ${tag} "${caaValue(match[3]).replace(/(["\\])/g, '\\$1')}"`;
  },
  SRV(value, zone) {
    const [prio, weight, port, target, ...rest] = value.split(/\s+/);
    if (!target || rest.length) throw new UserError('An SRV record is "priority weight port target", like 10 5 443 www.example.com.');
    const t = target === '.' ? '.' : normalizeTarget(target, zone, 'The SRV target');
    return `${uint(prio, 65535, 'The SRV priority')} ${uint(weight, 65535, 'The SRV weight')} ${uint(port, 65535, 'The SRV port')} ${t}`;
  },
};

// Validates one record (against the zone's other records) and returns it normalised.
function normalizeRecord(input, zone, others = []) {
  const type = String(input.type || '').trim().toUpperCase();
  if (!TYPES.includes(type)) throw new UserError(`Arrel supports ${TYPES.join(', ')} records.`);
  const name = normalizeOwner(input.name, zone);
  if (RESERVED_OWNERS.includes(name)) {
    throw new UserError(`${name}.${zone} is your nameserver: Arrel writes its address from the settings.`);
  }
  const raw = type === 'TXT' ? String(input.value ?? '') : String(input.value ?? '').trim().replace(/\s+/g, ' ');
  if (raw === '' && type !== 'TXT') throw new UserError('Enter a value.');
  const value = VALUE[type](raw, zone);
  const ttl = normalizeTtl(input.ttl);

  const sameName = others.filter(r => r.name === name && r.id !== input.id);
  if (type === 'CNAME' && name === '@') throw new UserError(`${zone} itself can't be a CNAME: it holds the zone's SOA and NS records.`);
  if (type === 'CNAME' && sameName.length) throw new UserError(`A CNAME can't share its name with other records, and ${fqdn(name, zone)} already has some.`);
  if (type !== 'CNAME' && sameName.some(r => r.type === 'CNAME')) throw new UserError(`${fqdn(name, zone)} is a CNAME, so it can't have other records.`);
  if (sameName.some(r => r.type === type && r.value === value)) throw new UserError('That record already exists.');
  return {id: input.id, name, type, ttl, value};
}

// ---------- zone file ----------

// One TXT value as quoted strings of at most 255 bytes (RFC 1035 3.3.14).
// Bytes outside printable ASCII are written as \DDD, so the file stays ASCII.
function txtStrings(value) {
  const bytes = Buffer.from(value, 'utf8');
  const strings = [];
  for (let start = 0; start < bytes.length; start += 255) {
    let out = '';
    for (const b of bytes.subarray(start, start + 255)) {
      if (b === 0x22 || b === 0x5c) out += `\\${String.fromCharCode(b)}`;
      else if (b < 0x20 || b > 0x7e) out += `\\${String(b).padStart(3, '0')}`;
      else out += String.fromCharCode(b);
    }
    strings.push(`"${out}"`);
  }
  return strings.length ? strings.join(' ') : '""';
}

function rdata(record) {
  return record.type === 'TXT' ? txtStrings(record.value) : record.value;
}

// How the internet reaches ns1 (settings.reach):
// - 'router': the router forwards port 53 to this Umbrel. ns1 is public, at the
//   home IP, and ns2 copies the zones from there.
// - 'tunnel': nothing is forwarded (the home IP stays private, as with Castell's
//   VPS tunnel). ns1 is a hidden primary: only ns2 is public and on chain, and
//   it copies the zones from this Umbrel over the tunnel (Tailscale, WireGuard).
const isTunnel = settings => settings.reach === 'tunnel';

// The public nameservers a zone lists, and that go on chain.
function nameservers(zone, settings) {
  const list = [];
  if (!isTunnel(settings)) list.push({name: 'ns1', fqdn: `ns1.${zone}.`, ip: settings.homeIp, role: 'This Umbrel'});
  if (settings.vpsIp || isTunnel(settings)) list.push({name: 'ns2', fqdn: `ns2.${zone}.`, ip: settings.vpsIp, role: 'Your public server'});
  return list;
}

// Where ns1 and ns2 reach each other for transfers and NOTIFY:
// primary: the address:port ns2 copies the zones from (and accepts NOTIFY from);
// secondary: the address ns1 sends NOTIFY to (port 53) and allows transfers to.
function links(settings) {
  if (isTunnel(settings)) {
    return {
      tunnel: true,
      primary: {ip: settings.umbrelTunnelIp, port: settings.tunnelPort},
      secondary: settings.vpsTunnelIp,
    };
  }
  return {tunnel: false, primary: {ip: settings.homeIp, port: settings.primaryPort}, secondary: settings.vpsIp};
}

// SOA timers: secondaries check for changes hourly (NOTIFY makes it near-instant;
// every 10 minutes through a tunnel, in case NOTIFY can't cross it) and stop
// answering two weeks after losing the primary, the same as the signature
// lifetime (lib/knot.js), so ns2 never serves an expired zone.
const SOA = {refresh: 3600, tunnelRefresh: 600, retry: 600, expire: 1209600, minimum: 300};

// The unsigned zone file. Knot signs it, and sets the SOA serial itself
// (zonefile-load: difference-no-serial), so the serial here stays 1.
function zoneFile(zone, settings, records) {
  const lines = [
    `; ${zone}: written by Arrel from its settings. Edits here are overwritten.`,
    `$ORIGIN ${zone}.`,
    `$TTL ${DEFAULT_TTL}`,
  ];
  const servers = nameservers(zone, settings).filter(ns => ns.ip);
  // The SOA names the first public nameserver (ns2 for a hidden primary)
  const mname = servers.length ? servers[0].name : 'ns1';
  const refresh = isTunnel(settings) ? SOA.tunnelRefresh : SOA.refresh;
  lines.push(`@ SOA ${mname} hostmaster 1 ${refresh} ${SOA.retry} ${SOA.expire} ${SOA.minimum}`);
  for (const ns of servers) lines.push(`@ NS ${ns.name}`);
  for (const ns of servers) lines.push(`${ns.name} A ${ns.ip}`);
  const sorted = [...records].sort((a, b) => (a.name === '@' ? -1 : b.name === '@' ? 1 : a.name.localeCompare(b.name)) || a.type.localeCompare(b.type));
  for (const record of sorted) {
    lines.push(`${record.name}${record.ttl ? ` ${record.ttl}` : ''} ${record.type} ${rdata(record)}`);
  }
  return lines.join('\n') + '\n';
}

// ---------- reading records back (kdig answers, for import) ----------

// The character-strings of a TXT rdata in presentation format, joined into
// one value: "abc" "def\"\226\130\172" -> abc def"€ (bytes decoded as UTF-8).
function parseTxtRdata(text) {
  const bytes = [];
  let i = 0;
  while (i < text.length) {
    if (/\s/.test(text[i])) { i++; continue; }
    const quoted = text[i] === '"';
    if (quoted) i++;
    while (i < text.length && (quoted ? text[i] !== '"' : !/\s/.test(text[i]))) {
      if (text[i] === '\\' && /^\d{3}$/.test(text.slice(i + 1, i + 4))) {
        bytes.push(Number(text.slice(i + 1, i + 4)));
        i += 4;
      } else {
        if (text[i] === '\\') i++;
        bytes.push(...Buffer.from(text[i] ?? '', 'utf8'));
        i++;
      }
    }
    if (quoted) i++;
  }
  return Buffer.from(bytes).toString('utf8');
}

// A record from a kdig answer line's type and rdata, in Arrel's value form.
function fromRdata(type, data) {
  if (type === 'TXT') return parseTxtRdata(data);
  if (type === 'TLSA') {
    const [usage, selector, matching, ...hex] = data.split(/\s+/);
    return `${usage} ${selector} ${matching} ${hex.join('').toLowerCase()}`;
  }
  return data.trim().replace(/\s+/g, ' ');
}

module.exports = {
  TYPES, RESERVED_OWNERS, DEFAULT_TTL, SOA,
  normalizeZone, normalizeOwner, normalizeRecord, normalizeTtl, fqdn,
  txtStrings, zoneFile, nameservers, links, isTunnel, parseTxtRdata, fromRdata,
};
