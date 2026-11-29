'use strict';

// DNS questions through kdig (Knot's dig, in the image), parsed into
// {ok, status, flags, answers: [{name, ttl, type, data}], error}.
const {execFile} = require('child_process');

const KDIG = process.env.ARREL_KDIG || 'kdig';

// "host", "host:port", "1.2.3.4", "[2001:db8::1]:53"
function parseServer(server, defaultPort = 53) {
  const text = String(server || '').trim();
  if (/^[0-9a-f:]+$/i.test(text) && text.includes(':') && text.split(':').length > 2) return {host: text, port: defaultPort};
  const m = /^(?:\[([0-9a-f:]+)\]|([a-z0-9_.-]+))(?::(\d{1,5}))?$/i.exec(text);
  if (!m) throw new Error(`invalid DNS server "${server}"`);
  return {host: m[1] || m[2], port: Number(m[3] || defaultPort)};
}

// One answer line: "name.  3600  IN  TYPE  rdata..."
function parseLine(line) {
  const m = /^(\S+)\s+(\d+)\s+IN\s+([A-Z0-9]+)\s+(.*)$/.exec(line.trim());
  if (!m) return null;
  return {name: m[1].toLowerCase(), ttl: Number(m[2]), type: m[3], data: m[4].trim()};
}

function parseOutput(stdout) {
  const result = {ok: false, status: null, flags: [], answers: [], error: null};
  for (const line of stdout.split('\n')) {
    const header = /status: ([A-Z]+)/.exec(line);
    if (line.startsWith(';; ->>HEADER<<-') && header) {
      result.status = header[1];
      continue;
    }
    const flags = /^;; Flags: ([a-z ]*);/.exec(line);
    if (flags) {
      result.flags = flags[1].trim().split(/\s+/).filter(Boolean);
      continue;
    }
    const error = /^;; (?:ERROR|WARNING): (.*)$/.exec(line);
    if (error) {
      if (!result.error) result.error = error[1];
      continue;
    }
    if (line.startsWith(';')) continue;
    const record = parseLine(line);
    if (record) result.answers.push(record);
  }
  result.ok = result.status !== null;
  return result;
}

// options: {dnssec, recursive, tcp, timeout (s), tsig: {algorithm, name, secret}}
function query(server, name, type, options = {}) {
  const {host, port} = typeof server === 'string' ? parseServer(server) : server;
  const args = [`@${host}`, '-p', String(port), name, type, '+noall', '+header', '+answer',
    `+time=${options.timeout || 3}`, '+retry=1', options.recursive ? '+rec' : '+norec'];
  if (options.dnssec) args.push('+dnssec');
  if (options.tcp) args.push('+tcp');
  if (options.tsig) args.push('-y', `${options.tsig.algorithm}:${options.tsig.name}:${options.tsig.secret}`);
  return new Promise(resolve => {
    execFile(KDIG, args, {timeout: 30000, maxBuffer: 32 * 1024 * 1024}, (err, stdout, stderr) => {
      const result = parseOutput(String(stdout));
      // kdig prints its errors on stderr: keep the first, without the ";; ERROR: " prefix
      const stderrError = parseOutput(String(stderr)).error;
      if (!result.error) result.error = stderrError || (err && !result.ok ? err.message : null);
      resolve(result);
    });
  });
}

// A zone transfer. Answers are the whole zone, or {ok: false, error} when refused.
async function axfr(server, zone, options = {}) {
  const result = await query(server, `${zone}.`, 'AXFR', {...options, timeout: options.timeout || 5});
  // A transfer prints no header: it worked if it ended with the closing SOA
  const soas = result.answers.filter(a => a.type === 'SOA').length;
  return {ok: soas >= 2 || (soas === 1 && result.answers.length === 1), answers: result.answers, error: result.error};
}

// "ns1.x. hostmaster.x. 1795940128 3600 600 1209600 300" -> 1795940128
const soaSerial = data => Number(String(data).split(/\s+/)[2]) || null;

module.exports = {query, axfr, parseServer, parseOutput, parseLine, soaSerial};
