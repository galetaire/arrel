'use strict';

// Arrel's web UI: plain JavaScript, rendered from the /api/state snapshot.
// Routes: #/ overview, #/add, #/connection, #/ns2, #/log, #/zone/<name>.
const app = document.getElementById('app');
let data = null;
let currentRoute = '';
// Checks run in this page, by zone (shown again when coming back to a zone)
const checkResults = {};

// ---------- helpers ----------

const esc = text => String(text ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const ICONS = {
  plus: '<path d="M12 5v14M5 12h14"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  x: '<path d="M7 7l10 10M17 7L7 17"/>',
  bang: '<path d="M12 6v8M12 18h.01"/>',
  alert: '<path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/>',
  download: '<path d="M12 4v12M7 11l5 5 5-5M4 20h16"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  arrow: '<path d="M4 12h16M14 6l6 6-6 6"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/>',
  moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  server: '<rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h.01M8 17h.01"/>',
  chain: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
  trash: '<path d="M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"/>',
};
const icon = name => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;

async function api(method, url, body) {
  const options = {method, headers: {'X-Arrel': '1'}};
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const res = await fetch(url, options);
  const result = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(result.error || `Request failed (HTTP ${res.status})`);
  return result;
}

let toastTimer;
function toast(message, isError = false) {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.className = isError ? 'toast error' : 'toast';
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), isError ? 8000 : 3500);
}

// Runs an async action from a button, disabling it meanwhile and reporting errors.
async function busy(button, action, workingLabel) {
  const label = button.innerHTML;
  button.disabled = true;
  if (workingLabel) button.textContent = workingLabel;
  try {
    await action();
  } catch (e) {
    toast(e.message, true);
  } finally {
    button.disabled = false;
    if (button.isConnected) button.innerHTML = label;
  }
}

// The Umbrel UI is usually plain http, where navigator.clipboard is unavailable.
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.className = 'visually-hidden';
  document.body.appendChild(area);
  area.select();
  document.execCommand('copy');
  area.remove();
}

// Buttons with data-copy="<text>" copy it
function wireCopy(root = app) {
  for (const button of root.querySelectorAll('[data-copy]')) {
    button.onclick = async () => {
      try {
        await copyText(button.dataset.copy);
        toast('Copied');
      } catch (e) {
        toast('Could not copy: select the text instead.', true);
      }
    };
  }
}

const copyButton = (text, label = 'Copy') => `<button type="button" class="icon-only" data-copy="${esc(text)}" aria-label="${esc(label)}" title="${esc(label)}">${icon('copy')}</button>`;
const codeBlock = text => `<div class="copy-row"><pre class="code">${esc(text)}</pre>${copyButton(text)}</div>`;
const zonePath = name => `#/zone/${encodeURIComponent(name)}`;
const zoneUrl = name => `/api/zones/${encodeURIComponent(name)}`;

function page(html) {
  app.innerHTML = `<div class="page">${html}</div>`;
  wireCopy();
}

// ---------- state ----------

async function refresh() {
  data = await api('GET', '/api/state');
  renderSide();
}

function zoneState(zone) {
  if (!zone.signed) return 'fail';
  if (!zone.lastCheck) return 'unchecked';
  return zone.lastCheck.worst;
}

function renderSide() {
  const hash = location.hash || '#/';
  const zoneMatch = /^#\/zone\/(.+)$/.exec(hash);
  const active = zoneMatch ? `zone:${decodeURIComponent(zoneMatch[1])}` : (hash.slice(2) || 'overview');

  const status = document.getElementById('server-status');
  const mobile = document.getElementById('mobile-status');
  const running = data.knot.running;
  const title = running ? 'Knot is running' : 'Knot is not running';
  const detail = running ? `Knot DNS ${esc(data.knot.version)}, port ${data.dnsHostPort}` : 'See the Knot log';
  status.hidden = false;
  status.innerHTML = `<span class="dot ${running ? 'ok' : 'fail'}"></span><span><strong>${title}</strong><span class="detail">${detail}</span></span>`;
  mobile.innerHTML = `<span class="dot ${running ? 'ok' : 'fail'}"></span>${running ? 'Running' : 'Stopped'}`;

  const list = document.getElementById('side-zones');
  list.innerHTML = data.zones.length ? data.zones.map(zone => {
    const state = zoneState(zone);
    const note = !zone.signed ? '<span class="note fail">not signed</span>' : state === 'unchecked' ? '<span class="note">unchecked</span>' : '';
    const current = active === `zone:${zone.name}` ? ' aria-current="page"' : '';
    return `<li><a class="side-link side-site" href="${zonePath(zone.name)}"${current}>
      <span class="dot ${state}"></span><span class="name">${esc(zone.name)}/</span>${note}</a></li>`;
  }).join('') : '<li class="side-empty">No names yet</li>';

  for (const link of document.querySelectorAll('[data-nav]')) {
    if (link.dataset.nav === active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
}

// ---------- overview ----------

function renderOverview() {
  const s = data.settings;
  const banners = [];
  if (s.reach === 'tunnel' ? !s.vpsIp : !s.homeIp) {
    banners.push(`<div class="card banner"><span class="banner-icon info">${icon('info')}</span>
      <div class="banner-body"><h2>Start with your connection</h2><p>Choose a router forward or a Tailscale tunnel, and enter the addresses your names go on chain with.</p></div>
      <a class="button primary" href="#/connection">Connection</a></div>`);
  }
  if (!data.knot.running) {
    banners.push(`<div class="card banner attention"><span class="banner-icon fail">${icon('alert')}</span>
      <div class="banner-body"><h2>Knot is not running</h2><p>Your names are not being served from this Umbrel.</p></div>
      <a class="button" href="#/log">Knot log</a></div>`);
  }
  const waiting = data.zones.filter(z => z.pendingCount);
  if (waiting.length) {
    banners.push(`<div class="card banner attention"><span class="banner-icon warn">${icon('key')}</span>
      <div class="banner-body"><h2>Waiting for your approval</h2><p>${waiting.map(z => `<a href="${zonePath(z.name)}">${esc(z.name)}</a> (${plural(z.pendingCount, 'record')})`).join(', ')}:
        Clau sent a new passkey. Approve it only if you just made it.</p></div>
      <a class="button primary" href="${zonePath(waiting[0].name)}">Review</a></div>`);
  }
  const cards = data.zones.map(zone => {
    const state = zoneState(zone);
    const ds = zone.ds[0];
    return `<a class="site-card" href="${zonePath(zone.name)}">
      <div class="site-card-top"><span class="site-card-name">${esc(zone.name)}/</span><span class="dot ${state}"></span></div>
      <div class="site-card-foot"><span>${plural(zone.recordCount, 'record')}${zone.pendingCount ? ` · <strong>${zone.pendingCount} to approve</strong>` : ''}</span><span class="mono">${ds ? `DS tag ${ds.keyTag}` : 'no key yet'}</span></div>
      <div class="site-card-foot"><span>${zone.signed ? `Signed, serial ${zone.serial}` : 'Not signed'}</span><span>${zone.lastCheck ? `checked ${new Date(zone.lastCheck.at).toLocaleDateString()}` : 'unchecked'}</span></div>
    </a>`;
  }).join('');
  page(`
    <div class="page-head"><div><h1>Your names</h1><p>Zones signed on this Umbrel with a key that never leaves it.</p></div></div>
    ${banners.join('')}
    <div class="site-grid">${cards}
      <a class="site-card add-card" href="#/add">${icon('plus')}<span>Add a name</span></a>
    </div>
    <div class="card">
      <h2>Moving a name to Arrel</h2>
      <p class="lead">From any DNS host, without downtime: if the name is signed there, Arrel's DS goes on chain next to the old one first, and the old one leaves later.</p>
      <ol class="plain">
        <li>Add the name here and <strong>import its records</strong> from your current nameserver. Compare them record by record.</li>
        <li>Set up <a href="#/ns2">ns2 on a public server</a> and run the name's checks until ns1 and ns2 pass.</li>
        <li><strong>First update in your Handshake wallet</strong> (Bob Wallet, for example): the GLUE4 records (ns1 and ns2, or ns2 alone with Tailscale), your DS, and the old host's DS kept, if it has one. The name's page lists exactly these.</li>
        <li>Wait at least a day (the old records' TTLs and the chain's), then a <strong>second update</strong> removes the old DS. Keep the zone at your old host until then.</li>
        <li>Point other apps that check your records, like Castell's DNS server setting, at ns2's public IP instead of the old nameserver.</li>
      </ol>
    </div>`);
}

// ---------- add ----------

function renderAdd() {
  page(`
    <div class="page-head"><div><span class="crumbs"><a href="#/">Names</a> /</span><h1>Add a name</h1>
      <p>A Handshake name you own. Arrel creates its zone (SOA, NS, ns1/ns2 addresses) and its DNSSEC key.</p></div></div>
    <form class="card stack" id="add-form">
      <label class="field" for="zone-name">Name<span class="hint">The top-level name you hold in Bob Wallet, like galetaire.</span></label>
      <div class="name-input"><input type="text" id="zone-name" autocomplete="off" spellcheck="false" placeholder="mysite" required><span>/</span></div>
      ${(data.settings.reach === 'tunnel' ? data.settings.vpsIp : data.settings.homeIp) ? '' : `<p class="warn-box"><strong>Fill in <a href="#/connection">Connection</a> first:</strong> your nameservers' addresses go into the zone.</p>`}
      <div class="actions"><button class="primary" type="submit">${icon('key')}Create zone and key</button></div>
    </form>`);
  const form = document.getElementById('add-form');
  form.onsubmit = event => {
    event.preventDefault();
    busy(form.querySelector('button'), async () => {
      const zone = await api('POST', '/api/zones', {name: document.getElementById('zone-name').value});
      await refresh();
      toast(`${zone.name} is signed and served.`);
      location.hash = zonePath(zone.name);
    }, 'Creating the key…');
  };
  document.getElementById('zone-name').focus();
}

// ---------- zone ----------

const TYPE_HINTS = {
  A: 'IPv4 address, like 203.0.113.7',
  AAAA: 'IPv6 address, like 2001:db8::1',
  CNAME: 'Full target name, like www.example.com (@ is the name itself)',
  TXT: 'Any text, without quotes. Long values are split for you',
  TLSA: 'usage selector type hash, like 3 1 1 a1b2… (Castell shows yours)',
  MX: 'preference server, like 10 mail.example.com',
  CAA: 'flags tag value, like 0 issue "letsencrypt.org"',
  SRV: 'priority weight port target, like 10 5 443 www.example.com',
};

async function renderZone(name) {
  let zone;
  try {
    zone = await api('GET', zoneUrl(name));
  } catch (e) {
    page(`<div class="card"><h2>${esc(name)}</h2><p>${esc(e.message)}</p></div>`);
    return;
  }
  // The user moved on while this loaded
  if (location.hash !== zonePath(name)) return;
  const ds = zone.ds[0];
  page(`
    <div class="page-head"><div><span class="crumbs"><a href="#/">Names</a> /</span>
      <div class="title-row"><h1 class="site-title">${esc(zone.name)}/</h1>
      <span class="pill ${zone.signed ? 'ok' : 'fail'}">${zone.signed ? `Signed · serial ${zone.serial}` : 'Not signed'}</span></div></div></div>

    <div class="columns">
      <div class="col-main">
        ${pendingSection(zone)}
        <section class="card" id="records-card">
          <div class="card-head"><h2>Records</h2><span class="muted small">Default TTL 3600 s</span></div>
          <div class="table-wrap"><table class="rr"><thead><tr><th>Name</th><th>Type</th><th>Value</th><th>TTL</th><th></th></tr></thead>
          <tbody>${recordRows(zone)}</tbody></table></div>
          ${recordForm()}
        </section>

        <section class="card">
          <h2>Import from your DNS host</h2>
          <p class="lead">Reads the records your current nameserver serves. Nothing changes until you add them.</p>
          <div class="grid-fields">
            <label class="field" for="import-server">Nameserver<span class="hint">The one your current DNS host gave you, like ns1.example.com.</span>
              <input type="text" id="import-server" value="${esc(data.settings.importServer)}" spellcheck="false"></label>
            <label class="field" for="import-names">Other names to look for<span class="hint">Space separated. Add Clau's sign-in record, like abc123._auth.</span>
              <input type="text" id="import-names" placeholder="abc123._auth blog" spellcheck="false"></label>
          </div>
          <div class="actions"><button type="button" id="import-fetch">${icon('download')}Find records</button>
            <button type="button" id="import-compare">${icon('refresh')}Compare with Arrel</button></div>
          <div id="import-result"></div>
        </section>

        <section class="card">
          <div class="card-head"><h2>Checks</h2><button type="button" class="primary" id="run-checks">${icon('refresh')}Run checks</button></div>
          <p class="lead">From this Umbrel outwards: Knot, ns1, ns2, and what the chain says (through Dit).</p>
          <div id="checks"></div>
        </section>
      </div>

      <div class="col-side">
        <section class="card">
          <h2>Key</h2>
          <p class="lead">ECDSA P-256 (algorithm 13), one combined key, never rolled automatically: the DS on chain stays the same.</p>
          ${ds ? `<dl class="kv"><dt>Key tag</dt><dd class="mono">${ds.keyTag}</dd><dt>DS</dt><dd>${codeBlock(`${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${ds.digest}`)}</dd>
            ${zone.dnskey.map(k => `<dt>DNSKEY</dt><dd>${codeBlock(`${k.flags} ${k.protocol} ${k.algorithm} ${k.publicKey}`)}</dd>`).join('')}</dl>` : '<p class="warn-box">Knot is still making the key. Reload in a moment.</p>'}
          <div class="risk-box"><span class="risk-icon">${icon('alert')}</span><div><strong>Back up the key</strong>
            Losing it (or uninstalling Arrel) means a new key and a new DS on chain. Umbrel backups of this app include it. Keep the file offline: whoever has it can sign records for ${esc(zone.name)}.</div></div>
          <div class="actions end"><a class="button" href="${zoneUrl(zone.name)}/key-backup">${icon('key')}Download key backup</a>
            <a class="button" href="${zoneUrl(zone.name)}/signed">${icon('download')}Signed zone</a></div>
        </section>

        <section class="card">
          <h2>On chain</h2>
          <p class="lead">In Bob Wallet: Domains → ${esc(zone.name)} → Manage → Records.</p>
          ${chainSection(zone)}
        </section>

        <section class="card">
          <h2>Remove</h2>
          <p class="lead">Arrel stops serving ${esc(zone.name)}. The key stays in Knot's key database, so adding the name again keeps the same DS.</p>
          <button type="button" class="danger" id="remove-zone">${icon('trash')}Remove ${esc(zone.name)}</button>
          <div id="remove-confirm"></div>
        </section>
      </div>
    </div>`);
  wireZone(zone);
}

// Records an app (Clau) sent that wait for the owner. A passkey can sign in as
// you, and Clau's page that makes them is public: say so plainly.
function pendingSection(zone) {
  if (!zone.pending.length) return '';
  const items = zone.pending.map(p => `<div class="pending-item">
      <div class="pending-main"><strong>${esc(p.fromLabel)} sent a ${esc(p.what)}</strong>
        ${p.label ? `<span class="pill warn">code <span class="mono">${esc(p.label)}</span></span>` : ''}
        <div class="small muted">${new Date(p.at).toLocaleString()} · <code>${esc(p.name)}</code> TXT</div>
        <details class="more"><summary>Record</summary><pre class="code">${esc(p.value)}</pre></details></div>
      <div class="actions"><button type="button" class="primary" data-approve="${esc(p.id)}">${icon('check')}Approve</button>
        <button type="button" class="danger" data-reject="${esc(p.id)}">${icon('x')}Reject</button></div></div>`).join('');
  return `<section class="card attention-card">
    <div class="card-head"><h2>Waiting for your approval</h2></div>
    <p class="lead">A passkey in ${esc(zone.name)}'s zone can sign in as you. Clau's page that makes them is public, so approve one only if
      <strong>you</strong> just made it, and its code matches the one your device showed.</p>
    ${items}
    <p class="small muted">Unapproved suggestions disappear after 7 days.</p>
  </section>`;
}

function recordRows(zone) {
  const managed = zone.managed.map(r => `<tr class="managed"><td class="n">${esc(r.name)}</td><td class="t"><span class="rtype">${r.type}</span></td>
    <td class="v">${esc(r.value)}</td><td></td><td class="act small">by Arrel</td></tr>`);
  const own = zone.records.map(r => `<tr data-id="${esc(r.id)}"><td class="n">${esc(r.name)}</td><td class="t"><span class="rtype">${r.type}</span></td>
    <td class="v">${esc(r.value)}${r.source ? ` <span class="pill small-pill">from ${esc(r.source === 'clau' ? 'Clau' : r.source)}</span>` : ''}</td><td class="small">${r.ttl || ''}</td>
    <td class="act"><button type="button" class="icon-only" data-edit="${esc(r.id)}" aria-label="Edit">${icon('edit')}</button>
    <button type="button" class="icon-only danger" data-delete="${esc(r.id)}" aria-label="Delete">${icon('trash')}</button></td></tr>`);
  return [...managed, ...own].join('');
}

function recordForm() {
  return `<form class="record-form" id="record-form">
    <input type="hidden" id="rf-id">
    <label>Name<input type="text" id="rf-name" placeholder="@ or www" spellcheck="false" autocomplete="off"></label>
    <label>Type<select id="rf-type">${Object.keys(TYPE_HINTS).map(t => `<option>${t}</option>`).join('')}</select></label>
    <label>Value<input type="text" id="rf-value" spellcheck="false" autocomplete="off"><span class="hint" id="rf-hint">${esc(TYPE_HINTS.A)}</span></label>
    <label>TTL<input type="number" id="rf-ttl" min="60" max="604800" placeholder="3600"></label>
    <div class="actions"><button type="submit" class="primary" id="rf-save">${icon('plus')}Add record</button>
      <button type="button" id="rf-cancel" hidden>Cancel</button></div>
  </form>`;
}

function chainSection(zone) {
  const plan = zone.chain;
  const item = r => `<div class="chain-item${r.keep ? ' keep' : ''}"><span class="rtype">${r.type}</span>
    <div><code>${esc(r.value)}</code>${r.keep ? '<div class="small muted">Keep for now: it is already on chain (your old DNS host\'s key). Remove it in the second update.</div>' : ''}</div>${copyButton(r.value)}</div>`;
  const missing = plan.missing.length ? `<p class="warn-box"><strong>Still missing:</strong> ${esc(plan.missing.join(', '))}.</p>` : '';
  const first = plan.first ? `<p class="section-label">First update (now)</p><div class="chain-list">${plan.first.map(item).join('')}</div>
    <details class="more"><summary>As hsd JSON</summary><pre class="code">${esc(plan.firstJson)}</pre></details>
    <p class="section-label">Second update (a day or more later)</p>` : '';
  return `${missing}${first}<div class="chain-list">${plan.final.map(item).join('')}</div>
    <details class="more"><summary>As hsd JSON (hsw-rpc sendupdate)</summary><pre class="code">${esc(plan.finalJson)}</pre></details>
    <p class="small muted">GLUE4 is a nameserver and its address in one: no separate NS records are needed. Bob replaces all the name's records with what you enter, so keep any other records (like TXT) you have there. ${plan.first ? '' : 'Run the checks to see whether another DS (your old host\'s) is on chain now.'}</p>`;
}

function wireZone(zone) {
  const name = zone.name;
  const form = document.getElementById('record-form');
  const type = document.getElementById('rf-type');
  const hint = document.getElementById('rf-hint');
  const cancel = document.getElementById('rf-cancel');
  const save = document.getElementById('rf-save');
  const field = id => document.getElementById(id);
  type.onchange = () => (hint.textContent = TYPE_HINTS[type.value]);
  const reset = () => {
    form.reset();
    field('rf-id').value = '';
    hint.textContent = TYPE_HINTS[type.value];
    cancel.hidden = true;
    save.innerHTML = `${icon('plus')}Add record`;
    for (const row of document.querySelectorAll('tr.editing')) row.classList.remove('editing');
  };
  cancel.onclick = reset;
  form.onsubmit = event => {
    event.preventDefault();
    const id = field('rf-id').value;
    const body = {name: field('rf-name').value, type: type.value, value: field('rf-value').value, ttl: field('rf-ttl').value};
    busy(save, async () => {
      if (id) await api('PUT', `${zoneUrl(name)}/records/${encodeURIComponent(id)}`, body);
      else await api('POST', `${zoneUrl(name)}/records`, body);
      toast(id ? 'Record saved. Knot re-signed the zone.' : 'Record added. Knot signed it.');
      await refresh();
      renderZone(name);
    });
  };
  for (const button of app.querySelectorAll('[data-edit]')) {
    button.onclick = () => {
      const record = zone.records.find(r => r.id === button.dataset.edit);
      field('rf-id').value = record.id;
      field('rf-name').value = record.name;
      type.value = record.type;
      field('rf-value').value = record.value;
      field('rf-ttl').value = record.ttl || '';
      hint.textContent = TYPE_HINTS[record.type];
      cancel.hidden = false;
      save.innerHTML = `${icon('check')}Save record`;
      for (const row of document.querySelectorAll('tr.editing')) row.classList.remove('editing');
      button.closest('tr').classList.add('editing');
      field('rf-value').focus();
    };
  }
  for (const button of app.querySelectorAll('[data-delete]')) {
    button.onclick = () => busy(button, async () => {
      await api('DELETE', `${zoneUrl(name)}/records/${encodeURIComponent(button.dataset.delete)}`);
      toast('Record removed.');
      await refresh();
      renderZone(name);
    });
  }

  for (const button of app.querySelectorAll('[data-approve]')) {
    button.onclick = () => busy(button, async () => {
      await api('POST', `${zoneUrl(name)}/pending/${encodeURIComponent(button.dataset.approve)}/approve`);
      toast('Approved. Knot signed the record.');
      await refresh();
      renderZone(name);
    }, 'Approving…');
  }
  for (const button of app.querySelectorAll('[data-reject]')) {
    button.onclick = () => busy(button, async () => {
      await api('DELETE', `${zoneUrl(name)}/pending/${encodeURIComponent(button.dataset.reject)}`);
      toast('Rejected.');
      await refresh();
      renderZone(name);
    });
  }

  document.getElementById('import-fetch').onclick = event => busy(event.currentTarget, async () => {
    const found = await api('POST', `${zoneUrl(name)}/import`, {server: field('import-server').value, names: field('import-names').value});
    showImport(name, found);
  }, 'Asking…');
  document.getElementById('import-compare').onclick = event => busy(event.currentTarget, async () => {
    const result = await api('POST', `${zoneUrl(name)}/compare`, {server: field('import-server').value});
    showCompare(result);
  }, 'Comparing…');

  if (checkResults[name]) showChecks(checkResults[name]);
  document.getElementById('run-checks').onclick = event => busy(event.currentTarget, async () => {
    const result = await api('POST', `${zoneUrl(name)}/checks`);
    checkResults[name] = result.checks;
    await refresh();
    // The chain's DS may have changed the on-chain plan
    await renderZone(name);
  }, 'Checking…');

  document.getElementById('remove-zone').onclick = () => {
    const box = document.getElementById('remove-confirm');
    box.innerHTML = `<div class="confirm"><p>Remove ${esc(name)} from Arrel? If the chain points at your nameservers, the name stops resolving.</p>
      <button type="button" class="danger solid" id="remove-yes">Remove</button></div>`;
    document.getElementById('remove-yes').onclick = event => busy(event.currentTarget, async () => {
      await api('DELETE', zoneUrl(name));
      await refresh();
      toast(`${name} removed.`);
      location.hash = '#/';
    });
  };
}

function showImport(name, found) {
  const box = document.getElementById('import-result');
  const how = found.method === 'axfr' ? 'by zone transfer (the whole zone)' : `by asking for ${plural(found.names.length, 'name')} (the server refused a zone transfer)`;
  const rows = found.records.map((r, i) => `<tr><td><input type="checkbox" data-pick="${i}" ${r.exists ? 'disabled' : 'checked'} aria-label="Import"></td>
    <td class="n">${esc(r.name)}</td><td class="t"><span class="rtype">${r.type}</span></td><td class="v">${esc(r.value)}</td>
    <td class="small">${r.exists ? 'already here' : (r.ttl || '')}</td></tr>`).join('');
  const skipped = found.skipped.length ? `<details class="more"><summary>${plural(found.skipped.length, 'record')} not imported</summary>
    <ul class="small">${found.skipped.map(s => `<li><code>${esc(s.name)} ${esc(s.type)} ${esc(s.value)}</code>: ${esc(s.reason)}</li>`).join('')}</ul></details>` : '';
  box.innerHTML = `<p class="small">${plural(found.records.length, 'record')} found at ${esc(found.server)}, ${how}.</p>
    ${found.records.length ? `<div class="table-wrap"><table class="rr"><thead><tr><th></th><th>Name</th><th>Type</th><th>Value</th><th>TTL</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="actions"><button type="button" class="primary" id="import-apply">${icon('plus')}Add the selected records</button></div>` : ''}${skipped}`;
  const apply = document.getElementById('import-apply');
  if (!apply) return;
  apply.onclick = () => busy(apply, async () => {
    const picked = [...box.querySelectorAll('[data-pick]:checked')].map(input => found.records[Number(input.dataset.pick)]);
    const result = await api('POST', `${zoneUrl(name)}/import/apply`, {records: picked});
    toast(`${plural(result.added.length, 'record')} added${result.failed.length ? `, ${result.failed.length} refused: ${result.failed[0].reason}` : ''}.`, result.failed.length > 0);
    await refresh();
    renderZone(name);
  });
}

const COMPARE = {
  same: ['ok', 'Same'],
  different: ['fail', 'Different'],
  'only-arrel': ['warn', 'Only in Arrel'],
  unreachable: ['warn', 'No answer'],
  'ns1-down': ['fail', 'ns1 did not answer'],
};

function showCompare(result) {
  const box = document.getElementById('import-result');
  if (!result.results.length) {
    box.innerHTML = '<p class="small muted">Add or import records first.</p>';
    return;
  }
  box.innerHTML = `<p class="small">Each name and type Arrel holds, asked of ${esc(result.server)} and of ns1.</p>
    <div class="table-wrap"><table class="rr"><thead><tr><th>Name</th><th>Type</th><th>Result</th><th>${esc(result.server)}</th><th>Arrel</th></tr></thead><tbody>
    ${result.results.map(r => {
      const [cls, label] = COMPARE[r.status];
      return `<tr><td class="n">${esc(r.name)}</td><td class="t"><span class="rtype">${r.type}</span></td><td><span class="status-text ${cls}">${label}</span></td>
        <td class="v small">${esc((r.theirs || [r.error || '']).join('\n'))}</td><td class="v small">${esc((r.ours || []).join('\n'))}</td></tr>`;
    }).join('')}</tbody></table></div>`;
}

function showChecks(list) {
  const box = document.getElementById('checks');
  if (!box) return;
  const passed = list.filter(c => c.status === 'ok').length;
  const counted = list.filter(c => c.status !== 'skip' && c.status !== 'info').length;
  const glyph = {ok: 'check', warn: 'bang', fail: 'x', skip: 'info', info: 'info'};
  box.innerHTML = `<div class="score"><strong>${passed}<span>/${counted}</span></strong><span>passed</span></div>
    <ul class="checks">${list.map(c => `<li><span class="check-icon ${c.status === 'skip' ? 'warn' : c.status}">${icon(glyph[c.status])}</span>
      <span><strong>${esc(c.title)}</strong><span class="detail">${esc(c.detail)}</span></span></li>`).join('')}</ul>`;
}

// ---------- connection ----------

function renderConnection() {
  const s = data.settings;
  const tunnel = s.reach === 'tunnel';
  page(`
    <div class="page-head"><div><h1>Connection</h1><p>Where your nameservers are, and how ns2 reaches this Umbrel.</p></div></div>
    <form class="card stack" id="settings-form">
      <fieldset>
        <legend>How the internet reaches your names</legend>
        <div class="options">
          <label class="option"><span class="option-top"><span class="option-icon">${icon('arrow')}</span><input type="radio" name="reach" value="router"${tunnel ? '' : ' checked'}></span>
            <strong>Router port forward</strong><span class="desc">ns1 (this Umbrel) and ns2 both answer the internet. Your home IP goes on chain.</span></label>
          <label class="option"><span class="option-top"><span class="option-icon">${icon('chain')}</span><input type="radio" name="reach" value="tunnel"${tunnel ? ' checked' : ''}></span>
            <strong>Tailscale tunnel</strong><span class="desc">Nothing forwarded, home IP private (like Castell's VPS tunnel). Only ns2 is public; it copies the zones over Tailscale.</span></label>
        </div>
      </fieldset>
      <div class="grid-fields">
        <label class="field" for="s-vps">Public server IP (ns2)<span class="hint">The rented server's public IPv4 (it can be Castell's). On chain as ns2's GLUE4.</span>
          <input type="text" id="s-vps" value="${esc(s.vpsIp)}" placeholder="198.51.100.20" spellcheck="false"></label>
        <label class="field" for="s-home" data-mode="router">Home IP (ns1)<span class="hint">Your fixed public IPv4. On chain as ns1's GLUE4.</span>
          <input type="text" id="s-home" value="${esc(s.homeIp)}" placeholder="203.0.113.7" spellcheck="false"></label>
        <label class="field" for="s-port" data-mode="router">Port ns2 reaches ns1 on<span class="hint">The external port your router forwards: 53.</span>
          <input type="number" id="s-port" value="${esc(s.primaryPort)}" min="1" max="65535"></label>
        <label class="field" for="s-utun" data-mode="tunnel">This Umbrel's Tailscale address<span class="hint">100.x.y.z, from the Tailscale app on the Umbrel.</span>
          <input type="text" id="s-utun" value="${esc(s.umbrelTunnelIp)}" placeholder="100.101.102.103" spellcheck="false"></label>
        <label class="field" for="s-vtun" data-mode="tunnel">The server's Tailscale address<span class="hint">100.x.y.z: run "tailscale ip -4" on the server.</span>
          <input type="text" id="s-vtun" value="${esc(s.vpsTunnelIp)}" placeholder="100.104.105.106" spellcheck="false"></label>
      </div>
      <div class="grid-fields">
        <label class="field" for="s-import">Current DNS host's nameserver<span class="hint">For importing and comparing records.</span>
          <input type="text" id="s-import" value="${esc(s.importServer)}" spellcheck="false"></label>
        <label class="field" for="s-resolver">Handshake resolver<span class="hint">Validating, to read the chain. Dit on this Umbrel: host.docker.internal:5300.</span>
          <input type="text" id="s-resolver" value="${esc(s.resolver)}" spellcheck="false"></label>
      </div>
      <div class="actions"><button type="submit" class="primary">${icon('check')}Save</button></div>
    </form>

    ${tunnel ? `<div class="card">
      <h2>Through Tailscale</h2>
      <p class="lead">ns1 is a hidden primary: nothing on your router changes, and your home IP is never on chain.</p>
      <div class="route"><div><span class="k">ns2 · public server</span><span class="v">${esc(s.vpsTunnelIp || '100.x')}</span><span class="small muted">copies the zones (TCP)</span></div>
        <div class="arrow">${icon('arrow')}</div>
        <div><span class="k">This Umbrel</span><span class="v">${esc(s.umbrelTunnelIp || '100.x')}:${esc(s.tunnelPort)}</span><span class="small muted">sends NOTIFY back to ns2's port 53</span></div></div>
      <ul class="small">
        <li>Remove any router forward to port ${data.dnsHostPort}: it is not needed.</li>
        <li>Only ns2 goes on chain, so your names depend on that server (as your Castell sites already do). ns2 keeps serving valid answers for 7 to 14 days if this Umbrel is offline.</li>
        <li>If your Tailscale access rules restrict traffic, the Public server page lists the two rules to add.</li>
      </ul>
    </div>` : `<div class="card">
      <h2>Your router</h2>
      <p class="lead">Forward port 53 from the internet to Arrel's DNS port on this Umbrel, for both UDP and TCP.</p>
      <div class="route"><div><span class="k">Internet (WAN)</span><span class="v">${esc(s.homeIp || 'your IP')}:53</span><span class="small muted">UDP and TCP</span></div>
        <div class="arrow">${icon('arrow')}</div>
        <div><span class="k">This Umbrel</span><span class="v">&lt;Umbrel LAN IP&gt;:${data.dnsHostPort}</span><span class="small muted">UDP and TCP</span></div></div>
      <ul class="small">
        <li>Arrel's Knot is authoritative only: it answers for your names and refuses everything else, so it is safe to expose. Each name's checks test this.</li>
        <li><strong>Never forward Dit's ports</strong> (53, 5300 on the Umbrel): Dit is a resolver for your home only.</li>
        <li>Give the Umbrel a fixed LAN address in the router (a DHCP reservation), so the forward keeps working.</li>
        <li>Checking ns1 at your public IP from inside your home fails on routers without hairpin NAT. ns2 having the current zone proves the forward works.</li>
      </ul>
    </div>`}
    ${appsCard()}`);
  wireApps();
  const form = document.getElementById('settings-form');
  const showMode = () => {
    const mode = form.querySelector('input[name=reach]:checked').value;
    for (const el of form.querySelectorAll('[data-mode]')) el.hidden = el.dataset.mode !== mode;
  };
  for (const radio of form.querySelectorAll('input[name=reach]')) radio.onchange = showMode;
  showMode();
  form.onsubmit = event => {
    event.preventDefault();
    const v = id => document.getElementById(id).value;
    busy(form.querySelector('button[type=submit]'), async () => {
      await api('PUT', '/api/settings', {
        reach: form.querySelector('input[name=reach]:checked').value,
        homeIp: v('s-home'), vpsIp: v('s-vps'), primaryPort: Number(v('s-port')),
        umbrelTunnelIp: v('s-utun'), vpsTunnelIp: v('s-vtun'),
        importServer: v('s-import'), resolver: v('s-resolver'),
      });
      await refresh();
      toast('Saved. Knot reloaded the zones.');
      renderConnection();
    });
  };
}

// Pairing Clau (and later other apps on this Umbrel)
let shownCode = null;
function appsCard() {
  const rows = data.apps.map(a => `<div class="app-row">
      <div><strong>${esc(a.label)}</strong>
        <div class="small muted">${a.paired ? `Paired ${new Date(a.pairedAt).toLocaleDateString()}${a.lastUsed ? `, last sent records ${new Date(a.lastUsed).toLocaleString()}` : ', no records sent yet'}` : 'Not paired'}</div></div>
      <div class="actions">${a.paired ? `<button type="button" data-pair="${esc(a.id)}">${icon('refresh')}New code</button>
        <button type="button" class="danger" data-unpair="${esc(a.id)}">Unpair</button>` : `<button type="button" class="primary" data-pair="${esc(a.id)}">${icon('chain')}Pair</button>`}</div>
    </div>
    ${shownCode && shownCode.id === a.id ? `<div class="pair-code"><p><strong>Paste this code into ${esc(a.label)}'s Settings → Arrel.</strong> Arrel shows it only now; a new code replaces it.</p>
      ${codeBlock(shownCode.code)}<p class="small muted">${esc(a.label)} reaches Arrel at <code>${esc(data.appAddress)}</code> on the Umbrel's internal network: no port is opened.</p></div>` : ''}`).join('');
  return `<div class="card">
    <h2>Apps that publish records</h2>
    <p class="lead">Clau can put its sign-in records here itself: its sign-in address (<code>_idmanager</code>) and Nostr key (<code>_nostr</code>) go live at once.
      A new <strong>passkey</strong> (<code>…._auth</code>) waits for your approval on the name's page. The code allows only those names, never A, NS or DS records.</p>
    ${rows}
  </div>`;
}

function wireApps() {
  for (const button of app.querySelectorAll('[data-pair]')) {
    button.onclick = () => busy(button, async () => {
      const result = await api('POST', `/api/apps/${button.dataset.pair}/pair`);
      shownCode = {id: button.dataset.pair, code: result.code};
      await refresh();
      renderConnection();
      shownCode = null;
    });
  }
  for (const button of app.querySelectorAll('[data-unpair]')) {
    button.onclick = () => busy(button, async () => {
      await api('DELETE', `/api/apps/${button.dataset.unpair}`);
      toast('Unpaired. Its records stay in your zones.');
      await refresh();
      renderConnection();
    });
  }
}

// ---------- ns2 ----------

async function renderNs2() {
  const kit = await api('GET', '/api/ns2');
  const files = kit.ready ? Object.entries(kit.files) : [];
  const downloads = {'docker-compose.yml': 'compose', 'knot.conf': 'conf', 'README.md': 'readme'};
  page(`
    <div class="page-head"><div><h1>Public server (ns2)</h1>
      <p>A small rented server runs Knot as a secondary: it serves a signed copy of every zone, fed by ns1 with a transfer key (TSIG). It never gets the DNSSEC key.</p></div></div>
    ${kit.ready ? '' : `<div class="card banner"><span class="banner-icon info">${icon('info')}</span><div class="banner-body"><h2>Not ready yet</h2>
      <p>Fill in ${esc(kit.missing.join(', '))} (<a href="#/connection">Connection</a>, <a href="#/add">Add a name</a>).</p></div></div>`}
    <div class="route"><div><span class="k">ns1 · this Umbrel${kit.tunnel ? ' · hidden, over Tailscale' : ''}</span><span class="v">${esc(kit.primary.ip || '—')}:${esc(kit.primary.port)}</span><span class="small muted">signs, sends NOTIFY</span></div>
      <div class="arrow">${icon('arrow')}</div>
      <div><span class="k">ns2 · public server</span><span class="v">${esc(kit.vpsIp || '—')}:53</span><span class="small muted">${kit.tunnel ? `copies over Tailscale (${esc(kit.vpsTunnelIp || '100.x')}), serves` : 'transfers over TSIG, serves'}</span></div></div>
    <div class="card"><h2>Steps</h2>
      <ol class="plain">${kit.steps.map(step => `<li><strong>${esc(step.title)}.</strong> ${esc(step.text)}${step.code ? codeBlock(step.code) : ''}</li>`).join('')}</ol></div>
    ${files.map(([file, text]) => `<div class="card"><div class="card-head"><h2 class="mono">${esc(file)}</h2>
      <a class="button" href="/api/ns2/download/${downloads[file]}">${icon('download')}Download</a></div>
      ${file === 'knot.conf' ? '<p class="lead">Holds the transfer key: keep it private.</p>' : ''}${codeBlock(text)}</div>`).join('')}`);
}

// ---------- log ----------

async function renderLog() {
  const {lines} = await api('GET', '/api/log');
  page(`
    <div class="page-head"><div><h1>Knot log</h1><p>The last ${lines.length} lines from knotd.</p></div>
      <button type="button" id="log-refresh">${icon('refresh')}Refresh</button></div>
    <div class="card"><pre class="code log" id="log">${esc(lines.join('\n') || 'Nothing yet.')}</pre></div>`);
  const pre = document.getElementById('log');
  pre.scrollTop = pre.scrollHeight;
  document.getElementById('log-refresh').onclick = () => renderLog();
}

// ---------- routing ----------

async function route() {
  const hash = location.hash || '#/';
  const match = /^#\/zone\/(.+)$/.exec(hash);
  const changed = hash !== currentRoute;
  currentRoute = hash;
  closeMenu();
  try {
    // Knot, the zones and their checks may have changed since the last page
    await refresh();
    if (match) await renderZone(decodeURIComponent(match[1]));
    else if (hash === '#/add') renderAdd();
    else if (hash === '#/connection') renderConnection();
    else if (hash === '#/ns2') await renderNs2();
    else if (hash === '#/log') await renderLog();
    else renderOverview();
  } catch (e) {
    if (data) toast(e.message, true);
    else app.innerHTML = `<div class="card banner attention"><span class="banner-icon fail">${icon('alert')}</span>
      <div class="banner-body"><h2>Arrel could not load</h2><p>${esc(e.message)}</p></div></div>`;
  }
  if (changed) {
    window.scrollTo(0, 0);
    app.focus({preventScroll: true});
  }
}

// ---------- menu and theme ----------

const menuButton = document.getElementById('menu-button');
const side = document.getElementById('side');
function closeMenu() {
  side.classList.remove('open');
  menuButton.setAttribute('aria-expanded', 'false');
  menuButton.setAttribute('aria-label', 'Open menu');
}
menuButton.onclick = () => {
  const open = !side.classList.contains('open');
  side.classList.toggle('open', open);
  menuButton.setAttribute('aria-expanded', String(open));
  menuButton.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
};

const themeToggle = document.getElementById('theme-toggle');
function showTheme() {
  const dark = document.documentElement.dataset.theme === 'dark';
  themeToggle.innerHTML = dark ? `${icon('sun')}Light mode` : `${icon('moon')}Dark mode`;
}
themeToggle.onclick = () => {
  const dark = document.documentElement.dataset.theme !== 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  try {
    localStorage.setItem('arrel-theme', dark ? 'dark' : 'light');
  } catch (e) {
    // private window or blocked storage: the choice lasts until the page closes
  }
  showTheme();
};

// ---------- start ----------

showTheme();
window.addEventListener('hashchange', route);
route();
