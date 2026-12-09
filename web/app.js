'use strict';
const token = document.querySelector('meta[name="guard-token"]').content;
const $ = selector => document.querySelector(selector);

const STATES = {
  ready:       {label: 'Ready to release',      order: 0, group: 'review'},
  blocked:     {label: 'Blocked',               order: 1, group: 'review'},
  releasing:   {label: 'Copying to Downloads',  order: 2, group: 'review'},
  scanning:    {label: 'Scanning',              order: 3, group: 'active'},
  downloading: {label: 'Downloading',           order: 4, group: 'active'},
  paused:      {label: 'Paused',                order: 5, group: 'active'},
  released:    {label: 'Released',              order: 6, group: 'released'},
};
const CHECKS = [
  ['docker', 'Docker with Compose', () => 'Run ./install.sh, or: sudo pacman -S docker docker-compose && sudo systemctl enable --now docker.socket'],
  ['tun', 'WireGuard tunnel device', () => 'sudo modprobe tun'],
  ['clamav', 'ClamAV virus scanner', () => 'Run ./install.sh, or: sudo pacman -S clamav'],
  ['signatures', 'Current virus signatures', () => 'sudo systemctl enable --now clamav-freshclam.service'],
  ['profiles', 'A Mullvad WireGuard profile', () => null],
];

let info = null;
let refreshing = false;
let stopped = false;
let filter = ['all', 'active', 'review', 'released'].includes(location.hash.slice(1))
  ? location.hash.slice(1) : localStorage.getItem('torrent-guard-filter') || 'all';
const cards = new Map();
let revealIp = localStorage.getItem('torrent-guard-reveal-ip') === '1';

/* ---------- helpers ---------- */
function el(tag, className = '', text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function bytes(number) {
  if (!Number.isFinite(number) || number <= 0) return '0 B';
  const unit = Math.min(Math.floor(Math.log(number) / Math.log(1024)), 4);
  return (number / 1024 ** unit).toFixed(unit ? 1 : 0) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][unit];
}
function duration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0 || seconds > 604800) return '—';
  if (seconds < 60) return '< 1 min';
  if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ${Math.ceil(seconds % 3600 / 60)} min`;
  return `${Math.floor(seconds / 86400)} d ${Math.ceil(seconds % 86400 / 3600)} h`;
}
function age(hours) {
  if (hours == null) return 'missing';
  if (hours < 1) return 'updated < 1 h ago';
  if (hours < 48) return `updated ${Math.round(hours)} h ago`;
  return `${Math.round(hours / 24)} days old`;
}
const connected = () => !!info && info.vpn === 'running' && info.rpc;

let toastTimer;
function toast(text, error = false) {
  const box = $('#toast');
  box.textContent = text;
  box.className = 'show' + (error ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.className = error ? 'error' : ''; }, error ? 9000 : 5000);
}

async function api(path, data) {
  const options = data === undefined ? {} : {
    method: 'POST', headers: {'Content-Type': 'application/json', 'X-Guard-Token': token}, body: JSON.stringify(data)};
  const response = await fetch('/api/' + path, options);
  let body = {};
  try { body = await response.json(); } catch { /* empty or non-JSON answer */ }
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status}).`);
  return body;
}

/** Run an API action from a button: disable it, report the outcome, refresh. */
async function action(button, path, data, success) {
  if (button) button.disabled = true;
  try {
    const result = await api(path, data);
    if (success) toast(typeof success === 'function' ? success(result) : success);
    await refresh(true);
    return result;
  } catch (error) {
    toast(error.message, true);
    if (button) button.disabled = false;
    return null;
  }
}

/** Themed replacement for confirm()/prompt(). Resolves to true, the entered text, or null. */
/** With `alt`, a second choice button resolves to 'alt'. */
function ask({title, body = '', confirm = 'OK', danger = false, input = null, alt = null}) {
  const dialog = $('#dialog'), field = $('#dialog-input'), ok = $('#dialog-ok'), second = $('#dialog-alt');
  second.hidden = !alt;
  second.textContent = alt || '';
  $('#dialog-title').textContent = title;
  $('#dialog-body').textContent = body;
  field.hidden = input === null;
  field.value = input ?? '';
  ok.textContent = confirm;
  ok.className = 'btn ' + (danger ? 'danger' : 'primary');
  dialog.returnValue = '';
  dialog.showModal();
  if (input !== null) field.select(); else ok.focus();
  return new Promise(resolve => {
    dialog.onclose = () => resolve(dialog.returnValue === 'ok' ? (input !== null ? field.value : true)
      : dialog.returnValue === 'alt' ? 'alt' : null);
  });
}
$('#dialog-cancel').onclick = () => $('#dialog').close('');

/* ---------- download cards ---------- */
function stat(label, value) {
  const span = el('span', '', label + ' ');
  span.append(el('b', '', value));
  return span;
}

function renderItem(item) {
  const meta = STATES[item.state] || {label: item.state};
  const box = el('article', 'download ' + item.state);
  const head = el('div', 'download-head');
  const name = el('div', 'download-name', item.name);
  name.title = item.name;
  head.append(name, el('span', 'badge', meta.label));
  box.append(head);

  const percent = Math.round((item.progress || 0) * 100);
  const row = el('div', 'progress-row');
  const bar = el('div', 'progress'), fill = el('span');
  fill.style.width = `${percent}%`;
  bar.append(fill);
  row.append(bar, el('span', 'percent', `${percent}%`));
  box.append(row);

  const stats = el('div', 'stats');
  const size = item.size ? `${bytes(item.downloaded)} / ${bytes(item.size)}` : 'Fetching metadata…';
  if (item.state === 'downloading') {
    stats.append(stat('↓', `${bytes(item.speed)}/s`), stat('Size', size),
                 stat('Peers', `${item.peers || 0}${item.active_peers ? ` (${item.active_peers} sending)` : ''}`),
                 stat('ETA', duration(item.eta)));
    stats.firstChild.classList.add('speed');
  } else {
    stats.append(stat('Size', item.state === 'paused' ? size : bytes(item.size)));
  }
  box.append(stats);

  if (item.state === 'released' && item.destination) box.append(el('p', 'message path', '→ ' + item.destination));
  else if (item.report) box.append(el('p', 'message', item.report));

  const actions = el('div', 'actions');
  const button = (label, cls, handler, disabled = false, title = '') => {
    const node = el('button', 'btn small ' + cls, label);
    node.type = 'button';
    node.disabled = disabled;
    if (title) node.title = title;
    node.onclick = () => handler(node);
    actions.append(node);
    return node;
  };
  if (item.state === 'downloading') {
    button('Pause', 'ghost', node => action(node, 'pause', {hash: item.hash}, 'Download paused.'));
  }
  if (item.state === 'paused') {
    const blocked = !connected() || !!info.busy;
    button('Resume', 'primary', node => action(node, 'resume', {hash: item.hash}, 'Download resumed through the VPN.'),
           blocked, blocked ? 'Connect the VPN first.' : '');
  }
  if (item.state === 'ready') {
    button('Release to Downloads', 'success', async node => {
      const ok = await ask({title: 'Release to Downloads?',
        body: `“${item.name}” will be copied to your Downloads folder.\n\nClamAV found nothing, but no scanner can guarantee that a file is safe. Be careful with programs and scripts.`,
        confirm: 'Release'});
      if (ok) action(node, 'release', {hash: item.hash}, result => 'Released to ' + result.destination);
    });
  }
  if (item.state === 'blocked' && !item.too_large) {
    button('Retry scan', 'ghost', node => action(node, 'retry', {hash: item.hash}, 'Scanning again.'));
  }
  if (item.state === 'released') {
    button('Open folder', 'ghost', node => action(node, 'open', {hash: item.hash}));
  }
  if (item.state !== 'scanning' && item.state !== 'releasing') {
    const remove = el('button', 'link', item.state === 'released' ? 'Remove from list' : 'Delete');
    remove.type = 'button';
    remove.onclick = async () => {
      const released = item.state === 'released';
      const ok = await ask({
        title: released ? 'Remove from the list?' : 'Delete this download?',
        body: released ? 'The files in Downloads are kept.' : `The quarantined data of “${item.name}” is deleted. This cannot be undone.`,
        confirm: released ? 'Remove' : 'Delete', danger: !released});
      if (ok) action(remove, 'remove', {hash: item.hash}, released ? 'Removed from the list.' : 'Deleted from quarantine.');
    };
    actions.append(remove);
  }
  if (actions.childElementCount) box.append(actions);
  return box;
}

function renderList() {
  const items = info.torrents.map((item, index) => ({...item, index}));
  const counts = {all: items.length, active: 0, review: 0, released: 0};
  for (const item of items) counts[(STATES[item.state] || {}).group || 'active']++;
  for (const key of Object.keys(counts)) $('#count-' + key).textContent = counts[key];
  for (const tab of document.querySelectorAll('#tabs button')) tab.classList.toggle('active', tab.dataset.filter === filter);

  const shown = items
    .filter(item => filter === 'all' || (STATES[item.state] || {}).group === filter)
    .sort((a, b) => ((STATES[a.state] || {}).order ?? 9) - ((STATES[b.state] || {}).order ?? 9) || b.index - a.index);

  // Reuse unchanged cards so focus, hover and running animations survive the refresh.
  const context = JSON.stringify([connected(), info.busy]);
  const nodes = shown.map(item => {
    const key = JSON.stringify(item) + context;
    const cached = cards.get(item.hash);
    if (cached && cached.key === key) return cached.node;
    const node = renderItem(item);
    cards.set(item.hash, {key, node});
    return node;
  });
  for (const hash of cards.keys()) if (!items.some(item => item.hash === hash)) cards.delete(hash);

  const list = $('#downloads');
  if (!nodes.length) {
    const empty = el('div', 'empty');
    if (!items.length) {
      empty.append(el('strong', '', connected() ? 'Ready for your first download' : 'No downloads yet'),
        connected() ? 'Paste a magnet link (Ctrl+V works anywhere) or drop a .torrent file.'
                    : 'Connect the VPN on the right, then add a magnet link or .torrent file.');
    } else {
      empty.append('Nothing in this view.');
    }
    list.replaceChildren(empty);
  } else if (nodes.length !== list.children.length || nodes.some((node, i) => list.children[i] !== node)) {
    list.replaceChildren(...nodes);
  }

  const paused = items.filter(item => item.state === 'paused' && !item.resume_after_connect).length;
  $('#resume-all').hidden = paused < 2;
  $('#resume-all').disabled = !connected() || !!info.busy;
  $('#clear-released').hidden = counts.released < 2 || !['all', 'released'].includes(filter);
  $('#stage-download').textContent = items.filter(item => ['downloading', 'paused'].includes(item.state)).length;
  $('#stage-scan').textContent = items.filter(item => item.state === 'scanning').length;
  $('#stage-review').textContent = items.filter(item => ['ready', 'blocked', 'releasing'].includes(item.state)).length;
}

/* ---------- sidebar ---------- */
function renderProfiles() {
  const selector = $('#profiles'), search = $('#profile-filter');
  const selected = selector.value || info.active;
  const query = search.value.trim().toLowerCase();
  search.hidden = info.profiles.length < 8;
  const shown = info.profiles.filter(p => !query || p.name.toLowerCase().includes(query) || p.id === selected);
  const key = JSON.stringify([shown, info.active]);
  if (selector.dataset.key !== key) {
    selector.dataset.key = key;
    selector.replaceChildren();
    if (!info.profiles.length) selector.add(new Option('No profiles imported yet', ''));
    for (const p of shown) selector.add(new Option(p.name + (p.id === info.active ? '  · last used' : ''), p.id));
    if (selected && shown.some(p => p.id === selected)) selector.value = selected;
  }
  $('#profile-count').textContent = info.profiles.length ? `${info.profiles.length} profile${info.profiles.length === 1 ? '' : 's'}` : '';
  $('#rename-profile').disabled = $('#delete-profile').disabled = !selector.value || !!info.busy;
  $('#delete-all-profiles').disabled = info.profiles.length < 2 || !!info.busy;
  updateConnectButton();
}

/** Connection name of a VPN on this computer that already uses the profile's Mullvad key. */
function sharedWith(id) {
  return (info?.shared_key || {})[id];
}

function updateConnectButton() {
  const apply = $('#apply'), selected = $('#profiles').value;
  const shared = sharedWith(selected), note = $('#key-note');
  note.hidden = !shared;
  if (shared) {
    note.replaceChildren(el('b', '', 'Key already in use. '),
      `This profile uses the same Mullvad key as “${shared}” on this computer. Two tunnels with one key do not work reliably. `,
      'Create a separate device at ');
    const link = el('a', '', 'mullvad.net');
    link.href = 'https://mullvad.net/account/wireguard-config';
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    note.append(link, ' (WireGuard configuration → Generate key) and import it.');
  }
  if (info.busy === 'connecting') { apply.textContent = 'Connecting…'; apply.disabled = true; return; }
  const live = connected();
  apply.textContent = live ? 'Switch' : 'Connect';
  apply.disabled = !!info.busy || !selected || (live && selected === info.active);
}

function renderVpn() {
  const live = connected();
  const state = info.busy ? 'busy' : live ? 'online' : 'offline';
  const exit = info.exit;
  const place = exit ? [exit.city, exit.country].filter(Boolean).join(', ') : '';
  const pill = $('#pill');
  pill.className = 'pill ' + state;
  $('#pill span').textContent = info.busy === 'connecting' ? 'Connecting…' : info.busy === 'disconnecting' ? 'Disconnecting…'
    : live ? `Protected${place ? ' · ' + place : ''}` : 'VPN off';
  $('#vpn-dot').className = 'dot ' + state;
  $('.vpn-card').dataset.state = state;
  $('#vpn-label').textContent = info.busy === 'connecting' ? 'Connecting…' : info.busy === 'disconnecting' ? 'Disconnecting…'
    : live ? 'Protected tunnel active' : 'Not connected';
  $('#vpn-description').textContent =
    info.busy === 'connecting' ? 'Confirm the password prompt. The first start downloads the containers and can take a few minutes.'
    : live ? 'All torrent traffic stays inside WireGuard. If the tunnel drops, the client has no network.'
    : info.profiles.length ? 'Choose a profile and connect. Downloads only run inside the tunnel.'
    : 'Import your Mullvad WireGuard configuration (.conf or .zip) to get started.';
  renderRoute(state, live, exit);
  $('#disconnect').disabled = !!info.busy || !info.containers;
  renderProfiles();

  const add = $('#add');
  add.disabled = !live;
  add.title = live ? '' : 'Connect the VPN first.';
  const hint = $('#add-hint');
  hint.classList.toggle('warn', !live);
  if (!live) hint.textContent = 'Connect the VPN to add downloads. Nothing is downloaded outside the tunnel.';
  else hint.replaceChildren('Tip: press ', el('kbd', '', 'Ctrl'), '+', el('kbd', '', 'V'),
    ' anywhere to add a copied magnet link, or drop a .torrent file onto this window.');
}

/** Hide the middle of the real address so it does not end up in screenshots or screen shares. */
function maskIp(ip) {
  if (ip.includes(':')) return ip.split(':').slice(0, 2).join(':') + ':•••:•••';
  return ip.split('.').slice(0, 2).concat('•••', '•••').join('.');
}

function describe(where) {
  return where ? [[where.city, where.country].filter(Boolean).join(', '), where.organization].filter(Boolean).join(' · ') : '';
}

function renderRoute(state, live, exit) {
  const home = info.home || {enabled: false}, leak = !!info.leak;
  $('#route').className = `route ${state}${leak ? ' leak' : ''}`;

  const reveal = $('#reveal-ip');
  reveal.hidden = !home.ip;
  reveal.setAttribute('aria-pressed', String(revealIp));
  reveal.title = revealIp ? 'Hide address' : 'Show full address';
  $('#home-ip').textContent = !home.enabled ? 'Lookup off'
    : home.ip ? (revealIp ? home.ip.ip : maskIp(home.ip.ip)) : home.pending ? 'Looking up…' : 'Unavailable';
  $('#home-place').textContent = home.enabled ? describe(home.ip)
    : 'Your real address is not looked up.';
  const toggle = $('#home-toggle');
  toggle.textContent = home.enabled ? 'Turn off' : 'Turn on';
  toggle.title = home.enabled ? 'Stop asking ipinfo.io for your real public address'
    : 'Ask ipinfo.io for your real public address (on start and after each disconnect)';

  $('#tunnel-label').textContent = leak ? 'Tunnel active · exit matches this computer'
    : info.busy === 'connecting' ? 'Building the WireGuard tunnel…'
    : live ? 'Encrypted by WireGuard' : 'Not protected · torrent client offline';
  $('#exit-ip').textContent = live ? (exit ? exit.ip : 'Checking…') : '—';
  $('#exit-place').textContent = live ? describe(exit) : 'Connect a profile to get a VPN address.';
  $('#leak').hidden = !leak;
}

function renderChecks() {
  const checks = info.checks || {};
  const ok = {...checks, signatures: checks.signatures != null && checks.signatures <= 48};
  const missing = CHECKS.filter(([key]) => !ok[key]);
  $('#setup').hidden = !missing.length;
  if (!missing.length) return;
  $('#setup-progress').textContent = `${CHECKS.length - missing.length} of ${CHECKS.length} done`;
  $('#checklist').replaceChildren(...CHECKS.map(([key, label, fix]) => {
    const li = el('li', ok[key] ? 'done' : 'todo');
    const text = el('div');
    text.append(el('strong', '', label));
    if (!ok[key]) {
      if (key === 'profiles') text.append(el('small', '', 'Create one at mullvad.net → Account → WireGuard configuration, then use “Import .conf / .zip” or drop the file here.'));
      else if (key === 'signatures' && checks.signatures != null) text.append(el('small', '', `Signatures are ${age(checks.signatures)}; scans need them younger than 48 h.`));
      const command = fix();
      if (command) {
        const code = el('code', '', command);
        code.title = 'Click to copy';
        code.onclick = () => navigator.clipboard?.writeText(command).then(() => toast('Command copied.'));
        text.append(code);
      }
    }
    li.append(el('span', '', ok[key] ? '✓' : '•'), text);
    return li;
  }));
}

function usage(id, value) {
  $(id).textContent = value ? `${value.cpu.toFixed(1)}% · ${bytes(value.memory)}` : '—';
}

function renderUsage() {
  const data = info.usage || {};
  usage('#usage-vpn', data.vpn);
  usage('#usage-torrent', data.torrent);
  usage('#usage-app', data.app);
  usage('#usage-scanner', data.scanner);
  if (!data.scanner) $('#usage-scanner').textContent = 'Idle';
  $('#scanner-backend').textContent = info.scanner_backend ? '· ' + info.scanner_backend : '· missing';
  const hours = (info.checks || {}).signatures;
  const signatures = $('#usage-signatures');
  signatures.textContent = age(hours);
  signatures.className = hours == null || hours > 48 ? 'bad' : hours > 30 ? 'warn' : '';
  $('#usage-quarantine').textContent = data.quarantine == null ? '—' : bytes(data.quarantine);
  $('#usage-snapshots').textContent = data.snapshots == null ? '—' : bytes(data.snapshots);
  const down = info.torrents.reduce((sum, item) => sum + (item.speed || 0), 0);
  const up = info.torrents.reduce((sum, item) => sum + (item.upload_speed || 0), 0);
  $('#usage-network').textContent = `${bytes(down)}/s · ${bytes(up)}/s`;

  const scanning = info.torrents.some(item => item.state === 'scanning' || item.state === 'releasing');
  $('#shutdown').disabled = scanning || !!info.busy;
  $('#shutdown-note').textContent = scanning ? 'Wait for the running scan or release to finish.'
    : info.containers ? 'Running downloads pause and need a manual resume next time.' : 'Nothing is running; no password needed.';
  $('#version').textContent = info.version ? 'v' + info.version : '';
}

async function refresh(force = false) {
  if (stopped || (refreshing && !force)) return;
  refreshing = true;
  try {
    info = await api('status');
    renderVpn();
    renderChecks();
    renderList();
    renderUsage();
  } catch {
    $('#pill').className = 'pill offline';
    $('#pill span').textContent = 'Service offline — restart from the app launcher';
  } finally {
    refreshing = false;
  }
}

/* ---------- adding downloads and profiles ---------- */
function readFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.split(',')[1] || '');
    reader.onerror = () => reject(new Error('Could not read the file.'));
    reader.readAsDataURL(file);
  });
}

async function addFile(file) {
  const name = file.name.toLowerCase();
  try {
    if (name.endsWith('.conf') || name.endsWith('.zip')) {
      let replace = false;
      const count = info?.profiles.length || 0;
      if (count) {
        const choice = await ask({title: 'Import WireGuard profiles',
          body: `You already have ${count} profile${count === 1 ? '' : 's'}. Replace them with the profiles from “${file.name}”, or add the new ones to them?\n\nA connected profile is kept until you disconnect.`,
          confirm: 'Replace old profiles', alt: 'Keep and add'});
        if (!choice) return;
        replace = choice === true;
      }
      const result = await api('import', {filename: file.name, data: await readFile(file), replace});
      toast((replace ? `Replaced your profiles with ${result.imported} new one(s)` : `Imported ${result.imported} profile(s)`)
        + (result.duplicates ? `, skipped ${result.duplicates} already imported` : '')
        + (result.kept ? '. The connected profile was kept; delete it after disconnecting' : '') + '.'
        + (result.shared_key ? ' Warning: the key is already used by a VPN on this computer — create a separate device at Mullvad.' : ''), !!result.shared_key);
    } else if (name.endsWith('.torrent')) {
      await api('add', {data: await readFile(file)});
      toast('Torrent added. It downloads into quarantine.');
    } else {
      throw new Error('Drop a .torrent file, or a .conf/.zip WireGuard profile.');
    }
    await refresh(true);
  } catch (error) { toast(error.message, true); }
}

async function addMagnet(magnet) {
  try {
    await api('add', {magnet});
    toast('Magnet link added. Fetching metadata through the VPN…');
    await refresh(true);
    return true;
  } catch (error) { toast(error.message, true); return false; }
}

$('#magnet-form').onsubmit = async event => {
  event.preventDefault();
  const value = $('#magnet').value.trim();
  if (!value) return $('#magnet').focus();
  if (await addMagnet(value)) $('#magnet').value = '';
};
$('#torrent-file').onchange = async event => {
  if (event.target.files[0]) await addFile(event.target.files[0]);
  event.target.value = '';
};
$('#profile-file').onchange = async event => {
  if (event.target.files[0]) await addFile(event.target.files[0]);
  event.target.value = '';
};

// Ctrl+V anywhere (outside text fields) adds a copied magnet link directly.
document.addEventListener('paste', event => {
  if (event.target.closest('input, textarea, dialog')) return;
  const text = (event.clipboardData.getData('text') || '').trim();
  if (text.startsWith('magnet:?')) { event.preventDefault(); addMagnet(text); }
});

// Drop files anywhere on the window.
let dragDepth = 0;
const hasFiles = event => [...(event.dataTransfer?.types || [])].includes('Files');
document.addEventListener('dragenter', event => { if (hasFiles(event)) { dragDepth++; $('#drop-overlay').hidden = false; } });
document.addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; $('#drop-overlay').hidden = true; } });
document.addEventListener('dragover', event => { if (hasFiles(event)) event.preventDefault(); });
document.addEventListener('drop', async event => {
  event.preventDefault();
  dragDepth = 0;
  $('#drop-overlay').hidden = true;
  for (const file of event.dataTransfer.files) await addFile(file);
});

/* ---------- VPN and session ---------- */
$('#profile-filter').oninput = () => info && renderProfiles();
$('#profiles').onchange = () => {
  if (!info) return;
  $('#rename-profile').disabled = $('#delete-profile').disabled = !$('#profiles').value;
  updateConnectButton();
};
$('#apply').onclick = async () => {
  const active = info?.torrents.filter(item => item.state === 'downloading').length || 0;
  if (active && !await ask({title: 'Switch VPN profile?',
    body: `${active} running download(s) pause during the switch and resume automatically on the new connection.`, confirm: 'Switch'})) return;
  const shared = sharedWith($('#profiles').value);
  if (shared && !await ask({title: 'Key already in use',
    body: `This profile uses the same Mullvad key as “${shared}”, which is active on this computer. The connection will probably fail. Use a separate key for Torrent Guard.`,
    confirm: 'Connect anyway', danger: true})) return;
  const button = $('#apply');
  button.disabled = true;
  button.textContent = 'Connecting…';
  setTimeout(() => refresh(true), 300);
  await action(null, 'apply', {id: $('#profiles').value, confirm_active: active > 0}, 'VPN connected. The torrent client is starting.');
};
$('#rename-profile').onclick = async () => {
  const profile = info?.profiles.find(p => p.id === $('#profiles').value);
  if (!profile) return;
  const name = await ask({title: 'Rename profile', body: 'Choose a name you will recognise, e.g. “Vienna – fast”.', confirm: 'Rename', input: profile.name});
  if (name && name.trim() && name.trim() !== profile.name) action(null, 'profile/rename', {id: profile.id, name}, 'Profile renamed.');
};
$('#delete-profile').onclick = async () => {
  const profile = info?.profiles.find(p => p.id === $('#profiles').value);
  if (!profile) return;
  if (await ask({title: 'Delete profile?', body: `“${profile.name}” and its private key are removed from Torrent Guard.`, confirm: 'Delete', danger: true})) {
    $('#profiles').value = '';
    action(null, 'profile/delete', {id: profile.id}, 'Profile deleted.');
  }
};
$('#delete-all-profiles').onclick = async () => {
  const count = info?.profiles.length || 0;
  if (!count) return;
  if (!await ask({title: `Delete all ${count} profiles?`,
    body: 'All WireGuard profiles and their private keys are removed from Torrent Guard. A connected profile is kept until you disconnect.',
    confirm: 'Delete all', danger: true})) return;
  $('#profiles').value = '';
  action(null, 'profile/delete_all', {}, result =>
    `Deleted ${result.deleted} profile(s).` + (result.kept ? ' The connected profile was kept; delete it after disconnecting.' : ''));
};
$('#resume-all').onclick = () => action($('#resume-all'), 'resume_all', {},
  result => `${result.resumed} download(s) resumed` + (result.failed ? `, ${result.failed} could not be resumed` : '') + '.');
$('#clear-released').onclick = async () => {
  if (await ask({title: 'Clear released downloads?', body: 'They are removed from this list. The files in Downloads are kept.', confirm: 'Clear'})) {
    action($('#clear-released'), 'clear_released', {}, result => `${result.removed} entr${result.removed === 1 ? 'y' : 'ies'} removed.`);
  }
};
for (const tab of document.querySelectorAll('#tabs button')) {
  tab.onclick = () => {
    filter = tab.dataset.filter;
    localStorage.setItem('torrent-guard-filter', filter);
    if (info) renderList();
  };
}

async function stopServices(shutdown) {
  const active = info?.torrents.filter(item => item.state === 'downloading').length || 0;
  const body = (shutdown ? 'Stops the VPN, the torrent client and this app.' : 'Stops the VPN and the torrent client. This window stays open.')
    + (active ? `\n\n${active} running download(s) will pause and need a manual resume.` : '')
    + (info?.containers ? '\n\nYou may be asked for your password.' : '');
  if (!await ask({title: shutdown ? 'Safe shutdown?' : 'Disconnect?', body, confirm: shutdown ? 'Shut down' : 'Disconnect'})) return;
  const button = $(shutdown ? '#shutdown' : '#disconnect');
  const result = await action(button, shutdown ? 'shutdown' : 'disconnect', {confirm_active: active > 0},
    shutdown ? null : r => `VPN disconnected${r.paused ? `, ${r.paused} download(s) paused` : ''}.`);
  if (result && shutdown) {
    stopped = true;
    $('#stopped').hidden = false;
    setTimeout(() => window.close(), 1200);
  }
}
$('#disconnect').onclick = () => stopServices(false);
$('#reveal-ip').onclick = () => {
  revealIp = !revealIp;
  localStorage.setItem('torrent-guard-reveal-ip', revealIp ? '1' : '0');
  renderVpn();
};
$('#home-toggle').onclick = event => action(event.currentTarget, 'settings', {home_ip: !info.home.enabled});
$('#shutdown').onclick = () => stopServices(true);

refresh();
setInterval(refresh, 2500);
