// Minimal local OWNER dashboard. Plain HTML/CSS/JS — no framework, no
// Electron, no external resources. VI semantics are applied moderately as
// status glyphs only (not a redefinition of VI MASTER):
//   green = active/confirmed, yellow = unused/attention,
//   red = revoked/destructive, blue = control/navigation, orange = edit/change.
import { createMutationRunner, parseApiResponse } from './mutationRunner.mjs';

const escapeText = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Same alphabet the CSP grammar allows for a nonce-source (base64/base64url).
const NONCE_RE = /^[A-Za-z0-9+/_-]{22,}={0,2}$/;

// backendLabel names the storage the Manager is acting on (local JSON store
// or Durable Objects via the Admin Worker) — never a URL with credentials.
// nonce is the per-response CSP nonce from manager/handler.mjs (M-1): the
// page's own <style> and <script> carry it, so the Content-Security-Policy
// can refuse every other script and style, injected ones included. There is
// no default — a page without a fresh nonce is never rendered.
export function managerPageHtml({ backendLabel = 'local JSON store', nonce } = {}) {
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw new Error('managerPageHtml needs a fresh CSP nonce');
  return `<!doctype html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>VI Access Manager</title><style nonce="${nonce}">
:root{--green:#3ecf6e;--yellow:#e0c23e;--red:#e05a4e;--blue:#4ea1e0;--orange:#e08a3e;--bg:#111;--panel:#1b1b1b;--line:#333;--text:#eee;--muted:#999}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:system-ui,sans-serif;margin:0;padding:24px;max-width:1100px}
h1{font-size:1.1rem;letter-spacing:.06em;text-transform:uppercase;margin:0 0 16px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:20px}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:normal;text-transform:uppercase;font-size:.7rem}
button{background:#2a2a2a;color:var(--text);border:1px solid var(--line);border-radius:4px;padding:6px 10px;cursor:pointer;font-size:.8rem;margin:2px}
button:hover{border-color:#666}
button.danger{border-color:var(--red);color:var(--red)}
button.edit{border-color:var(--orange);color:var(--orange)}
input{background:#1c1c1c;border:1px solid var(--line);color:var(--text);padding:8px;border-radius:4px;font-size:.9rem}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:4px}
.g{background:var(--green)}.y{background:var(--yellow)}.r{background:var(--red)}.b{background:var(--blue)}.o{background:var(--orange)}
.keybox{background:#0d2b16;border:1px solid var(--green);color:#bdf5cd;padding:10px;border-radius:6px;margin-top:10px;font-family:monospace;word-break:break-all;display:none}
.keybox.show{display:block}
.err{color:var(--red);font-size:.85rem;min-height:1em}
.actions{display:flex;flex-wrap:wrap;gap:2px}
.muted{color:var(--muted);font-size:.75rem}
.mono{font-family:monospace}
.sub{display:block;margin-top:2px}
.badge{display:inline-block;border:1px solid var(--yellow);color:var(--yellow);border-radius:3px;padding:0 4px;font-size:.65rem;text-transform:uppercase;letter-spacing:.04em;margin-left:6px}
select{background:#1c1c1c;border:1px solid var(--line);color:var(--text);padding:8px;border-radius:4px;font-size:.9rem}
button:disabled,select:disabled,input:disabled{opacity:.45;cursor:not-allowed}
#status{min-height:1.4em;font-size:.85rem;margin:0}
#status.ok{color:var(--green)}
#status.fail{color:var(--red)}
#status.work{color:var(--blue)}
#reconcile{border-color:var(--red)}
#reconcile p{margin:0 0 8px;font-size:.85rem}
#login-form{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
#login-token{min-width:280px}
/* Narrow viewports: each user row becomes a vertical card. Explicit ARIA
   table roles keep table semantics after display:block, and each cell shows
   its column name from data-label (hidden from AT via CSS alt text where
   supported, since the visually-hidden column headers are still announced). */
@media (max-width:760px){
body{padding:12px}
.panel{padding:12px}
#login-token{min-width:0;flex:1 1 100%}
#create-form label{display:block;margin-bottom:8px}
#create-label,#key-ttl{display:block;width:100%;margin-top:4px}
table,tbody,#rows tr,#rows td{display:block;width:100%}
thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
#rows tr{border:1px solid var(--line);border-radius:6px;padding:4px 12px;margin-bottom:12px}
#rows td{display:flex;align-items:baseline;padding:8px 0;font-size:.9rem}
#rows td::before{content:attr(data-label);content:attr(data-label) / "";flex:0 0 6.5em;margin-right:8px;color:#c8c8c8;font-size:.75rem;text-transform:uppercase;letter-spacing:.04em}
#rows td.c-label{display:block;font-size:1rem;font-weight:600;overflow-wrap:anywhere;padding-top:10px}
#rows td.c-label::before{display:block;margin-bottom:4px;font-weight:normal}
#rows td.actions{display:flex;flex-direction:column;gap:6px;border-bottom:0;padding-bottom:12px}
#rows td.actions::before{flex:none;margin:0}
#rows td.actions button{width:100%;margin:0;min-height:40px;font-size:.9rem}
}
</style></head><body>
<h1>VI Access Manager · v0.2 (local)</h1>
<p class="muted" id="backend">Storage: ${escapeText(backendLabel)}</p>
<div class="panel" id="login-view">
  <form id="login-form" method="post" autocomplete="off">
    <label for="login-token">Owner token</label>
    <input id="login-token" type="password" autocomplete="off" spellcheck="false" required>
    <button type="submit">Sign in</button>
  </form>
  <p class="err" id="login-error"></p>
  <p class="muted">The token is printed in the terminal where the Manager was started. It stays in this tab's memory only.</p>
</div>
<div id="dashboard" hidden>
<div class="panel">
  <button type="button" id="logout">Sign out</button>
  <p id="status" role="status" aria-live="polite"></p>
</div>
<div class="panel" id="reconcile" hidden>
  <p><strong id="reconcile-title">Result unknown — locked.</strong> <span id="reconcile-what"></span> It is not repeated automatically.</p>
  <p class="muted">1. Check the current state (read-only). 2. Decide what to do. 3. Unlock.</p>
  <button type="button" id="reconcile-check">Check state (read-only)</button>
  <button type="button" id="reconcile-ack" disabled>I have checked — unlock</button>
</div>
<div class="panel">
  <form id="create-form">
    <label>Label <input id="create-label" required placeholder="owner-laptop"></label>
    <label>Key lifetime <select id="key-ttl">
      <option value="86400">1 day</option>
      <option value="604800">7 days</option>
      <option value="2592000" selected>30 days</option>
      <option value="7776000">90 days</option>
      <option value="">No expiry</option>
    </select></label>
    <button type="submit">Create user + key</button>
  </form>
  <p class="muted">Key lifetime applies to Create and to Replace key. A replacement never outlives the key it replaces; a session never outlives its key.</p>
  <p class="err" id="create-error"></p>
  <div class="keybox" id="create-keybox"><p class="muted" id="create-keyfor"></p><div id="create-keyvalue"></div><button type="button" id="create-dismiss">Close (will not be shown again)</button></div>
</div>
<div class="panel">
  <table role="table" aria-label="Users">
    <thead role="rowgroup"><tr role="row"><th role="columnheader">Label</th><th role="columnheader">User</th><th role="columnheader">Key</th><th role="columnheader">Device</th><th role="columnheader">Session</th><th role="columnheader">Last seen</th><th role="columnheader">Last login</th><th role="columnheader">Actions</th></tr></thead>
    <tbody id="rows" role="rowgroup"></tbody>
  </table>
  <p class="muted" id="empty" hidden>No users yet.</p>
</div>
</div>
<script nonce="${nonce}">
// Owner token lives in this variable only — never in the URL, localStorage,
// sessionStorage or a cookie. Reloading the page signs out.
let TOKEN = '';

// P2.6-R1/R2: parseApiResponse (manager/mutationRunner.mjs) decides. A 2xx
// counts only with a JSON object; a 4xx is a confirmed refusal only with a
// well-formed JSON error code; anything else — network error after sending,
// 5xx, corrupt or truncated body — is 'unknown': it may have been carried out.
${parseApiResponse.toString()}

async function api(path, opts = {}) {
  let text;
  let status;
  try {
    const res = await fetch(path, {
      ...opts,
      cache: 'no-store',
      headers: { 'content-type': 'application/json', 'x-owner-token': TOKEN, ...(opts.headers || {}) },
    });
    status = res.status;
    text = await res.text();
  } catch {
    throw Object.assign(new Error('network_error'), { kind: 'unknown' });
  }
  try {
    return parseApiResponse(status, text);
  } catch (err) {
    if (status === 403 && err.message === 'forbidden_token') signOut('Session ended — enter the token again.');
    throw err;
  }
}

function signOut(message = '') {
  TOKEN = '';
  document.getElementById('rows').innerHTML = '';
  document.getElementById('create-keyvalue').textContent = '';
  document.getElementById('create-keyfor').textContent = '';
  document.getElementById('create-keybox').classList.remove('show');
  setStatus('', '');
  document.getElementById('dashboard').hidden = true;
  document.getElementById('login-view').hidden = false;
  document.getElementById('login-error').textContent = message;
  document.getElementById('login-token').focus();
}

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('login-token');
  const candidate = input.value.trim();
  input.value = '';
  document.getElementById('login-error').textContent = '';
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'content-type': 'application/json', 'x-owner-token': candidate },
      body: '{}',
    });
    if (!res.ok) throw new Error('rejected');
    TOKEN = candidate;
    document.getElementById('login-view').hidden = true;
    document.getElementById('dashboard').hidden = false;
    await refresh();
  } catch {
    TOKEN = '';
    document.getElementById('login-error').textContent = 'Token rejected.';
    input.focus();
  }
});

document.getElementById('logout').addEventListener('click', () => signOut());

function dot(cls) { return '<span class="dot ' + cls + '" aria-hidden="true"></span>'; }

function keyBadge(status) {
  if (status === 'unused') return dot('y') + 'unused';
  if (status === 'claimed') return dot('g') + 'claimed';
  if (status === 'revoked') return dot('r') + 'revoked';
  return dot('b') + status;
}
function userBadge(status) {
  return status === 'active' ? dot('g') + 'active' : dot('r') + 'disabled';
}
function sessionBadge(session) {
  if (!session) return dot('b') + 'none';
  if (session.status === 'active') return dot('g') + 'active';
  return dot('r') + session.status;
}

// P2.6: a user is named by label AND short id; labels shared by several users
// are flagged, and every confirmation names the exact target.
let USERS = [];

const shortId = (userId) => '#' + String(userId).slice(0, 8);
const when = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
const who = (user) => '"' + user.label + '" ' + shortId(user.userId) + (user.createdAt ? ', created ' + when(user.createdAt) : '');
const sameLabel = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase();

const MESSAGES = {
  busy: 'Another operation is still running — wait for it to finish.',
  version_conflict: 'The key changed meanwhile (another replace?). Refresh and check before trying again.',
  key_expired: 'The current key has expired; it cannot be replaced. Create a new user instead.',
  no_active_key: 'This user has no live key.',
  no_active_session: 'This user has no active session.',
  user_not_found: 'User not found — refresh the list.',
  invalid_ttl: 'Invalid key lifetime.',
  label_required: 'Enter a label.',
  already_created: 'This creation already happened; its key is not shown again. Use Replace key.',
  forbidden_origin: 'Request refused (origin).',
};
const explain = (code) => MESSAGES[code] || ('Failed: ' + code);

function setStatus(kind, text) {
  const el = document.getElementById('status');
  el.className = kind;
  el.textContent = text;
}

// The reconcile panel and the key box's Close stay usable while locked.
function setLocked(on) {
  for (const el of document.querySelectorAll('#dashboard button, #dashboard input, #dashboard select')) {
    if (el.id !== 'create-dismiss' && !el.closest('#reconcile')) el.disabled = on;
  }
}

${createMutationRunner.toString()}

const runner = createMutationRunner({
  api, refresh, setLocked, setStatus, explain,
  confirm: (question) => confirm(question),
  notify: (u) => {
    document.getElementById('reconcile').hidden = !u;
    document.getElementById('reconcile-title').textContent = !u ? '' : u.reason === 'refresh_failed' ? 'List out of date — locked.'
      : u.reason === 'display_failed' ? 'Result not displayed — locked.' : 'Result unknown — locked.';
    document.getElementById('reconcile-what').textContent = u ? u.op.what : '';
    document.getElementById('reconcile-ack').disabled = !(u && u.checked);
  },
});

document.getElementById('reconcile-check').addEventListener('click', () => runner.reconcile());
document.getElementById('reconcile-ack').addEventListener('click', () => runner.acknowledge());

const findRow = (userId) => USERS.find(r => r.user.userId === userId);
const liveKey = (row) => row.keys.find(k => k.status === 'unused' || k.status === 'claimed');

function describeRow(row) {
  const key = liveKey(row);
  return who(row.user) + ' is ' + row.user.status + '; key ' + (key ? 'v' + row.user.keyVersion + ' ' + key.status : 'none live') +
    '; session ' + (row.session ? row.session.status : 'none') + '; device ' + (row.device ? 'claimed' : 'unclaimed') + '.';
}

// Replace: did the rotation happen? Compares with the version the OWNER saw.
function describeReplace(userId, before, reason) {
  const row = findRow(userId);
  if (!row) return 'The user is no longer listed.';
  if (reason === 'refresh_failed') return 'The list was re-read: ' + describeRow(row);
  if (row.user.keyVersion > before.keyVersion) {
    return 'A replacement DID happen: ' + who(row.user) + ' is now on key v' + row.user.keyVersion + ' (was v' + before.keyVersion + '). ' +
      'Its raw key never reached this page and cannot be shown again; the previous key no longer works. ' +
      'Replacing again would be a new rotation — do it only deliberately.';
  }
  return 'No replacement happened: ' + who(row.user) + ' is still on key v' + row.user.keyVersion + '; the current key still works.';
}

function describeCreate(label, before, reason) {
  const fresh = USERS.filter(u => sameLabel(u.user.label, label) && !before.userIds.includes(u.user.userId));
  if (reason === 'refresh_failed') return 'The list was re-read: ' + (fresh.length ? fresh.map(u => who(u.user)).join(', ') + ' is listed.' : 'no new user "' + label + '" is listed.');
  if (!fresh.length) return 'No user "' + label + '" was created.';
  return 'A user WAS created: ' + fresh.map(u => who(u.user)).join(', ') + '. Its key never reached this page; ' +
    'use Replace key deliberately to issue one, or Disable the user.';
}

function keyTtl() {
  const v = document.getElementById('key-ttl').value;
  return v === '' ? null : Number(v);
}

function keyCell(key) {
  if (!key) return '—';
  const version = key.version ? ' <span class="muted">v' + key.version + '</span>' : '';
  const expiry = key.status === 'revoked' || key.status === 'expired' ? ''
    : '<span class="muted sub">' + (key.expiresAt ? 'expires ' + escapeHtml(when(key.expiresAt)) : 'no expiry') + '</span>';
  return keyBadge(key.status) + version + expiry;
}

// Any failure here (unreadable answer, bad shape, render error) rejects, and
// the runner then keeps every action locked until a read-only check succeeds.
async function refresh() {
  const { users } = await api('/api/state');
  if (!Array.isArray(users)) throw new Error('bad_state');
  USERS = users;
  const rows = document.getElementById('rows');
  const empty = document.getElementById('empty');
  rows.innerHTML = '';
  empty.hidden = users.length > 0;
  for (const row of users) {
    const activeKey = row.keys.find(k => k.status === 'unused' || k.status === 'claimed') || row.keys[row.keys.length - 1];
    const duplicate = users.filter(u => sameLabel(u.user.label, row.user.label)).length > 1;
    const tr = document.createElement('tr');
    tr.setAttribute('role', 'row');
    tr.innerHTML =
      '<td role="cell" class="c-label" data-label="Label">' + escapeHtml(row.user.label) +
        (duplicate ? '<span class="badge" title="Several users share this label">same label</span>' : '') +
        '<span class="muted mono sub">' + escapeHtml(shortId(row.user.userId)) + '</span>' +
        '<span class="muted sub">created ' + escapeHtml(when(row.user.createdAt)) + '</span></td>' +
      '<td role="cell" data-label="User">' + userBadge(row.user.status) + '</td>' +
      '<td role="cell" data-label="Key">' + keyCell(activeKey) + '</td>' +
      '<td role="cell" data-label="Device">' + (row.device ? dot('g') + 'claimed' : dot('y') + 'unclaimed') + '</td>' +
      '<td role="cell" data-label="Session">' + sessionBadge(row.session) + '</td>' +
      '<td role="cell" data-label="Last seen">' + (row.session ? escapeHtml(when(row.session.lastSeenAt)) : '—') + '</td>' +
      '<td role="cell" data-label="Last login">' + escapeHtml(when(row.lastLoginAt)) + '</td>' +
      '<td role="cell" class="actions" data-label="Actions"></td>';
    const actions = tr.querySelector('.actions');
    const u = row.user;
    actions.appendChild(actionButton('Revoke key', 'danger', () => act(u, 'revoke-key', 'Revoke the key of')));
    actions.appendChild(actionButton('Revoke session', 'danger', () => act(u, 'revoke-session', 'End the session of')));
    actions.appendChild(actionButton('Reset device', 'edit', () => act(u, 'reset-device', 'Reset the device of')));
    actions.appendChild(actionButton('Replace key', 'edit', () => act(u, 'replace-key', 'Replace the key of', { keyTtlSeconds: keyTtl() })));
    actions.appendChild(actionButton(u.status === 'active' ? 'Disable' : 'Enable', u.status === 'active' ? 'danger' : '', () =>
      act(u, 'status', u.status === 'active' ? 'Disable' : 'Enable', { status: u.status === 'active' ? 'disabled' : 'active' })));
    rows.appendChild(tr);
  }
  setLocked(runner.locked());
}

function actionButton(label, cls, onClick) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = label;
  if (cls) b.className = cls;
  b.addEventListener('click', onClick);
  return b;
}

// One operation at a time (manager/mutationRunner.mjs): the confirmation
// dialog swallows a double click, every control stays disabled until the
// request AND the refresh have finished, the server answers 409 busy to
// anything that still slips through, and Replace carries the key version the
// OWNER saw, so a stale second attempt is refused (409 version_conflict).
function act(user, action, verb, body = {}) {
  const row = findRow(user.userId);
  const before = row ? { keyVersion: row.user.keyVersion } : null;
  const payload = action === 'replace-key' && before ? { ...body, expectedKeyVersion: before.keyVersion } : body;
  return runner.mutate({
    question: verb + ' ' + who(user) + '?',
    working: 'Working: ' + verb.toLowerCase() + ' ' + who(user) + ' …',
    what: verb + ' ' + who(user) + '.',
    path: '/api/users/' + encodeURIComponent(user.userId) + '/' + action,
    body: payload,
    before,
    // A conflict can be this very request, resent by the browser after its
    // answer was lost: never read it as "nothing happened".
    reconcileOn: action === 'replace-key' ? ['version_conflict'] : [],
    describe: (b, reason) => {
      if (action === 'replace-key' && b) return describeReplace(user.userId, b, reason);
      const now = findRow(user.userId);
      return now ? 'Now: ' + describeRow(now) : 'The user is no longer listed.';
    },
    // R2: a success must carry what the action promises; a Replace without
    // its one-time key is an unknown outcome, never "done".
    validate: (r) => r.ok === true && (action !== 'replace-key' || isRawKey(r.rawKey)),
    discard: hideRawKey,
    done: (result) => {
      if (action === 'replace-key') {
        showRawKey(result.rawKey, user);
        setStatus('ok', 'Done: new key for ' + who(user) + ' — save it now, it is shown once. ' +
          (result.key && result.key.expiresAt ? 'Expires ' + when(result.key.expiresAt) + '.' : 'No expiry.'));
      } else {
        setStatus('ok', 'Done: ' + verb.toLowerCase() + ' ' + who(user) + '.');
      }
    },
  });
}

const isRawKey = (k) => typeof k === 'string' && k.length >= 16 && k.length <= 512 && k.trim() === k;

// The one-time key is written only into the key box — never into a status,
// an error, the console or any stored state.
function showRawKey(rawKey, user) {
  if (!isRawKey(rawKey)) throw new Error('no_key');
  const box = document.getElementById('create-keybox');
  document.getElementById('create-keyfor').textContent = 'Key for ' + who(user);
  document.getElementById('create-keyvalue').textContent = rawKey;
  box.classList.add('show');
}

function hideRawKey() {
  document.getElementById('create-keyvalue').textContent = '';
  document.getElementById('create-keyfor').textContent = '';
  document.getElementById('create-keybox').classList.remove('show');
}

document.getElementById('create-dismiss').addEventListener('click', hideRawKey);

document.getElementById('create-form').addEventListener('submit', (e) => {
  e.preventDefault();
  if (runner.locked()) return;
  const label = document.getElementById('create-label').value.trim();
  document.getElementById('create-error').textContent = '';
  const sharing = USERS.filter(u => sameLabel(u.user.label, label));
  runner.mutate({
    question: sharing.length ? 'The label "' + label + '" is already used by ' + sharing.length + ' user(s). Create another user with it?' : null,
    working: 'Working: creating "' + label + '" …',
    what: 'Create "' + label + '".',
    path: '/api/users',
    body: { label, keyTtlSeconds: keyTtl() },
    before: { userIds: sharing.map(u => u.user.userId) },
    reconcileOn: ['already_created', 'creation_incomplete'],
    describe: (b, reason) => describeCreate(label, b, reason),
    validate: (r) => isRawKey(r.rawKey) && !!r.user && typeof r.user.userId === 'string' && typeof r.user.label === 'string',
    discard: hideRawKey,
    done: (result) => {
      showRawKey(result.rawKey, result.user);
      document.getElementById('create-label').value = '';
      setStatus('ok', 'Done: created ' + who(result.user) + ' — save the key now, it is shown once.');
    },
  }).then((outcome) => {
    if (outcome.kind === 'refused') document.getElementById('create-error').textContent = explain(outcome.error);
  });
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

document.getElementById('login-token').focus();
</script>
</body></html>`;
}
