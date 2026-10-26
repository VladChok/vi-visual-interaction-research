// Minimal local OWNER dashboard. Plain HTML/CSS/JS — no framework, no
// Electron, no external resources. VI semantics are applied moderately as
// status glyphs only (not a redefinition of VI MASTER):
//   green = active/confirmed, yellow = unused/attention,
//   red = revoked/destructive, blue = control/navigation, orange = edit/change.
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
#create-label{display:block;width:100%;margin-top:4px}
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
</div>
<div class="panel">
  <form id="create-form">
    <label>Label <input id="create-label" required placeholder="owner-laptop"></label>
    <button type="submit">Create user + key</button>
  </form>
  <p class="err" id="create-error"></p>
  <div class="keybox" id="create-keybox"><div id="create-keyvalue"></div><button type="button" id="create-dismiss">Close (will not be shown again)</button></div>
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

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    cache: 'no-store',
    headers: { 'content-type': 'application/json', 'x-owner-token': TOKEN, ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 403 && body.error === 'forbidden_token') signOut('Session ended — enter the token again.');
  if (!res.ok) throw new Error(body.error || ('http_' + res.status));
  return body;
}

function signOut(message = '') {
  TOKEN = '';
  document.getElementById('rows').innerHTML = '';
  document.getElementById('create-keyvalue').textContent = '';
  document.getElementById('create-keybox').classList.remove('show');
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

async function refresh() {
  const { users } = await api('/api/state');
  const rows = document.getElementById('rows');
  const empty = document.getElementById('empty');
  rows.innerHTML = '';
  empty.hidden = users.length > 0;
  for (const row of users) {
    const activeKey = row.keys.find(k => k.status !== 'revoked') || row.keys[0];
    const tr = document.createElement('tr');
    tr.setAttribute('role', 'row');
    tr.innerHTML =
      '<td role="cell" class="c-label" data-label="Label">' + escapeHtml(row.user.label) + '</td>' +
      '<td role="cell" data-label="User">' + userBadge(row.user.status) + '</td>' +
      '<td role="cell" data-label="Key">' + (activeKey ? keyBadge(activeKey.status) : '—') + '</td>' +
      '<td role="cell" data-label="Device">' + (row.device ? dot('g') + 'claimed' : dot('y') + 'unclaimed') + '</td>' +
      '<td role="cell" data-label="Session">' + sessionBadge(row.session) + '</td>' +
      '<td role="cell" data-label="Last seen">' + (row.session ? new Date(row.session.lastSeenAt).toLocaleString() : '—') + '</td>' +
      '<td role="cell" data-label="Last login">' + (row.lastLoginAt ? new Date(row.lastLoginAt).toLocaleString() : '—') + '</td>' +
      '<td role="cell" class="actions" data-label="Actions"></td>';
    const actions = tr.querySelector('.actions');
    actions.appendChild(actionButton('Revoke key', 'danger', () => act(row.user.userId, 'revoke-key')));
    actions.appendChild(actionButton('Revoke session', 'danger', () => act(row.user.userId, 'revoke-session')));
    actions.appendChild(actionButton('Reset device', 'edit', () => act(row.user.userId, 'reset-device')));
    actions.appendChild(actionButton('Replace key', 'edit', () => act(row.user.userId, 'replace-key', true)));
    actions.appendChild(actionButton(row.user.status === 'active' ? 'Disable' : 'Enable', row.user.status === 'active' ? 'danger' : '', () =>
      act(row.user.userId, 'status', false, { status: row.user.status === 'active' ? 'disabled' : 'active' })));
    rows.appendChild(tr);
  }
}

function actionButton(label, cls, onClick) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = label;
  if (cls) b.className = cls;
  b.addEventListener('click', onClick);
  return b;
}

async function act(userId, action, showKey = false, body = {}) {
  try {
    const result = await api('/api/users/' + userId + '/' + action, { method: 'POST', body: JSON.stringify(body) });
    if (showKey && result.rawKey) showRawKey(result.rawKey);
    await refresh();
  } catch (e) {
    alert('Action failed: ' + e.message);
  }
}

function showRawKey(rawKey) {
  const box = document.getElementById('create-keybox');
  document.getElementById('create-keyvalue').textContent = rawKey;
  box.classList.add('show');
}

document.getElementById('create-dismiss').addEventListener('click', () => {
  document.getElementById('create-keyvalue').textContent = '';
  document.getElementById('create-keybox').classList.remove('show');
});

document.getElementById('create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const label = document.getElementById('create-label').value;
  document.getElementById('create-error').textContent = '';
  try {
    const result = await api('/api/users', { method: 'POST', body: JSON.stringify({ label }) });
    showRawKey(result.rawKey);
    document.getElementById('create-label').value = '';
    await refresh();
  } catch (err) {
    document.getElementById('create-error').textContent = 'Failed: ' + err.message;
  }
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

document.getElementById('login-token').focus();
</script>
</body></html>`;
}
