// Minimal login page. No secrets, no analytics, no registration/OAuth.
// The form posts the key as a request body (JSON) — never a query string —
// and the raw key is never written into this HTML/JS.
//
// P2.6: with a nonce (the v2 gateway always passes a fresh one), the page's
// own <style> and <script> carry it, so the gateway's login CSP can refuse
// every other script and style. Without one (v0.1 / local dev handlers) the
// markup is unchanged.
const NONCE_RE = /^[A-Za-z0-9+/_-]{22,}={0,2}$/;

export function loginPageHtml({ nonce } = {}) {
  if (nonce !== undefined && (typeof nonce !== 'string' || !NONCE_RE.test(nonce))) throw new Error('invalid nonce');
  const n = nonce === undefined ? '' : ` nonce="${nonce}"`;
  return `<!doctype html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>VI ATLAS — доступ</title><style${n}>
body{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
form{display:flex;flex-direction:column;gap:12px;width:280px}
h1{font-size:1rem;letter-spacing:.1em;text-transform:uppercase;margin:0 0 8px}
input{padding:10px;font-size:1rem;background:#1c1c1c;border:1px solid #444;color:#eee}
button{padding:10px;font-size:1rem;background:#eee;color:#111;border:none;cursor:pointer}
.error{color:#f66;font-size:.85rem;min-height:1em;margin:0}
</style></head><body>
<form id="login-form">
  <h1>VI Atlas</h1>
  <label for="key">Access key</label>
  <input id="key" name="key" type="password" autocomplete="off" required autofocus>
  <button type="submit">Enter</button>
  <p class="error" id="login-error" role="alert"></p>
</form>
<script${n}>
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const key = document.getElementById('key').value;
  const errorEl = document.getElementById('login-error');
  errorEl.textContent = '';
  const res = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ key }),
  });
  if (res.ok) { window.location.href = '/'; return; }
  // 429 and 503 say nothing about the key, so they may be told apart.
  errorEl.textContent = res.status === 429 ? 'Слишком много попыток. Подождите минуту.'
    : res.status === 503 ? 'Вход временно недоступен.'
    : 'Неверный, отозванный или просроченный ключ.';
});
</script>
</body></html>`;
}
