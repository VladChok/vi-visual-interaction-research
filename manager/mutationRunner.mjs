// P2.6-R1/R2: the Access Manager page's response parser and one-at-a-time
// mutation runner.
//
// The page embeds both functions by their source (manager/page.mjs), and the
// tests import the very same code, so what is tested is what the OWNER runs.
// They must therefore stay self-contained: no imports, no outer variables, no
// template literals.
//
// Rules:
// - One operation at a time. The lock is taken before the request and
//   released only after the follow-up refresh() has SUCCEEDED, so nothing can
//   act on a list that is being rebuilt or that could not be re-read.
// - A failure is either CONFIRMED (the Manager answered a 4xx with a proper
//   JSON error: nothing happened, e.g. busy, invalid_ttl) or UNKNOWN (network
//   error after sending, a 5xx, or any answer that cannot be trusted: corrupt
//   JSON, a success without its required fields, a one-time key that could
//   not be displayed). An operation can list 4xx codes that are ambiguous for
//   it (op.reconcileOn): Replace's version_conflict and Create's
//   already_created can be the browser's own resend of a request that DID
//   succeed, so they count as UNKNOWN.
// - An UNKNOWN outcome, or a refresh that failed after a mutation, is never
//   retried. Every mutation stays locked until a read-only check (reconcile)
//   has succeeded and the OWNER has explicitly unlocked (acknowledge).
// - Nothing here logs, and no error, status or stored state ever carries a
//   response body — a one-time key exists only in the op.done() call.

// One API answer → its JSON object, or an Error with kind 'refused' | 'unknown'.
// Only a 2xx carrying a JSON object is a success; only a 4xx carrying a JSON
// object with a well-formed error code is a confirmed refusal. The code is
// whitelisted by shape, so nothing else from the body reaches the page.
export function parseApiResponse(status, text) {
  let body;
  try { body = typeof text === 'string' && text !== '' ? JSON.parse(text) : undefined; } catch (e) { body = undefined; }
  const isObject = body !== null && typeof body === 'object' && !Array.isArray(body);
  if (status >= 200 && status < 300) {
    if (!isObject) throw Object.assign(new Error('bad_response'), { kind: 'unknown', status: status });
    return body;
  }
  const code = isObject && typeof body.error === 'string' && /^[a-z0-9_]{1,64}$/.test(body.error) ? body.error : null;
  const confirmed = status >= 400 && status < 500 && code !== null;
  throw Object.assign(new Error(code || ('http_' + status)), { kind: confirmed ? 'refused' : 'unknown', status: status });
}

export function createMutationRunner(deps) {
  const api = deps.api;
  const refresh = deps.refresh;
  const setLocked = deps.setLocked;
  const setStatus = deps.setStatus;
  const ask = deps.confirm;
  const explain = deps.explain;
  const notify = deps.notify || function () {};

  let busy = false;
  let unresolved = null; // { op, reason, error, before, checked, report } — never a response body

  const locked = function () { return busy || unresolved !== null; };

  async function settle() {
    try { await refresh(); return true; } catch (e) { return false; }
  }

  const MESSAGES = {
    unknown: 'Result unknown: the request was sent but no reliable answer came back',
    display_failed: 'The server answered, but the one-time result could not be shown here; it will not be shown again',
    refresh_failed: 'The operation finished, but the list could not be re-read, so it may be out of date',
  };

  function hold(op, reason, error) {
    unresolved = { op: op, reason: reason, error: error, before: op.before || null, checked: false, report: '' };
    setStatus('fail', MESSAGES[reason] + ' (' + error + '). Actions are locked and nothing is repeated. Check the state (read-only), then decide.');
    notify(unresolved);
  }

  // op: { question?, working, what, path, body, before?, validate?(result),
  //       done(result), discard?(), describe?(before, reason), reconcileOn? }
  // validate: true only if the success carries every field the op needs
  //   (e.g. a non-empty rawKey); a success that fails it counts as UNKNOWN.
  // discard: clears anything a failed done() may have put on screen.
  async function mutate(op) {
    if (locked()) return { kind: 'skipped' };
    if (op.question && !ask(op.question)) return { kind: 'skipped' };
    busy = true;
    setLocked(true);
    setStatus('work', op.working);
    let outcome;
    let result;
    let failure = null;
    try {
      result = await api(op.path, { method: 'POST', body: JSON.stringify(op.body || {}) });
      if (op.validate && !op.validate(result)) failure = Object.assign(new Error('incomplete_response'), { kind: 'unknown' });
    } catch (err) {
      failure = err || new Error('unknown');
    }
    if (!failure) {
      try {
        op.done(result);
        outcome = { kind: 'ok' };
      } catch (e) {
        try { if (op.discard) op.discard(); } catch (e2) { /* nothing more to clear */ }
        outcome = { kind: 'unknown', error: 'display_failed' };
        hold(op, 'display_failed', 'display_failed');
      }
    } else {
      const err = failure;
      const message = err && typeof err.message === 'string' && /^[a-z0-9_]{1,64}$/.test(err.message) ? err.message : 'unknown';
      const ambiguous = (op.reconcileOn || []).indexOf(message) !== -1;
      if (err.kind === 'refused' && !ambiguous) {
        outcome = { kind: 'refused', error: message };
        setStatus('fail', explain(message));
      } else {
        outcome = { kind: 'unknown', error: message };
        hold(op, 'unknown', message);
      }
    }
    result = undefined; // the one-time key is not kept here
    const fresh = await settle();
    if (!fresh && unresolved === null) {
      // The list on screen predates the operation: acting on it is unsafe.
      outcome.stale = true;
      hold(op, 'refresh_failed', 'state_unavailable');
    }
    busy = false;
    setLocked(locked());
    return outcome;
  }

  // Read-only: re-reads the list and describes what is now true. A failed
  // check keeps (or puts back) the lock; it can simply be run again.
  async function reconcile() {
    if (busy || !unresolved) return null;
    busy = true;
    unresolved.checked = false;
    notify(unresolved);
    setLocked(true);
    setStatus('work', 'Checking the current state (read-only) …');
    const ok = await settle();
    busy = false;
    if (!ok) {
      setStatus('fail', 'The state could not be read. Nothing was changed; actions stay locked — run the check again.');
      setLocked(true);
      return null;
    }
    let report;
    try {
      report = unresolved.op.describe ? unresolved.op.describe(unresolved.before, unresolved.reason) : 'State re-read.';
    } catch (e) {
      report = null;
    }
    if (typeof report !== 'string' || report === '') {
      setStatus('fail', 'The state was read but could not be compared; actions stay locked — run the check again.');
      setLocked(true);
      return null;
    }
    unresolved.checked = true;
    unresolved.report = report;
    setStatus('fail', 'Checked: ' + report + ' Unlock only after you have decided what to do.');
    notify(unresolved);
    setLocked(true);
    return report;
  }

  // The OWNER's explicit decision; only possible after a successful check.
  function acknowledge() {
    if (busy || !unresolved || !unresolved.checked) return false;
    unresolved = null;
    notify(null);
    setStatus('', '');
    setLocked(false);
    return true;
  }

  return {
    mutate: mutate,
    reconcile: reconcile,
    acknowledge: acknowledge,
    locked: locked,
    state: function () { return { busy: busy, unresolved: unresolved }; },
  };
}
