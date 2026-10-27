// P2.6-R1: the Access Manager page's one-at-a-time mutation runner.
//
// The page embeds this function by its source (manager/page.mjs), and the
// tests import the very same code, so what is tested is what the OWNER runs.
// It must therefore stay self-contained: no imports, no outer variables, no
// template literals.
//
// Rules:
// - One operation at a time. The lock is taken before the request and
//   released only after the follow-up refresh() has finished, so nothing can
//   act on a list that is still being rebuilt.
// - A failure is either CONFIRMED (the Manager answered with a 4xx: nothing
//   happened, e.g. busy, invalid_ttl) or UNKNOWN (network error after
//   sending, or a 5xx: the change may or may not have happened at the Admin
//   Worker). api() marks it as err.kind = 'refused' | 'unknown'. An operation
//   can list 4xx codes that are ambiguous for it (op.reconcileOn): Replace's
//   version_conflict and Create's already_created can be the browser's own
//   resend of a request that DID succeed, so they count as UNKNOWN.
// - An UNKNOWN outcome is never retried. Every mutation stays locked until
//   the OWNER has run a read-only check (reconcile) and explicitly unlocked
//   (acknowledge). For Replace, the check compares the key version before
//   and after, so the OWNER can see whether a rotation actually happened.
export function createMutationRunner(deps) {
  const api = deps.api;
  const refresh = deps.refresh;
  const setLocked = deps.setLocked;
  const setStatus = deps.setStatus;
  const ask = deps.confirm;
  const explain = deps.explain;
  const notify = deps.notify || function () {};

  let busy = false;
  let unresolved = null; // { op, path, before, checked, report }

  const locked = function () { return busy || unresolved !== null; };

  async function settle() {
    try { await refresh(); return true; } catch (e) { return false; }
  }

  // op: { question?, working, path, body, before?, done(result), describe? }
  // before: what the OWNER saw (e.g. { keyVersion }) — used by reconcile.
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
    } catch (err) {
      failure = err || new Error('unknown');
    }
    if (!failure) {
      outcome = { kind: 'ok', result: result };
      try { op.done(result); } catch (e) { setStatus('fail', 'Done, but the page could not display the result.'); }
    } else {
      const err = failure;
      // Some refusals mean "it may already have happened": a browser can
      // resend a POST whose answer was lost, and the resent copy is then
      // refused by the compare-and-swap (version_conflict) or by the
      // requestId (already_created). Those need the same check as unknown.
      const ambiguous = (op.reconcileOn || []).indexOf(err.message) !== -1;
      if (err.kind === 'refused' && !ambiguous) {
        outcome = { kind: 'refused', error: err.message };
        setStatus('fail', explain(err.message));
      } else {
        outcome = { kind: 'unknown', error: err && err.message ? err.message : 'unknown' };
        unresolved = { op: op, path: op.path, before: op.before || null, checked: false, report: '' };
        setStatus('fail', 'Result unknown: the request was sent but no reliable answer came back (' + outcome.error + '). ' +
          'Do not repeat it. Check the state (read-only), then decide.');
        notify(unresolved);
      }
    }
    await settle();
    busy = false;
    setLocked(locked());
    return outcome;
  }

  // Read-only: refreshes the list and describes what is now true.
  async function reconcile() {
    if (busy || !unresolved) return null;
    busy = true;
    setLocked(true);
    setStatus('work', 'Checking the current state (read-only) …');
    const ok = await settle();
    busy = false;
    if (!ok) {
      setStatus('fail', 'The state could not be read. Nothing was changed; try the check again.');
      setLocked(true);
      return null;
    }
    unresolved.checked = true;
    unresolved.report = unresolved.op.describe ? unresolved.op.describe(unresolved.before) : 'State refreshed.';
    setStatus('fail', 'Checked: ' + unresolved.report + ' Unlock only after you have decided what to do.');
    notify(unresolved);
    setLocked(true);
    return unresolved.report;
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
