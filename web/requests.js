
export function createRequests({ login, toast, refresh }) {
  async function read(path, signal, options) {
    const r = await fetch('/api/' + path, { cache: 'no-store', signal, ...options });
    if (r.status === 401) { login(); throw new Error('нужен пароль'); }
    const j = await r.json();
    if (j.error) throw new Error(j.error);
    return j.result;
  }
  const get = (path, signal) => read(path, signal);
  const requestCoreReport = (signal, withPaths = false) => read('diag/core-report', signal, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-VG': '1' }, body: withPaths === true ? JSON.stringify({clientPaths:true}) : '{}'
  });
  const requestCoreLabels = signal => read('diag/core-labels', signal, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-VG': '1' }, body: '{}'
  });
  async function post(path, body, quiet, signal, onError) {
    try {
      const r = await fetch('/api/' + path, { method: 'POST', signal, headers: { 'Content-Type': 'application/json', 'X-VG': '1', 'X-VG-Route-Confirm':'1' }, body: JSON.stringify(body || {}) });
      const j = await r.json(); if (j.error) throw new Error(j.error);
      if (!quiet && typeof j.result === 'string' && j.result) toast(j.result);
      if(path!=='support/owner' || body.operation!=='challenge')await refresh(true);
      return j.result === undefined ? true : j.result;
    } catch (e) { if(onError)onError(e.message);else toast(e.message,true); return null; }
  }
  return { get, post, requestCoreReport, requestCoreLabels };
}
