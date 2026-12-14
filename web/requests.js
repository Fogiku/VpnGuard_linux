
export function createRequests({ login, toast, refresh }) {
  async function get(path, signal) { const r = await fetch('/api/' + path, { cache: 'no-store', signal }); if (r.status === 401) { login(); throw new Error('нужен пароль'); } const j = await r.json(); if (j.error) throw new Error(j.error); return j.result; }
  async function post(path, body, quiet, signal) {
    try {
      const r = await fetch('/api/' + path, { method: 'POST', signal, headers: { 'Content-Type': 'application/json', 'X-VG': '1', 'X-VG-Route-Confirm':'1' }, body: JSON.stringify(body || {}) });
      const j = await r.json(); if (j.error) throw new Error(j.error);
      if (!quiet && typeof j.result === 'string' && j.result) toast(j.result);
      await refresh(true); return j.result === undefined ? true : j.result;
    } catch (e) { toast(e.message, true); return null; }
  }
  return { get, post };
}
