import { $, esc } from './common.js';

export function startResources({ get }) {
  function resourceBytes(bytes) {
    const units = ['Б','КиБ','МиБ','ГиБ','ТиБ'];
    let i = 0;
    while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
    return bytes.toLocaleString('ru-RU', {maximumFractionDigits:1}) + ' ' + units[i];
  }
  function displayResources(r) {
    const usage = v => v ? resourceBytes(v.used) + ' / ' + resourceBytes(v.total) : '—';
    const pct = v => v == null ? '—' : Math.round(v) + '%';
    $('res-cpu').textContent = pct(r.cpu);
    $('res-ram').textContent = usage(r.ram);
    $('res-disk').textContent = usage(r.disk);
    $('res-ai').textContent = r.aiState || '—';
    $('res-ai-use').textContent = r.aiCpu == null && r.aiMemory == null ? '' :
      'CPU ' + pct(r.aiCpu) + ' · RAM ' + (r.aiMemory == null ? '—' : resourceBytes(r.aiMemory));
  }
  let processRows = [];
  function renderProcesses() {
    const key = $('process-sort').value;
    const rows = [...processRows].sort((a,b) => (b[key] ?? -1) - (a[key] ?? -1) || a.pid-b.pid);
    const bytes = n => n == null ? '—' : resourceBytes(n);
    $('process-table').innerHTML = '<table><thead><tr><th>Процесс</th><th>PID</th><th>Служба</th><th>CPU</th><th>RAM</th><th>Чтение/с</th><th>Запись/с</th></tr></thead><tbody>'
      + rows.map(r => '<tr>' + [r.name,r.pid,r.service || '—',r.cpu == null ? '—' : r.cpu.toFixed(1)+'%',bytes(r.rss),bytes(r.read),bytes(r.write)].map(v=>'<td>'+esc(String(v))+'</td>').join('') + '</tr>').join('') + '</tbody></table>';
  }
  $('process-sort').onchange = renderProcesses;
  let processGeneration = 0;
  async function pollProcessResources() {
    const generation = ++processGeneration;
    if (document.hidden || !$('process-resources').open) return;
    $('process-table').textContent = 'Сбор данных…';
    while (!document.hidden && generation === processGeneration && $('process-resources').open) {
      try {
        const rows = await get('resource-processes', AbortSignal.timeout(8000));
        if (!Array.isArray(rows)) throw new Error('Данные процессов недоступны');
        if (generation !== processGeneration) return;
        processRows = rows;
        renderProcesses();
      } catch (e) {
        if (generation !== processGeneration) return;
        processRows = [];
        $('process-table').textContent = e.message;
      }
      await new Promise(resolve=>setTimeout(resolve,3000));
    }
  }
  $('process-resources').ontoggle = pollProcessResources;
  document.addEventListener('visibilitychange', pollProcessResources);
  async function pollResources() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      if (document.hidden) return;
      displayResources(await get('resources',controller.signal));
    } catch (_) { displayResources({}); }
    finally { clearTimeout(timer); setTimeout(pollResources, 3000); }
  }
  pollResources();
}
