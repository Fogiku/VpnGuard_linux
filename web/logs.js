import { $, esc } from './common.js';

export function createLogsPage({ ui, busyUI, get, routeEventsHtml, decisions }) {
  let logPending = false;
  function canRefreshLogs() {
    const view = $('gateway-log');
    return ui.page === 'logs' && !document.hidden && !busyUI() && (!view || view.scrollTop <= 1);
  }
  async function pLogs() {
    if (logPending || !canRefreshLogs()) return;
    logPending = true;
    try {
      const lines = await get('log', AbortSignal.timeout(15000));
      if (!canRefreshLogs()) return;
      let view = $('gateway-log');
      if (!view) {
        $('page').innerHTML = '<p class="sub">Новые записи сверху. Прокрутите к началу, чтобы возобновить обновление.</p><pre id="gateway-log" class="log lgv"></pre><div id="gateway-events"></div>';
        view = $('gateway-log');
      }
      const events = $('gateway-events');
      const contents = routeEventsHtml(ui.data.routes.events || [], 'События маршрутизации', 'Операций пока нет.') +
        `<div class="sec">Решения агента</div><div class="card">${decisions(20)}</div>`;
      if (contents !== events.lastEventsHtml) {
        events.innerHTML = contents;
        events.lastEventsHtml = contents;
      }
      const html = lines.slice().reverse().map(x => `<span class="${x.lvl === 'ERROR' ? 'le' : x.lvl === 'WARN' ? 'lw' : ''}">${esc(x.t)} [${esc(x.lvl)}] ${esc(x.text)}</span>`).join('');
      if (html !== view.lastLogHtml) {
        view.innerHTML = html;
        view.lastLogHtml = html;
      }
    } catch { /* Сохраняем показанные записи до следующего опроса. */ }
    finally { logPending = false; }
  }
  return { pLogs };
}
