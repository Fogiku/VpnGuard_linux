import { $ } from './common.js';

export function reportSummary(report) {
  if (report.simulation) return 'Имитация. Сведения с физического шлюза не собирались.';
  const info = report.inventory;
  const notes = [];
  if (info.cpu?.model) notes.push(info.cpu.model + '.');
  const ram = info.memory?.MemTotalKiB;
  if (Number.isFinite(ram)) notes.push('ОЗУ ' + (ram / 1048576).toFixed(1) + ' ГиБ.');
  const cores = info.cpuSample?.cores || [];
  if (cores.length) {
    const busiest = cores.reduce((a,b) => a.busyPct >= b.busyPct ? a : b);
    notes.push('За время замера больше всего загружен CPU ' + busiest.cpu + ' (' + busiest.busyPct + '%).');
  }
  const routing = report.routingIPv4;
  if (routing?.overlappingMarks > 0) {
    const count = routing.overlappingMarks;
    notes.push('Возможные пересечения меток IPv4 · ' + count + '. Проверьте приоритет и условия.');
  }
  const checks = (routing?.markRules || []).filter(r => r.check);
  if (checks.length) {
    const different = checks.filter(r => r.check.control?.sameTable === false);
    if (different.length) notes.push('Для контрольного адреса Linux выбрал другую таблицу у правил ' +
      different.map(r => r.priority).join(', ') + '.');
    if (checks.some(r => !r.check.control)) notes.push('Часть запросов маршрута не дала результата.');
    if (checks.some(r => r.check.socket?.sameTable === false)) {
      notes.push('Для параметров подключённого сокета Linux выбрал другую таблицу.');
    } else if (checks.every(r => !r.check.socket)) {
      notes.push('Путь подключённых сокетов с этими метками не подтверждён.');
    }
  }
  if (routing?.markRulesTruncated) notes.push('Показаны первые 16 правил с метками вне реестра.');
  if (routing?.markRules?.some(rule => rule.negated)) notes.push('Есть правила с инверсией условий.');
  for (const item of routing?.resources || []) {
    if (!['awg','meduza'].includes(item.owner) || routing.moduleEnabled?.[item.owner] !== false) continue;
    if (item.matchingRules > 0 || item.dedicatedRoutes > 0) {
      notes.push('Для отключённого модуля ' + (item.owner === 'awg' ? 'AmneziaWG' : 'Meduza') +
        ' найдены правила или маршруты. Проверьте их принадлежность.');
    }
  }
  if (info.timerDetails?.some(timer => timer?.roleHint === 'unknown')) notes.push('Назначение одного из таймеров неизвестно.');
  const recovery = info.recovery;
  if (['different', 'unexpected'].includes(recovery?.routeHelper)) {
    notes.push('Файл восстановления маршрутов отличается от встроенной версии.');
  }
  if (Object.values(recovery?.pairs || {}).some(state => ['timerOnly','journalOnly','multipleTimers'].includes(state))) {
    notes.push('Таймеры и журналы не согласованы. Повторите сбор после завершения операции.');
  }
  if (info.sameBinary === false) notes.push('Запущенный и установленный файлы различаются.');
  if (info.service?.options?.dataMatches === false) notes.push('Каталог данных службы отличается.');
  if (Object.values(info.pendingFiles || {}).some(Boolean)) notes.push('Обнаружены незавершённые операции.');
  if (Object.values(info.activeTimers || {}).some(Boolean)) notes.push('Есть активные таймеры VpnGuard.');
  if (JSON.stringify(info).includes(':null')) notes.push('Часть сведений недоступна и отмечена null.');
  return ['Снимок шлюза · ' + report.version + ' · ' + report.capturedUtc, ...notes].join(' ');
}

export async function copyReport(field) {
  try {
    await navigator.clipboard.writeText(field.value);
    return true;
  } catch {
    // Clipboard API may be unavailable on an HTTP gateway in the LAN.
    field.focus();
    field.select();
    try { return document.execCommand('copy'); }
    catch { return false; }
  }
}

export function createCoreReport({ modal, closeModal, requestCoreReport }) {
  let request;
  function cancel() {
    request?.abort();
    request = null;
  }
  async function show() {
    modal(`<div class="sec">Отчёт для Platform Core</div>
      <p class="sub">В отчёте есть версия, контрольные суммы, характеристики CPU, памяти и сети, сведения о службах и сверка правил IPv4. Адреса, имена устройств, ключи и пароли не включаются. Проверка маршрута запрашивает решение Linux без отправки пакетов. Проверьте текст перед передачей.</p>
      <p id="core-status" role="status">Собираем сведения на шлюзе…</p>
      <textarea id="core-json" aria-label="Отчёт Core в JSON" rows="12" readonly hidden spellcheck="false"></textarea>
      <div class="row"><button type="button" class="p" id="core-copy" disabled>Скопировать отчёт</button>
        <button type="button" id="core-save" disabled>Скачать JSON</button>
        <button type="button" id="core-retry" hidden>Повторить</button>
        <button type="button" id="core-close">Закрыть</button></div>
      <p class="sub" role="status" id="core-feedback"></p>`);
    const field = $('core-json'), status = $('core-status'), feedback = $('core-feedback');
    const copy = $('core-copy'), save = $('core-save'), retry = $('core-retry');
    $('core-close').onclick = closeModal;
    retry.onclick = show;
    const current = request = new AbortController();
    const timer = setTimeout(() => current.abort(), 45000);
    try {
      const report = await requestCoreReport(current.signal);
      if (!field.isConnected) return;
      if (report?.schema !== 'vpnguard.core-report.v1' || (!report.simulation && !report.inventory)) {
        throw new Error('Шлюз вернул неизвестный формат отчёта.');
      }
      status.textContent = reportSummary(report);
      field.value = JSON.stringify(report, null, 2);
      field.hidden = false;
      copy.disabled = save.disabled = false;
      copy.onclick = async () => {
        feedback.textContent = await copyReport(field) ? 'Отчёт скопирован.' :
          'Текст выделен. Нажмите Ctrl+C или выберите «Копировать» в меню устройства.';
      };
      save.onclick = () => {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([field.value], {type:'application/json'}));
        link.download = 'vpnguard-core-' + report.capturedUtc.replace(/:/g, '-') + '.json';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 5000);
      };
    } catch (error) {
      if (!field.isConnected) return;
      status.textContent = current.signal.aborted ? 'Время сбора истекло.' : 'Не удалось получить отчёт. ' + error.message;
      retry.hidden = false;
    } finally {
      clearTimeout(timer);
      if (request === current) request = null;
    }
  }
  return {show, cancel};
}
