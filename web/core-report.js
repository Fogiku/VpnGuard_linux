import { archiveMatchText } from './config-copy.js';
import { openPair, pairRequest } from './core-pair.js';
import { readiness, readinessText } from './core-readiness.js';
import { clientPathTable } from './core-paths.js';
import { $ } from './common.js';

export function reportSummary(report) {
  if (report.simulation) return 'Имитация. Сведения с физического шлюза не собирались.';
  const info = report.inventory;
  const notes = [];
  const pair = report.pairCheck;
  if (pair?.udpRequested) {
    if (!pair.stunTargets) notes.push('UDP · шлюз не получил IPv4-адрес Cloudflare STUN. Проверка STUN пропущена.');
    else if (pair.lanStarted && pair.wgStarted && (!pair.lanWebRTC || !pair.wgWebRTC)) {
      notes.push('UDP · WebRTC недоступен на устройстве ' +
        [!pair.lanWebRTC && 'LAN',!pair.wgWebRTC && 'WG'].filter(Boolean).join(' и ') + '.');
    } else notes.push('Проверка STUN использует UDP/3478. Браузер и шлюз могут получить разные адреса DNS. Результат не подтверждает работу QUIC.');
  }
  for (const n of [200,208]) {
    const counter = report.clientPaths?.['queue'+n];
    if (counter?.bound) notes.push('NFQUEUE ' + n + ' за окно путей всех клиентов · прирост ' +
      (counter.sequenceDelta ?? 'неизвестен') + ', потери ' + (counter.dropsDelta ?? 'неизвестны') + '.');
  }
  if (info.privilegeDirectives?.unitRead && info.service?.noNewPrivs === false) {
    notes.push('NoNewPrivileges в шаблоне службы включён. ' +
      (info.privilegeDirectives.override === false ? 'В дополнении он явно отключён.' :
       info.privilegeDirectives.unit === false ? 'В файле службы он явно отключён.' :
       'Сверьте локальную службу и дополнения с шаблоном установки.'));
  }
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
  for (const {priority, check, earlierLookups, tableDefaultSeen} of checks) {
    const prefix = 'Правило ' + (priority ?? 'без номера') + '. ';
    if (check.control?.sameTable === false) {
      notes.push(prefix + 'Для контрольного адреса Linux выбрал другую таблицу.');
      if (tableDefaultSeen === false) notes.push('В таблице этого правила не найден обычный маршрут по умолчанию.');
      if (earlierLookups?.length) notes.push('Та же метка подходит под более ранние правила с приоритетом ' + earlierLookups.join(', ') + '.');
    } else if (!check.control) notes.push(prefix + 'Нет результата для контрольного адреса.');
    if (check.pairTargets) {
      const confirmed = check.pairTargets.filter(Boolean);
      notes.push(prefix + 'Локальные запросы к таблице для целей мастера · ' +
        confirmed.length + ' из 2, выбрана другая таблица · ' + confirmed.filter(r => !r.sameTable).length + '.');
    }
    if (check.rechecked) notes.push(prefix + 'Сокеты проверены повторно. В первом снимке с этой меткой · ' +
      check.earlierSocketsSeen + ', во втором · ' + check.socketsSeen + '.');
    const sample = check.sample;
    const answered = sample ? sample.sameTable + sample.differentTable : Number(!!check.socket);
    if (!answered) {
      const why = check.socketsSeen === 0 ? 'Сокетов с этой меткой не найдено.' :
        check.socketsSeen == null ? 'Список сокетов недоступен.' : 'Нет результата поиска по сокетам.';
      notes.push(prefix + why + ' Путь подключённых сокетов не подтверждён.');
    } else if (sample) {
      notes.push(prefix + 'Маршрут определён для ' + answered + ' из ' + sample.eligible +
        ' подходящих сокетов. Расхождений с таблицей правила · ' + sample.differentTable + '.');
    } else if (check.socket.sameTable === false) {
      notes.push(prefix + 'Для параметров подключённого сокета Linux выбрал другую таблицу.');
    }
  }
  if (checks.length) notes.push('Локальный поиск маршрута не подтверждает путь пакетов клиентов LAN и WG.');
  if (report.routingIPv6?.rules) {
    const rules = report.routingIPv6.rules;
    notes.push('Правил IPv6 в отчёте · ' + rules.length + ', с меткой · ' + rules.filter(r => r.hasMark).length + '.');
  }
  if (report.routingIPv6?.truncated) notes.push('Показаны первые 16 правил IPv6.');
  const net = info.network;
  const ip6 = net?.ipv6Context;
  if (ip6) notes.push('IPv6 · пересылка ' + (ip6.forwarding == null ? 'неизвестна' : ip6.forwarding ? 'включена' : 'выключена') +
    ', адресов scope global · ' + (ip6.globalAddresses ?? '—') + ', маршрутов по умолчанию · ' + (ip6.unicastDefaults ?? '—') + '.');
  for (const table of net?.inetEvidence?.tables || []) {
    if (table.unitMentions?.length) notes.push('Дополнительная таблица inet (' + table.hooks.join(', ') +
      ') упоминается в команде службы очереди ' + table.unitMentions.join(', ') + '. Авторство правил требует проверки.');
  }
  const extraQueues = net?.inetEvidence?.tables?.flatMap(t => t.queues || []) ?? [];
  const shared = extraQueues.filter(q => q.number === 200).length;
  if (shared) notes.push('Дополнительные правила с NFQUEUE 200 · ' + shared + '. Повторная обработка пакетов требует проверки.');
  if (net?.inetEvidence?.truncated || net?.inetEvidence?.tables?.some(t => t.queuesTruncated)) {
    notes.push('Часть таблиц или очередей не вошла в отчёт.');
  }
  const otherQueue = net?.nfqueue?.queue208;
  if (otherQueue?.bound) notes.push('NFQUEUE 208 · прирост счётчика за отдельный замер ' + (otherQueue.sequenceDelta ?? '—') +
    ', потери ' + (otherQueue.dropsDelta ?? '—') + '.');
  const queue = net?.nfqueue?.queue200;
  if (queue?.dropsDelta > 0) notes.push('Потери в NFQUEUE 200 за время замера · ' + queue.dropsDelta + '.');
  if (shared && queue?.bound === false) notes.push('Слушатель NFQUEUE 200 не обнаружен.');
  for (const listener of net?.nfqueue?.listeners?.queues || []) {
    const name = listener.processHint === 'multiple' ? 'несколько вариантов' :
      (!listener.processHint || listener.processHint === 'other') ? 'процесс не определён' : listener.processHint;
    notes.push('NFQUEUE ' + listener.number + ' · ' + name +
      (listener.managedService === true ? ' (служба VpnGuard nfqws2)' :
        listener.managedService === false ? ' (вне службы VpnGuard nfqws2)' : '') + '.');
    const unit = listener.service;
    if (unit?.verified) {
      const hints = [...new Set([...(unit.unitHints || []), ...(unit.executableHints?.tokens || [])])];
      notes.push('Группа службы подтверждена в systemd' + (unit.vpnguardPrefix ? ' · vpnguard-*' : '') + (unit.source ? ' · ' + unit.source : '') +
        (hints.length ? ' · ' + hints.join(', ') : '') + '.');
      if (listener.number === 208) {
        const flags = [];
        if (unit.unitState === 'enabled') flags.push('включена в автозагрузку');
        if (unit.overrides) flags.push('есть дополнения systemd');
        if (unit.signals?.queueArguments?.includes(208)) flags.push('в запуске явно указана очередь 208');
        if (unit.linkedToAgent) flags.push('есть связь с агентом в зависимостях systemd');
        if (flags.length) notes.push('Служба очереди 208 · ' + flags.join(', ') + '.');
      }
      if (unit.timerLinked) notes.push('Связь с таймером systemd' +
        (unit.timerHints?.flat().length ? ' · ' + unit.timerHints.flat().join(', ') : '') + '.');
    } else if (unit?.kind === 'scope') notes.push('Слушатель в группе scope.');
    else if (unit) notes.push('Служба слушателя не подтверждена.');
  }
  if (net?.nfqueue?.listeners?.partial) notes.push('Проверена часть слушателей очередей.');
  const archive = report.lastVerifiedArchive;
  if (archive) notes.push('Сохранённый архив проверен ' + archive.checkedUtc + ', файлов · ' + archive.files +
    '. ' + archiveMatchText(archive.matchesLastExport) + ' Восстановление на диске не выполнялось.');
  const copy = report.lastVerifiedConfigCopy;
  if (report.lastConfigExport && copy?.mode === 'memoryTest') {
    notes.push('Последний экспорт до проверки в памяти · ' + report.lastConfigExport.capturedUtc +
      ', файлов · ' + report.lastConfigExport.files + '.');
  }
  if (copy) notes.push('Последняя успешная проверка копии настроек · ' + copy.capturedUtc +
    ', файлов · ' + copy.files + (copy.mode === 'memoryTest' ? '. Только проверка в памяти.' : '. Архив подготовлен для скачивания.'));
  else if (!archive) notes.push('С запуска агента нет записи об успешной проверке копии.');
  const daemon = info.daemonPrivileges;
  if (daemon?.noNewPrivileges === false) notes.push('В настройках службы выключен NoNewPrivileges. Шаблон VpnGuard включает его.');
  if (typeof daemon?.noNewPrivileges === 'boolean' && typeof info.service?.noNewPrivs === 'boolean' &&
      info.service.noNewPrivs !== daemon.noNewPrivileges) notes.push('Настройка NoNewPrivileges и состояние процесса различаются.');
  if (info.service?.sandbox?.effective?.sysAdmin) notes.push('У процесса есть CAP_SYS_ADMIN. Проверьте необходимость расширенных прав.');
  if (daemon?.reloadNeeded) notes.push('systemd сообщает об изменении файлов службы на диске.');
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
  if (info.timerDetails?.some(timer => timer?.roleHint === 'recovery' &&
      (!timer.service?.actionHint || ['other', 'shell', 'python'].includes(timer.service.actionHint)))) {
    notes.push('Действие таймера восстановления не установлено.');
  }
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

export function createCoreReport({ modal, closeModal, requestCoreReport, requestCoreLabels }) {
  let request, stopPair;
  function pair(get) {
    stopPair = openPair({modal,closeModal,get,run:(id,stop) => {
      // The local participant must survive the transition between modals.
      stopPair = null;
      show({pairID:id,stop});
    }});
  }
  function cancel() {
    stopPair?.();
    stopPair = null;
    request?.abort();
    request = null;
  }
  async function show(mode) {
    const session = mode?.pairID;
    const withPaths = mode === true || !!session;
    modal(`<div class="sec">Отчёт для Platform Core</div>
      <p class="sub">В отчёте есть версия, контрольные суммы, характеристики CPU, памяти и сети, сведения о службах, очередях и правилах IPv4 и IPv6. Адреса, имена устройств, ключи и пароли не включаются. Проверка маршрута запрашивает решение Linux без отправки пакетов. Проверьте текст перед передачей.</p>
      <div id="core-g1" style="white-space:pre-line"></div>
      <p id="core-status" role="status">${withPaths ? 'Сопоставляем трафик клиентов и собираем сведения на шлюзе…' : 'Собираем сведения на шлюзе…'}</p>
      <div id="core-path-table"></div>
      <details id="core-local" hidden><summary>Показать локальные имена служб, таймеров и таблиц</summary>
        <p class="sub">Отдельный замер только для этой панели. Имена могут быть личными. В копию и скачиваемый JSON они не входят.</p>
        <div id="core-labels" style="white-space:pre-wrap;overflow-wrap:anywhere" role="status"></div>
      </details>
      <textarea id="core-json" aria-label="Отчёт Core в JSON" rows="12" readonly hidden spellcheck="false"></textarea>
      <div class="row"><button type="button" class="p" id="core-copy" disabled>Скопировать отчёт</button>
        <button type="button" id="core-save" disabled>Скачать JSON</button>
        <button type="button" id="core-retry" hidden>Повторить</button>
        <button type="button" id="core-close">Закрыть</button></div>
      <p class="sub" role="status" id="core-feedback"></p>`);
    if (session) stopPair = mode.stop;
    const field = $('core-json'), status = $('core-status'), feedback = $('core-feedback');
    const copy = $('core-copy'), save = $('core-save'), retry = $('core-retry');
    $('core-close').onclick = closeModal;
    retry.onclick = session ? closeModal : () => show(withPaths);
    if (session) retry.textContent = 'Закрыть и создать новую пару в разделе обновлений';
    const current = request = new AbortController();
    const timer = setTimeout(() => current.abort(), withPaths ? 60000 : 45000);
    try {
      const report = session ? await pairRequest('run',{id:session},current.signal) :
        await requestCoreReport(current.signal, withPaths);
      if (!field.isConnected) return;
      if (report?.schema !== 'vpnguard.core-report.v1' || (!report.simulation && !report.inventory)) {
        throw new Error('Шлюз вернул неизвестный формат отчёта.');
      }
      const g1 = readiness(report);
      if (g1) {
        report.g1 = g1;
        $('core-g1').textContent = readinessText(g1);
        const local = $('core-local'), labels = $('core-labels');
        local.hidden = false;
        local.ontoggle = async () => {
          if (!local.open || !local.isConnected || request) return;
          const controller = request = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 18000);
          labels.textContent = 'Проверяем локальные имена…';
          try {
            const result = await requestCoreLabels(controller.signal);
            labels.textContent = result.localNames.join('\n') || 'Нет подтверждённых имён.';
          } catch {
            labels.textContent = 'Не удалось собрать имена. Закройте и раскройте блок повторно.';
          } finally {
            clearTimeout(timeout);
            if (request === controller) request = null;
          }
        };
      }
      status.textContent = reportSummary(report);
      $('core-path-table').innerHTML = clientPathTable(report.clientPaths);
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
      if (session) pairRequest('cancel',{id:session},AbortSignal.timeout(4000)).catch(() => {});
      if (!field.isConnected) return;
      status.textContent = current.signal.aborted ? 'Время сбора истекло.' : 'Не удалось получить отчёт. ' + error.message;
      retry.hidden = false;
    } finally {
      clearTimeout(timer);
      if (request === current) request = null;
    }
  }
  return {show, cancel, pair};
}
