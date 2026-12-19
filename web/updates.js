import { copyCard, bindCopy } from './config-copy.js';
import { $, esc, stateLabel } from './common.js';

export function createUpdatesPage({ modal, closeModal, coreReport, exitLabel, ui, setHtml, developmentHtml, get, post, toast, ask }) {
  let dependencyScan, dependencyPending = false, dependencyError = '';
  function dependenciesHtml() {
    const versions = {unknown:'Не определён',missing:'Отсутствует',detected:'Найден',compatible:'Совместим',incompatible:'Несовместим'};
    const checks = {unconfigured:'Без эталона',unavailable:'Нет данных',match:'Совпадает',mismatch:'Расхождение'};
    const owners = {system:'Система',provider:'Поставщик','managed-apt':'Пакет APT'};
    const integrity = new Map((dependencyScan?.integrity || []).map(x => [x.id,x]));
    return `<div class="card"><div class="sec">Компоненты шлюза</div><div class="row"><button id="check-dependencies" ${dependencyPending ? 'disabled' : ''}>${dependencyPending ? 'Проверка…' : 'Проверить компоненты'}</button>
      <a href="#modules">Управление модулями</a></div>
      ${dependencyError ? `<p class="err">${esc(dependencyError)}</p>` : ''}
      ${dependencyScan?.integrityError ? `<p class="err">${esc(dependencyScan.integrityError)}</p>` : ''}
      ${dependencyScan?.simulation ? '<p class="sub">В режиме имитации реальные версии пакетов недоступны.</p>' : ''}
      ${dependencyScan ? `<table><tr><th>Компонент</th><th>Версия</th><th>Кандидат</th><th>Состояние</th><th>Версия / SHA-256 по эталону</th><th>Обновляет</th><th>Выходы</th></tr>
        ${dependencyScan.components.map(d => {
          const check = integrity.get(d.id);
          const installed = [d.installed, d.version].filter(Boolean).filter((value, i, all) => all.indexOf(value) === i).join(' · ');
          return `<tr><td>${esc(d.id)}</td><td>${esc(installed || '—')}</td><td>${esc(d.candidate || '—')}</td><td>${esc(stateLabel(versions,d.state))}</td>
            <td>${check ? esc(stateLabel(checks,check.versionCheck) + ' / ' + stateLabel(checks,check.hashCheck)) : '—'}</td>
            <td>${esc(stateLabel(owners,d.update))}</td><td>${esc((d.usedBy || []).map(exitLabel).join(', ') || '—')}</td></tr>`;
        }).join('')}</table>` : ''}</div>`;
  }
  let repositoryRelease = null, repositoryBusy = false, repositoryError = '';
  function pUpdates() {
    const statuses = { prepared: 'Подготовлено', installed: 'Ожидает проверки', confirmed: 'Установлено и проверено', rolled_back: 'Выполнен откат', rollback_failed: 'Ошибка отката' };
    const job = ui.data.repositoryInstall || {};
    const jobStatus = {...statuses, staging: 'Подготовка', journal_error: 'Ошибка журнала обновления', downloading: 'Скачивание и установка', failed: 'Не удалось установить'};
    const disabled = repositoryBusy ? ' disabled' : '';
    const actions = `<div class="card"><div class="sec">Обновление из репозитория</div>
      <div class="row"><button id="rcheck"${disabled}>Проверить обновления</button>
      ${!ui.data.sim && repositoryRelease?.available && repositoryRelease.version !== ui.data.version && !['downloading','staging','installed','prepared','rollback_failed','journal_error'].includes(job.status) ? `<button class="p" id="rinstall"${disabled}>Установить ${esc(repositoryRelease.version)}</button>` : ''}
      ${job.canConfirm ? `<button class="p" id="rconfirm"${disabled}>Проверить связь и подтвердить</button>` : ''}</div>
      ${repositoryRelease ? `<p>Последний выпуск: ${esc(repositoryRelease.version)} · установлен: ${esc(ui.data.version)}</p>
        ${repositoryRelease.available ? `<ul>${(repositoryRelease.changes || []).map(c => `<li>${esc(c)}</li>`).join('')}</ul><a href="https://github.com/Fogiku/VpnGuard_linux/blob/v${encodeURIComponent(repositoryRelease.version)}/CHANGELOG.md">Журнал доступной версии</a>` : ''}` : ''}
      ${job.status ? `<p>${job.version ? esc(job.version) + ' · ' : ''}${esc(jobStatus[job.status] || job.status)} ${esc(job.message || '')}</p>` : ''}
      ${repositoryError ? `<p class="err">${esc(repositoryError)}</p>` : ''}</div>`;
    setHtml(`<div class="card"><div class="sec">Linux · ${esc(ui.data.version)}</div><p class="sub">Для первого перехода со старой версии можно использовать Windows.</p><div class="row"><a href="Update-VpnGuard.ps1" download>Скачать скрипт для Windows</a><a href="https://github.com/Fogiku/VpnGuard_linux#обновление-шлюза-из-windows">Инструкция по обновлению</a></div></div>` + actions +
      `<div class="card"><div class="sec">Platform Core v2.0 · подготовка</div>
      <p>Этап 00 · Сверка шлюза. Этап 01 · Проект архитектуры подготовлен, решение G1 открыто.</p>
      <p class="sub">Сформируйте сводку для проверки текущей установки. Её можно скопировать или скачать. Автоматической отправки нет.</p>
      ${!ui.data.sim && ui.data.modules?.some(m => m.id === 'wg') ? '<button type="button" class="p" id="core-pair">Сравнить маршруты LAN и WG</button>' : ''}
      <button type="button" id="core-report">Отчёт Core</button>
      ${ui.data.sim ? '' : '<button type="button" id="core-paths">Отчёт Core с путями клиентов</button><p class="sub">Для сравнения LAN и WG откройте один адрес с обоих клиентов одного профиля и запустите замер. До 5 секунд шлюз сопоставляет заголовки TCP и UDP в обоих направлениях. Правила сети сохраняются без изменений. Адреса и содержимое пакетов в отчёт не входят.</p>'}</div>` + (ui.data.sim ? '' : copyCard()) + dependenciesHtml() + developmentHtml() +
      (ui.data.releases || []).map(r => `<div class="card"><div class="sec">${esc(r.version)} · ${esc(r.date)}</div><ul>${r.changes.map(c => `<li>${esc(c)}</li>`).join('')}</ul></div>`).join('') +
      `<div class="sec">История установки</div><div class="card">${(ui.data.updates || []).length ? `<table><tr><th>Время</th><th>Версия</th><th>Результат</th><th>Описание</th></tr>${ui.data.updates.slice().reverse().map(e => `<tr><td style="white-space:nowrap">${esc(new Date(e.at).toLocaleString('ru-RU'))}</td><td>${esc(e.version)}</td><td>${esc(statuses[e.status] || e.status)}</td><td>${esc(e.description)}</td></tr>`).join('')}</table>` : '<p class="sub">Установки с журналированием ещё не выполнялись.</p>'}</div>`);
    async function request(action) {
      repositoryBusy = true;
      repositoryError = '';
      pUpdates();
      try {
        if (action === 'check') repositoryRelease = await get('repository/check');
        else {
          const body = action === 'install' ? {version: repositoryRelease.version} : {job: job.job};
          const result = await post('repository/' + action, body, true);
          if (result === null) throw new Error($('toast').textContent);
          toast(result);
        }
      } catch (err) { repositoryError = err.message; }
      finally { repositoryBusy = false; if (ui.page === 'updates') pUpdates(); }
    }
    $('check-dependencies').onclick = async () => {
      if (dependencyPending) return;
      dependencyPending = true;
      dependencyError = '';
      pUpdates();
      try { dependencyScan = await get('dependencies/overview', AbortSignal.timeout(25000)); }
      catch (err) { dependencyError = err.message; }
      finally { dependencyPending = false; if (ui.page === 'updates') pUpdates(); }
    };
    if (!ui.data.sim) bindCopy({modal,closeModal,version:ui.data.version,showReport:coreReport.show});
    $('core-report').onclick = coreReport.show;
    if ($('core-pair')) $('core-pair').onclick = () => coreReport.pair(get);
    if ($('core-paths')) $('core-paths').onclick = () => coreReport.show(true);
    $('rcheck').onclick = () => request('check');
    if ($('rinstall')) $('rinstall').onclick = async () => {
      if (await ask('Агент перезапустится. После восстановления страницы подтвердите обновление в течение четырёх минут, иначе шлюз вернёт прежнюю версию.', 'Установить обновление')) request('install');
    };
    if ($('rconfirm')) $('rconfirm').onclick = () => request('confirm');
  }
  return { pUpdates };
}
