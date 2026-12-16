import { $, esc, rate, displayDate, stateLabel } from './common.js';
import { routeGroups } from './routing-model.js';
import { createRequests } from './requests.js';
import { createTerminalPage } from './terminal.js';
import { createClientsPage } from './clients.js';
import { createServicesPage } from './route-services.js';
import { createRoutesPage } from './routes.js';
import { createJournalPage } from './journal.js';
import { createUpdatesPage } from './updates.js';
import { createLogsPage } from './logs.js';
import { startResources } from './resources.js';

const ui = { data: null, page: location.hash.slice(1) || 'home', lastPage: '', lastKey: '',
  profile: '', client: '', expanded: '', drag: null, wire: null };
$('menu-toggle').onclick = () => $('nav').classList.toggle('open');
// VpnGuard для Linux. Страницы модулей используют поля, действия и таблицы, которые присылает агент.
let DIAGNEW = true, MODAL = null;

const interfaceModeKey = 'vpnguard.interface-mode';
let interfaceMode;
try { interfaceMode = localStorage.getItem(interfaceModeKey); }
catch (_) { /* A browser may disable storage. */ }
const basicInterface = () => interfaceMode === 'basic';
const requestedPage = () => location.hash.slice(1) || 'home';
function effectivePage() {
  const page = requestedPage();
  if (basicInterface() && page !== 'home') {
    history.replaceState(null, '', '#home');
    return 'home';
  }
  return page;
}
function updateInterfaceMode() {
  $('interface-mode').value = basicInterface() ? 'basic' : 'advanced';
  document.body.dataset.interfaceMode = $('interface-mode').value;
  ui.page = effectivePage();
}
updateInterfaceMode();
$('interface-mode').onchange = ev => {
  interfaceMode = ev.target.value;
  try { localStorage.setItem(interfaceModeKey, interfaceMode); }
  catch (_) { /* Keep the choice in this page when storage is disabled. */ }
  updateInterfaceMode();
  $('nav').classList.remove('open');
  if (basicInterface()) {
    closeWebTerminal();
    $('process-resources').open = false;
  }
  ui.lastKey = ''; ui.lastPage = ''; DIAGNEW = true;
  if (ui.data) {
    renderNavigation();
    render();
  }
  refresh(true);
};



const NAVIGATION = [
  ['', [['home', 'Главная']]],
  ['СЕТЕВАЯ ИНФРАСТРУКТУРА', [['gateway', 'Сетевые интерфейсы'], ['clients', 'Клиенты и сети'], ['local-networks', 'Локальные сети']]],
  ['ВХОДЯЩИЕ СЕРВИСЫ', [['ingress', 'Обзор входящих сервисов'], ['lan', 'LAN Gateway'], ['wg', 'WireGuard Server'],
    ['awg-server', 'AmneziaWG Server'], ['add-ingress', 'Добавить сервис']]],
  ['ИСХОДЯЩИЕ СЕРВИСЫ', [['egress', 'Обзор интернет-выходов'], ['direct', 'Direct'], ['zapret', 'zapret2'], ['meduza', 'MeduzaVPN'],
    ['wg-client', 'WireGuard Client'], ['awg', 'AmneziaWG Client'], ['olc', 'olcRTC'], ['external-tun', 'External TUN'], ['add-egress', 'Добавить выход']]],
  ['УПРАВЛЕНИЕ ТРАФИКОМ', [['global', 'Глобальная политика'], ['routes', 'Правила маршрутизации'], ['route-services', 'Приложения и сервисы'], ['dns', 'DNS'],
    ['flows', 'Потоки и приложения'], ['problem-traffic', 'Проблемный трафик']]],
  ['АДАПТИВНОЕ УПРАВЛЕНИЕ', [['adaptive', 'Adaptive Controller'], ['strategies', 'Поиск стратегий'], ['experience', 'База опыта'],
    ['recovery', 'Резервы и восстановление'], ['ai', 'Искусственный интеллект']]],
  ['СИСТЕМА', [['modules', 'Управление модулями'], ['mon', 'Мониторинг'], ['diag', 'Диагностика'], ['logs', 'Журнал событий'],
    ['updates', 'Зависимости и обновления'], ['settings', 'Настройки'], ['remote-api', 'Внешний API']]],
];
const NAV_NAMES = new Map(NAVIGATION.flatMap(([, items]) => items));
const navGlyphs = {
  home:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  gateway:'M12 5v6m-7 5v-5h14v5 M9 2h6v4H9z M2 16h6v5H2z M16 16h6v5h-6z',
  clients:'M2 4h15v11H2z M6 20h7m-3-5v5 M18 10h4v11h-4z',
  'local-networks':'M3 13h18v7H3z m4 4h1m3 0h1m5-4V7m-4-1a6 6 0 0 1 8 0m-6 2a3 3 0 0 1 4 0',
  ingress:'M12 4h6v16h-6M3 12h11m-4-4 4 4-4 4',
  egress:'M11 4H5v16h6m-1-8h11m-4-4 4 4-4 4',
  add:'M12 4v16M4 12h16',
  global:'m9 15 6-6m-8 9-2 2a2 2 0 0 1-3-3l4-4a2 2 0 0 1 3 0m6-2a2 2 0 0 0 3 0l4-4a2 2 0 0 0-3-3l-2 2',
  'route-services':'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  routes:'M3 4h18l-7 8v6l-4 2v-8z',
  dns:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0zM2 12h20m-10-10c6 5 6 15 0 20-6-5-6-15 0-20z',
  flows:'M3 4h18v16H3z m2 9h3l3-5 3 8 3-4h2',
  'problem-traffic':'M12 2l8 3v6c0 5-6 9-8 11-2-2-8-6-8-11V5z m0 6v5m0 3h.01',
  adaptive:'M3 3h6v6H3z M15 15h6v6h-6z M6 9v9h9m-6-12h9v9',
  strategies:'M15 10a6 6 0 1 1-12 0 6 6 0 1 1 12 0zm-2 4 7 7',
  experience:'M20 5c0 4-16 4-16 0s16-4 16 0zM4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0',
  recovery:'M20 9a8 8 0 0 0-14-4L3 8m0-5v5h5m-4 7a8 8 0 0 0 14 4l3-3m0 5v-5h-5',
  ai:'M8 3c-3-1-5 2-4 5-3 2-2 6 1 7-1 4 4 6 7 3 3 3 8 1 7-3 3-1 4-5 1-7 1-3-1-6-4-5-2-2-4-1-4 1-1-2-3-3-4-1zM12 4v14',
  modules:'M8 4h3c-1-4 5-4 4 0h4v5c4-1 4 5 0 4v6h-5c1-4-5-4-4 0H5v-5c4 1 4-5 0-4V4z',
  mon:'M3 20h18M6 17v-5m5 5V8m5 9V5m4 12V3M3 9l5-4 4 1 5-4',
  diag:'M5 3H3v5a4 4 0 0 0 8 0V3H9m-2 9v3a5 5 0 0 0 10 0v-3m3-2a3 3 0 1 1-6 0 3 3 0 1 1 6 0z',
  logs:'M6 20V4h15v16H6z M9 8h9m-9 4h9m-9 4h5 M3 6h4m-4 4h4m-4 4h4m-4 4h4',
  updates:'m12 2 9 5v10l-9 5-9-5V7z M3 7l9 5 9-5m-9 5v10m-5-17 10 5',
  settings:'m9 3 1-1h4l1 3 3 1 3-1 2 4-2 2v2l2 2-2 4-3-1-3 1-1 3h-4l-1-3-3-1-3 1-2-4 2-2v-2l-2-2 2-4 3 1 3-1z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0z',
  'remote-api':'M8 3v6m8-6v6m-11 0h14v3a7 7 0 0 1-14 0z m7 10v3'
};
function menuIcon(id) {
  const icon = navGlyphs[id] || (id.startsWith('add-') ? navGlyphs.add : ['lan','wg','awg-server'].includes(id) ? navGlyphs.ingress : navGlyphs.egress);
  return `<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icon}"/></svg>`;
}
function featureVisible(id) {
  const f = ui.data?.panelFeatures?.[id];
  const exit = ui.data?.routes.exits?.find(e => e.id === id);
  return (!f || f.installed && f.enabled) && !exit?.disabled;
}
function featureState(id) {
  const f = ui.data?.panelFeatures?.[id];
  if (f && !f.installed) return 'не установлен';
  if (f && !f.enabled) return 'выключен';
  if (ui.data?.routes.exits?.find(e => e.id === id)?.disabled) return 'исключён из маршрутизации';
  return '';
}
function moduleLink(id, title) {
  if (ui.data?.panelFeatures?.[id]?.enabled === false) return '';
  const unavailable = featureState(id);
  return unavailable ? `<span class="sub">${esc(title)} · ${unavailable}</span>` : `<a href="#${esc(id)}">${esc(title)}</a>`;
}
let TT = 0;
function toast(t, bad) { const el = $('toast'); el.textContent = t; el.style.display = 'block'; el.style.color = bad ? 'var(--bad)' : ''; clearTimeout(TT); TT = setTimeout(() => { el.style.display = 'none'; }, bad ? 6000 : 2800); }
function login() {
  if (MODAL) return;
  modal(`<div class="sec">Вход</div><form id="lf"><div class="field"><label for="lt">Пароль веб-интерфейса (web.token)</label><input type="password" id="lt" autocomplete="current-password"></div><div class="row" style="margin-top:12px"><button class="p" type="submit">Войти</button><span class="err" id="le"></span></div></form><p class="sub">Получить пароль на шлюзе <code>sudo vpnguard --panel-password</code></p>`);
  $('lf').onsubmit = async ev => {
    ev.preventDefault();
    const r = await fetch('/api/login', { method: 'POST', body: new URLSearchParams({ token: $('lt').value }) });
    if (r.ok) { closeModal(); refresh(true); }
    else if (r.status === 429) $('le').textContent = 'Слишком много попыток. Повторите вход позже.';
    else $('le').textContent = 'Неверный пароль';
  };
}
let pendingConfirmation = null;
function modal(html) {
  if (MODAL) closeModal();
  MODAL = true;
  $('mbody').innerHTML = html;
  $('modal').style.display = 'flex';
  const first = $('mbody').querySelector('input,textarea,select,button');
  if (first) first.focus();
}
function closeModal() {
  MODAL = null;
  $('modal').style.display = 'none';
  $('mbody').replaceChildren();
  if (pendingConfirmation) {
    pendingConfirmation(false);
    pendingConfirmation = null;
  }
}
$('modal').addEventListener('click', ev => { if (ev.target === $('modal')) closeModal(); });
document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && MODAL) closeModal(); });
function ask(text, yes) {
  return new Promise(resolve => {
    modal(`<p>${esc(text)}</p><div class="row"><button class="p" id="my">${esc(yes || 'Да')}</button><button id="mn">Отмена</button></div>`);
    pendingConfirmation = resolve;
    $('my').onclick = () => {
      pendingConfirmation = null;
      closeModal();
      resolve(true);
    };
    $('mn').onclick = closeModal;
  });
}
function fieldHtml(f, id) {
  const v = f.value == null ? '' : f.value, o = f.options || [];
  const ctl = f.type === 'bool' ? `<select id="${id}"><option value="true"${v === 'true' ? ' selected' : ''}>да</option><option value="false"${v !== 'true' ? ' selected' : ''}>нет</option></select>`
    : f.type === 'select' ? `<select id="${id}">${(o.some(x => x.V === v) ? o : o.concat([{ V: v, T: v || '—' }])).map(x => `<option value="${esc(x.V)}"${x.V === v ? ' selected' : ''}>${esc(x.T)}</option>`).join('')}</select>`
    : f.type === 'textarea' ? `<textarea id="${id}">${esc(v)}</textarea>`
    : f.type === 'code' ? `<textarea id="${id}" class="log" spellcheck="false">${esc(v)}</textarea>`
    : f.type === 'password' ? `<input type="password" id="${id}" autocomplete="off">`
    : `<input type="text" id="${id}" value="${esc(v)}"${f.type === 'number' ? ' inputmode="numeric"' : ''}>`;
  return `<div class="field"><label for="${id}">${esc(f.title)}</label>${ctl}${f.help ? `<span class="help">${esc(f.help)}</span>` : ''}</div>`;
}
function draftComparison(report, draft) {
  if (report?.schema !== 1 || report.source !== 'paired_client_browser' || report.profile_source !== 'file_sha256')
    throw new Error('Выберите JSON-отчёт compare_client_profiles.py с файловыми ревизиями.');
  if (report.profiles?.length !== 2 || report.profiles[0] !== draft.baseSha256 || report.profiles[1] !== draft.sha256)
    throw new Error('Ревизии отчёта не совпадают с исходным профилем и черновиком в указанном порядке.');
  const service = draft.scenario === 'discord' ? 'discord_gateway' : draft.scenario;
  const series = report.comparison?.[service];
  if (!Array.isArray(series?.pairs) || series.pairs.length < 2 || series.pairs.length > 5)
    throw new Error('В отчёте нет парной серии для этого приложения.');
  const labels = new Map([['observed','Успех'], ['failure','Сбой'], ['control_inconclusive','Не прошёл HTTPS-контроль'], ['inconclusive','Недостаточно данных']]);
  const rows = series.pairs.map(pair => {
    if (!Array.isArray(pair?.states) || pair.states.length !== 2 || !pair.states.every(s => labels.has(s)) ||
        !Array.isArray(pair.utc) || pair.utc.length !== 2 || !pair.utc.every(t => typeof t === 'string' && Number.isFinite(Date.parse(t))))
      throw new Error('Некорректная пара измерений в отчёте.');
    return '<tr>' + pair.states.map((state, i) => `<td>${esc(pair.utc[i])}<br>${labels.get(state)}</td>`).join('') + '</tr>';
  });
  const outcomes = new Map([['both_observed','Оба профиля прошли проверку'], ['only_first_observed','Проверку прошёл только исходный профиль'],
    ['only_second_observed','Проверку прошёл только черновик'], ['both_failed','Сбой на обоих профилях'], ['inconclusive','Результат неопределён']]);
  if (!outcomes.has(series.outcome)) throw new Error('Неизвестный итог сравнения.');
  const reasons = [];
  const states = series.pairs.map(pair => pair.states.join('/'));
  const profiles = [0, 1];
  const counts = profiles.map(i => Object.fromEntries([...labels.keys()].map(state =>
    [state, series.pairs.filter(pair => pair.states[i] === state).length])));
  if (!Array.isArray(series.sample_counts) || series.sample_counts.length !== 2 ||
      counts.some((profile, i) => Object.entries(profile).some(([state, n]) => series.sample_counts[i]?.[state] !== n)))
    throw new Error('Счётчики отчёта не совпадают с результатами отдельных проб.');
  if (counts.some(profile => profile.control_inconclusive)) reasons.push('В одной или нескольких пробах не прошёл HTTPS-контроль.');
  if (counts.some(profile => profile.inconclusive)) reasons.push('В одной или нескольких пробах недостаточно данных о приложении.');
  if (new Set(states).size > 1) reasons.push('Пары измерений дали разные результаты.');
  const families = Object.keys(series.pairs[0].egress?.[0] || {}).sort();
  let exitMismatch = false;
  for (const pair of series.pairs) {
    if (families.length === 0 && pair.egress === undefined) continue;
    if (!families.length || !families.every(f => f === 'v4' || f === 'v6') ||
        !Array.isArray(pair.egress) || pair.egress.length !== 2)
      throw new Error('Некорректный набор проверок выхода.');
    for (const checks of pair.egress) {
      if (!checks || Object.keys(checks).length !== families.length ||
          !families.every(f => typeof checks[f]?.status === 'string' && checks[f].status))
        throw new Error('В отчёте отсутствуют проверки выхода для части проб.');
      if (families.some(f => checks[f].status !== 'matched')) exitMismatch = true;
    }
  }
  if (exitMismatch) reasons.push('Проверка ожидаемого сетевого выхода не прошла.');
  const expected = new Map([['observed/observed','both_observed'], ['failure/failure','both_failed'],
    ['observed/failure','only_first_observed'], ['failure/observed','only_second_observed']]);
  const derived = reasons.length ? 'inconclusive' : expected.get(states[0]);
  if (series.outcome !== derived) throw new Error('Итог отчёта противоречит результатам отдельных проб.');
  const details = reasons.map(reason => `<p>${reason}</p>`).join('');
  return `<p>${esc(service === 'youtube' ? 'YouTube' : 'Discord Gateway')} · ${outcomes.get(series.outcome)}</p>${details}<table><thead><tr><th>Исходный профиль</th><th>Черновик</th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
}

// действие модуля: подтверждение и/или форма с аргументами, затем запрос
function showZapretDraft(draft) {
  const trialText = trial => {
    if (!trial) return 'Локальная HTTP-проверка ещё не выполнялась.';
    const outcome = {passed:'Проверка прошла', failed:'Ошибка проверки', simulated:'Симуляция'}[trial.outcome] || 'Неизвестный результат';
    return trial.finished + ' · ' + outcome + '. ' + trial.detail;
  };
  modal(`<div class="sec">${draft.status === 'draft' ? 'Черновик стратегии zapret2' : 'Нужно измерение'}</div>
    <p>${esc(draft.reason)}</p>${draft.status === 'draft' ? `<p class="sub">${esc(draft.created)} · ${esc(draft.model)} · ${esc(draft.scenario)} · профиль ${esc(draft.base)}</p>${draft.flowSamples?.length ? `<p>Клиентская проба Discord · TCP закреплён за zapret · HTTPS-контроль пройден</p><ul>${draft.flowSamples.map(s => `<li>${esc(s.utc)} · ${esc(s.outcome)}</li>`).join('')}</ul>` : ''}<label>Исходные параметры</label><pre>${esc(draft.original)}</pre>
    <label>Предложенные параметры</label><pre>${esc(draft.args)}</pre><p>SHA-256 ${esc(draft.sha256)}</p>
    <button id="draft-test">Испытать локально</button><button id="draft-save">Скачать черновик</button><button id="draft-base">Скачать исходный профиль</button><p id="draft-result" role="status">${esc(trialText(draft.trial))}</p>
    <label for="draft-comparison">Парный отчёт compare_client_profiles.py (JSON)</label><input type="file" id="draft-comparison" accept=".json,application/json"><div id="draft-pairs" role="status"></div><button id="draft-admit" hidden>Добавить проверенный профиль в резерв</button>` : ''}
    <button id="draft-close">Закрыть</button>`);
  $('draft-close').onclick = closeModal;
  if (draft.status === 'draft') {
    const downloadProfile = (args, hash) => {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([args + '\n'], {type:'text/plain'}));
      link.download = 'zapret-' + hash.slice(0,12) + '.args';
      link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    };
    $('draft-save').onclick = () => downloadProfile(draft.args, draft.sha256);
    $('draft-base').onclick = () => downloadProfile(draft.original, draft.baseSha256);
    let reserveReport;
    const admit = $('draft-admit');
    admit.onclick = async () => {
      if (!reserveReport) return;
      admit.disabled = true;
      try { await post('zapret-admit-reserve', {report:reserveReport}); }
      finally { admit.disabled = false; }
    };
    $('draft-comparison').onchange = async event => {
      const input = event.target, file = input.files[0], result = $('draft-pairs');
      result.textContent = ''; reserveReport = null; admit.hidden = true;
      if (!file) return;
      try {
        if (file.size > 1024 * 1024) throw new Error('Размер отчёта превышает 1 МиБ.');
        const report = JSON.parse(await file.text());
        if (input.files[0] !== file) return;
        result.innerHTML = draftComparison(report, draft);
        if (report.comparison.youtube && report.comparison.discord_gateway) {
          const other = draft.scenario === 'discord' ? 'youtube' : 'discord';
          result.innerHTML += draftComparison(report, {...draft, scenario:other});
          // Only send the evidence required for admission, omitting client addresses.
          const comparison = Object.fromEntries(Object.entries(report.comparison).map(([key, s]) => [key, {
            outcome:s.outcome, pairs:s.pairs.map(p => ({utc:p.utc, states:p.states,
              egress:p.egress?.map(checks => Object.fromEntries(Object.entries(checks).map(([f,c]) => [f,{status:c.status}])))}))
          }]));
          reserveReport = {schema:report.schema, source:report.source, profile_source:report.profile_source, profiles:report.profiles, comparison};
          const target = draft.scenario === 'discord' ? 'discord_gateway' : 'youtube';
          admit.hidden = comparison[target].outcome !== 'only_second_observed' || !Object.values(comparison).every(s => ['both_observed','only_second_observed'].includes(s.outcome));
        }
      } catch (err) {
        if (input.files[0] === file) result.textContent = err instanceof SyntaxError ? 'Не удалось прочитать JSON.' : err.message;
      }
    };
    $('draft-test').onclick = async () => {
      const button = $('draft-test'), result = $('draft-result');
      button.disabled = true; result.textContent = 'Проверка…';
      const trial = await post('zapret-draft-test-saved', {sha256:draft.sha256}, true);
      if (trial) draft.trial = trial;
      result.textContent = trialText(draft.trial); button.disabled = false;
    };
  }
}
async function runAction(modId, a, row) {
  if (modId === 'wg' && a.id === 'config') {
    const conf = await post('wg-client-config', {row}, true);
    if (!conf) return;
    modal('<div class="sec">' + esc(conf.title) + '</div><img alt="QR WireGuard" src="' + esc(conf.img) + '"><textarea readonly id="wg-export"></textarea><div class="row"><button id="wg-copy">Скопировать</button><button id="wg-download">Скачать</button><button id="wg-close">Закрыть</button></div>');
    $('wg-export').value = conf.text;
    $('wg-copy').onclick = async () => {
      try {
        await navigator.clipboard.writeText(conf.text);
        toast('Скопировано');
      } catch {
        $('wg-export').select();
        toast('Текст выделен для копирования');
      }
    };
    $('wg-download').onclick = () => {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([conf.text], {type:'text/plain'}));
      link.download = conf.file;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    };
    $('wg-close').onclick = closeModal;
    return;
  }
  if (modId === 'whitelist-bypass' && a.id === 'room') {
    const room = await post('do', {module: modId, action: 'room'}, true);
    if (typeof room === 'string') {
      modal('<label>Приглашение Телемоста<input id="wb-room" readonly></label><button id="wb-close">Закрыть</button>');
      $('wb-room').value = room;
      $('wb-room').select();
      $('wb-close').onclick = closeModal;
    }
    return;
  }
  if (modId === 'olcrtc-server' && a.id === 'download') {
    const config = await post('olcrtc-client-config', {name: row}, true);
    if (typeof config === 'string') {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([config], {type:'application/yaml'}));
      link.download = 'olcrtc-' + row + '.yaml';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    }
    return;
  }
  if (modId === 'meduza' && a.id === 'locations') {
    try {
      toast('Загружаю доступные локации MeduzaVPN…');
      const action = await get('meduzalocations');
      await runAction(modId, action);
    } catch (e) { toast(e.message, true); }
    return;
  }
  if (modId === 'zapret' && a.id === 'ai-draft-latest') {
    try { showZapretDraft(await get('zapret-draft-latest')); }
    catch (e) { toast(e.message, true); }
    return;
  }
  const compareAddress = modId === 'dns' && a.id === 'compare-address';
  const showResult = compareAddress || (modId === 'zapret' && a.id === 'trial');
  if (compareAddress) {
    const options = [];
    const add = (prefix, title, rules) => {
      for (const r of rules || []) {
        if (!r.last) options.push({V:prefix + '_' + r.id, T:title + ' / ' + (r.title || r.id)});
      }
    };
    for (const p of ui.data.routes.profiles) add(p.id, p.name, p.rules);
    for (const c of ui.data.routes.clients) add('ov_' + c.ip, c.name, c.overrides);
    if (!options.length) { toast('Нет правил с условиями', true); return; }
    a = {...a, args:a.args.map(f => f.key === 'rule' ? {...f, options, value:options[0].V} : f)};
  }
  const args = row ? { row: row } : {};
  if (a.args && a.args.length) {
    // форма остаётся открытой, пока действие не выполнено: при ошибке (например, в конфигурации) правки не теряются
    modal(`<div class="sec">${esc(a.title)}</div>${a.confirm ? `<p class="sub">${esc(a.confirm)}</p>` : ''}<form id="af"${a.args.some(f => f.type === 'code') ? ' class="wide"' : ''}><div class="form" style="grid-template-columns:1fr">${a.args.map((f, i) => fieldHtml(f, 'aa' + i)).join('')}</div><div class="row" style="margin-top:12px"><button class="p" type="submit">Выполнить</button><button type="button" id="ac">Отмена</button><span class="err" id="ae"></span></div></form>`);
    $('ac').onclick = () => closeModal();
    if (modId === 'olcrtc-server' && a.id === 'add') {
      const field = key => $('aa' + a.args.findIndex(f => f.key === key));
      const provider = field('provider'), mode = field('room_mode');
      const room = field('room'), token = field('room_token');
      const tokenHint = document.createElement('span');
      tokenHint.className = 'help';
      token.closest('.field').append(tokenHint);
      const updateRoomFields = () => {
        const auto = mode.value === 'auto', jitsi = provider.value === 'jitsi';
        room.closest('.field').hidden = auto && !jitsi;
        room.required = !auto || jitsi;
        room.placeholder = jitsi ? (auto ? 'https://jitsi.example.com' : 'https://jitsi.example.com/room')
          : provider.value === 'telemost' ? 'ID встречи или https://telemost.yandex.ru/j/…' : 'ID встречи WB Stream';
        token.closest('.field').hidden = !auto || jitsi;
        token.required = auto && !jitsi;
        token.placeholder = provider.value === 'telemost' ? 'OAuth-токен Яндекс Телемоста' : 'Токен аккаунта WB Stream';
        tokenHint.textContent = provider.value === 'telemost'
          ? 'Требуется право telemost-api:conferences.create. Токен используется для этого запроса.'
          : 'Токен сохраняется на шлюзе, чтобы служба могла открыть встречу от имени владельца.';
      };
      provider.onchange = mode.onchange = () => {
        room.value = token.value = '';
        updateRoomFields();
      };
      updateRoomFields();
    }
    $('af').onsubmit = async ev => {
      ev.preventDefault(); a.args.forEach((f, i) => { args[f.key] = $('aa' + i).value; });
      const b = $('af').querySelector('button[type=submit]'); b.disabled = true; $('ae').textContent = 'Выполняется…';
      if (modId === 'zapret' && a.id === 'ai-draft') {
        const draft = await post('zapret-draft', args, true);
        if (!b.isConnected || !MODAL) return;
        if (!draft) { b.disabled = false; $('ae').textContent = $('toast').textContent; return; }
        showZapretDraft(draft);
        return;
      }
      const r = await post('do', { module: modId, action: a.id, args: args }, showResult);
      if (r === null) { b.disabled = false; $('ae').textContent = document.getElementById('toast').textContent; return; }
      if (showResult) {
        modal(`<div class="sec">${esc(a.title)}</div><p style="white-space:pre-line">${esc(r)}</p><button id="comparison-ok">Закрыть</button>`);
        $('comparison-ok').onclick = closeModal;
        return;
      }
      closeModal();
      if (modId === 'olcrtc-server' && a.id === 'add') {
        const name = args.name.trim();
        const started = await runAction(modId, {id:'start'}, name);
        if (started) {
          closeModal();
          await runAction(modId, {id:'download'}, name);
        }
        return;
      }
      refresh(true);
    };
    return;
  } else if (a.confirm && !(await ask(a.confirm, a.title))) return;
  if (modId === 'olcrtc-server' && (a.id === 'install' || a.id === 'start') &&
      M(modId).actions.some(action => action.id === 'install')) {
    modal('<div class="sec">Установка olcRTC</div><div id="olc-install-modal" role="status">Подготовка установки…</div><button id="olc-install-close" type="button">Закрыть</button>');
    const progress = $('olc-install-modal');
    $('olc-install-close').onclick = closeModal;
    const result = await post('do', { module: modId, action: a.id, args: args });
    if (result === null) await refresh(true);
    if (progress === $('olc-install-modal') && !ui.data?.olcInstall) {
      progress.textContent = result === null ? $('toast').textContent : 'olcRTC установлен';
    }
    return result;
  }
  return await post('do', { module: modId, action: a.id, args: args });
}
const M = id => ui.data.modules.find(m => m.id === id);
function busyUI() { const a = document.activeElement, selection = window.getSelection(); return MODAL || ui.drag || ui.wire || (selection && !selection.isCollapsed) || (a && $('page').contains(a) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)); }
let stateRefresh = null;
let forceNextRefresh = false;
function refresh(force = false) {
  if (stateRefresh) {
    if (force) forceNextRefresh = true;
    return stateRefresh;
  }
  stateRefresh = runRefreshes(force);
  return stateRefresh;
}
async function runRefreshes(force) {
  try {
    do {
      forceNextRefresh = false;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      try { await refreshState(force, controller.signal); }
      finally { clearTimeout(timer); }
      force = forceNextRefresh;
    } while (force);
  } finally { stateRefresh = null; }
}
let releaseNotes, flowOffset = 0;
const seenChanges = new Set();
let changesReady = false;
function notifyChanges(state) {
  const changes = (state.routes.events || []).slice(-20).map(e => [`route:${e.id}:${e.status}`, stateLabel(routeEventStates,e.status) + ' · ' + e.reason, e.status !== 'committed']);
  for (const entry of (state.decisions || []).slice(-30)) {
    if (entry.text.startsWith('Приложение ') || entry.text.startsWith('Модуль ')) changes.push([
      JSON.stringify(entry),entry.text,entry.lvl === 'ERROR']);
  }
  const pending = changes.filter(([id]) => !seenChanges.has(id));
  for (const [id] of pending) seenChanges.add(id);
  while (seenChanges.size > 200) seenChanges.delete(seenChanges.values().next().value);
  if (changesReady && pending.length && !document.hidden) {
    const [, message, error] = pending.at(-1);
    toast(pending.length === 1 ? message : `${message} · ещё событий: ${pending.length - 1}`, error);
  }
  changesReady = true;
}
async function refreshState(force, signal) {
  const page = ui.page;
  try {
    const state = await get('state?page=' + encodeURIComponent(page) + (page === 'flows' ? '&offset=' + flowOffset + '&client=' + encodeURIComponent(flowClient) : ''), signal);
    if (page === 'updates') {
      if (releaseNotes?.version !== state.version) releaseNotes = await get('release-notes', signal);
      Object.assign(state, releaseNotes);
    }
    if (ui.page !== page) return;
    ui.data = state;
  } catch (e) { $('agent').textContent = 'нет связи с агентом'; $('adot').className = 'dot l2'; return; }
  const olcModal = $('olc-install-modal');
  if (MODAL && olcModal && ui.data.olcInstall) olcModal.innerHTML = olcInstallHtml(ui.data.olcInstall);
  const pending = ui.data.routes.pending;
  if (pending && pending.status === 'awaiting_confirmation' && pending.requester === ui.data.clientIP) {
    try {
      const ack = await fetch('/api/routeconfirm', {method:'POST',signal,headers:{'Content-Type':'application/json','X-VG':'1'},body:JSON.stringify({id:pending.id})});
      const result = await ack.json();
      if (result.ok) ui.data.routes.pending = null;
    } catch (_) { /* Без отдельного ответа таймер восстановит прежние маршруты. */ }
  }
  $('ver').textContent = 'Linux · ' + ui.data.version; $('simnote').hidden = !ui.data.sim;
  $('adot').className = 'dot l' + ui.data.hero.level; $('agent').textContent = 'агент на связи · ' + ui.data.time;
  notifyChanges(ui.data);
  if (force || !busyUI()) {
    renderNavigation();
    render();
  }
}

function renderNavigation() {
  const knownAdapters = new Set(['direct','block','packet-queue','meduza','wireguard','amnezia-wireguard','olcrtc','external-tun']);
  const adapters = ui.data.routes.exits.filter(e => !NAV_NAMES.has(e.id) && !knownAdapters.has(e.provider?.adapter)).map(e => [e.id,e.name]);
  const sections = basicInterface() ? NAVIGATION.slice(0, 1) : NAVIGATION;
  const navHtml = sections.map(([title, configured]) => {
    const items = configured.some(([id]) => id === 'add-egress') ? [...configured.slice(0,-1),...adapters,configured.at(-1)] : configured;
    const visible = items.filter(([id]) => featureVisible(id));
    return (title && visible.length ? `<hr><div class="n3 nav-heading">${title}</div>` : '') +
    visible.map(([id, name]) => {
      const level = M(id)?.status.level ?? ui.data.routes.exits.find(e => e.id === id)?.level;
      return `<a href="#${esc(id)}"${id === ui.page ? ' class="sel" aria-current="page"' : ''}>${menuIcon(id)}<span class="nav-label">${esc(name)}</span>${level >= 0 ? ` <span class="dot l${level}" aria-hidden="true"></span>` : ''}</a>`;
    }).join('');
  }).join('');
  if ($('navitems').dataset.html !== navHtml) {
    $('navitems').innerHTML = navHtml;
    $('navitems').dataset.html = navHtml;
  }
}
window.addEventListener('hashchange', () => {
  ui.page = effectivePage(); ui.lastKey = ''; ui.lastPage = ''; DIAGNEW = true;
  $('nav').classList.remove('open');
  if (ui.data) refresh(true);
});
function render() {
  if (!ui.data) return;
  const provider = ui.data.routes.exits.find(e => e.id === ui.page);
  $('title').textContent = (ui.page === 'setup' ? 'Первичная настройка' : ui.page === 'ssh-console' ? 'SSH-консоль' : NAV_NAMES.get(ui.page)) || M(ui.page)?.name || provider?.name || 'Главная';
  const fn = {home: pHome, gateway: pGateway, clients: pClients, 'local-networks': pLocalNetworks,
    ingress: pIngress, lan: pIngress, 'awg-server': pIngress, 'add-ingress': pAddIngress,
    egress: pEgress, direct: pEgress, 'wg-client': pEgress, olc: pEgress, 'external-tun': pEgress, 'add-egress': pAddEgress,
    global: pGlobal, routes: pRoutes, 'route-services': pRouteServices, 'problem-traffic': pProblemTraffic, adaptive: pAdaptive,
    strategies: pStrategies, experience: pExperience, recovery: pRecovery, ai: pAIJournal, modules: pModuleLifecycle, mon: pMon, diag: pDiag, logs: pLogs,
    updates: pUpdates, settings: pSettings, 'ssh-console': pSSHConsole, setup: pSetup, 'remote-api': pExternalAPI }[ui.page] || (M(ui.page) ? pModule : provider ? () => setHtml(egressTable([provider], 'Состояние выхода')) : pHome);
  if (!featureVisible(ui.page) && ui.page !== 'remote-api') {
    setHtml(`<div class="card">${esc($('title').textContent)} · ${featureState(ui.page)}. <a href="#modules">Управление модулями</a></div>`);
    return;
  }
  fn();
}
const hero = (lvl, title, text, extra) => `<div class="card hero st${lvl}"><div class="hero"><div><div class="big st${lvl}"><span class="dot ${lvl >= 0 ? 'l' + lvl : ''}"></span>${esc(title)}</div><div class="sub" style="margin-top:6px">${esc(text || '')}</div></div>${extra || ''}</div></div>`;
const decisions = n => `<pre class="lgv" style="margin:0">${ui.data.decisions.slice(-n).reverse().map(l => `<span class="${l.lvl === 'ERROR' ? 'le' : l.lvl === 'WARN' ? 'lw' : 'li'}">${l.t}  ${esc(l.text)}</span>`).join('') || '<span class="li">Решений пока нет</span>'}</pre>`;
let LASTHTML = '';
function setHtml(html, key) {
  if (ui.lastPage === ui.page && (key ? key === ui.lastKey : LASTHTML === html)) return false;
  const open = new Map(Array.from($('page').querySelectorAll('details[data-details-key]'), el => [el.dataset.detailsKey, el.open]));
  ui.lastKey = key || ''; LASTHTML = html; ui.lastPage = ui.page;
  $('page').innerHTML = html;
  $('page').querySelectorAll('details[data-details-key]').forEach(el => { if (open.has(el.dataset.detailsKey)) el.open = open.get(el.dataset.detailsKey); });
  return true;
}

// ---------------------------------------------------------------- главная
function profileOrigin(row) {
  return {device:'Назначен устройству', network:'Унаследован от сети', global:'Глобальная политика', default:'Первый профиль по умолчанию'}[row.profileSource] || '';
}
function profileNote(row) {
  return row.profileSource && row.profileSource !== 'global' ? `<div class="sub">${esc(profileOrigin(row))}</div>` : '';
}
function lanStatusText(row) {
  return (row.active ?? row.on) ? 'В сети' : row.last ? 'Нет недавней активности' : 'Нет данных';
}
function lanStatus(row) {
  const active = row.active ?? row.on;
  const source = {traffic:'Трафик через шлюз',packet:'Пакеты с устройства',neighbor:'Сосед подтверждён Linux'}[row.activity];
  return `<span class="${active ? 'c0' : 'c-1'}">${lanStatusText(row)}</span>${active && source ? `<div class="sub">${source}</div>` : ''}`;
}
function clientTrafficCell(bps, total) {
  return `${bps == null ? '—' : rate(bps)}${total ? `<div class="sub">${total.bytes.toLocaleString('ru-RU')} Б</div>` : ''}`;
}
function pHome() {
  const cl = ui.data.routes.clients, on = cl.filter(c => c.on).length, inet = M('inet');
  const basic = basicInterface();
  const prov = inet ? `<div class="card row"><span class="dot l${inet.status.level}"></span><b>Провайдер: ${esc(inet.status.state)}</b>${inet.status.kv.map(k => `<span class="sub">${esc(k[0])}: ${esc(k[1])}</span>`).join('')}${inet.status.why ? `<span class="sub">${esc(inet.status.why)}</span>` : ''}${basic ? '' : '<a href="#diag" class="sub" style="margin-left:auto">проверки системы →</a>'}</div>` : '';
  setHtml(hero(ui.data.hero.level, ui.data.hero.title, ui.data.hero.text || `Клиентов на связи: ${on} из ${cl.length} · профилей: ${ui.data.routes.profiles.length}`) + prov +
    (!basic && ui.data.setupPending ? '<div class="card row"><a href="#setup">Первичная настройка</a><span>Проверьте адрес шлюза и включённые модули.</span></div>' : '') +
    (basic ? '' : `<div class="grid">${ui.data.modules.filter(m => m.id !== 'inet' && !m.aux && featureVisible(m.id)).map(m => `<div class="tile" onclick="location.hash='${m.page ? m.id : 'routes'}'" tabindex="0"><div class="t"><span class="dot ${m.status.level >= 0 ? 'l' + m.status.level : ''}"></span>${esc(m.name)}</div><div class="s">${esc(m.status.busy ? '⟳ ' + m.status.busy : m.status.state)}</div><div class="d">${esc(m.status.why || (m.metrics.rx != null ? (m.id === 'meduza' ? 'Из туннеля · ' : m.id === 'wg' ? 'К клиентам · ' : '↓ ') + rate(m.metrics.rx) : ['meduza','wg'].includes(m.id) ? 'Нет замера скорости' : ""))}</div></div>`).join('')}</div>`) + `
    <div class="sec">Трафик клиентов</div><div class="card"><p class="sub">${esc(trafficWindowLabel())}</p><table><tr><th>Клиент</th><th>Адрес</th><th>Вход</th><th>Профиль</th><th>Состояние</th><th>От клиента</th><th>К клиенту</th></tr>
    ${cl.map(c => `<tr><td>${esc(c.name)}</td><td>${esc(c.ip)}</td><td>${esc(c.ingress || 'WireGuard')}</td><td>${esc(c.profile === 'global' ? 'Глобальная политика' : ui.data.routes.profiles.find(p => p.id === c.profile)?.name || '—')}${c.overrides.length ? ' + свои правила: ' + c.overrides.length : ''}${profileNote(c)}</td><td class="${c.on ? 'c0' : 'c-1'}">${c.ingress ? lanStatus(c) : c.off ? 'отключён' : c.on ? 'на связи' : esc(c.seen || 'ожидается трафик')}</td><td>${clientTrafficCell(c.rx,c.uploadTotal)}</td><td>${clientTrafficCell(c.tx,c.downloadTotal)}</td></tr>`).join('')}</table></div>
    ` + (basic ? '' : `<div class="sec">Журнал решений</div><div class="card">${decisions(12)}</div>`));
}
// ---------------------------------------------------------------- страница модуля (строится из описания модуля)
// блок модуля: таблица, текст (конфигурация, журнал) и/или картинка (QR-код); ti — номер блока в m.tables
let probeProblemsOnly = false;
function visibleProbeRows(t) {
  const problems = new Set(t.problemRows || []);
  return (t.rows || []).filter((row, i) => !probeProblemsOnly || problems.has(i));
}
function probeCsv(table) {
  const quote = value => {
    const text = String(value);
    const safe = /^[\s]*[=+@-]/.test(text) ? "'" + text : text;
    return '"' + safe.replaceAll('"', '""') + '"';
  };
  return '\uFEFF' + [table.cols, ...visibleProbeRows(table)].map(row => row.map(quote).join(';')).join('\r\n');
}
function strategyReport(table, name) {
  if (!table.strategyReports) return '';
  const report = table.strategyReports[name];
  const section = (title, columns, rows, empty) => `<h4>${title}</h4>${rows?.length
    ? `<table><tr>${columns.map(c => `<th>${c}</th>`).join('')}</tr>${rows.map(r => `<tr>${(r || []).map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>`
    : `<p class="muted">${empty}</p>`}`;
  return `<details data-details-key="zapret-report-${esc(name)}"><summary>Отчёт и история</summary>
    ${section('Проверка сайтов', ['Цель', 'Результат', 'Подробности'], report?.Sites, 'Нет результатов по сайтам.')}
    ${section('История проверок', ['Время UTC', 'Результат'], report?.History, 'Проверок ещё не было.')}</details>`;
}
function strategyCards(t, ti) {
  return `<div class="strategy-list">${t.rows.map(([name, args, last, state, proof, media]) => {
    const actions = (t.actions || []).map((a, i) => `<button type="button" class="sq${a.danger ? ' bad' : ''}" data-ta="${ti}:${i}" data-row="${esc(name)}">${esc(a.title)}</button>`).join('');
    return `<article class="strategy-card${state === 'запущена' ? ' running' : ''}">
      <header><strong>${esc(name)}</strong><span>${esc(state)}</span></header>
      <div class="strategy-result">${esc(proof)}${last ? ' · ' + esc(last) : ''}</div>
      ${media ? `<div class="strategy-result">${esc(media)} · <a href="#flows">Проверить сеанс</a></div>` : ''}
      <details data-details-key="zapret-args-${esc(name)}"><summary>Параметры nfqws2</summary><code>${esc(args)}</code></details>
      ${strategyReport(t, name)}<div class="strategy-actions">${actions}</div></article>`;
  }).join('')}</div>`;
}
let flowClient = "";
async function reviewFlow(r, apps) {
  const [src, sp] = r[2].split(':'), [dst, dp] = r[3].split(':');
  const flow = {source:src, destination:dst, sourcePort:+sp, destinationPort:+dp, protocol:r[1], conntrackId:+r[6], zone:+r[7]};
  const canInspect = /^\d+$/.test(r[6]) && !flow.zone;
  const details = [
    ['Исходная метка nDPI',r[5]], ['Достоверность',r[14]], ['Основание',r[12]],
    ['Подтверждения и признаки',r[15] || 'Нет дополнительных данных'], ['Закреплённый выход',r[9]]
  ];
  modal(`<div class="sec">Разбор потока · ${esc(r[11])}</div>
    <p>${esc(r[1].toUpperCase())} · ${esc(r[2])} → ${esc(r[3])}</p>
    <table class="kv">${details.map(([title,value]) => `<tr><td>${esc(title)}</td><td>${esc(value)}</td></tr>`).join('')}</table>
    <div id="flow-policy" class="sub">${canInspect ? 'Сверяем действующие правила…' : 'Для проверки правила нужны conntrack ID и нулевая зона.'}</div>
    <h4>Обучение на этом соединении</h4>
    ${r[16] && apps.length ? `<p class="sub">Отметка доступна две минуты после выборки. Она меняет локальную модель. Проверки ML по nDPI потребуется накопить заново.</p>
    <div class="row"><select id="flow-label" aria-label="Приложение для обучения"><option value="" disabled ${r[17]?'':'selected'}>Выберите приложение</option>${apps.map(app => `<option ${app===r[17]?'selected':''}>${esc(app)}</option>`).join('')}</select>
    <button data-feedback="assign">Назначить приложение</button></div>
    <div class="row"><button class="p" data-feedback="confirm" ${r[17]?'':'disabled'}>Подтвердить распознавание</button>
    <button data-feedback="wrong" ${r[11]==='Unknown'?'disabled':''}>Ошибочное распознавание</button>
    <button data-feedback="exclude">Исключить из обучения</button></div>` :
    '<p class="sub">Для отметки включите снимки, события, nDPI и обучение. Нужна свежая выборка от 8 пакетов в обе стороны с подтверждённым владельцем.</p>'}
    <div class="row"><button id="review-close">Закрыть</button></div>`);
  $('review-close').onclick = closeModal;
  const box = $('flow-policy');
  const buttons = [...$('mbody').querySelectorAll('[data-feedback]:enabled')];
  for (const button of buttons) button.onclick = async () => {
    buttons.forEach(el => el.disabled = true);
    const kind = button.dataset.feedback;
    const label = kind === 'assign' ? $('flow-label').value : kind === 'confirm' ? r[17] : '';
    if (kind === 'assign' && !label) {
      buttons.forEach(el => el.disabled = false);
      $('flow-label').focus();
      return;
    }
    const ok = await post('flows/feedback', {token:r[16], kind, label});
    if (!box.isConnected) return;
    if (ok !== null) {closeModal(); refresh(true);}
    else buttons.forEach(el => el.disabled = false);
  };
  if (!canInspect) return;
  const result = await post('flows/inspect', {flow}, true);
  if (!box.isConnected) return;
  box.innerHTML = result ? `<p>Правило для нового подключения · <b>${esc(result.current)}</b></p>
    <p>Правило приложения · <b>${esc(result.recommended)}</b></p><p>${esc(result.why)}</p>${result.evidence ? `<p>${esc(result.evidence)}</p>` : ''}
    <p>Закрепление хранит выход. Историческое правило в conntrack не записывается.</p>` : 'Не удалось сверить правило для этой выборки.';
}
function blockHtml(t, ti) {
  let tools = '', flows;
  if (t.id === 'client-ipv4-flows') {
    const all = t.rows || [];
    const client = r => r[2].split(':')[0];
    const clients = new Set(t.page?.clients || all.map(client));
    if (flowClient) clients.add(flowClient);
    const rows = flowClient ? all.filter(r => client(r) === flowClient) : all;
    tools = `<label>IPv4 устройства <select data-flow-client><option value="">Все устройства</option>${[...clients].sort().map(ip => `<option value="${esc(ip)}" ${ip === flowClient ? 'selected' : ''}>${esc(ip)}</option>`).join('')}</select></label><p class="sub">Потоков в выборке: ${t.page?.total ?? rows.length} · Unknown на странице: ${rows.filter(r => r[11] === 'Unknown').length}</p>`;
    const measurable = rows.filter(r => /^\d+$/.test(r[6]));
    if (measurable.length) tools += `<form data-session-check><div class="row"><label>Соединение <select name="flow">${measurable.map(r => {
      const [source,sp]=r[2].split(':'), [destination,dp]=r[3].split(':');
      const flow={source,destination,sourcePort:+sp,destinationPort:+dp,protocol:r[1],conntrackId:+r[6],zone:+r[7]};
      return `<option value="${esc(JSON.stringify(flow))}">${esc(r[11])} · ${esc(r[1])} · ${esc(r[2])} → ${esc(r[3])}</option>`;
    }).join('')}</select></label><label>Сценарий <select name="scenario"><option value="discord-voice">Discord · голос RTC</option><option value="discord-stream">Discord · стрим</option><option value="voice">Двусторонний голос</option><option value="game">Игровая сессия</option></select></label><button>Проверить сеанс · 30 с</button></div>
      <p class="sub">Для допуска Discord выберите стратегию вручную в <a href="#strategies">поиске стратегий</a>, переподключитесь к голосу и выберите новый UDP-поток клиента. Проверьте голос и стрим отдельно. Повторный замер отменяет прежний результат сценария.</p></form>`;
    flows = rows;
    const order = [11,14,12,1,2,3,5,9,13,8,10,0,4,6,7].filter(i => i < t.cols.length);
    t = {...t, cols:order.map(i => t.cols[i]), rows:rows.map(r => order.map(i => r[i])), empty:flowClient ? 'В текущем снимке нет потоков этого устройства.' : t.empty};
  }
  if (t.id === 'meduza-probe-history') {
    tools = `<div class="row"><label><input type="checkbox" data-probe-filter ${probeProblemsOnly ? 'checked' : ''}> Только с ошибками</label><button type="button" data-probe-csv="${ti}">Скачать CSV</button></div>`;
    t = {...t, rows: visibleProbeRows(t), empty: probeProblemsOnly ? 'Серий с ошибками нет.' : t.empty};
  }
  const note = t.note ? `<p class="sub" style="margin:0 0 8px">${esc(t.note)}</p>` : '';
  let body;
  if (t.text || t.img) body = `<div class="row" style="align-items:flex-start;gap:16px">${t.img ? `<img class="qr" src="${esc(t.img)}" alt="QR-код">` : ''}<div class="grow" style="min-width:260px">${t.text ? `<pre style="margin:0" id="bt${ti}">${esc(t.text)}</pre>` : ''}${t.file ? `<div class="row" style="margin-top:8px"><button type="button" data-copy="${ti}">Скопировать</button><button type="button" data-dl="${ti}">Скачать ${esc(t.file)}</button></div>` : ''}</div></div>`;
  else if (!t.rows || !t.rows.length) body = `<span class="muted">${esc(t.empty || 'Пусто')}</span>`;
  else if (t.strategyReports) body = strategyCards(t, ti);
  else body = `<table><tr>${t.cols.map(c => `<th>${esc(c)}</th>`).join('')}${t.actions ? '<th></th>' : ''}</tr>${t.rows.map((r, ri) => `<tr>${r.map((c, ci) => `<td class="${String(c).length > 60 ? 'wrap' : ''}">${ci === 0 ? `<b>${esc(c)}</b>${flows ? ` <button type="button" data-flow-review="${esc(flows[ri][0])}">Разбор</button>` : ''}` : esc(c)}</td>`).join('')}${t.actions ? `<td class="act">${t.actions.map((a, ai) => `<button type="button" class="sq${a.danger ? ' bad' : ''}" data-ta="${ti}:${ai}" data-row="${esc(r[0])}">${esc(a.title)}</button>`).join('')}</td>` : ''}</tr>`).join('')}</table>`;
  return `<div class="sec">${esc(t.title)}</div><div class="card">${note}${tools}${body}</div>`;
}
// настройки модуля: поля одной группы — отдельный блок с заголовком группы
function fieldsHtml(m, pre, title) {
  const groups = [];
  (m.fields || []).forEach((f, i) => { const g = f.group || title || 'Настройки'; let x = groups.find(y => y.g === g); if (!x) groups.push(x = { g, h: [] }); x.h.push(fieldHtml(f, (pre || 'mf') + i)); });
  return groups.map(x => `<div class="sec">${esc(x.g)}</div><div class="card"><div class="form">${x.h.join('')}</div></div>`).join('');
}
// кнопки, таблицы, копирование, скачивание и поля модуля внутри root (страница модуля или его блок на другой странице)
function bindModule(m, root, pre) {
  root = root || $('page'); pre = pre || 'mf';
  root.querySelectorAll('[data-flow-review]').forEach(button => button.onclick = () => {
    const table = m.tables.find(t => t.id === 'client-ipv4-flows');
    const row = table?.rows?.find(r => r[0] === button.dataset.flowReview);
    if (row) reviewFlow(row,table.page?.applications || []);
  });
  root.querySelectorAll('[data-session-check]').forEach(form => form.onsubmit = ev => {ev.preventDefault(); checkClientSession(JSON.parse(form.elements.flow.value),form.elements.scenario.value);});
  root.querySelectorAll('[data-flow-client]').forEach(el => { el.onchange = () => { flowClient = el.value; flowOffset = 0; ui.lastKey = ""; el.blur(); refresh(true); }; });
  root.querySelectorAll('[data-probe-filter]').forEach(el => { el.onchange = () => { probeProblemsOnly = el.checked; pModule(); }; });
  root.querySelectorAll('[data-probe-csv]').forEach(el => { el.onclick = () => {
    const url = URL.createObjectURL(new Blob([probeCsv(m.tables[Number(el.dataset.probeCsv)])], {type:'text/csv;charset=utf-8'}));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'meduza-probes.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }; });
  root.querySelectorAll('[data-ma]').forEach(b => { b.onclick = () => runAction(m.id, m.actions[+b.dataset.ma]); });
  root.querySelectorAll('[data-ta]').forEach(b => { b.onclick = () => { const [ti, ai] = b.dataset.ta.split(':'); runAction(m.id, m.tables[+ti].actions[+ai], b.dataset.row); }; });
  root.querySelectorAll('[data-copy]').forEach(b => { b.onclick = () => navigator.clipboard.writeText(m.tables[+b.dataset.copy].text).then(() => toast('Скопировано'), () => toast('Браузер не дал скопировать — выделите текст вручную', true)); });
  root.querySelectorAll('[data-dl]').forEach(b => { b.onclick = () => { const t = m.tables[+b.dataset.dl], a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([t.text], { type: 'text/plain' })); a.download = t.file; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }; });
  (m.fields || []).forEach((f, i) => { const el = $(pre + i); if (el) el.onchange = async ev => {
    ev.target.blur();
    const value = ev.target.value;
    const saved = await post('set', { module: m.id, key: f.key, value });
    if (m.id === 'strategies' && saved === null && el.isConnected && el.value === value) el.value = f.value;
  }; });
}
// модуль без своей вкладки — блоком на другой странице: состояние, кнопки, блоки, настройки
function moduleBlock(m) {
  const st = m.status, pre = 'x' + m.id;
  return `<div data-mod="${m.id}"><div class="sec">${esc(m.name)}</div><div class="card"><div class="row"><span class="dot ${st.level >= 0 ? 'l' + st.level : ''}"></span><b>${esc(st.state)}</b>${st.why ? `<span class="sub">${esc(st.why)}</span>` : ''}</div>` +
    (st.kv.length ? `<table class="kv" style="margin-top:8px">${st.kv.map(k => `<tr><td>${esc(k[0])}</td><td>${esc(k[1])}</td></tr>`).join('')}</table>` : '') +
    (m.actions && m.actions.length ? `<div class="row" style="margin-top:10px">${m.actions.map((a, i) => `<button type="button" class="${a.danger ? 'bad' : ''}" data-ma="${i}">${esc(a.title)}</button>`).join('')}</div>` : '') + '</div>' +
    (m.tables || []).map((t, ti) => blockHtml(t, ti)).join('') + fieldsHtml(m, pre, 'Настройки: ' + m.name) + '</div>';
}
function trafficWindowLabel() {
  const w = ui.data.trafficWindow;
  if (!w) return '';
  if (!w.at || !w.seconds || !Object.keys(w.rates).length) return 'Ожидание двух замеров счётчиков';
  return 'Средняя скорость за ' + w.seconds.toLocaleString('ru-RU', {maximumFractionDigits:1}) + ' с · конец замера ' + new Date(w.at).toLocaleTimeString('ru-RU');
}
function zapretTrafficHtml() {
  const view = ui.data.networkTelemetry?.counters;
  const age = Date.now() / 1000 - (view?.at || 0);
  const traffic = view && !view.error && ui.data.networkTelemetry.countersCurrent && age >= -2 && age <= 20 ? view.zapret : null;
  const incoming = ui.data.trafficWindow ? ui.data.trafficWindow.rates['zapret.in_bps'] : traffic?.inBps;
  const outgoing = ui.data.trafficWindow ? ui.data.trafficWindow.rates['zapret.out_bps'] : traffic?.bps;
  const total = value => value ? value.packets.toLocaleString('ru-RU') + ' пак. · ' + value.bytes.toLocaleString('ru-RU') + ' Б' : '—';
  return `<div class="sec">Трафик соединений с маршрутом zapret2</div><div class="card"><p class="sub">${esc(trafficWindowLabel())}</p>
    <div class="kpi"><div class="sub">Загрузка из интернета к клиентам шлюза</div><div class="v">${incoming != null ? rate(incoming) : '—'}</div></div>
    <canvas class="chart" data-ch="zapret.in_bps" style="height:80px"></canvas>
    <p class="sub">Шлюз считает ответы сайтов и передаёт их клиентам. Эти пакеты проходят мимо nfqws2.</p>
    <div class="kpi"><div class="sub">Отправка со шлюза в интернет</div><div class="v">${outgoing != null ? rate(outgoing) : '—'}</div></div>
    <canvas class="chart" data-ch="zapret.out_bps" style="height:80px"></canvas>
    <p class="sub">График показывает весь исходящий трафик по этому маршруту. Для обработки nfqws2 правила выбирают только начальные пакеты подходящих соединений.</p>
    ${!traffic?.out ? '<p class="sub">Ожидаются свежие данные об отправке.</p>' : outgoing == null ? '<p class="sub">Для расчёта скорости нужен второй замер.</p>' : ''}
    <h4>Суммарно с последнего применения правил</h4>
    <table class="kv"><tr><td>Загружено клиентами шлюза</td><td>${total(traffic?.in)}</td></tr><tr><td>Отправлено со шлюза в интернет</td><td>${total(traffic?.out)}</td></tr>
    <tr><td>Совпало с правилом очереди nfqws2 · TCP</td><td>${total(traffic?.tcp)}</td></tr>
    <tr><td>Совпало с правилом очереди nfqws2 · UDP</td><td>${total(traffic?.udp)}</td></tr></table>
    <p class="sub">Счётчики очереди показывают, сколько пакетов подошло под правило. Число пакетов, фактически изменённых nfqws2, здесь не измеряется.</p></div>`;
}
function olcInstallHtml(status) {
  const time = Math.floor(status.seconds / 60) + ' мин ' + status.seconds % 60 + ' сек';
  return `<p>${esc(status.stage)} · ${time}</p>` + (status.running
    ? '<p class="sub">Предел установки — 30 минут.</p>'
    : `<p style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(status.result)}</p>`);
}
function moduleActionsHtml(m, select = () => true) {
  const buttons = (m.actions || []).map((action, index) => select(action)
    ? `<button type="button" class="${action.danger ? 'bad' : ''}" data-ma="${index}">${esc(action.title)}</button>` : '').join('');
  return buttons ? `<div class="row">${buttons}</div>` : '';
}
const strategyAction = action => ['trial', 'pick', 'check', 'add', 'reserve-setup'].includes(action.id);
const aiAction = action => action.id.startsWith('ai-');
const aiTable = table => ['Последний черновик ИИ', 'Локальный ИИ'].includes(table.title);
const strategyTable = table => ['Стратегии', 'Последнее автоматическое переключение'].includes(table.title) || ['zapret-tests', 'zapret-components'].includes(table.id);
function selectModuleTables(m, select) {
  return (m.tables || []).map((table, i) => select(table) ? blockHtml(table, i) : '').join('');
}
function zapretPageHtml(m, traffic) {
  const st = m.status;
  return hero(st.level, st.busy ? 'Выполняется: ' + st.busy : st.state, st.why)
    + '<div class="card row">' + (featureVisible('strategies') ? '<a href="#strategies">Поиск стратегий</a>' : '<a href="#modules">Включить поиск стратегий</a>') + '<a href="#experience">База опыта</a><a href="#recovery">Резервы и восстановление</a><a href="#ai">Искусственный интеллект</a></div>'
    + `<section class="card"><h3>Работа шлюза</h3><table class="kv">${st.kv.map(([k,v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table></section>`
    + traffic
    + selectModuleTables(m, table => !strategyTable(table) && !aiTable(table))
    + moduleActionsHtml(m, action => !strategyAction(action) && !aiAction(action))
    + fieldsHtml(m);
}
function optimizerControls(view) {
  const mode = view?.mode || 'auto';
  const actions = mode === 'running' ? [['pause','Пауза'],['stop','Остановить']]
    : mode === 'paused' ? [['resume','Продолжить'],['stop','Остановить']] :
      mode === 'auto' ? [['start','Начать поиск'],['pause','Пауза']] : [['start','Начать поиск']];
  return `<section class="card"><h3>Сессия поиска стратегий</h3>
    <p>${{auto:'По настройкам',running:'Включена',paused:'Пауза',stopped:'Остановлена'}[mode] || 'Остановлена'} · в очереди ${view?.pending || 0} · завершено ${view?.completed || 0}${view?.running ? ' · сейчас ' + esc(exitLabel(view.running)) : ''}</p>
    <div class="row">${actions.map(([id,text]) => `<button data-optimizer-control="${id}" type="button">${text}</button>`).join('')}</div>
  </section>`;
}
function bindOptimizerControls() {
  $('page').querySelectorAll('[data-optimizer-control]').forEach(button => { button.onclick = async () => {
    button.disabled = true;
    await post('recovery/optimizer/control', {action:button.dataset.optimizerControl}, true);
    if (button.isConnected) button.disabled = false;
  }; });
}
let strategyView = 'search-diagnosis';
function strategyLabViews(lab) {
  const tabs = [['search-diagnosis','Диагностика'],['search-reasons','Выбор кандидата'],['search-history','История испытаний'],['search-changes','Сравнение'],['results','Кандидаты']];
  const bar = tabs.map(([id,text])=>`<button type="button" aria-pressed="${strategyView===id}" data-strategy-view="${id}" class="${strategyView===id?'primary':''}">${text}</button>`).join('');
  return `<section class="card"><div class="row" role="group" aria-label="Анализ стратегий">${bar}</div>
    <p class="sub">В совместном профиле методы указаны в порядке «видео YouTube / плеер / Discord». <a href="#ai">Гипотезы ИИ</a> · <a href="#experience">База опыта</a></p></section>` +
    selectModuleTables(lab,t=>(t.id||'results')===strategyView);
}
function pStrategies() {
  const m = M('zapret');
  if (!m) {
    setHtml('<div class="card">Модуль zapret2 недоступен.</div>');
    return;
  }
  const tests = (m.tables || []).find(t => t.id === 'zapret-tests');
  const strict = (m.fields || []).find(f => f.key === 'zapret.requireDiscordMedia');
  const mediaHelp = strict?.value === 'true' ? `<section class="card"><h3>Допуск Discord · две проверки</h3>
    <p>Выберите стратегию вручную. В разделе <a href="#flows">«Потоки и приложения»</a> включите «Собирать снимки соединений» и «Наблюдать жизненный цикл соединений». Заново подключитесь к голосовому каналу и проверьте голос и стрим по 30 секунд на одном устройстве. После подтверждения верните выбор в <a href="#zapret">режим авто</a>.</p>
    <p class="sub">Без обеих проверок за 24 часа автоматического переключения на этот профиль не будет. Если RTC не подключается или стрим не запускается, сбросьте прежние проверки в карточке стратегии.</p></section>` : '';
  const lab = M('strategies');
  const screen = lab ? `<section id="strategy-lab"><div class="card"><h3>Поиск для двух сервисов</h3>
    <p>Совместный поиск проверяет YouTube и Discord без входа. За один запуск выполняется до шести испытаний. Каждый следующий вариант меняет одну настройку. Профиль с ухудшением не становится основой следующей попытки.</p>
    <p class="sub">Для проверки просмотра нужен испытательный Chromium. Без браузера проверяются сайты, видеосервер, скрипт плеера, Gateway, API, CDN и STUN. Рабочий маршрут сохранится.</p>
    ${moduleActionsHtml(lab,a=>a.id==='joint'||a.id==='cancel')}
    <p role="status"><b>${esc(lab.status.state)}</b> · ${esc(lab.status.why)}</p></div>
    <div class="card"><h3>Общая проверка без входа в Discord</h3>
    <p><b>Поиск для Discord</b> проверит пять вариантов с одной настройкой для YouTube и остальных сайтов. Можно выбрать только сохранённые стратегии. В этот поиск всегда входят сайты, Discord API, CDN, Gateway и STUN. Нагрузка HTTP/3 с Cloudflare в него не входит.</p>
    <p>Для общей проверки выберите этапы для одного профиля или всего списка. Действующий маршрут сохранится. Если испытательная сеть занята, запрос встанет в очередь.</p>
    <fieldset style="border:0;padding:0;margin:0" ${lab.actions?.some(a=>a.id==='cancel')?'disabled':''}><div class="form">${(lab.fields || []).map((f,i)=>fieldHtml(f,'lab-'+i)).join('')}</div></fieldset>
    <p class="sub">При выборе «Подобрать стратегию» проверяем сайты и включённые сетевые этапы у кандидатов. Для общей проверки без переключения сайты можно отключить.</p>
    <p class="sub">${esc(lab.actions?.find(a=>a.id==='screen')?.confirm||'')} STUN и HTTP/3 используют контрольные серверы Cloudflare. Результат виден сутки, успешные замеры можно использовать повторно 10 минут.</p>
    <p class="sub">Если у трёх разных методов нет ни одной успешной загрузки HTTP/3, шлюз проверит Cloudflare без обработки. При общем сбое эти нагрузки приостанавливаются на 30 минут. Переключатели выше относятся к общей проверке и подбору.</p>
    ${moduleActionsHtml(lab,a=>a.id==='screen'||a.id==='discord-search')}</div>
    ${strategyLabViews(lab)}</section>` : '';
  const content = screen + mediaHelp + optimizerControls(ui.data.optimizer) + `<section class="card"><div class="sec">Ход испытаний</div><div id="zapret-progress">Получение статуса…</div>
    ${tests?.rows?.length ? `<table class="kv">${tests.rows.map(([key, value]) => `<tr><td>${esc(key === 'Очередь' ? 'История попыток' : key)}</td><td>${esc(value)}</td></tr>`).join('')}</table>` : ''}
    ${moduleActionsHtml(m, strategyAction)}</section>` +
    selectModuleTables(m, table => strategyTable(table) && table.id !== 'zapret-tests' && table.title !== 'Последнее автоматическое переключение');
  if (setHtml(content, 'strategies' + strategyView + JSON.stringify([lab, m.tables, m.actions, strict, ui.data.optimizer]))) {
    bindModule(m);
    if (lab) {
      bindModule(lab, $('strategy-lab'), 'lab-');
      $('strategy-lab').querySelectorAll('[data-strategy-view]').forEach(button => {
        button.onclick = () => { strategyView = button.dataset.strategyView; pStrategies(); };
      });
    }
    bindOptimizerControls();
  }
  refreshStrategyProgress();
}
function pModule() {
  const m = M(ui.page), st = m.status, tb = (m.tables || []).map((t, ti) => [t, ti]);
  const top = m.id === 'zapret' ? '' : tb.filter(x => x[0].top).map(x => blockHtml(x[0], x[1])).join(''), rest = m.id === 'zapret' ? '' : tb.filter(x => !x[0].top && x[0].id !== 'zapret-tests').map(x => blockHtml(x[0], x[1])).join('');
  const traffic = m.id === 'zapret' ? zapretTrafficHtml() : m.id === 'whitelist-bypass' ? `<div class="card"><div class="sec">Клиент Android</div><a href="https://github.com/kulikov0/whitelist-bypass/releases/download/v0.5.2/whitelist-bypass.apk">Скачать APK 0.5.2</a><p>Получите приглашение на этой странице, вставьте его в приложение и подтвердите системный запрос VPN на телефоне.</p></div>` : '';
  const olcExits = m.id === 'olcrtc-server' ? ui.data.modules.filter(exit => exit.id.startsWith('olcrtc-out-')) : [];
  const olcRoutes = m.id === 'olcrtc-server' ? `<div class="card"><div class="sec">Выходы olcRTC для маршрутов</div>
    ${olcExits.length ? olcExits.map(exit => `<p><b>${esc(exit.name)}</b> · ${esc(exit.status.state)}
      ${exit.status.kv.map(([label, value]) => `<br>${esc(label)}: ${esc(value)}`).join('')}</p>`).join('')
      : '<p>Исходящие TUN-выходы не настроены. Для маршрутов укажите интерфейс работающего адаптера tun2socks в «Настройки → Интернет».</p>'}
    <a href="#${olcExits.length ? 'routes' : 'settings'}">${olcExits.length ? 'Открыть маршруты' : 'Открыть настройки Интернета'}</a></div>` : '';
  const install = m.id === 'olcrtc-server' && ui.data.olcInstall
    ? `<div class="card"><div class="sec">Установка olcRTC</div>${olcInstallHtml(ui.data.olcInstall)}</div>` : '';
  const flowPage = m.id === 'flows' && tb[0]?.[0].page;
  const pagination = flowPage && flowPage.total > flowPage.limit ? '<div class="row"><button id="flows-prev"' + (flowPage.offset ? '' : ' disabled') + '>Назад</button><span>Потоки ' + (flowPage.offset + 1) + '–' + Math.min(flowPage.total,flowPage.offset + flowPage.limit) + ' из ' + flowPage.total + '</span><button id="flows-next"' + (flowPage.offset + flowPage.limit < flowPage.total ? '' : ' disabled') + '>Далее</button></div>' : '';
  const extraIngress = m.id === 'wg' ? (ui.data.gateway?.ingress || []).filter(r => r.kind === 'wireguard-server' && r.id !== 'wg') : [];
  const awgInstances = m.id === 'awg' ? ui.data.routes.exits.filter(e => e.id.startsWith('awg-out-')) : [];
  const awgSettings = m.id === 'awg' && M('inet') ? {...M('inet'), fields:(M('inet').fields || []).filter(f => f.key === 'vpn.extraAmneziaWG')} : null;
  const extra = (extraIngress.length ? '<div class="sec">Дополнительные серверы WireGuard</div>' + ingressTable(extraIngress) : '') +
    (awgSettings ? `<section id="awg-instances">${instanceControlsHtml(awgInstances)}${fieldsHtml(awgSettings, 'awg-extra', 'Экземпляры AmneziaWG')}</section>` : '');
  const html = m.id === 'zapret' ? zapretPageHtml(m, traffic) : hero(st.level, st.busy ? 'Выполняется: ' + st.busy : st.state, st.why) +
    (st.kv.length ? `<div class="card"><table class="kv">${st.kv.map(k => `<tr><td>${esc(k[0])}</td><td>${esc(k[1])}</td></tr>`).join('')}</table></div>` : '') + traffic + install + top +
    (m.id === 'flows' ? '<div class="card row"><button type="button" class="bad" data-reset-managed-flows>Сбросить все потоки клиентов</button></div>' : '') +
    (m.actions && m.actions.length ? `<div class="sec">Управление</div><div class="row">${m.actions.map((a, i) => `<button type="button" class="${a.danger ? 'bad' : ''}" data-ma="${i}">${esc(a.title)}</button>`).join('')}</div>` : '') +
    pagination + (m.fieldsTop ? fieldsHtml(m) + rest : rest + fieldsHtml(m)) + olcRoutes;
  if (!setHtml(html + extra, ui.page + JSON.stringify([st, m.tables, m.fields, m.actions, probeProblemsOnly, install, olcRoutes, traffic, extra]))) return;
  bindModule(m);
  bindManagedFlowReset();
  if (extraIngress.length) bindIngress();
  if (awgSettings) {
    const root = $('awg-instances');
    bindModule(awgSettings, root, 'awg-extra');
    bindInstanceControls(root);
  }
  if (pagination) {
    $('flows-prev').onclick = () => {flowOffset = flowPage.offset - flowPage.limit; refresh(true);};
    $('flows-next').onclick = () => {flowOffset = flowPage.offset + flowPage.limit; refresh(true);};
  }
  if (traffic && !document.hidden) {
    const charts = document.querySelectorAll('[data-ch^="zapret."]');
    loadHistory().then(h => { for (const cv of charts) if (cv.isConnected) drawRateChart(cv, h.series[cv.dataset.ch] || []); }).catch(() => {});
  }
}
// ---------------------------------------------------------------- маршруты
const orderedRules = rules => rules.filter(r => !r.last).concat(rules.filter(r => r.last));
const routeDraftRevisions = new WeakMap();
function RT(view = ui.data.routes) {
  const draft = structuredClone(view.configuration);
  draft.clients ||= {}; draft.overrides ||= {}; draft.policy ||= {};
  routeDraftRevisions.set(draft, view.revision);
  return draft;
}
const saveRT = (rt, quiet) => post('routes', { routes: rt, revision: routeDraftRevisions.get(rt) }, quiet);

const xopts = (cur, skip, none) => (none ? `<option value=""${cur ? '' : ' selected'}>нет</option>` : '') + ui.data.routes.exits.concat(ui.data.routes.configuration?.global ? [{id:'global',name:'Глобальная политика'}] : []).filter(e => e.id !== skip).map(e => `<option value="${e.id}"${e.id === cur ? ' selected' : ''}>${esc(e.name + (featureState(e.id) ? ' · ' + featureState(e.id) : ''))}</option>`).join('');
function ruleList() {
  const P = routeGroups(ui.data.routes).find(p => p.id === ui.profile) || ui.data.routes.profiles[0], c = ui.data.routes.clients.find(x => x.ip === ui.client && x.profile === P.id);
  const personal = orderedRules(c?.overrides || []).map((r,i) => ({r,sc:'o',i}));
  const profile = orderedRules(P.rules).map((r,i) => ({r,sc:'p',i}));
  const entries = personal.concat(profile);
  return {P, c, list: entries.filter(x => !x.r.last).concat(entries.filter(x => x.r.last))};
}


const experienceStates = {unavailable:'Недоступен',unmeasured:'Без замера','no-reply':'Нет ответа',degraded:'Деградация',responding:'Отвечает'};
const standbyStates = {hot:'Готов',warm:'Подготовка',cold:'Холодный резерв',disabled:'Отключён',unavailable:'Недоступен'};
const routeEventStates = {committed:'Применено',aborted:'Выполнен откат',recovered:'Восстановлено после сбоя',recovery_failed:'Ошибка восстановления'};
function exitLabel(id) {
  const name = ui.data.routes.exits?.find(exit => exit.id === id)?.name || id;
  if (ui.data?.panelFeatures?.[id]?.enabled === false) return '';
  const unavailable = featureState(id);
  return unavailable ? name + ' · ' + unavailable : name;
}

function pExperience() {
  const view = ui.data.experience || {};
  const exits = Object.entries(view.exits || {}).sort((a,b) => b[1].lastAt - a[1].lastAt);
  const strategy = view.strategies || {};
  const history = blockHtml({title:'Наблюдения за выходами', empty:'Замеров выходов пока нет.',
    cols:['Выход','Наблюдений','Готов','Серий ICMP','Деградаций','Без ответа','Последний замер','Состояние'],
    rows:exits.map(([id,row]) => [exitLabel(id),row.observed,row.ready,row.sampled,row.degraded,row.noReply,displayDate(row.lastAt * 1000),stateLabel(experienceStates,row.lastState)])});
  const trials = blockHtml({title:'Результаты испытаний zapret2', empty:'Сохранённых испытаний пока нет.',
    note:strategy.profiles?.length && !strategy.current ? 'Эти результаты получены с прежними сетевыми параметрами.' : '',
    cols:['Стратегия','Проверка','Попыток','Прошли полностью','Последняя серия','Подробности'],
    rows:(strategy.profiles || []).map(p => [p.steps,p.test,p.runs,p.full_passes, p.last_passed + ' из ' + p.last_total, [p.failed_service,p.last_detail].filter(Boolean).join(' · ') || '—'])});
  const recovery = blockHtml({title:'Испытания адаптеров', empty:'Сохранённых испытаний пока нет.',
    cols:['Выход и стратегия','Попыток','Успешных','Последнее испытание','Длительность, мс'],
    rows:Object.entries(view.trials || {}).sort((a,b) => b[1].last - a[1].last).map(([id,row]) =>
      [id,row.trials,row.passed,displayDate(row.last * 1000),row.lastMs])});
  setHtml(history + trials + recovery + applicationProfileHistory(view.applicationProfiles) + applicationRecoveryHistory(view.applications));
}

function routeEventsHtml(events, title, empty) {
  return blockHtml({title, empty, cols:['Время','Операция','Результат'],
    rows:events.slice(-12).reverse().map(e => [displayDate(e.at),e.reason,stateLabel(routeEventStates,e.status)])});
}
function pRecovery() {
  const recovery = ui.data.recovery || {}, last = ui.data.zapretRecovery, net = ui.data.netplan?.change;
  const budgetStates = {normal:'Обычный', constrained:'Ограниченный', critical:'Критическая нагрузка'};
  const exits = blockHtml({title:'Готовность резервных выходов', empty:'Управляемых выходов пока нет.',
    cols:['Выход','Резервы по порядку','Состояние','При отказе основного','При отказе всех'],
    rows:(ui.data.routes.exits || []).filter(e => e.policy).map(e => [e.name,(e.reserves || []).map(exitLabel).join(' → ') || '—',
      stateLabel(standbyStates,e.standby?.state),exitLabel(e.failover?.primaryDown || '—'),exitLabel(e.failover?.bothDown || '—')])});
  const zapret = blockHtml({title:'Последнее автоматическое переключение zapret2', empty:'Автоматических попыток ещё не было.',
    note:last ? displayDate(last.updated) + ' · ' + last.status : '',
    cols:['SHA-256 резерва','Результат'], rows:(last?.attempts || []).map(a => [a.revision,a.result])});
  const events = routeEventsHtml((ui.data.routes.events || []).filter(e => e.status !== 'committed'), 'Откаты маршрутов', 'Откатов пока нет.');
  const netStates = {prepared:'Подготовка',applying:'Применение',trial:'Ожидает подтверждения',committing:'Сохранение',confirmed:'Подтверждено',rolled_back:'Восстановлено'};
  setHtml(`<div class="card"><div class="sec">Автоматическое восстановление</div><table class="kv">
    <tr><td>Самовосстановление</td><td>${recovery.selfHeal ? 'Включено' : 'Выключено'}</td></tr>
    <tr><td>Подготовка резерва при потерях</td><td>${recovery.prewarm ? 'Включена' : 'Выключена'}</td></tr>
    <tr><td>Бюджет ресурсов</td><td>${esc(stateLabel(budgetStates,recovery.governor?.profile))}</td></tr>
    <tr><td>Попыток восстановления с запуска</td><td>${esc(recovery.attempts ?? '—')}</td></tr></table>
    <div class="row"><a href="#routes">Изменить резервы</a><a href="#settings">Настройки восстановления</a></div></div>` + exits + zapret + events +
    `<div class="card"><div class="sec">Последнее изменение Netplan</div><p>${net ? esc(net.interface + ' · ' + stateLabel(netStates,net.state) + (net.reason ? ' · ' + net.reason : '')) : 'Изменений пока нет.'}</p>
    <a href="#gateway">Открыть управление интерфейсами</a></div>`);
}

function pSettings() {
  const modules = [M('inet'), M('dns')].filter(m => m?.fields?.length);
  const fields = modules.map(m => `<section id="settings-${esc(m.id)}">${fieldsHtml(m, 'settings-' + m.id, m.name)}</section>`).join('');
  const serviceLinks = ui.data.modules.filter(m => m.role === 'system' && m.page && m.id !== 'remote').map(m => moduleLink(m.id,m.name)).join('');
  if (!setHtml(fields + `<div class="card"><div class="sec">Другие настройки</div><div class="row">
    <a href="#setup">Первичная настройка</a><a href="#ssh-console">SSH-консоль</a><a href="#gateway">Интерфейсы и Netplan</a><a href="#routes">Правила и глобальная политика</a><a href="#remote-api">Доступ к внешнему API${featureVisible('remote-api') ? '' : ' · выключен'}</a>${serviceLinks}</div></div>`)) return;
  modules.forEach(m => bindModule(m, $('settings-' + m.id), 'settings-' + m.id));
}

function bindManagedFlowReset() {
  $('page').querySelectorAll('[data-reset-managed-flows]').forEach(button => button.onclick = async () => {
    if (!(await ask('Активные IPv4-соединения клиентов VpnGuard могут оборваться. Продолжить?', 'Сбросить потоки'))) return;
    button.disabled = true;
    try { await post('flows/reset', {confirm:'managed-ipv4'}); }
    finally { if (button.isConnected) button.disabled = false; }
  });
}

function pSetup() {
  const setup = ui.data.setup;
  if (!setup) return;
  const installation = setup.installation || {};
  const inet = M('inet'), wg = M('wg');
  const network = {...inet, fields:(inet?.fields || []).filter(f => f.key === 'net.wan')};
  const tunnel = {...wg, fields:(wg?.fields || []).filter(f => ['wg.endpoint','wg.port','wg.subnet','wg.dns'].includes(f.key))};
  const results = {failed:'Ошибка установки','configuration-required':'Требуется настройка'};
  const metadata = `<div class="card"><table class="kv"><tr><td>Узел</td><td>${esc(setup.hostname)}</td></tr>
    <tr><td>Система</td><td>${installation.ubuntu ? 'Ubuntu ' + esc(installation.ubuntu) + ' LTS · ' + esc(installation.arch) : 'Linux'}</td></tr>
    <tr><td>Версия VpnGuard</td><td>${esc(ui.data.version)}</td></tr><tr><td>Эта панель</td><td><code>${esc(location.origin)}</code></td></tr>
    <tr><td>Интерфейс WAN</td><td>${esc(setup.wan || '—')}</td></tr>${wg ? `<tr><td>WireGuard Server</td><td>${esc(setup.wgInterface)} · ${esc(wg.status.state)}</td></tr>` : ''}</table></div>`;
  const installer = `<div class="sec">Модули</div><div class="card"><table><tr><th>Компонент</th><th>Состояние</th><th>Настройка</th></tr>
    ${(setup.components || []).map(c => `<tr><td>${esc(c.name)}</td><td>${esc(c.detected ? 'Обнаружен' : results[c.bootstrap?.state] || 'Ожидает установки')}
      ${c.bootstrap?.message ? `<div class="sub">${esc(c.bootstrap.message)}</div>` : ''}</td><td><a href="#${esc(c.page)}">Открыть</a></td></tr>`).join('')}</table>
    <div class="row"><a href="#modules">Включить модуль</a><a href="#updates">Проверить компоненты и версии</a></div></div>`;
  if (!setHtml(metadata + `<section id="setup-network">${fieldsHtml(network, 'setup-wan', 'Подключение к провайдеру')}
    <div class="card row"><a href="#gateway">Посмотреть адреса интерфейсов</a><a href="#local-networks">Настроить локальные сети</a></div></section>
    ${wg ? `<section id="setup-wireguard">${fieldsHtml(tunnel, 'setup-wg', 'WireGuard')}
    <div class="card"><p>Укажите адрес, доступный устройствам снаружи. Если сервер за маршрутизатором, пробросьте UDP-порт на сервер. Затем добавьте клиента и скачайте профиль.</p>
      <a href="#wg">Управление клиентами WireGuard</a></div></section>` : ''}` + installer +
    `<div class="sec">Проверка шлюза</div><div class="card"><p>Выберите выход и резерв для новых подключений, затем откройте диагностику и проверьте соединение клиента.</p>
    <div class="row"><a href="#routes">Правила маршрутизации</a><a href="#dns">DNS</a><a href="#diag">Диагностика</a>
    ${setup.complete ? '<span role="status">Первичная настройка завершена</span>' : '<button id="setup-complete" type="button">Завершить первичную настройку</button>'}</div></div>`)) return;
  bindModule(network, $('setup-network'), 'setup-wan');
  if (wg) bindModule(tunnel, $('setup-wireguard'), 'setup-wg');
  if ($('setup-complete')) $('setup-complete').onclick = () => post('setup/complete');
}

function renderInetFields(content, keys, title = 'Настройки') {
  const inet = M('inet');
  const fields = (inet?.fields || []).filter(f => keys.includes(f.key));
  const module = {...inet, fields};
  const changed = setHtml(content + fieldsHtml(module, 'inet', title));
  if (changed) bindModule(module, $('page'), 'inet');
  return changed;
}

function pLocalNetworks() {
  const zones = (ui.data.gateway?.ingress || []).filter(r => ['lan','transit'].includes(r.kind));
  renderInetFields('<div class="sec">Сети доверенных входов</div>' + ingressTable(zones) +
    '<div class="card row"><a href="#lan">LAN Gateway</a><a href="#add-ingress">Добавить сеть</a></div>', ['net.localNetworks']);
}

function pAddIngress() {
  const revision = ui.data.routes.revision;
  const view = ui.data.gateway || {};
  const interfaces = view.ingressChoices || [];
  const localOptions = () => interfaces.map(row =>
    `<option value="${esc(row.name)}">${esc(row.name)}${row.shared ? ' · общий порт WAN/LAN' : ''}
    ${row.addresses?.length ? ' · ' + esc(row.addresses.join(', ')) : ''}${row.up ? '' : ' · выключен'}</option>`).join('');
  if (!setHtml(`<div class="card"><form id="add-ingress-form">
    <div class="field"><label for="ingress-kind">Тип входа</label><select id="ingress-kind" name="kind">
      <option value="device">Устройство</option><option value="network">Локальная сеть</option><option value="router">Маршрутизатор</option>
      ${featureVisible('wg') ? '<option value="wireguard-server">WireGuard Server</option>' : ''}
      ${featureVisible('awg-server') ? '<option value="amneziawg-server">AmneziaWG Server</option>' : ''}
    </select></div>
    <div class="field" id="ingress-local-interface"><label for="ingress-iface">Интерфейс</label>
      <select id="ingress-iface" name="localInterface" required><option value="">Выберите интерфейс</option>${localOptions()}</select>
      ${interfaces.length ? '' : `<p class="sub">${esc(view.inventoryError || 'Доступных LAN-интерфейсов нет. Выделите для входа порт или VLAN.')}</p>`}</div>
    <div class="field" id="ingress-vpn-interface" hidden><label for="ingress-vpn-iface">Интерфейс VPN</label>
      <input id="ingress-vpn-iface" name="vpnInterface" maxlength="15" disabled></div>
    <div class="field"><label for="ingress-source" id="ingress-source-label">IPv4 устройства</label>
      <input id="ingress-source" name="source" placeholder="192.168.10.50" required></div>
    <div class="field" id="ingress-policy"><label for="ingress-profile-id">Профиль маршрутизации</label>
      <select id="ingress-profile-id" name="profile">${lanProfileOptions('')}</select>
      <label for="ingress-access-mode">Транзит</label>
      <select id="ingress-access-mode" name="access"><option value="allow">Разрешить</option><option value="block">Запретить</option></select>
    </div>
    <p class="sub" id="ingress-shared-info" hidden>Если устройство в той же подсети, укажите на нём IPv4 VpnGuard как шлюз. Для другой подсети настройте на роутере перенаправление IPv4 устройства без SNAT и на VpnGuard — явный обратный маршрут через этот роутер.</p>
    <label id="ingress-managed" hidden><input name="managed" type="checkbox"> Управлять службой VPN через VpnGuard</label>
    <div class="row"><button id="ingress-submit" class="p" type="submit"${interfaces.length ? '' : ' disabled'}>Добавить</button></div>
  </form>
  <div id="ingress-vpn-help" hidden><p>Панель подготовит значение для <code>net.trustedIngress</code>.</p>
    <a href="https://github.com/Fogiku/VpnGuard_linux/blob/main/deploy/README.md#интерфейсы-и-политики-шлюза">Инструкция по применению</a></div>
  <pre id="ingress-preview" aria-live="polite" hidden></pre></div>`)) return;
  const form = $('add-ingress-form'), output = $('ingress-preview'), button = $('ingress-submit');
  const select = form.elements.localInterface;
  select.onchange = () => {
    $('ingress-shared-info').hidden = !interfaces.some(row => row.name === select.value && row.shared);
  };
  form.elements.kind.onchange = () => {
    const kind = form.elements.kind.value, vpn = kind.endsWith('-server');
    output.hidden = true;
    $('ingress-local-interface').hidden = vpn;
    $('ingress-vpn-interface').hidden = $('ingress-managed').hidden = $('ingress-vpn-help').hidden = !vpn;
    const previous = select.value;
    select.innerHTML = '<option value="">Выберите интерфейс</option>' + localOptions();
    if (Array.from(select.options).some(option => option.value === previous)) select.value = previous;
    select.onchange();
    $('ingress-shared-info').hidden ||= vpn;
    select.disabled = vpn;
    form.elements.vpnInterface.disabled = !vpn;
    form.elements.vpnInterface.required = vpn;
    $('ingress-source-label').textContent = vpn ? 'Разрешённые IPv4-сети' : kind === 'network' ? 'IPv4-подсеть' : kind === 'router' ? 'IPv4 маршрутизатора' : 'IPv4 устройства';
    form.elements.source.placeholder = kind === 'network' ? '192.168.100.0/24' : '192.168.1.50';
    button.textContent = vpn ? 'Проверить конфигурацию входа' : 'Добавить';
    $('ingress-policy').hidden = vpn || kind === 'router';
    button.disabled = !vpn && select.options.length === 1;
  };
  form.onsubmit = async ev => {
    ev.preventDefault();
    const kind = form.elements.kind.value, vpn = kind.endsWith('-server');
    output.hidden = true;
    button.disabled = true;
    const source = form.elements.source.value.trim();
    if (vpn) {
      const zone = {interface:form.elements.vpnInterface.value.trim(), role:kind,
        sources:source.split(',').map(s => s.trim()).filter(Boolean), managed:form.elements.managed.checked};
      const result = await post('ingress/preview', {zone}, true);
      if (result && output.isConnected) {
        output.textContent = JSON.stringify(result, null, 2);
        output.hidden = false;
      }
    } else {
      const entry = {type:kind, interface:select.value, source, revision, createOnly:true};
      const policy = kind === 'router' ? {} : {profile: form.elements.profile.value, access: form.elements.access.value};
      if (await post('ingress/enroll', {entry, policy})) {
        selectClientTab(kind === 'network' ? 'networks' : 'devices');
        location.hash = 'clients';
      }
    }
    if (button.isConnected) button.disabled = false;
  };
}

function egressTable(exits, title, checked = false) {
  const compatibility = {compatible:'Совместим',incompatible:'Несовместим',unknown:'Не определён'};
  return blockHtml({title, empty:'Выходы этого типа пока не настроены.',
    cols:['Выход','Интерфейс','Состояние','Транспорт IPv4','IPv6','Компоненты',...(checked ? ['Совместимость'] : [])],
    rows:exits.map(e => [e.name,e.interface || '—',featureState(e.id) || e.state,(e.capabilities?.transports || []).join(', ').toUpperCase() || '—',
      e.capabilities?.ipv6 === 'blocked' ? 'Блокируется' : e.capabilities?.ipv6 || '—',(e.provider?.dependencies || []).join(', ') || '—',
      ...(checked ? [[stateLabel(compatibility,e.compatibility?.state),...(e.compatibility?.issues || [])].join(' · ')] : [])])});
}

let egressScan, egressScanPending = false, egressScanError = '';
function instanceControlsHtml(exits) {
  if (!ui.data.routes.configuration) return '';
  const instances = exits.filter(e => ['wg-out-','awg-out-','olcrtc-out-','tun-out-','xfrm-out-','openvpn-out-','openconnect-out-','vti-out-','sstp-out-'].some(prefix => e.id.startsWith(prefix)));
  if (!instances.length) return '';
  return `<div class="card"><div class="sec">Экземпляры в маршрутизации</div><table><tr><th>Выход</th><th>Политика</th><th>Действие</th></tr>
    ${instances.map(e => `<tr><td>${esc(e.name)}</td><td>${e.disabled ? 'Исключён' : 'Разрешён'}</td><td><button type="button" data-instance="${esc(e.id)}" data-disable="${!e.disabled}">${e.disabled ? 'Вернуть' : 'Исключить'}</button></td></tr>`).join('')}</table></div>`;
}
function bindInstanceControls(root) {
  root.querySelectorAll('[data-instance]').forEach(button => { button.onclick = async () => {
    const id = button.dataset.instance, disabled = button.dataset.disable === 'true';
    if (disabled && !(await ask(`Исключить ${exitLabel(id)} из маршрутизации?`, 'Исключить'))) return;
    const draft = RT();
    (draft.policy[id] ||= {}).disabled = disabled;
    await saveRT(draft);
  }; });
}
function pEgress() {
  const families = {direct:'direct','wg-client':'wireguard',olc:'olcrtc','external-tun':'external-tun'};
  const exits = ui.data.routes.exits.filter(e => ui.page === 'egress' ? e.id !== 'block' : e.provider?.adapter === families[ui.page]);
  const keys = {'wg-client':['vpn.extraWireGuard','vpn.coldWireGuard'],olc:['modules.olc','vpn.olcRTC'],'external-tun':['vpn.externalTUN']};
  const installation = ui.page === 'olc' && M('olcrtc-server') ? '<a href="#olcrtc-server">Управление olcRTC</a>' : '';
  const result = egressScan ? egressTable(egressScan.providers.filter(e => e.id !== 'block'), 'Результаты проверки совместимости', true) : '';
  const check = ui.page === 'egress' ? `<div class="card"><button type="button" id="check-egress" ${egressScanPending ? 'disabled' : ''}>${egressScanPending ? 'Проверка…' : 'Проверить совместимость'}</button>
    ${egressScanError ? `<p class="err">${esc(egressScanError)}</p>` : ''}</div>${result}` : '';
  renderInetFields(egressTable(exits, 'Состояние выходов') + instanceControlsHtml(exits) +
    `<div class="card row"><a href="#add-egress">Добавить выход</a><a href="#routes">Правила маршрутизации</a><a href="#updates">Проверка компонентов</a>${installation}</div>` + check, keys[ui.page] || []);
  bindInstanceControls($('page'));
  if ($('check-egress')) $('check-egress').onclick = async () => {
    if (egressScanPending) return;
    egressScanPending = true;
    egressScanError = '';
    pEgress();
    try { egressScan = await get('egress/capabilities', AbortSignal.timeout(25000)); }
    catch (err) { egressScanError = err.message; }
    finally { egressScanPending = false; if (ui.page === 'egress') pEgress(); }
  };
}

function pAddEgress() {
  const choices = [
    ['wg-client','vpn.extraWireGuard'], ['awg','vpn.extraAmneziaWG'], ['','vpn.externalTUN'], ['','vpn.externalXFRM'],
    ['openvpn','vpn.externalOpenVPN'], ['openconnect','vpn.externalOpenConnect'], ['sstp','vpn.externalSSTP'], ['','vpn.externalVTI'], ['olc','vpn.olcRTC']
  ];
  const links = [['awg','Профили AmneziaWG Client'],['meduza','MeduzaVPN'],['olc','olcRTC']]
    .filter(([id]) => featureVisible(id)).map(([id,title]) => moduleLink(id,title)).join('');
  renderInetFields('<div class="card"><p>Укажите имена настроенных интерфейсов. Списки дополнительных выходов применяются после перезапуска VpnGuard.</p>' +
    (links ? '<div class="row">' + links + '</div>' : '') + '</div>',
    choices.filter(([id]) => !id || featureVisible(id)).map(([, key]) => key));
}

const globalModes = {adaptive:'Адаптивный приоритет',priority:'Строгий приоритет',latency:'Минимальная задержка',
  stability:'Максимальная стабильность',manual:'Ручной',geo:'Строгая геолокация'};
function globalStatusHtml(R) {
  const policy = R.configuration?.global, decision = R.globalDecision;
  return `<div class="sec">Текущее решение</div><div class="card">${policy ? `<table class="kv">
    <tr><td>Режим</td><td>${esc(stateLabel(globalModes,policy.mode))}</td></tr>
    <tr><td>Приоритет выходов</td><td>${esc(policy.order.map(exitLabel).join(' → '))}</td></tr>
    <tr><td>При недоступности выходов</td><td>${esc(exitLabel(policy.ifDown))}</td></tr>
    ${policy.country ? `<tr><td>Страна</td><td>${esc(policy.country)}</td></tr>` : ''}
    <tr><td>Выбранный выход</td><td>${esc(exitLabel(decision?.exit || '—'))}</td></tr></table><p>${esc(decision?.reason)}</p>` : '<p>Глобальная политика ещё не задана.</p>'}</div>`;
}

function pGlobal() {
  const R = ui.data.routes;
  if (!R.configuration) return;
  const profile = R.profiles.find(p => p.id === ui.profile) || R.profiles[0];
  if (setHtml(globalStatusHtml(R) + `<div class="card row"><button id="global-edit" type="button">Изменить глобальную политику</button>
    <a href="#routes">Правила маршрутизации</a></div>`)) $('global-edit').onclick = () => editGlobalEgress(R, profile.id, false);
}

function applicationProfileHistory(profiles) {
  return blockHtml({title:'Действующие профили приложений zapret2', empty:'Прикладных профилей пока нет.',
    cols:['Хост','Адрес','Транспорт','Ревизия','Проверен','Действует до','Сбоев подряд'],
    rows:(profiles || []).map(p => [p.host,p.address,p.transport,p.strategy.slice(0,12),displayDate(p.checked * 1000),
      displayDate(p.expires * 1000),p.failures])});
}
function recoveryQuality(q) {
  if (!q) return '—';
  const measurements = [`${q.passed}/${q.samples}`];
  if (q.medianMs) measurements.push(`${q.medianMs} мс (разброс ${q.spreadMs || 0} мс)`);
  if (q.medianBps) measurements.push(`${(q.medianBps / 1e6).toFixed(2)} Мбит/с`);
  return measurements.join(' · ');
}
function applicationRecoveryHistory(history) {
  return blockHtml({title:'Испытания приложений', empty:'Прикладных испытаний пока нет.',
    cols:['Выход','Транспорт','Напрямую','Кандидат','Замер напрямую','Замер кандидата','Испытание','Применение','Когда'],
    rows:Object.values(history || {}).sort((a,b) => b.at - a.at).map(item =>
      [exitLabel(item.provider),item.transport,(item.direct || []).join(' / ') || '—',(item.candidate || []).join(' / ') || '—',
        item.directQuality ? recoveryQuality(item.directQuality) : (item.comparable ? `${item.directPassed}/2` : '—'),
        item.candidateQuality ? recoveryQuality(item.candidateQuality) : (item.comparable ? `${item.candidatePassed}/3` : '—'),item.detail,item.deployment?.detail || (item.outcome === 'applied' ? 'Профиль применён' : '—'),displayDate(item.at * 1000)])});
}

function pProblemTraffic() {
  const problem = ui.data.routes.problemTraffic;
  const detail = problem ? `<div class="card"><p>HTTPS ${esc(problem.target)} · ${esc(problem.cause)} · резерв ${esc(exitLabel(problem.reserve))} · ${esc(displayDate(problem.observedAt * 1000))}</p></div>` :
    '<div class="card">Для контрольного HTTPS-адреса сейчас нет решения о переносе на резерв.</div>';
  const R = ui.data.routes;
  const applications = blockHtml({title:'Прикладные политики', empty:'Приложения пока не зарегистрированы.',
    cols:['ID','Цель','Транспорт','Адреса','nDPI','Страна'], rows:Object.entries(R.configuration?.applications || {}).map(([id, app]) =>
      [id,app.url,app.transport || 'https',app.ipv4 || 'По DNS клиента',app.dpi || '—',app.country || '—'])});
  const diagnoses = {reachable:'Доступно','http-451':'Ответ HTTP 451','local-probe-error':'Локальный сбой пробы',
    inconclusive:'Причина не определена','invalid-certificate':'Сертификат не прошёл проверку',
    'tcp-reset-on-path':'TCP-сброс','tls-timeout':'Тайм-аут TLS','udp-path-selective':'Избирательно недоступен UDP','dns-discrepancy' :'Расхождение DNS','tls-name-selective':'Различаются TLS-имена на том же IP и порту',
    'address-selective':'То же имя отвечает с другого IPv4','tcp-port-selective':'TCP отвечает на другом порту того же IPv4',
    'udp-port-selective':'UDP отвечает на другом порту того же IPv4','ip-path-suspected':'Подозрение на IP-фильтрацию или отказ маршрута','tcp-path-selective':'Сбой на этапе TCP',
    'quic-failed-tcp-responded':'QUIC недоступен, HTTPS на том же адресе отвечает','quic-path-selective':'Избирательно недоступен QUIC','tls-path-selective':'Сбой TLS','application-timeout':'Тайм-аут приложения'};
  const diagnosisBasis = {observed:'Наблюдаемый результат','matched-controls':'Сопоставимые контрольные пробы',
    'path-difference':'Различие между выходами',insufficient:'Недостаточно данных'};
  const observations = Object.entries(ui.data.applicationEvidence || {}).sort((a,b) => b[1].at - a[1].at);
  const registry = blockHtml({title:'Реестр проблемного трафика', empty:'Нет сохранённых парных проб.',
    cols:['Политика и выходы','Транспорт','Вывод','Основание','Основной','Резерв','Стабильные пробы','Когда'],
    rows:observations.map(([id,row]) => [id,row.transport || row.source || 'https',diagnoses[row.diagnosis] || '—',diagnosisBasis[row.diagnosisBasis] || '—',row.cause,row.control,
      row.stableProbes ? `${row.stableProbes} за ${row.at - row.stableSince} с` : '—',displayDate(row.at * 1000)])});
  const eligible = observations.filter(([,row]) => row.active && row.endpoint && Date.now() / 1000 - row.at < 240);
  const searchForm = eligible.length ? `<div class="card"><form id="app-recovery-search">
    <label for="app-recovery-observation">Подтверждённая проблема</label>
    <select id="app-recovery-observation" name="observation">${eligible.map(([id]) => `<option value="${esc(id)}">${esc(id)}</option>`).join('')}</select>
    <label for="app-recovery-provider">Испытательный выход</label>
    <select id="app-recovery-provider" name="provider">${R.exits.filter(e => e.id !== 'direct' && e.id !== 'block' && e.up && !e.disabled).map(e => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('')}</select>
    <button type="submit">Испытать решение</button></form></div>` : '';
  const summary = ui.data.applicationSummary || {};
  renderInetFields(applications + `<div class="card row"><button id="edit-applications">Изменить прикладные политики</button><a href="#routes">Правила маршрутизации</a>
    <a href="#global">Автовыявление ${R.configuration?.global?.autoApps ? 'включено' : 'выключено'}</a>
    <span>Подозрительных адресов ${esc(summary.suspectedEndpoints || 0)} · подтверждённых резервов ${esc(summary.confirmedReserves || 0)}</span></div>` + registry + searchForm + applicationProfileHistory(ui.data.applicationProfiles) + applicationRecoveryHistory(ui.data.applicationRecovery) + detail +
    blockHtml({title:'Недавние проверки HTTPS', empty:'Нет свежих результатов диагностики HTTPS.',
    cols:['Выход','Результат','Область','Код HTTP','Время'], rows:(ui.data.pathDiagnostics || []).map(r =>
      [exitLabel(r.exit),r.cause,r.scope,r.httpStatus || '—',displayDate(r.observedAt * 1000)])}) +
    '<div class="card row">' + moduleLink('flows','Потоки и приложения') + '<a href="#diag">Диагностика</a></div>',
    ['net.diagnoseHTTPS','vpn.probeUrl']);
  if ($('app-recovery-search')) $('app-recovery-search').onsubmit = async ev => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const button = form.querySelector('button');
    button.disabled = true;
    const result = await post('recovery/search/start', Object.fromEntries(new FormData(form)), true);
    if (result) toast('Испытание добавлено в очередь');
    if (button.isConnected) button.disabled = false;
  };
  if ($('edit-applications')) $('edit-applications').onclick = () => {
    const draft = RT(R);
    modal(`<form id="application-policies"><label for="application-json">Прикладные политики JSON</label>
      <textarea id="application-json" rows="12" spellcheck="false" required>${esc(JSON.stringify(draft.applications || {}, null, 2))}</textarea>
      <p>Укажите ID и <code>url</code>. Пустое поле <code>ipv4</code> включает адреса из DNS-ответов клиентам. Поле <code>transport</code> принимает <code>https</code>, <code>quic</code>, <code>dns-udp</code>, <code>udp-echo</code>, <code>source-a2s</code>, <code>stun</code> или <code>ntp</code>. В правилах используйте отдельное условие <code>app:ID</code>.</p>
      <button class="p" type="submit">Сохранить</button></form>`);
    $('application-policies').onsubmit = async ev => {
      ev.preventDefault();
      try { draft.applications = JSON.parse($('application-json').value); }
      catch { toast('Неверный JSON прикладных политик', true); return; }
      if (await saveRT(draft)) closeModal();
    };
  };
}

function pAdaptive() {
  const R = ui.data.routes;
  const recommendations = blockHtml({title:'Рекомендации по измерениям', empty:'Нет сопоставимых свежих серий для рекомендаций.',
    cols:['Основной выход','Рекомендованный выход','Потери ICMP, %','RTT, мс','Время'],
    rows:R.exits.filter(e => e.recommendation).map(e => [e.name,exitLabel(e.recommendation.exit),e.recommendation.lossPct.toFixed(1),
      e.recommendation.rttMs.toFixed(1),displayDate(e.recommendation.sampledAt * 1000)])});
  const providers = (ui.data.recoveryProviders || []).map(p => ({
    ...p, strategies: p.strategies.filter(s => s.scope !== 'route' || M('wg'))
  })).filter(p => p.strategies.length);
  const adapters = blockHtml({title:'Адаптеры восстановления', empty:'Доступных адаптеров пока нет.',
    cols:['Выход','Прикладные пробы','Фоновый поиск','Стратегии'],
    rows:providers.map(p => [p.name,p.probes || '—',p.search ? 'Поддерживается' : '—',p.strategies.map(s => s.title).join(', ')])});
  if (!renderInetFields(globalStatusHtml(R) + recommendations + adapters +
    `<div class="card row">${providers.length ? '<button id="open-recovery-trial">Испытать стратегию</button>' : ''}
    <a href="#global">Глобальная политика</a><a href="#recovery">Резервы и восстановление</a>
    <a href="#mon">История замеров</a></div>`, ['net.qualityEnabled','net.qualityIP','net.autoPrewarmEgress','net.selfHealEgress','net.pinFlows'])) return;
  if ($('open-recovery-trial')) $('open-recovery-trial').onclick = () => recoveryTrialDialog(providers);
}

function recoveryTrialDialog(providers) {
  const clients = ui.data.routes.clients.filter(c => !c.off && (!c.ingress || c.ingress === 'WireGuard'));
  modal(`<div class="sec">Испытание стратегии</div><form id="recovery-trial-form">
    <label for="recovery-provider">Интернет-выход</label><select id="recovery-provider" name="provider">${providers.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}</select>
    <label for="recovery-strategy">Стратегия</label><select id="recovery-strategy" name="strategy"></select>
    <div id="recovery-trial-client"><label for="recovery-client">Клиент WireGuard</label><select id="recovery-client" name="client">${clients.map(c => `<option value="${esc(c.ip)}">${esc(c.name + ' · ' + c.ip)}</option>`).join('')}</select></div>
    <p id="recovery-trial-info"></p><button class="p" type="submit">Запустить</button><p id="recovery-trial-result" role="status"></p></form>`);
  const form = $('recovery-trial-form'), provider = form.elements.provider, strategy = form.elements.strategy;
  const submit = form.querySelector('button'), result = $('recovery-trial-result');
  const catalogue = () => providers.find(p => p.id === provider.value).strategies;
  const update = () => {
    const scope = catalogue().find(s => s.id === strategy.value).scope;
    $('recovery-trial-client').hidden = scope !== 'route';
    $('recovery-trial-info').textContent = {
      route:'Изолированная проверка политики Linux для выбранного клиента.',
      isolated:'Профиль запускается в отдельной сети с локальным испытательным сервером.',
      maintenance:'Требуется исключить MeduzaVPN из маршрутизации и подтвердить резерв. Исходный протокол восстанавливается после проверки.'
    }[scope];
    submit.disabled = scope === 'route' && !clients.length;
    result.textContent = '';
  };
  provider.onchange = () => {
    strategy.innerHTML = catalogue().map(s => `<option value="${esc(s.id)}">${esc(s.title)}</option>`).join('');
    update();
  };
  strategy.onchange = update;
  provider.onchange();
  form.onsubmit = async ev => {
    ev.preventDefault();
    const data = Object.fromEntries(new FormData(form));
    provider.disabled = strategy.disabled = submit.disabled = true;
    result.textContent = 'Выполняется испытание…';
    const trial = await post('recovery/trial', data, true);
    if (!form.isConnected) return;
    provider.disabled = strategy.disabled = submit.disabled = false;
    const label = {passed:'Успешно',failed:'Проверка не пройдена',simulator:'Симулятор'};
    result.textContent = trial ? `${label[trial.outcome]} · ${trial.elapsedMs} мс · ${trial.detail}` : 'Испытание завершилось ошибкой.';
  };
}

function pExternalAPI() {
  const remote = M('remote'), api = ui.data.externalAPI || {};
  const description = {snapshot:'Обезличенный снимок шлюза',explanation:'Объяснение состояния',events:'Поток событий',telemetry:'Агрегаты телеметрии',
    flows:'Число соединений','flow-lifecycle':'Агрегаты жизненного цикла соединений','link-quality':'Потери и задержка',dpi:'Агрегаты выборок nDPI',egress:'Состояние интернет-выходов',applications:'Сводка проверок приложений'};
  const content = (remote ? moduleBlock(remote) : '<div class="card">Удалённая диагностика недоступна.</div>') +
    `<div class="card"><div class="sec">Диагностический API v1</div><p>Для обращения к маршрутам передайте действующий токен удалённой диагностики в заголовке <code>X-Token</code>.</p>
    <table><tr><th>Метод и путь</th><th>Данные</th></tr>${(api.paths || []).map(path => `<tr><td><code>GET ${esc(path)}</code></td><td>${esc(description[path.split('/').at(-1)] || 'Диагностика')}</td></tr>`).join('')}</table>
    <p>Доступ ${api.enabled ? 'включён' : 'выключен'}. Срок действия и разрешённые источники настраиваются выше.</p></div>`;
  if (setHtml(content) && remote) bindModule(remote, $('page'), 'x' + remote.id);
}
function pModuleLifecycle() {
  const modules = ui.data.lifecycle || [];
  const content = `<div class="card"><table><tr><th>Модуль</th><th>Состояние</th><th>Маршрутизация</th><th>Управление</th></tr>
    ${modules.map(m => `<tr><td>${esc(m.title)}</td><td>${esc(m.state || 'Ожидание проверки')}</td>
      <td>${m.routed ? (m.excluded ? 'Исключён' : 'Разрешён политикой') : '—'}</td>
      <td>${m.available ? `<button data-lifecycle="${esc(m.id)}" data-enable="${!m.enabled}" ${m.enabled && m.routed && !m.excluded ? 'disabled' : ''}>${m.enabled ? 'Отключить' : 'Включить'}</button>` : 'Управляется владельцем службы'}</td></tr>`).join('')}</table>
    <p>Перед отключением исходящего модуля исключите его из маршрутизации и проверьте резерв. <a href="#routes">Маршруты</a></p></div>`;
  if (!setHtml(content, 'modules' + JSON.stringify(modules))) return;
  $('page').querySelectorAll('[data-lifecycle]').forEach(button => { button.onclick = async () => {
    const enabled = button.dataset.enable === 'true';
    const prompt = button.dataset.lifecycle === 'wg'
      ? 'Отключить WG-Server? Соединения через него прервутся. Ключи и настройки клиентов сохранятся.'
      : 'Отключить модуль с сохранением его настроек?';
    if (!enabled && !(await ask(prompt, 'Отключить'))) return;
    button.disabled = true;
    await post('modules/lifecycle', {id: button.dataset.lifecycle, enabled});
    if (button.isConnected) button.disabled = false;
  }; });
}
function pGateway() {
  const view = ui.data.gateway;
  if (!view) return;
  const rows = view.interfaces || [];
  const network = ui.data.netplan || {}, change = network.change;
  const phase = {prepared:'Подготовка',applying:'Применение',trial:'Ожидает подтверждения',committing:'Сохранение',confirmed:'Подтверждено',rolled_back:'Восстановлено'};
  const content = `<div class="sec">Физические и виртуальные интерфейсы</div><div class="card"><button type="button" id="network-preview">Предпросмотр Netplan</button>
    ${change ? `<div class="note"><b>${esc(phase[change.state] || change.state)} · ${esc(change.interface)}</b>
      <p>Прежний IPv4 · ${esc(change.oldIPv4?.join(', ') || '—')}<br>IPv4 пробы · ${esc(change.newIPv4?.join(', ') || '—')}${change.reason ? '<br>' + esc(change.reason) : ''}</p>
      ${change.canSettle ? `<p>Подтвердите до ${esc(new Date(change.deadline * 1000).toLocaleTimeString())} после проверки доступа к шлюзу.</p><div class="row"><button id="netplan-confirm" type="button" class="p">Подтвердить</button><button id="netplan-cancel" type="button">Откатить</button></div>` : ''}</div>` : ''}
    ${view.inventoryError ? `<p class="err">${esc(view.inventoryError)}</p>` : ''}
    ${rows.length ? `<table><tr><th>Интерфейс</th><th>Роль</th><th>Адреса</th><th>MTU</th><th>Состояние</th></tr>${rows.map(r => `<tr><td>${esc(r.name)}</td><td>${esc(r.role || '—')}</td><td>${esc(r.addresses?.join(', ') || '—')}</td><td>${r.mtu}</td><td>${r.up ? 'Поднят' : 'Опущен'}</td></tr>`).join('')}</table>` : '<p>Нет данных об интерфейсах</p>'}</div>
`;
  if (!setHtml(content)) return;
  $('network-preview').onclick = () => networkPreview(rows, network.enabled);
  if (change?.canSettle) {
    $('netplan-confirm').onclick = () => post('network/settle', {id: change.id, confirm: true});
    $('netplan-cancel').onclick = () => post('network/settle', {id: change.id, confirm: false});
  }
}
const ingressKinds = {lan:'LAN Gateway',transit:'Транзитная сеть','wireguard-server':'WireGuard Server','amneziawg-server':'AmneziaWG Server'};
function ingressTable(rows) {
  const counterView = ui.data.networkTelemetry?.counters;
  const usage = ui.data.networkTelemetry?.countersCurrent && !counterView?.error ? counterView?.ingress || {} : {};
  const bytes = (kind, iface) => usage[kind + '.' + iface]?.bytes?.toLocaleString('ru-RU') ?? '—';
  return rows.length ? `<div class="card"><table><tr><th>Сервис</th><th>Интерфейс</th><th>Разрешённые сети</th><th>От клиентов, байт</th><th>К клиентам, байт</th><th>Служба</th></tr>
    ${rows.map(r => `<tr><td>${esc(ingressKinds[r.kind] || r.kind)}</td><td>${esc(r.interface)}${r.shared ? ' · WAN/LAN' : ''}</td><td>${esc((r.sources || []).join(', '))}</td>
      <td>${bytes('upload', r.interface)}</td><td>${bytes('download', r.interface)}</td><td>${r.managed ?
        `<button data-ingress="${esc(r.interface)}" data-action="${r.up ? 'stop' : 'start'}">${r.up ? 'Остановить' : 'Запустить'}</button>
        ${r.up ? `<button data-ingress="${esc(r.interface)}" data-action="restart">Перезапустить</button>` :
          `<button data-ingress="${esc(r.interface)}" data-action="save-profile">Сохранить профиль</button>`}` : '—'}</td></tr>`).join('')}</table></div>`
    : '<div class="card">Входы этого типа пока не настроены.</div>';
}
function pIngress() {
  const rows = (ui.data.gateway?.ingress || []).filter(r => ui.page === 'ingress' || (ui.page === 'lan' ? ['lan','transit'].includes(r.kind) : r.kind === 'amneziawg-server'));
  const services = ui.page === 'ingress' ? ui.data.modules.filter(m => m.role === 'ingress' && m.page && m.id !== 'wg') : [];
  if (setHtml(ingressTable(rows) + '<div class="card row"><a href="#add-ingress">Добавить сервис</a><a href="#gateway">Сетевые интерфейсы</a>' +
    services.map(m => moduleLink(m.id,m.name)).join('') + '</div>')) bindIngress();
}
function bindIngress() {
  $('page').querySelectorAll('[data-ingress]').forEach(button => { button.onclick = async () => {
    const {ingress, action} = button.dataset;
    if (action === 'save-profile') {
      modal(`<div class="sec">Профиль ${esc(ingress)}</div><form id="ingress-profile">
        <label for="profile-config">Конфигурация WireGuard или AmneziaWG</label><textarea id="profile-config" rows="12" maxlength="65536" required></textarea>
        <button class="p" type="submit">Сохранить</button></form>`);
      $('ingress-profile').onsubmit = async ev => {
        ev.preventDefault();
        if (await post('ingress/service', {interface: ingress, action, profile:$('profile-config').value})) closeModal();
      };
      return;
    }
    if (action !== 'start' && !(await ask(`Изменение затронет клиентов ${ingress}. Продолжить?`, 'Продолжить'))) return;
    button.disabled = true;
    await post('ingress/service', {interface: ingress, action});
    if (button.isConnected) button.disabled = false;
  }; });
}

function networkPreview(rows, enabled) {
  modal(`<div class="sec">Предпросмотр Netplan</div><form id="preview-network">
    <div class="row"><label>Интерфейс <input name="interface" list="known-interface" required></label><datalist id="known-interface">${rows.map(r => `<option value="${esc(r.name)}"></option>`).join('')}</datalist>
    <label>Роль <select name="role"><option value="wan">WAN</option><option value="lan">LAN</option><option value="management">Management</option><option value="transit">Transit</option></select></label></div>
    <div class="row"><label>IPv4 <select name="mode"><option value="dhcp">DHCP</option><option value="static">Статический</option></select></label>
    <label>Адрес и префикс <input name="address" placeholder="192.168.10.2/24"></label><label>Шлюз <input name="gateway"></label></div>
    <div class="row"><label>DNS через запятую <input name="dns"></label><label>MTU <input type="number" name="mtu" min="576" max="9216"></label>
    <label>IPv6 <select name="ipv6"><option value="off">Выключен</option><option value="link-local">Link-local</option><option value="auto">Авто</option></select></label></div>
    <div class="row"><label>Родитель VLAN <input name="parent" list="known-interface"></label><label>VLAN <input type="number" name="vlan" min="1" max="4094"></label></div>
    <div class="row"><button class="p" type="submit">Проверить и показать конфигурацию</button>
    ${enabled ? '<button id="try-netplan" type="button" disabled>Начать двухминутную пробу</button>' : ''}</div>
    <pre id="preview-output" aria-live="polite"></pre></form>`);
  let checked;
  const form = $('preview-network'), button = $('try-netplan');
  const currentPlan = () => {
    const plan = Object.fromEntries(new FormData(form));
    plan.dns = plan.dns.split(',').map(value => value.trim()).filter(Boolean);
    plan.mtu = Number(plan.mtu); plan.vlan = Number(plan.vlan);
    return plan;
  };
  form.oninput = () => { checked = undefined; if (button) button.disabled = true; };
  form.onsubmit = async ev => {
    ev.preventDefault();
    const plan = currentPlan();
    const result = await post('network/preview', {plan}, true);
    if (result && form.isConnected && JSON.stringify(plan) === JSON.stringify(currentPlan())) {
      $('preview-output').textContent = result.netplan;
      checked = plan;
      if (button) button.disabled = false;
    }
  };
  if (button) button.onclick = async () => {
    if (!checked) return;
    button.disabled = true;
    if (await post('network/try', {plan:checked}, true)) closeModal();
    else if (button.isConnected) button.disabled = !checked;
  };
}
// ---------------------------------------------------------------- мониторинг
function qualityWindowLines(page) {
  const names = {direct:'WAN', meduza:'MeduzaVPN', awg:'AWG'};
  const metric = (value, unit) => value == null ? '—' : value.toLocaleString('ru-RU', {maximumFractionDigits:2}) + unit;
  return (page?.paths || []).filter(p => featureVisible(p.id)).map(p => names[p.id] + ' · ' + new Date(p.lastAt * 1000).toISOString() +
    ' · серий ' + p.rounds + ', без статистики ' + p.incomplete + ', ответов ' + (p.sent ? p.received + '/' + p.sent : '—') +
    ', потери ' + metric(p.lossPct, '%') + ', макс. средний RTT ' + metric(p.maxMeanRttMs, ' мс') +
    ', макс. ΔRTT ' + metric(p.maxJitterMs, ' мс'));
}
function networkTelemetryHtml() {
  const n = ui.data.networkTelemetry; if (!n) return '';
  const ms = v => typeof v === 'number' && Number.isFinite(v) ? v.toFixed(1).replace('.', ',') : '—';
  const count = v => v == null ? '—' : Number(v).toLocaleString('ru-RU');
  const stamp = at => at ? new Date(at * 1000).toLocaleTimeString('ru-RU') : 'ожидается';
  const now = Date.now() / 1000, c = n.counters || {}, fresh = c.at && now - c.at <= 20 && n.countersCurrent !== false && !c.error;
  return `<div class="sec">Качество соединений</div><div class="card"><p class="sub">Пять ICMP-пакетов примерно раз в 30 с. RTT — среднее время ответа, ΔRTT — среднее абсолютное изменение между соседними ответами. Потери относятся к ICMP до указанного адреса и не доказывают сбой приложений.</p>${n.qualityEnabled === false ? '<p class="sub">ICMP-измерения выключены в настройках диагностики.</p>' : `<table><tr><th>Путь / адрес</th><th>RTT, мс</th><th>ΔRTT, мс</th><th>Потери</th><th>Ответы</th><th>Измерено</th></tr>${(n.quality || []).map(q => { const fresh = now - q.at <= 45; return `<tr><td>${esc(q.title)}<div class="sub">${esc(q.iface)} → ${esc(q.target)}</div>${q.error ? `<div class="sub">${esc(q.error)}</div>` : ''}</td><td>${fresh ? ms(q.rtt) : '—'}</td><td>${fresh ? ms(q.jitter) : '—'}</td><td>${fresh && q.loss != null ? ms(q.loss) + '%' : '—'}</td><td>${q.loss != null ? count(q.received) + ' / ' + count(q.sent) : '—'}</td><td>${esc(stamp(q.at))}${fresh ? '' : '<div class="sub">устарело</div>'}</td></tr>`; }).join('') || '<tr><td colspan="6" class="sub">Ожидается первая серия измерений.</td></tr>'}</table>`}</div>` +
    `<div class="card"><div class="sec">Качество за 5 минут</div>${qualityWindowLines(n.qualityWindow).map(line => '<p>' + esc(line) + '</p>').join('') || '<p class="sub">Нет серий за этот период.</p>'}</div>` +
    `<div class="sec">Счётчики правил</div><div class="card"><details class="dev-stage" data-details-key="rule-counters"><summary>Срабатывания правил · ${esc(stamp(c.at))}</summary><p class="sub">Пакеты и байты с момента применения правил. Это счётчики классификации: закреплённые соединения проходят до неё. При новом применении счётчики могут сбрасываться. Отсутствующий счётчик показан прочерком.</p>${c.applied ? `<p class="sub">Применение: ${esc(c.applied)}</p>` : ''}${c.error ? `<p class="c2">${esc(c.error)}</p>` : ''}${!fresh ? '<p class="sub">Ожидаются свежие счётчики.</p>' : ''}<table><tr><th>Правило</th><th>Пакеты</th><th>Байты</th></tr>${(c.rows || []).map(r => `<tr><td>${esc(r.title)}</td><td>${fresh ? count(r.packets) : '—'}</td><td>${fresh ? count(r.bytes) : '—'}</td></tr>`).join('')}</table>${c.truncated ? '<p class="sub">Показаны первые 256 правил.</p>' : ''}</details></div>`;
}
function ingressEgressRatesHtml() {
  const rates = ui.data.trafficWindow?.rates || {};
  const values = key => ['rx','tx'].map(dir => typeof rates[key + '.' + dir] === 'number' ? rate(rates[key + '.' + dir]) : '—');
  const ingress = (ui.data.gateway?.ingress || []).map(x => ['Вход',ingressKinds[x.kind] || x.kind,x.interface,...values('ingress.' + x.id)]);
  const egress = (ui.data.routes.exits || []).filter(x => x.id !== 'block').map(x =>
    ['Выход',x.name,x.interface,...values('egress.' + x.id)]);
  return blockHtml({title:'Скорость на входах и выходах', cols:['Роль','Сервис','Интерфейс','К клиентам','От клиентов'],
    rows:[...ingress,...egress], note:'Входы и выходы показывают общий трафик своих интерфейсов. Для zapret2 используются счётчики обработанного трафика.'});
}
let historyRequest = null;
function loadHistory() {
  if (!historyRequest) {
    historyRequest = get('history', AbortSignal.timeout(15000)).finally(() => { historyRequest = null; });
  }
  return historyRequest;
}
let monitoringHistoryPending = false;
async function pMon() {
  if (document.hidden || monitoringHistoryPending) return;
  monitoringHistoryPending = true;
  let h;
  try { h = await loadHistory(); }
  catch { return; }
  finally { monitoringHistoryPending = false; }
  if (document.hidden || ui.page !== 'mon' || busyUI()) return;
  const n = h.t.length, span = n ? Math.round((h.t[n - 1] - h.t[0]) / 60) : 0, sr = k => h.series[k] || [];
  const avail = k => { const a = sr(k + '.level').filter(v => typeof v === 'number' && v >= 0); return a.length ? Math.round(100 * a.filter(v => v === 0 || v === 1).length / a.length) + '%' : '—'; };
  const mods = ui.data.modules.filter(m => m.id !== 'block' && !m.aux), cl = ui.data.routes.clients;
  const storage = h.storage || {}, saved = storage.savedAt ? new Date(storage.savedAt * 1000).toLocaleTimeString('ru-RU') : 'ожидается';
  setHtml(`<div class="card"><p class="sub">История за последние ${span} мин, шаг 5 с. Полоса — состояние (зелёный норма, жёлтый предупреждение, красный сбой), линия — скорость. Пробелы означают отсутствие измерений.</p><span class="sub">Сохраняется до часа истории и 200 решений, максимум 4 МиБ. Запись каждые 30 с; последняя: ${esc(saved)}.${storage.error ? ` <b class="c2">Ошибка сохранения: ${esc(storage.error)}</b>` : ''}</span></div>` + ingressEgressRatesHtml() + networkTelemetryHtml() + `
    <div class="sec">Узлы</div><div class="card"><div class="sub">${esc(trafficWindowLabel())}</div>${mods.map(m => `<div class="chartrow"><div><b>${esc(m.name)}</b><div class="sub">${esc(m.status.state)}</div>${nodeSpeed(m)}</div><div><div class="tl" data-tl="${m.id}"></div><canvas class="chart" data-ch="${m.id === 'zapret' ? 'zapret.in_bps' : m.id + '.rx'}" style="height:${sr(m.id === 'zapret' ? 'zapret.in_bps' : m.id + '.rx').length ? 70 : 0}px"></canvas></div><div class="kpi"><div class="v">${avail(m.id)}</div><div class="sub">доступность</div></div></div>`).join('')}</div>
    <div class="sec">Клиенты</div><div class="card">${cl.map(c => `<div class="chartrow"><div><b>${esc(c.name)}</b><div class="sub">${c.ip}</div></div><canvas class="chart" data-ch="client.${c.ip}" style="height:60px"></canvas><div class="kpi"><div class="v" style="font-size:16px">${c.tx != null ? rate(c.tx) : '—'}</div><div class="sub">сейчас ↓</div></div></div>`).join('')}</div>`);
  document.querySelectorAll('[data-tl]').forEach(el => {
    el.innerHTML = statusTimeline(sr(el.dataset.tl + '.level'));
  });
  document.querySelectorAll('[data-ch]').forEach(cv => drawRateChart(cv, sr(cv.dataset.ch)));
}
function statusTimeline(levels) {
  const count = Math.min(levels.length, 240);
  let html = '';
  let start = 0;
  for (let column = 1; column <= count; column++) {
    const end = Math.floor(column * levels.length / count);
    let worst = -1;
    let missing = false;
    for (; start < end; start++) {
      const level = levels[start];
      if (level == null) missing = true;
      else worst = Math.max(worst, level);
    }
    const display = missing && worst <= 0 ? -1 : worst;
    html += `<i class="l${display}"></i>`;
  }
  return html;
}
function nodeSpeed(m) {
  const values = ui.data.trafficWindow?.rates;
  const keys = m.id === 'zapret' ? ['zapret.in_bps', 'zapret.out_bps'] : [m.id + '.rx', m.id + '.tx'];
  const shared = ['inet','wg','meduza','zapret'].includes(m.id) && values;
  const rx = shared ? values[keys[0]] : m.metrics?.rx;
  const tx = shared ? values[keys[1]] : m.metrics?.tx;
  if (rx == null && tx == null) return '<div class="sub">Скорость: нет замера</div>';
  const labels = m.id === 'wg' || m.id === 'zapret' ? ['К клиентам', 'От клиентов'] : ['Приём', 'Отправка'];
  if (m.id === 'zapret') labels[1] = 'В интернет';
  return `<div class="sub">${labels[0]} ↓ ${rx == null ? '—' : rate(rx)}<br>${labels[1]} ↑ ${tx == null ? '—' : rate(tx)}</div>`;
}
function drawRateChart(cv, a) {
    if (!cv.clientHeight || !cv.clientWidth) return;
    const w = cv.width = cv.clientWidth * 2, hh = cv.height = cv.clientHeight * 2, g = cv.getContext('2d');
    let peak = -Infinity;
    for (const value of a) if (Number.isFinite(value)) peak = Math.max(peak, value);
    const css = getComputedStyle(document.documentElement); g.strokeStyle = css.getPropertyValue('--grid'); g.lineWidth = 1; for (let i = 1; i < 4; i++) { g.beginPath(); g.moveTo(0, hh * i / 4); g.lineTo(w, hh * i / 4); g.stroke(); }
    if (peak === -Infinity) { g.fillStyle = css.getPropertyValue('--dim'); g.font = '20px Segoe UI, sans-serif'; g.fillText('Нет замеров', 8, 22); return; }
    const scale = peak || 1;
    const x = i => a.length > 1 ? i * w / (a.length - 1) : 0;
    g.strokeStyle = css.getPropertyValue('--accent'); g.lineWidth = 3; g.fillStyle = 'rgba(57,208,255,.12)';
    let start = -1;
    for (let i = 0; i <= a.length; i++) {
      const v = a[i];
      if (Number.isFinite(v)) { const y = hh - 4 - v / scale * (hh - 12); if (start < 0) { g.beginPath(); g.moveTo(x(i), y); start = i; } else g.lineTo(x(i), y); }
      else if (start >= 0) { if (i - start === 1) g.lineTo(x(start) + (start === a.length - 1 && start > 0 ? -2 : 2), hh - 4 - a[start] / scale * (hh - 12)); g.stroke(); g.lineTo(x(i - 1), hh); g.lineTo(x(start), hh); g.closePath(); g.fill(); start = -1; }
    }
    g.fillStyle = css.getPropertyValue('--dim'); g.font = '20px Segoe UI, sans-serif'; g.fillText('макс. ' + rate(peak), 8, 22);
}
// ---------------------------------------------------------------- диагностика
function zapretObservationText(counts, truncated) {
  if (!counts) return '';
  const scope = 'Потоки zapret2 (TCP и UDP/443' + (truncated ? ', неполный снимок)' : ')');
  const repeated = counts.repeated == null ? 'нет двух сопоставимых снимков' : 'без ответа в двух снимках ' + counts.repeated;
  return scope + ' · с ответом ' + counts.replied + ', без ответа ' + counts.pending +
    (counts.unknown ? ', признак ответа неизвестен ' + counts.unknown : '') + ' · ' + repeated;
}
function dpiReportLines(history) {
  if (!history?.enabled) return ['nDPI: сбор выключен или недоступен.'];
  if (!history.samples.length) return ['nDPI: ожидание первой попытки.'];
  return ['nDPI · последние выборки (UTC). Целевые сервисы: YouTube, Discord, Telegram, Netflix, Steam. Снимок шлюза сделан после выборки интерфейса.', ...history.samples.map(s => {
    const counts = s.counts;
    const snapshot = s.snapshotRows == null ? 'нет снимка' : s.snapshotRows + (s.truncated ? ' (неполный)' : '');
    const result = new Date(s.at * 1000).toISOString() + ' · ' + s.description + ' · ' + (s.source || 'WG') + ' · строки IPv4 шлюза: ' + snapshot +
      (s.zapret ? ' · ' + zapretObservationText(s.zapret, s.truncated) : '');
    return counts ? result + ' · пакетов ' + counts.packets + ', потоков в CSV ' + (counts.recognized + counts.unknown) + ', с меткой протокола ' + counts.recognized +
      ', из них целевых сервисов ' + counts.targetServices +
      ', Unknown ' + counts.unknown + ', связано с conntrack ' + counts.bound : result;
  })];
}
function downloadDiagnosticReport(checks, state) {
  const now = new Date().toISOString();
  const flows = state.flowLifecycle;
  const quality = qualityWindowLines(state.networkTelemetry?.qualityWindow);
  const failed = checks.filter(check => !check.ok).length;
  const updates = state.updates || [];
  const last = updates[updates.length - 1];
  // Only export check labels, outcomes and explicit shareable details. Raw findings and logs can contain local addresses or credentials.
  const lines = [
    'VpnGuard Linux · Отчёт диагностики',
    'Создан (UTC): ' + now,
    'Версия: ' + state.version,
    'Режим: ' + (state.sim ? 'имитация' : 'шлюз'),
    'Маршрутизация готова: ' + (state.routingReady ? 'да' : 'нет'),
    ...(flows ? [
      'События соединений IPv4 (UTC): ' + new Date(flows.at * 1000).toISOString(),
      'С начала подписки: открыто ' + flows.opened + ', завершено ' + flows.completed + ', отслеживается ' + flows.active,
      'Без наблюдаемого начала: UPDATE ' + flows.unmatchedUpdates + ', DESTROY ' + flows.unmatchedDestroys
    ] : ['События соединений IPv4: нет свежей сводки']),
    ...dpiReportLines(state.dpiHistory),
    ...(state.zapretRecovery ? [
      'Автоматическое переключение zapret2 (UTC): ' + state.zapretRecovery.updated + ' · ' + state.zapretRecovery.status,
      'Исходный SHA-256: ' + state.zapretRecovery.original,
      ...(state.zapretRecovery.attempts || []).map(a => '  ' + a.revision + ' · ' + a.result)
    ] : []),
    'Качество ICMP за 5 минут (UTC)',
    ...(quality.length ? quality : ['Нет серий за этот период.']),
    'Последнее обновление: ' + (last ? last.version + ' · ' + last.status + ' · ' + last.at : 'записей нет'),
    'Проверок: ' + checks.length + ', пройдено: ' + (checks.length - failed) + ', проблем: ' + failed,
    '',
    ...checks.flatMap(check => [[check.ok ? 'OK' : 'СБОЙ', check.at, check.module, check.id, check.title].join(' | '),
      ...(check.report || []).map(line => '  ' + line)])
  ];
  const url = URL.createObjectURL(new Blob(['\uFEFF', lines.join('\r\n') + '\r\n'], {type: 'text/plain;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'vpnguard-report-' + now.replace(/[:.]/g, '-') + '.txt';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

let diagnosticPending = false;
let diagnosticRunQueued = false;
async function pDiag(run = false) {
  if (ui.page !== 'diag') return;
  if (diagnosticPending) {
    if (run) diagnosticRunQueued = true;
    return;
  }
  diagnosticPending = true;
  try {
    do {
      run = run || DIAGNEW || diagnosticRunQueued;
      DIAGNEW = false;
      diagnosticRunQueued = false;
      await refreshDiagnostics(run);
      run = false;
    } while (ui.page === 'diag' && (DIAGNEW || diagnosticRunQueued));
  } finally {
    diagnosticPending = false;
    diagnosticRunQueued = false;
  }
}
async function refreshDiagnostics(run) {
  let res;
  try { res = run ? await post('diagrun', {}, true, AbortSignal.timeout(180000)) : await get('diag', AbortSignal.timeout(15000)); }
  catch { return; }
  if (ui.page !== 'diag' || DIAGNEW || diagnosticRunQueued || !res) return;
  let explanation;
  try { explanation = await get('diag/explanation', AbortSignal.timeout(10000)); }
  catch { /* Результаты проверок доступны и без пояснения. */ }
  if (ui.page !== 'diag' || DIAGNEW || diagnosticRunQueued) return;
  const analysis = explanation ? `<div class="card"><div class="sec">Объяснение состояния</div><p>${esc(explanation.summary)}</p>${explanation.observations.length ? `<ul>${explanation.observations.map(text => `<li>${esc(text)}</li>`).join('')}</ul>` : ''}</div>` : '';
  const bad = res.filter(r => !r.ok);
  $('page').innerHTML = hero(bad.length ? 1 : 0, bad.length ? 'Найдено проблем: ' + bad.length : 'Проблем не найдено', `Проверок: ${res.length}. Модули чинят себя сами по лестнице восстановления; здесь видно, что именно не так и что делать руками.`, '<div class="row"><button type="button" class="p" id="drun">⟳ Проверить сейчас</button><button type="button" id="dreport">Скачать отчёт проверки</button></div>') +
    analysis + `<div class="card"><table><tr><th></th><th>Модуль</th><th>Проверка</th><th>Что проверено</th><th>Что делать</th><th></th></tr>${res.map(r => `<tr><td><span class="dot ${r.ok ? 'l0' : 'l2'}"></span></td><td>${esc(r.module)}</td><td>${esc(r.title)}</td><td class="muted">${esc(r.text)}</td><td>${esc(r.hint || '')}</td><td class="act">${r.fixTitle ? `<button type="button" class="sq" data-fix="${r.id}">${esc(r.fixTitle)}</button>` : ''}</td></tr>`).join('')}</table></div>` +
    (ui.data.faults ? `<div class="sec">Имитация сбоев</div><div class="card"><div class="sub" style="margin-bottom:8px">Включите сбой и посмотрите, как агент его находит и что делает. Проверки идут раз в 10–30 секунд.</div>${ui.data.faults.map(f => `<div class="row" style="padding:4px 0"><button type="button" class="sq${f.on ? ' bad' : ''}" data-fault="${f.id}" data-on="${f.on ? '' : '1'}">${f.on ? 'Убрать сбой' : 'Включить'}</button><span class="${f.on ? 'c2' : ''}">${esc(f.title)}</span></div>`).join('')}</div>` : '') +
    '<div class="card row"><a href="#settings">Настройки шлюза</a><a href="#remote-api">Внешний API</a><a href="#recovery">Резервы и восстановление</a></div>' +
    ui.data.modules.filter(m => !m.page && !m.exit && ((m.fields && m.fields.length) || (m.actions && m.actions.length))).map(moduleBlock).join('') +
    (ui.data.routes.pending ? `<div class="card"><b>Проверяется связь после изменения маршрутов</b><p class="sub">Если отдельный запрос подтверждения не придёт, прежние настройки будут восстановлены автоматически.</p></div>` : '') +
    `<div class="sec">Изменения маршрутов</div><div class="card">${(ui.data.routes.events || []).length ? `<table><tr><th>Время</th><th>Операция</th><th>Результат</th></tr>${ui.data.routes.events.slice(-10).reverse().map(e => `<tr><td style="white-space:nowrap">${esc(new Date(e.at).toLocaleString('ru-RU'))}</td><td>${esc(e.reason)}</td><td>${esc(({committed:'Применено',aborted:'Возвращены прежние настройки',recovered:'Восстановлено после сбоя',recovery_failed:'Ошибка восстановления'})[e.status] || e.status)}</td></tr>`).join('')}</table>` : '<p class="sub">Операций пока нет.</p>'}</div>` +
    `<div class="sec">Журнал решений</div><div class="card">${decisions(30)}</div>`;
  document.querySelectorAll('[data-mod]').forEach(el => bindModule(M(el.dataset.mod), el, 'x' + el.dataset.mod));
  $('drun').onclick = () => pDiag(true);
  const reportState = ui.data;
  $('dreport').onclick = () => downloadDiagnosticReport(res, reportState);
  document.querySelectorAll('[data-fix]').forEach(b => { b.onclick = async () => { await post('fix', { id: b.dataset.fix }); pDiag(true); }; });
  document.querySelectorAll('[data-fault]').forEach(b => { b.onclick = async () => { await post('sim', { id: b.dataset.fault, on: !!b.dataset.on }); setTimeout(() => pDiag(true), 2500); }; });
}
function developmentHtml() {
  const stages = ui.data.development || [];
  if (!stages.length) return '';
  const completed = stages.filter(s => !(s.remaining || []).length).length;
  const active = stages.filter(s => (s.done || []).length && (s.remaining || []).length).length;
  return `<div class="sec">Прогресс разработки</div><div class="card"><div class="row"><b>Завершено этапов: ${completed} из ${stages.length}</b><span class="sub">В работе: ${active} · Запланировано: ${stages.length - completed - active}</span></div><p class="sub">Полосы показывают выполненные пункты плана. Раскройте этап, чтобы увидеть проверки и оставшиеся задачи.</p>${stages.map(s => {
    const done = s.done || [], remaining = s.remaining || [], total = done.length + remaining.length;
    const status = !remaining.length ? 'Завершён' : done.length ? 'В работе' : 'Запланирован';
    return `<details class="dev-stage" data-details-key="stage-${s.id}"><summary><div class="row"><b style="flex:1">${s.id}. ${esc(s.title)}</b><span class="sub">${status} · ${done.length} из ${total}</span></div><progress value="${done.length}" max="${total || 1}" aria-label="${esc(s.title)}: ${done.length} из ${total}"></progress></summary><p class="sub">${esc(s.evidence)}</p><div class="dev-lists">${done.length ? `<div><b>Выполнено</b><ul>${done.map(item => `<li>${esc(item)}</li>`).join('')}</ul></div>` : ''}${remaining.length ? `<div><b>Осталось</b><ul>${remaining.map(item => `<li>${esc(item)}</li>`).join('')}</ul></div>` : ''}</div></details>`;
  }).join('')}</div>`;
}
let watching = false;
async function refreshWatch() {
  const box = $('flow-watch'), button = $('flow-watch-enable');
  box.hidden = ui.page !== 'strategies' || !featureVisible('zapret');
  if (document.hidden || box.hidden || watching) return;
  watching = true;
  try {
    const response = await fetch('/api/zapret-activity', {cache:'no-store', signal:AbortSignal.timeout(10000)});
    if (response.status === 401) { box.hidden=true; return; }
    if (!response.ok) throw new Error();
    const {result} = await response.json();
    $('flow-watch-state').textContent = result.state;
    const detail = [];
    if (result.sampleAt) detail.push('Последняя выборка: ' + (result.source || 'nDPI') + ' · ' + new Date(result.sampleAt*1000).toLocaleTimeString());
    if (result.observation) detail.push(zapretObservationText(result.observation, result.truncated));
    if (result.lastAt) detail.push(result.last + ' · ' + new Date(result.lastAt).toLocaleTimeString());
    $('flow-watch-detail').textContent = detail.join(' | ');
    button.hidden = result.enabled;
  } catch (_) {
    $('flow-watch-state').textContent = 'Нет связи с агентом';
    $('flow-watch-detail').textContent = ''; button.hidden = true;
  } finally { watching = false; }
}
function videoFlowLines(rows, dns, meduza) {
  const paths = new Map();
  for (const row of rows) {
    if (!row.counts || !Object.hasOwn(dns, row.dst)) continue;
    const key = row.dst + ' · ' + row.protocol.toUpperCase() + ' · порт ПК ' + row.sport;
    const summary = paths.get(key) || {interfaces:new Set(), queue:0};
    for (const metric of Object.keys(row.counts)) {
      if (metric.startsWith('oif/')) summary.interfaces.add(metric.slice(4));
    }
    summary.queue += row.counts.queue200 || 0;
    paths.set(key, summary);
  }
  if (!paths.size) return [rows.some(r => r.counts)
    ? 'В выборке есть HTTPS-трафик, но адреса видеосерверов по DNS не подтверждены.'
    : 'В этом интервале нет наблюдений исходящего HTTPS.'];
  const lines = [];
  for (const [key, value] of Array.from(paths).slice(0, 8)) {
    const exits = Array.from(value.interfaces, name => meduza.includes(name) ? name + ' (Meduza)' : name);
    lines.push(key + ' · выход: ' + (exits.join(', ') || 'не наблюдался') + ' · совпадений с очередью 200: ' + value.queue);
  }
  if (paths.size > 8) lines.push('Всего соединений с совпадением по DNS: ' + paths.size + '. Полный список в записи.');
  return lines;
}
function videoPathSummary(result, markers) {
  const rows = result.records.trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
  const start = rows.find(r => r.event === 'start'), end = rows.find(r => r.event === 'end');
  const meduza = (start?.meduzaTable101DefaultDevices || []).filter(name => end?.meduzaTable101DefaultDevices?.includes(name));
  const dns = result.dns.googlevideoNamesByIP;
  const lines = ['Запись завершена. Адресов назначения: ' + result.destinationCount + '.'];
  if (!markers.length) lines.push(...videoFlowLines(rows, dns, meduza));
  for (const [i, marker] of markers.entries()) {
    lines.push('Остановка ' + (i + 1) + ' · ' + new Date(marker.browserUTC).toLocaleTimeString());
    const t = Date.parse(marker.gatewayUTC);
    if (!Number.isFinite(t) || marker.roundTripMs > 2000) {
      lines.push('Время шлюза для этой отметки не удалось точно определить.');
      continue;
    }
    if (!(Date.parse(start?.gatewayUTC) <= t && t <= Date.parse(end?.gatewayUTC))) {
      lines.push('Отметка вне подтверждённого периода записи.');
      continue;
    }
    lines.push('Наблюдения в пределах пяти секунд от отметки:');
    lines.push(...videoFlowLines(rows.filter(r => Math.abs(Date.parse(r.at) - t) <= 5000), dns, meduza));
  }
  lines.push('Все соединения и отметки времени доступны в файле.');
  return lines.join('\n');
}
async function timestampVideoStall() {
  const marker = {event:'playback_stall', browserUTC:new Date().toISOString()};
  const before = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const response = await fetch('/api/video-path/time', {cache:'no-store', signal:controller.signal});
    if (response.ok) {
      marker.gatewayUTC = (await response.json()).result;
      marker.roundTripMs = Math.ceil(performance.now() - before);
    }
  } catch (_) { /* The local marker remains available in the export. */ }
  finally { clearTimeout(timer); }
  return marker;
}
let stallTimes = [];
$('video-stall').onclick = () => {
  stallTimes.push(timestampVideoStall());
  $('video-status').textContent = 'Остановка отмечена. Запись продолжается.';
};
$('video-trace').onclick = async () => {
  const button = $('video-trace'), stop = $('video-stall'), report = $('video-report'), status = $('video-status');
  button.disabled = true;
  stop.hidden = false;
  stallTimes = [];
  report.hidden = true;
  status.textContent = 'Запись запрошена. Откройте ролик на этом ПК и отметьте момент остановки.';
  try {
    const result = await post('video-path', {}, true);
    if (!result) { status.textContent = 'Запись не получена.'; return; }
    if (report.href) URL.revokeObjectURL(report.href);
    stop.hidden = true;
    const markers = await Promise.all(stallTimes);
    report.href = URL.createObjectURL(new Blob([result.records, JSON.stringify(result.dns) + '\n', ...markers.map(marker => JSON.stringify(marker) + '\n')], {type:'application/x-ndjson'}));
    report.hidden = false;
    status.textContent = videoPathSummary(result, markers);
  } finally { button.disabled = false; stop.hidden = true; }
};
$('flow-watch-enable').onclick = async () => {
  const button = $('flow-watch-enable'); button.disabled = true;
  try { await post('zapret-enable-monitor', {}); await refreshWatch(); }
  finally { button.disabled = false; }
};
window.addEventListener('hashchange',refreshWatch);
const { get, post } = createRequests({ login, toast, refresh });
const { pSSHConsole, closeWebTerminal } = createTerminalPage({ ui, setHtml });
const { pClients, lanProfileOptions, selectClientTab } = createClientsPage({ ui, profileNote, lanStatus, setHtml, M, blockHtml, profileOrigin, moduleLink, bindManagedFlowReset, render, modal, post, closeModal });
const { pRouteServices, trafficOptions } = createServicesPage({ ui, hero, setHtml, RT, ask, saveRT, modal, closeModal, get, post, toast });
const { pRoutes, editGlobalEgress } = createRoutesPage({ ui, ruleList, featureVisible, profileOrigin, lanStatusText, exitLabel, xopts, M, setHtml, hero, trafficOptions, decisions, toast, modal, post, get, render, RT, saveRT, ask, closeModal, globalModes });
const { pAIJournal } = createJournalPage({ get, ui, M, moduleActionsHtml, aiAction, fieldsHtml, selectModuleTables, aiTable, blockHtml, setHtml, bindModule });
const { pUpdates } = createUpdatesPage({ exitLabel, ui, setHtml, developmentHtml, get, post, toast, ask });
const { pLogs } = createLogsPage({ ui, busyUI, get, routeEventsHtml, decisions });
startResources({ get });

refreshWatch(); setInterval(refreshWatch,3000);
refresh(true); setInterval(refresh, 3000);

let pollingStrategyProgress = false;
async function refreshStrategyProgress() {
  const box = $('zapret-progress');
  if (document.hidden || ui.page !== 'strategies' || !box || pollingStrategyProgress) return;
  pollingStrategyProgress = true;
  try {
    const checks = await get('zapret-progress', AbortSignal.timeout(10000));
    if (!box.isConnected) return;
    box.innerHTML = !checks?.length ? '<p class="sub">Сейчас активных испытаний нет.</p>' : checks.map(p =>
      `<label class="strategy-progress">${esc(p.Label)}${p.Total ? ' · ' + p.Done + ' из ' + p.Total : ''}
      <progress ${p.Total ? `value="${Number(p.Done)}" max="${Number(p.Total)}"` : ''}></progress></label>`).join('');
  } catch { if (box.isConnected) box.textContent = 'Не удалось получить статус испытания.'; }
  finally { pollingStrategyProgress = false; }
}
setInterval(refreshStrategyProgress, 1000);

async function checkClientSession(flow, scenario) {
  const discord = scenario === 'discord-voice' || scenario === 'discord-stream';
  const voice = scenario === 'voice' || scenario === 'discord-voice';
  const title = voice ? 'Проверка двустороннего голоса' : discord ? 'Проверка стрима Discord' : 'Проверка игровой сессии';
  const task = voice ? 'Говорите по очереди с собеседником во время измерения.' : discord ? 'Смотрите или передавайте видео в Discord все 30 секунд. Проверьте движение изображения и отсутствие зависаний.' : 'Оставайтесь в матче и выполняйте действия во время измерения.';
  if (discord && flow.protocol !== 'udp') {toast('Выберите UDP-соединение Discord',true);return;}
  modal(`<h3>${title}</h3><p>${task}</p><p id="session-result" role="status">Измеряются пакеты выбранного соединения…</p>`);
  const el = $('session-result');
  const report = await post('session-path',{flow,scenario},true);
  if (!el.isConnected) return;
  if (!report) {el.textContent = $('toast').textContent;return;}
  const samples = report.measurement.samples;
  const directions = ['original', 'reply'];
  const packetList = paths => paths.map(p => esc(p.interface) + ' (' + esc(p.packets) + ' пак.)').join(', ') || 'Нет пакетов';
  const timeline = samples.map((sample, i) => {
    const cells = directions.map(d => '<td>' + packetList(sample.paths.filter(p => p.direction === d)) + '</td>');
    return '<tr><td>' + (i + 1) + '</td>' + cells.join('') + '</tr>';
  }).join('');
  const choices = voice ? [['heardPeer','Я слышал собеседника'],['peerHeard','Собеседник слышал меня']] : discord ? [['playing','Изображение стрима было видно'],['stable','Стрим шёл без зависаний и переподключений']] : [['connected','Соединение с матчем сохранялось'],['responsive','Игра отвечала на действия']];
  const bilateral = samples.filter(s => directions.every(d => s.paths.some(p => p.direction === d))).length;
  el.innerHTML = 'Интервалов с обменом в обе стороны: ' + bilateral + ' из ' + samples.length
    + '<table><thead><tr><th>Интервал · 5 с</th><th>Выход к серверу</th><th>Вход ответов от сервера</th></tr></thead><tbody>'
    + timeline + '</tbody></table>';
  el.insertAdjacentHTML('afterend', choices.map(([id,label])=>`<label class="field">${label}<select id="sess-${id}"><option value="unknown">Не проверено</option><option value="yes">Да</option><option value="no">Нет</option></select></label>`).join('')+'<button id="session-download">Скачать результат</button>');
  if(discord){
    const ticket=report.ticket;
    delete report.ticket;
    el.insertAdjacentHTML('beforebegin',`<p><b>${esc(report.strategy)}</b> · ${esc(report.detail)}</p>`);
    if(ticket){
      $('session-download').insertAdjacentHTML('beforebegin',`<div class="row"><label><input type="checkbox" id="sess-discord"> Это медиапоток выбранного сеанса Discord</label><button class="p" id="session-save">Сохранить для автоподбора</button></div><p role="status" id="session-saved"></p>`);
      const save=$('session-save'), saved=$('session-saved');
      save.onclick=async()=>{
        const [first,second]=choices.map(([id])=>$('sess-'+id).value);
        if(!$('sess-discord').checked||[first,second].includes('unknown')){saved.textContent='Подтвердите поток и ответьте на оба вопроса.';return;}
        save.disabled=true;
        const result=await post('session-path/discord',{ticket,belongs:'yes',first,second},true);
        saved.textContent=result||$('toast').textContent;
        if(!result)save.disabled=false;
      };
    }
  }
  $('session-download').onclick=()=>{
    report.clientObservation=Object.fromEntries(choices.map(([id])=>[id,$('sess-'+id).value]));
    const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
    const a=document.createElement('a');a.href=url;a.download='vpnguard-'+scenario+'-session.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
  };
}
