import { $, esc, displayDate } from './common.js';

export function createClientsPage({ ui, profileNote, lanStatus, setHtml, M, blockHtml, profileOrigin, moduleLink, bindManagedFlowReset, render, modal, post, closeModal }) {
  let lanTab = 'devices';
  function selectClientTab(tab) { lanTab = tab; }
  const lanTypes = {local:'Локальный',remote:'Удалённый',network:'Сеть',router:'Маршрутизатор'};
  const lanAccess = {'mac-mismatch':'Запрещён · другой MAC',allow:'Разрешён',block:'Запрещён','route-missing':'Нет обратного маршрута'};
  function lanProfileOptions(value) {
    return `<option value="">Наследовать</option>${ui.data.routes.profiles.map(p => `<option value="${esc(p.id)}" ${p.id === value ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}`;
  }
  function pClients() {
    const revision = ui.data.routes.revision;
    const all = ui.data.lanClients || [];
    const devices = all.filter(r => r.type !== 'network' && (r.registered || r.access));
    const networks = all.filter(r => r.type === 'network');
    const discovered = all.filter(r => !r.registered && r.type !== 'network');
    const tabs = [['devices','Устройства',devices], ['networks','Сети',networks], ['discovered','Обнаруженные',discovered]];
    const rows = tabs.find(([key]) => key === lanTab)[2];
    const wireguard = ui.data.routes.clients.filter(c => !c.ingress);
    const profileName = value => value === 'global' ? 'Глобальная политика' : ui.data.routes.profiles.find(p => p.id === value)?.name || 'Наследуется';
    const size = value => value == null ? '—' : value.toLocaleString('ru-RU');
    const localRows = rows.map((r, i) => `<tr>
        <td><b>${esc(r.name || r.id)}</b>${r.name ? '<div class="sub">' + esc(r.id) + '</div>' : ''}</td>
        <td>${esc(lanTypes[r.type])} · ${esc(r.interface)}${r.network ? '<div class="sub">' + esc(r.network) + '</div>' : ''}</td>
        <td>${esc(r.mac || r.via || '—')}${r.conflict ? '<div class="sub">Смена или конфликт MAC</div>' : ''}</td>
        <td>${esc(profileName(r.profile))}${profileNote(r)}</td><td>${esc(lanAccess[r.access] || 'Ожидает разрешения')}</td><td>${lanStatus(r)}</td>
        <td>${size(r.upload)} / ${size(r.download)}</td><td>${displayDate(r.last * 1000)}${r.first ? '<div class="sub">Впервые ' + esc(displayDate(r.first * 1000)) + '</div>' : ''}</td>
        <td><button type="button" data-lan-edit="${i}">${r.registered ? 'Политика' : 'Зарегистрировать'}</button></td></tr>`).join('');
    if (!setHtml(`<div class="card row"><span>Устройства ${devices.length} · Сети ${networks.length} · Активные ${all.filter(r => r.type !== 'network' && r.active).length}</span>
        <a href="#add-ingress">Добавить устройство или сеть</a><button type="button" class="bad" data-reset-managed-flows>Сбросить все потоки клиентов</button></div>
      <p class="sub">«В сети» означает, что за последние 90 секунд шлюз видел пакеты устройства или Linux недавно подтвердил его доступность. Разрешение транзита указано отдельно.</p>
      <div class="row" aria-label="Реестр LAN">${tabs.map(([key,label]) => `<button type="button" data-lan-tab="${key}" aria-pressed="${key === lanTab}" class="${key === lanTab ? 'p' : ''}">${label}</button>`).join('')}</div>
      <div class="card">${rows.length ? `<div class="lan-table"><table><tr><th>Объект</th><th>Тип и вход</th><th>MAC или роутер</th><th>Профиль</th><th>Транзит</th><th>Состояние</th><th>От / к, байт</th><th>Обращения</th><th></th></tr>${localRows}</table></div>` : '<p class="sub">Записей пока нет.</p>'}</div>` +
      (lanTab === 'devices' && M('wg') ? blockHtml({title:'Клиенты WireGuard', cols:['Клиент','Адрес','Профиль','Состояние'],
        rows:wireguard.map(c => [c.name,c.ip,profileName(c.profile) + " · " + profileOrigin(c),c.off ? 'Отключён' : c.on ? 'На связи' : c.seen || '—'])}) : '') +
      '<div class="card row">' + moduleLink('wg','Управление клиентами WireGuard') + '<a href="#routes">Профили и правила</a><a href="#dns">Настройки DNS</a><a href="#flows">Потоки</a><a href="#problem-traffic">Диагностика блокировок</a></div>')) return;
    bindManagedFlowReset();
    document.querySelectorAll('[data-lan-tab]').forEach(button => button.onclick = () => { lanTab = button.dataset.lanTab; render(); });
    document.querySelectorAll('[data-lan-edit]').forEach(button => button.onclick = () => editLANPolicy(rows[Number(button.dataset.lanEdit)], revision));
  }
  function editLANPolicy(row, revision) {
    const policy = row.policy || {};
    const kind = row.type === 'network' || row.type === 'router' ? row.type : 'device';
    const mode = (name, value, allow, block) => `<select name="${name}"><option value="">Наследовать</option>
      <option value="allow" ${value === 'allow' ? 'selected' : ''}>${allow}</option>
      <option value="block" ${value === 'block' ? 'selected' : ''}>${block}</option></select>`;
    modal(`<div class="sec">${esc(row.name || row.id)} · ${esc(lanTypes[row.type])}</div><form id="lan-policy-editor" class="form">
        <label>Имя <input name="name" maxlength="80" value="${esc(policy.name || '')}"></label>
        ${row.type !== 'remote' && kind !== 'network' ? `<label>Закреплённый MAC <input name="mac" maxlength="17" value="${esc(policy.mac || '')}" placeholder="${esc(row.mac || '00:11:22:33:44:55')}"></label>` : ''}
        ${kind === 'router' ? '' : `<label>Профиль маршрутизации <select name="profile">${lanProfileOptions(policy.profile)}</select></label>
        <label>Транзит ${mode('access',policy.access || (!row.registered && !row.access ? 'block' : ''),'Разрешить','Запретить')}</label>
        <label>Доступ к DNS шлюза ${mode('dnsAccess',policy.dnsAccess,'Разрешить в пределах списка DNS','Запретить')}</label>
        <label>Страна выхода <input name="country" maxlength="2" placeholder="Например, DE" value="${esc(policy.country || '')}"></label>
        <label>Свой DoH / DoT, JSON <textarea name="dns" rows="3" placeholder='{"transport":"dot","address":"1.1.1.1:853","serverName":"cloudflare-dns.com","egress":"direct"}'>${policy.dns ? esc(JSON.stringify(policy.dns, null, 2)) : ''}</textarea></label>`}
        <p class="sub" id="lan-policy-error" role="alert"></p><button class="p" type="submit">Сохранить</button>
      </form>`);
    $('lan-policy-editor').onsubmit = async ev => {
      ev.preventDefault();
      const policy = Object.fromEntries(new FormData(ev.currentTarget));
      if (policy.dns !== undefined) {
        try { policy.dns = policy.dns.trim() ? JSON.parse(policy.dns) : null; }
        catch (_) { $('lan-policy-error').textContent = 'Проверьте JSON настройки DNS'; return; }
      }
      const entry = {type:kind, interface:row.interface, source:row.id, revision};
      if (await post('ingress/enroll', {entry, policy})) closeModal();
    };
  }
  return { pClients, lanProfileOptions, selectClientTab };
}
