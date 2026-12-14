'use strict';

function routeServices(view) {
  return {...view.serviceTemplates, ...view.configuration.services};
}
function serviceList(view) {
  return Object.entries(routeServices(view)).sort(([,a],[,b]) => a.name.localeCompare(b.name, 'ru'));
}
function ruleService(rule, services) {
  const match = (rule.match || '').trim();
  return match.startsWith('service:') ? services?.[match.slice(8)] : null;
}
function serviceSummary(s) {
  return `Доменов · ${s.domains?.length || 0} / IPv4 и сетей · ${s.addresses?.length || 0} / ${s.ports?.length ? s.ports.join(', ') : 'Все порты'}`;
}
function trafficOptions(view, selected) {
  const option = (id, name) => `<option value="${esc(id)}"${selected === id ? ' selected' : ''}>${esc(name)}</option>`;
  return '<optgroup label="Готовые наборы">' + view.presets.map(p => option(p.id,p.id === 'tg' ? p.title+' · только сети IPv4' : p.title)).join('') +
    '</optgroup><optgroup label="Приложения и сервисы">' + serviceList(view).map(([id,s]) => option('service:'+id,s.name)).join('') +
    '</optgroup>' + option('', 'Свой список');
}
function setTraffic(view, draft, rule, value, manual) {
  if (value.startsWith('service:')) {
    const id = value.slice(8);
    draft.services ||= {};
    if (!Object.hasOwn(draft.services,id)) draft.services[id] = {...structuredClone(view.serviceTemplates[id]), templateVersion:view.catalogVersion};
    rule.match = value;
    rule.preset = '';
    return draft.services[id].name;
  }
  rule.preset = value;
  rule.match = value ? '' : manual.trim();
  return view.presets.find(p => p.id === value)?.title;
}
function serviceUsage(model) {
  const links = new Map();
  function count(owner, rules) {
    for (const r of rules) {
      const match = r.match?.trim();
      if (!match?.startsWith('service:')) continue;
      const id = match.slice(8);
      if (!links.has(id)) links.set(id, []);
      links.get(id).push(owner+' · '+r.title+(r.disabled ? ' (отключено)' : ''));
    }
  }
  for (const p of model.profiles) count(p.name, p.rules);
  for (const [ip,rules] of Object.entries(model.overrides || {})) count(ip,rules);
  return links;
}

function serviceDifferences(saved, template) {
  const changes = [];
  for (const field of ['domains','addresses','ports']) {
    const current = new Set(saved[field] || []), next = new Set(template[field] || []);
    for (const value of current) if (!next.has(value)) changes.push('− '+value);
    for (const value of next) if (!current.has(value)) changes.push('+ '+value);
  }
  if (saved.name !== template.name) changes.push(saved.name+' → '+template.name);
  return changes;
}

function pRouteServices() {
  const view = S.routes;
  const key = 'route-services:'+JSON.stringify([view.revision,view.serviceDNS,view.catalogVersion]);
  if (LASTPAGE === PAGE && LASTKEY === key) return;
  const links = serviceUsage(view.configuration);
  const rows = serviceList(view).map(([id,s]) => {
    const saved = Object.hasOwn(view.configuration.services || {},id);
    const template = Object.hasOwn(view.serviceTemplates,id);
    const uses = links.get(id) || [];
    return `<article class="card service-entry"><div class="row"><div class="grow">
      <b>${esc(s.name)}</b> · <span class="sub">${!saved ? 'Общий справочник' : template ? 'Сохранённая версия' : 'Своё приложение'}</span>
      <div class="n3">${esc(serviceSummary(s))}</div></div>
      <button data-service-edit="${esc(id)}">Состав и настройка</button>
      ${saved && !template ? `<button class="bad" data-service-delete="${esc(id)}"${uses.length ? ' disabled title="Сначала измените связанные правила"' : ''}>Удалить</button>` : ''}</div>
      <div class="sub">${uses.length ? 'Правила · '+esc(uses.join(' / ')) : 'Нет связанных правил'}</div></article>`;
  });
  const html = hero(view.serviceDNS ? 0 : 1, 'Приложения и сервисы', 'Выберите приложение в правиле маршрутизации. Первое сохранение закрепит его состав. Правки затронут все связанные профили и устройства.',
    '<div class="row"><a href="#routes">К правилам</a><button type="button" class="p" id="service-add">+ Своё приложение</button></div>') +
    '<p class="sub">Домены берутся из общего и пользовательского справочников потоков. Для доменных правил клиенты должны использовать DNS шлюза. Общий IP сети доставки контента может совпадать у разных сервисов.</p>' +
    (!view.serviceDNS ? '<div class="card warn">DNS шлюза выключен. Доступны только вручную заданные IP и сети.</div>' : '') +
    '<div class="card row"><label for="service-search">Поиск по названию</label><input id="service-search" type="search" class="grow" placeholder="Например, Discord"></div>' +
    rows.join('') + '<div id="service-empty" hidden>Приложения с таким названием нет. Добавьте своё.</div>';
  if (!setHtml(html, key)) return;
  $('service-add').onclick = () => editService(view);
  $('service-search').oninput = ev => {
    const term = ev.target.value.trim().toLowerCase();
    let found = false;
    for (const row of document.querySelectorAll('.service-entry')) {
      row.hidden = !row.querySelector('b').textContent.toLowerCase().includes(term);
      if (!row.hidden) found = true;
    }
    $('service-empty').hidden = found;
  };
  document.querySelectorAll('[data-service-edit]').forEach(b => b.onclick = () => editService(view,b.dataset.serviceEdit));
  document.querySelectorAll('[data-service-delete]').forEach(b => b.onclick = async () => {
    const draft = RT(view), id = b.dataset.serviceDelete;
    if (await ask('Удалить приложение «'+draft.services[id].name+'»?', 'Удалить')) {
      delete draft.services[id];
      await saveRT(draft);
    }
  });
}

function editService(view, id) {
  const current = routeServices(view)[id], template = view.serviceTemplates[id];
  const uses = serviceUsage(view.configuration).get(id) || [];
  const differences = current && template ? serviceDifferences(current, template) : [];
  const linked = view.configuration.profiles.filter(p => p.rules.some(r => r.match?.trim() === 'service:'+id));
  let version = current?.templateVersion || (template && current === template ? view.catalogVersion : undefined);
  modal(`<form id="service-editor" class="form"><div class="sec">${id ? 'Состав приложения' : 'Новое приложение'}</div>
    ${uses.length ? `<p class="note warn">Изменятся правила · ${esc(uses.join(' / '))}</p>` : ''}
    ${version && template ? `<p class="sub">Справочник · ${esc(version.slice(0,10))} · ${version === view.catalogVersion ? 'текущая версия' : 'есть новая версия'}</p>` : ''}
    ${differences.length ? `<details class="note warn"><summary>Отличия от справочника · ${differences.length}</summary><p>При заполнении из справочника будут применены следующие изменения</p><pre>${esc(differences.join('\n'))}</pre></details>` : ''}
    ${linked.length ? `<div class="field"><label for="service-copy">Область изменения</label><select id="service-copy"><option value="">Все связанные правила</option>${linked.map(p => `<option value="${esc(p.id)}">Создать копию для профиля «${esc(p.name)}»</option>`).join('')}</select><span class="help">Для копии укажите новое название. Личные правила устройств сохранятся.</span></div>` : ''}
    <div class="field"><label for="service-name">Название приложения</label><input id="service-name" type="text" required maxlength="80"></div>
    <div class="field"><label for="service-domains">Домены и поддомены</label><textarea id="service-domains" rows="6" placeholder="example.org&#10;full:login.example.net"></textarea>
    <span class="help">Обычная запись включает поддомены. Для точного имени укажите full:login.example.net. Разделяйте записи запятыми, пробелами или переносами строк.</span></div>
    <div class="field"><label for="service-addresses">Постоянные IPv4 и сети CIDR</label><textarea id="service-addresses" rows="3" placeholder="192.0.2.10, 198.51.100.0/24"></textarea></div>
    <div class="field"><label for="service-ports">Порты назначения TCP и UDP</label><textarea id="service-ports" rows="2" placeholder="tcp:443, udp:443, udp:27000-27100"></textarea>
    <span class="help">Порты ограничивают все адреса приложения. Пустое поле разрешает совпадение на любом порту.</span></div>
    ${id ? '<details id="service-dns"><summary>Временные IPv4 из DNS шлюза</summary><p class="sub">Здесь показан общий кэш для сохранённых доменов. Ответы персональных DNS учитываются отдельно для каждого устройства. После истечения TTL адреса удаляются. Чтобы закрепить IP, добавьте его в постоянные адреса.</p><pre id="service-live"></pre></details>' : ''}
    <div class="row"><button class="p" type="submit">Сохранить</button><button type="button" id="service-cancel">Отмена</button>
    ${template ? '<button type="button" id="service-reset">Заполнить из справочника</button>' : ''}</div></form>`);
  const fields = ['domains','addresses','ports'];
  function fill(service) {
    $('service-name').value = service.name;
    for (const f of fields) $('service-'+f).value = (service[f] || []).join('\n');
  }
  fill(current || {name:''});
  if (template) $('service-reset').onclick = () => { version = view.catalogVersion; fill(template); };
  $('service-cancel').onclick = closeModal;
  if (id) {
    const live = $('service-live');
    $('service-dns').ontoggle = async ev => {
      if (!ev.target.open) return;
      live.textContent = 'Загрузка…';
      try {
        const answers = await get('routes/service-dns?service='+encodeURIComponent(id));
        live.textContent = Object.entries(answers || {}).map(([host,ips]) => host+' · '+ips.join(', ')).join('\n') || 'Нет действующих ответов DNS для этих доменов';
      } catch (e) { live.textContent = e.message; }
    };
  }
  $('service-editor').onsubmit = async ev => {
    ev.preventDefault();
    const s = {name:$('service-name').value.trim()};
    for (const f of fields) s[f] = [...new Set($('service-'+f).value.toLowerCase().split(/[\s,]+/).filter(Boolean))];
    if (!s.domains.length && !s.addresses.length) return toast('Добавьте домен, IPv4 или сеть',true);
    const copy = $('service-copy')?.value;
    if (version && !copy) s.templateVersion = version;
    if (serviceList(view).some(([key,row]) => (copy || key !== id) && row.name.toLowerCase() === s.name.toLowerCase())) return toast('Такое приложение уже есть в списке',true);
    const draft = RT(view);
    draft.services ||= {};
    const key = copy || !id ? uid('custom') : id;
    draft.services[key] = s;
    if (copy) {
      const profile = draft.profiles.find(p => p.id === copy);
      for (const r of profile.rules) if (r.match?.trim() === 'service:'+id) {
        r.match = 'service:'+key;
        if (r.title === current.name) r.title = s.name;
      }
    } else if (current && current.name !== s.name) {
      for (const rules of [...draft.profiles.map(p => p.rules),...Object.values(draft.overrides)]) {
        for (const r of rules) if (r.match?.trim() === 'service:'+id && r.title === current.name) r.title = s.name;
      }
    }
    if (await saveRT(draft)) closeModal();
  };
}
