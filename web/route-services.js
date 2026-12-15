import { $, esc, uid, displayDate } from './common.js';
import { routeServices, serviceList, serviceSummary, serviceUsage, serviceDifferences, promoteObservation } from './routing-model.js';

export function createServicesPage({ ui, hero, setHtml, RT, ask, saveRT, modal, closeModal, get, post, toast }) {

  function trafficOptions(view, selected) {
    const option = (id, name) => `<option value="${esc(id)}"${selected === id ? ' selected' : ''}>${esc(name)}</option>`;
    return '<optgroup label="Готовые наборы">' + view.presets.map(p => option(p.id,p.id === 'tg' ? p.title+' · только сети IPv4' : p.title)).join('') +
      '</optgroup><optgroup label="Приложения и сервисы">' + serviceList(view).map(([id,s]) => option('service:'+id,s.name)).join('') +
      '</optgroup>' + option('', 'Свой список');
  }
  function pRouteServices() {
    const view = ui.data.routes;
    const key = 'route-services:'+JSON.stringify([view.revision,view.serviceDNS,view.catalogVersion,view.dpiRouting,view.behaviorReady]);
    if (ui.lastPage === ui.page && ui.lastKey === key) return;
    const links = serviceUsage(view.configuration);
    const rows = serviceList(view).map(([id,s]) => {
      const saved = Object.hasOwn(view.configuration.services || {},id);
      const template = Object.hasOwn(view.serviceTemplates,id);
      const uses = links.get(id) || [];
      return `<article class="card service-entry"><div class="row"><div class="grow">
        <b>${esc(s.name)}</b> · <span class="sub">${!saved ? 'Общий справочник' : template ? 'Сохранённая версия' : 'Своё приложение'}</span>
        <div class="n3">${esc(serviceSummary(s))}${s.learnDpi ? ' · Автодополнение nDPI · '+esc(s.learnDpi) : ''}${s.routeML ? ' · Маршрутизация ML' : ''}${s.correctFallback ? ' · Исправление «Всё остальное»' : ''}</div></div>
        <button data-service-edit="${esc(id)}">Состав и настройка</button>
        ${saved && !template ? `<button class="bad" data-service-delete="${esc(id)}"${uses.length ? ' disabled title="Сначала измените связанные правила"' : ''}>Удалить</button>` : ''}</div>
        <div class="sub">${uses.length ? 'Правила · '+esc(uses.join(' / ')) : 'Нет связанных правил'}</div></article>`;
    });
    const html = hero(view.serviceDNS ? 0 : 1, 'Приложения и сервисы', 'Выберите приложение в правиле маршрутизации. Первое сохранение закрепит его состав. Правки затронут все связанные профили и устройства.',
      '<div class="row"><a href="#routes">К правилам</a><button type="button" class="p" id="service-add">+ Своё приложение</button></div>') +
      '<p class="sub">Домены берутся из общего и пользовательского справочников потоков. Для доменных правил клиенты должны использовать DNS шлюза. Общий IP сети доставки контента может совпадать у разных сервисов.</p>' +
      (!view.serviceDNS ? '<div class="card warn">DNS шлюза выключен. Имена из DNS недоступны. Постоянные адреса и распознавание nDPI работают независимо.</div>' : '') +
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

  function learningControls(view, current, saved) {
    const labels = view.dpiServices || [];
    const choices = labels.map(name =>
      `<option value="${esc(name)}"${current?.learnDpi === name ? ' selected' : ''}>${esc(name)}</option>`).join('');
    return `<div class="field"><label for="service-learn">Автоматическое дополнение по метке nDPI</label>
      <select id="service-learn"><option value="">Выключено</option>${choices}</select>
      <span class="help">Выберите метку этого приложения. Требуется активное правило. Обычно нужны два разных соединения с ответом. Для новых соединений того же устройства учитываются IPv4, транспорт и порт. Свежая метка действует до 45 секунд. История хранится отдельно до 7 дней.</span>
      <label><input id="service-correct" type="checkbox" ${current?.correctFallback ? 'checked' : ''} ${current?.learnDpi ? '' : 'disabled'}> Исправлять выход «Всё остальное» по первой метке nDPI</label>
      <span class="help">Одна проверенная метка с ответом включает правило для новых соединений к этому адресу и порту. При смене выхода шлюз сбросит привязку только распознанного потока из «Всё остальное». TCP может прерваться. Общий IP может затронуть другие приложения.</span>
      <label><input id="service-ml" type="checkbox" ${current?.routeML ? 'checked' : ''} ${current?.learnDpi ? '' : 'disabled'}> Направлять неизвестные потоки по прогнозу ML</label>
      <span class="help">После трёх верных проверок по nDPI нужны три разных соединения с высоким сходством за 45 секунд. Оценка применяется перед «Всё остальное» для новых подключений к тому же IPv4 и порту. На общем IP возможна ошибка. При включённом исправлении выхода можно также переключить распознанный активный UDP-поток. TCP по прогнозу не сбрасывается.</span>
      ${view.behaviorReady ? '' : '<div class="note warn">Для маршрутизации по ML включите «Обучение по поведению потоков» в «Потоках».</div>'}
      ${view.dpiRouting ? '' : '<div class="note warn">Для работы включите сбор снимков, события соединений и nDPI в «Потоках», а также «Сохранять маршрут соединений» в разделе «Интернет».</div>'}</div>
      ${saved ? `<details id="service-observations"><summary>Автоматически найденные домены и IPv4</summary>
        <p class="sub">Домен виден при однозначном ответе DNS этому устройству. Сохранённое наблюдение требует свежего подтверждения nDPI. Кнопки добавляют запись в ручной список. После сохранения она будет действовать во всех связанных правилах. Общий IP может затронуть другие сервисы.</p>
        <div class="row"><button id="service-reload" type="button">Обновить</button>
        <button id="service-forget" class="bad" type="button">Очистить наблюдения</button></div>
        <div id="service-history"></div></details>` : ''}`;
  }

  function bindObservations(id) {
    const details = $('service-observations');
    if (!details) return;
    const history = $('service-history'), forget = $('service-forget');
    const inputs = {domains:$('service-domains'), addresses:$('service-addresses')};
    let request = 0;
    async function reload() {
      const current = ++request;
      history.textContent = 'Загрузка…';
      try {
        const {rows,saveFailed,mlRows=[]} = await get('routes/service-learning?service='+encodeURIComponent(id));
        if (request !== current) return;
        history.innerHTML = (saveFailed ? '<p class="note warn">Ошибка записи на диск. Новые наблюдения пока только в памяти.</p>' : '') +
          mlRows.map(r => `<div class="card"><b>ML · ${esc(r.app)} · ${r.count}/3</b>
            <div>${esc(r.client)} → ${esc(r.ip)} · ${esc(r.protocol)}:${esc(r.port)}</div>
            <div class="sub">${r.until ? 'Порог достигнут · до '+displayDate(r.until*1000) : 'Ожидание других соединений'}</div></div>`).join('') +
          (rows.map((r,i) => {
            const status = r.until ? 'Свежая метка до '+displayDate(r.until*1000) : r.confirmed ? 'Подтверждено · история' : 'Одно наблюдение · история';
            return `<div class="card"><b>${esc(r.domain || 'Без подтверждённого имени')}</b>
              <div>${esc(r.ip)} · ${esc(r.protocol)}:${esc(r.port)}</div>
              <div class="sub">nDPI · ${esc(r.app)} · клиент ${esc(r.client)} · ${esc(displayDate(r.last*1000))}</div>
              <div class="row"><span class="grow">${esc(status)}</span>
              ${r.domain ? `<button type="button" data-promote="domains" data-index="${i}">+ Точное имя</button>` : ''}
              <button type="button" data-promote="addresses" data-index="${i}">+ Постоянный IPv4</button></div></div>`;
          }).join('') || '<p class="sub">Нет наблюдений nDPI за последние 7 дней</p>');
        history.querySelectorAll('[data-promote]').forEach(button => button.onclick = () => {
          const field = button.dataset.promote, r = rows[button.dataset.index], input = inputs[field];
          input.value = promoteObservation(input.value, field === 'domains' ? r.domain : r.ip, field);
          button.disabled = true;
          button.textContent = 'Добавлено в черновик';
        });
      } catch (e) { if (request === current) history.textContent = e.message; }
    }
    details.ontoggle = () => { if (details.open) reload(); };
    $('service-reload').onclick = reload;
    forget.onclick = async () => {
      if (!window.confirm('Удалить историю nDPI этого приложения сейчас? Ручные записи сохранятся. Если обучение включено, сбор продолжится.')) return;
      forget.disabled = true;
      if (await post('routes/service-forget',{service:id})) await reload();
      forget.disabled = false;
    };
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
      ${learningControls(view,current,Object.hasOwn(view.configuration.services || {},id))}
      <div class="sec">Постоянные записи · вручную и из справочника</div>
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
    $('service-learn').onchange = () => {
      for (const control of [$('service-correct'), $('service-ml')]) {
        control.disabled = !$('service-learn').value;
        if (control.disabled) control.checked = false;
      }
    };
    bindObservations(id);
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
      if ($('service-learn').value) s.learnDpi = $('service-learn').value;
      if (s.learnDpi && $('service-correct').checked) s.correctFallback = true;
      if (s.learnDpi && $('service-ml').checked) s.routeML = true;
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
  return { pRouteServices, trafficOptions };
}
