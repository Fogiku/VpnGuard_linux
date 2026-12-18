import { $, esc } from './common.js';

export function pairOptions(routes) {
  const members = routes.clients.filter(c => !c.off && c.ip && c.profile);
  const wg = members.filter(c => !c.ingress);
  const lan = members.filter(c => c.ingress && wg.some(w => w.profile === c.profile));
  return {lan, wg};
}

export async function pairRequest(action, options, signal) {
  const response = await fetch('/api/diag/core-pair', {
    method:'POST', cache:'no-store', redirect:'error', signal,
    headers:{'Content-Type':'application/json','X-VG':'1'},
    body:JSON.stringify({action,...options})
  });
  const reply = await response.json();
  if (!response.ok || !reply.ok) throw new Error(reply.error || 'Сеанс недоступен.');
  return reply.result;
}

export function openPair({modal,closeModal,get,run}) {
  modal(`<div class="sec">Сравнение маршрутов LAN и WireGuard</div>
    <p>Оба устройства должны открывать панель по её текущему адресу. Для проверки используются два адреса Cloudflare по HTTPS. Внешний сервис увидит адрес выхода. Доступ к управлению по ссылкам не предоставляется.</p>
    <div id="pair-select" hidden><label class="field">Устройство LAN<select id="pair-lan"></select></label>
    <label class="field">WireGuard · тот же профиль<select id="pair-wg"></select></label>
    <button class="p" id="pair-create">Создать ссылки и QR-коды</button></div>
    <div id="pair-links" class="row" style="align-items:flex-start;flex-wrap:wrap"></div>
    <p id="pair-state" role="status">Получаем список клиентов…</p>
    <button id="pair-close">Закрыть</button>`);
  const status = $('pair-state'), create = $('pair-create'), lan = $('pair-lan'), wg = $('pair-wg');
  const controller = new AbortController();
  const {signal} = controller;
  let id, timer;
  $('pair-close').onclick = closeModal;
  const cancel = () => {
    window.removeEventListener('pagehide',cancel);
    clearTimeout(timer);
    controller.abort();
    if (id) pairRequest('cancel',{id},AbortSignal.timeout(4000)).catch(() => {});
    id = null;
  };
  window.addEventListener('pagehide',cancel);
  const failed = error => {
    if (!signal.aborted) status.textContent = error.message + ' Закройте окно и повторите проверку.';
    cancel();
  };
  async function poll() {
    const ready = await pairRequest('status',{id},signal);
    if (signal.aborted) return;
    if (ready.lan && ready.wg) {
      const session = id;
      id = null;
      run(session);
      return;
    }
    const label = v => v ? 'подключён' : 'ожидание';
    status.textContent = 'LAN · ' + label(ready.lan) + '. WG · ' + label(ready.wg) +
      '. Ссылки действуют 3 минуты. Откройте каждую на указанном устройстве и оставьте страницы открытыми. Замер начнётся автоматически.';
    timer = setTimeout(() => poll().catch(failed), 600);
  }
  async function prepare() {
    const state = await get('state?page=clients',signal);
    if (signal.aborted) return;
    const clients = pairOptions(state.routes);
    if (!clients.lan.length) {
      status.textContent = 'Нет пары с общим профилем. Проверьте подключения и профили в разделе «Клиенты и сети».';
      return;
    }
    const option = c => {
      const profile = state.routes.profiles.find(p => p.id === c.profile)?.name || '—';
      return '<option value="' + esc(c.ip) + '">' + esc([c.name,c.ip,profile].filter(Boolean).join(' · ')) + '</option>';
    };
    lan.innerHTML = clients.lan.map(option).join('');
    if (clients.lan.some(c => c.ip === state.clientIP)) lan.value = state.clientIP;
    lan.onchange = () => {
      const profile = clients.lan.find(c => c.ip === lan.value).profile;
      wg.innerHTML = clients.wg.filter(c => c.profile === profile).map(option).join('');
    };
    lan.onchange();
    $('pair-select').hidden = false;
    status.textContent = 'Выберите два устройства. На телефоне включите туннель WireGuard к этому шлюзу.';
    create.onclick = async () => {
      create.disabled = lan.disabled = wg.disabled = true;
      try {
        const session = await pairRequest('create',{lan:lan.value,wg:wg.value},signal);
        if (signal.aborted) return;
        id = session.id;
        $('pair-select').hidden = true;
        $('pair-links').innerHTML = session.links.map(({url,qr},i) => {
          if (!url.startsWith(location.origin + '/core-join.html#')) throw new Error('Адрес шлюза отличается от адреса панели.');
          return `<div style="flex:1;min-width:190px"><b>${i ? 'WG' : 'LAN'} · ${esc(i ? wg.value : lan.value)}</b>
            <p><img width="180" height="180" alt="QR-код" src="${esc(qr)}"></p>
            <a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Открыть на этом устройстве</a>
            <input aria-label="Ссылка ${i ? 'WG' : 'LAN'}" readonly value="${esc(url)}" style="width:100%"></div>`;
        }).join('');
        for (const field of $('pair-links').querySelectorAll('input')) field.onclick = () => field.select();
        await poll();
      } catch (error) { failed(error); }
    };
  }
  prepare().catch(failed);
  return cancel;
}
