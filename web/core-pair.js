import { participate } from './core-participant.js';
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
    <p>Откройте панель шлюза на обоих устройствах. Запросы HTTPS и, по выбору, UDP через WebRTC идут к Cloudflare. Сервис увидит адрес выхода. Камера и микрофон не нужны.</p>
    <div id="pair-invite" hidden><button class="p" id="pair-accept">Присоединиться</button>
    <progress id="pair-progress" hidden max="10" style="width:100%"></progress></div>
    <div id="pair-select" hidden><label class="field">Устройство LAN<select id="pair-lan"></select></label>
    <label class="field">WireGuard · тот же профиль<select id="pair-wg"></select></label>
    <label class="row"><input id="pair-udp" type="checkbox" checked> Проверить также UDP · Cloudflare STUN, порт 3478</label>
    <button class="p" id="pair-create">Начать проверку</button></div>
    <p id="pair-guide" hidden>На втором устройстве откройте панель шлюза, войдите, нажмите «Открыть приглашение» и «Присоединиться». Передавать ссылку не требуется. Оставьте обе страницы открытыми.</p>
    <details id="pair-backup" hidden><summary>Подключиться без входа по QR-коду или ссылке</summary>
    <div id="pair-links" class="row" style="align-items:flex-start;flex-wrap:wrap"></div></details>
    <p id="pair-state" role="status">Получаем список клиентов…</p>
    <button id="pair-close">Закрыть</button>`);
  const status = $('pair-state'), create = $('pair-create'), lan = $('pair-lan'), wg = $('pair-wg');
  const controller = new AbortController();
  const {signal} = controller;
  let id, timer, inviteTimer, selecting = true;
  $('pair-close').onclick = closeModal;
  const cancel = () => {
    window.removeEventListener('pagehide',cancel);
    clearTimeout(timer);
    clearTimeout(inviteTimer);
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
      run(session,cancel);
      return;
    }
    const label = v => v ? 'подключён' : 'ожидание';
    status.textContent = 'LAN · ' + label(ready.lan) + '. WG · ' + label(ready.wg) +
      '. На подключение есть 3 минуты. Замер начнётся автоматически.';
    timer = setTimeout(() => poll().catch(failed), 600);
  }
  function offer(invitation) {
    if (!invitation?.ticket || !selecting || signal.aborted) return false;
    selecting = false;
    clearTimeout(inviteTimer);
    $('pair-select').hidden = true;
    $('pair-invite').hidden = false;
    const accept = $('pair-accept'), progress = $('pair-progress');
    status.textContent = 'На этом устройстве ожидается проверка ' + invitation.role +
      (invitation.udp ? ' · HTTPS и UDP.' : ' · HTTPS.') + ' Отчёт появится в первой панели.';
    accept.onclick = () => {
      accept.disabled = true;
      progress.hidden = false;
      participate(invitation.ticket,signal,(text,round) => {
        status.textContent = text;
        progress.value = round;
      }).catch(failed);
    };
    return true;
  }
  async function watch() {
    if (signal.aborted || !selecting) return;
    if (!offer(await pairRequest('mine',{},signal)) && selecting && !signal.aborted)
      inviteTimer = setTimeout(() => watch().catch(failed),2000);
  }
  async function prepare() {
    const state = await get('state?page=clients',signal);
    if (signal.aborted) return;
    if (state.pairInvitation && offer(await pairRequest('mine',{},signal))) return;
    if (signal.aborted) return;
    inviteTimer = setTimeout(() => watch().catch(failed),2000);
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
    const me = clients.wg.find(c => c.ip === state.clientIP);
    const local = clients.lan.find(c => c.ip === state.clientIP || c.profile === me?.profile);
    if (local) lan.value = local.ip;
    lan.onchange = () => {
      const profile = clients.lan.find(c => c.ip === lan.value).profile;
      wg.innerHTML = clients.wg.filter(c => c.profile === profile).map(option).join('');
      if (me?.profile === profile) wg.value = me.ip;
    };
    lan.onchange();
    $('pair-select').hidden = false;
    status.textContent = 'Выберите два устройства. На телефоне включите туннель WireGuard к этому шлюзу.';
    create.onclick = async () => {
      selecting = false;
      clearTimeout(inviteTimer);
      const udp = $('pair-udp').checked;
      $('pair-udp').disabled = true;
      create.disabled = lan.disabled = wg.disabled = true;
      try {
        status.textContent = 'Подготавливаем проверку…';
        const session = await pairRequest('create',{lan:lan.value,wg:wg.value,udp},signal);
        if (signal.aborted) return;
        id = session.id;
        $('pair-select').hidden = true;
        $('pair-guide').hidden = $('pair-backup').hidden = false;
        const own = [lan.value,wg.value].indexOf(state.clientIP);
        if (own < 0) $('pair-guide').textContent = 'Войдите в панель на каждом выбранном устройстве и нажмите «Присоединиться». Оставьте эту страницу открытой.';
        $('pair-links').innerHTML = session.links.map(({url,qr},i) => {
          if (!url.startsWith(location.origin + '/core-join.html#')) throw new Error('Адрес шлюза отличается от адреса панели.');
          if (own === i) {
            participate(url.split('#')[1],signal,() => {}).catch(failed);
            return '';
          }
          return `<div style="flex:1;min-width:190px"><b>${i ? 'WG' : 'LAN'} · ${esc(i ? wg.value : lan.value)}</b>
            <p><img width="180" height="180" alt="QR-код" src="${esc(qr)}"></p>
            <a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Открыть на этом устройстве</a>
            <input aria-label="Ссылка ${i ? 'WG' : 'LAN'}" readonly value="${esc(url)}" style="width:100%"></div>`;
        }).join('');
        for (const field of $('pair-links').querySelectorAll('input')) field.onclick = () => field.select();
        await poll();
      } catch (error) {
        if (signal.aborted) return;
        if (!id) {
          selecting = true;
          if (offer(await pairRequest('mine',{},signal).catch(() => null))) return;
        }
        failed(error);
      }
    };
  }
  prepare().catch(failed);
  return cancel;
}
