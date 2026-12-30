const labels = {
  missing:'Пакет не установлен', service:'Служба недоступна', NeedsLogin:'Нужен вход',
  NeedsMachineAuth:'Подтвердите устройство в консоли Tailscale', Stopped:'Отключено',
  Starting:'Подключение…', Running:'Подключено', noIP:'Нет IPv4 Tailscale'
};
const prompts = {
  install:['Установить Tailscale','Добавить официальный подписанный источник APT, установить Tailscale и запустить tailscaled с автозапуском? Вход в сеть выполняется отдельно.'],
  login:['Подключить','Подключить шлюз к сети Tailscale? Проверьте правила доступа в своей сети. Для нового узла приём DNS и маршрутов отключён.'],
  disconnect:['Отключить','Отключить весь шлюз от Tailscale? Все его соединения через эту сеть прервутся, включая доступ к панели, если он идёт через Tailscale.'],
  enable:['Включить модуль','Разрешить защищённую диагностику через Tailscale? Прежний доступ по X-Token будет отключён. Сеанс открывается отдельно.'],
  disable:['Выключить модуль','Закрыть диагностику и выключить модуль? Системная служба Tailscale продолжит работу.']
};
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2,'0')).join('');

export async function makeToken(source) {
  const token = hex(source.getRandomValues(new Uint8Array(32)));
  const digest = hex(new Uint8Array(await source.subtle.digest('SHA-256',new TextEncoder().encode(token))));
  return {token,digest};
}

export function tailCard(api, status, esc) {
  if (api.tailBlocked) return '<div class="card">Tailscale · управление запрещено в параметрах службы.</div>';
  const {state, step, busy, problem, url, ip} = status || {};
  const button = (action,title) => `<button data-tail="${action}">${title}</button>`;
  const links = [];
  if (!busy) {
    if (state === 'missing' || state === 'service') links.push(button('install',state==='missing'?'Установить Tailscale':'Запустить службу'));
    if (state === 'NeedsLogin' || state === 'Stopped') links.push(button('login',state==='Stopped'?'Подключить':'Войти в Tailscale'));
    if (state === 'Running' && !api.tailscale && !api.running) links.push(button('enable','Включить модуль'));
    if (state === 'Running' && api.tailscale && !api.running && api.tailWeb) links.push(button('open','Открыть диагностику на час'));
    if (api.tailscale) links.push(button('disable','Выключить модуль'));
    if (!api.running && (state === 'Running' || state === 'NeedsMachineAuth')) links.push(button('disconnect','Отключить шлюз от Tailscale'));
    links.push(button('status','Проверить состояние'));
  }
  const login = /^https:\/\/login\.tailscale\.com\/a\/[A-Za-z0-9_-]{4,128}$/.test(url || '') ?
    `<p><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Подтвердить вход на сайте Tailscale ↗</a></p>` : '';
  return `<div class="card" id="tail-card"><div class="sec">Tailscale · ${api.tailscale ? 'модуль включён' : 'модуль выключен'}</div>
    <p role="status">${esc(step || labels[state] || 'Проверка…')}${ip ? ' · '+esc(ip) : ''}</p>
    ${problem ? '<p class="err">'+esc(problem)+'</p>' : ''}${login}
    <div class="row">${links.join('')}</div>
    <p>Установка и вход не открывают диагностику. Ограничьте доступ правилами Tailscale. Проброс на роутере не требуется.</p>
    <p>${api.tailWeb?'HTTPS 38473/TCP · SSH 38474/TCP по желанию. Порты выбираются при открытии сеанса.':'Используется каталог ключей из параметров службы. Откройте сеанс в блоке диагностики.'}</p></div>`;
}

export function tailPanel({$,esc,ui,modal,closeModal,ask,post,toast,render}) {
  let status, timer, pending=false, generation=0;
  const visible = () => ui.page==='remote-api' && !ui.data?.sim && !ui.data?.externalAPI?.tailBlocked;
  async function check() {
    if (!visible() || pending) return;
    clearTimeout(timer);
    const id=generation;
    pending=true;
    try {
      const r=await fetch('/api/tailscale',{method:'POST',cache:'no-store',headers:{'X-VG':'1','Content-Type':'application/json'},body:'{"operation":"status"}',signal:AbortSignal.timeout(10000)});
      const j=await r.json();
      if(id!==generation || !visible())return;
      status=j.result || {problem:j.error || 'Войдите в панель'};
    } catch { if(id===generation)status={problem:'Не удалось получить состояние Tailscale'}; }
    finally {
      if(id===generation){
        pending=false;
        if(visible()){
          render();
          if(status?.busy || ['Starting','NeedsMachineAuth'].includes(status?.state)) timer=setTimeout(check,status.busy?1800:5000);
        }
      }
    }
  }
  function open() {
    const local=!!globalThis.crypto?.subtle;
    modal(`<div class="sec">Диагностика на один час</div>
      <p>Только чтение отчёта. Сертификат и ключ сервера действуют для одного сеанса.</p>
      ${local?'<p>Браузер создаст токен и покажет его один раз.</p>':'<p>Панель открыта по HTTP. <a href="/tailscale-key.html" download>Скачайте генератор токена</a>, откройте файл локально и вставьте только SHA-256.</p><label>SHA-256 токена<input id="tail-digest" autocomplete="off"></label>'}
      <label>Порт HTTPS<input type="number" id="tail-https" value="38473"></label>
      <label>Открытый ключ SSH оператора, необязательно<input id="tail-key" placeholder="ssh-ed25519 …" autocomplete="off"></label>
      <label>Порт SSH при наличии ключа<input type="number" id="tail-ssh" value="38474"></label>
      <div class="row"><button id="tail-create" class="p">Открыть на час</button><button id="tail-cancel">Отмена</button></div>`);
    $('tail-cancel').onclick=closeModal;
    $('tail-create').onclick=async ev=>{
      const btn=ev.currentTarget, operator=$('tail-key').value.trim(), https=$('tail-https').value, ssh=$('tail-ssh').value;
      if(operator && (!operator.startsWith('ssh-ed25519 ') || operator.includes('PRIVATE KEY')))return toast('Допускается только открытый ключ Ed25519',true);
      btn.disabled=true;
      try {
        const {token,digest}=local?await makeToken(globalThis.crypto):{digest:$('tail-digest').value.trim()};
        if(!/^[a-f0-9]{64}$/.test(digest))return toast('Нужен SHA-256 из генератора',true);
        const info=await post('tailscale',{operation:'open',https,ssh,operator,digest},true);
        if (!info)return;
        if (!btn.isConnected || !visible())return toast('Сеанс открыт. Если данные доступа потеряны, закройте его и откройте заново.',true);
        modal(`<div class="sec">Доступ открыт на час</div>
          <p>Сохраните данные у оператора. Не отправляйте токен в чат.</p>
          <p>https://${esc(info.https)}/v1/diagnostics/report</p>
          ${token?'<label>Токен оператора<input readonly id="tail-token" type="password" value="'+token+'"></label><button id="tail-reveal">Показать токен</button>':''}
          <button id="tail-cert">Скачать сертификат TLS</button>
          ${info.ssh?'<p>SSH · '+esc(info.ssh)+' · пользователь diagnostics · команда report</p><pre>'+esc(info.hostKey)+'</pre>':''}
          <button id="tail-done">Закрыть окно</button>`);
        $('tail-done').onclick=closeModal;
        if(token)$('tail-reveal').onclick=()=>{const el=$('tail-token');el.type=el.type==='text'?'password':'text';$('tail-reveal').textContent=el.type==='text'?'Скрыть токен':'Показать токен';};
        $('tail-cert').onclick=()=>{
          const a=document.createElement('a');
          a.href=URL.createObjectURL(new Blob([info.certificate],{type:'application/x-pem-file'}));
          a.download='vpnguard-server.crt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);
        };
      } finally { btn.disabled=false; }
    };
  }
  async function act(op) {
    if(op==='status')return check();
    if(op==='open')return open();
    const [yes,text]=prompts[op];
    if(!await ask(text,yes) || !visible())return;
    if(op==='enable'||op==='disable'){
      await post('modules/lifecycle',{id:'tailscale',enabled:op==='enable'});return;
    }
    const result=await post('tailscale',{operation:op},true);
    if(result!==null){status={busy:true,step:'Проверка…'}; render();await check();}
  }
  return {
    reset(){clearTimeout(timer);generation++;pending=false;status=undefined;},
    card(api){return ui.data?.sim?'<div class="card">Tailscale · установка доступна на шлюзе Linux.</div>':tailCard(api,status,esc);},
    bind(){
      $('page').querySelectorAll('[data-tail]').forEach(btn=>{btn.onclick=()=>act(btn.dataset.tail);});
      if(!status)check();
    }
  };
}
