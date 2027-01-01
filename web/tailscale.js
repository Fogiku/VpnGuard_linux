import {ownerPreferences,savePreferences,forgetPreferences,deviceKey} from './owner-device.js';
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
  const bytes = new TextEncoder().encode(token);
  const digest = source.subtle
    ? hex(new Uint8Array(await source.subtle.digest('SHA-256', bytes)))
    : hex((await import('./vendor/sha256.js')).sha256(bytes));
  return {token,digest};
}

export function connectionFile(info, token) {
  const file={format:'vpnguard-support-v1',network:info.network || 'tailscale',expiresAt:info.expiresAt};
  for (const scheme of ['https','http']) {
    if (!info[scheme]) continue;
    file[scheme]={method:'GET',url:scheme+'://'+info[scheme]+'/v1/diagnostics/report',authorization:'Bearer '+token};
    if (scheme==='https') file.https.certificatePEM=info.certificate;
  }
  if (info.sealed) {
    const path='/v1/diagnostics/report';
    const target=info.localTarget?{path,port:38473}:{url:'http://'+info.sealed+path};
    file.sealed={protocol:'VG1',...target,serverKey:info.serverKey};
  }
  if (info.localTarget && !info.sealed) file.localTarget=true;
  if (info.ssh && info.login) file.ssh={endpoint:info.ssh,user:info.login,hostKey:info.hostKey,mode:'openssh'};
  else if (info.ssh) file.ssh={endpoint:info.ssh,user:'diagnostics',command:'report',hostKey:info.hostKey};
  if (info.network==='direct' && (file.ssh || file.sealed) && info.diagnosticCommands?.length) {
    file.commands=info.diagnosticCommands;
  }
  return file;
}

function checkLink(url,esc){
  if (!/^http:\/\/\d{1,3}(?:\.\d{1,3}){3}:38473\/$/.test(url||'')) return '';
  return `<p>Откройте ссылку через мобильную сеть с выключенным Wi-Fi. Если видите «Шлюз доступен», запрос дошёл до шлюза.</p>
    <p><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a></p>`;
}

// The address list is authoritative for protected listeners. The public
// check may also list devices without an eligible private IPv4.
export function reportRoutes(ips, devices) {
  const routes = [
    {id:'',label:'Авто · маршруты Linux',ips},
    {id:'direct',label:'Напрямую · основная таблица',ips}
  ];
  for(const dev of devices || []){
    const owned=dev.ipv4.filter(ip=>ips.includes(ip));
    if(owned.length && dev.name!=='tailscale0'){
      routes.push({id:dev.id,label:dev.name+' · '+owned.join(', '),ips:owned});
    }
  }
  return routes;
}

export function panelRoute(routes, selected, host) {
  if(selected!=null)return selected;
  const owners=routes.filter(r=>r.id && r.id!=='direct' && r.ips.includes(host));
  return owners.length===1 ? owners[0].id : '';
}

export function reportAddress(ips, current, host) {
  if(ips.includes(current))return current;
  if(ips.includes(host))return host;
  return ips.length===1?ips[0]:'';
}

function bindReportRoute(routes, selected, via, bind, submit, host=globalThis.location?.hostname) {
  via.replaceChildren(...routes.map(r=>new Option(r.label,r.id)));
  via.value=panelRoute(routes,selected,host);
  if(via.selectedIndex<0){
    const missing=new Option('Интерфейс недоступен · выберите другой',selected,false,true);
    missing.disabled=true;
    via.add(missing);
  }
  via.onchange=()=>{
    const ips=routes.find(r=>r.id===via.value)?.ips || [];
    const address=reportAddress(ips,bind.value,host);
    bind.replaceChildren(...ips.map(ip=>new Option(ip,ip)));
    if(!address){
      const empty=new Option('Выберите адрес шлюза','');
      empty.disabled=true;
      bind.prepend(empty);
    }
    bind.value=address;
    bind.onchange=()=>{submit.disabled=!bind.value;};
    bind.onchange();
    bind.closest('label').hidden=ips.length<2 && via.value!=='' && via.value!=='direct';
  };
  via.onchange();
}

function directCard(api,esc) {
  const saved=ownerPreferences();
  const ready=api.ownerRemembered && saved?.device;
  const forget=api.ownerRemembered || saved?'<button data-tail="owner-forget">Забыть настройки и отозвать разрешение</button>':'';
  if (api.running && api.directMode==='combined')return `<div class="card"><div class="sec">Единый доступ включён</div>
    <p>HTTPS и HTTP · 38473 · Терминал и SFTP · 38474${api.sshUpgrade?' · SSH через HTTP · 38473':''}</p>
    <div class="row"><button class="danger" data-tail="combined-stop">Выключить доступ</button>${forget}</div></div>`;
  if (api.running && api.checkURL) return `<div class="card"><div class="sec">Проверка соединения</div>${checkLink(api.checkURL,esc)}</div>`;
  if (!api.tailWeb || api.running) return '';
  const probe = api.enabled ? '' : `<div class="card" id="probe-card"><div class="sec">Проверка порта</div>
    <div class="row"><label>Порт TCP <input type="number" id="probe-port" inputmode="numeric" min="1024" max="65535" value="38473" required></label>
      <label>Приём и ответ <select id="probe-via">
        <option value="">Авто · маршруты Linux</option>
        <option value="direct">Напрямую · все интерфейсы</option>
        ${(api.probeInterfaces||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.ipv4.join(', '))}</option>`).join('')}
      </select></label>
      <button class="p" data-tail="probe">Открыть на 15 минут</button></div>
    <p>Для проброса выберите интерфейс с адресом шлюза, на который направлен порт. Тогда и запросы, и ответы пойдут только через него.</p>
    <p>С любого IPv4 доступна только страница «Шлюз доступен» по HTTP. Отчёты и управление останутся закрыты.</p></div>`;
  return `<div class="card"><div class="sec">Единый доступ</div>
    ${api.enabled ? '<p>Сначала выключите доступ по X-Token ниже.</p>' : `<p>Отчёты, проверка сети и терминал Linux. Один файл и отдельный токен.</p>
      ${ready?`<p>${esc(saved.login)} · ${esc(saved.bind)} · ${esc(String(saved.minutes))} мин. При включении откроется терминал Linux.</p>`:''}
      <div class="row" id="owner-controls">
        ${ready?'<button class="p" data-tail="owner-resume">Включить доступ</button><button data-tail="combined">Настроить</button>':'<button class="p" data-tail="combined">Включить доступ</button>'}
        ${forget}</div><p class="err" id="owner-feedback" role="alert" hidden></p>
      <details><summary>Отдельные способы подключения</summary><div class="row">
      <button data-tail="https">HTTPS · 38473</button>
      <button data-tail="sealed">Внешний HTTP · 38473</button>
      <button data-tail="ssh">SSH · диагностика · 38474</button>
      <button data-tail="openssh">OpenSSH · терминал Linux · 38474</button>
      <button data-tail="http">HTTP · только на шлюзе</button></div></details>`}</div>`+probe;
}

function download(name, body, type='application/json') {
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([body],{type}));
  a.download=name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),3000);
}

function reportCard() {
  return `<div class="card"><div class="sec">Диагностика для чата</div>
    <p>Скачайте снимок состояния и приложите его к сообщению. VPN и другие приложения не нужны. В файле нет токенов, ключей и полных журналов. Скачивание не открывает сетевой доступ.</p>
    <button class="p" data-tail="export">Скачать отчёт для чата</button></div>`;
}

export function tailCard(api, status, esc) {
  if (api.tailBlocked) return '<div class="card">Tailscale · управление запрещено в параметрах службы.</div>';
  const {state, step, busy, problem, url, ip} = status || {};
  const button = (action,title) => `<button data-tail="${action}">${title}</button>`;
  const links = [];
  if (!busy) {
    if (state === 'missing' || state === 'service') links.push(button('install',state==='missing'?'Установить Tailscale':'Запустить службу'));
    if (state === 'NeedsLogin' || state === 'Stopped') links.push(button('login',state==='Stopped'?'Подключить':'Войти в Tailscale'));
    if (state === 'Running' && api.tailWeb && !api.running && !api.enabled) {
      links.push('<button class="p" data-tail="quick">Открыть доступ на 1 час и скачать данные</button>');
    }
    if (state === 'Running' && !api.tailscale && !api.running) links.push(button('enable','Включить модуль'));
    if (state === 'Running' && api.tailscale && !api.running && api.tailWeb) links.push(button('open','Открыть диагностику на час'));
    if (api.tailscale && !api.directMode) links.push(button('disable','Выключить модуль'));
    if (!api.running && (state === 'Running' || state === 'NeedsMachineAuth')) links.push(button('disconnect','Отключить шлюз от Tailscale'));
    links.push(button('status','Проверить состояние'));
  }
  const login = /^https:\/\/login\.tailscale\.com\/a\/[A-Za-z0-9_-]{4,128}$/.test(url || '') ?
    `<p><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Подтвердить вход на сайте Tailscale ↗</a></p>` : '';
  return directCard(api,esc)+reportCard()+`<div class="card" id="tail-card"><div class="sec">Tailscale · ${api.running && api.tailWeb && !api.directMode ? 'доступ открыт' : api.tailscale ? 'модуль включён' : 'модуль выключен'}</div>
    <p role="status">${esc(step || labels[state] || 'Проверка…')}${ip ? ' · '+esc(ip) : ''}</p>
    ${problem ? '<p class="err">'+esc(problem)+'</p>' : ''}${login}
    ${state==='Running' && api.tailWeb && !api.running ? api.enabled
      ? '<p>Для быстрого доступа сначала выключите прежнюю диагностику по X-Token ниже.</p>'
      : '<p>Быстрый доступ даёт оператору в вашей сети Tailscale право читать отчёт по HTTPS на порту 38473. Файл доступа содержит секрет. Не прикладывайте его к чату.</p>' : ''}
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

    modal(`<div class="sec">Диагностика на один час</div>
      <p>Только чтение отчёта. Сертификат и ключ сервера действуют для одного сеанса.</p>
      <p>Токен создаст браузер. На шлюз отправится только его SHA-256.</p>
      <label>Порт HTTPS<input type="number" id="tail-https" value="38473"></label>
      <label>Открытый ключ SSH оператора, необязательно<input id="tail-key" placeholder="ssh-ed25519 …" autocomplete="off"></label>
      <label>Порт SSH при наличии ключа<input type="number" id="tail-ssh" value="38474"></label>
      <div class="row"><button id="tail-create" class="p">Открыть на час</button><button id="tail-cancel">Отмена</button></div>`);
    $('tail-cancel').onclick=closeModal;
    $('tail-create').onclick=async ev=>{
      const btn=ev.currentTarget, operator=$('tail-key').value.trim(), https=$('tail-https').value, ssh=$('tail-ssh').value;
      if(operator && (!operator.startsWith('ssh-ed25519 ') || operator.includes('PRIVATE KEY')))return toast('Допускается только открытый ключ Ed25519',true);
      await startSession(btn,{operation:'open',https,ssh,operator});
    };
  }
  async function direct(mode) {
    const id=generation, local=mode==='http', combined=mode==='combined', full=combined || mode==='openssh', ssh=mode==='ssh', sealed=mode==='sealed', port=(ssh || full)?38474:38473;
    const saved=combined?ownerPreferences():null;
    const hint=saved?.external ?? externalIP ?? ui.data.externalAPI?.externalIPv4 ?? '';
    const title=combined?'Единый доступ':full?'OpenSSH':sealed?'Внешний HTTP':mode.toUpperCase();
    const ips=local?[]:await post('support/direct',{operation:'addresses'},true);
    if (!ips || !visible() || id!==generation) return;
    if (!local && !ips.length) return toast('На шлюзе нет активного интерфейса с частным IPv4.',true);
    modal(`<div class="sec">${title} · ${full?"вход в Linux":ssh || sealed ? "диагностика" : "чтение отчёта"}</div>
      <div style="display:grid;grid-template-columns:minmax(0,1fr);gap:10px">
      ${local?`<p>Без шифрования, только на самом шлюзе по адресу 127.0.0.1:38473. Не перенаправляйте этот порт в интернет.</p>`:`
      ${combined?'<details id="direct-network"><summary>Сеть · <span id="direct-summary"></span></summary>':''}
      <label>Приём и ответ <select style="max-width:100%" id="direct-via"></select></label>
      <label>Адрес шлюза <select id="direct-bind"></select></label>
      <p>Выберите интерфейс, на который проброшен TCP ${combined?'38473 (38474 для прямого SSH)':port}. При потере интерфейса сеанс завершится. Ограничьте источники на маршрутизаторе.</p>
      <details><summary>Адрес для файла подключения · <span id="direct-address-label"></span></summary>
        <label>Внешний IPv4 без порта (необязательно)<input type="text" id="direct-ip" autocomplete="off" placeholder="Оператор укажет отдельно"></label>
        <p>Можно оставить пустым. Этот адрес не влияет на маршрут ответа.${externalIP==null && hint?' Подставлен IPv4 из настроек WireGuard Server. Проверьте, что это тот же роутер.':''}</p>
      </details>
      ${combined?'</details>':''}
      ${full?`<label>Пользователь Linux<input id="direct-login" maxlength="32" autocomplete="off" placeholder="Имя существующей учётной записи"></label>
        ${combined?`<div id="owner-fields">
          <label>Пароль Linux<input type="password" id="owner-password" autocomplete="off" maxlength="1024" autocapitalize="none" spellcheck="false"></label>
          ${location.protocol==='http:' && !['127.0.0.1','localhost','[::1]'].includes(location.hostname)?'<p>Панель открыта по HTTP. Для входа через интернет используйте HTTPS или VPN.</p>':''}
        </div>
        <label><input type="checkbox" id="owner-remember" checked> Запомнить настройки и разрешить включение в этом браузере до окончания входа в панель</label>
        <details><summary>Другой способ подтверждения</summary>
        <label>Разрешение<select id="owner-method"><option value="once">Пароль Linux</option>
          <option value="permit">Ранее выданное разрешение владельца</option></select></label>
        <p id="owner-existing" hidden>Используется файл разрешения из домашнего каталога пользователя.</p></details>`:`<p>Полноценный терминал, запуск команд и SFTP в пределах прав пользователя. Разрешённые ключи определяет системный OpenSSH. Вход root и пароли отключены. Ограничьте источники на маршрутизаторе.</p>
        <label><input id="direct-consent" type="checkbox" autocomplete="off"> Разрешаю вход в Linux через TCP 38474 на один час</label>`}`:sealed?`<p>Без TLS. Запрос заверяется кодом HMAC, отчёт шифруется AES-GCM. Адрес, имя команды и время видны в сети. Нужен клиент VpnGuard для HTTP, на главной странице без ключа откроется проверка соединения. Для отчёта требуется ключ.</p>
        <label>Открытый ключ X25519 оператора<input type="text" id="direct-key" placeholder="Base64, 44 символа" maxlength="44" autocomplete="off"></label>
        <p>Получите публичный ключ у оператора. Не вводите токен, закрытый ключ или ключ Tailscale.</p>`:ssh?`<p>По умолчанию доступны отчёт и разделы диагностики. Команда commands покажет разрешённые запросы. Системный SSH и командная оболочка закрыты.</p>
        <label>Открытый ключ оператора <input type="text" id="direct-key" placeholder="ssh-ed25519 …" maxlength="1024" autocomplete="off"></label>`:
        '<p>Шлюз создаст временный сертификат для адреса из файла. Оператор проверяет сертификат до отправки токена.</p>'}`}
      ${ssh || sealed?`<div>
        <label><input id="direct-checks" type="checkbox" autocomplete="off"> Разрешить запуск диагностических тестов на 1 час</label>
        <p>Оператор сможет проверить DNS и доступные выходы, проверить наблюдатель, процессы и службы Core, получить счётчики ошибок и запустить штатную диагностику. Тесты создают сетевой трафик. Изменение настроек и перезапуск служб недоступны.</p>
      </div>`:''}
      ${combined?`<label><input id="owner-ssh-upgrade" type="checkbox" autocomplete="off" ${saved?.sshUpgrade?'checked':''}> SSH через HTTP на порту 38473</label>
      <p>Вход по временному ключу через клиент VpnGuard. Требуется поддержка HTTP Upgrade. Терминал шифрует OpenSSH.</p>`:''}
      ${combined?'<label>Срок доступа в минутах · 1–1440 <input id="direct-ttl" type="number" inputmode="numeric" min="1" max="1440" step="1" value="60" required></label>':`<label>Срок доступа <select id="direct-ttl" ${full?'disabled':''}><option value="1">1 час</option><option value="6">6 часов</option><option value="24">24 часа</option></select></label>`}
      ${combined?'<p>Оператор получит доступ к отчётам и терминалу с правами этого пользователя, включая sudo. Порты закроются по таймеру или при выключении.</p><p id="owner-error" class="err" role="alert" hidden></p>':'<p>После окончания срока или перезапуска доступ закроется.</p>'}
      </div>
      <div class="row"><button id="direct-start" class="p">${combined?'Открыть доступ и скачать файл':'Открыть '+title+' и скачать данные'}</button><button id="direct-cancel">Отмена</button></div>`);
    if(!local){
      const ip=$('direct-ip');
      ip.value=hint;
      ip.oninput=()=>{$('direct-address-label').textContent=ip.value.trim() || 'оператор укажет отдельно';};
      ip.oninput();
      const routes=reportRoutes(ips,ui.data.externalAPI?.probeInterfaces);
      const via=$('direct-via'),bind=$('direct-bind'),panel=ui.data.externalAPI?.panelIPv4;
      const host=ips.includes(location.hostname)?location.hostname:ips.includes(panel)?panel:ips.length===1?ips[0]:'';
      bindReportRoute(routes,saved?.replyVia ?? (combined?undefined:probeVia),via,bind,$('direct-start'),saved?.bind||host);
      if(saved && !ips.includes(saved.bind)){
        via.value='';
        via.onchange();
        $('direct-network').open=true;
      }
      if(combined){
        const update=()=>{
          const device=routes.find(r=>r.id===via.value);
          $('direct-summary').textContent=bind.value?(device?.id?.includes(':')?device.label:bind.value):'Выберите адрес шлюза';
          if(!bind.value)$('direct-network').open=true;
        };
        via.addEventListener('change',update);
        bind.addEventListener('change',update);
        update();
      }
    }
    if(ssh || sealed){
      const checks=$('direct-checks'), ttl=$('direct-ttl');
      checks.checked=false;
      checks.onchange=()=>{
        if(checks.checked)ttl.value='1';
        ttl.disabled=checks.checked;
        $('direct-start').textContent=checks.checked?'Разрешить тесты и скачать данные':'Открыть '+title+' и скачать данные';
      };
    }
    if(combined){
      if(saved){
        $('direct-login').value=saved.login;
        $('direct-ttl').value=saved.minutes;
      }
      $('owner-method').onchange=()=>{
        const once=$('owner-method').value==='once';
        $('owner-password').value='';
        $('owner-fields').hidden=!once;
        $('owner-existing').hidden=once;
        $('owner-remember').closest('label').hidden=!once;
      };
    }
    $('direct-cancel').onclick=closeModal;
    $('direct-start').onclick=async ev=>{
      if(combined)$('owner-error').hidden=true;
      const options={operation:'open',mode,confirm:'read-report',hours:$('direct-ttl').value};
      if(full){
        if(!combined && !$('direct-consent').checked)return toast('Подтвердите вход в Linux',true);
        options.login=$('direct-login').value.trim();
        if(!/^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$/.test(options.login) || options.login==='root')return toast('Укажите пользователя Linux кроме root',true);
        options.hours='1';
        options.confirm='linux-login';
        if(combined){
          const raw=$('direct-ttl').value;
          if(!/^[0-9]{1,4}$/.test(raw) || +raw<1 || +raw>1440)return toast('Укажите целое число минут от 1 до 1440',true);
          delete options.hours;
          options.minutes=raw;
          options.sshUpgrade=$('owner-ssh-upgrade').checked;
          options.confirm='combined-login';
        }
      }
      if((ssh || sealed) && $('direct-checks').checked){
        options.confirm='run-diagnostics';
        options.hours='1';
      }
      if (!local){
        options.bind=$('direct-bind').value;
        if(!options.bind)return toast('Выберите доступный адрес шлюза',true);
        if($('direct-via').value)options.replyVia=$('direct-via').value;
        options.external=$('direct-ip').value.trim();
      }
      if (sealed){
        options.operator=$('direct-key').value.trim();
        if (!/^[A-Za-z0-9+/]{43}=$/.test(options.operator)) return toast('Нужен открытый ключ X25519 в Base64',true);
      }
      if (ssh){
        options.operator=$('direct-key').value.trim();
        if (!options.operator.startsWith('ssh-ed25519 ') || options.operator.includes('PRIVATE KEY')) return toast('Нужен открытый ключ ssh-ed25519',true);
      }
      if(combined && $('owner-method').value==='once'){
        if(!$('owner-password').value)return toast('Введите пароль пользователя Linux',true);
        options.confirm='owner-once';
      }
      await startSession(ev.currentTarget,options);
    };
  }
  let creating=false, probePort='38473', probeVia, externalIP;
  async function startSession(btn,options) {
    if(creating)return;
    const id=generation;
    creating=true;
    btn.disabled=true;
    const issue=message=>{
      const el=$('owner-error')||$('owner-feedback');
      if(el){el.textContent=message;el.hidden=false;el.scrollIntoView({block:'nearest'});}
      else toast(message,true);
    };
    try {
      const keys=options.mode==='combined'?(await import('./combined.js')).combinedKeys(globalThis.crypto):null;
      if(keys)Object.assign(options,keys.request);
      const {token,digest}=keys?{digest:keys.request.digest}:['ssh','sealed','openssh'].includes(options.mode)?{}:await makeToken(globalThis.crypto);
      if(id!==generation || !visible() || !btn.isConnected)return;
      let info;
      let warning='';
      if(keys && ['owner-once','owner-resume'].includes(options.confirm)){
        const resume=options.confirm==='owner-resume',field=resume?null:$('owner-password');
        const saved=ownerPreferences();
        const remember=resume || $('owner-remember').checked;
        let device,deviceID;
        if(resume){
          try{device=await deviceKey('get',saved?.device);}catch{}
          if(!device)return issue('Ключ браузера недоступен. Нажмите «Настроить» для нового подтверждения.');
        }else if(remember){
          deviceID=hex(crypto.getRandomValues(new Uint8Array(16)));
          device=crypto.getRandomValues(new Uint8Array(32));
        }
        const original=btn.textContent;
        btn.textContent='Проверка входа…';
        try{
          const {ownerEnvelope}=await import('./owner.js');
          const session=await post('support/owner',{operation:'challenge'},true,undefined,issue);
          if(!session || id!==generation || !visible() || (!resume && !field?.isConnected))return;
          const envelope=ownerEnvelope(session.challenge,options,field?.value,device);
          if(field)field.value='';
          info=await post('support/owner',envelope,true,undefined,issue);
          if(info && !resume){
            try{
              await deviceKey('clear');
              if(remember){
                await deviceKey('put',deviceID,device);
                savePreferences(options,deviceID);
              }else forgetPreferences();
            }catch{warning='Сеанс открыт. Настройки не удалось сохранить в браузере.';}
          }
        }finally{
          device?.fill(0);
          if(field)field.value='';
          btn.textContent=original;
        }
      }else{
        info=await post(options.mode?'support/direct':'tailscale',{...options,digest},true);
      }
      if(!info)return;
      if(id!==generation || !visible())return toast('Сеанс открыт. Чтобы получить новые реквизиты, завершите его и откройте заново.',true);
      if(options.bind){
        probeVia=options.replyVia || '';
        externalIP=options.external;
      }
      if(keys){
        const file=JSON.stringify(keys.connection(info),null,2);
        const save=()=>download('vpnguard-session.json',file);
        modal(`<div class="sec">Единый доступ до ${esc(new Date(info.expiresAt).toLocaleString('ru-RU'))}</div>
          ${warning?`<p class="err">${esc(warning)}</p>`:''}
          <p>HTTPS и HTTP · 38473. OpenSSH · 38474 · ${esc(info.login)}. Закрытие окна не отключает доступ.</p>
          ${info.sshUpgrade?'<p>SSH через HTTP · 38473. В клиенте оператора выберите <code>ssh-http</code>.</p>':''}
          <p>Передайте оператору файл и отдельно секретный токен по защищённому каналу. С обоими реквизитами можно управлять системой. После закрытия окна токен восстановить нельзя.</p>
          ${info.localTarget?'<p>Для подключения извне также сообщите адрес маршрутизатора.</p>':''}
          <label>Токен сеанса<input id="session-token" type="password" autocomplete="off" readonly></label>
          <div class="row"><button id="session-copy" class="p">Копировать токен</button><button id="session-show">Показать</button>
          <button id="session-save">Скачать файл ещё раз</button><button id="session-done">Закрыть окно</button></div>`);
        const field=$('session-token');
        field.value=keys.token;
        $('session-show').onclick=()=>{field.type=field.type==='text'?'password':'text';$('session-show').textContent=field.type==='text'?'Скрыть':'Показать';};
        $('session-copy').onclick=async()=>{
          try{await navigator.clipboard.writeText(keys.token);toast('Токен скопирован');}
          catch{field.type='text';$('session-show').textContent='Скрыть';field.select();toast(document.execCommand('copy')?'Токен скопирован':'Скопируйте выделенный токен');}
        };
        $('session-save').onclick=save;
        $('session-done').onclick=()=>{field.value='';closeModal();};
        save();
        return;
      }
      const bundle=connectionFile(info,token);
      const web=bundle.https || bundle.http;
      const save=()=>download(web?'vpnguard-access-SECRET.json':info.sealed?'vpnguard-http.json':'vpnguard-ssh.json',JSON.stringify(bundle,null,2));
      modal(`<div class="sec">Доступ до ${esc(new Date(info.expiresAt).toLocaleString('ru-RU'))}</div>
        ${info.localTarget?'<p>Сообщите оператору внешний IPv4 отдельно.'+(info.https?' Для проверки TLS используйте адрес из файла, для подключения снаружи — параметр curl --connect-to.':info.ssh?' В файле указан локальный адрес SSH.':'')+'</p>':''}
        ${web?`<p>Файл содержит токен. Передайте его оператору по защищённому каналу. Не прикладывайте к чату.</p>
        <p>${esc(web.url)}</p>
        <details><summary>Посмотреть реквизиты</summary>
          <label>Токен оператора<input readonly id="tail-token" type="password"></label>
          <button id="tail-reveal">Показать токен</button>
          ${info.certificate?'<button id="tail-cert">Скачать сертификат TLS</button>':''}
        </details>`:''}
        ${checkLink(info.checkURL,esc)}
        ${info.sealed?'<p>Внешний HTTP · зашифрованный отчёт</p><p>'+esc(bundle.sealed.url || 'TCP 38473 · внешний адрес указывается отдельно')+'</p><p>Передайте оператору vpnguard-http.json. В файле срок и открытый ключ шлюза. Закрытых ключей и токенов в нём нет.</p>':''}
        ${info.ssh?'<p>SSH · '+esc(info.ssh)+' · пользователь '+esc(info.login || 'diagnostics')+'</p><p>Публичный ключ сервера для сверки</p><pre>'+esc(info.hostKey)+'</pre>':''}
        ${bundle.commands?`<p>Доступные команды · ${esc(bundle.commands.join(', '))}</p>`:''}
        <button id="tail-access" class="p">Скачать данные подключения</button>
        <p>Закрытие окна не завершает сеанс. Для отзыва нажмите «${options.mode?'Закрыть прямой доступ':'Отключить HTTPS и SSH'}».</p>
        <button id="tail-done">Закрыть окно</button>`);
      $('tail-done').onclick=closeModal;
      if(web){
        $('tail-token').value=token;
        $('tail-reveal').onclick=()=>{
          const el=$('tail-token');
          el.type=el.type==='text'?'password':'text';
          $('tail-reveal').textContent=el.type==='text'?'Скрыть токен':'Показать токен';
        };
      }
      if(info.certificate)$('tail-cert').onclick=()=>download('vpnguard-server.crt',info.certificate,'application/x-pem-file');
      $('tail-access').onclick=save;
      if(options.operation==='quick'||options.mode)save();
    } catch {issue('Не удалось подготовить файл. Проверьте состояние сеанса и разрешение на скачивание.');}
    finally {creating=false;btn.disabled=false;}
  }
  async function act(op,btn) {
    if(op==='owner-resume'){
      const saved=ownerPreferences();
      if(!saved?.device)return direct('combined');
      const {login,minutes,bind,replyVia,external,sshUpgrade}=saved;
      return startSession(btn,{operation:'open',mode:'combined',confirm:'owner-resume',login,minutes,bind,replyVia,external,sshUpgrade});
    }
    if(op==='owner-forget'){
      if(!await ask('Удалить настройки и разрешение на повторное включение? Открытый единый сеанс закроется.','Забыть'))return;
      if(await post('support/owner',{operation:'forget'},true)){
        try{forgetPreferences();await deviceKey('clear');}catch{}
        probeVia=undefined;externalIP=undefined;
        render();
      }
      return;
    }
    if(op==='combined-stop'){
      btn.disabled=true;
      try{await post('do',{module:'remote',action:'disable'},true);}
      finally{btn.disabled=false;}
      return;
    }
    if(op==='probe'){
      if(creating || !visible() || !btn.isConnected)return;
      const port=$('probe-port').value, via=$('probe-via');
      if(via.selectedIndex<0 || via.selectedOptions[0]?.disabled)return toast('Выбранный интерфейс недоступен. Выберите другой.',true);
      const options={operation:'open',mode:'probe',confirm:'check-only',port};
      if(via.value)options.replyVia=via.value;
      if(!/^[0-9]{4,5}$/.test(port) || +port<1024 || +port>65535)return toast('Укажите TCP-порт от 1024 до 65535',true);
      creating=true;
      btn.disabled=true;
      try {
        const info=await post('support/direct',options,true);
        if(info){
          probeVia=options.replyVia || '';
          toast(`Страница проверки открыта на TCP ${info.checkPort} на 15 минут`);
        }
      } finally {creating=false;btn.disabled=false;}
      return;
    }
    if(['http','https','ssh','openssh','sealed','combined'].includes(op))return direct(op);
    if(op==='quick')return startSession(btn,{operation:'quick'});
    if(op==='export'){
      btn.disabled=true;
      try {
        const report=await post('support/export',{},true);
        if(report)download('vpnguard-report.json',JSON.stringify(report,null,2));
      } finally {btn.disabled=false;}
      return;
    }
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
    card(api){return ui.data?.sim&&!api.tailBlocked?reportCard()+'<div class="card">Tailscale · установка доступна на шлюзе Linux.</div>':tailCard(api,status,esc);},
    bind(){
      const input=$('probe-port');
      if(input){
        const via=$('probe-via');
        via.value=probeVia ?? '';
        if(via.selectedIndex<0){
          const missing=new Option('Интерфейс недоступен',probeVia,false,true);
          missing.disabled=true;
          via.add(missing);
        }
        via.onchange=()=>{probeVia=via.value;};
        input.value=probePort;
        input.oninput=()=>{probePort=input.value;};
      }
      $('page').querySelectorAll('[data-tail]').forEach(btn=>{btn.onclick=()=>act(btn.dataset.tail,btn);});
      if(!status)check();
    }
  };
}
