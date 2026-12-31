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
  if (info.sealed) file.sealed={protocol:'VG1',url:'http://'+info.sealed+'/v1/diagnostics/report',serverKey:info.serverKey};
  if (info.ssh) file.ssh={endpoint:info.ssh,user:'diagnostics',command:'report',hostKey:info.hostKey};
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

function bindReportRoute(routes, selected, via, bind, submit) {
  via.replaceChildren(...routes.map(r=>new Option(r.label,r.id)));
  via.value=selected;
  if(via.selectedIndex<0){
    const missing=new Option('Интерфейс недоступен · выберите другой',selected,false,true);
    missing.disabled=true;
    via.add(missing);
  }
  via.onchange=()=>{
    const ips=routes.find(r=>r.id===via.value)?.ips || [];
    const current=bind.value;
    bind.replaceChildren(...ips.map(ip=>new Option(ip,ip)));
    if(ips.includes(current))bind.value=current;
    submit.disabled=!ips.length;
    bind.closest('label').hidden=ips.length<2 && via.value!=='' && via.value!=='direct';
  };
  via.onchange();
}

function directCard(api,esc) {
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
  return probe+`<div class="card"><div class="sec">Прямой доступ к отчёту без Tailscale</div>
    ${api.enabled ? '<p>Сначала выключите доступ по X-Token ниже.</p>' : `<div class="row">
      <button class="p" data-tail="https">HTTPS · 38473</button>
      <button data-tail="sealed">Внешний HTTP · 38473</button>
      <button data-tail="ssh">SSH · 38474</button>
      <button data-tail="http">HTTP · только на шлюзе</button></div>`}
    <p>Панель и системный SSH остаются закрыты для этого сеанса. Правила маршрутизатора и межсетевого экрана не меняются.</p></div>`;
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
    const id=generation, local=mode==='http', ssh=mode==='ssh', sealed=mode==='sealed', port=ssh?38474:38473;
    const routed=ssh || mode==='https';
    const title=sealed?'Внешний HTTP':mode.toUpperCase();
    const ips=local?[]:await post('support/direct',{operation:'addresses'},true);
    if (!ips || !visible() || id!==generation) return;
    if (!local && !ips.length) return toast('На шлюзе нет активного интерфейса с частным IPv4.',true);
    modal(`<div class="sec">${title} · чтение отчёта</div>
      ${local?`<p>Без шифрования, только на самом шлюзе по адресу 127.0.0.1:38473. Не перенаправляйте этот порт в интернет.</p>`:`
      <p>Доступ откроется на выбранном интерфейсе. Если TCP ${port} уже проброшен, подключение станет возможным из интернета. Ограничьте источники на маршрутизаторе.</p>
      ${routed?' <label>Приём и ответ <select id="direct-via"></select></label><p>Для проброса выберите интерфейс с адресом шлюза, на который направлен порт. Потеря интерфейса завершит сеанс.</p>':''}
      <label>Адрес шлюза, на который направлен порт <select id="direct-bind">${ips.map(ip=>'<option>'+esc(ip)+'</option>').join('')}</select></label>
      <label>Внешний IPv4 маршрутизатора без порта<input type="text" id="direct-ip" autocomplete="off"></label>
      ${sealed?`<p>Без TLS. Запрос заверяется кодом HMAC, отчёт шифруется AES-GCM. Адрес и время запроса видны в сети. Нужен клиент VpnGuard для HTTP, на главной странице без ключа откроется проверка соединения. Для отчёта требуется ключ.</p>
        <label>Открытый ключ X25519 оператора<input type="text" id="direct-key" placeholder="Base64, 44 символа" maxlength="44" autocomplete="off"></label>
        <p>Получите публичный ключ у оператора. Не вводите токен, закрытый ключ или ключ Tailscale.</p>`:ssh?`<p>Только команда report. Системный SSH не используется. Закрытый ключ остаётся у оператора.</p>
        <label>Открытый ключ оператора <input type="text" id="direct-key" placeholder="ssh-ed25519 …" maxlength="1024" autocomplete="off"></label>`:
        '<p>Шлюз создаст временный сертификат на внешний IP. Оператор должен проверить его перед отправкой токена.</p>'}`}
      <label>Срок доступа <select id="direct-ttl"><option value="1">1 час</option><option value="6">6 часов</option><option value="24">24 часа</option></select></label>
      <p>После окончания срока или перезапуска доступ закроется.</p>
      <div class="row"><button id="direct-start" class="p">Открыть ${title} и скачать данные</button><button id="direct-cancel">Отмена</button></div>`);
    if(routed){
      const routes=reportRoutes(ips,ui.data.externalAPI?.probeInterfaces);
      bindReportRoute(routes,probeVia,$('direct-via'),$('direct-bind'),$('direct-start'));
    }
    $('direct-cancel').onclick=closeModal;
    $('direct-start').onclick=async ev=>{
      const options={operation:'open',mode,confirm:'read-report',hours:$('direct-ttl').value};
      if (!local){
        options.bind=$('direct-bind').value;
        if(!options.bind)return toast('Выберите доступный адрес шлюза',true);
        if(routed && $('direct-via').value)options.replyVia=$('direct-via').value;
        options.external=$('direct-ip').value.trim();
        if (!options.external) return toast('Укажите внешний IPv4',true);
      }
      if (sealed){
        options.operator=$('direct-key').value.trim();
        if (!/^[A-Za-z0-9+/]{43}=$/.test(options.operator)) return toast('Нужен открытый ключ X25519 в Base64',true);
      }
      if (ssh){
        options.operator=$('direct-key').value.trim();
        if (!options.operator.startsWith('ssh-ed25519 ') || options.operator.includes('PRIVATE KEY')) return toast('Нужен открытый ключ ssh-ed25519',true);
      }
      await startSession(ev.currentTarget,options);
    };
  }
  let creating=false, probePort='38473', probeVia='';
  async function startSession(btn,options) {
    if(creating)return;
    const id=generation;
    creating=true;
    btn.disabled=true;
    try {
      const {token,digest}=['ssh','sealed'].includes(options.mode)?{}:await makeToken(globalThis.crypto);
      if(id!==generation || !visible() || !btn.isConnected)return;
      const info=await post(options.mode?'support/direct':'tailscale',{...options,digest},true);
      if(!info)return;
      if(id!==generation || !visible())return toast('Сеанс открыт. Чтобы получить новые реквизиты, завершите его и откройте заново.',true);
      if(options.mode==='https' || options.mode==='ssh')probeVia=options.replyVia || '';
      const bundle=connectionFile(info,token);
      const web=bundle.https || bundle.http;
      const save=()=>download(web?'vpnguard-access-SECRET.json':info.sealed?'vpnguard-http.json':'vpnguard-ssh.json',JSON.stringify(bundle,null,2));
      modal(`<div class="sec">Доступ до ${esc(new Date(info.expiresAt).toLocaleString('ru-RU'))}</div>
        ${web?`<p>Файл содержит токен. Передайте его оператору по защищённому каналу. Не прикладывайте к чату.</p>
        <p>${esc(web.url)}</p>
        <details><summary>Посмотреть реквизиты</summary>
          <label>Токен оператора<input readonly id="tail-token" type="password"></label>
          <button id="tail-reveal">Показать токен</button>
          ${info.certificate?'<button id="tail-cert">Скачать сертификат TLS</button>':''}
        </details>`:''}
        ${checkLink(info.checkURL,esc)}
        ${info.sealed?'<p>Внешний HTTP · зашифрованный отчёт</p><p>'+esc(bundle.sealed.url)+'</p><p>Передайте оператору vpnguard-http.json. В файле адрес, срок и открытый ключ шлюза. Закрытых ключей и токенов в нём нет.</p>':''}
        ${info.ssh?'<p>SSH · '+esc(info.ssh)+' · пользователь diagnostics · команда report</p><p>Публичный ключ сервера для сверки</p><pre>'+esc(info.hostKey)+'</pre>':''}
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
    } catch {toast('Не удалось подготовить файл. Проверьте состояние сеанса и разрешение на скачивание.',true);}
    finally {creating=false;btn.disabled=false;}
  }
  async function act(op,btn) {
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
        if(info)toast(`Страница проверки открыта на TCP ${info.checkPort} на 15 минут`);
      } finally {creating=false;btn.disabled=false;}
      return;
    }
    if(['http','https','ssh','sealed'].includes(op))return direct(op);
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
        via.value=probeVia;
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
