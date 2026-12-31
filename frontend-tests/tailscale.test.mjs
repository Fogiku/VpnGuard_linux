import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto, createHash } from 'node:crypto';
import { tailCard, makeToken, tailPanel, reportRoutes, reportAddress, panelRoute, connectionFile } from '../web/tailscale.js';

test('Tailscale actions reflect installation, authentication and service lockout', () => {
  const view=(state,api={},other={})=>tailCard(api,{state,...other},String);
  assert.match(view('missing'), /Установить Tailscale/);
  assert.doesNotMatch(view('missing',{tailBlocked:true}), /data-tail/);
  assert.match(view('NeedsLogin'), /Войти в Tailscale/);
  assert.match(view('Running'), /Включить модуль/);
  assert.match(view('Running',{tailscale:true,tailWeb:true}), /data-tail="open"/);
  assert.doesNotMatch(view('Running',{tailscale:true,running:true}), /data-tail="open"|data-tail="disconnect"/);
  assert.doesNotMatch(view('busy',{}, {busy:true,url:'https://login.tailscale.com.evil.invalid/a/abcde'}), /href=|data-tail="(install|login|quick)"/);
  assert.match(view('busy',{}, {busy:true,url:'https://login.tailscale.com/a/abcde'}), /noopener noreferrer/);
});
test('operator secret is distinct from the digest accepted by the gateway',async()=>{
  const {token,digest}=await makeToken(webcrypto);
  assert.match(token,/^[a-f0-9]{64}$/);
  assert.equal(digest,createHash('sha256').update(token).digest('hex'));
  assert.notEqual((await makeToken(webcrypto)).token,token);
});

test('LAN HTTP generates a fresh token with a local digest and no offline app',async()=>{
  const {token,digest}=await makeToken({getRandomValues:webcrypto.getRandomValues.bind(webcrypto)});
  assert.equal(digest,createHash('sha256').update(token).digest('hex'));
});

test('one click requires an available tailnet and cannot override fixed settings or another session',()=>{
  const view=(api,state='Running')=>tailCard(api,{state},String);
  assert.match(view({tailWeb:true}), /data-tail="quick"/);
  assert.match(view({tailWeb:true},'missing'), /data-tail="export"/);
  for(const api of [{tailWeb:false},{tailWeb:true,tailBlocked:true},{tailWeb:true,running:true},{tailWeb:true,enabled:true}]){
    assert.doesNotMatch(view(api), /data-tail="quick"/);
  }
  assert.doesNotMatch(view({tailWeb:true},'NeedsLogin'), /data-tail="quick"/);
});

test('connection file contains a single HTTPS permission and only public server credentials', async()=>{
  const {connectionFile}=await import('../web/tailscale.js');
  const data=connectionFile({https:'100.85.0.1:38473',certificate:'cert',expiresAt:'2026-01-01T10:00:00Z',privateKey:'secret'},'token');
  assert.equal(data.https.url,'https://100.85.0.1:38473/v1/diagnostics/report');
  assert.equal(data.https.authorization,'Bearer token');
  assert.equal(data.https.certificatePEM,'cert');
  assert.equal(data.expiresAt,'2026-01-01T10:00:00Z');
  assert.equal(data.ssh,undefined);
  assert(!JSON.stringify(data).includes('secret'));
});

test('direct access is independent of the tailnet, respects admin lock and other sessions',()=>{
  const card=api=>tailCard({tailWeb:true,...api},{state:'missing'},String);
  for(const mode of ['http','https','ssh','sealed','probe']){
    const action='data-tail="'+mode+'"';
    assert.ok(card({}).includes(action));
    for (const api of [{tailWeb:false},{tailBlocked:true},{running:true},{enabled:true}]) {
      assert.ok(!card(api).includes(action));
    }
  }
  assert.doesNotMatch(card({running:true,directMode:'ssh'}),/Tailscale · доступ открыт/);
});

test('direct SSH exports no bearer and loopback HTTP exports no certificate',async()=>{
  const {connectionFile}=await import('../web/tailscale.js');
  const data=connectionFile({network:'direct',ssh:'203.0.113.1:38474',hostKey:'ssh-ed25519 test'},'hidden');
  assert.equal(data.ssh.command,'report');
  assert.equal(data.ssh.user,'diagnostics');
  assert.doesNotMatch(JSON.stringify(data),/hidden|https|Bearer|privateKey/);
  const local=connectionFile({network:'loopback',http:'127.0.0.1:38473'},'local');
  assert.equal(local.http.url,'http://127.0.0.1:38473/v1/diagnostics/report');
  assert.equal(local.http.authorization,'Bearer local');
  assert.equal(local.http.certificatePEM,undefined);
});

test('external HTTP connection contains a gateway public key without authorization data',async()=>{
  const {connectionFile}=await import('../web/tailscale.js');
  const file=connectionFile({sealed:'203.0.113.8:38473',serverKey:'public',network:'direct',privateKey:'secret'},'token');
  assert.deepEqual(file.sealed,{protocol:'VG1',serverKey:'public',url:'http://203.0.113.8:38473/v1/diagnostics/report'});
  assert.doesNotMatch(JSON.stringify(file),/Bearer|token|secret|privateKey|authorization/i);
});

test('active public check displays only the expected root URL',()=>{
  const card=checkURL=>tailCard({tailWeb:true,running:true,directMode:'probe',checkURL},{state:'missing'},String);
  const html=card('http://203.0.113.8:38473/');
  assert.match(html,/href="http:\/\/203\.0\.113\.8:38473\/" target="_blank" rel="noopener noreferrer"/);
  assert.doesNotMatch(html,/data-tail="probe"|\/v1\/diagnostics\/report/);
  assert.doesNotMatch(card('javascript:alert(1)'),/href=/);
});

test('port check opens in one request without an address lookup or credentials',async()=>{
  const api={tailWeb:true};
  const calls=[], messages=[];
  const btn={dataset:{tail:'probe'},isConnected:true};
  const input={};
  const via={selectedIndex:0,selectedOptions:[{}]};
  const elements={'probe-port':input,'probe-via':via,page:{querySelectorAll:()=>[btn]}};
  const ui={page:'remote-api',data:{externalAPI:api}};
  const panel=tailPanel({$:id=>elements[id],ui,esc:String,toast:(...msg)=>messages.push(msg),
    post:async(path,body)=>{calls.push([path,body]);return {checkPort:Number(body.port)};}});
  const html=panel.card(api);
  assert.match(html,/id="probe-port"[^>]+value="38473"/);
  assert.doesNotMatch(html,/direct-ip|direct-bind|direct-start/);
  function bind(){
    // Suppress unrelated Tailscale polling while binding the test controls.
    ui.page='home';
    panel.bind();
    ui.page='remote-api';
  }
  bind();
  assert.equal(input.value,'38473');
  for(const port of ['','1023','65536','4e3','1.25']){
    input.value=port;
    await btn.onclick();
    assert.equal(messages.pop()[1],true);
  }
  input.value='41555';
  input.oninput();
  bind();
  assert.equal(input.value,'41555');
  await Promise.all([btn.onclick(),btn.onclick()]);
  assert.deepEqual(calls,[['support/direct',{operation:'open',mode:'probe',confirm:'check-only',port:'41555'}]]);
  assert.equal(btn.disabled,false);
  assert.match(messages.pop()[0],/41555/);
  for(const id of ['direct','3:eth0']){
    via.value=id;
    via.onchange();
    bind();
    assert.equal(via.value,id);
    await btn.onclick();
    assert.deepEqual(calls.at(-1),['support/direct',{operation:'open',mode:'probe',confirm:'check-only',port:'41555',replyVia:id}]);
  }
  via.selectedOptions[0].disabled=true;
  await btn.onclick();
  assert.equal(calls.length,3);
  assert.match(messages.pop()[0],/недоступен/);
});

test('interface selection shows only escaped device labels in the check form',async()=>{
  const {esc}=await import('../web/common.js');
  const html=tailCard({tailWeb:true,probeInterfaces:[{id:'4:en"1',name:'en<1',ipv4:['192.168.1.66','192.168.1.67']}]},{},esc);
  assert.match(html,/value="4:en&quot;1">en&lt;1 · 192.168.1.66, 192.168.1.67/);
  assert.doesNotMatch(html,/en<1/);
});

test('External HTTP, HTTPS and SSH offer only the eligible private addresses of each interface',()=>{
  const ips=['192.168.10.5','10.11.0.1','10.11.0.2'];
  const routes=reportRoutes(ips,[
    {id:'2:router',name:'router',ipv4:['192.168.10.5','203.0.113.1']},
    {id:'3:lan',name:'lan',ipv4:['10.11.0.1','10.11.0.2']},
    {id:'4:public',name:'public',ipv4:['203.0.113.2']},
    {id:'5:tailscale0',name:'tailscale0',ipv4:['10.11.0.2']}
  ]);
  assert.deepEqual(routes.map(r=>r.id),['','direct','2:router','3:lan']);
  assert.deepEqual(routes.map(r=>r.ips),[ips,ips,['192.168.10.5'],['10.11.0.1','10.11.0.2']]);
  assert.deepEqual(reportRoutes(ips,null),routes.slice(0,2));
});

test('reply selection prefers a prior choice or the panel, never the first tunnel address',()=>{
  const ips=['10.44.0.1','10.44.0.2','192.168.10.5'];
  const routes=reportRoutes(ips,[
    {id:'3:tunnel',name:'tunnel',ipv4:ips.slice(0,2)},
    {id:'4:lan',name:'lan',ipv4:ips.slice(2)}
  ]);
  assert.equal(panelRoute(routes,undefined,ips[2]),'4:lan');
  assert.equal(panelRoute(routes,undefined,'panel.local'),'');
  for(const via of ['','direct','3:tunnel','5:stale']){
    assert.equal(panelRoute(routes,via,ips[2]),via);
  }
  assert.equal(reportAddress(ips,'',ips[2]),ips[2]);
  assert.equal(reportAddress(ips,ips[1],ips[2]),ips[1]);
  assert.equal(reportAddress(ips,'','panel.local'),'');
  assert.equal(reportAddress(ips.slice(0,2),ips[2],ips[2]),'');
  assert.equal(reportAddress([ips[2]],ips[0],'panel.local'),ips[2]);
});

test('operator can supply a separate destination and keep the HTTPS identity',()=>{
  const info={network:'direct',localTarget:true};
  const sealed=connectionFile({...info,sealed:'192.168.10.5:38473',serverKey:'pub'});
  assert.deepEqual(sealed.sealed,{protocol:'VG1',serverKey:'pub',path:'/v1/diagnostics/report',port:38473});
  assert.doesNotMatch(JSON.stringify(sealed),/192[.]168|Bearer|authorization/);
  const https=connectionFile({...info,https:'192.168.10.5:38473',certificate:'test'},'secret');
  assert.equal(https.localTarget,true);
  assert.equal(https.https.certificatePEM,'test');
  assert.equal(https.https.url,'https://192.168.10.5:38473/v1/diagnostics/report');
});

test('direct operator files list only permissions returned for the selected session',()=>{
  const commands=['report','commands','checks','dns-check','refresh'];
  for(const mode of ['sealed','ssh']){
    const info={network:'direct',[mode]:'203.0.113.8:38474',diagnosticCommands:commands,serverKey:'pub',hostKey:'ssh-ed25519 host'};
    const file=connectionFile(info,'private');
    assert.deepEqual(file.commands,commands);
    assert.doesNotMatch(JSON.stringify(file),/private|authorization/);
    delete info.diagnosticCommands;
    assert.equal(connectionFile(info).commands,undefined);
  }
  assert.equal(connectionFile({network:'tailscale',ssh:'100.64.0.1:38474',diagnosticCommands:commands}).commands,undefined);
});
