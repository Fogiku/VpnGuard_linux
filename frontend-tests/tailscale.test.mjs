import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto, createHash } from 'node:crypto';
import { tailCard, makeToken } from '../web/tailscale.js';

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
