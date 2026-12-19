import test from 'node:test';
import assert from 'node:assert/strict';
import { participate } from '../web/core-participant.js';

for (const udp of [false,true]) test('only fixed targets after start, WebRTC requested: ' + udp, async t => {
  const requests = [], stun = [], closed = [];
  let polls = 0, progress;
  globalThis.window = globalThis;
  globalThis.top = globalThis;
  globalThis.RTCPeerConnection = class {
    constructor(config) { stun.push(config); }
    createDataChannel() {}
    async createOffer() {return {};}
    async setLocalDescription() {}
    close() {closed.push(true);}
  };
  t.after(() => {
    delete globalThis.window;
    delete globalThis.top;
    delete globalThis.RTCPeerConnection;
  });
  t.mock.method(globalThis,'setTimeout',(fn,ms) => {if (ms !== 5000) fn();});
  t.mock.method(globalThis,'fetch',async (url,options) => {
    if (url === '/core-join') {
      assert.equal(options.headers['X-VG-Participant'],'ticket');
      assert.equal(options.headers['X-VG-WebRTC'],'1');
      return {ok:true,json:async () => ({state:++polls === 1 ? 'waiting' : 'start', udp})};
    }
    requests.push({url,options,polls});
    return {};
  });
  await participate('ticket',new AbortController().signal,(_,step) => {progress=step;});
  assert.equal(progress,10);
  assert.equal(stun.length,udp ? 2 : 0);
  assert.equal(closed.length,stun.length);
  for (const config of stun) assert.deepEqual(config,{iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]});
  assert.equal(requests.length,20);
  for (const {url,options,polls} of requests) {
    assert.equal(polls,2);
    assert.match(url,/^https:\/\/(1\.1\.1\.1|1\.0\.0\.1)\/cdn-cgi\/trace\?vg=\d$/);
    assert.equal(options.credentials,'omit');
    assert.equal(options.referrerPolicy,'no-referrer');
    assert.equal(options.mode,'no-cors');
    assert.equal(options.redirect,'follow');
    assert.equal(options.headers,undefined);
  }
});

import { openPair } from '../web/core-pair.js';

test('second panel joins the existing session in place without creating one',async t => {
  const elements = new Map(), calls = [];
  const node = id => {
    if (!elements.has(id)) elements.set(id,{hidden:true});
    return elements.get(id);
  };
  globalThis.document = {getElementById:node};
  globalThis.window = new EventTarget();
  window.top = window;
  t.mock.method(globalThis,'fetch',async (url,options) => {
    if (url === '/api/diag/core-pair') {
      calls.push(JSON.parse(options.body).action);
      return {ok:true,json:async () => ({ok:true,result:{ticket:'mine-only',role:'WG',udp:false}})};
    }
    assert.equal(url,'/core-join');
    calls.push(options.headers['X-VG-Participant']);
    return {ok:true,json:async () => ({state:'waiting'})};
  });
  const cancel = openPair({modal:()=>{},get:async () => ({pairInvitation:'WG'}),
    closeModal:()=>{},run:()=>assert.fail('participant cannot start a capture')});
  t.after(() => { cancel(); delete globalThis.window; delete globalThis.document; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(node('pair-invite').hidden,false);
  assert.equal(node('pair-select').hidden,true);
  assert.deepEqual(calls,['mine']);
  node('pair-accept').onclick();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls,['mine','mine-only']);
  assert.match(node('pair-state').textContent,/подключено/);
});
