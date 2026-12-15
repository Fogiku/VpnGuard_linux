import test from 'node:test';
import assert from 'node:assert/strict';
import { esc, rate } from '../web/common.js';
import { routeGroups, earlierRouteMatches, removeRouteProfile, setTraffic, serviceUsage, serviceDifferences, promoteObservation } from '../web/routing-model.js';
import { createRequests } from '../web/requests.js';

test('moving an explicit profile keeps inheritance and other devices', () => {
  const draft = {profiles: [{id:'a'}, {id:'b'}], clients: {wg:'b'}, lan: {desktop:{profile:'b'}, child:{profile:''}}};
  removeRouteProfile(draft,'b');
  assert.equal(draft.clients.wg, 'a');
  assert.equal(draft.lan.desktop.profile, 'a');
  assert.equal(draft.lan.child.profile, '');
  removeRouteProfile(draft,'a');
  assert.equal(draft.profiles.length,1);
});
test('global policy produces exactly one inherited group', () => {
  const view = {configuration:{global:{}}, profiles:[{id:'p'}], clients:[{profile:'global'}]};
  const groups = routeGroups(view);
  assert.equal(groups[1].inherited,true);
  assert.equal(view.profiles.length,1);
  assert.equal(routeGroups({...view, profiles:groups}).length,2);
});
test('service copy is independent of the catalog', () => {
  const template = {name:'phone',domains:['a.test']};
  const view = {serviceTemplates:{phone:template},catalogVersion:'1'};
  const draft = {}, rule = {title:'voice'};
  setTraffic(view,draft,rule,'service:phone','');
  draft.services.phone.domains.push('b.test');
  setTraffic(view,draft,rule,'service:phone','');
  assert.deepEqual(template.domains,['a.test']);
  assert.deepEqual(serviceDifferences(draft.services.phone,template),['− b.test']);
  assert.equal(serviceUsage({profiles:[],overrides:{client:[rule]}}).get('phone').length,1);
});
test('overlap accounts for ports, protocol, invalid CIDR and disabled rules', () => {
  const list=['192.0.2.0/24 tcp:440-445','192.0.2.5 udp:443','192.0.2.5 tcp:443','192.0.2.5/-1'].map(match=>({r:{match}}));
  const result=earlierRouteMatches(list,{},{});
  assert.equal(result[1],null);
  assert.notEqual(result[2],null);
  assert.equal(result[3],null);
  list[0].r.disabled=true;
  assert.equal(earlierRouteMatches(list,{},{} )[2],null);
});
test('escape hostile labels and preserve zero rate', () => {
  assert.equal(esc('<"&>'), '&lt;&quot;&amp;&gt;');
  assert.match(rate(0),/^0 /);
});
test('unauthorized panel read invokes login without accepting a body', async t => {
  let logins = 0;
  t.mock.method(globalThis,'fetch',async()=>new Response('',{status:401}));
  const { get }=createRequests({login:()=>logins++});
  await assert.rejects(get('state'),/пароль/);
  assert.equal(logins,1);
});

test('learned DNS names promote as exact names and do not duplicate static records', () => {
  assert.equal(promoteObservation('example.org', 'CDN.A.TEST','domains'), 'example.org\nfull:cdn.a.test');
  assert.equal(promoteObservation('full:cdn.a.test', 'cdn.a.test','domains'), 'full:cdn.a.test');
  assert.equal(promoteObservation('192.0.2.1, 192.0.2.2', '192.0.2.2','addresses'), '192.0.2.1\n192.0.2.2');
});
