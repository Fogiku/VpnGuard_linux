import test from 'node:test';
import assert from 'node:assert/strict';
import { reportSummary } from '../web/core-report.js';
import { createRequests } from '../web/requests.js';

test('Core summary distinguishes missing readings, changes and simulator', () => {
  const partial = { version: '1.9', capturedUtc: 'now', inventory: {
    sameBinary: false, service: null, pendingFiles: { routes: true }, activeTimers: { update: 1 }
  }};
  const note = reportSummary(partial);
  for (const expected of ['различаются', 'незавершённые', 'активные таймеры', 'null']) {
    assert.ok(note.includes(expected), expected);
  }
  assert.match(reportSummary({simulation: true, inventory: null}), /Имитация/);
});

test('Core snapshot uses the authenticated panel API without a route confirmation or refresh', async t => {
  const request = {schema: 'vpnguard.core-report.v1'};
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    assert.equal(path, '/api/diag/core-report');
    assert.equal(options.method, 'POST');
    assert.equal(options.headers['X-VG'], '1');
    assert.equal(options.headers['X-VG-Route-Confirm'], undefined);
    assert.deepEqual(JSON.parse(options.body), {});
    return {status: 200, json: async () => ({result: request})};
  });
  const { requestCoreReport } = createRequests({refresh: () => assert.fail('unexpected refresh')});
  assert.deepEqual(await requestCoreReport(), request);
});

test('Hardware notes distinguish observations from a missing reading', () => {
  const inventory = {cpu:{model:'Intel(R) N200'}, memory:{MemTotalKiB:8388608},
    timerDetails:[null, {roleHint:'unknown'}]};
  const text = reportSummary({inventory, routingIPv4:{overlappingMarks:1}});
  for (const part of ['Intel(R) N200', '8.0 ГиБ', 'таймеров неизвестно', 'пересечения меток']) {
    assert.ok(text.includes(part));
  }
  assert.doesNotMatch(reportSummary({inventory:{memory:{MemTotalKiB:null}}}), /ГиБ|пересечения/);
});

test('Core notes separate disabled reservations from remaining kernel records', () => {
  const report = {
    inventory: {cpu:{model:'Intel(R) N100'}, cpuSample:{cores:[{cpu:0,busyPct:5},{cpu:1,busyPct:65}]}},
    routingIPv4: {moduleEnabled:{awg:false}, markRules:[{negated:true}],
      resources:[{owner:'awg',matchingRules:0,dedicatedRoutes:0}]}
  };
  const notes = reportSummary(report);
  assert.match(notes, /N100/);
  assert.match(notes, /CPU 1 \(65%\)/);
  assert.match(notes, /инверсией/);
  assert.doesNotMatch(notes, /AmneziaWG/);
  report.routingIPv4.resources[0].dedicatedRoutes = 1;
  assert.match(reportSummary(report), /отключённого модуля AmneziaWG/);
});

test('Core separates control lookups from observed socket parameters', () => {
  const check = {control:{sameTable:false}, socketsSeen:0, socket:null};
  const r = {inventory:{recovery:{routeHelper:'different',pairs:{routes:'timerOnly'}}},
    routingIPv4:{markRules:[{priority:28814,check}]}};
  const text = reportSummary(r);
  for (const phrase of ['28814','не подтверждён','повторите сбор','отличается']) {
    assert.ok(text.toLowerCase().includes(phrase));
  }
  check.socket = {sameTable:false};
  assert.match(reportSummary(r), /параметров подключённого сокета/);
});

test('N100 mixed evidence keeps missing socket data separate for each priority', () => {
  const report = {inventory: {daemonPrivileges: {noNewPrivileges:false}, service:{noNewPrivs:true},
    timerDetails:[{roleHint:'recovery',service:{actionHint:'other'}}],
    network:{inetEvidence:{tables:[{queues:[{number:200},{number:200}]}]},
      nfqueue:{queue200:{bound:true,dropsDelta:3}}}},
    routingIPv4:{markRules:[
      {priority:28814,earlierLookups:[1201],check:{control:{sameTable:false},socketsSeen:0,socket:null}},
      {priority:28815,check:{control:{sameTable:true},socketsSeen:25,socket:{sameTable:true},
        sample:{eligible:20,attempted:6,sameTable:4,differentTable:1}}}
    ]}};
  const text = reportSummary(report);
  for (const note of ['1201','28814. Сокетов','28815. Маршрут определён для 5 из 20',
    'правила · 1','NFQUEUE 200 · 2','замера · 3','NoNewPrivileges','процесса различаются','таймера восстановления']) {
    assert.ok(text.includes(note), note);
  }
  assert.doesNotMatch(text, /28815. Сокетов/);
});

test('Core unavailable queue and privilege evidence stays unknown', () => {
  const text = reportSummary({inventory:{daemonPrivileges:{noNewPrivileges:null},
    network:{inetEvidence:{tables:[{queues:[{number:null}]}]},nfqueue:{queue200:null}}}});
  assert.doesNotMatch(text, /NFQUEUE|NoNewPrivileges/);
});

import { clientPathTable } from '../web/core-paths.js';

test('path sampling is explicit and distinguishes missing replies from a policy mismatch', async t => {
  t.mock.method(globalThis, 'fetch', async (path,options) => {
    assert.equal(path,'/api/diag/core-report');
    assert.deepEqual(JSON.parse(options.body),{clientPaths:true});
    return {status:200,json:async()=>({result:true})};
  });
  assert.equal(await createRequests({}).requestCoreReport(undefined,true),true);
  const html = clientPathTable({status:'sample', durationMs:5000, ingress:['lan'], unavailable:[6],
    flows:[{client:1,ingress:'lan',family:4,protocol:'tcp',forwardPairs:2,returnPairs:0,
      observedInterface:'<secret>',policyInterfaceMatches:false}]});
  assert.match(html,/Ответ не замечен/);
  assert.match(html,/Выход отличается/);
  assert.match(html,/IPv6/);
  assert.doesNotMatch(html,/<secret>/);
  assert.match(clientPathTable({status:'changed'}),/изменились/);
});

test('service clues and missing backup evidence appear in the summary', () => {
  const text = reportSummary({inventory:{network:{nfqueue:{listeners:{queues:[{number:208,
    processHint:'nfqws2',managedService:false,service:{verified:true,unitHints:['network'],timerLinked:true,
      timerHints:[['recovery']]}}]}}}}});
  for (const s of ['вне службы', 'network', 'recovery', 'нет записи об успешной проверке']) assert.ok(text.includes(s));
});

import { readiness, readinessText } from '../web/core-readiness.js';

test('G1 compares only the same endpoint and profile, retaining unknowns and pin drift', () => {
  const flow = (ingress, profile, endpoint, currentPolicy) => ({
    ingress, profile, endpoint, currentPolicy, family: 4, returnPairs: 1
  });
  const result = readiness({ inventory: {}, clientPaths: {
    ingress: ['lan','wg'], status: 'sample', drops: 42, sharedLAN: true, flows: [
      {...flow('lan',1,1,'direct'), policyInterfaceMatches:true, pinInterfaceMatches:false},
      flow('wg',1,1,'direct'), flow('lan',1,2,'meduza'), flow('wg',1,2,'zapret'),
      flow('lan',2,3), flow('wg',2,3,'meduza'), flow('lan',2,4,'direct'), flow('wg',1,4,'zapret')
    ]}, routingIPv4: {markRules:[{check:{control:{sameTable:false}, socketsSeen:0}},
      {check:{sample:{differentTable:2, sameTable:1}}}]}
  });
  assert.deepEqual(result.comparison, {same:1, different:1, unknown:1});
  assert.equal(result.paths.lan.matched, 1);
  assert.equal(result.paths.lan.pinDifferent, 1);
  assert.equal(result.paths.lan.unknown, 3);
  assert.equal(result.ipv4.controlDifferent, 1);
  assert.equal(result.ipv4.withoutSocketResult, 1);
  assert.equal(result.ipv4.socketDifferent, 2);
  assert.match(readinessText(result), /Выборка неполная/);
  assert.match(readinessText(result), /общем интерфейсе/);
});

test('missing samples, memory checks and simulator cannot approve G1', () => {
  assert.equal(readiness({simulation:true}), null);
  const info = readiness({inventory:{},lastVerifiedConfigCopy:{mode:'memoryTest'}});
  assert.equal(info.decision,'open');
  assert.equal(info.sample,'notRequested');
  assert.equal(info.copy,'memoryTest');
  assert.equal(info.ipv4.socketDifferent,null);
  assert.match(readinessText(info), /восстановления/);
});

import {pairOptions} from '../web/core-pair.js';

test('pair wizard only offers LAN clients with enabled WG peers on the same profile', () => {
  const members = pairOptions({clients:[
    {ingress:'lan0',ip:'192.0.2.1',profile:'a'},
    {ingress:'lan0',ip:'192.0.2.2',profile:'b'},
    {ip:'10.0.0.1',profile:'a'},
    {ip:'10.0.0.2',profile:'b',off:true}
  ]});
  assert.deepEqual(members.lan.map(c => c.ip), ['192.0.2.1']);
  assert.deepEqual(members.wg.map(c => c.ip), ['10.0.0.1']);
});

test('common policy does not certify a failed or missing return path', () => {
  const row = {family:4,profile:2,endpoint:1,currentPolicy:'zapret',observedInterface:'wan',
    policyInterfaceMatches:true,protocol:'tcp',returnPairs:1};
  const measure = (extra,started=true) => readiness({inventory:{},pairCheck:{lanStarted:true,wgStarted:started},
    clientPaths:{status:'sample',ingress:['lan','wg'],flows:[{...row,ingress:'lan'},{...row,ingress:'wg',...extra}]}});
  assert.deepEqual(measure({}).transports.tcp, {common:1,verified:1});
  assert.deepEqual(measure({}).transports.udp, {common:0,verified:0});
  for (const extra of [{returnPairs:0},{otherReturnPairs:1},{pinnedExit:'direct',pinInterfaceMatches:true},
    {policyInterfaceMatches:false},{observedInterface:'other'},{currentPolicy:'direct'},{endpoint:2}]) {
    assert.equal(measure(extra).transports.tcp.verified,0);
  }
  assert.equal(measure({},false).transports.tcp.verified,0);
});

test('pair diagnostics separate DNS, WebRTC, packet counter and table references', () => {
  const data = {inventory:{network:{inetEvidence:{tables:[{hooks:['postrouting'],unitMentions:[208]}]}}},
    pairCheck:{udpRequested:true,lanStarted:true,wgStarted:true,lanWebRTC:true,stunTargets:1},
    clientPaths:{queue200:{bound:true,sequenceDelta:5,dropsDelta:0}}};
  const text = reportSummary(data);
  assert.match(text,/WebRTC недоступен на устройстве WG/);
  assert.match(text,/прирост 5/);
  assert.match(text,/postrouting.*208/);
  data.pairCheck.stunTargets=0;
  assert.match(reportSummary(data),/STUN пропущена/);
});

test('UDP/443 cannot count as the separate STUN path', () => {
  const pairCheck = {udpRequested:true,lanStarted:true,wgStarted:true};
  const row = {family:4,profile:2,currentPolicy:'meduza',observedInterface:'meduza',
    policyInterfaceMatches:true,protocol:'udp',returnPairs:1};
  const flows = ['lan','wg'].map(ingress => ({...row,ingress,endpoint:1}));
  const sample = () => readiness({inventory:{},pairCheck,clientPaths:{status:'sample',ingress:['lan','wg'],flows}});
  flows.push({...row,ingress:'lan',endpoint:2,stunTarget:true});
  assert.equal(sample().transports.udp.verified,1);
  assert.deepEqual(sample().stun,{lan:true,wg:false,common:0,verified:0});
  flows.push({...row,ingress:'wg',endpoint:2,stunTarget:true});
  assert.equal(sample().stun.verified,1);
  flows[3].returnPairs=0;
  assert.equal(sample().stun.verified,0);
});

test('G1 separates a control mismatch without evidence from a partially sampled rule', () => {
  const g = readiness({inventory:{},routingIPv4:{markRules:[
    {priority:28814,earlierLookups:[1201],check:{control:{sameTable:false},socketsSeen:0,
      sample:{eligible:0,attempted:0,sameTable:0,differentTable:0}}},
    {priority:28815,check:{control:{sameTable:true},socketsSeen:25,socket:{sameTable:false},
      sample:{eligible:20,attempted:6,sameTable:4,differentTable:1}}}
  ]}});
  const [empty, partial] = g.ipv4.byRule;
  assert.equal(empty.status,'none');
  assert.equal(empty.different,null);
  assert.equal(empty.controlSameTable,false);
  assert.equal(partial.status,'partial');
  assert.equal(partial.answered,5);
  assert.equal(partial.unanswered,1);
  assert.equal(partial.notAttempted,14);
  assert.equal(g.ipv4.socketDifferent,1); // The legacy first result is already part of sample.
  assert.equal(g.ipv4.withoutSocketResult,1);
  const text = readinessText(g);
  assert.match(text,/28814.*Контрольный.*1201/);
  assert.match(text,/28814.*не замечены/);
  assert.match(text,/28815.*5 из 20.*расхождений · 1/);
  assert.equal(g.decision,'open');
});

test('missing socket checks stay distinct from successful lookups and earlier report formats', () => {
  const rules = [
    {priority:3,patternOwners:['example']},
    {priority:3,check:{socketsSeen:null}},
    {priority:4,check:{socketsSeen:2,sample:{eligible:0,attempted:0,sameTable:0,differentTable:0}}},
    {priority:5,check:{socketsSeen:2,sample:{eligible:1,attempted:1,sameTable:0,differentTable:0}}},
  ];
  const read = () => readiness({inventory:{},routingIPv4:{markRules:rules}});
  const unknown = read().ipv4;
  assert.deepEqual(unknown.byRule.map(r => r.status),['notChecked','unavailable','noEligible','unresolved']);
  assert.equal(unknown.socketDifferent,null);
  assert.equal(unknown.withoutSocketResult,3);
  assert.equal(readiness({inventory:{}}).ipv4.byRule,null);
  rules.push({priority:6,check:{socket:{sameTable:true},socketsSeen:1}},
    {priority:7,check:{sample:{eligible:1,attempted:1,sameTable:1,differentTable:0}}});
  const result = read().ipv4;
  assert.equal(result.socketDifferent,0);
  assert.equal(result.byRule[4].status,'unknownCoverage');
  assert.equal(result.byRule[4].notAttempted,null);
  assert.equal(result.byRule[5].status,'complete');
  assert.ok(!JSON.stringify(result).includes('example'));
});
