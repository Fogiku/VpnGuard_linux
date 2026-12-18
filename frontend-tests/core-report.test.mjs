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
