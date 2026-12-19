import test from 'node:test';
import assert from 'node:assert/strict';
import {secureCopyOrigin, copyPasswordError} from '../web/config-copy.js';
import {reportSummary} from '../web/core-report.js';

test('LAN HTTP never offers a password form for export', () => {
  for (const hostname of ['192.168.1.66','127.0.0.1.example','localhost.example']) {
    assert.equal(secureCopyOrigin({hostname,protocol:'http:'}),false);
  }
  for (const hostname of ['127.0.0.1','[::1]','localhost']) assert.ok(secureCopyOrigin({hostname,protocol:'http:'}));
  assert.ok(secureCopyOrigin({hostname:'example.org',protocol:'https:'}));
});

test('export requires a separate, repeated passphrase', () => {
  const pass = 'правильный пароль копии';
  assert.equal(copyPasswordError('panel',pass,pass),'');
  assert.ok(copyPasswordError(pass,pass,pass));
  assert.ok(copyPasswordError('panel',pass,''));
  assert.ok(copyPasswordError('panel','short','short'));
  assert.ok(copyPasswordError('panel',pass.repeat(20),pass.repeat(20)));
});

test('Core summary distinguishes an in-memory check from an exported copy', () => {
  const r = {inventory:{network:{nfqueue:{listeners:{queues:[{number:208,processHint:'nfqws2'}]}}}},
    lastVerifiedConfigCopy:{mode:'memoryTest',files:5,capturedUtc:'now'}};
  assert.match(reportSummary(r),/Только проверка в памяти/);
  assert.match(reportSummary(r),/NFQUEUE 208 · nfqws2/);
  r.lastVerifiedConfigCopy.mode = 'encryptedExport';
  assert.match(reportSummary(r),/подготовлен для скачивания/);
});

import {readiness, readinessText} from '../web/core-readiness.js';

test('verified archive, same export and actual restoration are separate evidence', () => {
  for (const [matchesLastExport, expected] of [
    [true, /Файл совпадает/], [false, /Файл отличается/],
    [null, /Нет данных для сравнения/], [undefined, /Нет данных для сравнения/]
  ]) {
    const report = {inventory:{},lastVerifiedArchive:{files:1, checkedUtc:'now',matchesLastExport}};
    const summary = reportSummary(report);
    assert.match(summary, expected);
    assert.match(summary, /Восстановление на диске не выполнялось/);
    const g1 = readiness(report);
    assert.equal(g1.archiveChecked,true);
    assert.equal(g1.archiveMatchesLastExport, matchesLastExport ?? null);
    assert.equal(g1.decision,'open');
    assert.match(readinessText(g1), matchesLastExport === true ? /совпадает с последним экспортом/ :
      matchesLastExport === false ? /отличается от последнего экспорта/ : /сравнение недоступно/);
  }
});

test('memory and export results offer the next verification step', () => {
  for (const [mode, expected] of [
    ['memoryTest', /скачайте зашифрованную копию/],
    ['encryptedExport', /Проверить сохранённый архив/]
  ]) {
    const g1 = readiness({inventory:{},lastVerifiedConfigCopy:{mode}});
    assert.equal(g1.archiveChecked,false);
    assert.equal(g1.archiveMatchesLastExport,null);
    assert.match(readinessText(g1), expected);
  }
});

test('memory test after export retains the correct next step even before file verification', () => {
  const report = {inventory:{},lastConfigExport:{mode:'encryptedExport',capturedUtc:'earlier',files:5},
    lastVerifiedConfigCopy:{mode:'memoryTest',capturedUtc:'later',files:6}};
  const g = readiness(report);
  assert.equal(g.copy,'memoryTest');
  assert.equal(g.exportRecorded,true);
  assert.equal(g.archiveChecked,false);
  assert.match(readinessText(g),/Проверить сохранённый архив/);
  assert.doesNotMatch(readinessText(g),/скачайте зашифрованную копию/);
  assert.match(reportSummary(report),/экспорт до проверки в памяти · earlier, файлов · 5/);
  delete report.lastConfigExport;
  assert.equal(readiness(report).exportRecorded,false);
});
