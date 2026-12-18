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
