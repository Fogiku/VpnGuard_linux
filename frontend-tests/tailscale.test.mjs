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
  assert.doesNotMatch(view('busy',{}, {busy:true,url:'https://login.tailscale.com.evil.invalid/a/abcde'}), /href=|data-tail/);
  assert.match(view('busy',{}, {busy:true,url:'https://login.tailscale.com/a/abcde'}), /noopener noreferrer/);
});
test('operator secret is distinct from the digest accepted by the gateway',async()=>{
  const {token,digest}=await makeToken(webcrypto);
  assert.match(token,/^[a-f0-9]{64}$/);
  assert.equal(digest,createHash('sha256').update(token).digest('hex'));
  assert.notEqual((await makeToken(webcrypto)).token,token);
});
