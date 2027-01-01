import test from 'node:test';
import assert from 'node:assert/strict';
import {box} from '../web/vendor/nacl-box.js';
import {ownerEnvelope} from '../web/owner.js';
import {combinedKeys} from '../web/combined.js';

test('approval keeps the account and credentials inside a single encrypted request',()=>{
  const server=box.keyPair.fromSecretKey(crypto.getRandomValues(new Uint8Array(32)));
  const challenge=Buffer.from(server.publicKey).toString('base64');
  const {request,token}=combinedKeys(crypto);
  const options={...request,login:'fixture_user',mode:'combined',minutes:'60'};
  const example='fixture_42_secret';
  const envelope=ownerEnvelope(challenge,options,example);
  const decoded=box.open(...[envelope.box,envelope.nonce,envelope.public].map(v=>Buffer.from(v,'base64')),server.secretKey);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(decoded)),{...options,confirm:'owner-once',password:example});
  for(const v of [example,token,request.sessionKey,request.digest,options.login])assert.ok(!JSON.stringify(envelope).includes(v));
  assert.notEqual(envelope.nonce,ownerEnvelope(challenge,options,example).nonce);
  assert.throws(()=>ownerEnvelope(challenge,options,''));
  assert.throws(()=>ownerEnvelope(challenge,{...options,mode:'ssh'},example));
});

test('remembered browser signs new access credentials without resending a password',async()=>{
  const {ed25519}=await import('../web/vendor/session-keys.js');
  const server=box.keyPair.fromSecretKey(crypto.getRandomValues(new Uint8Array(32)));
  const challenge=Buffer.from(server.publicKey).toString('base64');
  const device=crypto.getRandomValues(new Uint8Array(32));
  const {request}=combinedKeys(crypto);
  const open=e=>JSON.parse(new TextDecoder().decode(box.open(...[e.box,e.nonce,e.public].map(v=>Buffer.from(v,'base64')),server.secretKey)));
  const options={...request,mode:'combined',login:'test_user',minutes:'45'};
  const registration=open(ownerEnvelope(challenge,options,'fixture_password',device));
  const fresh=open(ownerEnvelope(challenge,{...options,confirm:'owner-resume'},'',device));
  assert.ok(!('password' in fresh || 'device' in fresh));
  const message=['vpnguard-owner-v1',challenge,request.sessionKey,request.operator,request.digest].join('\n');
  assert.ok(ed25519.verify(Buffer.from(fresh.signature,'base64'),new TextEncoder().encode(message),Buffer.from(registration.device,'base64')));
  assert.throws(()=>ownerEnvelope(challenge,{...options,confirm:'owner-resume'},''));
});

test('HTTP SSH opt-in is remembered and existing approvals stay off',async()=>{
  const {ownerPreferences,savePreferences}=await import('../web/owner-device.js');
  let stored=JSON.stringify({login:'user',bind:'192.0.2.4',minutes:'15'});
  const previous=globalThis.localStorage;
  try {
    globalThis.localStorage={getItem:()=>stored,setItem:(_,data)=>{stored=data;}};
    const options=ownerPreferences();
    assert.equal(options.sshUpgrade,false);
    savePreferences({...options,sshUpgrade:true},'test');
    assert.equal(ownerPreferences().sshUpgrade,true);
    savePreferences(options,'test');
    assert.equal(ownerPreferences().sshUpgrade,false);
  } finally {
    if(previous===undefined)delete globalThis.localStorage;
    else globalThis.localStorage=previous;
  }
});
