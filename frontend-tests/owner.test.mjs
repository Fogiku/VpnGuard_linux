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
