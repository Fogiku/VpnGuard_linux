import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac, hkdfSync, createHash, createPrivateKey, createPublicKey} from 'node:crypto';
import {combinedKeys} from '../web/combined.js';

test('one session secret, separate credentials, authenticated public connection file',()=>{
  const keys=combinedKeys(crypto);
  const secret=Buffer.from(keys.token.slice(4),'base64');
  const derive=label=>Buffer.from(hkdfSync('sha256',secret,Buffer.alloc(0),'vpnguard-combined-v1/'+label,32));
  const info={network:'direct',https:'192.168.1.10:38473',sealed:'192.168.1.10:38473',ssh:'192.168.1.10:38474',login:'ops',hostKey:'ssh-ed25519 host',certificate:'cert',serverKey:'public',expiresAt:'2027-01-01T00:00:00Z'};
  const file=keys.connection(info);
  assert.equal(secret.length,32);
  assert.notEqual(keys.token,combinedKeys(crypto).token);
  assert.deepEqual(JSON.parse(file.payload),info);
  assert.equal(createHmac('sha256',derive('file')).update(file.payload).digest('base64'),file.mac);
  const raw=derive('https').toString('hex');
  assert.equal(createHash('sha256').update(raw).digest('hex'),keys.request.digest);
  for(const [label,id] of [['http','6e'],['ssh','70']]){
    const key=createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b65'+id+'04220420','hex'),derive(label)])});
    const pub=createPublicKey(key).export({type:'spki',format:'der'}).subarray(-32);
    const received=Buffer.from(label==='http'?keys.request.operator:keys.request.sessionKey.split(' ')[1],'base64');
    assert.deepEqual(received.subarray(-32),pub);
  }
  for (const value of [keys.token,keys.token.slice(4),raw,derive('ssh').toString('base64'),derive('http').toString('base64')]){
    assert.ok(!JSON.stringify([file,keys.request]).includes(value));
  }
  assert.throws(()=>keys.connection({...info,ssh:''}));
});
