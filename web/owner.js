import {box} from './vendor/nacl-box.js';

import {ed25519} from './vendor/session-keys.js';

const encode = data => btoa(String.fromCharCode(...data));
export function ownerEnvelope(challenge, options, password, device) {
  const server = Uint8Array.from(atob(challenge), c => c.charCodeAt(0));
  const resume=options.confirm==='owner-resume';
  if(server.length!==32 || (resume?!device:!password) || options.mode!=='combined')throw Error('Invalid confirmation');
  const key=box.keyPair.fromSecretKey(crypto.getRandomValues(new Uint8Array(32)));
  const nonce=crypto.getRandomValues(new Uint8Array(box.nonceLength));
  const payload={...options,confirm:resume?'owner-resume':'owner-once'};
  if(resume){
    const message=['vpnguard-owner-v1',challenge,options.sessionKey,options.operator,options.digest].join('\n');
    payload.signature=encode(ed25519.sign(new TextEncoder().encode(message),device));
  }else{
    payload.password=password;
    if(device)payload.device=encode(ed25519.getPublicKey(device));
  }
  const plain=new TextEncoder().encode(JSON.stringify(payload));
  try{
    return {operation:'confirm',challenge,public:encode(key.publicKey),nonce:encode(nonce),
      box:encode(box(plain,nonce,server,key.secretKey))};
  }finally{
    key.secretKey.fill(0);
    plain.fill(0);
  }
}
