import {box} from './vendor/nacl-box.js';

const encode = data => btoa(String.fromCharCode(...data));
export function ownerEnvelope(challenge, options, password) {
  const server = Uint8Array.from(atob(challenge), c => c.charCodeAt(0));
  if(server.length!==32 || !password || options.mode!=='combined')throw Error('Invalid confirmation');
  const key=box.keyPair.fromSecretKey(crypto.getRandomValues(new Uint8Array(32)));
  const nonce=crypto.getRandomValues(new Uint8Array(box.nonceLength));
  const plain=new TextEncoder().encode(JSON.stringify({...options,confirm:'owner-once',password}));
  try{
    return {operation:'confirm',challenge,public:encode(key.publicKey),nonce:encode(nonce),
      box:encode(box(plain,nonce,server,key.secretKey))};
  }finally{
    key.secretKey.fill(0);
    plain.fill(0);
  }
}
