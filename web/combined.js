// Keep the root secret in the browser. Only the two public keys and the
// digest of a separate HTTPS credential cross the panel API.
import {ed25519,x25519,sha256,hkdf,hmac} from './vendor/session-keys.js';
const text = s => new TextEncoder().encode(s);
const b64 = bytes => btoa(String.fromCharCode(...bytes));
const hex = bytes => Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
export function combinedKeys(source) {
  const secret=source.getRandomValues(new Uint8Array(32));
  const derive=label=>hkdf(sha256,secret,undefined,text('vpnguard-combined-v1/'+label),32);
  const pub=ed25519.getPublicKey(derive('ssh'));
  const wire=Uint8Array.of(0,0,0,11,...text('ssh-ed25519'),0,0,0,32,...pub);
  const request={
    sessionKey:'ssh-ed25519 '+b64(wire),
    operator:b64(x25519.getPublicKey(derive('http'))),
    digest:hex(sha256(text(hex(derive('https')))))
  };
  return {
    request, token:'VG2-'+b64(secret),
    connection(info) {
      if (!info.https || !info.sealed || !info.ssh || !info.hostKey || !info.certificate ||
          !info.login || !info.expiresAt || !info.serverKey) throw Error('Incomplete session');
      const payload=JSON.stringify(info);
      return {format:'vpnguard-combined-v1',payload,mac:b64(hmac(sha256,derive('file'),text(payload)))};
    }
  };
}
