// Preferences never contain an operator token or a Linux credential. The
// browser identity signs fresh challenges and cannot be used as an SSH key.
const setting='vpnguard.owner.settings.v1';
export function ownerPreferences() {
  try {
    const v=JSON.parse(localStorage.getItem(setting));
    if(!v || typeof v.login!=='string' || typeof v.bind!=='string' || !/^\d{1,4}$/.test(v.minutes))return null;
    return {login:v.login,bind:v.bind,minutes:v.minutes,replyVia:v.replyVia||'',external:v.external||'',sshUpgrade:v.sshUpgrade===true,device:v.device};
  } catch{return null;}
}
export function savePreferences(options,device) {
  const {login,bind,minutes,replyVia,external}=options;
  localStorage.setItem(setting,JSON.stringify({login,bind,minutes,replyVia,external,sshUpgrade:options.sshUpgrade===true,device}));
}
export function forgetPreferences(){localStorage.removeItem(setting);}
export function deviceKey(operation,id,value) {
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open('vpnguard-owner',1);
    req.onupgradeneeded=()=>req.result.createObjectStore('devices');
    req.onerror=()=>reject(req.error);
    req.onsuccess=()=>{
      const db=req.result, tx=db.transaction('devices',operation==='get'?'readonly':'readwrite');
      const store=tx.objectStore('devices');
      const work=operation==='put'?store.put(value,id):operation==='clear'?store.clear():store.get(id);
      tx.oncomplete=()=>{db.close();resolve(work.result);};
      tx.onabort=()=>{db.close();reject(tx.error);};
    };
  });
}
