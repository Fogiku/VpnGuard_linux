const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
const options = {cache:'no-store', credentials:'omit', referrerPolicy:'no-referrer', redirect:'error'};

async function probe(ip, round, signal) {
  try {
    await fetch('https://' + ip + '/cdn-cgi/trace?vg=' + round,
      {...options, mode:'no-cors', redirect:'follow', signal});
    return true;
  } catch { return false; }
}

// Gather only. No media capture, no peer, no exchange or storage of ICE data.
async function stun(signal) {
  let pc;
  const close = () => pc?.close();
  try {
    pc = new RTCPeerConnection({iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]});
    signal.addEventListener('abort',close,{once:true});
    pc.createDataChannel('probe');
    const gather = async () => {
      await pc.setLocalDescription(await pc.createOffer());
      await sleep(1900);
    };
    await Promise.race([gather(),sleep(2500)]);
  } catch { /* Only observed UDP on the gateway counts. */ }
  finally {
    signal.removeEventListener('abort',close);
    if (!signal.aborted) close();
  }
}

export async function participate(ticket, signal, notify) {
  if (!ticket || window.top !== window) throw new Error('Откройте панель напрямую.');
  const rtc = typeof RTCPeerConnection === 'function';
  const until = Date.now() + 180000;
  while (!signal.aborted && Date.now() < until) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(),5000);
    const abort = () => controller.abort();
    signal.addEventListener('abort',abort,{once:true});
    let reply;
    try {
      const r = await fetch('/core-join',{...options,method:'POST',signal:controller.signal,
        headers:{'X-VG-Participant':ticket,'X-VG-WebRTC':rtc?'1':'0'}});
      if (!r.ok) break;
      reply = await r.json();
    } finally {
      clearTimeout(timeout);
      signal.removeEventListener('abort',abort);
    }
    if (signal.aborted) return;
    if (reply.state === 'start') {
      const attempts = [], udp = [];
      const probes = new AbortController();
      const stop = () => probes.abort();
      signal.addEventListener('abort',stop,{once:true});
      try {
        for (let round=0; round<10 && !signal.aborted; round++) {
          notify('Идёт проверка. Оставьте страницу открытой.',round);
          if (reply.udp && rtc && (round === 1 || round === 5)) udp.push(stun(probes.signal));
          attempts.push(probe('1.1.1.1',round,probes.signal),probe('1.0.0.1',round,probes.signal));
          await sleep(550);
        }
        stop();
        await Promise.all(udp);
        const responses = (await Promise.all(attempts)).filter(Boolean).length;
        if (!signal.aborted) notify('Замер завершён. Браузер получил ответов HTTPS · ' + responses +
          ' из 20. Отчёт доступен на устройстве, запустившем проверку.',10);
      } finally {
        stop();
        signal.removeEventListener('abort',stop);
      }
      return;
    }
    if (reply.state !== 'waiting') break;
    notify('Устройство подключено. Ждём второй клиент и панель шлюза.',0);
    await sleep(500);
  }
  if (!signal.aborted) throw new Error('Сеанс недоступен. Проверьте адрес устройства, подключение и срок действия приглашения.');
}
