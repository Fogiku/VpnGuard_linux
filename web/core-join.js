(async () => {
  const message = document.getElementById('message'), steps = document.getElementById('steps');
  const ticket = location.hash.slice(1);
  history.replaceState(null,'',location.pathname);
  const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
  const options = {cache:'no-store', credentials:'omit', referrerPolicy:'no-referrer', redirect:'error'};
  async function probe(ip, round) {
    try {
      await fetch('https://' + ip + '/cdn-cgi/trace?vg=' + round,
        {...options, mode:'no-cors', redirect:'follow', signal:AbortSignal.timeout(1400)});
      return true;
    } catch { return false; }
  }
  try {
    if (!ticket || window.top !== window) throw new Error();
    const until = Date.now() + 180000;
    while (Date.now() < until) {
      const r = await fetch('/core-join',{...options,method:'POST',signal:AbortSignal.timeout(5000),
        headers:{'X-VG-Participant':ticket}});
      if (!r.ok) throw new Error();
      const {state} = await r.json();
      if (state === 'start') {
        message.textContent = 'Идёт проверка. Оставьте страницу открытой.';
        const attempts = [];
        for (let round=0; round<10; round++) {
          steps.value = round;
          attempts.push(probe('1.1.1.1',round),probe('1.0.0.1',round));
          await sleep(550);
        }
        const responses = (await Promise.all(attempts)).filter(Boolean).length;
        steps.value = 10;
        message.textContent = 'Замер завершён. Браузер получил ответов · ' + responses + ' из 20. Сравнение смотрите в панели шлюза. Эту вкладку можно закрыть.';
        return;
      }
      if (state !== 'waiting') throw new Error();
      message.textContent = 'Устройство подключено. Ждём второй клиент и панель шлюза.';
      await sleep(500);
    }
    throw new Error();
  } catch {
    steps.hidden = true;
    message.textContent = 'Сеанс недоступен. Проверьте устройство, подключение и срок действия ссылки. При необходимости создайте новую пару в панели.';
  }
})();
