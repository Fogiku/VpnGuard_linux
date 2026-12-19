import { participate } from './core-participant.js';

const message = document.getElementById('message'), steps = document.getElementById('steps');
const ticket = location.hash.slice(1);
history.replaceState(null,'',location.pathname);
const controller = new AbortController();
window.addEventListener('pagehide',() => controller.abort(),{once:true});
participate(ticket, controller.signal, (text, round) => {
  message.textContent = text;
  steps.value = round;
}).catch(() => {
  steps.hidden = true;
  message.textContent = 'Сеанс недоступен. Проверьте устройство, подключение и срок действия ссылки. Откройте панель шлюза для подключения без ссылки.';
});
