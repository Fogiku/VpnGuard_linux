import { $ } from './common.js';

export function createTerminalPage({ ui, setHtml }) {
  let terminalAssets, webTerminal;
  function loadWebTerminal() {
    if (!terminalAssets) {
      terminalAssets = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = '/vendor/xterm-5.5.0/xterm.js';
        script.onload = () => resolve(window.Terminal);
        script.onerror = () => { script.remove(); terminalAssets = null; reject(new Error('Не удалось загрузить терминал')); };
        document.head.append(script);
      });
    }
    return terminalAssets;
  }
  function closeWebTerminal() {
    if (!webTerminal) return;
    const {socket, terminal, observer} = webTerminal;
    webTerminal = null;
    observer.disconnect();
    socket.close();
    terminal.dispose();
  }
  window.addEventListener('hashchange', () => { if (location.hash !== '#ssh-console') closeWebTerminal(); });

  function pSSHConsole() {
    const local = ['127.0.0.1','localhost','[::1]'].includes(location.hostname);
    if (!ui.data.webSSHEnabled || !local && location.protocol !== 'https:') {
      closeWebTerminal();
      setHtml(`<div class="card"><p>${ui.data.webSSHEnabled ? 'Откройте панель через HTTPS или SSH-переадресацию на localhost.' :
        'SSH-консоль выключена. Добавьте VPNGUARD_WEB_SSH=1 в окружение службы VpnGuard.'}</p><a href="#settings">Настройки</a></div>`);
      return;
    }
    if (!setHtml(`<div class="card"><form id="web-ssh-form" class="form" autocomplete="off">
      <label>Пользователь Linux <input name="user" required maxlength="32" autocomplete="off"></label>
      <label>Вход <select name="method"><option value="password">Пароль SSH</option><option value="privateKey">Приватный ключ SSH</option></select></label>
      <label id="ssh-password-row">Пароль SSH <input name="password" type="password" required maxlength="1024" autocomplete="new-password"></label>
      <label id="ssh-private-key-row" hidden>Приватный ключ SSH <textarea name="privateKey" rows="4" maxlength="32768" disabled></textarea></label>
      <label id="ssh-passphrase-row" hidden>Пароль ключа <input name="passphrase" type="password" maxlength="1024" disabled autocomplete="new-password"></label>
      <div class="row"><button id="ssh-connect" class="p" type="submit">Подключиться</button><button id="ssh-close" type="button" disabled>Отключиться</button></div>
      </form><p id="ssh-status" role="status">Локальный SSH-сервер шлюза</p>
      <div id="ssh-terminal" hidden aria-label="Терминал SSH"></div></div>`)) return;
    const form = $('web-ssh-form'), target = $('ssh-terminal'), status = $('ssh-status'), connect = $('ssh-connect'), disconnect = $('ssh-close');
    form.elements.method.onchange = () => {
      const key = form.elements.method.value === 'privateKey';
      $('ssh-password-row').hidden = form.elements.password.disabled = key;
      $('ssh-private-key-row').hidden = $('ssh-passphrase-row').hidden = form.elements.privateKey.disabled = form.elements.passphrase.disabled = !key;
      form.elements.privateKey.required = key;
      form.elements.password.value = form.elements.privateKey.value = form.elements.passphrase.value = '';
    };
    disconnect.onclick = () => {
      closeWebTerminal();
      disconnect.disabled = true;
      connect.disabled = false;
      status.textContent = 'SSH-сеанс закрыт';
    };
    form.onsubmit = async ev => {
      ev.preventDefault();
      closeWebTerminal();
      connect.disabled = true;
      let credentials = Object.fromEntries(new FormData(form));
      form.elements.password.value = form.elements.privateKey.value = form.elements.passphrase.value = '';
      try {
        const Terminal = await loadWebTerminal();
        if (!target.isConnected || location.hash !== '#ssh-console') return;
        const terminal = new Terminal({cursorBlink:true, fontSize:14, scrollback:3000, theme:{background:'#0b141f',foreground:'#d5e4ef'}});
        target.hidden = false;
        terminal.open(target);
        const socket = new WebSocket((location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host + '/api/ssh/terminal');
        socket.binaryType = 'arraybuffer';
        const size = () => {
          terminal.resize(Math.max(20, Math.min(320, Math.floor(target.clientWidth / 9))), 24);
          return {rows:terminal.rows,columns:terminal.cols};
        };
        const observer = new ResizeObserver(() => {
          const dimensions = size();
          if (credentials === null && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(dimensions));
        });
        webTerminal = {socket,terminal,observer};
        disconnect.disabled = false;
        status.textContent = 'Подключение к SSH-серверу…';
        let connected = false;
        socket.onopen = () => {
          if (webTerminal?.socket !== socket) return;
          socket.send(JSON.stringify({...credentials,...size()}));
          credentials = null;
        };
        socket.onmessage = ({data}) => {
          if (webTerminal?.socket !== socket) return;
          if (typeof data !== 'string') { terminal.write(new Uint8Array(data)); return; }
          const update = JSON.parse(data);
          status.textContent = update.detail;
          connected = update.state === 'connected';
          if (connected) { observer.observe(target); terminal.focus(); }
        };
        socket.onerror = () => { status.textContent = 'Соединение с SSH-консолью недоступно'; };
        socket.onclose = () => {
          credentials = null;
          if (webTerminal?.socket !== socket) return;
          observer.disconnect();
          connect.disabled = false;
          disconnect.disabled = true;
          if (connected || status.textContent === 'Подключение к SSH-серверу…') status.textContent = 'SSH-сеанс завершён';
        };
        const encode = new TextEncoder();
        terminal.onData(data => {
          if (!connected || socket.readyState !== WebSocket.OPEN || socket.bufferedAmount > (1 << 20)) return;
          const bytes = encode.encode(data);
          for (let i = 0; i < bytes.length; i += 8192) socket.send(bytes.subarray(i,i + 8192));
        });
      } catch (error) {
        credentials = null;
        status.textContent = error.message;
        connect.disabled = false;
      }
    };
  }
  return { pSSHConsole, closeWebTerminal };
}
