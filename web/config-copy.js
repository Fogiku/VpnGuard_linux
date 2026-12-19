import { $ } from './common.js';

export function secureCopyOrigin({protocol,hostname}) {
  return protocol === 'https:' || (protocol === 'http:' &&
    (['localhost','[::1]'].includes(hostname) || /^127(?:\.\d{1,3}){3}$/.test(hostname)));
}

export function copyCard() {
  const secure = secureCopyOrigin(location);
  return `<div class="card"><div class="sec">Защищённая копия настроек</div>
    <p>Проверка шифрует и расшифровывает настройки в памяти шлюза и сравнивает каждый файл.
    Результат появится в следующем отчёте Core. Проверка не сохраняет архив.</p>
    <div class="row"><button id="copy-check">Проверить копию в памяти</button>
    ${secure ? '<button id="copy-export" class="p">Скачать зашифрованную копию</button> <button id="copy-verify">Проверить сохранённый архив</button>' : ''}</div>
    ${secure ? '' : '<p class="sub">Скачивание доступно по HTTPS или через локальный SSH-туннель. По обычному HTTP в локальной сети пароль копии не запрашивается.</p>'}
    <p class="sub">В копию входят настройки агента, маршрутов, VPN и сетевых служб из стандартных каталогов. Для извлечения нужен VpnGuard той же версии. Образ ОС, программы, журналы и внешние учётные записи в копию не входят.</p></div>`;
}

export function copyPasswordError(token,password,repeat) {
  if (!token) return 'Введите пароль панели.';
  if (password !== repeat) return 'Пароли копии не совпадают.';
  if (password === token || [...password.trim()].length < 16 || new TextEncoder().encode(password).length > 256)
    return 'Задайте отдельный пароль копии от 16 символов до 256 байт.';
  return '';
}

export function archiveMatchText(match) {
  if (match === true) return 'Файл совпадает с последней копией, подготовленной этим шлюзом.';
  if (match === false) return 'Файл отличается от последнего экспорта. Проверьте, какой архив вы выбрали.';
  return 'Нет данных для сравнения с последним экспортом. Для сверки скачайте и проверьте копию без перезапуска агента.';
}

export function bindCopy({modal,closeModal,version,showReport}) {
  function open(download,verify=false) {
    const secure = download || verify;
    if (secure && !secureCopyOrigin(location)) return;
    modal(`<div class="sec">${verify ? 'Проверить архив' : download ? 'Скачать копию настроек' : 'Проверка копии в памяти'}</div>
      <form id="copy-form">${secure ? `
        <p>Архив содержит ключи и пароли, включая все стандартные конфигурации WireGuard, AmneziaWG и Netplan на шлюзе. Храните его отдельно от пароля копии. Не прикладывайте архив к отчёту.</p>
        <label class="field">Пароль веб-панели<input id="copy-token" type="password" autocomplete="current-password" required></label>
        <label class="field">Отдельный пароль копии, минимум 16 символов<input id="copy-pass" type="password" autocomplete="new-password" required></label>
        ${verify ? '<p>Зашифрованный файл отправляется только на этот шлюз. Проверяются пароль, целостность, версия и состав. При наличии экспорта с запуска агента сравним файлы. Настройки останутся без изменений.</p><label class="field">Файл .vgcopy этой версии<input id="copy-file" type="file" accept=".vgcopy" required></label>' : '<label class="field">Повторите пароль копии<input id="copy-repeat" type="password" autocomplete="new-password" required></label>'}` : ''}
      <p role="status" id="copy-status"></p><div class="row">
      <button class="p" id="copy-submit" type="submit">${download ? 'Зашифровать и скачать' : 'Проверить'}</button>
      <button class="p" id="copy-next" type="button" hidden>${download ? 'Проверить сохранённый архив' : 'Сформировать отчёт Core'}</button>
      <button id="copy-close" type="button">Закрыть</button></div></form>`);
    const status = $('copy-status'), submit = $('copy-submit'), form = $('copy-form'), next = $('copy-next');
    next.onclick = download ? () => open(false,true) : () => showReport();
    $('copy-close').onclick = closeModal;
    form.onsubmit = async event => {
      event.preventDefault();
      if (submit.disabled) return;
      const body = {};
      const file = verify && $('copy-file').files[0];
      if (verify && (!file || !file.size || file.size > 24*1024*1024)) {
        status.textContent = 'Выберите непустой архив до 24 МиБ.';
        return;
      }
      if (secure) {
        body.token = $('copy-token').value;
        body.password = $('copy-pass').value;
        const problem = copyPasswordError(body.token,body.password,verify ? body.password : $('copy-repeat').value);
        if (problem) { status.textContent = problem; return; }
        form.reset();
      }
      submit.disabled = true;
      status.textContent = 'Проверяем файлы и шифрование…';
      try {
        const response = await fetch('/api/backup/' + (verify ? 'verify' : download ? 'export' : 'check'), {
          method:'POST', cache:'no-store', redirect:'error', signal:AbortSignal.timeout(45000),
          headers:{'Content-Type':verify ? 'application/octet-stream' : 'application/json','X-VG':'1'},
          body:verify ? new Blob([JSON.stringify(body),'\n',file]) : JSON.stringify(body)
        });
        if (!form.isConnected) return;
        if (download && response.ok && response.headers.get('Content-Type') === 'application/octet-stream') {
          const blob = await response.blob();
          if (!form.isConnected) return;
          const link = document.createElement('a');
          link.href = URL.createObjectURL(blob);
          link.download = 'vpnguard-' + version + '-' + new Date().toISOString().replace(/:/g,'-') + '.vgcopy';
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href),5000);
          status.textContent = 'Архив подготовлен. После скачивания выберите сохранённый файл .vgcopy для проверки.';
        } else {
          const result = await response.json();
          if (!form.isConnected) return;
          if (result.error || !response.ok || download) throw new Error(result.error || 'Скопировать настройки не удалось.');
          const {files,bytes,durationMs} = result.result;
          status.textContent = verify ? `Архив совместим. ${archiveMatchText(result.result.matchesLastExport)} Создан ${result.result.capturedUtc}. Файлов · ${files}, байт · ${bytes}, проверка · ${durationMs} мс. Восстановление не выполнялось.` : `Файлы совпали. Проверено файлов · ${files}, байт · ${bytes}, время · ${durationMs} мс. Архив не сохранён. Теперь сформируйте отчёт Core.`;
        }
        submit.hidden = true;
        for (const field of form.querySelectorAll('.field')) field.hidden = true;
        next.hidden = false;
        next.focus();
      } catch (e) { status.textContent = e.message; submit.disabled = false; }
    };
    if (!secure) form.requestSubmit();
  }
  $('copy-check').onclick = () => open(false);
  if ($('copy-verify')) $('copy-verify').onclick = () => open(false,true);
  if ($('copy-export')) $('copy-export').onclick = () => open(true);
}
