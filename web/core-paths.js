import { esc } from './common.js';

function outcome(row) {
  const notes = [];
  if (row.policyInterfaceMatches === false) notes.push('Выход отличается от текущей политики');
  if (row.pinInterfaceMatches === false) notes.push('Выход отличается от закреплённого');
  if (row.pinnedExit && row.currentPolicy && row.pinnedExit !== row.currentPolicy) notes.push('Закреплён другой маршрут');
  if (row.otherReturnPairs) notes.push('Ответ через другой путь · ' + row.otherReturnPairs);
  if (!row.returnPairs && !row.otherReturnPairs) notes.push('Ответ не замечен');
  return notes.join('. ') || (row.policyInterfaceMatches === true ? 'Интерфейс совпал, ответ замечен' : 'Ответ замечен, политика неизвестна');
}

export function clientPathTable(sample) {
  if (!sample) return '';
  if (sample.status === 'changed') return '<p>Настройки маршрутов изменились во время проверки. Повторите замер.</p>';
  if (sample.status === 'noIngress') return '<p>Нет настроенных клиентских интерфейсов.</p>';
  if (sample.status !== 'sample') return '<p>Сбор путей недоступен. Проверьте права на чтение сетевых заголовков и conntrack.</p>';
  const rows = sample.flows || [];
  const notes = ['Замер · ' + sample.durationMs + ' мс.'];
  for (const role of sample.ingress) {
    const flows = rows.filter(r => r.ingress === role);
    notes.push(role.toUpperCase() + ' · потоков ' + flows.length + ', с ответом ' +
      flows.filter(r => r.returnPairs || r.otherReturnPairs).length + '.');
  }
  if (sample.socketPackets) notes.push('Прочитано заголовков · ' + sample.headersRead + ' из ' +
    sample.socketPackets + '. Доля пропусков сокета · ' + (sample.drops*100/sample.socketPackets).toFixed(2) + '%.');
  if (sample.drops) notes.push('Пропуски при наблюдении · ' + sample.drops + '. Это пропуски диагностического сокета. По ним нельзя оценить потери в сети.');
  if (sample.capped || sample.truncated) notes.push('Выборка ограничена.');
  for (const v of sample.unavailable || []) notes.push('Недоступна полная таблица соединений IPv' + v + '.');
  const summary = '<p>' + esc(notes.join(' ')) + '</p>';
  if (!rows.length) return summary + '<p>Транзитные пары не найдены. Повторите во время активной загрузки с клиента. Отсутствие наблюдений не доказывает блокировку.</p>';
  return summary + '<div style="overflow:auto;max-height:42vh"><table><thead><tr><th>Клиент</th><th>Сеть / цель</th><th>Профиль / правило</th><th>Политика сейчас</th><th>Закреплено</th><th>Выход</th><th>Туда / обратно</th><th>Наблюдение</th></tr></thead><tbody>' +
    rows.map(r => '<tr>' + [r.ingress.toUpperCase() + ' ' + r.client, 'IPv' + r.family + ' ' + r.protocol.toUpperCase() + (r.stunTarget ? ' · STUN' : '') + (r.endpoint ? ' / №' + r.endpoint : ''),
      (r.profile || '—') + ' / ' + (r.rule || '—'), r.currentPolicy || '—', r.pinnedExit || '—', r.observedInterface,
      r.forwardPairs + ' / ' + r.returnPairs, outcome(r)].map(v => '<td>' + esc(v) + '</td>').join('') + '</tr>').join('') +
    '</tbody></table></div><p class="sub">Считаются пары наблюдений на входе и выходе. Клиенты, цели IPv4 (адрес, протокол и порт) и правила пронумерованы внутри отчёта. Профиль указан по порядку в настройках. Политика рассчитана для нового соединения. Для direct и zapret интерфейс WAN может совпадать. Прохождение очереди отдельным пакетом здесь не проверяется.</p>';
}
