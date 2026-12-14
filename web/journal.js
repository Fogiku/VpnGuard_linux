import { $, esc } from './common.js';

export function createJournalPage({ get, ui, M, moduleActionsHtml, aiAction, fieldsHtml, selectModuleTables, aiTable, blockHtml, setHtml, bindModule }) {
  let loadingAIJournal = false;
  async function pAIJournal() {
    if (document.hidden || loadingAIJournal) return;
    loadingAIJournal = true;
    try {
      const j = await get('ai-journal', AbortSignal.timeout(10000));
      if (ui.page !== 'ai') return;
      const stages = {reserve_capacity:'Пополнение резервов', failed:'Сбой приложения', intermittent:'Периодический сбой', unknown:'Нужен замер'};
      const details = (label, value, key) => value ? `<details data-details-key="ai-${key}"><summary>${label}</summary><pre>${esc(value)}</pre></details>` : '';
      const entries = (j.entries || []).map(e => {
        const req = e.Request;
        const messages = req?.messages?.map(m => {
          let content = m.content;
          try { content = JSON.stringify(JSON.parse(content), null, 2); } catch {}
          return m.role + '\n' + content;
        }).join('\n\n');
        return `<article class="strategy-card"><strong>${esc(e.State)}</strong><p>${esc(e.Started)} · ${esc(e.Model)} · ${esc(e.Scenario)} · ${esc(stages[e.Trigger] || e.Trigger)}</p>
          ${details('Данные и инструкции для модели', messages, e.ID+'-input')}
          ${details('Параметры запроса', req && JSON.stringify({...req,messages:undefined},null,2), e.ID+'-options')}
          ${details('Ответ Ollama', e.Response, e.ID+'-response')}
          ${e.Finished ? `<small>Завершено · ${esc(e.Finished)}</small>` : ''}</article>`;
      });
      const zapret = M('zapret');
      const ai = zapret && {...zapret, fields:(zapret.fields || []).filter(f => f.key === 'zapret.passiveDraft')};
      const controls = ai ? `<div class="card"><div class="sec">Управление локальным ИИ</div>${moduleActionsHtml(ai, aiAction)}</div>` +
        fieldsHtml(ai, 'ai-field') + selectModuleTables(ai, table => aiTable(table) && table.title !== 'Локальный ИИ') : '';
      const html = controls + blockHtml(j.setup, 0) + `<div class="sec">Наблюдение за потоками</div><div class="card">${esc(j.activity.state)}</div>
        <div class="sec">История действий</div><p class="sub">До 32 записей за 30 дней. Запрос и ответ модели доступны до перезапуска агента. Время UTC.</p><div class="strategy-list">${entries.join('') || 'Обращений пока не было.'}</div>`;
      if (setHtml(html) && ai) bindModule(ai, $('page'), 'ai-field');
    } catch (e) { if (ui.page === 'ai') setHtml(`<div class="card">${esc(e.message)}</div>`); }
    finally { loadingAIJournal = false; }
  }
  return { pAIJournal };
}
