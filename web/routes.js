'use strict';
// Display priority conflicts in effective order, including common live DNS addresses.
// This is an overlap warning, not proof of application identity.
function earlierRouteMatches(list, presets, services, commonIPs = {}) {
  const parsed = list.map(({r}) => {
    if (r.disabled || r.last) return null;
    const app = ruleService(r,services);
    const text = app ? [...(app.domains || []), ...(app.addresses || []), ...(app.ports || [])].join(', ') : r.preset ? presets.find(p => p.id === r.preset)?.match : r.match;
    const addresses = [], ports = [];
    for (const token of (text || '').toLowerCase().split(/[\s,]+/).filter(Boolean)) {
      const port = /^(tcp|udp):(\d+)(?:-(\d+))?$/.exec(token);
      if (port) {
        ports.push([port[1], Number(port[2]), Number(port[3] || port[2])]);
        continue;
      }
      const [address, bits = '32'] = token.split('/');
      const octets = address.split('.').map(Number);
      if (octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255) && Number(bits) <= 32) {
        const ip = octets.reduce((n, octet) => n * 256 + octet, 0);
        const size = 2 ** (32 - Number(bits)), start = Math.floor(ip / size) * size;
        addresses.push(['ip', start, start + size - 1]);
      } else if (/^(full:)?([a-z0-9-]+\.)+[a-z]{2,}$/.test(token)) {
        addresses.push([token, 0, 0]);
      } else return null;
    }
    return addresses.length || ports.length ? {addresses, ports, service:app ? r.match.trim().slice(8) : ''} : null;
  });
  const intersects = (a,b) => {
    if (a === 'ip' || b === 'ip') return a === b;
    const left = a.replace(/^full:/,''), right = b.replace(/^full:/,'');
    return left === right || !a.startsWith('full:') && right.endsWith('.'+left) || !b.startsWith('full:') && left.endsWith('.'+right);
  };
  const overlap = (a, b) => !a.length || !b.length || a.some(([kind, low, high]) =>
    b.some(([other, start, end]) => intersects(kind,other) && low <= end && high >= start));
  return parsed.map((rule, index) => {
    if (rule) for (let i = 0; i < index; i++) {
      const earlier = parsed[i];
      if (!earlier || !overlap(earlier.ports, rule.ports)) continue;
      if (overlap(earlier.addresses, rule.addresses) ||
          (rule.service && earlier.service && Object.hasOwn(commonIPs, rule.service) && commonIPs[rule.service].includes(earlier.service))) return i + 1;
    }
    return null;
  });
}
// LAN devices can inherit the global policy without belonging to a stored
// profile. Only their personal rules are editable in this view.
function routeGroups(view) {
  if (!view.configuration?.global || view.profiles.some(p => p.id === 'global') ||
      !view.clients.some(x => x.profile === 'global')) return view.profiles;
  return [...view.profiles, {id:'global', name:'Глобальная политика', inherited:true, rules:[]}];
}
function routeClientLabel(client) {
  return client.name && client.name !== client.ip ? client.name + ' · ' + client.ip : client.ip;
}
function routeScopeOptions(view, profile, client) {
  const all = profile.inherited ? `<option value="" disabled${client ? '' : ' selected'}>Выберите устройство</option>` :
    `<option value="p">Весь профиль · ${esc(profile.name)}</option>`;
  return all + routeGroups(view).map(group => {
    const clients = view.clients.filter(x => x.profile === group.id);
    if (!clients.length) return '';
    return `<optgroup label="${esc(group.name)}">${clients.map(x =>
      `<option value="${esc(x.ip)}"${x.ip === client?.ip ? ' selected' : ''}>Только ${esc(routeClientLabel(x))}</option>`).join('')}</optgroup>`;
  }).join('');
}
function removeRouteProfile(rt, id) {
  const remaining = rt.profiles.filter(p => p.id !== id);
  if (!remaining.length || remaining.length === rt.profiles.length) return;
  rt.profiles = remaining;
  const target = remaining[0].id;
  for (const [ip, profile] of Object.entries(rt.clients)) {
    if (profile === id) rt.clients[ip] = target;
  }
  for (const row of Object.values(rt.lan || {})) {
    if (row.profile === id) row.profile = target;
  }
}
function pRoutes() {
  const R = S.routes, groups = routeGroups(R); if (!groups.some(p => p.id === SELP)) SELP = R.profiles[0].id;
  const { P, c, list } = ruleList(), mine = R.clients.filter(x => x.profile === P.id);
  const defaultExit = featureVisible('meduza') ? 'meduza' : 'direct';
  if (!c) SELC = '';
  const earlier = earlierRouteMatches(list, R.presets, R.configuration.services, R.sharedIPs?.[c?.ip] || R.sharedIPs?.common);
  const whys = [...new Set(R.profiles.flatMap(p => R.clients.some(x => x.profile === p.id) ? p.rules.filter(r => r.why).map(r => p.name + ': ' + r.why) : []))];
  if (!R.kernelPolicy) whys.push('Нет подтверждения установки правил в ядре');
  if (Object.keys(R.unresolvedDNS || {}).length) whys.push('Есть домены с неполным ответом DNS. Для неопознанного назначения проверяется следующее правило.');
  if (R.flowChanges?.unknown > 0) whys.push('У ' + R.flowChanges.unknown + ' соединений не удалось подтвердить смену выхода');
  const lvl = whys.length ? (R.profiles.some(p => p.rules.some(r => r.state === 'bad')) ? 2 : 1) : 0;
  const tiles = groups.map(p => `<div class="tile${p.id === P.id ? ' sel' : ''}" data-selp="${p.id}" ${p.inherited ? '' : `data-drop="${p.id}"`} tabindex="0" role="button"><div class="t">${p.inherited ? 'Личные правила устройств' : 'Профиль · правил: '+p.rules.length}</div><div class="s">${esc(p.name)}</div>
    <div class="chips">${R.clients.filter(x => x.profile === p.id).map(x => `<span class="chip${x.on ? '' : ' off'}${x.ip === SELC ? ' sel' : ''}" draggable="true" data-drag="client" data-ip="${x.ip}" title="${esc(x.ip)} · ${esc(profileOrigin(x))} · ${x.ingress ? esc(x.ingress)+' · '+lanStatusText(x)+' · ' : ''}перетащите в другой профиль; щелчок — свои правила клиента"><span class="dot ${x.on ? 'l0' : ''}"></span>${esc(x.name)}${x.overrides.length ? ' ●' : ''}</span>`).join('') || '<span class="n3">нет клиентов — перетащите сюда</span>'}</div></div>`).join('');
  const rules = list.map((x, k) => { const r = x.r, n = list.filter(y => y.sc === x.sc && !y.r.last).length, fixed = r.last;
    const service = ruleService(r,R.configuration.services);
    const tags = r.tags || [(x.sc === 'o' ? 'ov_' + c.ip : P.id) + '_' + r.id];
    const count = data => tags.reduce((sum, tag) => sum + (data?.[tag] || 0), 0);
    const values = data => [...new Set(tags.flatMap(tag => data?.[tag] || []))];
    const installed = R.kernelPolicy ? count(R.kernelPolicy.rules) : null;
    const missing = values(R.unresolvedDNS), devices = values(R.flowChanges?.interfaces);
    const resets = count(R.flowChanges?.rules), expired = count(R.flowChanges?.expiredRules), unknown = count(R.flowChanges?.unknownRules);
    const evidence = [
      r.eff && 'Выход по политике: ' + exitLabel(r.eff),
      installed != null && 'Правил в ядре при проверке: ' + installed,
      devices.length && 'Интерфейс по FIB при смене выхода: ' + devices.join(', '),
      (resets || expired) && 'Сброшено: ' + resets + ' · завершились сами: ' + expired,
      earlier[k] && 'Условия или действующие адреса DNS пересекаются с правилом №' + earlier[k] + '. При совпадении у него выше приоритет',
    ].filter(Boolean).map(esc).join(' · ');
    return `<div class="fnode rule${x.sc === 'o' ? ' ov' : ''}" data-rule="${k}"><div class="row rhead">${fixed ? '' : `<span class="grip" draggable="true" data-drag="rule" data-k="${k}" title="Перетащите, чтобы изменить порядок">⠿</span>`}<span class="num">${k + 1}</span>
      <div class="grow"><div class="n1">${esc(r.title)}</div><div class="n3">${x.sc === 'o' ? 'Только ' + esc(routeClientLabel(c)) + ' · ' : c ? 'Весь профиль · ' + esc(P.name) + ' · ' : ''}${r.last ? (x.sc === 'p' && c?.overrides.some(rule => rule.last) ? 'по умолчанию для профиля · у клиента свой выход' : 'правило по умолчанию') : service ? esc(service.name + " · " + serviceSummary(service)) : esc(r.preset ? (R.presets.find(p => p.id === r.preset) || {}).match : r.match)}</div></div>
      ${fixed ? '' : `<button type="button" data-edit-rule="${k}">Изменить</button><button type="button" data-copy-rule="${k}">Копировать</button><button type="button" data-toggle-rule="${k}">${r.disabled ? 'Включить' : 'Отключить'}</button><button type="button" class="sq" data-mv="${k}:-1" aria-label="Поднять"${x.i === 0 ? ' disabled' : ''}>↑</button><button type="button" class="sq" data-mv="${k}:1" aria-label="Опустить"${x.i >= n - 1 ? ' disabled' : ''}>↓</button><button type="button" class="sq bad" data-del="${k}" aria-label="Удалить правило">×</button>`}</div>
      <div class="row"><label class="lbl" for="rx${k}">Выход</label><select id="rx${k}" data-rx="${k}">${xopts(r.exit)}</select></div>${evidence ? '<div class="sub">' + evidence + '</div>' : ''}${installed === 0 && !r.disabled ? '<div class="note warn">Нет активного выражения в ядре для этого правила</div>' : ''}${missing.length ? '<div class="note warn">Неполные данные DNS: ' + esc(missing.join(', ')) + '</div>' : ''}${unknown ? '<div class="note warn">Не подтверждена смена выхода для соединений: ' + unknown + '</div>' : ''}${r.why ? `<div class="note ${r.state}">${esc(r.why)}</div>` : ''}<span class="port" data-port="${k}" title="Потяните к узлу справа, чтобы сменить выход"></span></div>`; }).join('');
  const exitName = id => esc(R.exits.find(x => x.id === id)?.name || id);
  const exits = R.exits.map(e => `<div class="fnode xnode${e.up ? '' : ' down'}" data-exit="${e.id}" style="--xc:${e.color}"><div class="row"><span class="dot ${e.level >= 0 ? 'l' + e.level : ''}"></span><span class="n1 grow">${esc(e.name)}</span>
    ${e.policy ? `<button type="button" class="sq" data-xedit="${e.id}" title="Резерв и поведение при сбое" aria-label="Настройки выхода">✎</button>${M(e.id)?.page ? `<a href="#${e.id}" class="n3" title="Открыть страницу модуля">модуль →</a>` : ''}` : ''}</div>
    <div class="n3">${esc(e.state)}${e.why ? ' · ' + esc(e.why) : ''}</div>${e.tcpOnly ? '<div class="n3">Только TCP</div>' : ''}${e.standby?.state === 'cold' ? '<div class="n3">Холодный резерв</div>' : e.standby?.state === 'warm' ? '<div class="n3">Резерв запущен, проверяется доступность</div>' : ''}${e.policy ? `<div class="n3">резервы: ${(e.reserves || []).map(exitName).join(' → ') || 'нет'} · если всё упало: ${e.ifDown === 'direct' ? 'напрямую' : 'блокировать'}</div>` : ''}
    ${OPENX === e.id ? `<div class="row"><div class="field"><label for="xr">Резервы по порядку</label><input id="xr" data-pol="${e.id}:reserves" list="route-reserve-ids" value="${esc((e.reserves || []).join(', '))}" placeholder="ID через запятую"><datalist id="route-reserve-ids">${R.exits.filter(x => x.id !== e.id && x.id !== 'block').map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join('')}</datalist></div><div class="field"><label for="xd">Если всё упало</label><select id="xd" data-pol="${e.id}:ifDown"><option value="block"${e.ifDown !== 'direct' ? ' selected' : ''}>блокировать</option><option value="direct"${e.ifDown === 'direct' ? ' selected' : ''}>напрямую</option></select></div></div>
      <div class="row"><label><input type="checkbox" data-pol="${e.id}:adaptive"${e.adaptive ? ' checked' : ''}> Выбирать по метрикам</label><label><input type="checkbox" data-pol="${e.id}:disabled"${e.disabled ? ' checked' : ''}> Исключить из маршрутизации</label></div>
      ${e.adaptive && !R.pinFlows ? '<div class="n3">Автовыбор требует закрепления соединений.</div>' : ''}
      <div class="n3"><b>Прогноз для новых соединений</b><br>Сейчас → ${exitName(e.failover.current)}<br>При отказе основного → ${exitName(e.failover.primaryDown)}<br>При отказе основного и всех резервов → ${exitName(e.failover.bothDown)}</div>
      ${e.recommendation ? `<div class="n3">По замерам ICMP: ${exitName(e.recommendation.exit)} · потери ${e.recommendation.lossPct.toFixed(1)}% · RTT ${e.recommendation.rttMs.toFixed(1)} мс · ${new Date(e.recommendation.sampledAt * 1000).toLocaleTimeString()}</div>` : ''}` : ''}</div>`).join('');
  const extra = (S.routeResources || []).filter(r => r.priority && Number(r.table) >= 103 && Number(r.table) <= 199);
  const assignments = extra.length ? '<div class="card"><div class="sec">Назначения дополнительных VPN</div><table><tr><th>Выход</th><th>Метка</th><th>Таблица</th><th>Приоритет</th></tr>' +
    extra.map(r => `<tr><td>${esc(M(r.owner)?.name || r.owner)}</td><td>0x${r.mark.toString(16)}</td><td>${esc(r.table)}</td><td>${r.priority}</td></tr>`).join('') + '</table></div>' : '';
  const key = 'routes' + JSON.stringify([extra, S.routeResourceError, R.profiles, R.clients.map(x => [x.ip, x.name, x.on, x.ingress, !!x.last, x.profile, x.overrides]), R.exits, R.pinFlows, R.revision, R.sharedIPs, R.catalogVersion, R.undoReason, R.serviceDNS, R.globalDecision, R.problemTraffic, R.applyInfo, R.kernelPolicy, R.unresolvedDNS, R.flowChanges, R.events, SELP, SELC, OPENX, R.canRollback]);
  const done = setHtml(hero(lvl, ['Правила сверены с ядром', 'Есть предупреждения', 'Часть трафика заблокирована'][lvl], whys.join(' · ') || 'Проверка ядра ' + displayDate(R.kernelPolicy?.observed) + ' · ' + (R.applyInfo || 'ещё не применялись'),
      `<div class="row"><button type="button" id="global-egress">Глобальная политика</button><button type="button" id="route-io">Импорт и экспорт</button>${M('wg') ? '<button type="button" id="btrial">Испытать выход</button>' : ''}<button type="button" id="bnft">Показать правила nftables</button>${R.canRollback ? `<button type="button" id="brb">Откатить последнее изменение</button><span class="sub">${esc(R.undoReason || '')}</span>` : ''}</div>`) +
    (R.configuration.global ? `<div class="card"><b>Глобальная политика</b> · ${R.configuration.global.order.map(exitName).join(' → ')}<p>Текущий выход · ${exitName(R.globalDecision.exit)} ${esc(R.globalDecision.reason)}</p>
      ${R.problemTraffic ? `<p>HTTPS ${esc(R.problemTraffic.target)} · ${esc(R.problemTraffic.cause)} · резерв ${exitName(R.problemTraffic.reserve)} · ${new Date(R.problemTraffic.observedAt * 1000).toLocaleTimeString()}</p>` : ''}</div>` : '') +
    (S.routeResourceError ? '<div class="card err">' + esc(S.routeResourceError) + '</div>' : '') + assignments +
    `<div class="sec">Профили и клиенты</div><div class="profiles">${tiles}</div>
    <form class="row" id="fprof" style="margin-top:10px"><label class="lbl" for="npn">Новый профиль</label><input type="text" id="npn" placeholder="Гости"><button type="submit">+ Создать профиль</button></form>
    <div class="sec">Схема профиля</div><div class="card"><div class="row" style="margin-bottom:12px"><div class="field"${P.inherited ? ' hidden' : ''}><label for="pname">Название профиля</label><input type="text" id="pname" value="${esc(P.name)}"></div>
      <span class="sub grow">${P.inherited ? 'Личные правила проверяются до глобальной политики. Выберите устройство, чтобы изменить его правила.' : 'Сначала проверяются личные правила устройства, затем правила профиля. Срабатывает первое совпадение. Изменения общих правил действуют на весь профиль.'}</span>
      <button type="button" id="bdelp"${P.inherited ? ' hidden' : ''}${R.profiles.length < 2 ? ' disabled' : ''}>Удалить профиль</button></div>
      <div id="flowhost"><div class="scheme" id="scheme"><svg id="wires" aria-hidden="true"></svg>
        <div class="col"><div class="fglh">Откуда</div><div class="fnode" id="me" style="margin-top:30px"><div class="n1">${esc(c ? c.name : P.name)}</div><div class="n3">${c ? esc(c.ip) + (c.ingress ? ' · '+esc(c.ingress)+' · '+lanStatusText(c) : '') + (P.inherited ? ' · свои правила + глобальная политика' : ' · свои правила + профиль') : 'клиентов: ' + mine.length + ' · на связи: ' + mine.filter(x => x.on).length}</div>
          <div class="chips">${mine.map(x => `<span class="chip${x.ip === SELC ? ' sel' : ''}" data-selc="${x.ip}" role="button" tabindex="0"><span class="dot ${x.on ? 'l0' : ''}"></span>${esc(x.name)}</span>`).join('') || '<span class="n3">пока никого</span>'}</div></div></div>
        <div class="col"><div class="fglh">Правила</div>${rules}
          <form class="fnode add" id="frule"><div class="row"><div class="field"><label for="nrw">Какой трафик</label><select id="nrw">${trafficOptions(R)}</select></div>
            <div class="field"><label for="nrx">Куда</label><select id="nrx">${xopts(defaultExit)}</select></div>
            <div class="field"><label for="nrs">Для кого</label><select id="nrs" required>${routeScopeOptions(R,P,c)}</select></div></div>
            <div class="row"><a href="#route-services">Приложения и сервисы</a><span id="service-info" class="sub"></span></div>
            <div class="row" id="nrbox" hidden><div class="field"><label for="nrt">Название</label><input type="text" id="nrt" placeholder="Мои сайты"></div><div class="field grow"><label for="nrm">Домены, адреса, сети и порты через запятую или одно условие nDPI</label><input type="text" id="nrm" placeholder="example.org, udp:27000-27100 или dpi:tls.youtube" style="width:100%"></div></div>
            <div class="row"><button type="submit" class="p"${P.inherited && !c ? ' disabled' : ''}>${c ? '+ Личное правило' : '+ Добавить правило'}</button><span class="err" id="nre"></span></div></form></div>
        <div class="col"><div class="fglh">Куда · узлы-выходы</div>${exits}</div></div></div></div>
    <div class="sec">История изменений маршрутов</div><div class="card">${R.events.length ? R.events.slice(-8).reverse().map(e => `<p>${esc(new Date(e.at).toLocaleString())} · ${esc(e.reason)} · ${esc(e.status)}</p>`).join('') : 'Изменений пока нет'}</div>
    <div class="sec">Журнал решений</div><div class="card">${decisions(8)}</div>`, key);
  if (!done) return;
  requestAnimationFrame(wires);
  const pg = $('page'), q = (s, f) => pg.querySelectorAll(s).forEach(f);
  $('global-egress').onclick = () => editGlobalEgress(R, P.inherited ? null : P.id);
  $('route-io').onclick = () => importExportRoutes(R);
  if ($('btrial')) $('btrial').onclick = () => {
    const peers = R.clients.filter(x => !x.off && !x.ingress);
    const exits = R.exits.filter(x => x.up && x.id !== 'block');
    if (!peers.length || !exits.length) { toast('Нужны включённый WG-клиент и доступный выход', true); return; }
    modal(`<div class="sec">Испытать выход</div><p>Проверка создаёт отдельную политику для одного клиента и освобождает испытательные ресурсы после завершения.</p>
      <label>WG-клиент<select id="trial-client">${peers.map(p => `<option value="${esc(p.ip)}">${esc(p.name)} · ${esc(p.ip)}</option>`).join('')}</select></label>
      <label>Выход<select id="trial-exit">${exits.map(e => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('')}</select></label>
      <button id="trial-run">Проверить</button><p id="trial-result" role="status"></p>`);
    $('trial-run').onclick = async () => {
      const button = $('trial-run'), label = $('trial-result');
      button.disabled = true; label.textContent = 'Проверка…';
      const r = await post('route-trial', {client:$('trial-client').value, exit:$('trial-exit').value}, true);
      button.disabled = false;
      label.textContent = r ? (r.mode === 'kernel' ? 'Ядро применило правила и проверило маршрут по метке' : 'Симулятор скомпилировал правила') +
        ` · ${r.client} → ${r.device}. Ревизия ${r.revision}` : $('toast').textContent;
    };
  };
  $('bnft').onclick = async () => { const r = await get('nft'); modal(`<div class="sec">Правила nftables и маршруты</div><pre>${esc(r.script)}\n# ip:\n${esc((r.ip || []).map(x => 'ip ' + x.join(' ')).join('\n'))}</pre><button type="button" onclick="closeModal()">Закрыть</button>`); };
  if ($('brb')) $('brb').onclick = () => post('rollback');
  q('[data-selp]', t => { t.onclick = ev => { const ch = ev.target.closest('.chip'); SELP = t.dataset.selp; SELC = ch ? (SELC === ch.dataset.ip ? '' : ch.dataset.ip) : ''; LASTKEY = ''; render(); }; });
  q('[data-selc]', t => { t.onclick = () => { SELC = SELC === t.dataset.selc ? '' : t.dataset.selc; render(); }; });
  q('[data-xedit]', b => { b.onclick = () => { OPENX = OPENX === b.dataset.xedit ? '' : b.dataset.xedit; render(); }; });
  q('[data-pol]', s => { s.onchange = () => {
    const [id, k] = s.dataset.pol.split(':'), rt = RT(R), policy = rt.policy[id] ||= {};
    if (k === 'reserves') {
      policy.reserves = s.value.split(',').map(id => id.trim()).filter(Boolean);
      policy.reserve = policy.reserves[0] || '';
    } else {
      policy[k] = s.type === 'checkbox' ? s.checked : s.value;
    }
    s.blur(); saveRT(rt);
  }; });
  const at = (rt, k) => { const x = list[k]; return x.sc === 'o' ? rt.overrides[SELC] : rt.profiles.find(p => p.id === P.id).rules; };
  const ruleScope = k => list[k].sc === 'o' ? 'Только ' + routeClientLabel(c) : 'Весь профиль · ' + P.name;
  q('[data-edit-rule]', b => { b.onclick = () => {
    const k = +b.dataset.editRule, rt = RT(R);
    editRouteRule(R,rt,at(rt, k)[list[k].i],ruleScope(k));
  }; });
  q('[data-copy-rule]', b => { b.onclick = () => {
    const k = +b.dataset.copyRule, rt = RT(R), rules = at(rt, k), index = list[k].i;
    const copy = { ...rules[index], id: uid('r'), title: rules[index].title + ' · копия', disabled: true };
    rules.splice(index + 1, 0, copy);
    editRouteRule(R,rt,copy,ruleScope(k));
  }; });
  q('[data-toggle-rule]', b => { b.onclick = () => {
    const k = +b.dataset.toggleRule, rt = RT(R), r = at(rt, k)[list[k].i];
    r.disabled = !r.disabled; saveRT(rt);
  }; });
  q('[data-rx]', s => { s.onchange = () => { const k = +s.dataset.rx, rt = RT(R); at(rt, k)[list[k].i].exit = s.value; s.blur(); saveRT(rt); }; });
  q('[data-del]', b => { b.onclick = () => { const k = +b.dataset.del, rt = RT(R); at(rt, k).splice(list[k].i, 1); if (rt.overrides[SELC] && !rt.overrides[SELC].length) delete rt.overrides[SELC]; saveRT(rt); }; });
  q('[data-mv]', b => { b.onclick = () => { const [k, d] = b.dataset.mv.split(':').map(Number), rt = RT(R), a = at(rt, k), i = list[k].i; a.splice(i + d, 0, a.splice(i, 1)[0]); saveRT(rt, true); }; });
  $('pname').onchange = ev => { const rt = RT(R); rt.profiles.find(p => p.id === P.id).name = ev.target.value.trim(); ev.target.blur(); saveRT(rt); };
  $('bdelp').onclick = async () => { if (!(await ask(`Удалить профиль «${P.name}»? Его клиенты перейдут в первый из оставшихся профилей.`, 'Удалить'))) return; const rt = RT(R); removeRouteProfile(rt, P.id); SELP = ''; saveRT(rt); };
  $('fprof').onsubmit = ev => { ev.preventDefault(); const name = $('npn').value.trim(); if (!name) return toast('Введите название профиля', true); const rt = RT(R), id = uid('p'); rt.profiles.push({ id: id, name: name, rules: [{ id: uid('r'), title: 'Всё остальное', exit: defaultExit, last: true }] }); SELP = id; document.activeElement.blur(); saveRT(rt); };
  $('nrs').onchange = () => {
    const scope = $('nrs').value;
    const target = S.routes.clients.find(x => x.ip === scope);
    if (!target && scope !== 'p') {
      $('nre').textContent = 'Устройство исчезло из списка. Проверьте подключение и выберите устройство повторно.';
      return;
    }
    const fields = ['nrw','nrx','nrt','nrm'].map(id => [id, $(id).value]);
    SELP = target?.profile || P.id;
    SELC = target?.ip || '';
    render();
    for (const [id,value] of fields) $(id).value = value;
    $('nrw').onchange();
    $('nrs').focus({preventScroll:true});
  };
  $('nrw').onchange = () => {
    const value = $('nrw').value, service = ruleService({match:value},routeServices(R));
    $('nrbox').hidden = value !== '';
    $('service-info').textContent = service ? serviceSummary(service) + (!R.serviceDNS && service.domains?.length ? ' · DNS шлюза отключён' : '') : '';
  };
  $('frule').onsubmit = ev => { ev.preventDefault(); const pre = $('nrw').value, rt = RT(R), sc = $('nrs').value;
    const rule = { id: uid('r'), exit: $('nrx').value };
    rule.title = setTraffic(R, rt, rule, pre, $('nrm').value) || $('nrt').value.trim() || 'Свой список';
    if (!pre && !rule.match) { $('nre').textContent = 'Введите домен, адрес, порт или условие nDPI'; return; }
    if (c && sc === c.ip) {
      const rules = rt.overrides[c.ip] ||= [];
      const fallback = rules.findIndex(r => r.last);
      rules.splice(fallback < 0 ? rules.length : fallback, 0, rule);
    } else if (!c && !P.inherited && sc === 'p') {
      const rules = rt.profiles.find(p => p.id === P.id).rules;
      rules.splice(rules.length - 1, 0, rule);
    } else {
      $('nre').textContent = 'Проверьте, для кого создаётся правило';
      return;
    }
    document.activeElement.blur(); saveRT(rt); };
}
function editRouteRule(view,draft,rule,scope) {
  const service = ruleService(rule,draft.services);
  const selected = service ? rule.match.trim() : rule.preset || '';
  const previousTitle = service?.name || view.presets.find(p => p.id === selected)?.title;
  modal(`<div class="sec">Изменение правила</div><form id="edit-rule"><p class="sub">${esc(scope)}</p>
    <div class="field"><label for="edit-title">Название</label><input id="edit-title" value="${esc(rule.title)}" required></div>
    <div class="field"><label for="edit-preset">Условие</label><select id="edit-preset">${trafficOptions(view,selected)}</select></div>
    <div class="field" id="edit-match-wrap"><label for="edit-match">Домены, адреса, порты или условие nDPI</label><input id="edit-match" value="${esc(service ? '' : rule.match || '')}"></div>
    <div class="field"><label for="edit-exit">Выход</label><select id="edit-exit">${xopts(rule.exit)}</select></div>
    <label><input type="checkbox" id="edit-disabled"${rule.disabled ? ' checked' : ''}> Правило отключено</label>
    <div class="row"><button class="p" type="submit">Применить</button></div></form>`);
  const updateMatch = () => { $('edit-match-wrap').hidden = !!$('edit-preset').value; $('edit-match').required = !$('edit-preset').value; };
  $('edit-preset').onchange = updateMatch; updateMatch();
  $('edit-rule').onsubmit = async ev => {
    ev.preventDefault();
    rule.title = $('edit-title').value.trim();
    const title = setTraffic(view,draft,rule,$('edit-preset').value,$('edit-match').value);
    if (title && rule.title === previousTitle) rule.title = title;
    rule.exit = $('edit-exit').value;
    rule.disabled = $('edit-disabled').checked;
    if (await saveRT(draft)) closeModal();
  };
}
function editGlobalEgress(R, profileId, setDefault = true) {
  const draft = RT(R), policy = draft.global || {order:[], mode:'adaptive', ifDown:'block'};
  const ids = R.exits.filter(e => e.id !== 'block');
  modal(`<div class="sec">Глобальная политика</div><form id="edit-global">
    <div class="field"><label for="global-order">ID выходов в порядке приоритета</label><input id="global-order" required value="${esc(policy.order.join(', '))}"><p>${ids.map(e => `${esc(e.name)} — <code>${esc(e.id)}</code>`).join(' · ')}</p></div>
    <div class="field"><label for="global-mode">Режим</label><select id="global-mode">${Object.entries(globalModes).map(([id,n]) => `<option value="${id}"${policy.mode === id ? ' selected' : ''}>${n}</option>`).join('')}</select></div>
    <div class="field"><label for="global-failure">Если выбранные выходы недоступны</label><select id="global-failure"><option value="block">Блокировать</option><option value="direct"${policy.ifDown === 'direct' ? ' selected' : ''}>Напрямую</option></select></div>
    <div class="field" id="global-country-field"><label for="global-country">Код страны ISO</label><input id="global-country" value="${esc(policy.country || '')}" maxlength="2" placeholder="DE"><p>Трафик разрешён только через выходы с подтверждённой страной.</p></div>
    <label id="global-auto-field"><input type="checkbox" id="global-auto-apps"${policy.autoApps ? ' checked' : ''}> Выявлять проблемные приложения по DNS и снимкам потоков</label>
    ${profileId ? `<label><input type="checkbox" id="global-default"${setDefault ? ' checked' : ''}> Сделать выходом по умолчанию для профиля «${esc(R.profiles.find(p => p.id === profileId).name)}»</label>` : ''}
    <div class="row"><button class="p" type="submit">Применить</button></div></form>`);
  const geoMode = () => {
    const strict = $('global-mode').value === 'geo';
    $('global-auto-field').hidden = $('global-mode').value !== 'adaptive';
    $('global-country-field').hidden = !strict;
    $('global-country').required = strict;
    $('global-failure').disabled = strict;
    if (strict) $('global-failure').value = 'block';
  };
  $('global-mode').onchange = geoMode;
  geoMode();
  $('edit-global').onsubmit = async ev => {
    ev.preventDefault();
    draft.global = {order: $('global-order').value.split(',').map(x => x.trim()).filter(Boolean), mode: $('global-mode').value, ifDown: $('global-failure').value};
    if (draft.global.mode === 'geo') draft.global.country = $('global-country').value.trim().toUpperCase();
    if (draft.global.mode === 'adaptive' && $('global-auto-apps').checked) draft.global.autoApps = true;
    if ($('global-default')?.checked) draft.profiles.find(p => p.id === profileId).rules.at(-1).exit = 'global';
    if (await saveRT(draft)) closeModal();
  };
}
function importExportRoutes(R) {
  const draft = RT(R);
  modal(`<div class="sec">Импорт и экспорт правил</div><form id="routes-import"><div class="field"><label for="routes-json">Политики в формате JSON</label><textarea id="routes-json" rows="12"></textarea></div>
    <pre id="route-preview" aria-live="polite" hidden></pre>
    <div class="row"><button type="button" id="route-validate">Проверить</button><button type="submit" class="p">Применить</button></div></form>`);
  $('routes-json').value = JSON.stringify(draft, null, 2);
  const parse = () => {
    try { return JSON.parse($('routes-json').value); }
    catch (e) { toast(e.message, true); return null; }
  };
  const preview = $('route-preview'), input = $('routes-json');
  input.oninput = () => { preview.hidden = true; };
  $('route-validate').onclick = async () => {
    const text = input.value, routes = parse();
    preview.hidden = true;
    if (!routes) return;
    const plan = await post('routes/validate', {routes, revision:R.revision, preview:'1'});
    if (!plan || plan.version !== 1 || !preview.isConnected || text !== input.value) return;
    const labels = {manual:'Условие', service:'Сервис', preset:'Набор', application:'Приложение', dpi:'nDPI', default:'Всё остальное'};
    preview.textContent = ['Правила прошли проверку · ' + plan.revision.slice(0,10),
      'Указанные выходы по профилям и устройствам. Личные правила имеют приоритет.',
      ...plan.rules.map(r => [r.scope, r.id, labels[r.kind], r.condition, r.disabled ? 'Выключено' : '→ '+r.exit].filter(Boolean).join(' · '))].join('\n');
    preview.hidden = false;
  };
  $('routes-import').onsubmit = async ev => {
    ev.preventDefault(); const routes = parse();
    if (routes && await post('routes', {routes, revision:R.revision})) closeModal();
  };
}
function curve(x1, y1, x2, y2) { const m = (x1 + x2) / 2; return `M${x1} ${y1} C${m} ${y1} ${m} ${y2} ${x2} ${y2}`; }
function wires() {
  const svg = $('wires'); if (!svg || PAGE !== 'routes') return;
  const box = $('scheme').getBoundingClientRect(), me = $('me').getBoundingClientRect(), { P, list } = ruleList();
  const live = S.routes.clients.some(x => x.profile === P.id && x.on); let out = '';
  list.forEach((x, k) => {
    const re = document.querySelector(`[data-rule="${k}"]`), port = document.querySelector(`[data-port="${k}"]`), xe = document.querySelector(`[data-exit="${x.r.eff}"]`); if (!re || !port || !xe) return;
    const a = re.getBoundingClientRect(), pt = port.getBoundingClientRect(), b = xe.getBoundingClientRect(), col = (S.routes.exits.find(e => e.id === x.r.eff) || {}).color;
    const px = pt.left + pt.width / 2 - box.left, py = pt.top + pt.height / 2 - box.top;
    out += `<path d="${curve(me.right - box.left, me.top + 24 - box.top, a.left - box.left, a.top + a.height / 2 - box.top)}" fill="none" stroke="var(--border)" stroke-width="1.5"/>`;
    if (x.r.eff !== x.r.exit) { const o = document.querySelector(`[data-exit="${x.r.exit}"]`); if (o) { const ob = o.getBoundingClientRect(); out += `<path d="${curve(px, py, ob.left - box.left, ob.top + 20 - box.top)}" fill="none" stroke="var(--bad)" stroke-width="1" stroke-dasharray="4 5" opacity=".7"/>`; } }
    const d = curve(px, py, b.left - box.left, b.top + 20 - box.top);
    out += `<path d="${d}" fill="none" stroke="${col}" stroke-width="${x.r.state === 'ok' ? 1.5 : 2.5}" opacity=".45"/>` + (x.r.eff !== 'block' && live ? `<path class="flowline" d="${d}" fill="none" stroke="${col}" stroke-width="3"/>` : '');
  });
  svg.innerHTML = out + '<path id="tmpw" fill="none" stroke="var(--ok)" stroke-width="2" stroke-dasharray="6 4"/>';
}
window.addEventListener('resize', wires);
document.addEventListener('dragstart', ev => { const d = ev.target.closest && ev.target.closest('[data-drag]'); if (!d) return; DRAG = { type: d.dataset.drag, ip: d.dataset.ip, k: +d.dataset.k }; ev.dataTransfer.effectAllowed = 'move'; try { ev.dataTransfer.setData('text/plain', 'vg'); if (DRAG.type === 'rule') ev.dataTransfer.setDragImage(d.closest('.rule'), 20, 20); } catch (e) {} });
function dropTarget(ev) { if (!DRAG) return null; if (DRAG.type === 'client') return ev.target.closest('[data-drop]'); const r = ev.target.closest('[data-rule]'), l = ruleList().list; return r && +r.dataset.rule !== DRAG.k && l[+r.dataset.rule].sc === l[DRAG.k].sc ? r : null; }
document.addEventListener('dragover', ev => { const t = dropTarget(ev); document.querySelectorAll('.over').forEach(e => { if (e !== t) e.classList.remove('over'); }); if (t) { ev.preventDefault(); t.classList.add('over'); } });
document.addEventListener('drop', ev => {
  const t = dropTarget(ev); if (!t) return; ev.preventDefault(); const rt = RT(), d = DRAG; DRAG = null;
  if (d.type === 'client') { const row = rt.lan?.[d.ip]; if (row?.type === 'device') { row.profile = t.dataset.drop; delete rt.clients[d.ip]; } else { if (rt.clients[d.ip] === t.dataset.drop) return; rt.clients[d.ip] = t.dataset.drop; } SELP = t.dataset.drop; SELC = ''; saveRT(rt); return; }
  const { P, list } = ruleList(), x = list[d.k], a = x.sc === 'o' ? rt.overrides[SELC] : rt.profiles.find(p => p.id === P.id).rules; let to = list[+t.dataset.rule].i; const r = a.splice(x.i, 1)[0];
  if (x.i < to) to--; if (x.sc === 'p') to = Math.min(to, a.length - 1); a.splice(to, 0, r); saveRT(rt, true);
});
document.addEventListener('dragend', () => { DRAG = null; document.querySelectorAll('.over').forEach(e => e.classList.remove('over')); });
document.addEventListener('pointerdown', ev => { const p = ev.target.closest && ev.target.closest('.port'); if (!p) return; ev.preventDefault(); const b = p.getBoundingClientRect(); WIRE = { k: +p.dataset.port, x: b.left + b.width / 2, y: b.top + b.height / 2 }; });
document.addEventListener('pointermove', ev => {
  if (!WIRE) return; const box = $('scheme').getBoundingClientRect(), tmp = $('tmpw'); if (tmp) tmp.setAttribute('d', curve(WIRE.x - box.left, WIRE.y - box.top, ev.clientX - box.left, ev.clientY - box.top));
  const el = document.elementFromPoint(ev.clientX, ev.clientY), x = el && el.closest('[data-exit]'); document.querySelectorAll('.hot').forEach(e => { if (e !== x) e.classList.remove('hot'); }); if (x) x.classList.add('hot');
});
document.addEventListener('pointerup', ev => {
  if (!WIRE) return; const el = document.elementFromPoint(ev.clientX, ev.clientY), x = el && el.closest('[data-exit]'), k = WIRE.k; WIRE = null;
  const { P, list } = ruleList(), it = list[k]; if (!x || !it || it.r.exit === x.dataset.exit) { LASTKEY = ''; render(); return; }
  const rt = RT(); (it.sc === 'o' ? rt.overrides[SELC] : rt.profiles.find(p => p.id === P.id).rules)[it.i].exit = x.dataset.exit; saveRT(rt);
});
