// Keep each rule separate even when several rules share the same priority.
// Only copy counts and priorities. Socket details stay outside the summary.
function ruleEvidence({priority, earlierLookups, check}) {
  const sample = check?.sample;
  const legacy = check?.socket?.sameTable;
  const same = sample?.sameTable ?? Number(legacy === true);
  const different = sample?.differentTable ?? Number(legacy === false);
  const answered = same + different;
  const attempted = sample?.attempted ?? null;
  const eligible = sample?.eligible ?? null;
  let status;
  if (!check) status = 'notChecked';
  else if (answered) {
    if (!sample || eligible === null) status = 'unknownCoverage';
    else status = answered < eligible ? 'partial' : 'complete';
  } else if (check.socketsSeen == null) status = 'unavailable';
  else if (check.socketsSeen === 0) status = 'none';
  else if (eligible === 0) status = 'noEligible';
  else status = 'unresolved';
  return {
    priority: priority ?? null, earlierLookups: earlierLookups ?? [],
    controlSameTable: check?.control?.sameTable ?? null,
    status, eligible, attempted, answered, different: answered ? different : null,
    unanswered: attempted === null ? null : attempted - answered,
    notAttempted: eligible === null || attempted === null ? null : eligible - attempted
  };
}

// Evidence from a single snapshot. G1 requires a separate restore and review.
export function readiness(report) {
  const { inventory: info, clientPaths: sample, routingIPv4: v4, routingIPv6: v6 } = report;
  if (report.simulation || !info) return null;
  const rows = sample?.status === 'sample' ? sample.flows || [] : [];
  const groups = new Map(), paths = {};
  for (const role of ['lan', 'wg']) {
    const flows = rows.filter(r => r.ingress === role && r.family === 4);
    paths[role] = {
      configured: sample?.ingress?.includes(role) ?? null,
      observed: flows.length,
      matched: flows.filter(r => r.policyInterfaceMatches === true).length,
      different: flows.filter(r => r.policyInterfaceMatches === false).length,
      unknown: flows.filter(r => r.policyInterfaceMatches == null).length,
      pinDifferent: flows.filter(r => r.pinInterfaceMatches === false).length,
      noReplySeen: flows.filter(r => !r.returnPairs && !r.otherReturnPairs).length
    };
    for (const row of flows) {
      if (!row.profile || !row.endpoint) continue;
      const key = row.profile + '/' + row.endpoint;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    }
  }
  const paired = report.pairCheck;
  const transports = {tcp:{common:0, verified:0}, udp:{common:0, verified:0}};
  const stun = paired?.udpRequested ? {
    lan:rows.some(r => r.ingress === 'lan' && r.stunTarget),
    wg:rows.some(r => r.ingress === 'wg' && r.stunTarget),
    common:0, verified:0
  } : null;
  const comparison = { same: 0, different: 0, unknown: 0 };
  for (const group of groups.values()) {
    if (new Set(group.map(r => r.ingress)).size !== 2) continue;
    const counts = transports[group[0].protocol];
    if (counts) {
      counts.common++;
      const isSTUN = stun && group.every(r => r.stunTarget && r.protocol === 'udp');
      if (isSTUN) stun.common++;
      if ((!paired || (paired.lanStarted && paired.wgStarted)) &&
          new Set(group.map(r => r.currentPolicy)).size === 1 &&
          new Set(group.map(r => r.observedInterface)).size === 1 &&
          group.every(r => r.currentPolicy && r.policyInterfaceMatches === true &&
            r.observedInterface && !['shared','other'].includes(r.observedInterface) &&
            (!r.pinnedExit || (r.pinnedExit === r.currentPolicy && r.pinInterfaceMatches === true)) &&
            r.returnPairs > 0 && !r.otherReturnPairs)) {
        counts.verified++;
        if (isSTUN) stun.verified++;
      }
    }
    if (group.some(r => !r.currentPolicy)) comparison.unknown++;
    else if (new Set(group.map(r => r.currentPolicy)).size === 1) comparison.same++;
    else comparison.different++;
  }
  const byRule = v4?.markRules?.filter(r => r.check || r.patternOwners?.length).map(ruleEvidence) ?? null;
  const checks = byRule?.filter(r => r.status !== 'notChecked');
  const listeners = info.network?.nfqueue?.listeners;
  return {
    decision: 'open',
    sameBinary: info.sameBinary ?? null,
    pending: info.pendingFiles ? Object.values(info.pendingFiles).some(Boolean) : null,
    routeHelper: info.recovery?.routeHelper ?? null,
    otherTimers: info.activeTimers?.other ?? null,
    sample: sample?.status || 'notRequested',
    limited: sample?.status === 'sample' ? !!(sample.drops || sample.capped || sample.truncated || sample.unavailable?.length) : null,
    paths, comparison, transports, stun,
    pairedStarted: paired ? !!(paired.lanStarted && paired.wgStarted) : null,
    exportRecorded: !!report.lastConfigExport || report.lastVerifiedConfigCopy?.mode === 'encryptedExport',
    archiveChecked: !!report.lastVerifiedArchive,
    archiveMatchesLastExport: report.lastVerifiedArchive?.matchesLastExport ?? null,
    ipv4: {
      overlappingMarks: v4?.overlappingMarks ?? null,
      byRule,
      controlDifferent: checks?.filter(c => c.controlSameTable === false).length ?? null,
      socketDifferent: checks?.some(c => c.answered) ? checks.reduce((n,c) => n + (c.different ?? 0), 0) : null,
      withoutSocketResult: checks?.filter(c => !c.answered).length ?? null
    },
    ipv6: {
      observed: rows.filter(r => r.family === 6).length,
      sharedLANExcluded: sample?.sharedLAN ?? null,
      overlappingRules: v6?.rules?.filter(r => r.earlierLookups?.length).length ?? null
    },
    queue208: listeners?.queues?.find(q => q.number === 208)?.service?.verified === true ? 'unitVerified' : 'unconfirmed',
    noNewPrivileges: info.service?.noNewPrivs ?? null,
    copy: report.lastVerifiedConfigCopy?.mode || 'noRecord'
  };
}

export function readinessText(g) {
  if (!g) return '';
  const lines = ['G1 открыт. Для решения нужны проверка восстановления на отдельной системе и архитектурная ревизия.'];
  if (g.sameBinary !== true || g.pending !== false || g.routeHelper !== 'matches') {
    lines.push('Проверьте совпадение бинарника, незавершённые операции и обработчик восстановления.');
  }
  if (g.otherTimers || g.queue208 === 'unitVerified') {
    lines.push('Сверьте назначение дополнительных служб в блоке локальных имён.');
  }
  if (g.sample !== 'sample') lines.push('Для сравнения LAN и WG нужен отчёт с путями клиентов во время трафика.');
  else {
    for (const [role, p] of Object.entries(g.paths)) {
      if (p.configured === false) continue;
      lines.push(role.toUpperCase() + ' IPv4 · ' + (p.observed ?
        'совпадений выхода с текущей политикой ' + p.matched + ' из ' + p.observed +
        ', расхождений ' + p.different + ', без оценки ' + p.unknown +
        ', расхождений с закреплением ' + p.pinDifferent + ', без замеченного ответа ' + p.noReplySeen : 'нет наблюдений') + '.');
    }
    const c = g.comparison;
    if (g.pairedStarted === false) lines.push('Один из браузеров не получил команду старта. Создайте новые ссылки.');
    if (g.paths.lan.configured && g.paths.wg.configured) {
      for (const [proto, count] of Object.entries(g.transports)) {
        lines.push(proto.toUpperCase() + ' · ' + (count.common ?
          'совпали политика, интерфейс и двусторонний путь для ' + count.verified + ' из ' + count.common + ' общих назначений.' :
          'нет общих назначений для оценки.'));
      }
      if (g.stun) {
        const seen = flag => flag ? 'виден' : 'не замечен';
        lines.push('Путь к цели STUN · LAN ' + seen(g.stun.lan) + ', WG ' + seen(g.stun.wg) +
          '. Подтверждено общих двусторонних путей · ' + g.stun.verified + ' из ' + g.stun.common + '.');
      }
      lines.push(c.same + c.different + c.unknown ?
        'LAN и WG в одном профиле для одинаковых адреса, протокола и порта · одинаковый выход по политике ' +
        c.same + ', разные выходы ' + c.different + ', недостаточно данных ' + c.unknown +
        '. При расхождениях проверьте персональные правила.' :
        'Нет общих назначений LAN и WG в одном профиле. Повторите через «Сравнить маршруты LAN и WG».');
    }
    lines.push('IPv6 · потоков ' + g.ipv6.observed + '.' +
      (g.ipv6.sharedLANExcluded ? ' На общем интерфейсе LAN/WAN источник IPv6 нельзя надёжно определить.' : ''));
    if (g.limited) lines.push('Выборка неполная. Повторите замер для подтверждения.');
  }
  for (const r of g.ipv4.byRule || []) {
    const prefix = 'IPv4 · правило ' + (r.priority ?? 'без номера') + '. ';
    if (r.controlSameTable === false) {
      lines.push(prefix + 'Контрольный запрос выбрал другую таблицу.' +
        (r.earlierLookups.length ? ' Сверьте более ранние правила ' + r.earlierLookups.join(', ') + '.' : ''));
    }
    const reason = {
      notChecked: 'Проверка для этой метки не выполнялась.',
      unavailable: 'Список сокетов недоступен.',
      none: 'Сокеты с этой меткой не замечены. Повторите замер во время подключения.',
      noEligible: 'Нет подходящих подключённых сокетов.',
      unresolved: 'Не удалось определить таблицу по параметрам сокетов.'
    }[r.status];
    if (reason) lines.push(prefix + reason);
    else if (r.different || r.status !== 'complete') {
      const total = r.eligible === null ? ' (объём выборки неизвестен)' : ' из ' + r.eligible;
      lines.push(prefix + 'Сокетов с результатом · ' + r.answered + total + ', расхождений · ' + r.different + '.');
    }
  }
  if (g.ipv6.overlappingRules) lines.push('Правил IPv6 с пересечением меток · ' + g.ipv6.overlappingRules + '.');
  if (g.noNewPrivileges === false) lines.push('У процесса выключен NoNewPrivs. Нужна проверка службы.');
  if (!g.archiveChecked) {
    if (g.exportRecorded) lines.push('Выберите скачанный файл в разделе «Проверить сохранённый архив».');
    else lines.push('Для проверки сохранённого файла скачайте зашифрованную копию по HTTPS или через локальный SSH-туннель и проверьте архив.');
  } else if (g.archiveMatchesLastExport === false) {
    lines.push('Проверенный архив отличается от последнего экспорта. Выберите последний скачанный файл и повторите проверку.');
  } else if (g.archiveMatchesLastExport === null) {
    lines.push('Архив совместим, но сравнение недоступно. Для сверки скачайте и проверьте копию без перезапуска агента.');
  } else {
    lines.push('Файл совпадает с последним экспортом. Проверьте восстановление на отдельной системе с той же версией VpnGuard.');
  }
  return lines.join('\n');
}
