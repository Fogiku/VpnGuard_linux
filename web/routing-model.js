export function routeServices(view) {
  return {...view.serviceTemplates, ...view.configuration.services};
}
export function serviceList(view) {
  return Object.entries(routeServices(view)).sort(([,a],[,b]) => a.name.localeCompare(b.name, 'ru'));
}
export function ruleService(rule, services) {
  const match = (rule.match || '').trim();
  return match.startsWith('service:') ? services?.[match.slice(8)] : null;
}
export function serviceSummary(s) {
  return `Доменов · ${s.domains?.length || 0} / IPv4 и сетей · ${s.addresses?.length || 0} / ${s.ports?.length ? s.ports.join(', ') : 'Все порты'}`;
}
export function setTraffic(view, draft, rule, value, manual) {
  if (value.startsWith('service:')) {
    const id = value.slice(8);
    draft.services ||= {};
    if (!Object.hasOwn(draft.services,id)) draft.services[id] = {...structuredClone(view.serviceTemplates[id]), templateVersion:view.catalogVersion};
    rule.match = value;
    rule.preset = '';
    return draft.services[id].name;
  }
  rule.preset = value;
  rule.match = value ? '' : manual.trim();
  return view.presets.find(p => p.id === value)?.title;
}
export function serviceUsage(model) {
  const links = new Map();
  function count(owner, rules) {
    for (const r of rules) {
      const match = r.match?.trim();
      if (!match?.startsWith('service:')) continue;
      const id = match.slice(8);
      if (!links.has(id)) links.set(id, []);
      links.get(id).push(owner+' · '+r.title+(r.disabled ? ' (отключено)' : ''));
    }
  }
  for (const p of model.profiles) count(p.name, p.rules);
  for (const [ip,rules] of Object.entries(model.overrides || {})) count(ip,rules);
  return links;
}

export function serviceDifferences(saved, template) {
  const changes = [];
  for (const field of ['domains','addresses','ports']) {
    const current = new Set(saved[field] || []), next = new Set(template[field] || []);
    for (const value of current) if (!next.has(value)) changes.push('− '+value);
    for (const value of next) if (!current.has(value)) changes.push('+ '+value);
  }
  if (saved.name !== template.name) changes.push(saved.name+' → '+template.name);
  return changes;
}

// Display priority conflicts in effective order, including common live DNS addresses.
// This is an overlap warning, not proof of application identity.
export function earlierRouteMatches(list, presets, services, commonIPs = {}) {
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
      if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(token) &&
          octets.every(n => n <= 255) && Number(bits) <= 32) {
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
export function routeGroups(view) {
  if (!view.configuration?.global || view.profiles.some(p => p.id === 'global') ||
      !view.clients.some(x => x.profile === 'global')) return view.profiles;
  return [...view.profiles, {id:'global', name:'Глобальная политика', inherited:true, rules:[]}];
}
export function routeClientLabel(client) {
  return client.name && client.name !== client.ip ? client.name + ' · ' + client.ip : client.ip;
}
export function removeRouteProfile(rt, id) {
  const remaining = rt.profiles.filter(p => p.id !== id);
  if (!remaining.length || remaining.length === rt.profiles.length) return;
  rt.profiles = remaining;
  const target = remaining[0].id;
  for (const [ip, profile] of Object.entries(rt.clients || {})) {
    if (profile === id) rt.clients[ip] = target;
  }
  for (const row of Object.values(rt.lan || {})) {
    if (row.profile === id) row.profile = target;
  }
}

// A promotion only edits the open draft. An observed hostname must never
// implicitly authorize all of its subdomains.
export function promoteObservation(text, value, field) {
  const values = new Set(text.toLowerCase().split(/[\s,]+/).filter(Boolean));
  if (value) values.add((field === 'domains' ? 'full:' : '') + value.toLowerCase());
  return [...values].join('\n');
}
