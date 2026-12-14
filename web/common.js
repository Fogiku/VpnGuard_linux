export const $ = id => document.getElementById(id);
export const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const rate = b => b >= 1e6 ? (b / 1e6).toFixed(1).replace('.', ',') + ' Мбит/с' : b > 0 && b < 1000 ? (b < 1 ? 'менее 1' : Math.round(b)) + ' бит/с' : Math.round((b || 0) / 1e3) + ' кбит/с';
export const displayDate = value => value ? new Date(value).toLocaleString('ru-RU') : '—';
export const stateLabel = (labels, state) => labels[state] || state || '—';
export const uid = p => p + Date.now().toString(36) + Math.floor(Math.random() * 99);
