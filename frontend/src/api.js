const BASE_URL = 'http://127.0.0.1:8000';

async function request(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail ? JSON.stringify(body.detail) : `Request failed: ${res.status}`);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  models: () => request('/models'),
  status: () => request('/status'),
  config: () => request('/config'),
  events: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/events${qs ? `?${qs}` : ''}`);
  },
  event: (id) => request(`/events/${id}`),
  statistics: () => request('/statistics'),
  spoofingStatus: (limit = 20) => request(`/spoofing/status?limit=${limit}`),
  detect: (features) => request('/detect', { method: 'POST', body: JSON.stringify(features) }),
  packetDetect: (packet) => request('/packet/detect', { method: 'POST', body: JSON.stringify(packet) }),
};

export const SEVERITY_COLOR = {
  NORMAL: 'var(--signal-cyan)',
  LOW: 'var(--signal-cyan)',
  MEDIUM: 'var(--signal-amber)',
  HIGH: 'var(--signal-red)',
  CRITICAL: 'var(--signal-red)',
};

export const DECISION_COLOR = {
  ALLOW: 'var(--signal-cyan)',
  ALERT: 'var(--signal-amber)',
  BLOCK: 'var(--signal-red)',
};
