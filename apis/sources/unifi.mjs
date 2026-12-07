// UniFi Threat Management — UniFi OS console (UDM Pro, UCG, UDR)
// Pulls IDS/IPS events and alarms from the local controller API.
//
// STATUS: draft, not yet tested against a live UDM Pro. The endpoints are the
// undocumented internal API (the official Integration API has no threat events),
// so field names can shift between Network releases. Parsing is defensive.
//
// Auth (preferred first):
//   UNIFI_API_KEY       key from Settings > Control Plane > Integrations (sent as X-API-KEY).
//                       Community tools report it works on /proxy/network/api/* with
//                       UniFi OS 4.x / Network 9.x+; Ubiquiti doesn't document it there.
//   UNIFI_USERNAME /    fallback: local, view-only admin (cloud accounts with MFA will
//   UNIFI_PASSWORD      not work). Used if no key is set, or if the key is refused.
//
// Env:
//   UNIFI_HOST          https://192.168.1.1  (console address, no trailing slash)
//   UNIFI_SITE          default: "default"
//   UNIFI_LOOKBACK_HOURS default: 24
//   UNIFI_CA_CERT       optional path to the console's certificate (PEM)
//   UNIFI_INSECURE_TLS  "true" to accept the console's self-signed cert (LAN only)

import https from 'node:https';
import { readFileSync } from 'node:fs';

function cfg() {
  return {
    host: (process.env.UNIFI_HOST || '').replace(/\/+$/, ''),
    apiKey: process.env.UNIFI_API_KEY || '',
    username: process.env.UNIFI_USERNAME || '',
    password: process.env.UNIFI_PASSWORD || '',
    site: process.env.UNIFI_SITE || 'default',
    lookbackHours: parseInt(process.env.UNIFI_LOOKBACK_HOURS) || 24,
    caPath: process.env.UNIFI_CA_CERT || null,
    insecure: process.env.UNIFI_INSECURE_TLS === 'true',
  };
}

// Minimal HTTPS client: Node's built-in fetch cannot take a custom CA or
// skip verification without the undici package, and we keep zero deps.
function request(c, method, path, { body, cookie, csrf, apiKey } = {}) {
  const url = new URL(c.host + path);
  const payload = body ? JSON.stringify(body) : null;
  const headers = { Accept: 'application/json' };
  if (payload) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = Buffer.byteLength(payload); }
  if (cookie) headers.Cookie = cookie;
  if (csrf) headers['X-CSRF-Token'] = csrf;
  if (apiKey) headers['X-API-KEY'] = apiKey;

  const agentOpts = { rejectUnauthorized: !c.insecure };
  if (c.caPath) agentOpts.ca = readFileSync(c.caPath);

  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, headers, agent: new https.Agent(agentOpts), timeout: 15000 }, res => {
      let data = '';
      res.on('data', d => (data += d));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(data); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, json });
      });
    });
    req.on('timeout', () => req.destroy(new Error('UniFi request timed out')));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function login(c) {
  const res = await request(c, 'POST', '/api/auth/login', {
    body: { username: c.username, password: c.password, remember: false },
  });
  if (res.status !== 200) throw new Error(`UniFi login failed (HTTP ${res.status})`);
  const setCookie = [].concat(res.headers['set-cookie'] || []);
  const cookie = setCookie.map(s => s.split(';')[0]).join('; ');
  const csrf = res.headers['x-csrf-token'] || res.headers['x-updated-csrf-token'] || null;
  if (!cookie) throw new Error('UniFi login returned no session cookie');
  return { cookie, csrf };
}

async function logout(c, session) {
  if (!session?.cookie) return; // API-key sessions have nothing to close
  try { await request(c, 'POST', '/api/auth/logout', session); } catch {}
}

async function fetchThreats(c, session, start, end) {
  const base = `/proxy/network/api/s/${encodeURIComponent(c.site)}`;
  return Promise.all([
    request(c, 'POST', `${base}/stat/ips/event`, { ...session, body: { start, end, _limit: 500 } }),
    request(c, 'GET', `${base}/list/alarm?archived=false`, session),
  ]);
}

function normalizeIps(e) {
  return {
    time: e.timestamp ? new Date(e.timestamp).toISOString() : (e.time ? new Date(e.time).toISOString() : null),
    signature: e.inner_alert_signature || e.msg || 'unknown signature',
    category: e.inner_alert_category || e.catname || 'uncategorized',
    severity: e.inner_alert_severity ?? null, // Suricata: 1 = high, 3 = low
    action: (e.inner_alert_action || e.action || 'unknown').toLowerCase(),
    srcIp: e.src_ip || null,
    srcPort: e.src_port ?? null,
    srcCountry: e.srcipCountry || e.src_ip_country || null,
    dstIp: e.dest_ip || e.dst_ip || null,
    dstPort: e.dest_port ?? e.dst_port ?? null,
    proto: e.proto || null,
  };
}

function topN(items, key, n = 5) {
  const counts = new Map();
  for (const i of items) { const k = i[key]; if (k) counts.set(k, (counts.get(k) || 0) + 1); }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([value, count]) => ({ value, count }));
}

export async function briefing() {
  const c = cfg();
  const hasCreds = !!(c.username && c.password);
  if (!c.host || (!c.apiKey && !hasCreds)) {
    return { configured: false, events: [], signals: ['UniFi not configured (set UNIFI_HOST and UNIFI_API_KEY, or UNIFI_USERNAME/UNIFI_PASSWORD)'] };
  }

  const end = Date.now();
  const start = end - c.lookbackHours * 3600000;
  const denied = r => r.status === 401 || r.status === 403;

  let session = null;
  let authMode = 'api-key';
  let ips, alarms;

  if (c.apiKey) {
    [ips, alarms] = await fetchThreats(c, { apiKey: c.apiKey }, start, end);
    if (denied(ips) && !hasCreds) {
      throw new Error(`UniFi refused the API key on the IPS endpoint (HTTP ${ips.status}). This console may not accept keys on the internal API; set UNIFI_USERNAME/UNIFI_PASSWORD as a fallback.`);
    }
  }
  if (!c.apiKey || denied(ips)) {
    authMode = c.apiKey ? 'login (API key refused)' : 'login';
    session = await login(c);
  }

  try {
    if (session) [ips, alarms] = await fetchThreats(c, session, start, end);
    if (denied(ips)) throw new Error(`UniFi denied IPS read (HTTP ${ips.status}); check account role`);

    const events = (ips.json?.data || []).map(normalizeIps).sort((a, b) => (b.time || '').localeCompare(a.time || ''));
    const blocked = events.filter(e => e.action.includes('block') || e.action.includes('drop')).length;
    const alarmList = (alarms.json?.data || []).map(a => ({
      time: a.datetime || (a.time ? new Date(a.time).toISOString() : null),
      key: a.key || null,
      msg: a.msg || '',
    }));

    return {
      configured: true,
      authMode,
      site: c.site,
      lookbackHours: c.lookbackHours,
      totalEvents: events.length,
      blocked,
      alerted: events.length - blocked,
      highSeverity: events.filter(e => e.severity === 1).length,
      topSignatures: topN(events, 'signature'),
      topSourceIps: topN(events, 'srcIp'),
      topCountries: topN(events, 'srcCountry'),
      recent: events.slice(0, 25),
      alarms: alarmList.slice(0, 25),
      signals: buildSignals(events, blocked, c.lookbackHours),
    };
  } finally {
    if (session) await logout(c, session);
  }
}

function buildSignals(events, blocked, hours) {
  const s = [];
  if (!events.length) { s.push(`No UniFi IDS/IPS events in the last ${hours}h`); return s; }
  s.push(`${events.length} UniFi IDS/IPS events in ${hours}h (${blocked} blocked)`);
  const high = events.filter(e => e.severity === 1).length;
  if (high) s.push(`${high} high-severity UniFi threat events`);
  const passed = events.length - blocked;
  if (passed) s.push(`${passed} threat events detected but not blocked; check IPS mode`);
  return s;
}

if (process.argv[1]?.endsWith('unifi.mjs')) {
  const data = await briefing();
  console.log(JSON.stringify(data, null, 2));
}
