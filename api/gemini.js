// api/gemini.js (v3 · Consolidado para Vercel Hobby <= 12 funciones serverless)
// Incluye en UN SOLO endpoint serverless:
//   1) Google Gemini IA v2 (texto, audio inlineData, visión comprobantes + anti-duplicado, sentimiento, function calling, cuotas por empresa)
//   2) ?service=bcv          → Tasa oficial BCV USD/EUR (ve.dolarapi.com + bcv.org.ve + cron diario + override manual)
//   3) ?service=webhooks-out → Webhooks salientes firmados HMAC-SHA256 hacia Make / n8n / Zapier / ERP (anti-SSRF)
//   4) ?service=saas-config  → Planes/cuotas por empresa, White-Label (resolve_host), datos bancarios VE, catálogo, /slash, routing/SLA y campañas
//
// Variables de entorno opcionales:
//   - GEMINI_API_KEY, GEMINI_DEFAULT_MODEL
//   - UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN
//   - AUTH_SESSION_SECRET

import crypto from "node:crypto";
import {
  ADMIN_ROLES,
  applyCors,
  authenticateRequest,
  cleanEnv,
  hasRedis,
  isOriginTrustedForMutation,
  isServerConfigured,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  CONFIG: "pulsedesk:gemini:config:v1",
  STATS: "pulsedesk:gemini:stats:v1",
  TENANT_STATS_PREFIX: "pulsedesk:gemini:tstats:v2:",
  TRAINING_PREFIX: "pulsedesk:ai:training:v1:",
  RECEIPTS_PREFIX: "pulsedesk:receipts:v1:",
  SAAS_TENANTS: "pulsedesk:saas:tenants:v1",
  BCV_RATE: "pulsedesk:bcv:current:v1",
  BCV_HISTORY: "pulsedesk:bcv:history:v1",
  WHOUT_HOOKS: "pulsedesk:whout:hooks:v1:",
  WHOUT_LOGS: "pulsedesk:whout:logs:v1:"
};

const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_RECEIPTS_PER_TENANT = 250;
const BCV_MAX_HISTORY = 90;
const BCV_STALE_MS = 6 * 60 * 60 * 1000;
const WHOUT_MAX_LOGS = 100;
const WHOUT_ALLOWED_EVENTS = [
  "chat.created", "chat.escalated", "receipt.pending", "receipt.duplicate",
  "card.created", "card.won", "card.status_changed",
  "quote.pdf_created", "campaign.sent", "bcv.updated"
];
const SAAS_ALLOWED_SECTIONS = new Set(["plan", "branding", "payments", "routing", "catalog", "quickReplies", "campaigns"]);

const mem =
  globalThis.__pfUnifiedGeminiMem ||
  (globalThis.__pfUnifiedGeminiMem = {
    config: null,
    stats: { totalCalls: 0, totalTokens: 0, lastCallAt: "", lastLatencyMs: 0, lastModel: "", lastError: "" },
    tenantStats: {},
    training: {},
    receipts: {},
    bcvCurrent: null,
    bcvHistory: [],
    whHooks: {},
    whLogs: {},
    saasTenants: {}
  });

function safeParse(raw, fb = null) {
  if (!raw) return fb;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fb; }
}

function sanitizeTenantId(id) {
  return String(id || "umbrella-tech").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 64) || "umbrella-tech";
}

function sanitizeModelName(name) {
  const s = String(name || "").trim().replace(/^models\//i, "");
  return (!s || !/^[a-zA-Z0-9._-]{3,80}$/.test(s)) ? "" : s;
}

function maskKey(k) {
  const s = String(k || "").trim();
  if (!s) return "";
  return s.length <= 10 ? "••••••••" : `${s.slice(0, 6)}••••${s.slice(-4)}`;
}

async function readJsonBody(req) {
  if (req && req.body && typeof req.body === "object") return req.body;
  if (req && typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (_) { return {}; }
  }
  if (req && typeof req.on === "function" && !req.readableEnded) {
    try {
      const chunks = [];
      let total = 0;
      for await (const ch of req) {
        total += ch.length;
        if (total > MAX_BODY_BYTES) return { __tooLarge: true };
        chunks.push(Buffer.isBuffer(ch) ? ch : Buffer.from(ch));
      }
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      return raw ? JSON.parse(raw) : {};
    } catch (_) { return {}; }
  }
  return {};
}

function parseDataUrl(dataUrl, fallbackMime = "application/octet-stream") {
  const s = String(dataUrl || "").trim();
  const m = s.match(/^data:([^;,]+)(?:;[^,]*)?;base64,(.+)$/i);
  if (!m) return null;
  const mimeType = String(m[1] || fallbackMime).trim().toLowerCase();
  const b64 = m[2].replace(/\s+/g, "");
  if (!b64) return null;
  const buf = Buffer.from(b64, "base64");
  if (!buf.length || buf.length > 4 * 1024 * 1024) return null;
  return { mimeType, base64: b64, buf, sha256: crypto.createHash("sha256").update(buf).digest("hex") };
}

async function fetchWithTimeout(url, opts = {}, ms = 7500) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), ms);
  try { return await fetch(url, { ...opts, signal: c.signal }); }
  finally { clearTimeout(t); }
}

// =============================================================================
// SUB-SERVICIO A: TASA OFICIAL BCV (?service=bcv)
// =============================================================================
async function bcvLoadCurrent() {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.BCV_RATE]), null);
      if (p && Number(p.usd) > 0) { mem.bcvCurrent = p; return p; }
    } catch (_) {}
  }
  return mem.bcvCurrent;
}
async function bcvLoadHistory() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.BCV_HISTORY, "0", String(BCV_MAX_HISTORY - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.bcvHistory = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.bcvHistory;
}
async function bcvSaveCurrent(rec) {
  mem.bcvCurrent = rec;
  if (hasRedis()) { try { await redisCmd(["SET", KEYS.BCV_RATE, JSON.stringify(rec)]); } catch (_) {} }
  const hist = await bcvLoadHistory();
  if (!hist.length || hist[0].dateKey !== rec.dateKey || Math.abs(Number(hist[0].usd) - Number(rec.usd)) > 0.0001 || hist[0].source !== rec.source) {
    hist.unshift(rec);
    const trimmed = hist.slice(0, BCV_MAX_HISTORY);
    mem.bcvHistory = trimmed;
    if (hasRedis()) {
      try {
        await redisCmd(["DEL", KEYS.BCV_HISTORY]);
        await redisCmd(["RPUSH", KEYS.BCV_HISTORY, ...trimmed.map((x) => JSON.stringify(x))]);
      } catch (_) {}
    }
  }
  return rec;
}
async function bcvFetchProviders() {
  try {
    const r = await fetchWithTimeout("https://ve.dolarapi.com/v1/dolares/oficial", { headers: { "User-Agent": "PulseFlow-Enterprise/33" } }, 6500);
    if (r.ok) {
      const d = await r.json().catch(() => ({}));
      const usd = Number(d && d.promedio);
      if (usd > 1 && usd < 100000) {
        let eur = 0;
        try {
          const er = await fetchWithTimeout("https://ve.dolarapi.com/v1/euros/oficial", { headers: { "User-Agent": "PulseFlow-Enterprise/33" } }, 4500);
          if (er.ok) {
            const ed = await er.json().catch(() => ({}));
            if (Number(ed && ed.promedio) > 1) eur = Number(ed.promedio);
          }
        } catch (_) {}
        return {
          usd: Math.round(usd * 10000) / 10000,
          eur: eur > 0 ? Math.round(eur * 10000) / 10000 : 0,
          source: "ve.dolarapi.com (Oficial BCV)",
          valueDate: d.fechaActualizacion || new Date().toISOString(),
          isManual: false
        };
      }
    }
  } catch (_) {}
  try {
    const r = await fetchWithTimeout("https://www.bcv.org.ve/", { headers: { "User-Agent": "PulseFlow-Enterprise/33" } }, 7500);
    if (r.ok) {
      const html = await r.text();
      const usdM = html.match(/id=["']dolar["'][\s\S]{0,400}?<strong>\s*([0-9.,]+)\s*<\/strong>/i);
      const eurM = html.match(/id=["']euro["'][\s\S]{0,400}?<strong>\s*([0-9.,]+)\s*<\/strong>/i);
      const parseVeNum = (s) => Number(String(s || "").replace(/\./g, "").replace(",", ".").trim());
      const usd = usdM ? parseVeNum(usdM[1]) : 0;
      const eur = eurM ? parseVeNum(eurM[1]) : 0;
      if (usd > 1 && usd < 100000) {
        return {
          usd: Math.round(usd * 10000) / 10000,
          eur: eur > 1 ? Math.round(eur * 10000) / 10000 : 0,
          source: "bcv.org.ve (Directo)",
          valueDate: new Date().toISOString(),
          isManual: false
        };
      }
    }
  } catch (_) {}
  return null;
}

async function handleBcvService(req, res, body, auth, isCron) {
  const persistence = hasRedis() ? "redis" : "memory";
  const action = String((req.query && req.query.action) || (body && body.action) || "rate").trim().toLowerCase();
  if (req.method === "GET") {
    if (action === "history") return res.status(200).json({ ok: true, persistence, history: await bcvLoadHistory() });
    let current = await bcvLoadCurrent();
    const force = (req.query && req.query.refresh === "1") || isCron;
    const isStale = !current || !current.updatedAtMs || (Date.now() - Number(current.updatedAtMs) > BCV_STALE_MS);
    if ((force || isStale) && (!current || !current.isManual || force)) {
      const fresh = await bcvFetchProviders();
      if (fresh) {
        current = await bcvSaveCurrent({ ...fresh, dateKey: new Date().toISOString().slice(0, 10), updatedAt: new Date().toISOString(), updatedAtMs: Date.now() });
      }
    }
    if (!current) return res.status(200).json({ ok: true, persistence, configured: false, rate: null, message: "BCV no disponible ahora; ingresa tasa manual." });
    return res.status(200).json({ ok: true, persistence, configured: true, rate: current });
  }
  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const isAdmin = !isServerConfigured().ok || (auth && ADMIN_ROLES.has(auth.user.role));
    if (action === "refresh") {
      const fresh = await bcvFetchProviders();
      if (!fresh) {
        const fb = await bcvLoadCurrent();
        return res.status(fb ? 200 : 502).json({ ok: Boolean(fb), refreshed: false, persistence, rate: fb, error: "Proveedores BCV sin respuesta; se conserva la última tasa." });
      }
      const saved = await bcvSaveCurrent({ ...fresh, dateKey: new Date().toISOString().slice(0, 10), updatedAt: new Date().toISOString(), updatedAtMs: Date.now(), updatedBy: auth ? auth.user.name : "Sync" });
      return res.status(200).json({ ok: true, refreshed: true, persistence, rate: saved });
    }
    if (action === "set_manual") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores pueden fijar la tasa manual." });
      const usd = Number(body.usd || body.rate || 0);
      const eur = Number(body.eur || body.eurRate || 0);
      if (!Number.isFinite(usd) || usd <= 0 || usd > 1000000) return res.status(400).json({ ok: false, error: "Tasa USD/Bs. inválida." });
      const saved = await bcvSaveCurrent({
        usd: Math.round(usd * 10000) / 10000,
        eur: eur > 0 ? Math.round(eur * 10000) / 10000 : 0,
        source: "Override manual (Admin)",
        isManual: true,
        dateKey: new Date().toISOString().slice(0, 10),
        valueDate: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        updatedAtMs: Date.now(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Admin"
      });
      return res.status(200).json({ ok: true, persistence, rate: saved });
    }
    return res.status(400).json({ ok: false, error: "Acción BCV no válida." });
  }
  return res.status(405).json({ ok: false, error: "Método no permitido." });
}

// =============================================================================
// SUB-SERVICIO B: WEBHOOKS SALIENTES MAKE / N8N / ZAPIER (?service=webhooks-out)
// =============================================================================
function isSafeWebhookUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return false;
    const h = u.hostname.toLowerCase();
    if (h === "localhost" || h === "0.0.0.0" || h.endsWith(".local") || h === "::1") return false;
    if (/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(h)) return false;
    return true;
  } catch (_) { return false; }
}
async function whLoadHooks(tid) {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", `${KEYS.WHOUT_HOOKS}${tid}`]), null);
      if (Array.isArray(p)) { mem.whHooks[tid] = p; return p; }
    } catch (_) {}
  }
  return mem.whHooks[tid] || [];
}
async function whSaveHooks(tid, list) {
  const trimmed = list.slice(0, 30);
  mem.whHooks[tid] = trimmed;
  if (hasRedis()) { try { await redisCmd(["SET", `${KEYS.WHOUT_HOOKS}${tid}`, JSON.stringify(trimmed)]); return "redis"; } catch (_) {} }
  return "memory";
}
async function whLoadLogs(tid) {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", `${KEYS.WHOUT_LOGS}${tid}`, "0", String(WHOUT_MAX_LOGS - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.whLogs[tid] = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.whLogs[tid] || [];
}
async function whPushLog(tid, entry) {
  const list = mem.whLogs[tid] || [];
  list.unshift(entry);
  mem.whLogs[tid] = list.slice(0, WHOUT_MAX_LOGS);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", `${KEYS.WHOUT_LOGS}${tid}`, JSON.stringify(entry)]);
      await redisCmd(["LTRIM", `${KEYS.WHOUT_LOGS}${tid}`, "0", String(WHOUT_MAX_LOGS - 1)]);
    } catch (_) {}
  }
}
async function deliverWebhook(hook, event, payloadObj, tid) {
  const envelope = { id: `evt_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`, event, tenantId: tid, timestamp: new Date().toISOString(), source: "PulseFlow Enterprise", data: payloadObj || {} };
  const bodyStr = JSON.stringify(envelope);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = hook.secret ? `sha256=${crypto.createHmac("sha256", String(hook.secret)).update(`${ts}.${bodyStr}`).digest("hex")}` : "";
  let lastStatus = 0, lastErr = "";
  for (let attempt = 1; attempt <= 2; attempt++) {
    const t0 = Date.now();
    try {
      const r = await fetchWithTimeout(hook.url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "PulseFlow-Webhooks/1.0", "X-PulseFlow-Event": event, "X-PulseFlow-Timestamp": ts, ...(sig ? { "X-PulseFlow-Signature": sig } : {}) },
        body: bodyStr
      }, 8000);
      lastStatus = r.status;
      if (r.ok) {
        const entry = { at: new Date().toISOString(), hookId: hook.id, hookName: hook.name, event, url: hook.url, status: r.status, ok: true, attempt, ms: Date.now() - t0 };
        await whPushLog(tid, entry);
        return entry;
      }
      lastErr = `HTTP ${r.status}`;
    } catch (e) {
      lastErr = e && e.name === "AbortError" ? "Timeout 8s" : ((e && e.message) || "Error de red");
    }
    if (attempt === 1) await new Promise((r) => setTimeout(r, 350));
  }
  const fail = { at: new Date().toISOString(), hookId: hook.id, hookName: hook.name, event, url: hook.url, status: lastStatus, ok: false, error: lastErr, attempt: 2 };
  await whPushLog(tid, fail);
  return fail;
}

async function handleWebhooksOutService(req, res, body, auth) {
  const persistence = hasRedis() ? "redis" : "memory";
  const tid = sanitizeTenantId((req.query && req.query.tenantId) || (body && body.tenantId) || "umbrella-tech");
  const action = String((req.query && req.query.action) || (body && body.action) || "list").trim().toLowerCase();
  const isAdmin = !isServerConfigured().ok || (auth && ADMIN_ROLES.has(auth.user.role));

  if (req.method === "GET") {
    if (action === "logs") return res.status(200).json({ ok: true, persistence, logs: await whLoadLogs(tid) });
    const hooks = (await whLoadHooks(tid)).map((h) => ({ ...h, secret: h.secret ? "••••••••" : "", hasSecret: Boolean(h.secret) }));
    return res.status(200).json({ ok: true, persistence, allowedEvents: WHOUT_ALLOWED_EVENTS, hooks });
  }
  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    if (action === "save") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const url = String(body.url || "").trim();
      if (!isSafeWebhookUrl(url)) return res.status(400).json({ ok: false, error: "URL inválida o privada (usa HTTPS pública de Make, n8n o Zapier)." });
      const events = (Array.isArray(body.events) ? body.events : []).filter((e) => WHOUT_ALLOWED_EVENTS.includes(e));
      if (!events.length) return res.status(400).json({ ok: false, error: "Selecciona al menos un evento." });
      const list = await whLoadHooks(tid);
      const id = String(body.id || `wh_${Date.now()}_${crypto.randomBytes(2).toString("hex")}`);
      const idx = list.findIndex((x) => x.id === id);
      const prevSec = idx >= 0 ? (list[idx].secret || "") : "";
      const rec = { id, name: String(body.name || "Conector Automatización").trim().slice(0, 80), platform: String(body.platform || "n8n").slice(0, 30), url, events, secret: body.secret && String(body.secret).trim() !== "" ? String(body.secret).trim() : (prevSec || crypto.randomBytes(16).toString("hex")), enabled: body.enabled !== false, updatedAt: new Date().toISOString() };
      if (idx >= 0) list[idx] = rec; else list.unshift(rec);
      const store = await whSaveHooks(tid, list);
      return res.status(200).json({ ok: true, persistence: store, hook: { ...rec, secret: "••••••••", hasSecret: true } });
    }
    if (action === "delete") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      await whSaveHooks(tid, (await whLoadHooks(tid)).filter((x) => x.id !== body.id));
      return res.status(200).json({ ok: true });
    }
    if (action === "test") {
      const hook = (await whLoadHooks(tid)).find((x) => x.id === body.id);
      if (!hook) return res.status(404).json({ ok: false, error: "Webhook no encontrado." });
      const out = await deliverWebhook(hook, hook.events[0] || "card.won", { test: true, message: "Prueba PulseFlow → Make/n8n/Zapier" }, tid);
      return res.status(200).json({ ok: out.ok, delivery: out });
    }
    if (action === "dispatch") {
      const event = String(body.event || "").trim();
      if (!WHOUT_ALLOWED_EVENTS.includes(event)) return res.status(400).json({ ok: false, error: "Evento no permitido." });
      const hooks = (await whLoadHooks(tid)).filter((h) => h.enabled && Array.isArray(h.events) && h.events.includes(event));
      if (!hooks.length) return res.status(200).json({ ok: true, dispatched: 0, results: [] });
      const results = await Promise.all(hooks.map((h) => deliverWebhook(h, event, body.data || {}, tid)));
      return res.status(200).json({ ok: true, dispatched: results.length, results });
    }
    return res.status(400).json({ ok: false, error: "Acción webhooks-out no válida." });
  }
  return res.status(405).json({ ok: false, error: "Método no permitido." });
}

// =============================================================================
// SUB-SERVICIO C: SAAS CONFIG / WHITE-LABEL / CUOTAS (?service=saas-config)
// =============================================================================
async function saasLoadAll() {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.SAAS_TENANTS]), null);
      if (p && typeof p === "object") { mem.saasTenants = p; return p; }
    } catch (_) {}
  }
  return mem.saasTenants || {};
}
async function saasSaveAll(obj) {
  mem.saasTenants = obj;
  if (hasRedis()) { try { await redisCmd(["SET", KEYS.SAAS_TENANTS, JSON.stringify(obj)]); return "redis"; } catch (_) {} }
  return "memory";
}

async function handleSaasConfigService(req, res, body, auth) {
  const persistence = hasRedis() ? "redis" : "memory";
  const action = String((req.query && req.query.action) || (body && body.action) || "tenant_bundle").trim().toLowerCase();
  const all = await saasLoadAll();

  if (req.method === "GET") {
    if (action === "resolve_host") {
      const host = String((req.headers && (req.headers["x-forwarded-host"] || req.headers.host)) || "").split(":")[0].toLowerCase().trim();
      const found = Object.entries(all).find(([, val]) => val && val.branding && String(val.branding.subdomain || "").toLowerCase().trim() === host);
      return res.status(200).json(found ? { ok: true, matched: true, host, tenantId: found[0], branding: found[1].branding } : { ok: true, matched: false, host, tenantId: null, branding: null });
    }
    if (action === "all_quotas") {
      const rows = [];
      for (const [tid, entry] of Object.entries(all)) {
        const stats = await loadTenantStats(tid);
        rows.push({ tenantId: tid, plan: (entry && entry.plan) || { name: "Enterprise", maxUsers: 50, maxChannels: 6, maxAiMessages: 25000, maxTokens: 15000000, priceUsd: 199 }, branding: (entry && entry.branding) || null, usage: stats });
      }
      return res.status(200).json({ ok: true, persistence, tenants: rows });
    }
    const tid = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
    return res.status(200).json({ ok: true, persistence, tenantId: tid, data: all[tid] || {} });
  }
  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const isAdmin = !isServerConfigured().ok || (auth && ADMIN_ROLES.has(auth.user.role));
    const tid = sanitizeTenantId(body.tenantId || "umbrella-tech");
    if (action === "save_tenant_section") {
      const section = String(body.section || "").trim();
      if (!SAAS_ALLOWED_SECTIONS.has(section)) return res.status(400).json({ ok: false, error: "Sección SaaS no válida." });
      if (["plan", "branding", "payments", "routing"].includes(section) && !isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar esta configuración." });
      }
      if (!all[tid] || typeof all[tid] !== "object") all[tid] = {};
      all[tid][section] = body.data;
      all[tid].updatedAt = new Date().toISOString();
      all[tid].updatedBy = auth ? `${auth.user.name} (${auth.user.role})` : "Sistema";
      const store = await saasSaveAll(all);
      return res.status(200).json({ ok: true, persistence: store, tenantId: tid, section });
    }
    return res.status(400).json({ ok: false, error: "Acción saas-config no válida." });
  }
  return res.status(405).json({ ok: false, error: "Método no permitido." });
}

// =============================================================================
// SUB-SERVICIO PRINCIPAL: GOOGLE GEMINI IA v2 (Multimodal + Function Calling)
// =============================================================================
function explainGeminiError(status, msg) {
  const m = String(msg || "");
  if (status === 400 && /api key/i.test(m)) return "API Key de Google Gemini inválida.";
  if (status === 403) return "Acceso denegado por Google Gemini (revisa permisos o facturación).";
  if (status === 404) return "Modelo no disponible. Prueba gemini-2.5-flash.";
  if (status === 429) return "Límite temporal / cuota de Google Gemini alcanzado.";
  return m || `Error Google Gemini (HTTP ${status})`;
}

async function loadServerConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.CONFIG]), null);
      if (p && typeof p === "object") { saved = p; mem.config = p; }
    } catch (_) {}
  }
  const envKey = cleanEnv("GEMINI_API_KEY", "");
  const envModel = sanitizeModelName(cleanEnv("GEMINI_DEFAULT_MODEL", "")) || "gemini-2.5-flash";
  const cfg = saved && typeof saved === "object" ? saved : {};
  const apiKey = String(cfg.apiKey || "").trim() || envKey;
  return {
    enabled: cfg.enabled !== false,
    apiKey,
    hasSavedRedisKey: Boolean(cfg.apiKey),
    keySource: cfg.apiKey ? "redis" : (envKey ? "env" : "none"),
    model: sanitizeModelName(cfg.model) || envModel,
    temperature: Number.isFinite(Number(cfg.temperature)) ? Math.max(0, Math.min(2, Number(cfg.temperature))) : 0.4,
    maxOutputTokens: Number.isFinite(Number(cfg.maxOutputTokens)) ? Math.max(64, Math.min(8192, Math.round(Number(cfg.maxOutputTokens)))) : 1024,
    fallbackLocal: cfg.fallbackLocal !== false,
    updatedAt: cfg.updatedAt || "",
    updatedBy: cfg.updatedBy || ""
  };
}
async function saveServerConfig(rec) {
  mem.config = rec;
  if (hasRedis()) { try { await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(rec)]); return "redis"; } catch (_) {} }
  return "memory";
}
async function loadStats() {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.STATS]), null);
      if (p) mem.stats = Object.assign({}, mem.stats, p);
    } catch (_) {}
  }
  return mem.stats;
}
async function loadTenantStats(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  const monthKey = new Date().toISOString().slice(0, 7);
  const blank = { tenantId: tid, month: monthKey, totalCalls: 0, totalTokens: 0, audioTranscriptions: 0, receiptsAnalyzed: 0, toolCalls: 0, lastCallAt: "", lastLatencyMs: 0, lastModel: "", lastError: "" };
  let data = mem.tenantStats[tid] || blank;
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", `${KEYS.TENANT_STATS_PREFIX}${tid}`]), null);
      if (p) data = Object.assign({}, blank, p);
    } catch (_) {}
  }
  if (data.month !== monthKey) data = Object.assign({}, blank, { prevMonthTokens: data.totalTokens, prevMonthCalls: data.totalCalls });
  mem.tenantStats[tid] = data;
  return data;
}
async function checkTenantQuota(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  const tStats = await loadTenantStats(tid);
  const all = await saasLoadAll();
  const plan = all && all[tid] && all[tid].plan ? all[tid].plan : null;
  if (!plan) return { allowed: true, tStats, plan: null };
  const maxMsgs = Number(plan.maxAiMessages || 0);
  const maxTokens = Number(plan.maxTokens || 0);
  if (maxMsgs > 0 && Number(tStats.totalCalls || 0) >= maxMsgs) return { allowed: false, reason: `Cuota mensual de mensajes IA alcanzada (${tStats.totalCalls}/${maxMsgs}).`, tStats, plan };
  if (maxTokens > 0 && Number(tStats.totalTokens || 0) >= maxTokens) return { allowed: false, reason: `Cuota mensual de tokens IA alcanzada (${tStats.totalTokens}/${maxTokens}).`, tStats, plan };
  return { allowed: true, tStats, plan };
}
async function bumpStats({ tenantId, tokens = 0, latencyMs = 0, model = "", error = "", kind = "text" }) {
  const nowIso = new Date().toISOString();
  const s = await loadStats();
  s.totalCalls = Number(s.totalCalls || 0) + 1;
  s.totalTokens = Number(s.totalTokens || 0) + Number(tokens || 0);
  s.lastCallAt = nowIso; s.lastLatencyMs = Number(latencyMs || 0); s.lastModel = model || s.lastModel; s.lastError = error || "";
  mem.stats = s;
  if (hasRedis()) { try { await redisCmd(["SET", KEYS.STATS, JSON.stringify(s)]); } catch (_) {} }
  if (tenantId) {
    const tid = sanitizeTenantId(tenantId);
    const ts = await loadTenantStats(tid);
    ts.totalCalls = Number(ts.totalCalls || 0) + 1;
    ts.totalTokens = Number(ts.totalTokens || 0) + Number(tokens || 0);
    if (kind === "audio") ts.audioTranscriptions = Number(ts.audioTranscriptions || 0) + 1;
    if (kind === "receipt") ts.receiptsAnalyzed = Number(ts.receiptsAnalyzed || 0) + 1;
    if (kind === "tool") ts.toolCalls = Number(ts.toolCalls || 0) + 1;
    ts.lastCallAt = nowIso; ts.lastLatencyMs = Number(latencyMs || 0); ts.lastModel = model || ts.lastModel; ts.lastError = error || "";
    mem.tenantStats[tid] = ts;
    if (hasRedis()) { try { await redisCmd(["SET", `${KEYS.TENANT_STATS_PREFIX}${tid}`, JSON.stringify(ts)]); } catch (_) {} }
  }
}
async function loadTraining(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", `${KEYS.TRAINING_PREFIX}${tid}`]), null);
      if (p) { mem.training[tid] = p; return p; }
    } catch (_) {}
  }
  return mem.training[tid] || null;
}
async function saveTraining(tenantId, obj) {
  const tid = sanitizeTenantId(tenantId);
  mem.training[tid] = obj;
  if (hasRedis()) { try { await redisCmd(["SET", `${KEYS.TRAINING_PREFIX}${tid}`, JSON.stringify(obj)]); return "redis"; } catch (_) {} }
  return "memory";
}
async function loadReceipts(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", `${KEYS.RECEIPTS_PREFIX}${tid}`, "0", String(MAX_RECEIPTS_PER_TENANT - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.receipts[tid] = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.receipts[tid] || [];
}
async function saveReceipts(tenantId, list) {
  const tid = sanitizeTenantId(tenantId);
  const trimmed = list.slice(0, MAX_RECEIPTS_PER_TENANT);
  mem.receipts[tid] = trimmed;
  if (hasRedis()) {
    try {
      const key = `${KEYS.RECEIPTS_PREFIX}${tid}`;
      await redisCmd(["DEL", key]);
      if (trimmed.length) await redisCmd(["RPUSH", key, ...trimmed.map((x) => JSON.stringify(x))]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

function normalizeContents(body) {
  if (Array.isArray(body.contents) && body.contents.length) {
    return body.contents.map((item) => {
      if (!item || typeof item !== "object") return null;
      const role = item.role === "model" ? "model" : "user";
      const parts = (Array.isArray(item.parts) ? item.parts : []).map((p) => {
        if (!p || typeof p !== "object") return null;
        if (typeof p.text === "string" && p.text.trim()) return { text: p.text.slice(0, 12000) };
        if (p.inlineData && p.inlineData.mimeType && p.inlineData.data) return { inlineData: { mimeType: String(p.inlineData.mimeType), data: String(p.inlineData.data) } };
        if (p.functionCall) return { functionCall: p.functionCall };
        if (p.functionResponse) return { functionResponse: p.functionResponse };
        return null;
      }).filter(Boolean);
      return parts.length ? { role, parts } : null;
    }).filter(Boolean);
  }
  const pText = String(body.prompt || "").trim();
  return pText ? [{ role: "user", parts: [{ text: pText.slice(0, 12000) }] }] : [];
}

const DEFAULT_CRM_TOOLS = [{
  functionDeclarations: [
    { name: "consultar_tasa_bcv", description: "Consulta la tasa oficial vigente BCV USD a Bolívares.", parameters: { type: "OBJECT", properties: {} } },
    { name: "consultar_catalogo", description: "Busca productos o paquetes en el catálogo de la empresa.", parameters: { type: "OBJECT", properties: { query: { type: "STRING" } } } },
    { name: "crear_incidencia", description: "Crea tarjeta en Kanban PulseDesk.", parameters: { type: "OBJECT", properties: { title: { type: "STRING" }, category: { type: "STRING" }, priority: { type: "STRING" }, status: { type: "STRING" }, summary: { type: "STRING" } }, required: ["title", "summary"] } },
    { name: "mover_kanban", description: "Mueve una tarjeta Kanban (ej. Pago por conciliar, En Proceso, Resuelto).", parameters: { type: "OBJECT", properties: { cardId: { type: "STRING" }, newStatus: { type: "STRING" }, note: { type: "STRING" } }, required: ["newStatus"] } },
    { name: "generar_cotizacion", description: "Abre cotizador PDF USD/Bs con ítems.", parameters: { type: "OBJECT", properties: { items: { type: "ARRAY", items: { type: "OBJECT", properties: { name: { type: "STRING" }, qty: { type: "NUMBER" }, unitPriceUsd: { type: "NUMBER" } }, required: ["name", "unitPriceUsd"] } }, notes: { type: "STRING" } }, required: ["items"] } },
    { name: "escalar_humano", description: "Pausa bot IA, marca chat en rojo y alerta supervisor.", parameters: { type: "OBJECT", properties: { reason: { type: "STRING" }, priority: { type: "STRING" } }, required: ["reason"] } }
  ]
}];

async function callGoogleGenerate({ apiKey, model, systemInstruction, contents, temperature, maxOutputTokens, responseMimeType, tools, timeoutMs = 24000 }) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const payload = { contents, generationConfig: { temperature: Number.isFinite(Number(temperature)) ? Number(temperature) : 0.4, maxOutputTokens: Number.isFinite(Number(maxOutputTokens)) ? Number(maxOutputTokens) : 1024 } };
  if (systemInstruction && String(systemInstruction).trim()) payload.systemInstruction = { parts: [{ text: String(systemInstruction).slice(0, 18000) }] };
  if (responseMimeType === "application/json") payload.generationConfig.responseMimeType = "application/json";
  if (Array.isArray(tools) && tools.length) payload.tools = tools;

  const t0 = Date.now();
  try {
    const resp = await fetchWithTimeout(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) }, timeoutMs);
    const raw = await resp.text();
    let data = {};
    try { data = JSON.parse(raw); } catch (_) { data = { raw: raw.slice(0, 300) }; }
    const latencyMs = Date.now() - t0;
    if (!resp.ok) return { ok: false, httpStatus: resp.status, error: explainGeminiError(resp.status, data && data.error && data.error.message), latencyMs };
    const cand = data && Array.isArray(data.candidates) ? data.candidates[0] : null;
    const parts = (cand && cand.content && Array.isArray(cand.content.parts)) ? cand.content.parts : [];
    const textParts = parts.map((p) => p.text || "").join("").trim();
    const functionCalls = parts.filter((p) => p && p.functionCall && p.functionCall.name).map((p) => ({ name: String(p.functionCall.name), args: p.functionCall.args || {} }));
    if (!textParts && !functionCalls.length) return { ok: false, httpStatus: 502, error: `Gemini sin contenido (${(data && data.promptFeedback && data.promptFeedback.blockReason) || (cand && cand.finishReason) || "vacío"}).`, latencyMs };
    const usage = (data && data.usageMetadata) || {};
    const totalTokens = Number(usage.totalTokenCount || (Number(usage.promptTokenCount || 0) + Number(usage.candidatesTokenCount || 0)));
    return { ok: true, text: textParts, functionCalls, model, latencyMs, usage: { promptTokens: Number(usage.promptTokenCount || 0), outputTokens: Number(usage.candidatesTokenCount || 0), totalTokens } };
  } catch (err) {
    return { ok: false, httpStatus: err && err.name === "AbortError" ? 504 : 502, error: err && err.name === "AbortError" ? "Timeout consultando Google Gemini." : ((err && err.message) || "Error red Gemini"), latencyMs: Date.now() - t0 };
  }
}

async function listLiveGeminiModels(apiKey) {
  const resp = await fetchWithTimeout(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}&pageSize=100`, { headers: { Accept: "application/json" } }, 10000);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) return { ok: false, httpStatus: resp.status, error: explainGeminiError(resp.status, data && data.error && data.error.message), models: [] };
  const models = (Array.isArray(data.models) ? data.models : [])
    .filter((m) => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes("generateContent"))
    .map((m) => ({ id: String(m.name || "").replace(/^models\//i, ""), displayName: String(m.displayName || m.name || "").slice(0, 80), description: String(m.description || "").slice(0, 140) }))
    .filter((m) => m.id && !/embedding|aqa|imagen|veo|tts|audio-only/i.test(m.id));
  return { ok: true, models };
}

function extractJsonObject(raw) {
  const fenced = String(raw || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/```$/, "").trim();
  const direct = safeParse(fenced, null);
  if (direct && typeof direct === "object") return direct;
  const s = fenced.indexOf("{"), e = fenced.lastIndexOf("}");
  return (s >= 0 && e > s) ? safeParse(fenced.slice(s, e + 1), null) : null;
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const body = req.method === "POST" ? await readJsonBody(req) : {};
  if (body && body.__tooLarge) return res.status(413).json({ ok: false, error: "Payload excede límite (~4 MB)." });

  const service = String((req.query && req.query.service) || (body && body.service) || "gemini").trim().toLowerCase();
  const isCron = Boolean(req.headers && req.headers["x-vercel-cron"]);
  const action = String((req.query && req.query.action) || (body && body.action) || "").trim().toLowerCase();

  // Rutas públicas (solo Cron BCV y White-Label resolve_host antes del login)
  const isPublicRead =
    (service === "bcv" && req.method === "GET" && isCron) ||
    (service === "saas-config" && req.method === "GET" && action === "resolve_host");

  const authCfg = isServerConfigured();
  let auth = null;
  if (!isPublicRead && authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Debes iniciar sesión." });
  }

  // Enrutamiento consolidado (cero funciones serverless extra en Vercel Hobby)
  if (service === "bcv") return handleBcvService(req, res, body, auth, isCron);
  if (service === "webhooks-out") return handleWebhooksOutService(req, res, body, auth);
  if (service === "saas-config") return handleSaasConfigService(req, res, body, auth);

  // ---- GEMINI v2 ----
  if (req.method === "GET") {
    if (action === "status") {
      const tid = req.query && req.query.tenantId ? sanitizeTenantId(req.query.tenantId) : "";
      const [cfg, stats, tenantStats] = await Promise.all([loadServerConfig(), loadStats(), tid ? loadTenantStats(tid) : Promise.resolve(null)]);
      return res.status(200).json({ ok: true, apiVersion: "v3-unified", services: ["gemini", "bcv", "webhooks-out", "saas-config"], enabled: cfg.enabled, hasKey: Boolean(cfg.apiKey), keySource: cfg.keySource, keyPreview: maskKey(cfg.apiKey), hasSavedRedisKey: cfg.hasSavedRedisKey, model: cfg.model, temperature: cfg.temperature, maxOutputTokens: cfg.maxOutputTokens, fallbackLocal: cfg.fallbackLocal, persistence: hasRedis() ? "redis" : "memory", updatedAt: cfg.updatedAt, updatedBy: cfg.updatedBy, stats, tenantStats });
    }
    if (action === "training") {
      const tid = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      return res.status(200).json({ ok: true, tenantId: tid, training: await loadTraining(tid), persistence: hasRedis() ? "redis" : "memory" });
    }
    if (action === "receipts") {
      const tid = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      return res.status(200).json({ ok: true, tenantId: tid, receipts: await loadReceipts(tid), persistence: hasRedis() ? "redis" : "memory" });
    }
    if (action === "tenant_stats") {
      const tid = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      return res.status(200).json({ ok: true, tenantStats: await loadTenantStats(tid), persistence: hasRedis() ? "redis" : "memory" });
    }
    return res.status(400).json({ ok: false, error: "Acción GET no válida en /api/gemini." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));
    const tenantId = sanitizeTenantId(body.tenantId || "umbrella-tech");

    if (action === "save_config") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const prev = await loadServerConfig();
      const rawNewKey = String(body.apiKey || "").trim();
      const nextKey = body.clearSavedKey ? "" : (rawNewKey ? rawNewKey : (prev.hasSavedRedisKey ? prev.apiKey : ""));
      const record = { enabled: body.enabled !== undefined ? Boolean(body.enabled) : prev.enabled, apiKey: nextKey, model: sanitizeModelName(body.model) || prev.model || "gemini-2.5-flash", temperature: Number.isFinite(Number(body.temperature)) ? Math.max(0, Math.min(2, Number(body.temperature))) : prev.temperature, maxOutputTokens: Number.isFinite(Number(body.maxOutputTokens)) ? Math.max(64, Math.min(8192, Math.round(Number(body.maxOutputTokens)))) : prev.maxOutputTokens, fallbackLocal: body.fallbackLocal !== undefined ? Boolean(body.fallbackLocal) : prev.fallbackLocal, updatedAt: new Date().toISOString(), updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema" };
      const store = await saveServerConfig(record);
      const ref = await loadServerConfig();
      return res.status(200).json({ ok: true, persistence: store, hasKey: Boolean(ref.apiKey), keySource: ref.keySource, keyPreview: maskKey(ref.apiKey), enabled: ref.enabled, model: ref.model, temperature: ref.temperature, maxOutputTokens: ref.maxOutputTokens, fallbackLocal: ref.fallbackLocal });
    }
    if (action === "list_models") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const cfg = await loadServerConfig();
      const key = String(body.apiKey || "").trim() || cfg.apiKey;
      if (!key) return res.status(400).json({ ok: false, error: "Falta Gemini API Key." });
      const out = await listLiveGeminiModels(key);
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }
    if (action === "test") {
      const cfg = await loadServerConfig();
      const key = String(body.apiKey || "").trim() || cfg.apiKey;
      if (!key) return res.status(400).json({ ok: false, error: "Configura una Gemini API Key." });
      const modelToUse = sanitizeModelName(body.model) || cfg.model;
      const out = await callGoogleGenerate({ apiKey: key, model: modelToUse, systemInstruction: "Responde solo: OK - Gemini v3 Unificado operativo.", contents: [{ role: "user", parts: [{ text: "Test" }] }], temperature: 0.1, maxOutputTokens: 64 });
      await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }
    if (action === "save_training") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const rawT = body.training && typeof body.training === "object" ? body.training : {};
      const cleanKb = (Array.isArray(rawT.kb) ? rawT.kb : []).slice(0, 100).map((it) => ({ topic: String((it && it.topic) || "").trim().slice(0, 140), content: String((it && it.content) || "").trim().slice(0, 2000) })).filter((it) => it.topic && it.content);
      const cleanTraining = { model: String(rawT.model || "Personalizado").slice(0, 80), prompt: String(rawT.prompt || "").slice(0, 8000), tone: String(rawT.tone || "Ejecutivo").slice(0, 50), temp: Number.isFinite(Number(rawT.temp)) ? Math.max(0, Math.min(2, Number(rawT.temp))) : 0.4, hours: String(rawT.hours || "").slice(0, 160), escalation: String(rawT.escalation || "").slice(0, 600), kb: cleanKb, updatedAt: new Date().toISOString(), updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema" };
      const store = await saveTraining(tenantId, cleanTraining);
      return res.status(200).json({ ok: true, tenantId, training: cleanTraining, persistence: store });
    }
    if (action === "reconcile_receipt") {
      const list = await loadReceipts(tenantId);
      const idx = list.findIndex((r) => r && r.id === body.id);
      if (idx < 0) return res.status(404).json({ ok: false, error: "Comprobante no encontrado." });
      list[idx] = { ...list[idx], status: ["conciliado", "rechazado", "pendiente"].includes(body.status) ? body.status : "conciliado", reviewedBy: auth ? auth.user.name : "Admin", reviewedAt: new Date().toISOString(), reviewNote: String(body.note || "").slice(0, 240) };
      await saveReceipts(tenantId, list);
      return res.status(200).json({ ok: true, receipt: list[idx] });
    }

    if (["generate", "transcribe_audio", "analyze_receipt", "analyze_sentiment", "agent_tools"].includes(action)) {
      const cfg = await loadServerConfig();
      if (!cfg.enabled) return res.status(503).json({ ok: false, code: "GEMINI_DISABLED", error: "Gemini IA está pausado." });
      if (!cfg.apiKey) return res.status(503).json({ ok: false, code: "GEMINI_NOT_CONFIGURED", error: "Falta Gemini API Key." });
      const quota = await checkTenantQuota(tenantId);
      if (!quota.allowed) return res.status(429).json({ ok: false, code: "SAAS_QUOTA_EXCEEDED", error: quota.reason });
      const modelToUse = sanitizeModelName(body.model) || cfg.model;

      if (action === "transcribe_audio") {
        const parsed = parseDataUrl(body.audioDataUrl || body.dataUrl, body.mimeType || "audio/ogg");
        if (!parsed) return res.status(400).json({ ok: false, error: "Audio inválido o excede 4 MB." });
        const sys = `Eres un transcriptor experto de notas de voz de WhatsApp en español venezolano y latinoamericano. Devuelve ÚNICAMENTE JSON válido:
{"transcript":"transcripción fiel","summary":"resumen 1 línea","sentiment":"positivo|neutral|frustrado|critico","shouldEscalate":false,"suggestedReply":"borrador breve"}`;
        const out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys, contents: [{ role: "user", parts: [{ text: "Transcribe esta nota de voz y detecta sentimiento." }, { inlineData: { mimeType: parsed.mimeType.split(";")[0], data: parsed.base64 } }] }], temperature: 0.1, maxOutputTokens: 1024, responseMimeType: "application/json", timeoutMs: 28000 });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error, kind: "audio" });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);
        return res.status(200).json({ ok: true, model: modelToUse, latencyMs: out.latencyMs, usage: out.usage, result: extractJsonObject(out.text) || { transcript: out.text, sentiment: "neutral" }, sha256: parsed.sha256 });
      }

      if (action === "analyze_receipt") {
        const parsed = parseDataUrl(body.imageDataUrl || body.dataUrl, body.mimeType || "image/jpeg");
        if (!parsed) return res.status(400).json({ ok: false, error: "Imagen inválida o excede 4 MB." });
        const bcvRate = Number(body.bcvRate || 0);
        const sys = `Auditor financiero experto en comprobantes de Venezuela y LATAM (Pago Móvil, Zelle, Binance Pay, Transferencia, Zinli, PayPal). Devuelve ÚNICAMENTE JSON válido:
{"isReceipt":true,"paymentMethod":"Pago Móvil|Zelle|Binance Pay|Transferencia|Otro","bank":"","reference":"","amount":0,"currency":"VES|USD|USDT","date":"","payer":"","receiver":"","confidence":0.95,"possibleEditFlags":[],"summary":""}
Si NO es comprobante pon "isReceipt":false.`;
        const out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys, contents: [{ role: "user", parts: [{ text: `Analiza esta captura de comprobante.${bcvRate > 0 ? ` Tasa BCV: ${bcvRate} Bs/USD.` : ""}` }, { inlineData: { mimeType: parsed.mimeType.split(";")[0], data: parsed.base64 } }] }], temperature: 0.05, maxOutputTokens: 1024, responseMimeType: "application/json", timeoutMs: 28000 });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error, kind: "receipt" });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);
        const extracted = extractJsonObject(out.text) || { isReceipt: false, summary: out.text };
        const normRef = String(extracted.reference || "").replace(/\s+/g, "").toUpperCase();
        const refKey = normRef ? `${String(extracted.bank || "GEN").trim().toUpperCase()}|${normRef}` : "";
        const sha = String(body.sha256Client || parsed.sha256).toLowerCase();
        const existingList = await loadReceipts(tenantId);
        const dup = extracted.isReceipt ? existingList.find((r) => (sha && r.sha256 === sha) || (refKey && r.refKey === refKey)) : null;
        let record = null;
        if (extracted.isReceipt) {
          record = { id: `rcpt-${Date.now()}-${crypto.randomBytes(2).toString("hex")}`, tenantId, chatId: String(body.chatId || ""), clientName: String(body.clientName || "").slice(0, 120), paymentMethod: String(extracted.paymentMethod || "Pago Móvil"), bank: String(extracted.bank || ""), reference: String(extracted.reference || ""), refKey, amount: Number(extracted.amount || 0), currency: String(extracted.currency || "VES"), date: String(extracted.date || ""), sha256: sha, duplicate: Boolean(dup), status: dup ? "duplicado_alerta" : "pendiente_conciliacion", createdAt: new Date().toISOString() };
          existingList.unshift(record);
          await saveReceipts(tenantId, existingList);
        }
        return res.status(200).json({ ok: true, model: modelToUse, latencyMs: out.latencyMs, usage: out.usage, extracted, duplicate: Boolean(dup), duplicateRecord: dup || null, suggestedKanbanStatus: extracted.isReceipt ? "Pago por conciliar" : "", record });
      }

      if (action === "analyze_sentiment") {
        const text = String(body.text || "").trim().slice(0, 3000);
        if (!text) return res.status(400).json({ ok: false, error: "Texto vacío." });
        const sys = `Analiza sentimiento y riesgo de escalamiento. Devuelve SOLO JSON: {"sentiment":"positivo|neutral|frustrado|critico","score":5,"keywords":[],"shouldEscalate":false,"reason":""}`;
        const out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys, contents: [{ role: "user", parts: [{ text }] }], temperature: 0.05, maxOutputTokens: 256, responseMimeType: "application/json", timeoutMs: 12000 });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);
        return res.status(200).json({ ok: true, result: extractJsonObject(out.text) || { sentiment: "neutral", score: 5, shouldEscalate: false } });
      }

      if (action === "agent_tools") {
        const contents = normalizeContents(body);
        if (!contents.length) return res.status(400).json({ ok: false, error: "Historial vacío." });
        const out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: body.systemInstruction || "", contents, temperature: Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature, maxOutputTokens: Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens, tools: Array.isArray(body.tools) && body.tools.length ? body.tools : DEFAULT_CRM_TOOLS });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error, kind: out.ok && out.functionCalls.length ? "tool" : "text" });
        return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
      }

      const contents = normalizeContents(body);
      if (!contents.length) return res.status(400).json({ ok: false, error: "Prompt vacío." });
      let out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: body.systemInstruction || "", contents, temperature: Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature, maxOutputTokens: Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens, responseMimeType: body.responseMimeType || "" });
      if (!out.ok && (out.httpStatus === 503 || out.httpStatus === 500)) {
        await new Promise((r) => setTimeout(r, 700));
        out = await callGoogleGenerate({ apiKey: cfg.apiKey, model: modelToUse, systemInstruction: body.systemInstruction || "", contents, temperature: Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature, maxOutputTokens: Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens, responseMimeType: body.responseMimeType || "" });
      }
      await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida en /api/gemini." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
