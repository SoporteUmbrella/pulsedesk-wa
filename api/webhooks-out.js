// api/webhooks-out.js
// Webhooks salientes firmados con HMAC-SHA256 hacia Make, n8n, Zapier o ERP para PulseFlow Enterprise (Vercel ESM).
// Incluye protección anti-SSRF, reintentos y registro de entregas en Upstash Redis.

import crypto from "node:crypto";
import {
  ADMIN_ROLES,
  applyCors,
  authenticateRequest,
  hasRedis,
  isOriginTrustedForMutation,
  isServerConfigured,
  readBody,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  HOOKS: "pulsedesk:whout:hooks:v1:",
  LOGS: "pulsedesk:whout:logs:v1:"
};
const MAX_LOGS = 100;
const ALLOWED_EVENTS = [
  "chat.created",
  "chat.escalated",
  "receipt.pending",
  "receipt.duplicate",
  "card.created",
  "card.won",
  "card.status_changed",
  "quote.pdf_created",
  "campaign.sent",
  "bcv.updated"
];

const mem =
  globalThis.__pfWhOutMemStore ||
  (globalThis.__pfWhOutMemStore = { hooks: {}, logs: {} });

function safeParse(raw, fb = null) {
  if (!raw) return fb;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fb; }
}

function sanitizeTenantId(id) {
  return String(id || "umbrella-tech").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 64) || "umbrella-tech";
}

function isSafeWebhookUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") return false;
    const h = u.hostname.toLowerCase();
    if (h === "localhost" || h === "0.0.0.0" || h.endsWith(".local") || h === "::1") return false;
    if (/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(h)) return false;
    return true;
  } catch (_) {
    return false;
  }
}

async function loadHooks(tid) {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", `${KEYS.HOOKS}${tid}`]), null);
      if (Array.isArray(p)) { mem.hooks[tid] = p; return p; }
    } catch (_) {}
  }
  return mem.hooks[tid] || [];
}

async function saveHooks(tid, list) {
  const trimmed = list.slice(0, 30);
  mem.hooks[tid] = trimmed;
  if (hasRedis()) {
    try { await redisCmd(["SET", `${KEYS.HOOKS}${tid}`, JSON.stringify(trimmed)]); return "redis"; } catch (_) {}
  }
  return "memory";
}

async function loadLogs(tid) {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", `${KEYS.LOGS}${tid}`, "0", String(MAX_LOGS - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.logs[tid] = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.logs[tid] || [];
}

async function pushLog(tid, entry) {
  const list = mem.logs[tid] || [];
  list.unshift(entry);
  mem.logs[tid] = list.slice(0, MAX_LOGS);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", `${KEYS.LOGS}${tid}`, JSON.stringify(entry)]);
      await redisCmd(["LTRIM", `${KEYS.LOGS}${tid}`, "0", String(MAX_LOGS - 1)]);
    } catch (_) {}
  }
}

async function deliverWebhook(hook, event, payloadObj, tid) {
  const envelope = {
    id: `evt_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    event,
    tenantId: tid,
    timestamp: new Date().toISOString(),
    source: "PulseFlow Enterprise",
    data: payloadObj || {}
  };
  const bodyStr = JSON.stringify(envelope);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = hook.secret
    ? `sha256=${crypto.createHmac("sha256", String(hook.secret)).update(`${ts}.${bodyStr}`).digest("hex")}`
    : "";

  let lastStatus = 0;
  let lastErr = "";
  let ok = false;
  for (let attempt = 1; attempt <= 2; attempt++) {
    const t0 = Date.now();
    const ctrl = new AbortController();
    const tm = setTimeout(() => ctrl.abort(), 8000);
    try {
      const r = await fetch(hook.url, {
        method: "POST",
        signal: ctrl.signal,
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "PulseFlow-Webhooks/1.0",
          "X-PulseFlow-Event": event,
          "X-PulseFlow-Timestamp": ts,
          ...(sig ? { "X-PulseFlow-Signature": sig } : {})
        },
        body: bodyStr
      });
      lastStatus = r.status;
      ok = r.ok;
      if (ok) {
        const logEntry = { at: new Date().toISOString(), hookId: hook.id, hookName: hook.name, event, url: hook.url, status: r.status, ok: true, attempt, ms: Date.now() - t0 };
        await pushLog(tid, logEntry);
        return logEntry;
      }
      lastErr = `HTTP ${r.status}`;
    } catch (e) {
      lastErr = e && e.name === "AbortError" ? "Timeout 8s" : (e && e.message) || "Error de red";
    } finally {
      clearTimeout(tm);
    }
    if (attempt === 1) await new Promise((r) => setTimeout(r, 350));
  }
  const failEntry = { at: new Date().toISOString(), hookId: hook.id, hookName: hook.name, event, url: hook.url, status: lastStatus, ok: false, error: lastErr, attempt: 2 };
  await pushLog(tid, failEntry);
  return failEntry;
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const authCfg = isServerConfigured();
  let auth = null;
  if (authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida." });
  }

  const persistence = hasRedis() ? "redis" : "memory";
  const tid = sanitizeTenantId((req.query && req.query.tenantId) || (req.body && req.body.tenantId) || "umbrella-tech");
  const action = String((req.query && req.query.action) || "list").trim().toLowerCase();

  if (req.method === "GET") {
    if (action === "logs") {
      return res.status(200).json({ ok: true, persistence, logs: await loadLogs(tid) });
    }
    const hooks = (await loadHooks(tid)).map((h) => ({ ...h, secret: h.secret ? "••••••••" : "", hasSecret: Boolean(h.secret) }));
    return res.status(200).json({ ok: true, persistence, allowedEvents: ALLOWED_EVENTS, hooks });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const body = await readBody(req);
    const tenantId = sanitizeTenantId(body.tenantId || tid);
    const postAction = String((body && body.action) || "").trim().toLowerCase();
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));

    if (postAction === "save") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores pueden configurar webhooks salientes." });
      const url = String(body.url || "").trim();
      if (!isSafeWebhookUrl(url)) return res.status(400).json({ ok: false, error: "URL inválida o bloqueada por seguridad (usa una URL HTTPS pública de Make, n8n o Zapier)." });
      const events = (Array.isArray(body.events) ? body.events : []).filter((e) => ALLOWED_EVENTS.includes(e));
      if (!events.length) return res.status(400).json({ ok: false, error: "Selecciona al menos un evento." });
      const list = await loadHooks(tenantId);
      const id = String(body.id || `wh_${Date.now()}_${crypto.randomBytes(2).toString("hex")}`);
      const idx = list.findIndex((x) => x.id === id);
      const prevSecret = idx >= 0 ? (list[idx].secret || "") : "";
      const rec = {
        id,
        name: String(body.name || "Conector Automatización").trim().slice(0, 80),
        platform: String(body.platform || "n8n").slice(0, 30),
        url,
        events,
        secret: body.secret !== undefined && String(body.secret).trim() !== "" ? String(body.secret).trim() : (prevSecret || crypto.randomBytes(16).toString("hex")),
        enabled: body.enabled !== false,
        updatedAt: new Date().toISOString()
      };
      if (idx >= 0) list[idx] = rec;
      else list.unshift(rec);
      const store = await saveHooks(tenantId, list);
      return res.status(200).json({ ok: true, persistence: store, hook: { ...rec, secret: "••••••••", hasSecret: true } });
    }

    if (postAction === "delete") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const list = (await loadHooks(tenantId)).filter((x) => x.id !== body.id);
      await saveHooks(tenantId, list);
      return res.status(200).json({ ok: true });
    }

    if (postAction === "test") {
      const list = await loadHooks(tenantId);
      const hook = list.find((x) => x.id === body.id);
      if (!hook) return res.status(404).json({ ok: false, error: "Webhook no encontrado." });
      const out = await deliverWebhook(hook, hook.events[0] || "card.won", { test: true, message: "Prueba real de PulseFlow Enterprise → Make/n8n/Zapier" }, tenantId);
      return res.status(200).json({ ok: out.ok, delivery: out });
    }

    if (postAction === "dispatch") {
      const event = String(body.event || "").trim();
      if (!ALLOWED_EVENTS.includes(event)) return res.status(400).json({ ok: false, error: "Evento no permitido." });
      const list = (await loadHooks(tenantId)).filter((h) => h.enabled && Array.isArray(h.events) && h.events.includes(event));
      if (!list.length) return res.status(200).json({ ok: true, dispatched: 0, results: [] });
      const results = await Promise.all(list.map((h) => deliverWebhook(h, event, body.data || {}, tenantId)));
      return res.status(200).json({ ok: true, dispatched: results.length, results });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
