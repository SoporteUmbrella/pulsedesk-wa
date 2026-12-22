// api/gemini.js (v2 · Multimodal + Function Calling + Cuotas por Empresa)
// Proxy seguro y persistente de Google Gemini AI para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Guarda la clave API, modelo, entrenamiento/KB, estadísticas por empresa y registro anti-duplicado de comprobantes en Upstash Redis.
//
// Variables de entorno opcionales:
//   - GEMINI_API_KEY       (clave de Google AI Studio)
//   - GEMINI_DEFAULT_MODEL (ej. gemini-2.5-flash)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN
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
  SAAS_PLANS: "pulsedesk:saas:tenants:v1"
};

const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_RECEIPTS_PER_TENANT = 250;

const mem =
  globalThis.__pfGeminiMemStore ||
  (globalThis.__pfGeminiMemStore = {
    config: null,
    stats: { totalCalls: 0, totalTokens: 0, lastCallAt: "", lastLatencyMs: 0, lastModel: "", lastError: "" },
    tenantStats: {},
    training: {},
    receipts: {}
  });
if (!mem.tenantStats) mem.tenantStats = {};
if (!mem.receipts) mem.receipts = {};

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fallback; }
}

function sanitizeTenantId(id) {
  const s = String(id || "umbrella-tech").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  return s.slice(0, 64) || "umbrella-tech";
}

function sanitizeModelName(name) {
  const s = String(name || "").trim().replace(/^models\//i, "");
  if (!s || !/^[a-zA-Z0-9._-]{3,80}$/.test(s)) return "";
  return s;
}

function maskKey(k) {
  const s = String(k || "").trim();
  if (!s) return "";
  if (s.length <= 10) return "••••••••";
  return `${s.slice(0, 6)}••••${s.slice(-4)}`;
}

async function readLargeJsonBody(req) {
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

function explainGeminiError(status, msg) {
  const m = String(msg || "");
  if (status === 400 && /api key/i.test(m)) return "API Key de Google Gemini inválida.";
  if (status === 403) return "Acceso denegado por Google Gemini (revisa permisos o facturación de tu clave).";
  if (status === 404) return "Modelo no disponible en tu cuenta de Gemini. Prueba gemini-2.5-flash.";
  if (status === 429) return "Límite temporal / cuota de Google Gemini alcanzado. Espera unos segundos.";
  return m || `Error de Google Gemini (HTTP ${status})`;
}

async function loadServerConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", KEYS.CONFIG]);
      const parsed = safeParse(raw, null);
      if (parsed && typeof parsed === "object") { saved = parsed; mem.config = parsed; }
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
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(rec)]); return "redis"; } catch (_) {}
  }
  return "memory";
}

async function loadStats() {
  if (hasRedis()) {
    try {
      const parsed = safeParse(await redisCmd(["GET", KEYS.STATS]), null);
      if (parsed) mem.stats = Object.assign({}, mem.stats, parsed);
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
  if (data.month !== monthKey) {
    data = Object.assign({}, blank, { prevMonthTokens: data.totalTokens, prevMonthCalls: data.totalCalls });
  }
  mem.tenantStats[tid] = data;
  return data;
}

async function checkTenantQuota(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  const tStats = await loadTenantStats(tid);
  let plan = null;
  if (hasRedis()) {
    try {
      const all = safeParse(await redisCmd(["GET", KEYS.SAAS_PLANS]), {});
      if (all && all[tid] && all[tid].plan) plan = all[tid].plan;
    } catch (_) {}
  }
  if (!plan) return { allowed: true, tStats, plan: null };
  const maxMsgs = Number(plan.maxAiMessages || 0);
  const maxTokens = Number(plan.maxTokens || 0);
  if (maxMsgs > 0 && Number(tStats.totalCalls || 0) >= maxMsgs) {
    return { allowed: false, reason: `Cuota mensual de mensajes IA alcanzada (${tStats.totalCalls}/${maxMsgs}) para plan ${plan.name || "actual"}.`, tStats, plan };
  }
  if (maxTokens > 0 && Number(tStats.totalTokens || 0) >= maxTokens) {
    return { allowed: false, reason: `Cuota mensual de tokens IA alcanzada (${tStats.totalTokens}/${maxTokens}) para plan ${plan.name || "actual"}.`, tStats, plan };
  }
  return { allowed: true, tStats, plan };
}

async function bumpStats({ tenantId, tokens = 0, latencyMs = 0, model = "", error = "", kind = "text" }) {
  const nowIso = new Date().toISOString();
  const s = await loadStats();
  s.totalCalls = Number(s.totalCalls || 0) + 1;
  s.totalTokens = Number(s.totalTokens || 0) + Number(tokens || 0);
  s.lastCallAt = nowIso;
  s.lastLatencyMs = Number(latencyMs || 0);
  s.lastModel = model || s.lastModel;
  s.lastError = error || "";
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
    ts.lastCallAt = nowIso;
    ts.lastLatencyMs = Number(latencyMs || 0);
    ts.lastModel = model || ts.lastModel;
    ts.lastError = error || "";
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
  if (hasRedis()) {
    try { await redisCmd(["SET", `${KEYS.TRAINING_PREFIX}${tid}`, JSON.stringify(obj)]); return "redis"; } catch (_) {}
  }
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
    return body.contents
      .map((item) => {
        if (!item || typeof item !== "object") return null;
        const role = item.role === "model" ? "model" : "user";
        const parts = (Array.isArray(item.parts) ? item.parts : [])
          .map((p) => {
            if (!p || typeof p !== "object") return null;
            if (typeof p.text === "string" && p.text.trim()) return { text: p.text.slice(0, 12000) };
            if (p.inlineData && p.inlineData.mimeType && p.inlineData.data) {
              return { inlineData: { mimeType: String(p.inlineData.mimeType), data: String(p.inlineData.data) } };
            }
            if (p.functionCall) return { functionCall: p.functionCall };
            if (p.functionResponse) return { functionResponse: p.functionResponse };
            return null;
          })
          .filter(Boolean);
        if (!parts.length) return null;
        return { role, parts };
      })
      .filter(Boolean);
  }
  const pText = String(body.prompt || "").trim();
  if (!pText) return [];
  return [{ role: "user", parts: [{ text: pText.slice(0, 12000) }] }];
}

const DEFAULT_CRM_TOOLS = [
  {
    functionDeclarations: [
      {
        name: "consultar_tasa_bcv",
        description: "Consulta la tasa oficial vigente del Banco Central de Venezuela (BCV) USD a Bolívares (Bs.).",
        parameters: { type: "OBJECT", properties: {} }
      },
      {
        name: "consultar_catalogo",
        description: "Busca productos, servicios o paquetes turísticos en el catálogo oficial de la empresa activa.",
        parameters: {
          type: "OBJECT",
          properties: {
            query: { type: "STRING", description: "Palabra clave o categoría a buscar (ej. vuelo, plan, hosting)" }
          }
        }
      },
      {
        name: "crear_incidencia",
        description: "Crea un ticket/tarjeta en el tablero Kanban de PulseDesk cuando el cliente reporta un problema, pedido o solicitud de cobro.",
        parameters: {
          type: "OBJECT",
          properties: {
            title: { type: "STRING", description: "Título breve de la incidencia" },
            category: { type: "STRING", description: "Facturación | Soporte Técnico | Envío/Entrega | Cuenta/Acceso | General" },
            priority: { type: "STRING", description: "Crítica | Alta | Media | Baja" },
            status: { type: "STRING", description: "Pendiente | En Proceso | Pago por conciliar | Resuelto" },
            summary: { type: "STRING", description: "Resumen claro del caso" }
          },
          required: ["title", "summary"]
        }
      },
      {
        name: "mover_kanban",
        description: "Actualiza el estado de la tarjeta Kanban del cliente actual (por ejemplo a 'Pago por conciliar', 'En Proceso' o 'Resuelto').",
        parameters: {
          type: "OBJECT",
          properties: {
            cardId: { type: "STRING", description: "ID de tarjeta si se conoce; vacío para usar la del cliente actual" },
            newStatus: { type: "STRING", description: "Pendiente | En Proceso | Pago por conciliar | Resuelto" },
            note: { type: "STRING", description: "Nota interna opcional del cambio" }
          },
          required: ["newStatus"]
        }
      },
      {
        name: "generar_cotizacion",
        description: "Prepara una cotización PDF con logo de la empresa en USD y Bs. (tasa BCV) con los ítems solicitados.",
        parameters: {
          type: "OBJECT",
          properties: {
            items: {
              type: "ARRAY",
              description: "Lista de ítems a cotizar",
              items: {
                type: "OBJECT",
                properties: {
                  name: { type: "STRING" },
                  qty: { type: "NUMBER" },
                  unitPriceUsd: { type: "NUMBER" }
                },
                required: ["name", "unitPriceUsd"]
              }
            },
            notes: { type: "STRING", description: "Condiciones o validez" }
          },
          required: ["items"]
        }
      },
      {
        name: "escalar_humano",
        description: "Pausa el bot IA, marca el chat en rojo y notifica prioritariamente a un supervisor humano (ej. quejas graves, estafa, reembolso).",
        parameters: {
          type: "OBJECT",
          properties: {
            reason: { type: "STRING", description: "Motivo del escalamiento" },
            priority: { type: "STRING", description: "Alta | Crítica" }
          },
          required: ["reason"]
        }
      }
    ]
  }
];

async function callGoogleGenerate({ apiKey, model, systemInstruction, contents, temperature, maxOutputTokens, responseMimeType, tools, timeoutMs = 24000 }) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const payload = {
    contents,
    generationConfig: {
      temperature: Number.isFinite(Number(temperature)) ? Number(temperature) : 0.4,
      maxOutputTokens: Number.isFinite(Number(maxOutputTokens)) ? Number(maxOutputTokens) : 1024
    }
  };
  if (systemInstruction && String(systemInstruction).trim()) {
    payload.systemInstruction = { parts: [{ text: String(systemInstruction).slice(0, 18000) }] };
  }
  if (responseMimeType === "application/json") {
    payload.generationConfig.responseMimeType = "application/json";
  }
  if (Array.isArray(tools) && tools.length) {
    payload.tools = tools;
  }

  const t0 = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify(payload)
    });
    const raw = await resp.text();
    let data = {};
    try { data = JSON.parse(raw); } catch (_) { data = { raw: raw.slice(0, 300) }; }
    const latencyMs = Date.now() - t0;

    if (!resp.ok) {
      const apiMsg = (data && data.error && data.error.message) || `HTTP ${resp.status}`;
      return { ok: false, httpStatus: resp.status, error: explainGeminiError(resp.status, apiMsg), rawError: apiMsg, latencyMs };
    }

    const cand = data && Array.isArray(data.candidates) ? data.candidates[0] : null;
    const parts = (cand && cand.content && Array.isArray(cand.content.parts)) ? cand.content.parts : [];
    const textParts = parts.map((p) => p.text || "").join("").trim();
    const functionCalls = parts
      .filter((p) => p && p.functionCall && p.functionCall.name)
      .map((p) => ({ name: String(p.functionCall.name), args: p.functionCall.args || {} }));

    if (!textParts && !functionCalls.length) {
      const blockReason = (data && data.promptFeedback && data.promptFeedback.blockReason) || (cand && cand.finishReason) || "Sin respuesta";
      return { ok: false, httpStatus: 502, error: `Gemini no devolvió contenido (${blockReason}).`, latencyMs };
    }
    const usage = (data && data.usageMetadata) || {};
    const totalTokens = Number(usage.totalTokenCount || (Number(usage.promptTokenCount || 0) + Number(usage.candidatesTokenCount || 0)));
    return {
      ok: true,
      text: textParts,
      functionCalls,
      model,
      latencyMs,
      usage: {
        promptTokens: Number(usage.promptTokenCount || 0),
        outputTokens: Number(usage.candidatesTokenCount || 0),
        totalTokens
      }
    };
  } catch (err) {
    const latencyMs = Date.now() - t0;
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      httpStatus: isAbort ? 504 : 502,
      error: isAbort ? "Tiempo de espera agotado al consultar Google Gemini." : ((err && err.message) || "Error de red con Google Gemini."),
      latencyMs
    };
  } finally {
    clearTimeout(timer);
  }
}

async function listLiveGeminiModels(apiKey) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}&pageSize=100`;
  const resp = await fetch(url, { method: "GET", headers: { Accept: "application/json" } });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    return { ok: false, httpStatus: resp.status, error: explainGeminiError(resp.status, data && data.error && data.error.message), models: [] };
  }
  const models = (Array.isArray(data.models) ? data.models : [])
    .filter((m) => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes("generateContent"))
    .map((m) => ({
      id: String(m.name || "").replace(/^models\//i, ""),
      displayName: String(m.displayName || m.name || "").slice(0, 80),
      description: String(m.description || "").slice(0, 140)
    }))
    .filter((m) => m.id && !/embedding|aqa|imagen|veo|tts|audio-only/i.test(m.id));
  return { ok: true, models };
}

function extractJsonObject(raw) {
  const s = String(raw || "").trim();
  const fenced = s.replace(/^```(?:json)?\s*/i, "").replace(/```$/, "").trim();
  const direct = safeParse(fenced, null);
  if (direct && typeof direct === "object") return direct;
  const start = fenced.indexOf("{");
  const end = fenced.lastIndexOf("}");
  if (start >= 0 && end > start) {
    return safeParse(fenced.slice(start, end + 1), null);
  }
  return null;
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") return res.status(204).end();

  const authCfg = isServerConfigured();
  let auth = null;
  if (authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) {
      return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Debes iniciar sesión para usar Google Gemini IA." });
    }
  }

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();

  if (req.method === "GET") {
    if (action === "status") {
      const tenantId = req.query && req.query.tenantId ? sanitizeTenantId(req.query.tenantId) : "";
      const [cfg, stats, tenantStats] = await Promise.all([
        loadServerConfig(),
        loadStats(),
        tenantId ? loadTenantStats(tenantId) : Promise.resolve(null)
      ]);
      return res.status(200).json({
        ok: true,
        apiVersion: "v2",
        capabilities: ["text", "audio_transcribe", "receipt_vision", "sentiment", "function_calling", "tenant_quotas"],
        enabled: cfg.enabled,
        hasKey: Boolean(cfg.apiKey),
        keySource: cfg.keySource,
        keyPreview: cfg.apiKey ? maskKey(cfg.apiKey) : "",
        hasSavedRedisKey: cfg.hasSavedRedisKey,
        model: cfg.model,
        temperature: cfg.temperature,
        maxOutputTokens: cfg.maxOutputTokens,
        fallbackLocal: cfg.fallbackLocal,
        persistence: hasRedis() ? "redis" : "memory",
        updatedAt: cfg.updatedAt,
        updatedBy: cfg.updatedBy,
        stats,
        tenantStats
      });
    }
    if (action === "training") {
      const tenantId = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      const training = await loadTraining(tenantId);
      return res.status(200).json({ ok: true, tenantId, training, persistence: hasRedis() ? "redis" : "memory" });
    }
    if (action === "receipts") {
      const tenantId = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      const receipts = await loadReceipts(tenantId);
      return res.status(200).json({ ok: true, tenantId, receipts, persistence: hasRedis() ? "redis" : "memory" });
    }
    if (action === "tenant_stats") {
      const tenantId = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
      const tenantStats = await loadTenantStats(tenantId);
      return res.status(200).json({ ok: true, tenantStats, persistence: hasRedis() ? "redis" : "memory" });
    }
    return res.status(400).json({ ok: false, error: "Acción GET no válida en /api/gemini." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Solicitud rechazada por política de origen (CSRF)." });
    }
    const body = await readLargeJsonBody(req);
    if (body && body.__tooLarge) return res.status(413).json({ ok: false, error: "Archivo demasiado grande para Gemini proxy (~4 MB máx)." });
    const postAction = String((body && body.action) || "").trim().toLowerCase();
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));
    const tenantId = sanitizeTenantId(body.tenantId || "umbrella-tech");

    if (postAction === "save_config") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores pueden modificar la conexión de Gemini IA." });
      const prev = await loadServerConfig();
      const rawNewKey = String(body.apiKey || "").trim();
      const clearSavedKey = Boolean(body.clearSavedKey);
      const nextKey = clearSavedKey ? "" : (rawNewKey ? rawNewKey : (prev.hasSavedRedisKey ? prev.apiKey : ""));
      const record = {
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : prev.enabled,
        apiKey: nextKey,
        model: sanitizeModelName(body.model) || prev.model || "gemini-2.5-flash",
        temperature: Number.isFinite(Number(body.temperature)) ? Math.max(0, Math.min(2, Number(body.temperature))) : prev.temperature,
        maxOutputTokens: Number.isFinite(Number(body.maxOutputTokens)) ? Math.max(64, Math.min(8192, Math.round(Number(body.maxOutputTokens)))) : prev.maxOutputTokens,
        fallbackLocal: body.fallbackLocal !== undefined ? Boolean(body.fallbackLocal) : prev.fallbackLocal,
        updatedAt: new Date().toISOString(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema"
      };
      const store = await saveServerConfig(record);
      const refreshed = await loadServerConfig();
      return res.status(200).json({
        ok: true, persistence: store,
        hasKey: Boolean(refreshed.apiKey), keySource: refreshed.keySource, keyPreview: maskKey(refreshed.apiKey),
        enabled: refreshed.enabled, model: refreshed.model, temperature: refreshed.temperature,
        maxOutputTokens: refreshed.maxOutputTokens, fallbackLocal: refreshed.fallbackLocal
      });
    }

    if (postAction === "list_models") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const cfg = await loadServerConfig();
      const keyToUse = String(body.apiKey || "").trim() || cfg.apiKey;
      if (!keyToUse) return res.status(400).json({ ok: false, error: "Falta Gemini API Key." });
      const out = await listLiveGeminiModels(keyToUse);
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    if (postAction === "test") {
      const cfg = await loadServerConfig();
      const keyToUse = String(body.apiKey || "").trim() || cfg.apiKey;
      if (!keyToUse) return res.status(400).json({ ok: false, error: "Configura una Gemini API Key." });
      const modelToUse = sanitizeModelName(body.model) || cfg.model;
      const out = await callGoogleGenerate({
        apiKey: keyToUse, model: modelToUse,
        systemInstruction: "Responde únicamente con OK y la frase breve 'Gemini v2 Multimodal operativo'.",
        contents: [{ role: "user", parts: [{ text: "Test de conexión" }] }],
        temperature: 0.1, maxOutputTokens: 64
      });
      await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    if (postAction === "save_training") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores." });
      const rawT = body.training && typeof body.training === "object" ? body.training : {};
      const cleanKb = (Array.isArray(rawT.kb) ? rawT.kb : []).slice(0, 100).map((it) => ({
        topic: String((it && it.topic) || "").trim().slice(0, 140),
        content: String((it && it.content) || "").trim().slice(0, 2000)
      })).filter((it) => it.topic && it.content);
      const cleanTraining = {
        model: String(rawT.model || "Personalizado").slice(0, 80),
        prompt: String(rawT.prompt || "").slice(0, 8000),
        tone: String(rawT.tone || "Ejecutivo").slice(0, 50),
        temp: Number.isFinite(Number(rawT.temp)) ? Math.max(0, Math.min(2, Number(rawT.temp))) : 0.4,
        hours: String(rawT.hours || "").slice(0, 160),
        escalation: String(rawT.escalation || "").slice(0, 600),
        kb: cleanKb,
        updatedAt: new Date().toISOString(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema"
      };
      const store = await saveTraining(tenantId, cleanTraining);
      return res.status(200).json({ ok: true, tenantId, training: cleanTraining, persistence: store });
    }

    if (postAction === "reconcile_receipt") {
      const receiptId = String(body.id || "").trim();
      const status = ["conciliado", "rechazado", "pendiente"].includes(body.status) ? body.status : "conciliado";
      const list = await loadReceipts(tenantId);
      const idx = list.findIndex((r) => r && r.id === receiptId);
      if (idx < 0) return res.status(404).json({ ok: false, error: "Comprobante no encontrado." });
      list[idx] = Object.assign({}, list[idx], {
        status,
        reviewedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Admin",
        reviewedAt: new Date().toISOString(),
        reviewNote: String(body.note || "").slice(0, 240)
      });
      await saveReceipts(tenantId, list);
      return res.status(200).json({ ok: true, receipt: list[idx] });
    }

    // Acciones que llaman a Google Gemini requieren config activa + chequeo de cuota SaaS por empresa
    if (["generate", "transcribe_audio", "analyze_receipt", "analyze_sentiment", "agent_tools"].includes(postAction)) {
      const cfg = await loadServerConfig();
      if (!cfg.enabled) return res.status(503).json({ ok: false, code: "GEMINI_DISABLED", error: "Google Gemini IA está pausado." });
      if (!cfg.apiKey) return res.status(503).json({ ok: false, code: "GEMINI_NOT_CONFIGURED", error: "Google Gemini IA no tiene API Key configurada." });
      const quota = await checkTenantQuota(tenantId);
      if (!quota.allowed) {
        return res.status(429).json({ ok: false, code: "SAAS_QUOTA_EXCEEDED", error: quota.reason });
      }

      const modelToUse = sanitizeModelName(body.model) || cfg.model;

      if (postAction === "transcribe_audio") {
        const parsed = parseDataUrl(body.audioDataUrl || body.dataUrl, body.mimeType || "audio/ogg");
        if (!parsed) return res.status(400).json({ ok: false, error: "Audio inválido o excede 4 MB." });
        const sys = `Eres un transcriptor experto de notas de voz de WhatsApp en español venezolano y latinoamericano. Devuelve ÚNICAMENTE JSON válido con esta estructura exacta:
{"transcript":"transcripción fiel en español","summary":"resumen de 1 línea","sentiment":"positivo|neutral|frustrado|critico","shouldEscalate":false,"suggestedReply":"borrador breve y amable para el agente"}`;
        const out = await callGoogleGenerate({
          apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys,
          contents: [{ role: "user", parts: [
            { text: "Transcribe exactamente esta nota de voz del cliente, detecta sentimiento e intención y sugiere respuesta." },
            { inlineData: { mimeType: parsed.mimeType.split(";")[0], data: parsed.base64 } }
          ]}],
          temperature: 0.1, maxOutputTokens: 1024, responseMimeType: "application/json", timeoutMs: 28000
        });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error, kind: "audio" });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);
        const obj = extractJsonObject(out.text) || { transcript: out.text, summary: "", sentiment: "neutral", shouldEscalate: false, suggestedReply: "" };
        return res.status(200).json({ ok: true, model: modelToUse, latencyMs: out.latencyMs, usage: out.usage, result: obj, sha256: parsed.sha256 });
      }

      if (postAction === "analyze_receipt") {
        const parsed = parseDataUrl(body.imageDataUrl || body.dataUrl, body.mimeType || "image/jpeg");
        if (!parsed) return res.status(400).json({ ok: false, error: "Imagen de comprobante inválida o excede 4 MB." });
        const expectedAmount = Number(body.expectedAmount || 0);
        const expectedCurrency = String(body.expectedCurrency || "USD").toUpperCase();
        const bcvRate = Number(body.bcvRate || 0);

        const sys = `Eres un auditor financiero experto en comprobantes bancarios de Venezuela y LATAM (Pago Móvil, Zelle, Binance Pay, Transferencia Bancaria, Zinli, PayPal).
Extrae los datos visibles y devuelve ÚNICAMENTE JSON válido:
{"isReceipt":true,"paymentMethod":"Pago Móvil|Zelle|Binance Pay|Transferencia|Otro","bank":"nombre del banco o plataforma","reference":"número de referencia completo sin espacios","amount":0,"currency":"VES|USD|USDT","date":"YYYY-MM-DD o texto visible","payer":"nombre/teléfono/cédula si es visible","receiver":"destinatario si es visible","confidence":0.95,"possibleEditFlags":[],"summary":"resumen breve"}
Si la imagen NO es un comprobante de pago, pon "isReceipt": false.`;

        const out = await callGoogleGenerate({
          apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys,
          contents: [{ role: "user", parts: [
            { text: `Analiza esta captura de comprobante.${expectedAmount ? ` Monto esperado de cotización: ${expectedAmount} ${expectedCurrency}${bcvRate > 0 ? ` (Tasa BCV: ${bcvRate} Bs/USD)` : ""}.` : ""}` },
            { inlineData: { mimeType: parsed.mimeType.split(";")[0], data: parsed.base64 } }
          ]}],
          temperature: 0.05, maxOutputTokens: 1024, responseMimeType: "application/json", timeoutMs: 28000
        });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error, kind: "receipt" });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);

        const extracted = extractJsonObject(out.text) || { isReceipt: false, summary: out.text };
        const normRef = String(extracted.reference || "").replace(/\s+/g, "").toUpperCase();
        const normBank = String(extracted.bank || "").trim().toUpperCase();
        const refKey = normRef ? `${normBank || "GEN"}|${normRef}` : "";
        const sha = String(body.sha256Client || parsed.sha256).toLowerCase();

        // Control anti-duplicado real en Redis (NUNCA autoconfirmar)
        const existingList = await loadReceipts(tenantId);
        const dup = extracted.isReceipt ? existingList.find((r) => (sha && r.sha256 === sha) || (refKey && r.refKey === refKey)) : null;

        let amountMatchesQuote = null;
        if (extracted.isReceipt && expectedAmount > 0 && Number(extracted.amount || 0) > 0) {
          const recAmt = Number(extracted.amount);
          const recCur = String(extracted.currency || "").toUpperCase();
          if (recCur === expectedCurrency || (recCur === "USDT" && expectedCurrency === "USD")) {
            amountMatchesQuote = Math.abs(recAmt - expectedAmount) <= 0.5;
          } else if (recCur === "VES" && expectedCurrency === "USD" && bcvRate > 0) {
            const expectedBs = expectedAmount * bcvRate;
            amountMatchesQuote = Math.abs(recAmt - expectedBs) / expectedBs <= 0.02;
          }
        }

        let record = null;
        if (extracted.isReceipt) {
          record = {
            id: `rcpt-${Date.now()}-${crypto.randomBytes(2).toString("hex")}`,
            tenantId,
            chatId: String(body.chatId || ""),
            clientName: String(body.clientName || "").slice(0, 120),
            paymentMethod: String(extracted.paymentMethod || "Pago Móvil"),
            bank: String(extracted.bank || ""),
            reference: String(extracted.reference || ""),
            refKey,
            amount: Number(extracted.amount || 0),
            currency: String(extracted.currency || "VES"),
            date: String(extracted.date || ""),
            payer: String(extracted.payer || ""),
            receiver: String(extracted.receiver || ""),
            confidence: Number(extracted.confidence || 0),
            possibleEditFlags: Array.isArray(extracted.possibleEditFlags) ? extracted.possibleEditFlags : [],
            sha256: sha,
            amountMatchesQuote,
            duplicate: Boolean(dup),
            duplicateOfId: dup ? dup.id : "",
            duplicateOfDate: dup ? dup.createdAt : "",
            status: dup ? "duplicado_alerta" : "pendiente_conciliacion",
            createdAt: new Date().toISOString(),
            createdBy: auth ? auth.user.name : "Sistema"
          };
          existingList.unshift(record);
          await saveReceipts(tenantId, existingList);
        }

        return res.status(200).json({
          ok: true,
          model: modelToUse,
          latencyMs: out.latencyMs,
          usage: out.usage,
          extracted,
          duplicate: Boolean(dup),
          duplicateRecord: dup || null,
          amountMatchesQuote,
          suggestedKanbanStatus: extracted.isReceipt ? "Pago por conciliar" : "",
          record
        });
      }

      if (postAction === "analyze_sentiment") {
        const text = String(body.text || "").trim().slice(0, 3000);
        if (!text) return res.status(400).json({ ok: false, error: "Texto vacío." });
        const sys = `Analiza el sentimiento y riesgo de escalamiento de este mensaje de cliente. Devuelve ÚNICAMENTE JSON válido:
{"sentiment":"positivo|neutral|frustrado|critico","score":5,"keywords":[],"shouldEscalate":false,"reason":"breve motivo"}`;
        const out = await callGoogleGenerate({
          apiKey: cfg.apiKey, model: modelToUse, systemInstruction: sys,
          contents: [{ role: "user", parts: [{ text }] }],
          temperature: 0.05, maxOutputTokens: 256, responseMimeType: "application/json", timeoutMs: 12000
        });
        await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
        if (!out.ok) return res.status(out.httpStatus || 502).json(out);
        return res.status(200).json({ ok: true, result: extractJsonObject(out.text) || { sentiment: "neutral", score: 5, shouldEscalate: false } });
      }

      if (postAction === "agent_tools") {
        const contents = normalizeContents(body);
        if (!contents.length) return res.status(400).json({ ok: false, error: "Historial vacío." });
        const tempToUse = Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature;
        const maxTok = Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens;
        const out = await callGoogleGenerate({
          apiKey: cfg.apiKey,
          model: modelToUse,
          systemInstruction: body.systemInstruction || "",
          contents,
          temperature: tempToUse,
          maxOutputTokens: maxTok,
          tools: Array.isArray(body.tools) && body.tools.length ? body.tools : DEFAULT_CRM_TOOLS
        });
        await bumpStats({
          tenantId,
          tokens: out.ok ? out.usage.totalTokens : 0,
          latencyMs: out.latencyMs,
          model: modelToUse,
          error: out.ok ? "" : out.error,
          kind: out.ok && out.functionCalls && out.functionCalls.length ? "tool" : "text"
        });
        return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
      }

      // generate clásico (retrocompatible 100%)
      const contents = normalizeContents(body);
      if (!contents.length) return res.status(400).json({ ok: false, error: "El prompt o historial de conversación está vacío." });
      const tempToUse = Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature;
      const maxTok = Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens;
      let out = await callGoogleGenerate({
        apiKey: cfg.apiKey, model: modelToUse, systemInstruction: body.systemInstruction || "",
        contents, temperature: tempToUse, maxOutputTokens: maxTok, responseMimeType: body.responseMimeType || ""
      });
      if (!out.ok && (out.httpStatus === 503 || out.httpStatus === 500)) {
        await new Promise((r) => setTimeout(r, 700));
        out = await callGoogleGenerate({
          apiKey: cfg.apiKey, model: modelToUse, systemInstruction: body.systemInstruction || "",
          contents, temperature: tempToUse, maxOutputTokens: maxTok, responseMimeType: body.responseMimeType || ""
        });
      }
      await bumpStats({ tenantId, tokens: out.ok ? out.usage.totalTokens : 0, latencyMs: out.latencyMs, model: modelToUse, error: out.ok ? "" : out.error });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida en /api/gemini." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
