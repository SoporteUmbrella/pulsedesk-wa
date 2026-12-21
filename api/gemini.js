// api/gemini.js
// Proxy seguro y persistente de Google Gemini AI para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Guarda la clave API, modelo y entrenamiento/Base de Conocimiento (RAG) por empresa en Upstash Redis,
// sin exponer nunca la clave al navegador.
//
// Variables de entorno opcionales (recomendadas para producción):
//   - GEMINI_API_KEY       (clave de Google AI Studio; si no existe, el SuperAdmin puede guardarla desde el modal)
//   - GEMINI_DEFAULT_MODEL (ej. gemini-2.5-flash)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN
//   - AUTH_SESSION_SECRET  (misma que usa api/auth.js)

import {
  ADMIN_ROLES,
  applyCors,
  authenticateRequest,
  cleanEnv,
  hasRedis,
  isOriginTrustedForMutation,
  isServerConfigured,
  readBody,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  CONFIG: "pulsedesk:gemini:config:v1",
  STATS: "pulsedesk:gemini:stats:v1",
  TRAINING_PREFIX: "pulsedesk:ai:training:v1:"
};

const mem =
  globalThis.__pfGeminiMemStore ||
  (globalThis.__pfGeminiMemStore = {
    config: null,
    stats: { totalCalls: 0, totalTokens: 0, lastCallAt: "", lastLatencyMs: 0, lastModel: "", lastError: "" },
    training: {}
  });

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fallback; }
}

function sanitizeModelName(name) {
  const s = String(name || "").trim().replace(/^models\//i, "");
  if (!s || !/^[a-zA-Z0-9._-]{3,80}$/.test(s)) return "";
  return s;
}

function sanitizeTenantId(id) {
  const s = String(id || "default").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 64);
  return s || "default";
}

function maskKey(k) {
  const s = String(k || "").trim();
  if (!s) return "";
  if (s.length <= 10) return "****";
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

async function loadServerConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", KEYS.CONFIG]);
      const parsed = safeParse(raw, null);
      if (parsed && typeof parsed === "object") {
        saved = parsed;
        mem.config = parsed;
      }
    } catch (_) {}
  }
  const envKey = cleanEnv("GEMINI_API_KEY", "");
  const envModel = sanitizeModelName(cleanEnv("GEMINI_DEFAULT_MODEL", "")) || "gemini-2.5-flash";
  const cfg = saved && typeof saved === "object" ? saved : {};
  const effectiveKey = String(cfg.apiKey || "").trim() || envKey;
  const keySource = cfg.apiKey ? "redis" : (envKey ? "env" : "none");
  return {
    enabled: cfg.enabled !== false,
    apiKey: effectiveKey,
    keySource,
    hasSavedRedisKey: Boolean(cfg.apiKey),
    model: sanitizeModelName(cfg.model) || envModel,
    temperature: Number.isFinite(Number(cfg.temperature)) ? Math.max(0, Math.min(2, Number(cfg.temperature))) : 0.4,
    maxOutputTokens: Number.isFinite(Number(cfg.maxOutputTokens)) ? Math.max(64, Math.min(8192, Math.round(Number(cfg.maxOutputTokens)))) : 1024,
    fallbackLocal: cfg.fallbackLocal !== false,
    updatedAt: cfg.updatedAt || null,
    updatedBy: cfg.updatedBy || ""
  };
}

async function saveServerConfig(nextCfg) {
  mem.config = nextCfg;
  if (hasRedis()) {
    try {
      await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(nextCfg)]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

async function loadStats() {
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", KEYS.STATS]);
      const parsed = safeParse(raw, null);
      if (parsed && typeof parsed === "object") {
        mem.stats = Object.assign({}, mem.stats, parsed);
      }
    } catch (_) {}
  }
  return mem.stats;
}

async function bumpStats({ tokens = 0, latencyMs = 0, model = "", error = "" }) {
  const st = await loadStats();
  st.totalCalls = Number(st.totalCalls || 0) + (error ? 0 : 1);
  st.totalTokens = Number(st.totalTokens || 0) + Number(tokens || 0);
  st.lastCallAt = new Date().toISOString();
  if (latencyMs) st.lastLatencyMs = Math.round(latencyMs);
  if (model) st.lastModel = model;
  st.lastError = error ? String(error).slice(0, 220) : "";
  mem.stats = st;
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.STATS, JSON.stringify(st)]); } catch (_) {}
  }
}

async function loadTraining(tenantId) {
  const tid = sanitizeTenantId(tenantId);
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", `${KEYS.TRAINING_PREFIX}${tid}`]);
      const parsed = safeParse(raw, null);
      if (parsed && typeof parsed === "object") {
        mem.training[tid] = parsed;
        return parsed;
      }
    } catch (_) {}
  }
  return mem.training[tid] || null;
}

async function saveTraining(tenantId, trainingObj) {
  const tid = sanitizeTenantId(tenantId);
  mem.training[tid] = trainingObj;
  if (hasRedis()) {
    try {
      await redisCmd(["SET", `${KEYS.TRAINING_PREFIX}${tid}`, JSON.stringify(trainingObj)]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

function explainGeminiError(httpStatus, errMsg) {
  const m = String(errMsg || "");
  if (httpStatus === 400 && /api.?key/i.test(m)) {
    return "La clave GEMINI_API_KEY es inválida o está mal escrita. Revísala en Google AI Studio.";
  }
  if (httpStatus === 403) {
    return "Acceso denegado por Google Gemini (clave restringida, proyecto sin permisos o región bloqueada).";
  }
  if (httpStatus === 404) {
    return `Modelo no disponible en esta cuenta (${m.slice(0, 120)}). Pulsa "Detectar modelos" en Conectar Gemini IA.`;
  }
  if (httpStatus === 429) {
    return "Límite de cuota / velocidad de Google Gemini alcanzado. Espera unos segundos o revisa tu plan en Google AI Studio.";
  }
  if (httpStatus === 503 || httpStatus === 500) {
    return "El servicio de Google Gemini está temporalmente ocupado. Intenta de nuevo en unos segundos.";
  }
  return m || `Error HTTP ${httpStatus} al conectar con Google Gemini.`;
}

function normalizeContents(body) {
  if (Array.isArray(body.contents) && body.contents.length > 0) {
    const clean = [];
    for (const item of body.contents.slice(-20)) {
      if (!item || typeof item !== "object") continue;
      const role = item.role === "model" ? "model" : "user";
      let parts = [];
      if (Array.isArray(item.parts)) {
        parts = item.parts
          .map((p) => ({ text: String((p && p.text) || "").slice(0, 8000) }))
          .filter((p) => p.text.trim().length > 0);
      } else if (typeof item.text === "string" && item.text.trim()) {
        parts = [{ text: item.text.slice(0, 8000) }];
      }
      if (parts.length > 0) clean.push({ role, parts });
    }
    if (clean.length > 0) return clean;
  }
  const single = String(body.prompt || "").trim().slice(0, 12000);
  if (!single) return [];
  return [{ role: "user", parts: [{ text: single }] }];
}

async function callGoogleGenerate({ apiKey, model, systemInstruction, contents, temperature, maxOutputTokens, responseMimeType }) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const payload = {
    contents,
    generationConfig: {
      temperature: Math.max(0, Math.min(2, Number(temperature ?? 0.4))),
      maxOutputTokens: Math.max(64, Math.min(8192, Math.round(Number(maxOutputTokens ?? 1024))))
    }
  };
  if (systemInstruction && String(systemInstruction).trim()) {
    payload.systemInstruction = { parts: [{ text: String(systemInstruction).slice(0, 16000) }] };
  }
  if (responseMimeType === "application/json") {
    payload.generationConfig.responseMimeType = "application/json";
  }

  const t0 = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 18000);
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
      return {
        ok: false,
        httpStatus: resp.status,
        error: explainGeminiError(resp.status, apiMsg),
        rawError: apiMsg,
        latencyMs
      };
    }

    const cand = data && Array.isArray(data.candidates) ? data.candidates[0] : null;
    const textParts = (cand && cand.content && Array.isArray(cand.content.parts))
      ? cand.content.parts.map((p) => p.text || "").join("").trim()
      : "";
    if (!textParts) {
      const blockReason = (data && data.promptFeedback && data.promptFeedback.blockReason) || (cand && cand.finishReason) || "Sin texto";
      return {
        ok: false,
        httpStatus: 502,
        error: `Gemini no devolvió texto (${blockReason}).`,
        latencyMs
      };
    }
    const usage = (data && data.usageMetadata) || {};
    const totalTokens = Number(usage.totalTokenCount || (Number(usage.promptTokenCount || 0) + Number(usage.candidatesTokenCount || 0)));
    return {
      ok: true,
      text: textParts,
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
      error: isAbort ? "Tiempo de espera agotado (18 s) al consultar Google Gemini." : (err && err.message ? err.message : "Error de red con Google Gemini."),
      latencyMs
    };
  } finally {
    clearTimeout(timer);
  }
}

async function listLiveGeminiModels(apiKey) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}&pageSize=100`;
  const resp = await fetch(url, { method: "GET", headers: { Accept: "application/json" } });
  const raw = await resp.text();
  let data = {};
  try { data = JSON.parse(raw); } catch (_) {}
  if (!resp.ok) {
    const apiMsg = (data && data.error && data.error.message) || `HTTP ${resp.status}`;
    return { ok: false, httpStatus: resp.status, error: explainGeminiError(resp.status, apiMsg), models: [] };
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

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  // Si AUTH_SESSION_SECRET está configurado, exigir sesión válida del usuario
  const authCfg = isServerConfigured();
  let auth = null;
  if (authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) {
      return res.status(401).json({
        ok: false,
        code: "UNAUTHORIZED",
        error: "Debes iniciar sesión para usar Google Gemini IA."
      });
    }
  }

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();

  if (req.method === "GET") {
    if (action === "status") {
      const [cfg, stats] = await Promise.all([loadServerConfig(), loadStats()]);
      return res.status(200).json({
        ok: true,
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
        stats
      });
    }

    if (action === "training") {
      const tenantId = (req.query && req.query.tenantId) || "umbrella-tech";
      const training = await loadTraining(tenantId);
      return res.status(200).json({
        ok: true,
        tenantId: sanitizeTenantId(tenantId),
        training,
        persistence: hasRedis() ? "redis" : "memory"
      });
    }

    return res.status(400).json({ ok: false, error: "Acción GET no válida en /api/gemini." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Solicitud rechazada por política de origen (CSRF)." });
    }

    const body = await readBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));

    if (postAction === "save_config") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar la conexión de Gemini IA." });
      }
      const prev = await loadServerConfig();
      const rawNewKey = String(body.apiKey || "").trim();
      const clearSavedKey = Boolean(body.clearSavedKey);
      const nextKey = clearSavedKey ? "" : (rawNewKey ? rawNewKey : (prev.hasSavedRedisKey ? prev.apiKey : ""));
      const nextModel = sanitizeModelName(body.model) || prev.model || "gemini-2.5-flash";
      const nextTemp = Number.isFinite(Number(body.temperature)) ? Math.max(0, Math.min(2, Number(body.temperature))) : prev.temperature;
      const nextMaxTokens = Number.isFinite(Number(body.maxOutputTokens)) ? Math.max(64, Math.min(8192, Math.round(Number(body.maxOutputTokens)))) : prev.maxOutputTokens;

      const record = {
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : prev.enabled,
        apiKey: nextKey,
        model: nextModel,
        temperature: nextTemp,
        maxOutputTokens: nextMaxTokens,
        fallbackLocal: body.fallbackLocal !== undefined ? Boolean(body.fallbackLocal) : prev.fallbackLocal,
        updatedAt: new Date().toISOString(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema"
      };
      const store = await saveServerConfig(record);
      const refreshed = await loadServerConfig();
      return res.status(200).json({
        ok: true,
        persistence: store,
        hasKey: Boolean(refreshed.apiKey),
        keySource: refreshed.keySource,
        keyPreview: refreshed.apiKey ? maskKey(refreshed.apiKey) : "",
        enabled: refreshed.enabled,
        model: refreshed.model,
        temperature: refreshed.temperature,
        maxOutputTokens: refreshed.maxOutputTokens,
        fallbackLocal: refreshed.fallbackLocal
      });
    }

    if (postAction === "list_models") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo administradores pueden listar modelos con la clave del servidor." });
      }
      const cfg = await loadServerConfig();
      const keyToUse = String(body.apiKey || "").trim() || cfg.apiKey;
      if (!keyToUse) {
        return res.status(400).json({ ok: false, error: "Primero pega una API Key de Google AI Studio o define GEMINI_API_KEY en Vercel." });
      }
      const out = await listLiveGeminiModels(keyToUse);
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    if (postAction === "test") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo administradores pueden probar la conexión de Gemini IA." });
      }
      const cfg = await loadServerConfig();
      const keyToUse = String(body.apiKey || "").trim() || cfg.apiKey;
      const modelToUse = sanitizeModelName(body.model) || cfg.model;
      if (!keyToUse) {
        return res.status(400).json({ ok: false, error: "No hay API Key configurada. Pega tu clave de Google AI Studio o define GEMINI_API_KEY en Vercel." });
      }
      const out = await callGoogleGenerate({
        apiKey: keyToUse,
        model: modelToUse,
        systemInstruction: "Responde en una sola frase corta en español confirmando que estás activo y operativo para Umbrella Technology LLC (PulseFlow Enterprise).",
        contents: [{ role: "user", parts: [{ text: "Prueba de conexión en vivo." }] }],
        temperature: 0.2,
        maxOutputTokens: 80
      });
      await bumpStats({
        tokens: out.ok ? out.usage.totalTokens : 0,
        latencyMs: out.latencyMs,
        model: modelToUse,
        error: out.ok ? "" : out.error
      });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    if (postAction === "save_training") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden actualizar el Entrenamiento IA." });
      }
      const tenantId = sanitizeTenantId(body.tenantId || "umbrella-tech");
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

    if (postAction === "generate") {
      const cfg = await loadServerConfig();
      if (!cfg.enabled) {
        return res.status(503).json({ ok: false, code: "GEMINI_DISABLED", error: "Google Gemini IA está pausado en Conectar Gemini IA." });
      }
      if (!cfg.apiKey) {
        return res.status(503).json({
          ok: false,
          code: "GEMINI_NOT_CONFIGURED",
          error: "Google Gemini IA no tiene API Key configurada. Ábrela en Canales & Conexiones → Conectar Gemini IA."
        });
      }
      const contents = normalizeContents(body);
      if (contents.length === 0) {
        return res.status(400).json({ ok: false, error: "El prompt o historial de conversación está vacío." });
      }
      const modelToUse = sanitizeModelName(body.model) || cfg.model;
      const tempToUse = Number.isFinite(Number(body.temperature)) ? Number(body.temperature) : cfg.temperature;
      const maxTok = Number.isFinite(Number(body.maxOutputTokens)) ? Number(body.maxOutputTokens) : cfg.maxOutputTokens;

      let out = await callGoogleGenerate({
        apiKey: cfg.apiKey,
        model: modelToUse,
        systemInstruction: body.systemInstruction || "",
        contents,
        temperature: tempToUse,
        maxOutputTokens: maxTok,
        responseMimeType: body.responseMimeType || ""
      });

      // Un solo reintento rápido en caso de 503 transitorio
      if (!out.ok && (out.httpStatus === 503 || out.httpStatus === 500)) {
        await new Promise((r) => setTimeout(r, 700));
        out = await callGoogleGenerate({
          apiKey: cfg.apiKey,
          model: modelToUse,
          systemInstruction: body.systemInstruction || "",
          contents,
          temperature: tempToUse,
          maxOutputTokens: maxTok,
          responseMimeType: body.responseMimeType || ""
        });
      }

      await bumpStats({
        tokens: out.ok ? out.usage.totalTokens : 0,
        latencyMs: out.latencyMs,
        model: modelToUse,
        error: out.ok ? "" : out.error
      });
      return res.status(out.ok ? 200 : (out.httpStatus || 502)).json(out);
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida en /api/gemini." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
