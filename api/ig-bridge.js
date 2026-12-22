// api/ig-bridge.js
// Puente seguro y persistente de Instagram Direct (Meta Graph API) para PulseFlow Enterprise (Vercel ESM).
// Soporta cuentas vinculadas a Página Facebook (graph.facebook.com) o Instagram Login (graph.instagram.com).
//
// Variables de entorno opcionales (recomendadas para producción):
//   - IG_PAGE_ACCESS_TOKEN  (token de página / IG User con instagram_manage_messages)
//   - IG_USER_ID            (ID de la cuenta Instagram Business / Creator)
//   - IG_PAGE_ID            (ID de la Página de Facebook vinculada, si usa graph.facebook.com)
//   - IG_VERIFY_TOKEN       (token para validar el Webhook GET en Meta Developers)
//   - IG_APP_SECRET         (opcional; verifica firma X-Hub-Signature-256 en POST)
//   - IG_GRAPH_VERSION      (por defecto v21.0)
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
  readBody,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  CONFIG: "pulsedesk:ig:config:v1",
  MESSAGES: "pulsedesk:ig:messages:v1",
  WEBHOOK_LOG: "pulsedesk:ig:webhook_log:v1",
  META: "pulsedesk:ig:meta:v1"
};

const MAX_MESSAGES = 400;
const MAX_LOGS = 80;

const mem =
  globalThis.__pfIgMemStore ||
  (globalThis.__pfIgMemStore = {
    config: null,
    messages: [],
    webhookLog: [],
    meta: { totalIn: 0, totalOut: 0, webhookEvents: 0, lastWebhookAt: "", lastError: "" }
  });

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fallback; }
}

function maskSecret(val) {
  const s = String(val || "").trim();
  if (!s) return "";
  return s.length <= 10 ? "••••••" : `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

async function loadConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.CONFIG]), null);
      if (p) { saved = p; mem.config = p; }
    } catch (_) {}
  }
  saved = saved && typeof saved === "object" ? saved : {};
  const accessToken = cleanEnv("IG_PAGE_ACCESS_TOKEN", "") || String(saved.accessToken || "").trim();
  const igUserId = cleanEnv("IG_USER_ID", "") || String(saved.igUserId || "").trim();
  const pageId = cleanEnv("IG_PAGE_ID", "") || String(saved.pageId || "").trim();
  const verifyToken = cleanEnv("IG_VERIFY_TOKEN", "") || String(saved.verifyToken || "pulseflow_ig_verify_2026").trim();
  const appSecret = cleanEnv("IG_APP_SECRET", "") || String(saved.appSecret || "").trim();
  const graphVersion = String(saved.graphVersion || cleanEnv("IG_GRAPH_VERSION", "v21.0")).trim().replace(/[^a-zA-Z0-9.]/g, "") || "v21.0";
  const apiHost = saved.apiHost === "instagram" ? "instagram" : "facebook";

  return {
    accessToken,
    igUserId,
    pageId,
    verifyToken,
    appSecret,
    graphVersion,
    apiHost,
    enabled: saved.enabled !== false,
    autoCreateChat: saved.autoCreateChat !== false,
    autoReplyAi: Boolean(saved.autoReplyAi),
    hasToken: Boolean(accessToken),
    hasAppSecret: Boolean(appSecret),
    tokenPreview: maskSecret(accessToken),
    credentialSource: cleanEnv("IG_PAGE_ACCESS_TOKEN", "") ? "env" : (saved.accessToken ? "redis" : "none"),
    updatedAt: saved.updatedAt || "",
    updatedBy: saved.updatedBy || ""
  };
}

function publicConfig(cfg) {
  return {
    hasToken: cfg.hasToken,
    tokenPreview: cfg.tokenPreview,
    hasAppSecret: cfg.hasAppSecret,
    igUserId: cfg.igUserId,
    pageId: cfg.pageId,
    verifyToken: cfg.verifyToken,
    graphVersion: cfg.graphVersion,
    apiHost: cfg.apiHost,
    enabled: cfg.enabled,
    autoCreateChat: cfg.autoCreateChat,
    autoReplyAi: cfg.autoReplyAi,
    credentialSource: cfg.credentialSource,
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy
  };
}

async function saveConfigRaw(obj) {
  mem.config = obj;
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(obj)]); return "redis"; } catch (_) {}
  }
  return "memory";
}

async function loadMeta() {
  if (hasRedis()) {
    try {
      const m = safeParse(await redisCmd(["GET", KEYS.META]), null);
      if (m) mem.meta = Object.assign({ totalIn: 0, totalOut: 0, webhookEvents: 0, lastWebhookAt: "", lastError: "" }, m);
    } catch (_) {}
  }
  return mem.meta;
}

async function saveMeta(patch) {
  mem.meta = Object.assign({}, mem.meta, patch);
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.META, JSON.stringify(mem.meta)]); } catch (_) {}
  }
}

async function pushMessage(msg) {
  mem.messages.unshift(msg);
  if (mem.messages.length > MAX_MESSAGES) mem.messages = mem.messages.slice(0, MAX_MESSAGES);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", KEYS.MESSAGES, JSON.stringify(msg)]);
      await redisCmd(["LTRIM", KEYS.MESSAGES, "0", String(MAX_MESSAGES - 1)]);
    } catch (_) {}
  }
}

async function readMessages(sinceMs = 0) {
  let list = mem.messages;
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.MESSAGES, "0", String(MAX_MESSAGES - 1)]);
      if (Array.isArray(arr)) {
        list = arr.map((s) => safeParse(s, null)).filter(Boolean);
        mem.messages = list;
      }
    } catch (_) {}
  }
  if (sinceMs > 0) return list.filter((m) => Number(m.receivedAtMs || 0) > sinceMs).reverse();
  return list.slice(0, 150).reverse();
}

async function pushWebhookLog(entry) {
  mem.webhookLog.unshift(entry);
  if (mem.webhookLog.length > MAX_LOGS) mem.webhookLog = mem.webhookLog.slice(0, MAX_LOGS);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", KEYS.WEBHOOK_LOG, JSON.stringify(entry)]);
      await redisCmd(["LTRIM", KEYS.WEBHOOK_LOG, "0", String(MAX_LOGS - 1)]);
    } catch (_) {}
  }
}

async function readWebhookLog() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.WEBHOOK_LOG, "0", String(MAX_LOGS - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((s) => safeParse(s, null)).filter(Boolean);
        mem.webhookLog = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.webhookLog;
}

function graphBaseUrl(cfg) {
  return cfg.apiHost === "instagram"
    ? `https://graph.instagram.com/${cfg.graphVersion}`
    : `https://graph.facebook.com/${cfg.graphVersion}`;
}

export async function handleInstagramWebhookGet(req, res) {
  const cfg = await loadConfig();
  const mode = String((req.query && req.query["hub.mode"]) || "");
  const token = String((req.query && req.query["hub.verify_token"]) || "");
  const challenge = String((req.query && req.query["hub.challenge"]) || "");
  if (mode === "subscribe" && token && token === cfg.verifyToken) {
    res.setHeader("Content-Type", "text/plain");
    return res.status(200).send(challenge || "OK");
  }
  return res.status(403).json({ ok: false, error: "Verify token de Instagram inválido." });
}

export async function handleInstagramWebhookPost(req, res) {
  const cfg = await loadConfig();
  const meta = await loadMeta();
  let rawStr = "";
  let body = null;
  if (req.body && typeof req.body === "object") {
    body = req.body;
    rawStr = JSON.stringify(req.body);
  } else if (typeof req.body === "string") {
    rawStr = req.body;
    body = safeParse(rawStr, {});
  } else if (req && typeof req.on === "function" && !req.readableEnded) {
    const chunks = [];
    for await (const ch of req) chunks.push(Buffer.isBuffer(ch) ? ch : Buffer.from(ch));
    rawStr = Buffer.concat(chunks).toString("utf8");
    body = safeParse(rawStr, {});
  }
  body = body || {};

  // Verificar firma HMAC opcional si IG_APP_SECRET está definido
  let sigOk = true;
  if (cfg.appSecret && req.headers && req.headers["x-hub-signature-256"]) {
    const expected = "sha256=" + crypto.createHmac("sha256", cfg.appSecret).update(rawStr).digest("hex");
    const got = String(req.headers["x-hub-signature-256"]);
    try {
      const a = Buffer.from(expected);
      const b = Buffer.from(got);
      sigOk = a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch (_) { sigOk = false; }
    if (!sigOk) {
      await pushWebhookLog({ at: new Date().toISOString(), status: "sig_invalid", messagesCount: 0, summary: "Firma X-Hub-Signature-256 inválida" });
      return res.status(403).json({ ok: false, error: "Firma inválida." });
    }
  }

  let added = 0;
  const entries = Array.isArray(body.entry) ? body.entry : [];
  for (const ent of entries) {
    const messaging = Array.isArray(ent.messaging) ? ent.messaging : [];
    for (const ev of messaging) {
      if (!ev || !ev.message) continue;
      if (ev.message.is_echo) continue;
      const senderId = String((ev.sender && ev.sender.id) || "");
      const msg = ev.message;
      const att = Array.isArray(msg.attachments) && msg.attachments[0] ? msg.attachments[0] : null;
      const type = att ? (att.type === "image" ? "image" : (att.type === "audio" ? "audio" : (att.type === "video" ? "video" : "document"))) : "text";
      const url = att && att.payload && att.payload.url ? String(att.payload.url) : "";
      const text = String(msg.text || (type === "image" ? "[Imagen recibida en Instagram]" : (type === "audio" ? "[Audio recibido en Instagram]" : (type === "video" ? "[Video recibido en Instagram]" : "[Archivo recibido en Instagram]")))).slice(0, 2000);
      const tsMs = Number(ev.timestamp || Date.now());
      const item = {
        id: String(msg.mid || `ig-${tsMs}-${crypto.randomBytes(3).toString("hex")}`),
        direction: "inbound",
        igUserId: senderId,
        senderName: `IG ${senderId.slice(-6)}`,
        type,
        text,
        mediaUrl: url,
        receivedAtMs: tsMs,
        timeLabel: new Date(tsMs).toLocaleTimeString("es-US", { hour: "2-digit", minute: "2-digit", timeZone: "America/New_York" }),
        source: "Instagram Webhook"
      };
      await pushMessage(item);
      added += 1;
    }
  }

  await saveMeta({
    webhookEvents: Number(meta.webhookEvents || 0) + 1,
    totalIn: Number(meta.totalIn || 0) + added,
    lastWebhookAt: new Date().toISOString()
  });
  await pushWebhookLog({
    at: new Date().toISOString(),
    status: added ? "ingested" : "ok_no_msg",
    object: String(body.object || ""),
    messagesCount: added,
    summary: added ? `${added} mensaje(s) DM procesado(s)` : `Evento recibido (${body.object || "desconocido"})`
  });

  return res.status(200).json({ ok: true, added });
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") return res.status(204).end();

  const srv = isServerConfigured();
  if (!srv.ok) {
    return res.status(503).json({ ok: false, code: "AUTH_NOT_CONFIGURED", error: `Configura primero AUTH_SESSION_SECRET en Vercel: ${srv.missing.join(", ")}` });
  }

  const auth = await authenticateRequest(req);
  if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida o expirada." });

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const cfg = await loadConfig();
  const meta = await loadMeta();
  const persistence = hasRedis() ? "redis" : "memory";

  if (req.method === "GET") {
    if (action === "status") {
      return res.status(200).json({ ok: true, apiVersion: "v1", persistence, config: publicConfig(cfg), stats: meta });
    }
    if (action === "health") {
      if (!cfg.hasToken) {
        return res.status(200).json({ ok: true, configured: false, persistence, config: publicConfig(cfg), igCheck: { ok: false, error: "Sin token de acceso de Instagram configurado." } });
      }
      try {
        const target = cfg.igUserId || (cfg.apiHost === "instagram" ? "me" : (cfg.pageId || "me"));
        const fields = cfg.apiHost === "instagram" ? "id,username,name,account_type" : "id,username,name,followers_count";
        const r = await fetch(`${graphBaseUrl(cfg)}/${encodeURIComponent(target)}?fields=${encodeURIComponent(fields)}&access_token=${encodeURIComponent(cfg.accessToken)}`);
        const d = await r.json().catch(() => ({}));
        if (!r.ok || d.error) {
          const errMsg = (d.error && d.error.message) || `Graph API HTTP ${r.status}`;
          await saveMeta({ lastError: errMsg });
          return res.status(200).json({ ok: false, configured: true, persistence, config: publicConfig(cfg), igCheck: { ok: false, error: errMsg } });
        }
        await saveMeta({ lastError: "" });
        return res.status(200).json({
          ok: true,
          configured: true,
          persistence,
          config: publicConfig(cfg),
          igCheck: { ok: true, id: d.id, username: d.username || d.name || target, name: d.name || "", followersCount: d.followers_count }
        });
      } catch (err) {
        await saveMeta({ lastError: err.message });
        return res.status(200).json({ ok: false, configured: true, persistence, config: publicConfig(cfg), igCheck: { ok: false, error: err.message } });
      }
    }
    if (action === "messages") {
      const sinceMs = Number((req.query && req.query.sinceMs) || 0);
      const messages = await readMessages(sinceMs);
      return res.status(200).json({ ok: true, persistence, messages, stats: meta });
    }
    if (action === "webhook_log") {
      const logs = await readWebhookLog();
      return res.status(200).json({ ok: true, persistence, logs, stats: meta });
    }
    return res.status(400).json({ ok: false, error: "Acción GET no válida." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const body = await readBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();

    if (postAction === "save_config") {
      if (!ADMIN_ROLES.has(auth.user.role)) return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar Instagram API." });
      const prev = mem.config || (hasRedis() ? safeParse(await redisCmd(["GET", KEYS.CONFIG]), {}) : {}) || {};
      const next = Object.assign({}, prev, {
        igUserId: body.igUserId !== undefined ? String(body.igUserId || "").trim() : (prev.igUserId || ""),
        pageId: body.pageId !== undefined ? String(body.pageId || "").trim() : (prev.pageId || ""),
        verifyToken: body.verifyToken !== undefined ? String(body.verifyToken || "").trim() : (prev.verifyToken || "pulseflow_ig_verify_2026"),
        graphVersion: body.graphVersion !== undefined ? String(body.graphVersion || "v21.0").trim() : (prev.graphVersion || "v21.0"),
        apiHost: body.apiHost === "instagram" ? "instagram" : "facebook",
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : (prev.enabled !== false),
        autoCreateChat: body.autoCreateChat !== undefined ? Boolean(body.autoCreateChat) : (prev.autoCreateChat !== false),
        autoReplyAi: body.autoReplyAi !== undefined ? Boolean(body.autoReplyAi) : Boolean(prev.autoReplyAi),
        updatedAt: new Date().toISOString(),
        updatedBy: `${auth.user.name} (${auth.user.role})`
      });
      if (body.clearToken) next.accessToken = "";
      else if (body.accessToken !== undefined && String(body.accessToken).trim() !== "") next.accessToken = String(body.accessToken).trim();
      if (body.clearAppSecret) next.appSecret = "";
      else if (body.appSecret !== undefined && String(body.appSecret).trim() !== "") next.appSecret = String(body.appSecret).trim();

      const savedIn = await saveConfigRaw(next);
      return res.status(200).json({ ok: true, persistence: savedIn, config: publicConfig(await loadConfig()) });
    }

    if (postAction === "clear_webhook_log") {
      if (!ADMIN_ROLES.has(auth.user.role)) return res.status(403).json({ ok: false, error: "Permisos insuficientes." });
      mem.webhookLog = [];
      if (hasRedis()) { try { await redisCmd(["DEL", KEYS.WEBHOOK_LOG]); } catch (_) {} }
      return res.status(200).json({ ok: true });
    }

    if (postAction === "test_receive") {
      const senderId = String(body.igUserId || "9988776655").trim();
      const tsMs = Date.now();
      const item = {
        id: `ig-test-${tsMs}`,
        direction: "inbound",
        igUserId: senderId,
        senderName: String(body.senderName || "Cliente Prueba IG").slice(0, 80),
        type: "text",
        text: String(body.text || "Hola! Mensaje de prueba recibido vía Redis → Instagram Direct.").slice(0, 1000),
        receivedAtMs: tsMs,
        timeLabel: new Date(tsMs).toLocaleTimeString("es-US", { hour: "2-digit", minute: "2-digit", timeZone: "America/New_York" }),
        source: "Test Instagram"
      };
      await pushMessage(item);
      await saveMeta({ totalIn: Number(meta.totalIn || 0) + 1, lastWebhookAt: new Date(tsMs).toISOString() });
      return res.status(200).json({ ok: true, item });
    }

    if (postAction === "send") {
      if (!cfg.hasToken) {
        return res.status(503).json({ ok: false, code: "IG_NOT_CONFIGURED", error: "Configura tu Token de Instagram en Canales & Conexiones → Conectar Instagram." });
      }
      const recipientId = String(body.recipientId || body.to || "").trim();
      if (!recipientId) return res.status(400).json({ ok: false, error: "Falta ID del destinatario (IGSID)." });

      const msgType = String(body.type || "text").toLowerCase();
      let messagePayload = null;
      if (msgType === "image" || msgType === "audio" || msgType === "video" || msgType === "file" || msgType === "document") {
        const mediaUrl = String(body.mediaUrl || "").trim();
        if (mediaUrl && /^https?:\/\//i.test(mediaUrl)) {
          const igType = (msgType === "document" || msgType === "file") ? "file" : msgType;
          messagePayload = { attachment: { type: igType, payload: { url: mediaUrl } } };
        } else if (body.text) {
          messagePayload = { text: String(body.text).slice(0, 1000) };
        } else {
          return res.status(400).json({ ok: false, error: "Instagram Graph API requiere una URL pública HTTPS (ej. enlace de Google Drive) para adjuntos multimedia." });
        }
      } else {
        const text = String(body.text || "").trim();
        if (!text) return res.status(400).json({ ok: false, error: "Mensaje vacío." });
        messagePayload = { text: text.slice(0, 1000) };
      }

      const targetPath = cfg.apiHost === "instagram" ? (cfg.igUserId || "me") : (cfg.pageId || "me");
      const r = await fetch(`${graphBaseUrl(cfg)}/${encodeURIComponent(targetPath)}/messages`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfg.accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          recipient: { id: recipientId },
          messaging_type: "RESPONSE",
          message: messagePayload
        })
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || d.error) {
        return res.status(r.status || 502).json({
          ok: false,
          code: d.error && d.error.code,
          error: (d.error && d.error.message) || `Instagram Graph HTTP ${r.status}`
        });
      }
      const tsMs = Date.now();
      const savedMsg = {
        id: String(d.message_id || `ig-out-${tsMs}`),
        direction: "outbound",
        igUserId: recipientId,
        type: msgType,
        text: String(body.text || `[${msgType} enviado]`).slice(0, 1000),
        mediaUrl: String(body.mediaUrl || ""),
        receivedAtMs: tsMs,
        senderName: String(body.senderName || auth.user.name || "Agente").slice(0, 80),
        source: "PulseFlow IG"
      };
      await pushMessage(savedMsg);
      await saveMeta({ totalOut: Number(meta.totalOut || 0) + 1 });
      return res.status(200).json({ ok: true, messageId: savedMsg.id, savedMessage: savedMsg });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
