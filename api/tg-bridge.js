// api/tg-bridge.js
// Puente seguro y persistente de Telegram Bot API para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Guarda el Bot Token, secreto de Webhook, historial de mensajes y registro de webhooks en Upstash Redis,
// sin exponer nunca el Bot Token al navegador.
//
// Variables de entorno opcionales (recomendadas para producción):
//   - TELEGRAM_BOT_TOKEN      (token de @BotFather; si no existe, SuperAdmin/Admin Empresa puede guardarlo desde el modal)
//   - TELEGRAM_WEBHOOK_SECRET (cadena aleatoria para validar x-telegram-bot-api-secret-token)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN
//   - AUTH_SESSION_SECRET     (misma que usa api/auth.js)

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
  CONFIG: "pulsedesk:tg:config:v1",
  MESSAGES: "pulsedesk:tg:messages:v1",
  WEBHOOK_LOG: "pulsedesk:tg:webhook_log:v1",
  META: "pulsedesk:tg:meta:v1"
};

const MAX_MESSAGES = 500;
const MAX_WEBHOOK_LOGS = 80;
const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MB para soportar notas de voz en base64

const mem =
  globalThis.__pfTgMemStore ||
  (globalThis.__pfTgMemStore = {
    config: null,
    messages: [],
    webhookLogs: [],
    meta: {
      lastUpdateId: 0,
      webhookActive: false,
      lastGetUpdatesAt: 0,
      lastWebhookCheckAt: 0,
      lastWebhookPostAt: "",
      totalWebhookPosts: 0,
      totalWebhookMsgs: 0,
      sentCount: 0,
      receivedCount: 0,
      botInfo: null,
      webhookInfo: null
    }
  });

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try {
    return JSON.parse(String(raw));
  } catch (_) {
    return fallback;
  }
}

function maskSecret(val) {
  const s = String(val || "").trim();
  if (!s) return "";
  if (s.length <= 10) return "****";
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

function isValidChatId(raw) {
  const s = String(raw || "").trim();
  return /^-?\d{4,20}$/.test(s) || /^@[A-Za-z0-9_]{5,40}$/.test(s);
}

function isValidFileId(raw) {
  const s = String(raw || "").trim();
  return /^[A-Za-z0-9_-]{8,250}$/.test(s);
}

function timingSafeStrEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length === 0 || ba.length !== bb.length) return false;
  try {
    return crypto.timingSafeEqual(ba, bb);
  } catch (_) {
    return false;
  }
}

function formatTimeLabels(dateObj) {
  const dt = dateObj instanceof Date && !isNaN(dateObj.getTime()) ? dateObj : new Date();
  let timeLabel = "";
  let fullDateLabel = "";
  try {
    timeLabel = dt.toLocaleTimeString("es-US", { hour: "2-digit", minute: "2-digit", timeZone: "America/New_York" });
    fullDateLabel = dt.toLocaleString("es-US", {
      day: "2-digit", month: "2-digit", year: "numeric",
      hour: "2-digit", minute: "2-digit", timeZone: "America/New_York"
    });
  } catch (_) {
    timeLabel = dt.toISOString().slice(11, 16);
    fullDateLabel = dt.toISOString().slice(0, 16).replace("T", " ");
  }
  return {
    receivedAtMs: dt.getTime(),
    timestamp: dt.toISOString(),
    timeLabel,
    fullDateLabel
  };
}

function extractTgChatDisplayName(chatObj, fallbackChatId) {
  if (!chatObj || typeof chatObj !== "object") return `Telegram ${fallbackChatId}`;
  const full = [chatObj.first_name, chatObj.last_name].filter(Boolean).join(" ").trim();
  if (full) return full;
  if (chatObj.title) return String(chatObj.title).trim();
  if (chatObj.username) return `@${String(chatObj.username).replace(/^@/, "").trim()}`;
  return `Telegram ${fallbackChatId}`;
}

function formatDuration(sec) {
  const n = Math.max(0, Math.round(Number(sec || 0)));
  const m = Math.floor(n / 60);
  const s = String(n % 60).padStart(2, "0");
  return `${m}:${s}`;
}

export async function readLargeBody(req, limitBytes = MAX_BODY_BYTES) {
  if (req && req.body && typeof req.body === "object") return req.body;
  if (req && typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (_) { return {}; }
  }
  if (req && typeof req.on === "function" && !req.readableEnded) {
    try {
      const chunks = [];
      let total = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        if (total > limitBytes) {
          throw new Error("PAYLOAD_TOO_LARGE");
        }
        chunks.push(buf);
      }
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return {};
      return JSON.parse(raw);
    } catch (err) {
      if (err && err.message === "PAYLOAD_TOO_LARGE") return { __tooLarge: true };
      return {};
    }
  }
  return {};
}

async function loadConfig() {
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
  const envToken = cleanEnv("TELEGRAM_BOT_TOKEN", "");
  const envSecret = cleanEnv("TELEGRAM_WEBHOOK_SECRET", "");
  const cfg = saved && typeof saved === "object" ? saved : {};
  const effectiveToken = String(cfg.botToken || "").trim() || envToken;
  const tokenSource = cfg.botToken ? "redis" : (envToken ? "env" : "none");
  const effectiveSecret = String(cfg.webhookSecret || "").trim() || envSecret;
  const secretSource = cfg.webhookSecret ? "redis" : (envSecret ? "env" : "none");
  return {
    enabled: cfg.enabled !== false,
    botToken: effectiveToken,
    tokenSource,
    hasSavedRedisToken: Boolean(cfg.botToken),
    webhookSecret: effectiveSecret,
    secretSource,
    autoCreateChats: cfg.autoCreateChats !== false,
    autoReplyAi: Boolean(cfg.autoReplyAi),
    pollIntervalSec: Math.max(0, Math.min(60, Number(cfg.pollIntervalSec ?? 5) || 0)),
    defaultChatId: String(cfg.defaultChatId || "").trim(),
    updatedAt: cfg.updatedAt || null,
    updatedBy: cfg.updatedBy || ""
  };
}

async function saveConfig(record) {
  mem.config = record;
  if (hasRedis()) {
    try {
      await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(record)]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

async function loadMeta() {
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", KEYS.META]);
      const parsed = safeParse(raw, null);
      if (parsed && typeof parsed === "object") {
        mem.meta = Object.assign({}, mem.meta, parsed);
      }
    } catch (_) {}
  }
  return mem.meta;
}

async function saveMeta(meta) {
  mem.meta = meta;
  if (hasRedis()) {
    try {
      await redisCmd(["SET", KEYS.META, JSON.stringify(meta)]);
    } catch (_) {}
  }
}

async function loadMessages() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.MESSAGES, "0", String(MAX_MESSAGES - 1)]);
      if (Array.isArray(arr)) {
        const parsed = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.messages = parsed;
        return parsed.slice().reverse(); // orden cronológico ascendente
      }
    } catch (_) {}
  }
  return mem.messages.slice().reverse();
}

async function pushIncomingMessage(normMsg) {
  return pushStoredMessage(normMsg);
}

async function pushStoredMessage(normMsg) {
  if (!normMsg || !normMsg.id) return false;
  const existingList = hasRedis()
    ? (await redisCmd(["LRANGE", KEYS.MESSAGES, "0", String(MAX_MESSAGES - 1)]).catch(() => []) || [])
        .map((x) => safeParse(x, null))
        .filter(Boolean)
    : mem.messages;

  if (existingList.some((m) => m && m.id === normMsg.id)) {
    return false;
  }

  mem.messages.unshift(normMsg);
  if (mem.messages.length > MAX_MESSAGES) mem.messages = mem.messages.slice(0, MAX_MESSAGES);

  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", KEYS.MESSAGES, JSON.stringify(normMsg)]);
      await redisCmd(["LTRIM", KEYS.MESSAGES, "0", String(MAX_MESSAGES - 1)]);
    } catch (_) {}
  }
  return true;
}

async function appendWebhookLog(entry) {
  const rec = {
    at: new Date().toISOString(),
    source: String(entry.source || "telegram").slice(0, 40),
    updateId: entry.updateId ?? null,
    kind: String(entry.kind || "update").slice(0, 40),
    chatId: String(entry.chatId || "").slice(0, 40),
    senderName: String(entry.senderName || "").slice(0, 100),
    preview: String(entry.preview || "").slice(0, 180),
    saved: Boolean(entry.saved),
    httpStatus: Number(entry.httpStatus || 200),
    note: String(entry.note || "").slice(0, 160)
  };
  mem.webhookLogs.unshift(rec);
  if (mem.webhookLogs.length > MAX_WEBHOOK_LOGS) mem.webhookLogs = mem.webhookLogs.slice(0, MAX_WEBHOOK_LOGS);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", KEYS.WEBHOOK_LOG, JSON.stringify(rec)]);
      await redisCmd(["LTRIM", KEYS.WEBHOOK_LOG, "0", String(MAX_WEBHOOK_LOGS - 1)]);
    } catch (_) {}
  }
}

async function readWebhookLogs() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.WEBHOOK_LOG, "0", String(MAX_WEBHOOK_LOGS - 1)]);
      if (Array.isArray(arr)) {
        return arr.map((s) => safeParse(s, null)).filter(Boolean);
      }
    } catch (_) {}
  }
  return mem.webhookLogs.slice(0, MAX_WEBHOOK_LOGS);
}

async function clearWebhookLogs() {
  mem.webhookLogs = [];
  if (hasRedis()) {
    try { await redisCmd(["DEL", KEYS.WEBHOOK_LOG]); } catch (_) {}
  }
}

async function tgApiCall(botToken, method, body = null, isFormData = false, timeoutMs = 15000) {
  const url = `https://api.telegram.org/bot${encodeURIComponent(botToken)}/${method}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const opts = { method: body ? "POST" : "GET", signal: controller.signal };
    if (body) {
      if (isFormData) {
        opts.body = body;
      } else {
        opts.headers = { "Content-Type": "application/json" };
        opts.body = JSON.stringify(body);
      }
    }
    const resp = await fetch(url, opts);
    const raw = await resp.text();
    let data = {};
    try { data = JSON.parse(raw); } catch (_) { data = { raw: raw.slice(0, 300) }; }
    const ok = Boolean(resp.ok && data && data.ok !== false);
    return {
      ok,
      httpStatus: resp.status,
      errorCode: data && data.error_code ? Number(data.error_code) : resp.status,
      description: (data && data.description) || (ok ? "" : `HTTP ${resp.status}`),
      result: data ? data.result : null,
      raw: data
    };
  } catch (err) {
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      httpStatus: isAbort ? 504 : 502,
      errorCode: isAbort ? 504 : 502,
      description: isAbort ? "Tiempo de espera agotado contactando api.telegram.org" : ((err && err.message) || "Error de red con Telegram"),
      result: null
    };
  } finally {
    clearTimeout(timer);
  }
}

function explainTgError(code, desc) {
  const d = String(desc || "");
  if (code === 401 || /unauthorized/i.test(d)) return "Bot Token inválido o revocado en @BotFather.";
  if (code === 403 && /blocked/i.test(d)) return "El usuario bloqueó el bot en Telegram.";
  if (code === 403 && /initiate conversation/i.test(d)) return "El usuario aún no ha iniciado chat con el bot (/start).";
  if (code === 400 && /chat not found/i.test(d)) return "Chat ID no encontrado. Pide al usuario que escriba /start al bot primero.";
  if (code === 409 && /webhook/i.test(d)) return "Webhook activo: los mensajes entran automáticamente por /api/tg-webhook.";
  if (code === 429) return "Límite temporal de Telegram alcanzado. Espera unos segundos.";
  return d || `Error Telegram (${code})`;
}

export function normalizeTelegramUpdate(upd, sourceLabel = "Telegram Bot") {
  if (!upd || typeof upd !== "object") return null;
  const msg = upd.message || upd.edited_message || upd.channel_post || upd.edited_channel_post;
  if (!msg || !msg.chat || msg.chat.id === undefined || msg.chat.id === null) return null;

  const chat = msg.chat;
  const from = msg.from || {};
  const chatId = String(chat.id);
  const messageId = Number(msg.message_id || Date.now());
  const username = String(from.username || chat.username || "").trim();
  const fullName = [from.first_name, from.last_name].filter(Boolean).join(" ").trim();
  const senderName = fullName || chat.title || (username ? `@${username}` : `Telegram ${chatId}`);

  let type = "text";
  let text = "";
  let mediaId = "";
  let mimeType = "";
  let filename = "";
  let location = null;

  const caption = String(msg.caption || "").trim();

  if (typeof msg.text === "string" && msg.text.trim()) {
    type = "text";
    text = msg.text.trim();
  } else if (msg.voice && msg.voice.file_id) {
    type = "audio";
    mediaId = String(msg.voice.file_id);
    mimeType = String(msg.voice.mime_type || "audio/ogg");
    text = `[Nota de voz · ${formatDuration(msg.voice.duration)}]${caption ? " " + caption : ""}`;
  } else if (msg.audio && msg.audio.file_id) {
    type = "audio";
    mediaId = String(msg.audio.file_id);
    mimeType = String(msg.audio.mime_type || "audio/mpeg");
    filename = String(msg.audio.file_name || "audio.mp3");
    text = `[Audio: ${filename}${msg.audio.duration ? " · " + formatDuration(msg.audio.duration) : ""}]${caption ? " " + caption : ""}`;
  } else if (Array.isArray(msg.photo) && msg.photo.length > 0) {
    const largest = msg.photo[msg.photo.length - 1];
    type = "image";
    mediaId = String(largest.file_id || "");
    mimeType = "image/jpeg";
    text = caption ? `[Imagen] ${caption}` : "[Imagen recibida]";
  } else if (msg.video && msg.video.file_id) {
    type = "video";
    mediaId = String(msg.video.file_id);
    mimeType = String(msg.video.mime_type || "video/mp4");
    filename = String(msg.video.file_name || "video.mp4");
    text = caption ? `[Video] ${caption}` : "[Video recibido]";
  } else if (msg.video_note && msg.video_note.file_id) {
    type = "video";
    mediaId = String(msg.video_note.file_id);
    mimeType = "video/mp4";
    text = `[Videonota · ${formatDuration(msg.video_note.duration)}]`;
  } else if (msg.document && msg.document.file_id) {
    type = "document";
    mediaId = String(msg.document.file_id);
    mimeType = String(msg.document.mime_type || "application/octet-stream");
    filename = String(msg.document.file_name || "documento");
    text = `[Documento: ${filename}]${caption ? " " + caption : ""}`;
  } else if (msg.sticker && msg.sticker.file_id) {
    type = "sticker";
    mediaId = String(msg.sticker.file_id);
    mimeType = msg.sticker.is_animated ? "application/x-tgsticker" : (msg.sticker.is_video ? "video/webm" : "image/webp");
    text = `[Sticker ${msg.sticker.emoji || ""}]`.trim();
  } else if (msg.location && Number.isFinite(Number(msg.location.latitude)) && Number.isFinite(Number(msg.location.longitude))) {
    type = "location";
    location = { lat: Number(msg.location.latitude), lng: Number(msg.location.longitude) };
    text = `[Ubicación compartida: ${location.lat.toFixed(5)}, ${location.lng.toFixed(5)}]`;
  } else if (msg.contact && msg.contact.phone_number) {
    type = "contact";
    const cName = [msg.contact.first_name, msg.contact.last_name].filter(Boolean).join(" ").trim();
    text = `[Contacto: ${cName || "Sin nombre"} · ${msg.contact.phone_number}]`;
  } else if (caption) {
    type = "text";
    text = caption;
  } else {
    return null;
  }

  const tsSec = Number(msg.date || 0);
  const dt = tsSec > 0 ? new Date(tsSec * 1000) : new Date();
  const labels = formatTimeLabels(dt);
  const isEdited = Boolean(upd.edited_message || upd.edited_channel_post);

  return {
    id: `tg-${chatId}-${messageId}${isEdited ? "-ed" : ""}`,
    updateId: Number(upd.update_id || 0),
    messageId,
    channel: "telegram",
    chatId,
    username,
    senderName,
    text,
    type,
    mediaId,
    mediaProvider: "telegram",
    mimeType,
    filename,
    location,
    direction: "inbound",
    source: sourceLabel,
    isEdited,
    ...labels
  };
}

function getExpectedWebhookUrl(req) {
  const host = String((req.headers && (req.headers["x-forwarded-host"] || req.headers.host)) || "").split(",")[0].trim();
  const proto = String((req.headers && req.headers["x-forwarded-proto"]) || "https").split(",")[0].trim().toLowerCase();
  if (host) {
    const scheme = /^(localhost|127\.0\.0\.1)/i.test(host) ? proto : "https";
    return `${scheme}://${host}/api/tg-webhook`;
  }
  const prod = cleanEnv("VERCEL_PROJECT_PRODUCTION_URL", cleanEnv("VERCEL_URL", ""));
  if (prod) return `https://${prod.replace(/^https?:\/\//i, "").replace(/\/+$/, "")}/api/tg-webhook`;
  return "";
}

async function syncGetUpdatesIfPolling(cfg, meta) {
  if (!cfg.botToken || !cfg.enabled) return { pulled: 0, mode: meta.webhookActive ? "webhook" : "idle" };
  if (meta.webhookActive) return { pulled: 0, mode: "webhook" };

  const now = Date.now();
  // Evita saturar Telegram si varias pestañas consultan al mismo tiempo
  if (now - Number(meta.lastGetUpdatesAt || 0) < 2200) {
    return { pulled: 0, mode: "polling_cached" };
  }

  // Verificar periódicamente si alguien activó un webhook desde fuera
  if (now - Number(meta.lastWebhookCheckAt || 0) > 60000) {
    meta.lastWebhookCheckAt = now;
    const whInfo = await tgApiCall(cfg.botToken, "getWebhookInfo", null, false, 7000);
    if (whInfo.ok && whInfo.result) {
      meta.webhookInfo = whInfo.result;
      meta.webhookActive = Boolean(whInfo.result.url);
      if (meta.webhookActive) {
        await saveMeta(meta);
        return { pulled: 0, mode: "webhook" };
      }
    }
  }

  meta.lastGetUpdatesAt = now;
  const offset = Number(meta.lastUpdateId || 0) > 0 ? Number(meta.lastUpdateId) + 1 : 0;
  const q = `getUpdates?limit=50&timeout=0${offset ? `&offset=${offset}` : ""}&allowed_updates=${encodeURIComponent(JSON.stringify(["message", "edited_message", "channel_post"]))}`;
  const updRes = await tgApiCall(cfg.botToken, q, null, false, 10000);

  if (!updRes.ok) {
    if (updRes.errorCode === 409) {
      meta.webhookActive = true;
      await saveMeta(meta);
      return { pulled: 0, mode: "webhook" };
    }
    return { pulled: 0, mode: "polling_error", error: explainTgError(updRes.errorCode, updRes.description) };
  }

  const updates = Array.isArray(updRes.result) ? updRes.result : [];
  let pulled = 0;
  for (const upd of updates) {
    if (typeof upd.update_id === "number" && upd.update_id > Number(meta.lastUpdateId || 0)) {
      meta.lastUpdateId = upd.update_id;
    }
    const norm = normalizeTelegramUpdate(upd, "Telegram Bot");
    if (!norm) continue;
    const inserted = await pushIncomingMessage(norm);
    if (inserted) {
      pulled += 1;
      meta.receivedCount = Number(meta.receivedCount || 0) + 1;
    }
  }
  await saveMeta(meta);
  return { pulled, mode: "polling" };
}

export async function handleTelegramWebhookPost(req, res, preloadedBody = null) {
  setSecurityHeaders(res);
  applyCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const cfg = await loadConfig();
  const meta = await loadMeta();
  const body = preloadedBody !== null ? preloadedBody : await readLargeBody(req, 1024 * 1024);

  // Verificar secreto si está configurado (protege /api/tg-webhook contra falsificaciones)
  if (cfg.webhookSecret) {
    const hdrSecret = String((req.headers && req.headers["x-telegram-bot-api-secret-token"]) || "").trim();
    if (!timingSafeStrEqual(hdrSecret, cfg.webhookSecret)) {
      await appendWebhookLog({
        source: "tg-webhook",
        updateId: body && body.update_id,
        kind: "rejected_secret",
        httpStatus: 401,
        saved: false,
        note: "Header x-telegram-bot-api-secret-token inválido o ausente."
      });
      return res.status(401).json({ ok: false, error: "Secret token inválido." });
    }
  }

  const norm = normalizeTelegramUpdate(body, "Telegram Webhook");
  let saved = false;
  if (norm) {
    saved = await pushIncomingMessage(norm);
    if (typeof body.update_id === "number" && body.update_id > Number(meta.lastUpdateId || 0)) {
      meta.lastUpdateId = body.update_id;
    }
    meta.webhookActive = true;
    meta.totalWebhookPosts = Number(meta.totalWebhookPosts || 0) + 1;
    meta.lastWebhookPostAt = new Date().toISOString();
    if (saved) {
      meta.totalWebhookMsgs = Number(meta.totalWebhookMsgs || 0) + 1;
      meta.receivedCount = Number(meta.receivedCount || 0) + 1;
    }
    await saveMeta(meta);
  } else {
    meta.webhookActive = true;
    meta.totalWebhookPosts = Number(meta.totalWebhookPosts || 0) + 1;
    meta.lastWebhookPostAt = new Date().toISOString();
    await saveMeta(meta);
  }

  await appendWebhookLog({
    source: "tg-webhook",
    updateId: body && body.update_id,
    kind: norm ? norm.type : (body && body.callback_query ? "callback_query" : "other"),
    chatId: norm ? norm.chatId : "",
    senderName: norm ? norm.senderName : "",
    preview: norm ? norm.text : "Evento sin mensaje procesable",
    saved,
    httpStatus: 200,
    note: saved ? "Guardado en cola Redis" : (norm ? "Duplicado omitido" : "Update ignorado")
  });

  // Siempre responder 200 a Telegram para evitar reintentos infinitos
  return res.status(200).json({ ok: true, saved });
}

function isDirectTelegramWebhookBody(req, body) {
  if (!body || typeof body !== "object") return false;
  const xrw = String((req.headers && req.headers["x-requested-with"]) || "").trim();
  if (xrw === "PulseFlow" && body.action) return false;
  if (req.headers && req.headers["x-telegram-bot-api-secret-token"]) return true;
  if (typeof body.update_id === "number" && (body.message || body.edited_message || body.channel_post || body.edited_channel_post || body.callback_query)) {
    return true;
  }
  return false;
}

function buildPublicStatus(cfg, meta, expectedWebhookUrl) {
  return {
    persistence: hasRedis() ? "redis" : "memory",
    enabled: cfg.enabled,
    hasToken: Boolean(cfg.botToken),
    tokenSource: cfg.tokenSource,
    tokenPreview: cfg.botToken ? maskSecret(cfg.botToken) : "",
    hasSavedRedisToken: cfg.hasSavedRedisToken,
    webhookSecretSet: Boolean(cfg.webhookSecret),
    webhookSecretSource: cfg.secretSource,
    webhookActive: Boolean(meta.webhookActive),
    expectedWebhookUrl,
    autoCreateChats: cfg.autoCreateChats,
    autoReplyAi: cfg.autoReplyAi,
    pollIntervalSec: cfg.pollIntervalSec,
    defaultChatId: cfg.defaultChatId,
    lastUpdateId: Number(meta.lastUpdateId || 0),
    sentCount: Number(meta.sentCount || 0),
    receivedCount: Number(meta.receivedCount || 0),
    bot: meta.botInfo || null,
    webhookInfo: meta.webhookInfo || null,
    webhookStats: {
      totalPosts: Number(meta.totalWebhookPosts || 0),
      totalMsgs: Number(meta.totalWebhookMsgs || 0),
      lastPostAt: meta.lastWebhookPostAt || ""
    },
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy
  };
}

function dataUrlToBufferAndMime(dataUrl, fallbackMime = "audio/ogg") {
  const s = String(dataUrl || "").trim();
  const match = s.match(/^data:([^;,]+)(?:;[^,]*)?;base64,(.+)$/i);
  if (!match) return null;
  const mime = String(match[1] || fallbackMime).trim().toLowerCase();
  const buf = Buffer.from(match[2], "base64");
  if (!buf.length || buf.length > 3.5 * 1024 * 1024) return null;
  return { buf, mime };
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  // Si es POST de webhook enviado directamente por los servidores de Telegram
  if (req.method === "POST") {
    const body = await readLargeBody(req);
    if (body && body.__tooLarge) {
      return res.status(413).json({ ok: false, error: "Archivo demasiado grande (máximo ~3 MB en audio)." });
    }
    if (isDirectTelegramWebhookBody(req, body)) {
      return handleTelegramWebhookPost(req, res, body);
    }
    req._pfParsedBody = body;
  }

  // Exigir sesión válida cuando AUTH_SESSION_SECRET esté activo
  const authCfg = isServerConfigured();
  let auth = null;
  if (authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) {
      return res.status(401).json({
        ok: false,
        code: "UNAUTHORIZED",
        error: "Debes iniciar sesión para usar Telegram Bot API."
      });
    }
  }

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const expectedWebhookUrl = getExpectedWebhookUrl(req);

  if (req.method === "GET") {
    const [cfg, meta] = await Promise.all([loadConfig(), loadMeta()]);

    if (action === "status") {
      return res.status(200).json({ ok: true, ...buildPublicStatus(cfg, meta, expectedWebhookUrl) });
    }

    if (action === "health" || action === "webhook_info") {
      let botCheck = null;
      let webhookCheck = null;
      if (cfg.botToken) {
        const [meRes, whRes] = await Promise.all([
          tgApiCall(cfg.botToken, "getMe", null, false, 8000),
          tgApiCall(cfg.botToken, "getWebhookInfo", null, false, 8000)
        ]);
        if (meRes.ok && meRes.result) {
          botCheck = {
            ok: true,
            id: meRes.result.id,
            firstName: meRes.result.first_name || "",
            username: meRes.result.username || "",
            canJoinGroups: Boolean(meRes.result.can_join_groups)
          };
          meta.botInfo = botCheck;
        } else {
          botCheck = { ok: false, code: meRes.errorCode, error: explainTgError(meRes.errorCode, meRes.description) };
        }
        if (whRes.ok && whRes.result) {
          webhookCheck = whRes.result;
          meta.webhookInfo = whRes.result;
          meta.webhookActive = Boolean(whRes.result.url);
        }
        meta.lastWebhookCheckAt = Date.now();
        await saveMeta(meta);
      }
      return res.status(200).json({
        ok: Boolean(!cfg.botToken || (botCheck && botCheck.ok)),
        ...buildPublicStatus(cfg, meta, expectedWebhookUrl),
        botCheck,
        webhookCheck
      });
    }

    if (action === "webhook_log") {
      const events = await readWebhookLogs();
      return res.status(200).json({
        ok: true,
        persistence: hasRedis() ? "redis" : "memory",
        expectedWebhookUrl,
        webhookActive: Boolean(meta.webhookActive),
        stats: {
          totalPosts: Number(meta.totalWebhookPosts || 0),
          totalMsgs: Number(meta.totalWebhookMsgs || 0),
          lastPostAt: meta.lastWebhookPostAt || ""
        },
        events
      });
    }

    if (action === "media") {
      const fileId = String((req.query && req.query.id) || "").trim();
      if (!cfg.botToken) return res.status(503).json({ ok: false, error: "Bot Token de Telegram no configurado." });
      if (!isValidFileId(fileId)) return res.status(400).json({ ok: false, error: "file_id inválido." });
      const info = await tgApiCall(cfg.botToken, `getFile?file_id=${encodeURIComponent(fileId)}`, null, false, 10000);
      if (!info.ok || !info.result || !info.result.file_path) {
        return res.status(404).json({ ok: false, error: explainTgError(info.errorCode, info.description) || "Archivo no disponible en Telegram." });
      }
      const filePath = String(info.result.file_path);
      const fileUrl = `https://api.telegram.org/file/bot${encodeURIComponent(cfg.botToken)}/${filePath}`;
      const fResp = await fetch(fileUrl);
      if (!fResp.ok) {
        return res.status(fResp.status).json({ ok: false, error: `Error descargando archivo de Telegram (HTTP ${fResp.status})` });
      }
      const contentType = fResp.headers.get("content-type") || "application/octet-stream";
      const arrBuf = await fResp.arrayBuffer();
      res.setHeader("Content-Type", contentType);
      res.setHeader("Cache-Control", "private, max-age=300");
      return res.status(200).send(Buffer.from(arrBuf));
    }

    // Por defecto (sin action o action=messages): sincronizar y devolver cola unificada
    const syncInfo = await syncGetUpdatesIfPolling(cfg, meta);
    const messages = await loadMessages();
    return res.status(200).json({
      ok: true,
      mode: syncInfo.mode,
      pulled: syncInfo.pulled,
      syncError: syncInfo.error || "",
      messages,
      ...buildPublicStatus(cfg, meta, expectedWebhookUrl)
    });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Solicitud rechazada por política de origen (CSRF)." });
    }

    const body = req._pfParsedBody || await readLargeBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));
    const [cfg, meta] = await Promise.all([loadConfig(), loadMeta()]);

    if (postAction === "save_config") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar la conexión de Telegram." });
      }
      const rawToken = String(body.botToken || "").trim();
      const clearSavedToken = Boolean(body.clearSavedToken);
      const nextToken = clearSavedToken ? "" : (rawToken ? rawToken : (cfg.hasSavedRedisToken ? cfg.botToken : ""));
      const rawSecret = String(body.webhookSecret || "").trim();
      const nextSecret = rawSecret || (cfg.secretSource === "redis" ? cfg.webhookSecret : "");

      const record = {
        enabled: body.enabled !== undefined ? Boolean(body.enabled) : cfg.enabled,
        botToken: nextToken,
        webhookSecret: nextSecret,
        autoCreateChats: body.autoCreateChats !== undefined ? Boolean(body.autoCreateChats) : cfg.autoCreateChats,
        autoReplyAi: body.autoReplyAi !== undefined ? Boolean(body.autoReplyAi) : cfg.autoReplyAi,
        pollIntervalSec: Number.isFinite(Number(body.pollIntervalSec)) ? Math.max(0, Math.min(60, Number(body.pollIntervalSec))) : cfg.pollIntervalSec,
        defaultChatId: body.defaultChatId !== undefined ? String(body.defaultChatId || "").trim().slice(0, 60) : cfg.defaultChatId,
        updatedAt: new Date().toISOString(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema"
      };
      const persistence = await saveConfig(record);
      const refreshed = await loadConfig();
      if (refreshed.botToken && rawToken) {
        const meRes = await tgApiCall(refreshed.botToken, "getMe", null, false, 8000);
        if (meRes.ok && meRes.result) {
          meta.botInfo = { ok: true, id: meRes.result.id, firstName: meRes.result.first_name || "", username: meRes.result.username || "" };
          await saveMeta(meta);
        }
      }
      if (!refreshed.botToken) {
        meta.botInfo = null;
        meta.webhookActive = false;
        await saveMeta(meta);
      }
      return res.status(200).json({ ok: true, persistence, ...buildPublicStatus(refreshed, meta, expectedWebhookUrl) });
    }

    if (postAction === "set_webhook") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo administradores pueden activar el Webhook de Telegram." });
      }
      if (!cfg.botToken) {
        return res.status(400).json({ ok: false, error: "Configura primero el Bot Token de Telegram." });
      }
      const targetUrl = String(body.url || expectedWebhookUrl || "").trim();
      if (!/^https:\/\//i.test(targetUrl)) {
        return res.status(400).json({ ok: false, error: "Telegram exige una URL HTTPS válida para el Webhook." });
      }
      let secret = cfg.webhookSecret;
      if (!secret) {
        secret = crypto.randomBytes(24).toString("hex");
        const nextCfg = {
          enabled: cfg.enabled,
          botToken: cfg.hasSavedRedisToken ? cfg.botToken : "",
          webhookSecret: secret,
          autoCreateChats: cfg.autoCreateChats,
          autoReplyAi: cfg.autoReplyAi,
          pollIntervalSec: cfg.pollIntervalSec,
          defaultChatId: cfg.defaultChatId,
          updatedAt: new Date().toISOString(),
          updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Sistema"
        };
        await saveConfig(nextCfg);
      }
      const setRes = await tgApiCall(cfg.botToken, "setWebhook", {
        url: targetUrl,
        secret_token: secret,
        allowed_updates: ["message", "edited_message", "channel_post"],
        drop_pending_updates: false
      });
      if (!setRes.ok) {
        return res.status(setRes.httpStatus || 502).json({
          ok: false,
          error: explainTgError(setRes.errorCode, setRes.description),
          raw: setRes.raw
        });
      }
      const whInfo = await tgApiCall(cfg.botToken, "getWebhookInfo", null, false, 8000);
      meta.webhookActive = true;
      if (whInfo.ok && whInfo.result) meta.webhookInfo = whInfo.result;
      await saveMeta(meta);
      return res.status(200).json({
        ok: true,
        webhookUrl: targetUrl,
        webhookSecretSet: true,
        webhookInfo: whInfo.result || null,
        tgResponse: setRes.raw
      });
    }

    if (postAction === "delete_webhook") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo administradores pueden desactivar el Webhook." });
      }
      if (!cfg.botToken) {
        return res.status(400).json({ ok: false, error: "Configura primero el Bot Token de Telegram." });
      }
      const delRes = await tgApiCall(cfg.botToken, "deleteWebhook", { drop_pending_updates: false });
      meta.webhookActive = false;
      meta.webhookInfo = { url: "", pending_update_count: 0 };
      meta.lastGetUpdatesAt = 0;
      await saveMeta(meta);
      return res.status(delRes.ok ? 200 : 502).json({
        ok: delRes.ok,
        error: delRes.ok ? "" : explainTgError(delRes.errorCode, delRes.description),
        webhookActive: false
      });
    }

    if (postAction === "clear_webhook_log") {
      if (!isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo administradores pueden limpiar el registro." });
      }
      await clearWebhookLogs();
      meta.totalWebhookPosts = 0;
      meta.totalWebhookMsgs = 0;
      meta.lastWebhookPostAt = "";
      await saveMeta(meta);
      return res.status(200).json({ ok: true });
    }

    if (postAction === "typing") {
      const chatId = String(body.chatId || body.to || cfg.defaultChatId || "").trim();
      if (!cfg.botToken || !isValidChatId(chatId)) return res.status(200).json({ ok: false });
      await tgApiCall(cfg.botToken, "sendChatAction", { chat_id: chatId, action: "typing" }, false, 5000);
      return res.status(200).json({ ok: true });
    }

    if (postAction === "test_receive") {
      const testChatId = String(body.chatId || cfg.defaultChatId || "999000111").trim();
      const testName = String(body.senderName || "Prueba Telegram").trim().slice(0, 80);
      const testText = String(body.text || "Prueba real de recepción Telegram → Redis → Bandeja Omnicanal").trim().slice(0, 500);
      const labels = formatTimeLabels(new Date());
      const norm = {
        id: `tg-test-${Date.now()}-${Math.floor(Math.random() * 999)}`,
        updateId: 0,
        messageId: Math.floor(Date.now() / 1000),
        channel: "telegram",
        chatId: testChatId,
        username: "test_pulseflow",
        senderName: testName,
        text: testText,
        type: "text",
        mediaId: "",
        mediaProvider: "telegram",
        mimeType: "",
        filename: "",
        location: null,
        direction: "inbound",
        source: "Test Redis TG",
        ...labels
      };
      await pushIncomingMessage(norm);
      meta.receivedCount = Number(meta.receivedCount || 0) + 1;
      await saveMeta(meta);
      return res.status(200).json({
        ok: true,
        persistence: hasRedis() ? "redis" : "memory",
        message: norm
      });
    }

    if (postAction === "send") {
      if (!cfg.botToken) {
        return res.status(503).json({
          ok: false,
          code: "TG_NOT_CONFIGURED",
          error: "Bot Token de Telegram no configurado. Ábrelo en Canales & Conexiones → Conectar Telegram."
        });
      }
      const chatId = String(body.chatId || body.to || cfg.defaultChatId || "").trim();
      if (!isValidChatId(chatId)) {
        return res.status(400).json({ ok: false, error: "Chat ID de Telegram inválido (ej. 123456789 o @usuario)." });
      }
      const msgType = String(body.type || "text").toLowerCase();

      if (msgType === "audio" || msgType === "voice") {
        const parsed = dataUrlToBufferAndMime(body.audioDataUrl, body.mimeType || "audio/ogg");
        if (!parsed) {
          return res.status(400).json({ ok: false, error: "Audio inválido o excede 3.5 MB." });
        }
        const ext = parsed.mime.includes("ogg") ? "ogg" : (parsed.mime.includes("mp4") ? "m4a" : (parsed.mime.includes("mpeg") ? "mp3" : "webm"));
        const primaryMethod = ext === "ogg" ? "sendVoice" : "sendVoice";
        const fieldName = primaryMethod === "sendVoice" ? "voice" : "audio";
        const fd1 = new FormData();
        fd1.append("chat_id", chatId);
        fd1.append(fieldName, new Blob([parsed.buf], { type: parsed.mime }), `nota_voz.${ext}`);
        let out = await tgApiCall(cfg.botToken, primaryMethod, fd1, true, 25000);
        let methodUsed = primaryMethod;

        if (!out.ok) {
          const fd2 = new FormData();
          fd2.append("chat_id", chatId);
          fd2.append("audio", new Blob([parsed.buf], { type: parsed.mime }), `nota_voz.${ext}`);
          out = await tgApiCall(cfg.botToken, "sendAudio", fd2, true, 25000);
          methodUsed = "sendAudio";
        }
        if (!out.ok) {
          return res.status(out.httpStatus || 502).json({
            ok: false,
            code: out.errorCode,
            error: explainTgError(out.errorCode, out.description),
            raw: out.raw
          });
        }
        const resAudioChat = out.result && out.result.chat ? out.result.chat : null;
        const canonicalAudioChatId = String((resAudioChat && resAudioChat.id !== undefined) ? resAudioChat.id : chatId);
        const audioMsgId = out.result && out.result.message_id ? String(out.result.message_id) : String(Date.now());
        const audioMediaId = String((out.result && out.result.voice && out.result.voice.file_id) || (out.result && out.result.audio && out.result.audio.file_id) || "");
        const audioDur = Number((out.result && out.result.voice && out.result.voice.duration) || (out.result && out.result.audio && out.result.audio.duration) || 0);
        const audioSenderRole = body.senderRole === "ai" ? "ai" : "agent";
        const audioSenderName = String(body.senderName || (auth && auth.user && auth.user.name) || (audioSenderRole === "ai" ? "Agente IA" : "Agente")).trim().slice(0, 100);
        const audioTsSec = Number((out.result && out.result.date) || 0);
        const audioLabels = formatTimeLabels(audioTsSec > 0 ? new Date(audioTsSec * 1000) : new Date());
        const audioLabelText = String(body.durationLabel || body.caption || "").trim() || (audioDur > 0 ? `[Nota de voz · ${formatDuration(audioDur)}]` : "[Nota de voz enviada]");
        const savedAudioMsg = {
          id: `tg-out-${canonicalAudioChatId}-${audioMsgId}`,
          updateId: 0,
          messageId: Number(audioMsgId) || Date.now(),
          channel: "telegram",
          chatId: canonicalAudioChatId,
          username: String((resAudioChat && resAudioChat.username) || (chatId.startsWith("@") ? chatId.slice(1) : "")).trim(),
          chatName: extractTgChatDisplayName(resAudioChat, canonicalAudioChatId),
          senderName: audioSenderName,
          senderRole: audioSenderRole,
          text: audioLabelText,
          type: "audio",
          mediaId: audioMediaId,
          mediaProvider: "telegram",
          mimeType: parsed.mime || "audio/ogg",
          filename: `nota_voz.${ext}`,
          location: null,
          direction: "outbound",
          status: "sent_api",
          source: audioSenderRole === "ai" ? "Telegram Piloto IA" : "Telegram Bot",
          ...audioLabels
        };
        await pushStoredMessage(savedAudioMsg);
        meta.sentCount = Number(meta.sentCount || 0) + 1;
        await saveMeta(meta);
        return res.status(200).json({
          ok: true,
          methodUsed,
          chatId: canonicalAudioChatId,
          messageId: audioMsgId,
          mediaId: audioMediaId,
          savedMessage: savedAudioMsg,
          data: out.result
        });
      }

      if (msgType === "image" || msgType === "photo" || msgType === "document" || msgType === "file") {
        const isImg = msgType === "image" || msgType === "photo";
        const rawData = body.dataUrl || body.imageDataUrl || body.fileDataUrl || "";
        const parsed = dataUrlToBufferAndMime(rawData, body.mimeType || (isImg ? "image/jpeg" : "application/octet-stream"));
        if (!parsed) {
          return res.status(400).json({ ok: false, error: "Imagen o archivo inválido o excede 3.5 MB." });
        }
        const safeFn = String(body.filename || (isImg ? "imagen.jpg" : "archivo")).replace(/[\\/:*?"<>|\r\n]+/g, "_").slice(0, 120) || (isImg ? "imagen.jpg" : "archivo");
        const caption = String(body.caption || body.text || "").trim().slice(0, 1020);
        const fd = new FormData();
        fd.append("chat_id", chatId);
        fd.append(isImg ? "photo" : "document", new Blob([parsed.buf], { type: parsed.mime }), safeFn);
        if (caption) fd.append("caption", caption);
        let out = await tgApiCall(cfg.botToken, isImg ? "sendPhoto" : "sendDocument", fd, true, 30000);
        let methodUsed = isImg ? "sendPhoto" : "sendDocument";
        if (!out.ok && isImg) {
          const fdFb = new FormData();
          fdFb.append("chat_id", chatId);
          fdFb.append("document", new Blob([parsed.buf], { type: parsed.mime }), safeFn);
          if (caption) fdFb.append("caption", caption);
          out = await tgApiCall(cfg.botToken, "sendDocument", fdFb, true, 30000);
          methodUsed = "sendDocument";
        }
        if (!out.ok) {
          return res.status(out.httpStatus || 502).json({
            ok: false,
            code: out.errorCode,
            error: explainTgError(out.errorCode, out.description),
            raw: out.raw
          });
        }
        const resMediaChat = out.result && out.result.chat ? out.result.chat : null;
        const canonicalMediaChatId = String((resMediaChat && resMediaChat.id !== undefined) ? resMediaChat.id : chatId);
        const sentMediaMsgId = out.result && out.result.message_id ? String(out.result.message_id) : String(Date.now());
        const photosArr = out.result && Array.isArray(out.result.photo) ? out.result.photo : [];
        const docObj = out.result && out.result.document ? out.result.document : null;
        const outMediaId = String((photosArr.length ? photosArr[photosArr.length - 1].file_id : "") || (docObj && docObj.file_id) || "");
        const mediaSenderRole = body.senderRole === "ai" ? "ai" : "agent";
        const mediaSenderName = String(body.senderName || (auth && auth.user && auth.user.name) || (mediaSenderRole === "ai" ? "Agente IA" : "Agente")).trim().slice(0, 100);
        const mediaTsSec = Number((out.result && out.result.date) || 0);
        const mediaLabels = formatTimeLabels(mediaTsSec > 0 ? new Date(mediaTsSec * 1000) : new Date());
        const savedMediaMsg = {
          id: `tg-out-${canonicalMediaChatId}-${sentMediaMsgId}`,
          updateId: 0,
          messageId: Number(sentMediaMsgId) || Date.now(),
          channel: "telegram",
          chatId: canonicalMediaChatId,
          username: String((resMediaChat && resMediaChat.username) || (chatId.startsWith("@") ? chatId.slice(1) : "")).trim(),
          chatName: extractTgChatDisplayName(resMediaChat, canonicalMediaChatId),
          senderName: mediaSenderName,
          senderRole: mediaSenderRole,
          text: caption || (isImg ? `[Imagen: ${safeFn}]` : `[Archivo: ${safeFn}]`),
          type: isImg ? "image" : "document",
          mediaId: outMediaId,
          mediaProvider: "telegram",
          mimeType: parsed.mime,
          filename: safeFn,
          location: null,
          direction: "outbound",
          status: "sent_api",
          source: mediaSenderRole === "ai" ? "Telegram Piloto IA" : "Telegram Bot",
          ...mediaLabels
        };
        await pushStoredMessage(savedMediaMsg);
        meta.sentCount = Number(meta.sentCount || 0) + 1;
        await saveMeta(meta);
        return res.status(200).json({
          ok: true,
          methodUsed,
          chatId: canonicalMediaChatId,
          messageId: sentMediaMsgId,
          mediaId: outMediaId,
          savedMessage: savedMediaMsg,
          data: out.result
        });
      }

      const text = String(body.text || body.message || "").trim().slice(0, 4096);
      if (!text) {
        return res.status(400).json({ ok: false, error: "El mensaje de texto está vacío." });
      }
      const sendRes = await tgApiCall(cfg.botToken, "sendMessage", {
        chat_id: chatId,
        text
      });
      if (!sendRes.ok) {
        return res.status(sendRes.httpStatus || 502).json({
          ok: false,
          code: sendRes.errorCode,
          error: explainTgError(sendRes.errorCode, sendRes.description),
          raw: sendRes.raw
        });
      }
      const resChat = sendRes.result && sendRes.result.chat ? sendRes.result.chat : null;
      const canonicalChatId = String((resChat && resChat.id !== undefined) ? resChat.id : chatId);
      const sentMsgId = sendRes.result && sendRes.result.message_id ? String(sendRes.result.message_id) : String(Date.now());
      const senderRole = body.senderRole === "ai" ? "ai" : "agent";
      const senderName = String(body.senderName || (auth && auth.user && auth.user.name) || (senderRole === "ai" ? "Agente IA" : "Agente")).trim().slice(0, 100);
      const sentTsSec = Number((sendRes.result && sendRes.result.date) || 0);
      const sentLabels = formatTimeLabels(sentTsSec > 0 ? new Date(sentTsSec * 1000) : new Date());
      const savedTextMsg = {
        id: `tg-out-${canonicalChatId}-${sentMsgId}`,
        updateId: 0,
        messageId: Number(sentMsgId) || Date.now(),
        channel: "telegram",
        chatId: canonicalChatId,
        username: String((resChat && resChat.username) || (chatId.startsWith("@") ? chatId.slice(1) : "")).trim(),
        chatName: extractTgChatDisplayName(resChat, canonicalChatId),
        senderName,
        senderRole,
        text,
        type: "text",
        mediaId: "",
        mediaProvider: "telegram",
        mimeType: "",
        filename: "",
        location: null,
        direction: "outbound",
        status: "sent_api",
        source: senderRole === "ai" ? "Telegram Piloto IA" : "Telegram Bot",
        ...sentLabels
      };
      await pushStoredMessage(savedTextMsg);
      meta.sentCount = Number(meta.sentCount || 0) + 1;
      await saveMeta(meta);
      return res.status(200).json({
        ok: true,
        methodUsed: "sendMessage",
        chatId: canonicalChatId,
        messageId: sentMsgId,
        savedMessage: savedTextMsg,
        data: sendRes.result
      });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida en /api/tg-bridge." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
