// api/wa-bridge.js
// Backend unificado y atómico para Meta WhatsApp Cloud API en Vercel (ESM).
// Requiere en package.json: "type": "module"
// Actualizado: envío nativo de imágenes (image), documentos (document/file), audios (audio),
//              gestor seguro de Token Meta en Redis (sin redeploy), auto-extensión OAuth (~60 días),
//              perfil oficial de WhatsApp Business (get_business_profile / update_profile_picture)
//              y respuesta explícita 501 para delete_message (no soportado por Meta Cloud API).

import crypto from "node:crypto";
import {
  ADMIN_ROLES,
  authenticateRequest,
  isOriginTrustedForMutation,
  isServerConfigured
} from "./auth.js";

function cleanEnv(name, fallback = "") {
  const raw = process.env[name];
  if (raw === undefined || raw === null) return fallback;
  let s = String(raw).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s || fallback;
}

const GRAPH_VERSION = cleanEnv("WHATSAPP_GRAPH_VERSION", "v21.0");
const MAX_MESSAGES = 200;
const MAX_STATUSES = 200;
const MAX_WEBHOOK_LOGS = 40;
const MAX_MEDIA_BYTES = 3.3 * 1024 * 1024; // ~3.3 MB binario (~4.4 MB JSON base64 bajo límite de Vercel)
const SEEN_TTL_SEC = 60 * 60 * 24 * 7; // 7 días de deduplicación atómica en Redis

const REDIS_URL = cleanEnv("UPSTASH_REDIS_REST_URL", cleanEnv("KV_REST_API_URL")).replace(/\/+$/, "");
const REDIS_TOKEN = cleanEnv("UPSTASH_REDIS_REST_TOKEN", cleanEnv("KV_REST_API_TOKEN"));

const REDIS_KEYS = {
  INCOMING_LIST: "pulsedesk:wa:incoming:list:v2",
  STATUSES_LIST: "pulsedesk:wa:statuses:list:v2",
  WEBHOOK_LOG_LIST: "pulsedesk:wa:webhook_log:v1",
  TOKEN_CONFIG: "pulsedesk:wa:token_config:v1",
  SEEN_PREFIX: "pulsedesk:wa:seen:v2:",
  // Claves legadas (solo lectura para no perder mensajes previos)
  LEGACY_INCOMING: "pulsedesk:wa:incoming:v1",
  LEGACY_STATUSES: "pulsedesk:wa:statuses:v1"
};

const memStore =
  globalThis.__pulsedeskWaBridgeStore ||
  (globalThis.__pulsedeskWaBridgeStore = {
    incoming: [],
    statuses: [],
    webhookLogs: [],
    seenIds: [],
    tokenConfig: null
  });

if (memStore.seenIds instanceof Set) {
  memStore.seenIds = Array.from(memStore.seenIds).slice(-1000);
}
if (!Array.isArray(memStore.incoming)) memStore.incoming = [];
if (!Array.isArray(memStore.statuses)) memStore.statuses = [];
if (!Array.isArray(memStore.webhookLogs)) memStore.webhookLogs = [];

const WB_TOKEN_CACHE_TTL_MS = 60 * 1000;
const WB_READ_CACHE_TTL_MS = 10 * 1000;
const WB_LOG_CACHE_TTL_MS = 30 * 1000;
const WB_LEGACY_SKIP_TTL_MS = 15 * 60 * 1000;
const WB_QUOTA_BACKOFF_MS = 5 * 60 * 1000;
const WB_TRANSIENT_BACKOFF_MS = 30 * 1000;

if (!memStore.wbCache) {
  memStore.wbCache = { records: {}, legacyEmpty: {}, tokenCfgAt: 0 };
}

function wbIsQuotaMsg(msg, httpStatus = 0) {
  return httpStatus === 429 || /max requests limit exceeded|limit exceeded|quota|daily request limit/i.test(String(msg || ""));
}

function hasRedis() {
  return Boolean(REDIS_URL && REDIS_TOKEN && /^https?:\/\//i.test(REDIS_URL));
}

async function redisCommand(commandArgs) {
  const now = Date.now();
  if (memStore.redisBlockedUntil && now < memStore.redisBlockedUntil) {
    throw new Error(memStore.lastRedisError || "Upstash Redis en pausa temporal por límite o error.");
  }
  let resp;
  try {
    resp = await fetch(REDIS_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${REDIS_TOKEN}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(commandArgs)
    });
  } catch (netErr) {
    const msg = (netErr && netErr.message) ? netErr.message : "Error de red con Upstash Redis";
    memStore.lastRedisError = msg;
    memStore.redisQuotaExceeded = false;
    memStore.redisBlockedUntil = now + WB_TRANSIENT_BACKOFF_MS;
    throw new Error(msg);
  }
  if (!resp.ok) {
    const errTxt = await resp.text().catch(() => "");
    const msg = `Redis HTTP ${resp.status}${errTxt ? `: ${errTxt.slice(0, 180)}` : ""}`;
    const quota = wbIsQuotaMsg(msg, resp.status);
    memStore.lastRedisError = msg;
    memStore.redisQuotaExceeded = quota;
    memStore.redisBlockedUntil = now + (quota ? WB_QUOTA_BACKOFF_MS : WB_TRANSIENT_BACKOFF_MS);
    throw new Error(msg);
  }
  const data = await resp.json().catch(() => ({}));
  if (data && data.error) {
    const msg = String(data.error).slice(0, 180);
    const quota = wbIsQuotaMsg(msg, 0);
    memStore.lastRedisError = msg;
    memStore.redisQuotaExceeded = quota;
    memStore.redisBlockedUntil = now + (quota ? WB_QUOTA_BACKOFF_MS : WB_TRANSIENT_BACKOFF_MS);
    throw new Error(msg);
  }
  memStore.lastRedisError = "";
  memStore.redisQuotaExceeded = false;
  memStore.redisBlockedUntil = 0;
  return data ? data.result : null;
}

// Dedup atómico por clave (SET NX EX) -> evita carreras entre webhooks concurrentes
async function claimSeenId(safeId) {
  const key = `${REDIS_KEYS.SEEN_PREFIX}${safeId.slice(0, 180)}`;
  if (hasRedis()) {
    try {
      const res = await redisCommand(["SET", key, "1", "EX", String(SEEN_TTL_SEC), "NX"]);
      return { isNew: res === "OK", persistence: "redis" };
    } catch (err) {
      console.warn("[wa-bridge] Fallback dedup a memoria:", err.message);
    }
  }
  if (memStore.seenIds.includes(safeId)) {
    return { isNew: false, persistence: "memory" };
  }
  memStore.seenIds.push(safeId);
  if (memStore.seenIds.length > 1000) {
    memStore.seenIds = memStore.seenIds.slice(-1000);
  }
  return { isNew: true, persistence: "memory" };
}

async function pushRecordAtomic(listKey, record, maxLen, memProp) {
  memStore[memProp].push(record);
  if (memStore[memProp].length > maxLen) {
    memStore[memProp] = memStore[memProp].slice(-maxLen);
  }
  delete memStore.wbCache.records[listKey];
  if (!hasRedis()) return "memory";
  try {
    await redisCommand(["RPUSH", listKey, JSON.stringify(record)]);
    await redisCommand(["LTRIM", listKey, String(-maxLen), "-1"]);
    return "redis";
  } catch (err) {
    if (!memStore.redisQuotaExceeded) console.warn(`[wa-bridge] Fallback RPUSH a memoria (${listKey}):`, err.message);
    return "memory";
  }
}

async function readRecords(listKey, legacyKey, memFallback, maxLen) {
  const now = Date.now();
  const ttl = listKey === REDIS_KEYS.WEBHOOK_LOG_LIST ? WB_LOG_CACHE_TTL_MS : WB_READ_CACHE_TTL_MS;
  const cached = memStore.wbCache.records[listKey];
  if (cached && now < cached.exp) {
    return { arr: cached.arr, persistence: cached.persistence };
  }
  if (!hasRedis()) {
    return { arr: memFallback.slice(-maxLen), persistence: "memory" };
  }
  try {
    const checkLegacy = Boolean(legacyKey && (!memStore.wbCache.legacyEmpty[legacyKey] || now >= memStore.wbCache.legacyEmpty[legacyKey]));
    const tasks = [redisCommand(["LRANGE", listKey, String(-maxLen), "-1"])];
    if (checkLegacy) {
      tasks.push(redisCommand(["GET", legacyKey]).catch(() => null));
    }
    const [rawList, rawLegacy] = await Promise.all(tasks);
    if (checkLegacy && !rawLegacy) {
      memStore.wbCache.legacyEmpty[legacyKey] = now + WB_LEGACY_SKIP_TTL_MS;
    }

    const merged = [];
    const seen = new Set();
    const pushUnique = (item) => {
      if (!item || typeof item !== "object") return;
      const id = String(item.id || `${item.wamid || ""}:${item.status || ""}:${item.from || ""}:${item.receivedAt || ""}`);
      if (seen.has(id)) return;
      seen.add(id);
      merged.push(item);
    };

    if (rawLegacy) {
      try {
        const legacyArr = typeof rawLegacy === "string" ? JSON.parse(rawLegacy) : rawLegacy;
        if (Array.isArray(legacyArr)) legacyArr.forEach(pushUnique);
      } catch (_) {}
    }

    if (Array.isArray(rawList)) {
      rawList.forEach((entry) => {
        try {
          const parsed = typeof entry === "string" ? JSON.parse(entry) : entry;
          pushUnique(parsed);
        } catch (_) {}
      });
    }

    merged.sort((a, b) => Number(a.receivedAt || a.at || 0) - Number(b.receivedAt || b.at || 0));
    const outArr = merged.slice(-maxLen);
    memStore.wbCache.records[listKey] = { arr: outArr, persistence: "redis", exp: Date.now() + ttl };
    return { arr: outArr, persistence: "redis" };
  } catch (err) {
    if (!memStore.redisQuotaExceeded) console.warn(`[wa-bridge] Fallback LRANGE a memoria (${listKey}):`, err.message);
    return { arr: memFallback.slice(-maxLen), persistence: "memory" };
  }
}

export async function recordWebhookLogEvent(entry) {
  const record = Object.assign(
    {
      id: `wh-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      at: Date.now()
    },
    entry || {}
  );
  return await pushRecordAtomic(REDIS_KEYS.WEBHOOK_LOG_LIST, record, MAX_WEBHOOK_LOGS, "webhookLogs");
}

async function clearWebhookLogs() {
  memStore.webhookLogs = [];
  delete memStore.wbCache.records[REDIS_KEYS.WEBHOOK_LOG_LIST];
  if (!hasRedis()) return "memory";
  try {
    await redisCommand(["DEL", REDIS_KEYS.WEBHOOK_LOG_LIST]);
    return "redis";
  } catch (err) {
    console.warn("[wa-bridge] No se pudo limpiar webhook_log en Redis:", err.message);
    return "memory";
  }
}

export function applyCors(req, res) {
  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "*");
  const reqOrigin = String((req.headers && req.headers.origin) || "").trim();

  if (rawAllowed === "*") {
    res.setHeader("Access-Control-Allow-Origin", "*");
  } else {
    const allowedList = rawAllowed.split(",").map((s) => s.trim()).filter(Boolean);
    if (reqOrigin && allowedList.includes(reqOrigin)) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Vary", "Origin");
    } else if (allowedList.length > 0) {
      res.setHeader("Access-Control-Allow-Origin", allowedList[0]);
    }
  }

  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Requested-With, Cache-Control, Pragma");
  res.setHeader("Access-Control-Max-Age", "86400");
}

function isAuthorized(req) {
  const expected = cleanEnv("BRIDGE_API_KEY");
  if (!expected) return true;

  const authHeader = String((req.headers && req.headers.authorization) || "").trim();
  const bearer = authHeader.toLowerCase().startsWith("bearer ")
    ? authHeader.slice(7).trim()
    : "";
  const apiKeyHeader = String((req.headers && req.headers["x-api-key"]) || "").trim();
  return bearer === expected || apiKeyHeader === expected;
}

function tryParseJsonString(str) {
  const trimmed = String(str || "").trim();
  if (!trimmed) return {};
  try {
    const parsed = JSON.parse(trimmed);
    if (typeof parsed === "string") {
      try { return JSON.parse(parsed); } catch (_) { return {}; }
    }
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch (_) {
    if (trimmed.includes("=")) {
      try {
        const params = new URLSearchParams(trimmed);
        if (params.has("payload")) return tryParseJsonString(params.get("payload"));
        const obj = {};
        for (const [k, v] of params.entries()) obj[k] = v;
        return obj;
      } catch (_) {}
    }
    return {};
  }
}

export async function readParsedBody(req) {
  const raw = req && req.body;
  if (raw !== undefined && raw !== null) {
    if (typeof Buffer !== "undefined" && Buffer.isBuffer(raw)) {
      return tryParseJsonString(raw.toString("utf8"));
    }
    if (typeof raw === "string") {
      return tryParseJsonString(raw);
    }
    if (typeof raw === "object") return raw;
  }

  if (req && typeof req.on === "function" && !req.readableEnded) {
    try {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      return tryParseJsonString(Buffer.concat(chunks).toString("utf8"));
    } catch (_) {
      return {};
    }
  }
  return {};
}

function parseMaybeObject(rawBody) {
  if (!rawBody) return {};
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(rawBody)) {
    return tryParseJsonString(rawBody.toString("utf8"));
  }
  if (typeof rawBody === "string") {
    return tryParseJsonString(rawBody);
  }
  return typeof rawBody === "object" ? rawBody : {};
}

function normalizeTs(rawTs) {
  const parsedTs = Number(rawTs);
  if (Number.isFinite(parsedTs) && parsedTs > 0) {
    return parsedTs < 2e10 ? parsedTs * 1000 : parsedTs;
  }
  return Date.now();
}

function sanitizeFilename(name, fallback = "archivo") {
  const cleaned = String(name || fallback)
    .trim()
    .replace(/[\\/:*?"<>|\r\n]+/g, "_")
    .slice(0, 140);
  return cleaned || fallback;
}

function inferMediaMimeType(filename, rawMime, waType) {
  const cleanRaw = String(rawMime || "").split(";")[0].trim().toLowerCase();
  if (cleanRaw && cleanRaw !== "application/octet-stream") return cleanRaw;

  const ext = (String(filename || "").split(".").pop() || "").toLowerCase();
  const map = {
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    png: "image/png",
    webp: "image/webp",
    gif: "image/gif",
    bmp: "image/bmp",
    pdf: "application/pdf",
    doc: "application/msword",
    docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    xls: "application/vnd.ms-excel",
    xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ppt: "application/vnd.ms-powerpoint",
    pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    csv: "text/csv",
    txt: "text/plain",
    json: "application/json",
    xml: "application/xml",
    rtf: "application/rtf",
    zip: "application/zip",
    mp3: "audio/mpeg",
    ogg: "audio/ogg",
    m4a: "audio/mp4",
    wav: "audio/wav",
    aac: "audio/aac",
    amr: "audio/amr"
  };
  if (map[ext]) return map[ext];
  return waType === "image" ? "image/jpeg" : (cleanRaw || "application/octet-stream");
}

function parseDataUrlStrict(rawStr, fallbackMime = "application/octet-stream") {
  const s = String(rawStr || "").trim();
  if (!s) return null;
  if (s.startsWith("data:")) {
    const comma = s.indexOf(",");
    if (comma < 0) return null;
    const header = s.slice(5, comma);
    const mimePart = header.split(";")[0].trim().toLowerCase();
    const b64 = s.slice(comma + 1).replace(/\s+/g, "");
    if (!b64) return null;
    const buffer = Buffer.from(b64, "base64");
    return {
      mime: mimePart || String(fallbackMime || "application/octet-stream").split(";")[0].trim().toLowerCase(),
      buffer
    };
  }
  const b64 = s.replace(/\s+/g, "");
  const buffer = Buffer.from(b64, "base64");
  return {
    mime: String(fallbackMime || "application/octet-stream").split(";")[0].trim().toLowerCase(),
    buffer
  };
}

function resolveAudioFormat(mimeType, buffer) {
  const m = String(mimeType || "").toLowerCase();
  const isWebmBytes =
    buffer && buffer.length >= 4 &&
    buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3;
  if (m.includes("webm") || isWebmBytes) {
    return { supported: false, ext: "webm", type: "audio/webm" };
  }
  if (m.includes("mp4") || m.includes("m4a")) return { supported: true, ext: "m4a", type: "audio/mp4" };
  if (m.includes("mpeg") || m.includes("mp3")) return { supported: true, ext: "mp3", type: "audio/mpeg" };
  if (m.includes("aac")) return { supported: true, ext: "aac", type: "audio/aac" };
  if (m.includes("amr")) return { supported: true, ext: "amr", type: "audio/amr" };
  if (m.includes("ogg") || m.includes("opus")) return { supported: true, ext: "ogg", type: "audio/ogg" };
  return { supported: true, ext: "ogg", type: "audio/ogg" };
}

function explainMetaCode(code, fallbackMsg) {
  const hints = {
    190: "Token de Meta vencido o inválido. Genera un nuevo token (o System User Token permanente) y actualiza WHATSAPP_ACCESS_TOKEN en Vercel.",
    200: "Permiso insuficiente en Meta. Asegúrate de que el token tenga whatsapp_business_messaging y whatsapp_business_management.",
    131005: "Acceso denegado: tu WHATSAPP_ACCESS_TOKEN no tiene permisos (whatsapp_business_messaging) sobre este WHATSAPP_PHONE_NUMBER_ID, o pegaste el WABA ID en vez del Phone Number ID.",
    131026: "Meta no pudo entregar el mensaje al número destino (verifica que tenga WhatsApp activo).",
    131030: "En modo prueba de Meta, el número destino debe estar agregado a la lista de destinatarios permitidos ('Para').",
    131047: "Ventana de 24h cerrada: el cliente no te ha escrito recientemente. Envía una plantilla aprobada (ej. hello_world).",
    131051: "Tipo de archivo o mensaje no soportado por WhatsApp Cloud API.",
    131052: "Meta no pudo descargar el archivo multimedia desde la URL indicada.",
    131053: "Error subiendo archivo multimedia a Meta (verifica MIME type válido: JPG/PNG para fotos; PDF/DOCX/XLSX/PPTX/TXT para documentos).",
    132000: "Los parámetros de la plantilla no coinciden con la plantilla aprobada en Meta.",
    132001: "No existe esa plantilla en ese idioma (prueba hello_world con en_US).",
    100: "Parámetro inválido en Meta Graph API (revisa WHATSAPP_PHONE_NUMBER_ID, WABA ID o número destino con código de país)."
  };
  const num = Number(code);
  return {
    code: Number.isFinite(num) && num > 0 ? num : null,
    hint: hints[num] || "",
    message: fallbackMsg || "Error al comunicarse con Meta Graph API"
  };
}

function extractIncomingDetails(msg) {
  const emptyMeta = { location: null, replyToId: "" };
  if (!msg || typeof msg !== "object") {
    return { text: "[Mensaje vacío]", type: "unknown", mediaId: "", mimeType: "", filename: "", ...emptyMeta };
  }
  const type = String(msg.type || "text").toLowerCase();
  const replyToId = String((msg.context && msg.context.id) || "");
  const referralPrefix =
    msg.referral && (msg.referral.headline || msg.referral.source_url)
      ? `[Anuncio: ${msg.referral.headline || msg.referral.source_url}] `
      : "";

  if (msg.text && msg.text.body !== undefined) {
    return { text: `${referralPrefix}${String(msg.text.body)}`, type: "text", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (msg.edit && msg.edit.message && msg.edit.message.text && msg.edit.message.text.body) {
    return { text: `[Editado] ${String(msg.edit.message.text.body)}`, type: "edit", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (msg.button && (msg.button.text || msg.button.payload)) {
    return { text: String(msg.button.text || msg.button.payload), type: "button", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (msg.interactive) {
    if (msg.interactive.button_reply && msg.interactive.button_reply.title) {
      return { text: String(msg.interactive.button_reply.title), type: "interactive", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
    }
    if (msg.interactive.list_reply && msg.interactive.list_reply.title) {
      return { text: String(msg.interactive.list_reply.title), type: "interactive", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
    }
    if (msg.interactive.nfm_reply) {
      const flowBody = msg.interactive.nfm_reply.body || msg.interactive.nfm_reply.response_json || "Formulario Flow";
      return { text: `[Flow] ${String(flowBody).slice(0, 300)}`, type: "interactive", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
    }
  }
  if (msg.image) {
    return {
      text: `${referralPrefix}${msg.image.caption ? `[Imagen] ${msg.image.caption}` : "[Imagen recibida]"}`,
      type: "image",
      mediaId: String(msg.image.id || ""),
      mimeType: String(msg.image.mime_type || "image/jpeg"),
      filename: "",
      location: null,
      replyToId
    };
  }
  if (msg.audio) {
    return {
      text: msg.audio.voice ? "[Nota de voz recibida]" : "[Audio recibido]",
      type: "audio",
      mediaId: String(msg.audio.id || ""),
      mimeType: String(msg.audio.mime_type || "audio/ogg"),
      filename: "",
      location: null,
      replyToId
    };
  }
  if (msg.video) {
    return {
      text: `${referralPrefix}${msg.video.caption ? `[Video] ${msg.video.caption}` : "[Video recibido]"}`,
      type: "video",
      mediaId: String(msg.video.id || ""),
      mimeType: String(msg.video.mime_type || "video/mp4"),
      filename: "",
      location: null,
      replyToId
    };
  }
  if (msg.document) {
    const fn = String(msg.document.filename || "archivo");
    return {
      text: msg.document.caption ? `[Documento: ${fn}] ${msg.document.caption}` : `[Documento: ${fn}]`,
      type: "document",
      mediaId: String(msg.document.id || ""),
      mimeType: String(msg.document.mime_type || "application/octet-stream"),
      filename: fn,
      location: null,
      replyToId
    };
  }
  if (msg.sticker) {
    return {
      text: "[Sticker recibido]",
      type: "sticker",
      mediaId: String(msg.sticker.id || ""),
      mimeType: String(msg.sticker.mime_type || "image/webp"),
      filename: "",
      location: null,
      replyToId
    };
  }
  if (msg.location) {
    const lat = Number(msg.location.latitude);
    const lng = Number(msg.location.longitude);
    const locName = String(msg.location.name || "").trim();
    const locAddr = String(msg.location.address || "").trim();
    const namePart = locName ? ` (${locName})` : "";
    return {
      text: `[Ubicación${namePart}: ${msg.location.latitude}, ${msg.location.longitude}]`,
      type: "location",
      mediaId: "",
      mimeType: "",
      filename: "",
      location: Number.isFinite(lat) && Number.isFinite(lng) ? { lat, lng, name: locName, address: locAddr } : null,
      replyToId
    };
  }
  if (msg.reaction && msg.reaction.emoji) {
    return { text: `[Reacción: ${msg.reaction.emoji}]`, type: "reaction", mediaId: "", mimeType: "", filename: "", location: null, replyToId: String(msg.reaction.message_id || replyToId) };
  }
  if (msg.contacts && Array.isArray(msg.contacts) && msg.contacts[0]) {
    const first = msg.contacts[0];
    const cName = (first.name && first.name.formatted_name) || "Contacto";
    const cPhone = Array.isArray(first.phones) && first.phones[0] ? ` (${first.phones[0].phone || first.phones[0].wa_id || ""})` : "";
    return { text: `[Contacto compartido: ${cName}${cPhone}]`, type: "contacts", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (msg.order && Array.isArray(msg.order.product_items)) {
    const count = msg.order.product_items.reduce((a, p) => a + Number(p.quantity || 1), 0);
    const note = msg.order.text ? ` — ${msg.order.text}` : "";
    return { text: `[Pedido catálogo: ${count} producto(s)${note}]`, type: "order", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (Array.isArray(msg.errors) && msg.errors[0]) {
    const e = msg.errors[0];
    const desc = (e.error_data && e.error_data.details) || e.message || e.title || "no soportado";
    return { text: `[Mensaje no soportado por Meta: ${desc}]`, type: "unsupported", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  if (msg.system && msg.system.body) {
    return { text: `[Sistema] ${msg.system.body}`, type: "system", mediaId: "", mimeType: "", filename: "", location: null, replyToId };
  }
  return { text: `[Mensaje tipo ${type || "desconocido"}]`, type, mediaId: "", mimeType: "", filename: "", location: null, replyToId };
}

export async function recordIncomingWhatsAppPayload(body) {
  const parsedBody = parseMaybeObject(body);
  const entries = Array.isArray(parsedBody && parsedBody.entry) ? parsedBody.entry : [];
  const metaSummary = {
    added: 0,
    echoesAdded: 0,
    statusesAdded: 0,
    msgCount: 0,
    echoCount: 0,
    statusCount: 0,
    entryIds: [],
    fields: [],
    metadataPhoneIds: [],
    displayPhones: [],
    fromSamples: [],
    typeSamples: [],
    persistence: hasRedis() ? "redis" : "memory"
  };

  if (entries.length === 0) {
    return metaSummary;
  }

  for (const entry of entries) {
    const entryId = String((entry && entry.id) || "").trim();
    if (entryId && !metaSummary.entryIds.includes(entryId)) metaSummary.entryIds.push(entryId);

    const changes = Array.isArray(entry && entry.changes) ? entry.changes : [];
    for (const change of changes) {
      const field = String((change && change.field) || "").trim();
      if (field && !metaSummary.fields.includes(field)) metaSummary.fields.push(field);

      const val = change && change.value ? change.value : {};
      const metadata = val.metadata || {};
      const metaPhoneId = String(metadata.phone_number_id || "").trim();
      const displayPhone = String(metadata.display_phone_number || "").trim();
      if (metaPhoneId && !metaSummary.metadataPhoneIds.includes(metaPhoneId)) {
        metaSummary.metadataPhoneIds.push(metaPhoneId);
      }
      if (displayPhone && !metaSummary.displayPhones.includes(displayPhone)) {
        metaSummary.displayPhones.push(displayPhone);
      }

      const contacts = Array.isArray(val.contacts) ? val.contacts : [];
      const messages = Array.isArray(val.messages) ? val.messages : [];
      const echoes = Array.isArray(val.smb_message_echoes)
        ? val.smb_message_echoes
        : (Array.isArray(val.message_echoes) ? val.message_echoes : []);
      const msgStatuses = Array.isArray(val.statuses) ? val.statuses : [];

      metaSummary.msgCount += messages.length;
      metaSummary.echoCount += echoes.length;
      metaSummary.statusCount += msgStatuses.length;

      for (const msg of messages) {
        const safeId = String(
          msg.id || `${msg.from || "wa"}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        );
        const cleanFrom = String(msg.from || "").replace(/\D/g, "");
        if (cleanFrom && metaSummary.fromSamples.length < 5 && !metaSummary.fromSamples.includes(cleanFrom)) {
          metaSummary.fromSamples.push(cleanFrom);
        }
        const details = extractIncomingDetails(msg);
        if (details.type && metaSummary.typeSamples.length < 5 && !metaSummary.typeSamples.includes(details.type)) {
          metaSummary.typeSamples.push(details.type);
        }

        const contact = contacts.find(
          (c) => String((c && c.wa_id) || "").replace(/\D/g, "") === cleanFrom
        );
        const senderName = String(
          (contact && contact.profile && contact.profile.name) || cleanFrom || "WhatsApp"
        ).trim();
        const cleanText = String(details.text || "").trim();
        if (!cleanText) continue;

        const claim = await claimSeenId(safeId);
        if (!claim.isNew) continue;

        const record = {
          id: safeId,
          direction: "inbound",
          from: cleanFrom,
          senderName,
          text: cleanText,
          type: details.type,
          mediaId: details.mediaId,
          mimeType: details.mimeType,
          filename: details.filename,
          location: details.location,
          replyToId: details.replyToId,
          phoneNumberId: metaPhoneId,
          displayPhoneNumber: displayPhone,
          wabaId: entryId,
          sentAt: normalizeTs(msg.timestamp),
          receivedAt: Date.now()
        };
        metaSummary.persistence = await pushRecordAtomic(REDIS_KEYS.INCOMING_LIST, record, MAX_MESSAGES, "incoming");
        metaSummary.added += 1;
      }

      for (const echo of echoes) {
        const safeId = String(
          echo.id || `echo_${echo.to || "wa"}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        );
        const cleanTo = String(echo.to || "").replace(/\D/g, "");
        const details = extractIncomingDetails(echo);
        const cleanText = String(details.text || "").trim();
        if (!cleanTo || !cleanText) continue;

        const claim = await claimSeenId(safeId);
        if (!claim.isNew) continue;

        const echoRecord = {
          id: safeId,
          direction: "outbound_echo",
          from: cleanTo,
          to: cleanTo,
          senderName: "WhatsApp App",
          text: cleanText,
          type: details.type,
          mediaId: details.mediaId,
          mimeType: details.mimeType,
          filename: details.filename,
          location: details.location,
          phoneNumberId: metaPhoneId,
          displayPhoneNumber: displayPhone,
          wabaId: entryId,
          sentAt: normalizeTs(echo.timestamp),
          receivedAt: Date.now()
        };
        metaSummary.persistence = await pushRecordAtomic(REDIS_KEYS.INCOMING_LIST, echoRecord, MAX_MESSAGES, "incoming");
        metaSummary.echoesAdded += 1;
      }

      for (const st of msgStatuses) {
        const wamid = String(st.id || "").trim();
        const statusName = String(st.status || "").trim().toLowerCase();
        if (!wamid || !statusName) continue;

        const sentAt = normalizeTs(st.timestamp);
        const dedupKey = `st:${wamid}:${statusName}:${Math.floor(sentAt / 1000)}`;
        const claim = await claimSeenId(dedupKey);
        if (!claim.isNew) continue;

        const firstErr = Array.isArray(st.errors) && st.errors[0] ? st.errors[0] : null;
        const statusRecord = {
          id: dedupKey,
          wamid,
          status: statusName,
          recipient: String(st.recipient_id || "").replace(/\D/g, ""),
          phoneNumberId: metaPhoneId,
          error: firstErr
            ? {
                code: firstErr.code || "",
                title: String(firstErr.title || ""),
                message: String(
                  (firstErr.error_data && firstErr.error_data.details) ||
                  firstErr.message ||
                  firstErr.title ||
                  "Error de entrega Meta"
                )
              }
            : null,
          sentAt,
          receivedAt: Date.now()
        };
        metaSummary.persistence = await pushRecordAtomic(REDIS_KEYS.STATUSES_LIST, statusRecord, MAX_STATUSES, "statuses");
        metaSummary.statusesAdded += 1;
      }
    }
  }

  return metaSummary;
}

async function recordDirectIncomingObject(body) {
  if (!body || typeof body !== "object") {
    return { added: 0, persistence: hasRedis() ? "redis" : "memory" };
  }

  const list = Array.isArray(body.incomingMessages)
    ? body.incomingMessages
    : Array.isArray(body.incoming)
      ? body.incoming
      : [body];

  let added = 0;
  let persistence = hasRedis() ? "redis" : "memory";

  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rawFrom = item.from || item.phone || item.waPhone || item.wa_id || "";
    const rawText =
      item.text_body ||
      item.body ||
      (item.text && typeof item.text === "object" ? item.text.body : item.text) ||
      item.message ||
      "";
    const senderName = String(item.senderName || item.contactName || item.name || "").trim();
    const cleanFrom = String(rawFrom || "").replace(/\D/g, "");
    const cleanText = String(rawText || "").trim();
    if (!cleanFrom || !cleanText) continue;

    const safeId = String(
      item.id || item.wamid || `${cleanFrom}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
    );
    const claim = await claimSeenId(safeId);
    if (!claim.isNew) continue;

    const record = {
      id: safeId,
      direction: "inbound",
      from: cleanFrom,
      senderName: senderName || cleanFrom || "WhatsApp",
      text: cleanText,
      type: String(item.type || "text"),
      mediaId: String(item.mediaId || ""),
      mimeType: String(item.mimeType || ""),
      filename: String(item.filename || ""),
      location: item.location || null,
      sentAt: normalizeTs(item.timestamp || item.receivedAt),
      receivedAt: Date.now()
    };
    persistence = await pushRecordAtomic(REDIS_KEYS.INCOMING_LIST, record, MAX_MESSAGES, "incoming");
    added += 1;
  }

  return { added, persistence };
}

async function sendWhatsAppAudioNote({ token, phoneNumberId, cleanTo, audioDataUrl, mimeType, filename }) {
  const parsed = parseDataUrlStrict(audioDataUrl, mimeType || "audio/ogg");
  if (!parsed || !parsed.buffer || parsed.buffer.length === 0) {
    return { ok: false, status: 400, error: "El contenido de audio base64 está vacío o es inválido" };
  }
  if (parsed.buffer.length > MAX_MEDIA_BYTES) {
    return { ok: false, status: 413, error: "El audio supera el límite directo serverless (~3.3 MB)." };
  }

  const fmt = resolveAudioFormat(parsed.mime || mimeType, parsed.buffer);
  if (!fmt.supported) {
    return {
      ok: false,
      status: 400,
      error: "Meta WhatsApp no acepta audio WebM nativo. Graba desde Firefox/Safari (OGG/MP4) o sube un archivo .ogg, .m4a, .mp3 o .aac."
    };
  }

  const fileName = sanitizeFilename(filename, `nota_de_voz.${fmt.ext}`);
  const formData = new FormData();
  formData.append("messaging_product", "whatsapp");
  formData.append("type", fmt.type);
  if (typeof File !== "undefined") {
    formData.append("file", new File([parsed.buffer], fileName, { type: fmt.type }), fileName);
  } else {
    formData.append("file", new Blob([parsed.buffer], { type: fmt.type }), fileName);
  }

  const uploadResp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/media`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: formData
    }
  );

  const uploadData = await uploadResp.json().catch(() => ({}));
  if (!uploadResp.ok || !uploadData.id) {
    const info = explainMetaCode(
      uploadData.error && uploadData.error.code,
      (uploadData.error && uploadData.error.message) || `Error al subir audio a Meta (${fmt.type})`
    );
    return { ok: false, status: uploadResp.status || 400, error: info.message, code: info.code, hint: info.hint, details: uploadData };
  }

  const sendResp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: cleanTo,
        type: "audio",
        audio: { id: uploadData.id }
      })
    }
  );

  const sendData = await sendResp.json().catch(() => ({}));
  if (!sendResp.ok) {
    const info = explainMetaCode(
      sendData.error && sendData.error.code,
      (sendData.error && sendData.error.message) || "Error al enviar el audio por WhatsApp"
    );
    return { ok: false, status: sendResp.status || 400, error: info.message, code: info.code, hint: info.hint, details: sendData };
  }

  return {
    ok: true,
    status: 200,
    sentType: "audio",
    methodUsed: "media+messages",
    mediaId: String(uploadData.id),
    wamid: (sendData && Array.isArray(sendData.messages) && sendData.messages[0] && sendData.messages[0].id) || "",
    data: sendData
  };
}

// Envío nativo de imágenes (image) y documentos (document/file) vía Meta Media API + Messages API
async function sendWhatsAppMedia({ token, phoneNumberId, cleanTo, kind, dataUrl, mediaUrl, mimeType, filename, caption }) {
  let waType = kind === "image" ? "image" : "document";
  const safeCaption = String(caption || "").trim().slice(0, 1024);
  const safeFilename = sanitizeFilename(filename, waType === "image" ? "imagen.jpg" : "archivo");
  const rawData = String(dataUrl || "").trim();
  const publicUrl = String(mediaUrl || "").trim();

  let mediaId = "";
  let methodUsed = "media+messages";
  let mediaPayload;

  if (rawData) {
    const parsed = parseDataUrlStrict(rawData, mimeType);
    if (!parsed || !parsed.buffer || parsed.buffer.length === 0) {
      return { ok: false, status: 400, error: "El archivo o imagen base64 está vacío o es inválido." };
    }
    if (parsed.buffer.length > MAX_MEDIA_BYTES) {
      return { ok: false, status: 413, error: "El archivo supera el límite serverless directo (~3.3 MB)." };
    }

    let finalMime = inferMediaMimeType(safeFilename, parsed.mime || mimeType, waType);

    // Meta WhatsApp Cloud API solo acepta image/jpeg e image/png para mensajes type:"image".
    // Si llega un formato exótico (webp/gif/svg/bmp/etc.) desde un cliente sin convertir, se envía como documento íntegro.
    if (waType === "image" && finalMime !== "image/jpeg" && finalMime !== "image/png") {
      waType = "document";
    }

    const formData = new FormData();
    formData.append("messaging_product", "whatsapp");
    formData.append("type", finalMime);
    if (typeof File !== "undefined") {
      formData.append("file", new File([parsed.buffer], safeFilename, { type: finalMime }), safeFilename);
    } else {
      formData.append("file", new Blob([parsed.buffer], { type: finalMime }), safeFilename);
    }

    const uploadResp = await fetch(
      `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/media`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      }
    );
    const uploadData = await uploadResp.json().catch(() => ({}));
    if (!uploadResp.ok || !uploadData.id) {
      const info = explainMetaCode(
        uploadData.error && uploadData.error.code,
        (uploadData.error && uploadData.error.message) || `Error al subir ${waType} a Meta (${finalMime})`
      );
      return { ok: false, status: uploadResp.status || 502, error: info.message, code: info.code, hint: info.hint, details: uploadData };
    }

    mediaId = String(uploadData.id);
    mediaPayload = waType === "document"
      ? { id: mediaId, filename: safeFilename, ...(safeCaption ? { caption: safeCaption } : {}) }
      : { id: mediaId, ...(safeCaption ? { caption: safeCaption } : {}) };
  } else if (/^https?:\/\//i.test(publicUrl)) {
    methodUsed = "link+messages";
    mediaPayload = waType === "document"
      ? { link: publicUrl, filename: safeFilename, ...(safeCaption ? { caption: safeCaption } : {}) }
      : { link: publicUrl, ...(safeCaption ? { caption: safeCaption } : {}) };
  } else {
    return { ok: false, status: 400, error: "Falta dataUrl base64 o mediaUrl HTTPS pública para enviar el adjunto." };
  }

  const sendResp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: cleanTo,
        type: waType,
        [waType]: mediaPayload
      })
    }
  );
  const sendData = await sendResp.json().catch(() => ({}));
  if (!sendResp.ok) {
    const info = explainMetaCode(
      sendData.error && sendData.error.code,
      (sendData.error && sendData.error.message) || `Error al enviar ${waType} por WhatsApp`
    );
    return { ok: false, status: sendResp.status || 502, error: info.message, code: info.code, hint: info.hint, details: sendData };
  }

  return {
    ok: true,
    status: 200,
    sentType: waType,
    methodUsed,
    mediaId,
    wamid: (sendData && Array.isArray(sendData.messages) && sendData.messages[0] && sendData.messages[0].id) || "",
    data: sendData
  };
}

async function sendWhatsAppTemplate({ token, phoneNumberId, cleanTo, templateName, languageCode, components }) {
  const safeName = String(templateName || "").trim();
  const safeLang = String(languageCode || "en_US").trim();
  if (!safeName) {
    return { ok: false, status: 400, error: "Falta el nombre de la plantilla (templateName)" };
  }

  const templateObj = {
    name: safeName,
    language: { code: safeLang }
  };
  if (Array.isArray(components) && components.length > 0) {
    templateObj.components = components;
  }

  const sendResp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: cleanTo,
        type: "template",
        template: templateObj
      })
    }
  );

  const sendData = await sendResp.json().catch(() => ({}));
  if (!sendResp.ok) {
    const info = explainMetaCode(
      sendData.error && sendData.error.code,
      (sendData.error && sendData.error.message) || "Error al enviar plantilla por WhatsApp"
    );
    return { ok: false, status: sendResp.status || 400, error: info.message, code: info.code, hint: info.hint, details: sendData };
  }

  return {
    ok: true,
    status: 200,
    sentType: "template",
    wamid: (sendData && Array.isArray(sendData.messages) && sendData.messages[0] && sendData.messages[0].id) || "",
    data: sendData
  };
}

function extractMetaErrorText(errObj, fallbackMsg) {
  if (!errObj || typeof errObj !== "object") return fallbackMsg;
  return String(
    errObj.error_user_msg ||
    (errObj.error_data && errObj.error_data.details) ||
    errObj.message ||
    fallbackMsg
  );
}

function isValidProfileImageMagic(buffer, mime) {
  if (!buffer || buffer.length < 8) return false;
  if (mime === "image/jpeg") {
    return buffer[0] === 0xff && buffer[1] === 0xd8;
  }
  if (mime === "image/png") {
    return (
      buffer[0] === 0x89 && buffer[1] === 0x50 &&
      buffer[2] === 0x4e && buffer[3] === 0x47
    );
  }
  return false;
}

async function getWhatsAppBusinessProfile({ token, phoneNumberId }) {
  if (!token || !phoneNumberId) {
    return {
      ok: false,
      status: 500,
      error: "Falta WHATSAPP_ACCESS_TOKEN o WHATSAPP_PHONE_NUMBER_ID (en Redis o Vercel)."
    };
  }
  try {
    const resp = await fetch(
      `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/whatsapp_business_profile?fields=about,address,description,email,profile_picture_url,websites,vertical`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      const explained = explainMetaCode(
        data.error && data.error.code,
        extractMetaErrorText(data.error, `HTTP ${resp.status} al leer perfil de WhatsApp Business`)
      );
      return {
        ok: false,
        status: resp.status || 400,
        code: explained.code,
        error: explained.message,
        hint: explained.hint,
        details: data
      };
    }
    const profile = (Array.isArray(data.data) && data.data[0]) ? data.data[0] : {};
    return {
      ok: true,
      status: 200,
      graphVersion: GRAPH_VERSION,
      phoneNumberIdSuffix: String(phoneNumberId).slice(-4),
      profilePictureUrl: String(profile.profile_picture_url || ""),
      profile
    };
  } catch (err) {
    return {
      ok: false,
      status: 502,
      error: err.message || "Error de red al consultar perfil de WhatsApp Business"
    };
  }
}

async function updateWhatsAppBusinessProfilePicture({
  token,
  phoneNumberId,
  appId,
  imageDataUrl,
  mimeType,
  filename
}) {
  if (!token || !phoneNumberId) {
    return {
      ok: false,
      status: 500,
      error: "Falta WHATSAPP_ACCESS_TOKEN o WHATSAPP_PHONE_NUMBER_ID (en Redis o Vercel)."
    };
  }
  const cleanAppId = String(appId || "").replace(/\D/g, "");
  if (!cleanAppId || cleanAppId.length < 6 || cleanAppId.length > 30) {
    return {
      ok: false,
      status: 400,
      code: "MISSING_APP_ID",
      error: "Falta un META_APP_ID válido para subir la foto a Meta.",
      hint: "Ingresa el App ID de tu app en Meta Developers (en el campo META_APP_ID del modal de perfil, en Token Meta o como variable META_APP_ID en Vercel)."
    };
  }

  const parsed = parseDataUrlStrict(imageDataUrl, mimeType || "image/jpeg");
  if (!parsed || !parsed.buffer || parsed.buffer.length === 0) {
    return { ok: false, status: 400, error: "La imagen enviada está vacía o tiene formato base64 inválido." };
  }
  if (parsed.buffer.length > MAX_MEDIA_BYTES) {
    return { ok: false, status: 413, error: "La imagen supera el límite serverless (~3.3 MB)." };
  }

  let finalMime = String(parsed.mime || mimeType || "image/jpeg").split(";")[0].trim().toLowerCase();
  if (finalMime === "image/jpg") finalMime = "image/jpeg";
  if (finalMime !== "image/jpeg" && finalMime !== "image/png") {
    return {
      ok: false,
      status: 400,
      error: `Formato no soportado (${finalMime}). Meta requiere JPEG o PNG cuadrado (recomendado 640×640).`
    };
  }
  if (!isValidProfileImageMagic(parsed.buffer, finalMime)) {
    return {
      ok: false,
      status: 400,
      error: "El contenido binario de la imagen no coincide con un archivo JPEG o PNG válido."
    };
  }

  const safeName = sanitizeFilename(filename, finalMime === "image/png" ? "whatsapp_profile.png" : "whatsapp_profile.jpg");

  // Paso A: Crear sesión en Resumable Upload API de Meta
  let sResp, sData;
  try {
    const startUrl =
      `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(cleanAppId)}/uploads` +
      `?file_name=${encodeURIComponent(safeName)}` +
      `&file_length=${parsed.buffer.byteLength}` +
      `&file_type=${encodeURIComponent(finalMime)}`;
    sResp = await fetch(startUrl, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` }
    });
    sData = await sResp.json().catch(() => ({}));
  } catch (err) {
    return { ok: false, status: 502, error: err.message || "Error de red iniciando subida en Meta" };
  }
  if (!sResp.ok || sData.error || !sData.id) {
    const explained = explainMetaCode(
      sData.error && sData.error.code,
      extractMetaErrorText(sData.error, `HTTP ${sResp.status} al iniciar sesión de subida en Meta`)
    );
    return {
      ok: false,
      status: sResp.status || 400,
      code: explained.code,
      error: explained.message,
      hint: explained.hint || "Verifica que META_APP_ID corresponda a la misma app del token y que el token tenga permiso whatsapp_business_management.",
      details: sData
    };
  }

  // Preservar ':' y '?sig=...' si Meta los devuelve dentro de sData.id
  const cleanSessionId = String(sData.id).trim().replace(/^\/+/, "");
  if (!cleanSessionId || /^https?:/i.test(cleanSessionId) || /[\r\n]|\.\./.test(cleanSessionId)) {
    return { ok: false, status: 502, error: "Meta devolvió un session_id de subida inesperado.", details: sData };
  }

  // Paso B: Subir bytes binarios para obtener el handle `h`
  let uResp, uData;
  try {
    uResp = await fetch(
      `https://graph.facebook.com/${GRAPH_VERSION}/${cleanSessionId}`,
      {
        method: "POST",
        headers: {
          Authorization: `OAuth ${token}`,
          file_offset: "0",
          "Content-Type": finalMime
        },
        body: parsed.buffer
      }
    );
    uData = await uResp.json().catch(() => ({}));
  } catch (err) {
    return { ok: false, status: 502, error: err.message || "Error de red subiendo imagen a Meta" };
  }
  const handle = String((uData && uData.h) || "").split("\n")[0].trim();
  if (!uResp.ok || uData.error || !handle) {
    const explained = explainMetaCode(
      uData.error && uData.error.code,
      extractMetaErrorText(uData.error, `HTTP ${uResp.status} al subir bytes de la imagen a Meta`)
    );
    return {
      ok: false,
      status: uResp.status || 400,
      code: explained.code,
      error: explained.message,
      hint: explained.hint || "Verifica que el token tenga permiso whatsapp_business_management y corresponda a META_APP_ID.",
      details: uData
    };
  }

  // Paso C: Asignar profile_picture_handle en /{phoneNumberId}/whatsapp_business_profile
  let pResp, pData;
  try {
    pResp = await fetch(
      `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/whatsapp_business_profile`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          messaging_product: "whatsapp",
          profile_picture_handle: handle
        })
      }
    );
    pData = await pResp.json().catch(() => ({}));
  } catch (err) {
    return { ok: false, status: 502, error: err.message || "Error de red actualizando perfil en WhatsApp" };
  }
  if (!pResp.ok || pData.error || pData.success === false) {
    const explained = explainMetaCode(
      pData.error && pData.error.code,
      extractMetaErrorText(pData.error, `HTTP ${pResp.status} al guardar la foto de perfil en WhatsApp`)
    );
    return {
      ok: false,
      status: pResp.status || 400,
      code: explained.code,
      error: explained.message,
      hint: explained.hint || "Meta exige imagen cuadrada (mín. 192×192, ideal 640×640) y permiso whatsapp_business_management.",
      details: pData
    };
  }

  // Paso D: Consultar URL pública actualizada (mejor esfuerzo)
  let profilePictureUrl = "";
  const gRes = await getWhatsAppBusinessProfile({ token, phoneNumberId });
  if (gRes.ok && gRes.profilePictureUrl) {
    profilePictureUrl = gRes.profilePictureUrl;
  }

  return {
    ok: true,
    status: 200,
    updated: true,
    profilePictureUrl,
    handlePreview: handle.length > 16 ? `${handle.slice(0, 8)}…${handle.slice(-6)}` : handle,
    message: "Foto publicada en WhatsApp Business correctamente. Puede tardar unos segundos en refrescarse en los teléfonos."
  };
}

async function markWhatsAppMessageRead({ token, phoneNumberId, messageId }) {
  const safeId = String(messageId || "").trim();
  if (!safeId || !safeId.startsWith("wamid.")) {
    return { ok: false, status: 400, error: "messageId inválido para marcar leído" };
  }
  const resp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        status: "read",
        message_id: safeId
      })
    }
  );
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    return { ok: false, status: resp.status, error: (data.error && data.error.message) || "Error marcando leído", details: data };
  }
  return { ok: true, status: 200, data };
}


// =============================================================================
// GESTOR DE TOKEN META EN REDIS + INSPECCIÓN (debug_token) + AUTO-EXTENSIÓN
// =============================================================================
function sanitizeMetaToken(raw) {
  let s = String(raw || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  s = s.replace(/^bearer\s+/i, "").replace(/\s+/g, "");
  return s;
}

function maskToken(tok) {
  const s = String(tok || "").trim();
  if (!s) return "";
  if (s.length <= 14) return "••••••••";
  return `${s.slice(0, 7)}••••${s.slice(-5)}`;
}

function fingerprintToken(tok) {
  const s = sanitizeMetaToken(tok || "");
  if (!s) return "";
  try {
    return crypto.createHash("sha256").update(s).digest("hex").slice(0, 16);
  } catch (_) {
    return String(s.length) + ":" + s.slice(-6);
  }
}

async function readRawTokenConfig() {
  const now = Date.now();
  if (memStore.wbCache.tokenCfgAt && (now - memStore.wbCache.tokenCfgAt) < WB_TOKEN_CACHE_TTL_MS && memStore.tokenConfig && typeof memStore.tokenConfig === "object") {
    return memStore.tokenConfig;
  }
  if (hasRedis()) {
    try {
      const raw = await redisCommand(["GET", REDIS_KEYS.TOKEN_CONFIG]);
      memStore.wbCache.tokenCfgAt = now;
      if (raw) {
        const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        if (parsed && typeof parsed === "object") {
          memStore.tokenConfig = parsed;
          return parsed;
        }
      }
    } catch (err) {
      memStore.wbCache.tokenCfgAt = now;
      if (!memStore.redisQuotaExceeded) console.warn("[wa-bridge] Fallback lectura token_config a memoria:", err.message);
    }
  }
  return memStore.tokenConfig && typeof memStore.tokenConfig === "object"
    ? memStore.tokenConfig
    : {};
}

async function writeRawTokenConfig(record) {
  memStore.tokenConfig = record;
  memStore.wbCache.tokenCfgAt = Date.now();
  if (!hasRedis()) return "memory";
  try {
    await redisCommand(["SET", REDIS_KEYS.TOKEN_CONFIG, JSON.stringify(record)]);
    return "redis";
  } catch (err) {
    console.warn("[wa-bridge] Fallback escritura token_config a memoria:", err.message);
    return "memory";
  }
}

async function loadTokenConfig() {
  const saved = await readRawTokenConfig();
  const envToken = sanitizeMetaToken(cleanEnv("WHATSAPP_ACCESS_TOKEN"));
  const envPhoneId = cleanEnv("WHATSAPP_PHONE_NUMBER_ID").replace(/\D/g, "");
  const envWabaId = cleanEnv("WHATSAPP_WABA_ID").replace(/\D/g, "");
  const envAppId = cleanEnv("META_APP_ID", cleanEnv("WHATSAPP_APP_ID")).replace(/\D/g, "");
  const envAppSecret = cleanEnv("META_APP_SECRET");

  const savedToken = sanitizeMetaToken(saved.accessToken || "");
  const savedPhoneId = String(saved.phoneNumberId || "").replace(/\D/g, "");
  const savedWabaId = String(saved.wabaId || "").replace(/\D/g, "");
  const savedAppId = String(saved.appId || "").replace(/\D/g, "");
  const savedAppSecret = String(saved.appSecret || "").trim();

  const accessToken = savedToken || envToken;
  const phoneNumberId = savedPhoneId || envPhoneId;
  const wabaId = savedWabaId || envWabaId;
  const appId = savedAppId || envAppId;
  const appSecret = savedAppSecret || envAppSecret;
  const tokenSource = savedToken ? "redis" : (envToken ? "env" : "none");
  const envTokenFp = fingerprintToken(envToken);
  const envChangedSinceSaved = Boolean(
    tokenSource === "env" &&
    envTokenFp &&
    saved.envTokenFingerprint &&
    saved.envTokenFingerprint !== envTokenFp
  );
  const isShadowingVercelEnv = Boolean(savedToken && envToken);
  const envOverridesDiffer = Boolean(savedToken && envToken && savedToken !== envToken);

  return {
    rawSaved: saved,
    accessToken,
    savedToken,
    envToken,
    envTokenFp,
    envChangedSinceSaved,
    isShadowingVercelEnv,
    envOverridesDiffer,
    tokenSource,
    phoneNumberId,
    phoneSource: savedPhoneId ? "redis" : (envPhoneId ? "env" : "none"),
    wabaId,
    appId,
    appIdSource: savedAppId ? "redis" : (envAppId ? "env" : "none"),
    appSecret,
    appSecretSource: savedAppSecret ? "redis" : (envAppSecret ? "env" : "none"),
    autoExchange: saved.autoExchange !== false,
    tokenType: envChangedSinceSaved ? "unknown" : String(saved.tokenType || "unknown"),
    isPermanent: envChangedSinceSaved ? null : (saved.isPermanent === true ? true : (saved.isPermanent === false ? false : null)),
    expiresAtMs: envChangedSinceSaved ? 0 : Number(saved.expiresAtMs || 0),
    dataAccessExpiresAtMs: envChangedSinceSaved ? 0 : Number(saved.dataAccessExpiresAtMs || 0),
    scopes: envChangedSinceSaved ? [] : (Array.isArray(saved.scopes) ? saved.scopes : []),
    lastRotatedAt: String(saved.lastRotatedAt || ""),
    lastAutoRenewAttemptAtMs: envChangedSinceSaved ? 0 : Number(saved.lastAutoRenewAttemptAtMs || 0),
    lastCheckAt: envChangedSinceSaved ? "" : String(saved.lastCheckAt || ""),
    lastError: envChangedSinceSaved ? "" : String(saved.lastError || ""),
    lastErrorCode: envChangedSinceSaved ? null : (saved.lastErrorCode || null),
    updatedAt: String(saved.updatedAt || ""),
    updatedBy: String(saved.updatedBy || "")
  };
}

function publicTokenStatus(cfg) {
  const expMs = Number(cfg.expiresAtMs || 0);
  const now = Date.now();
  const hasExp = expMs > 0;
  const remainingMs = hasExp ? expMs - now : null;
  const isExpired = Boolean((hasExp && remainingMs <= 0) || Number(cfg.lastErrorCode) === 190);
  const expiringSoon = Boolean(hasExp && remainingMs > 0 && remainingMs < 7 * 24 * 3600 * 1000);
  return {
    hasToken: Boolean(cfg.accessToken),
    tokenSource: cfg.tokenSource,
    tokenPreview: maskToken(cfg.accessToken),
    tokenLength: cfg.accessToken ? cfg.accessToken.length : 0,
    tokenStartsWithEAA: Boolean(cfg.accessToken && cfg.accessToken.startsWith("EAA")),
    envTokenAvailable: Boolean(cfg.envToken),
    envTokenPreview: maskToken(cfg.envToken),
    isShadowingVercelEnv: Boolean(cfg.isShadowingVercelEnv),
    envOverridesDiffer: Boolean(cfg.envOverridesDiffer),
    envChangedSinceSaved: Boolean(cfg.envChangedSinceSaved),
    hasPhoneNumberId: Boolean(cfg.phoneNumberId),
    phoneSource: cfg.phoneSource,
    phoneNumberIdSuffix: cfg.phoneNumberId ? cfg.phoneNumberId.slice(-4) : "",
    hasWabaId: Boolean(cfg.wabaId),
    wabaIdSuffix: cfg.wabaId ? cfg.wabaId.slice(-4) : "",
    hasAppId: Boolean(cfg.appId),
    appIdSource: cfg.appIdSource,
    appIdPreview: cfg.appId ? (cfg.appId.length > 7 ? `${cfg.appId.slice(0, 4)}••••${cfg.appId.slice(-3)}` : cfg.appId) : "",
    hasAppSecret: Boolean(cfg.appSecret),
    appSecretSource: cfg.appSecretSource,
    autoExchange: cfg.autoExchange !== false,
    canAutoExchange: Boolean(cfg.appId && cfg.appSecret),
    tokenType: cfg.tokenType || "unknown",
    isPermanent: cfg.isPermanent === true,
    expiresAtMs: expMs,
    expiresAtIso: hasExp ? new Date(expMs).toISOString() : "",
    remainingMinutes: remainingMs !== null ? Math.round(remainingMs / 60000) : null,
    expiringSoon,
    isExpired,
    scopes: Array.isArray(cfg.scopes) ? cfg.scopes : [],
    lastRotatedAt: cfg.lastRotatedAt || "",
    lastCheckAt: cfg.lastCheckAt || "",
    lastError: cfg.lastError || "",
    lastErrorCode: cfg.lastErrorCode || null,
    updatedAt: cfg.updatedAt || "",
    updatedBy: cfg.updatedBy || "",
    persistence: hasRedis() ? "redis" : "memory"
  };
}

async function inspectMetaToken(token, appId, appSecret) {
  if (!token) return { ok: false, error: "Sin token para inspeccionar." };
  if (!appId || !appSecret) {
    return { ok: false, skipped: true, reason: "Faltan META_APP_ID y META_APP_SECRET para consultar debug_token." };
  }
  try {
    const url =
      `https://graph.facebook.com/${GRAPH_VERSION}/debug_token` +
      `?input_token=${encodeURIComponent(token)}` +
      `&access_token=${encodeURIComponent(`${appId}|${appSecret}`)}`;
    const resp = await fetch(url);
    const json = await resp.json().catch(() => ({}));
    if (!resp.ok || json.error || !json.data) {
      const explained = explainMetaCode(
        json.error && json.error.code,
        (json.error && json.error.message) || `HTTP ${resp.status} en debug_token`
      );
      return { ok: false, httpStatus: resp.status, code: explained.code, error: explained.message, hint: explained.hint };
    }
    const d = json.data;
    const rawExp = Number(d.expires_at || 0);
    const rawDataExp = Number(d.data_access_expires_at || 0);
    const tokType = String(d.type || "unknown").toUpperCase();
    return {
      ok: true,
      isValid: Boolean(d.is_valid),
      tokenType: tokType,
      appId: String(d.app_id || ""),
      scopes: Array.isArray(d.scopes) ? d.scopes : [],
      expiresAtMs: rawExp > 0 ? rawExp * 1000 : 0,
      isPermanent: rawExp === 0 && Boolean(d.is_valid),
      dataAccessExpiresAtMs: rawDataExp > 0 ? rawDataExp * 1000 : 0,
      errorMsg: (d.error && d.error.message) || "",
      errorCode: (d.error && d.error.code) || null
    };
  } catch (err) {
    return { ok: false, error: err.message || "Error de red en debug_token" };
  }
}

async function exchangeMetaLongLivedToken(currentToken, appId, appSecret) {
  if (!currentToken) return { ok: false, status: 400, error: "Falta el token actual para extender." };
  if (!appId || !appSecret) {
    return {
      ok: false,
      status: 400,
      error: "Configura META_APP_ID y META_APP_SECRET (en la pestaña Token Meta o en Vercel) para poder extender un token corto a ~60 días."
    };
  }
  try {
    const url =
      `https://graph.facebook.com/${GRAPH_VERSION}/oauth/access_token` +
      `?grant_type=fb_exchange_token` +
      `&client_id=${encodeURIComponent(appId)}` +
      `&client_secret=${encodeURIComponent(appSecret)}` +
      `&fb_exchange_token=${encodeURIComponent(currentToken)}`;
    const resp = await fetch(url);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error || !data.access_token) {
      const explained = explainMetaCode(
        data.error && data.error.code,
        (data.error && data.error.message) || `HTTP ${resp.status} en oauth/access_token`
      );
      return {
        ok: false,
        status: resp.status || 400,
        code: explained.code,
        error: explained.message,
        hint: explained.hint || "Solo los tokens de usuario cortos aún vigentes pueden extenderse vía fb_exchange_token. Si tu token ya venció o es de prueba temporal del panel de WhatsApp, genera un Token Permanente de Usuario del Sistema."
      };
    }
    const newTok = sanitizeMetaToken(data.access_token);
    const expiresInSec = Number(data.expires_in || 0);
    let expiresAtMs = expiresInSec > 0 ? Date.now() + expiresInSec * 1000 : 0;
    let isPermanent = false;
    let tokenType = "USER";
    let scopes = [];
    const insp = await inspectMetaToken(newTok, appId, appSecret);
    if (insp.ok) {
      if (insp.expiresAtMs > 0) expiresAtMs = insp.expiresAtMs;
      isPermanent = insp.isPermanent;
      tokenType = insp.tokenType || tokenType;
      scopes = insp.scopes || [];
    }
    return {
      ok: true,
      accessToken: newTok,
      expiresInSec,
      expiresAtMs,
      isPermanent,
      tokenType,
      scopes
    };
  } catch (err) {
    return { ok: false, status: 502, error: err.message || "Error de red extendiendo token en Meta" };
  }
}

async function maybeAutoRenewActiveToken(cfg, force = false) {
  if (!cfg || !cfg.accessToken || !cfg.appId || !cfg.appSecret) {
    return { attempted: false, skipped: true, reason: "missing_app_creds" };
  }
  if (!force && cfg.autoExchange === false) {
    return { attempted: false, skipped: true, reason: "auto_exchange_disabled" };
  }
  if (!force && (cfg.isPermanent === true || String(cfg.tokenType || "").toUpperCase() === "SYSTEM_USER")) {
    return { attempted: false, skipped: true, reason: "permanent" };
  }

  const now = Date.now();
  const expMs = Number(cfg.expiresAtMs || 0);
  const remainingMs = expMs > 0 ? expMs - now : null;
  const lastAttempt = Number(cfg.lastAutoRenewAttemptAtMs || 0);

  if (!force) {
    if (expMs > 0 && remainingMs > 7 * 24 * 3600 * 1000) {
      return { attempted: false, skipped: true, reason: "still_fresh" };
    }
    const cooldownMs =
      expMs > 0 && remainingMs <= 0
        ? 60 * 60 * 1000
        : expMs > 0 && remainingMs <= 6 * 3600 * 1000
          ? 20 * 60 * 1000
          : expMs > 0
            ? 6 * 3600 * 1000
            : 12 * 3600 * 1000;
    if (lastAttempt > 0 && now - lastAttempt < cooldownMs) {
      return { attempted: false, skipped: true, reason: "cooldown" };
    }
  }

  const nextSaved = Object.assign({}, cfg.rawSaved, {
    lastAutoRenewAttemptAtMs: now,
    lastCheckAt: new Date(now).toISOString()
  });

  const insp = await inspectMetaToken(cfg.accessToken, cfg.appId, cfg.appSecret);
  if (insp.ok) {
    nextSaved.tokenType = insp.tokenType;
    nextSaved.scopes = insp.scopes;
    nextSaved.expiresAtMs = insp.expiresAtMs;
    nextSaved.dataAccessExpiresAtMs = insp.dataAccessExpiresAtMs;
    nextSaved.isPermanent = insp.isPermanent;

    if (insp.isPermanent) {
      nextSaved.lastError = "";
      nextSaved.lastErrorCode = null;
      await writeRawTokenConfig(nextSaved);
      Object.assign(cfg, {
        rawSaved: nextSaved,
        tokenType: insp.tokenType,
        scopes: insp.scopes,
        expiresAtMs: 0,
        isPermanent: true,
        lastCheckAt: nextSaved.lastCheckAt,
        lastError: "",
        lastErrorCode: null,
        lastAutoRenewAttemptAtMs: now
      });
      return { attempted: true, ok: true, skipped: true, reason: "Token permanente de Usuario del Sistema: no caduca ni requiere renovación." };
    }

    if (!insp.isValid) {
      nextSaved.lastError = insp.errorMsg || "Token inválido o expirado en Meta.";
      nextSaved.lastErrorCode = insp.errorCode || 190;
      await writeRawTokenConfig(nextSaved);
      Object.assign(cfg, {
        rawSaved: nextSaved,
        isPermanent: false,
        lastError: nextSaved.lastError,
        lastErrorCode: nextSaved.lastErrorCode,
        lastCheckAt: nextSaved.lastCheckAt,
        lastAutoRenewAttemptAtMs: now
      });
      return { attempted: true, ok: false, code: nextSaved.lastErrorCode, error: nextSaved.lastError };
    }

    if (!force && insp.expiresAtMs > 0 && (insp.expiresAtMs - now) > 50 * 24 * 3600 * 1000) {
      nextSaved.lastError = "";
      nextSaved.lastErrorCode = null;
      nextSaved.envTokenFingerprint = cfg.tokenSource === "env" ? cfg.envTokenFp : (cfg.rawSaved.envTokenFingerprint || "");
      await writeRawTokenConfig(nextSaved);
      Object.assign(cfg, { rawSaved: nextSaved, expiresAtMs: insp.expiresAtMs, isPermanent: false, lastCheckAt: nextSaved.lastCheckAt, lastError: "", lastErrorCode: null });
      return { attempted: true, ok: true, skipped: true, reason: "El token ya es de larga duración (>50 días restantes)." };
    }
  } else if (!force) {
    // Si debug_token falló (p. ej. App ID/Secret incorrecto o de otra App), no envenenar lastError ni intentar intercambiar a ciegas.
    nextSaved.envTokenFingerprint = cfg.tokenSource === "env" ? cfg.envTokenFp : (cfg.rawSaved.envTokenFingerprint || "");
    await writeRawTokenConfig(nextSaved);
    Object.assign(cfg, { rawSaved: nextSaved, lastCheckAt: nextSaved.lastCheckAt, lastAutoRenewAttemptAtMs: now });
    return { attempted: true, ok: false, skipped: true, reason: "debug_token_failed" };
  }

  const ex = await exchangeMetaLongLivedToken(cfg.accessToken, cfg.appId, cfg.appSecret);
  if (!ex.ok) {
    nextSaved.lastError = ex.hint || ex.error;
    nextSaved.lastErrorCode = ex.code || null;
    await writeRawTokenConfig(nextSaved);
    Object.assign(cfg, { rawSaved: nextSaved, lastError: nextSaved.lastError, lastErrorCode: nextSaved.lastErrorCode, lastCheckAt: nextSaved.lastCheckAt, lastAutoRenewAttemptAtMs: now });
    return { attempted: true, ok: false, code: ex.code, error: ex.error, hint: ex.hint };
  }

  if (cfg.phoneNumberId) {
    const chk = await checkMetaCredentials(ex.accessToken, cfg.phoneNumberId);
    if (!chk.ok) {
      nextSaved.lastError = `Intercambio devuelto pero falló validación: ${chk.hint || chk.error}`;
      nextSaved.lastErrorCode = chk.code || null;
      await writeRawTokenConfig(nextSaved);
      return { attempted: true, ok: false, code: chk.code, error: nextSaved.lastError };
    }
  }

  nextSaved.accessToken = ex.accessToken;
  nextSaved.expiresAtMs = ex.expiresAtMs;
  nextSaved.isPermanent = ex.isPermanent;
  nextSaved.tokenType = ex.tokenType || nextSaved.tokenType || "USER";
  if (ex.scopes && ex.scopes.length) nextSaved.scopes = ex.scopes;
  nextSaved.lastRotatedAt = new Date(now).toISOString();
  nextSaved.lastError = "";
  nextSaved.lastErrorCode = null;
  await writeRawTokenConfig(nextSaved);

  Object.assign(cfg, {
    rawSaved: nextSaved,
    accessToken: ex.accessToken,
    tokenSource: "redis",
    expiresAtMs: ex.expiresAtMs,
    isPermanent: ex.isPermanent,
    tokenType: nextSaved.tokenType,
    scopes: nextSaved.scopes || [],
    lastRotatedAt: nextSaved.lastRotatedAt,
    lastCheckAt: nextSaved.lastCheckAt,
    lastError: "",
    lastErrorCode: null,
    lastAutoRenewAttemptAtMs: now
  });

  return { attempted: true, ok: true, exchanged: true, expiresAtMs: ex.expiresAtMs, isPermanent: ex.isPermanent };
}

async function recordTokenFailureIf190(cfg, errCode, errMsg) {
  if (Number(errCode) !== 190 || !cfg) return;
  const now = Date.now();
  const prevAt = cfg.lastCheckAt ? Date.parse(cfg.lastCheckAt) : 0;
  const curEnvFp = cfg.tokenSource === "env" ? cfg.envTokenFp : (cfg.rawSaved.envTokenFingerprint || "");
  const sameFp = !curEnvFp || cfg.rawSaved.envTokenFingerprint === curEnvFp;
  if (sameFp && prevAt > 0 && now - prevAt < 5 * 60 * 1000 && Number(cfg.lastErrorCode) === 190) return;
  const nextSaved = Object.assign({}, cfg.rawSaved, {
    envTokenFingerprint: curEnvFp,
    lastError: String(errMsg || "Token Meta expirado o inválido (error 190).").slice(0, 300),
    lastErrorCode: 190,
    lastCheckAt: new Date(now).toISOString()
  });
  await writeRawTokenConfig(nextSaved);
  Object.assign(cfg, {
    rawSaved: nextSaved,
    lastError: nextSaved.lastError,
    lastErrorCode: 190,
    lastCheckAt: nextSaved.lastCheckAt
  });
}

async function clearTokenFailureIfHealthy(cfg) {
  if (!cfg) return;
  const curEnvFp = cfg.tokenSource === "env" ? cfg.envTokenFp : (cfg.rawSaved.envTokenFingerprint || "");
  const needsFpUpdate = Boolean(cfg.tokenSource === "env" && curEnvFp && cfg.rawSaved.envTokenFingerprint !== curEnvFp);
  const hasStaleErr = Boolean(cfg.lastErrorCode || cfg.lastError || cfg.rawSaved.lastErrorCode || cfg.rawSaved.lastError || cfg.envChangedSinceSaved);
  if (!hasStaleErr && !needsFpUpdate) return;
  const nowIso = new Date().toISOString();
  const nextSaved = Object.assign({}, cfg.rawSaved, {
    envTokenFingerprint: curEnvFp,
    lastError: "",
    lastErrorCode: null,
    lastCheckAt: nowIso
  });
  if (cfg.envChangedSinceSaved) {
    nextSaved.tokenType = "unknown";
    nextSaved.isPermanent = null;
    nextSaved.expiresAtMs = 0;
    nextSaved.dataAccessExpiresAtMs = 0;
    nextSaved.scopes = [];
    nextSaved.lastAutoRenewAttemptAtMs = 0;
  }
  await writeRawTokenConfig(nextSaved);
  Object.assign(cfg, {
    rawSaved: nextSaved,
    envChangedSinceSaved: false,
    lastError: "",
    lastErrorCode: null,
    lastCheckAt: nowIso
  });
}

async function requireAdminOrBridgeAuth(req, res, isMutation = false) {
  const srv = isServerConfigured();
  if (srv.ok) {
    const auth = await authenticateRequest(req);
    if (!auth) {
      res.status(401).json({
        ok: false,
        code: "UNAUTHORIZED",
        error: "Debes iniciar sesión como SuperAdmin o Admin Empresa para gestionar el token de Meta."
      });
      return null;
    }
    if (!ADMIN_ROLES.has(auth.user.role)) {
      res.status(403).json({
        ok: false,
        code: "FORBIDDEN",
        error: "Solo SuperAdmin o Admin Empresa pueden actualizar o renovar el token de Meta."
      });
      return null;
    }
    if (isMutation && !isOriginTrustedForMutation(req)) {
      res.status(403).json({
        ok: false,
        code: "CSRF_BLOCKED",
        error: "Origen o cabecera de seguridad no autorizada."
      });
      return null;
    }
    return auth;
  }
  if (!isAuthorized(req)) {
    res.status(401).json({ ok: false, error: "No autorizado (revisa BRIDGE_API_KEY / sesión)." });
    return null;
  }
  return { user: { name: "Admin (API Key)", role: "Admin" } };
}

async function checkMetaCredentials(token, phoneNumberId) {
  if (!token || !phoneNumberId) {
    return { ok: false, error: "Falta WHATSAPP_ACCESS_TOKEN o WHATSAPP_PHONE_NUMBER_ID en Vercel" };
  }
  try {
    const resp = await fetch(
      `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}?fields=id,display_phone_number,verified_name,quality_rating,code_verification_status`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      const explained = explainMetaCode(
        data.error && data.error.code,
        (data.error && data.error.message) || `HTTP ${resp.status}`
      );
      return { ok: false, httpStatus: resp.status, code: explained.code, error: explained.message, hint: explained.hint };
    }
    return {
      ok: true,
      httpStatus: resp.status,
      id: data.id || "",
      displayPhoneNumber: data.display_phone_number || "",
      verifiedName: data.verified_name || "",
      qualityRating: data.quality_rating || "",
      verificationStatus: data.code_verification_status || ""
    };
  } catch (err) {
    return { ok: false, error: err.message || "Error de red al validar con Meta" };
  }
}

async function checkWabaWebhookSubscription(token, wabaId, phoneNumberId) {
  const cleanWaba = String(wabaId || "").replace(/\D/g, "");
  if (!token) return { ok: false, error: "Falta WHATSAPP_ACCESS_TOKEN en Vercel" };
  if (!cleanWaba) return { ok: false, error: "Falta WABA ID (Identificador de la cuenta de mensajes)" };

  const out = { ok: false, wabaId: cleanWaba, subscribedApps: [], phoneNumbers: [], phoneMatchesWaba: null };
  try {
    const [appsResp, phonesResp] = await Promise.all([
      fetch(`https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(cleanWaba)}/subscribed_apps`, {
        headers: { Authorization: `Bearer ${token}` }
      }),
      fetch(`https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(cleanWaba)}/phone_numbers?fields=id,display_phone_number,verified_name,code_verification_status`, {
        headers: { Authorization: `Bearer ${token}` }
      })
    ]);

    const appsData = await appsResp.json().catch(() => ({}));
    if (!appsResp.ok || appsData.error) {
      const explained = explainMetaCode(
        appsData.error && appsData.error.code,
        (appsData.error && appsData.error.message) || `HTTP ${appsResp.status}`
      );
      return { ok: false, wabaId: cleanWaba, httpStatus: appsResp.status, code: explained.code, error: explained.message, hint: explained.hint };
    }

    out.ok = true;
    out.subscribedApps = Array.isArray(appsData.data) ? appsData.data : [];
    out.isSubscribed = out.subscribedApps.length > 0;

    const phonesData = await phonesResp.json().catch(() => ({}));
    if (phonesResp.ok && Array.isArray(phonesData.data)) {
      out.phoneNumbers = phonesData.data;
      if (phoneNumberId) {
        out.phoneMatchesWaba = out.phoneNumbers.some((p) => String(p.id) === String(phoneNumberId));
      }
    }
    return out;
  } catch (err) {
    return { ok: false, wabaId: cleanWaba, error: err.message || "Error consultando WABA en Meta" };
  }
}

async function subscribeAppToWaba(token, wabaId, phoneNumberId = "") {
  const cleanWaba = String(wabaId || "").replace(/\D/g, "");
  if (!token) return { ok: false, status: 500, error: "Falta WHATSAPP_ACCESS_TOKEN en Vercel" };
  if (!cleanWaba) return { ok: false, status: 400, error: "Ingresa tu WABA ID (Identificador de la cuenta de mensajes)" };

  const resp = await fetch(
    `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(cleanWaba)}/subscribed_apps`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` }
    }
  );
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.error || data.success === false) {
    const explained = explainMetaCode(
      data.error && data.error.code,
      (data.error && data.error.message) || `HTTP ${resp.status} al suscribir WABA`
    );
    return { ok: false, status: resp.status || 400, code: explained.code, error: explained.message, hint: explained.hint, details: data };
  }
  const verify = await checkWabaWebhookSubscription(token, cleanWaba, phoneNumberId || cleanEnv("WHATSAPP_PHONE_NUMBER_ID"));
  return { ok: true, status: 200, data, subscription: verify };
}

function summarizeWebhookLogs(logs, serverPhoneId) {
  const metaPosts = logs.filter((l) => l && l.method === "POST" && l.object === "whatsapp_business_account");
  const allPosts = logs.filter((l) => l && l.method === "POST");
  const withMessages = logs.filter((l) => l && Number(l.added || 0) > 0);
  const phoneIdsSeen = [];
  logs.forEach((l) => {
    if (l && Array.isArray(l.metadataPhoneIds)) {
      l.metadataPhoneIds.forEach((pid) => {
        if (pid && !phoneIdsSeen.includes(pid)) phoneIdsSeen.push(pid);
      });
    }
  });
  const phoneMismatch =
    Boolean(serverPhoneId) &&
    phoneIdsSeen.length > 0 &&
    !phoneIdsSeen.includes(serverPhoneId);

  return {
    totalEvents: logs.length,
    totalPosts: allPosts.length,
    totalMetaPosts: metaPosts.length,
    totalWithMessages: withMessages.length,
    lastEventAt: logs.length ? logs[logs.length - 1].at : null,
    lastPostAt: allPosts.length ? allPosts[allPosts.length - 1].at : null,
    lastMsgAt: withMessages.length ? withMessages[withMessages.length - 1].at : null,
    phoneIdsSeen,
    phoneMismatch
  };
}

async function proxyMediaDownload(req, res, tokenCfg = null) {
  const token = (tokenCfg && tokenCfg.accessToken) || cleanEnv("WHATSAPP_ACCESS_TOKEN");
  const mediaId = String((req.query && req.query.id) || "").trim();
  if (!token) {
    return res.status(500).json({ ok: false, error: "Falta WHATSAPP_ACCESS_TOKEN (ni en Redis ni en Vercel)" });
  }
  if (!/^[a-zA-Z0-9_-]{5,120}$/.test(mediaId)) {
    return res.status(400).json({ ok: false, error: "mediaId inválido" });
  }

  const metaResp = await fetch(`https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(mediaId)}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const metaData = await metaResp.json().catch(() => ({}));
  if (!metaResp.ok || !metaData.url) {
    const errCode = (metaData.error && metaData.error.code) || (metaResp.status === 401 ? 190 : null);
    const errMsg = (metaData.error && metaData.error.message) || "No se pudo obtener la URL del archivo en Meta";
    if (tokenCfg && Number(errCode) === 190) await recordTokenFailureIf190(tokenCfg, 190, errMsg);
    return res.status(metaResp.status || 404).json({
      ok: false,
      code: errCode,
      error: errMsg
    });
  }

  const binResp = await fetch(metaData.url, {
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!binResp.ok) {
    return res.status(binResp.status).json({ ok: false, error: "Error descargando archivo desde Meta" });
  }
  if (tokenCfg) await clearTokenFailureIfHealthy(tokenCfg);

  const arrayBuf = await binResp.arrayBuffer();
  const mimeType = metaData.mime_type || binResp.headers.get("content-type") || "application/octet-stream";
  res.setHeader("Content-Type", mimeType);
  res.setHeader("Cache-Control", "private, max-age=3600");
  return res.status(200).send(Buffer.from(arrayBuf));
}

export default async function handler(req, res) {
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const tokenCfg = await loadTokenConfig();
  if (action !== "token_status") {
    try { await maybeAutoRenewActiveToken(tokenCfg, false); } catch (_) {}
  }
  const token = tokenCfg.accessToken;
  const phoneNumberId = tokenCfg.phoneNumberId;
  const envWabaId = tokenCfg.wabaId;

  // Diagnóstico completo (no expone secretos)
  if (req.method === "GET" && action === "health") {
    const [{ arr: incoming, persistence }, { arr: statuses }, { arr: webhookLogs }] = await Promise.all([
      readRecords(REDIS_KEYS.INCOMING_LIST, REDIS_KEYS.LEGACY_INCOMING, memStore.incoming, MAX_MESSAGES),
      readRecords(REDIS_KEYS.STATUSES_LIST, REDIS_KEYS.LEGACY_STATUSES, memStore.statuses, MAX_STATUSES),
      readRecords(REDIS_KEYS.WEBHOOK_LOG_LIST, null, memStore.webhookLogs, MAX_WEBHOOK_LOGS)
    ]);

    const result = {
      ok: true,
      service: "wa-bridge",
      graphVersion: GRAPH_VERSION,
      mediaUploadSupported: true,
      businessProfileSupported: true,
      deleteMessageSupported: false,
      persistence,
      configured: {
        hasToken: Boolean(token),
        tokenSource: tokenCfg.tokenSource,
        tokenLength: token.length,
        tokenStartsWithEAA: token.startsWith("EAA"),
        hasPhoneNumberId: Boolean(phoneNumberId),
        phoneSource: tokenCfg.phoneSource,
        phoneNumberIdSuffix: phoneNumberId ? phoneNumberId.slice(-4) : "",
        hasWabaId: Boolean(envWabaId),
        wabaIdSuffix: envWabaId ? envWabaId.slice(-4) : "",
        hasVerifyToken: Boolean(cleanEnv("META_VERIFY_TOKEN")),
        hasAppId: Boolean(tokenCfg.appId),
        hasAppSecret: Boolean(tokenCfg.appSecret),
        canAutoExchange: Boolean(tokenCfg.appId && tokenCfg.appSecret),
        hasBridgeApiKey: Boolean(cleanEnv("BRIDGE_API_KEY")),
        hasRedis: hasRedis()
      },
      tokenMeta: publicTokenStatus(tokenCfg),
      incomingCount: incoming.length,
      statusCount: statuses.length,
      webhookStats: summarizeWebhookLogs(webhookLogs, phoneNumberId),
      serverTime: Date.now()
    };

    const wantsMetaCheck = String((req.query && req.query.checkMeta) || "") === "1";
    if (wantsMetaCheck) {
      const targetWaba = String((req.query && req.query.wabaId) || envWabaId || "").trim();
      const [metaCheck, wabaCheck] = await Promise.all([
        checkMetaCredentials(token, phoneNumberId),
        targetWaba ? checkWabaWebhookSubscription(token, targetWaba, phoneNumberId) : Promise.resolve(null)
      ]);
      result.metaCheck = metaCheck;
      if (metaCheck && metaCheck.ok) {
        await clearTokenFailureIfHealthy(tokenCfg);
        result.tokenMeta = publicTokenStatus(tokenCfg);
      } else if (metaCheck && !metaCheck.ok && Number(metaCheck.code) === 190) {
        await recordTokenFailureIf190(tokenCfg, 190, metaCheck.hint || metaCheck.error);
        result.tokenMeta = publicTokenStatus(await loadTokenConfig());
      }
      if (wabaCheck) result.wabaCheck = wabaCheck;
    }

    return res.status(200).json(result);
  }

  // Estado detallado del token Meta (solo Admin autenticado / API key si auth no está configurado)
  if (req.method === "GET" && action === "token_status") {
    const adminAuth = await requireAdminOrBridgeAuth(req, res, false);
    if (!adminAuth) return;
    const doDebug = String((req.query && req.query.debug) || "") === "1";
    let metaCheck = null;
    if (doDebug && tokenCfg.accessToken) {
      if (tokenCfg.appId && tokenCfg.appSecret) {
        const insp = await inspectMetaToken(tokenCfg.accessToken, tokenCfg.appId, tokenCfg.appSecret);
        if (insp.ok) {
          const updated = Object.assign({}, tokenCfg.rawSaved, {
            tokenType: insp.tokenType,
            scopes: insp.scopes,
            expiresAtMs: insp.expiresAtMs,
            dataAccessExpiresAtMs: insp.dataAccessExpiresAtMs,
            isPermanent: insp.isPermanent,
            lastCheckAt: new Date().toISOString(),
            lastError: insp.isValid ? "" : (insp.errorMsg || "Token inválido en Meta."),
            lastErrorCode: insp.isValid ? null : (insp.errorCode || 190)
          });
          await writeRawTokenConfig(updated);
          Object.assign(tokenCfg, {
            rawSaved: updated,
            tokenType: updated.tokenType,
            scopes: updated.scopes,
            expiresAtMs: updated.expiresAtMs,
            isPermanent: updated.isPermanent,
            lastCheckAt: updated.lastCheckAt,
            lastError: updated.lastError,
            lastErrorCode: updated.lastErrorCode
          });
        }
      }
      if (tokenCfg.phoneNumberId) {
        metaCheck = await checkMetaCredentials(tokenCfg.accessToken, tokenCfg.phoneNumberId);
        if (metaCheck.ok) {
          await clearTokenFailureIfHealthy(tokenCfg);
        } else if (Number(metaCheck.code) === 190) {
          await recordTokenFailureIf190(tokenCfg, 190, metaCheck.hint || metaCheck.error);
          tokenCfg.lastErrorCode = 190;
          tokenCfg.lastError = metaCheck.hint || metaCheck.error;
        }
      }
    }
    return res.status(200).json({
      ok: true,
      tokenStatus: publicTokenStatus(tokenCfg),
      metaCheck
    });
  }

  // Consultar foto y datos públicos del perfil de WhatsApp Business (solo Admin)
  if (req.method === "GET" && action === "get_business_profile") {
    const adminAuth = await requireAdminOrBridgeAuth(req, res, false);
    if (!adminAuth) return;
    const profRes = await getWhatsAppBusinessProfile({ token, phoneNumberId });
    if (!profRes.ok) {
      if (Number(profRes.code) === 190) {
        await recordTokenFailureIf190(tokenCfg, 190, profRes.hint || profRes.error);
      }
      return res.status(profRes.status || 400).json(profRes);
    }
    await clearTokenFailureIfHealthy(tokenCfg);
    return res.status(200).json(profRes);
  }

  // Si la query indica acción admin de token, validar auth antes de leer el body
  const tokenAdminActions = ["save_token", "exchange_token", "clear_saved_token", "update_profile_picture"];
  let earlyPostBody = null;
  let earlyAction = "";
  let preAdminAuth = null;
  if (req.method === "POST") {
    if (tokenAdminActions.includes(action)) {
      preAdminAuth = await requireAdminOrBridgeAuth(req, res, true);
      if (!preAdminAuth) return;
      earlyPostBody = await readParsedBody(req);
      earlyAction = action;
    } else {
      earlyPostBody = await readParsedBody(req);
      earlyAction = String((earlyPostBody && earlyPostBody.action) || "").trim().toLowerCase();
    }
  }

  if (req.method === "POST" && tokenAdminActions.includes(earlyAction)) {
    const adminAuth = preAdminAuth || (await requireAdminOrBridgeAuth(req, res, true));
    if (!adminAuth) return;
    const actorLabel = `${adminAuth.user.name} (${adminAuth.user.role})`;
    const nowIso = new Date().toISOString();

    if (earlyAction === "update_profile_picture") {
      const bodyAppId = String(earlyPostBody.appId || "").replace(/\D/g, "");
      const targetAppId = bodyAppId || tokenCfg.appId;
      const profRes = await updateWhatsAppBusinessProfilePicture({
        token,
        phoneNumberId,
        appId: targetAppId,
        imageDataUrl: earlyPostBody.imageDataUrl || earlyPostBody.dataUrl || "",
        mimeType: earlyPostBody.mimeType || "image/jpeg",
        filename: earlyPostBody.filename || "whatsapp_profile.jpg"
      });
      if (!profRes.ok) {
        if (Number(profRes.code) === 190) {
          await recordTokenFailureIf190(tokenCfg, 190, profRes.hint || profRes.error);
        }
        return res.status(profRes.status || 400).json(profRes);
      }
      await clearTokenFailureIfHealthy(tokenCfg);
      return res.status(200).json(profRes);
    }

    if (earlyAction === "clear_saved_token") {
      const clearAll = Boolean(earlyPostBody.clearAll);
      const nextSaved = clearAll
        ? { envTokenFingerprint: tokenCfg.envTokenFp, updatedAt: nowIso, updatedBy: actorLabel }
        : Object.assign({}, tokenCfg.rawSaved, {
            accessToken: "",
            envTokenFingerprint: tokenCfg.envTokenFp,
            phoneNumberId: earlyPostBody.clearPhoneId ? "" : (tokenCfg.rawSaved.phoneNumberId || ""),
            tokenType: "unknown",
            isPermanent: null,
            expiresAtMs: 0,
            dataAccessExpiresAtMs: 0,
            scopes: [],
            lastAutoRenewAttemptAtMs: 0,
            lastError: "",
            lastErrorCode: null,
            updatedAt: nowIso,
            updatedBy: actorLabel
          });
      const persistence = await writeRawTokenConfig(nextSaved);
      const refreshed = await loadTokenConfig();
      return res.status(200).json({
        ok: true,
        persistence,
        message: clearAll ? "Configuración de Redis borrada; usando variables de Vercel." : "Token override borrado; usando WHATSAPP_ACCESS_TOKEN de Vercel.",
        tokenStatus: publicTokenStatus(refreshed)
      });
    }

    if (earlyAction === "exchange_token") {
      const bodyAppId = String(earlyPostBody.appId || "").replace(/\D/g, "");
      const bodyAppSecret = String(earlyPostBody.appSecret || "").trim();
      const workCfg = Object.assign({}, tokenCfg, {
        appId: bodyAppId || tokenCfg.appId,
        appSecret: bodyAppSecret || tokenCfg.appSecret
      });
      if (bodyAppId || bodyAppSecret) {
        const preSaved = Object.assign({}, tokenCfg.rawSaved, {
          ...(bodyAppId ? { appId: bodyAppId } : {}),
          ...(bodyAppSecret ? { appSecret: bodyAppSecret } : {}),
          updatedAt: nowIso,
          updatedBy: actorLabel
        });
        await writeRawTokenConfig(preSaved);
        workCfg.rawSaved = preSaved;
      }
      if (!workCfg.accessToken) {
        return res.status(400).json({ ok: false, error: "No hay ningún token activo para extender. Pega primero un token válido." });
      }
      if (!workCfg.appId || !workCfg.appSecret) {
        return res.status(400).json({ ok: false, error: "Ingresa META_APP_ID y META_APP_SECRET (o defínelos en Vercel) para poder extender a ~60 días." });
      }
      const resEx = await maybeAutoRenewActiveToken(workCfg, true);
      const refreshed = await loadTokenConfig();
      if (!resEx.ok) {
        return res.status(400).json({
          ok: false,
          code: resEx.code || null,
          error: resEx.hint || resEx.error || "No se pudo extender el token en Meta.",
          tokenStatus: publicTokenStatus(refreshed)
        });
      }
      return res.status(200).json({
        ok: true,
        exchanged: Boolean(resEx.exchanged),
        skipped: Boolean(resEx.skipped),
        message: resEx.exchanged
          ? `¡Token extendido y guardado en Redis!${resEx.expiresAtMs ? ` Expira: ${new Date(resEx.expiresAtMs).toISOString().slice(0, 10)}.` : ""}`
          : (resEx.reason || "Token verificado."),
        tokenStatus: publicTokenStatus(refreshed)
      });
    }

    // save_token
    const rawTok = sanitizeMetaToken(earlyPostBody.accessToken || "");
    const rawPhoneId = String(earlyPostBody.phoneNumberId || "").replace(/\D/g, "");
    const rawWabaId = String(earlyPostBody.wabaId || "").replace(/\D/g, "");
    const rawAppId = String(earlyPostBody.appId || "").replace(/\D/g, "");
    const rawAppSecret = String(earlyPostBody.appSecret || "").trim();
    const autoExchange = earlyPostBody.autoExchange !== undefined ? Boolean(earlyPostBody.autoExchange) : (tokenCfg.autoExchange !== false);
    const validateFirst = earlyPostBody.validateFirst !== false;

    if (rawTok) {
      if (/^\d+$/.test(rawTok)) {
        return res.status(400).json({
          ok: false,
          error: "Pegaste solo números (eso parece un Phone Number ID o WABA ID), no un Access Token de Meta (empieza por EAA...)."
        });
      }
      if (rawTok.length < 20) {
        return res.status(400).json({
          ok: false,
          error: "El token parece demasiado corto o incompleto. Copia el token completo desde Meta (empieza por EAA...)."
        });
      }
    }
    if (rawPhoneId && (rawPhoneId.length < 6 || rawPhoneId.length > 25)) {
      return res.status(400).json({ ok: false, error: "Phone Number ID inválido (debe ser solo dígitos)." });
    }

    let candidateToken = rawTok || tokenCfg.accessToken;
    const candidatePhoneId = earlyPostBody.clearPhoneId ? cleanEnv("WHATSAPP_PHONE_NUMBER_ID").replace(/\D/g, "") : (rawPhoneId || tokenCfg.phoneNumberId);
    const candidateAppId = rawAppId || tokenCfg.appId;
    const candidateAppSecret = earlyPostBody.clearAppSecret ? "" : (rawAppSecret || tokenCfg.appSecret);

    if (!candidateToken) {
      return res.status(400).json({ ok: false, error: "Pega tu nuevo WHATSAPP_ACCESS_TOKEN (empieza por EAA...)." });
    }

    let metaCheck = null;
    if (validateFirst && candidatePhoneId) {
      metaCheck = await checkMetaCredentials(candidateToken, candidatePhoneId);
      if (!metaCheck.ok) {
        const pidCtx = ` (Phone Number ID usado: …${candidatePhoneId.slice(-4)} · origen: ${earlyPostBody.clearPhoneId ? "Vercel" : (rawPhoneId ? "formulario" : tokenCfg.phoneSource)})`;
        const baseErr = metaCheck.hint || metaCheck.error || "Meta rechazó el nuevo token.";
        return res.status(400).json({
          ok: false,
          code: metaCheck.code || null,
          error: baseErr + pidCtx,
          hint: (metaCheck.hint || "") + pidCtx,
          metaCheck,
          preservedPrevious: true
        });
      }
    }

    let exchanged = false;
    let exchangeWarning = "";
    let tokenType = rawTok ? "unknown" : tokenCfg.tokenType;
    let isPermanent = rawTok ? null : tokenCfg.isPermanent;
    let expiresAtMs = rawTok ? 0 : tokenCfg.expiresAtMs;
    let dataAccessExpiresAtMs = rawTok ? 0 : tokenCfg.dataAccessExpiresAtMs;
    let scopes = rawTok ? [] : tokenCfg.scopes;

    if (candidateAppId && candidateAppSecret) {
      const insp = await inspectMetaToken(candidateToken, candidateAppId, candidateAppSecret);
      if (insp.ok) {
        tokenType = insp.tokenType;
        isPermanent = insp.isPermanent;
        expiresAtMs = insp.expiresAtMs;
        dataAccessExpiresAtMs = insp.dataAccessExpiresAtMs;
        scopes = insp.scopes;
        if (autoExchange && insp.isValid && !insp.isPermanent && insp.tokenType !== "SYSTEM_USER" && (expiresAtMs === 0 || (expiresAtMs - Date.now()) < 50 * 24 * 3600 * 1000)) {
          const ex = await exchangeMetaLongLivedToken(candidateToken, candidateAppId, candidateAppSecret);
          if (ex.ok) {
            const exChk = candidatePhoneId ? await checkMetaCredentials(ex.accessToken, candidatePhoneId) : { ok: true };
            if (exChk.ok) {
              candidateToken = ex.accessToken;
              expiresAtMs = ex.expiresAtMs;
              isPermanent = ex.isPermanent;
              tokenType = ex.tokenType || tokenType;
              if (ex.scopes && ex.scopes.length) scopes = ex.scopes;
              metaCheck = exChk.id ? exChk : metaCheck;
              exchanged = true;
            } else {
              exchangeWarning = `Se extendió pero falló la validación final: ${exChk.hint || exChk.error}. Se conservó el token original válido.`;
            }
          } else {
            exchangeWarning = ex.hint || ex.error || "Meta no permitió extender este token; se guardó tal cual.";
          }
        }
      } else if (autoExchange) {
        exchangeWarning = `Token guardado y válido en WhatsApp, pero debug_token falló (${insp.error || "revisa META_APP_ID / META_APP_SECRET"}). Si ya usas un Token Permanente de Usuario del Sistema, puedes ignorar este aviso.`;
      }
    }

    const nextSaved = Object.assign({}, tokenCfg.rawSaved, {
      accessToken: rawTok ? candidateToken : (exchanged ? candidateToken : (tokenCfg.rawSaved.accessToken || "")),
      envTokenFingerprint: tokenCfg.envTokenFp,
      phoneNumberId: earlyPostBody.clearPhoneId ? "" : (rawPhoneId ? rawPhoneId : (tokenCfg.rawSaved.phoneNumberId || "")),
      wabaId: rawWabaId ? rawWabaId : (tokenCfg.rawSaved.wabaId || ""),
      appId: rawAppId ? rawAppId : (tokenCfg.rawSaved.appId || ""),
      appSecret: earlyPostBody.clearAppSecret ? "" : (rawAppSecret ? rawAppSecret : (tokenCfg.rawSaved.appSecret || "")),
      autoExchange,
      tokenType,
      isPermanent,
      expiresAtMs,
      dataAccessExpiresAtMs,
      scopes,
      lastRotatedAt: (rawTok || exchanged) ? nowIso : (tokenCfg.lastRotatedAt || ""),
      lastCheckAt: nowIso,
      lastError: "",
      lastErrorCode: null,
      updatedAt: nowIso,
      updatedBy: actorLabel
    });
    const persistence = await writeRawTokenConfig(nextSaved);
    const refreshed = await loadTokenConfig();
    return res.status(200).json({
      ok: true,
      persistence,
      exchanged,
      exchangeWarning,
      message: exchanged
        ? `Token validado, extendido a larga duración y guardado en ${persistence}.`
        : (rawTok ? `Nuevo token validado y guardado en ${persistence} (sin redeploy de Vercel).` : `Configuración de token guardada en ${persistence}.`),
      tokenStatus: publicTokenStatus(refreshed),
      metaCheck
    });
  }

  if (!isAuthorized(req)) {
    return res.status(401).json({ ok: false, error: "No autorizado (revisa BRIDGE_API_KEY / Bearer Token)" });
  }

  if (req.method === "GET") {
    if (action === "media") {
      try {
        return await proxyMediaDownload(req, res, tokenCfg);
      } catch (err) {
        return res.status(500).json({ ok: false, error: err.message || "Error al descargar media" });
      }
    }

    if (action === "webhook-log") {
      const { arr: logs, persistence } = await readRecords(
        REDIS_KEYS.WEBHOOK_LOG_LIST,
        null,
        memStore.webhookLogs,
        MAX_WEBHOOK_LOGS
      );
      return res.status(200).json({
        ok: true,
        persistence,
        serverPhoneNumberIdSuffix: phoneNumberId ? phoneNumberId.slice(-4) : "",
        summary: summarizeWebhookLogs(logs, phoneNumberId),
        events: logs.slice().reverse(),
        serverTime: Date.now()
      });
    }

    if (action === "meta-webhook-status") {
      const targetWaba = String((req.query && req.query.wabaId) || envWabaId || "").trim();
      const [metaCheck, wabaCheck] = await Promise.all([
        checkMetaCredentials(token, phoneNumberId),
        targetWaba ? checkWabaWebhookSubscription(token, targetWaba, phoneNumberId) : Promise.resolve(null)
      ]);
      if (metaCheck && metaCheck.ok) await clearTokenFailureIfHealthy(tokenCfg);
      else if (metaCheck && Number(metaCheck.code) === 190) await recordTokenFailureIf190(tokenCfg, 190, metaCheck.hint || metaCheck.error);
      return res.status(200).json({
        ok: true,
        graphVersion: GRAPH_VERSION,
        phoneNumberIdSuffix: phoneNumberId ? phoneNumberId.slice(-4) : "",
        metaCheck,
        wabaCheck
      });
    }

    const since = Number((req.query && req.query.since) || 0);
    const [{ arr: incoming, persistence }, { arr: statuses }, { arr: webhookLogs }] = await Promise.all([
      readRecords(REDIS_KEYS.INCOMING_LIST, REDIS_KEYS.LEGACY_INCOMING, memStore.incoming, MAX_MESSAGES),
      readRecords(REDIS_KEYS.STATUSES_LIST, REDIS_KEYS.LEGACY_STATUSES, memStore.statuses, MAX_STATUSES),
      readRecords(REDIS_KEYS.WEBHOOK_LOG_LIST, null, memStore.webhookLogs, MAX_WEBHOOK_LOGS)
    ]);

    const messages = since > 0 ? incoming.filter((m) => Number(m.receivedAt || 0) > since) : incoming;
    const filteredStatuses = since > 0 ? statuses.filter((s) => Number(s.receivedAt || 0) > since) : statuses;

    return res.status(200).json({
      ok: true,
      messages,
      statuses: filteredStatuses,
      persistence,
      redisQuotaExceeded: Boolean(hasRedis() && persistence === "memory" && memStore.redisQuotaExceeded),
      redisError: hasRedis() && persistence === "memory" ? String(memStore.lastRedisError || "") : "",
      webhookStats: summarizeWebhookLogs(webhookLogs, phoneNumberId),
      serverTime: Date.now()
    });
  }

  if (req.method === "POST") {
    const body = earlyPostBody || (await readParsedBody(req));

    if (body && body.action === "clear_webhook_log") {
      const persistence = await clearWebhookLogs();
      return res.status(200).json({ ok: true, cleared: true, persistence });
    }

    if (body && body.action === "subscribe_waba") {
      const targetWaba = String(body.wabaId || envWabaId || "").trim();
      const subRes = await subscribeAppToWaba(token, targetWaba, phoneNumberId);
      return res.status(subRes.status || (subRes.ok ? 200 : 400)).json(subRes);
    }

    if (body && body.action === "delete_message") {
      const msgId = String(body.wamid || body.messageId || body.externalId || "").trim();
      return res.status(501).json({
        ok: false,
        deleted: false,
        unsupported: true,
        messageId: msgId,
        code: "META_CLOUD_API_UNSUPPORTED",
        error: "La WhatsApp Cloud API oficial de Meta no permite eliminar ni anular mensajes ya entregados.",
        hint: "El mensaje ya se borró en PulseFlow y quedó bloqueado para no reaparecer. Para revocarlo en el teléfono del cliente se requiere un puente WhatsApp Web (Baileys / Evolution API)."
      });
    }

    if (body && body.action === "mark_read") {
      if (!token || !phoneNumberId) {
        return res.status(500).json({ ok: false, error: "Faltan variables de Meta en Vercel" });
      }
      const mr = await markWhatsAppMessageRead({ token, phoneNumberId, messageId: body.messageId });
      return res.status(mr.status || 200).json(mr);
    }

    if (body && body.__action === "record_incoming") {
      const result = await recordIncomingWhatsAppPayload(body.payload);
      return res.status(200).json({ ok: true, ...result });
    }

    if (body && Array.isArray(body.entry)) {
      const result = await recordIncomingWhatsAppPayload(body);
      await recordWebhookLogEvent({
        method: "POST",
        path: String(req.url || "/api/wa-bridge").split("?")[0],
        object: String(body.object || ""),
        entryIds: result.entryIds,
        fields: result.fields,
        metadataPhoneIds: result.metadataPhoneIds,
        displayPhones: result.displayPhones,
        msgCount: result.msgCount,
        echoCount: result.echoCount,
        statusCount: result.statusCount,
        added: result.added,
        echoesAdded: result.echoesAdded,
        statusesAdded: result.statusesAdded,
        fromSamples: result.fromSamples,
        typeSamples: result.typeSamples,
        persistence: result.persistence,
        status: 200,
        source: "direct_bridge"
      });
      return res.status(200).json({ ok: true, ...result, mode: "meta_webhook" });
    }

    const cleanTo = String(body.to || body.phone || body.waPhone || "").replace(/\D/g, "");

    const isExplicitIncoming =
      body &&
      body.action !== "send" &&
      body.type !== "template" &&
      (body.incoming === true ||
        body.direction === "inbound" ||
        body.direction === "incoming" ||
        body.event === "incoming_message" ||
        (body.from && !cleanTo && !body.audioDataUrl && !body.dataUrl && !body.imageDataUrl && !body.documentDataUrl));

    if (isExplicitIncoming) {
      const result = await recordDirectIncomingObject(body);
      await recordWebhookLogEvent({
        method: "POST",
        path: String(req.url || "/api/wa-bridge").split("?")[0],
        object: "direct_test",
        msgCount: 1,
        added: result.added,
        fromSamples: body.from ? [String(body.from).replace(/\D/g, "")] : [],
        typeSamples: [String(body.type || "text")],
        persistence: result.persistence,
        status: 200,
        source: "manual_test"
      });
      return res.status(200).json({ ok: true, ...result, mode: "direct_incoming" });
    }

    if (!token || !phoneNumberId) {
      return res.status(500).json({
        ok: false,
        error: "Configura WHATSAPP_ACCESS_TOKEN y WHATSAPP_PHONE_NUMBER_ID en las variables de entorno de Vercel"
      });
    }

    try {
      const { type, audioDataUrl, mimeType, templateName, languageCode, components } = body;
      const msgType = String(type || "").trim().toLowerCase();
      const rawText =
        body.text && typeof body.text === "object"
          ? body.text.body
          : (body.text !== undefined ? body.text : (body.message || body.body || ""));
      const cleanText = String(rawText || "").trim();

      if (!cleanTo) {
        return res.status(400).json({
          ok: false,
          error: "Falta el número destino (to / phone) con código de país"
        });
      }

      if (msgType === "audio" || audioDataUrl) {
        if (!audioDataUrl) {
          return res.status(400).json({ ok: false, error: "Falta el audio (audioDataUrl)" });
        }
        const audioResult = await sendWhatsAppAudioNote({
          token,
          phoneNumberId,
          cleanTo,
          audioDataUrl,
          mimeType,
          filename: body.filename
        });
        if (!audioResult.ok) {
          await recordTokenFailureIf190(tokenCfg, audioResult.code, audioResult.hint || audioResult.error);
          return res.status(audioResult.status || 500).json({
            ok: false,
            error: audioResult.error,
            code: audioResult.code || null,
            hint: audioResult.hint || "",
            details: audioResult.details
          });
        }
        await clearTokenFailureIfHealthy(tokenCfg);
        return res.status(200).json({
          ok: true,
          sentType: audioResult.sentType,
          methodUsed: audioResult.methodUsed,
          mediaId: audioResult.mediaId,
          wamid: audioResult.wamid,
          data: audioResult.data
        });
      }

      const nestedMediaObj =
        (msgType === "image" && body.image && typeof body.image === "object" ? body.image : null) ||
        ((msgType === "document" || msgType === "file") && body.document && typeof body.document === "object" ? body.document : null) ||
        null;
      const isMediaRequest =
        msgType === "image" ||
        msgType === "document" ||
        msgType === "file" ||
        Boolean(body.imageDataUrl) ||
        Boolean(body.documentDataUrl) ||
        Boolean(nestedMediaObj);

      if (isMediaRequest) {
        const mediaKind = (msgType === "image" || Boolean(body.imageDataUrl)) ? "image" : "document";
        const mediaDataUrl = body.dataUrl || body.imageDataUrl || body.documentDataUrl || "";
        const mediaUrl = body.mediaUrl || (nestedMediaObj && nestedMediaObj.link) || "";
        const mediaCaption =
          body.caption !== undefined
            ? body.caption
            : (nestedMediaObj && nestedMediaObj.caption !== undefined ? nestedMediaObj.caption : cleanText);
        const mediaFilename = body.filename || (nestedMediaObj && nestedMediaObj.filename) || "";

        const mediaResult = await sendWhatsAppMedia({
          token,
          phoneNumberId,
          cleanTo,
          kind: mediaKind,
          dataUrl: mediaDataUrl,
          mediaUrl,
          mimeType,
          filename: mediaFilename,
          caption: mediaCaption
        });
        if (!mediaResult.ok) {
          await recordTokenFailureIf190(tokenCfg, mediaResult.code, mediaResult.hint || mediaResult.error);
          return res.status(mediaResult.status || 500).json({
            ok: false,
            error: mediaResult.error,
            code: mediaResult.code || null,
            hint: mediaResult.hint || "",
            details: mediaResult.details
          });
        }
        await clearTokenFailureIfHealthy(tokenCfg);
        return res.status(200).json({
          ok: true,
          sentType: mediaResult.sentType,
          methodUsed: mediaResult.methodUsed,
          mediaId: mediaResult.mediaId,
          wamid: mediaResult.wamid,
          data: mediaResult.data
        });
      }

      if (msgType === "template" || templateName || (body.template && body.template.name)) {
        const tplResult = await sendWhatsAppTemplate({
          token,
          phoneNumberId,
          cleanTo,
          templateName: templateName || (body.template && body.template.name) || "hello_world",
          languageCode: languageCode || (body.template && body.template.language && body.template.language.code) || "en_US",
          components: components || (body.template && body.template.components) || undefined
        });
        if (!tplResult.ok) {
          await recordTokenFailureIf190(tokenCfg, tplResult.code, tplResult.hint || tplResult.error);
          return res.status(tplResult.status || 500).json({
            ok: false,
            error: tplResult.error,
            code: tplResult.code || null,
            hint: tplResult.hint || "",
            details: tplResult.details
          });
        }
        await clearTokenFailureIfHealthy(tokenCfg);
        return res.status(200).json({
          ok: true,
          sentType: tplResult.sentType,
          wamid: tplResult.wamid,
          data: tplResult.data
        });
      }

      if (!cleanText) {
        return res.status(400).json({
          ok: false,
          error: "Falta el texto del mensaje (text / message)"
        });
      }

      const resp = await fetch(
        `https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(phoneNumberId)}/messages`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: cleanTo,
            type: "text",
            text: {
              preview_url: false,
              body: cleanText
            }
          })
        }
      );

      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        const explained = explainMetaCode(
          data.error && data.error.code,
          (data.error && data.error.message) || "Error al enviar por WhatsApp"
        );
        await recordTokenFailureIf190(tokenCfg, explained.code, explained.hint || explained.message);
        return res.status(resp.status).json({
          ok: false,
          error: explained.message,
          code: explained.code,
          hint: explained.hint,
          details: data
        });
      }

      await clearTokenFailureIfHealthy(tokenCfg);
      return res.status(200).json({
        ok: true,
        sentType: "text",
        wamid: (data && Array.isArray(data.messages) && data.messages[0] && data.messages[0].id) || "",
        data
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message || "Error de red" });
    }
  }

  return res.status(405).json({ ok: false, error: "Method Not Allowed" });
}
