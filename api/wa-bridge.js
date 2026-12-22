// api/wa-bridge.js
// Backend unificado y atómico para Meta WhatsApp Cloud API en Vercel (ESM).
// Requiere en package.json: "type": "module"
// Actualizado: envío nativo de imágenes (image), documentos (document/file), audios (audio), plantillas y texto.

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
    seenIds: []
  });

if (memStore.seenIds instanceof Set) {
  memStore.seenIds = Array.from(memStore.seenIds).slice(-1000);
}
if (!Array.isArray(memStore.incoming)) memStore.incoming = [];
if (!Array.isArray(memStore.statuses)) memStore.statuses = [];
if (!Array.isArray(memStore.webhookLogs)) memStore.webhookLogs = [];

function hasRedis() {
  return Boolean(REDIS_URL && REDIS_TOKEN && /^https?:\/\//i.test(REDIS_URL));
}

async function redisCommand(commandArgs) {
  const resp = await fetch(REDIS_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(commandArgs)
  });
  if (!resp.ok) {
    const errTxt = await resp.text().catch(() => "");
    throw new Error(`Redis HTTP ${resp.status}${errTxt ? `: ${errTxt.slice(0, 120)}` : ""}`);
  }
  const data = await resp.json().catch(() => ({}));
  if (data && data.error) throw new Error(String(data.error));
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
  if (!hasRedis()) return "memory";
  try {
    await redisCommand(["RPUSH", listKey, JSON.stringify(record)]);
    await redisCommand(["LTRIM", listKey, String(-maxLen), "-1"]);
    return "redis";
  } catch (err) {
    console.warn(`[wa-bridge] Fallback RPUSH a memoria (${listKey}):`, err.message);
    return "memory";
  }
}

async function readRecords(listKey, legacyKey, memFallback, maxLen) {
  if (!hasRedis()) {
    return { arr: memFallback.slice(-maxLen), persistence: "memory" };
  }
  try {
    const tasks = [redisCommand(["LRANGE", listKey, String(-maxLen), "-1"])];
    if (legacyKey) {
      tasks.push(redisCommand(["GET", legacyKey]).catch(() => null));
    }
    const [rawList, rawLegacy] = await Promise.all(tasks);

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
    return { arr: merged.slice(-maxLen), persistence: "redis" };
  } catch (err) {
    console.warn(`[wa-bridge] Fallback LRANGE a memoria (${listKey}):`, err.message);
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
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, Cache-Control, Pragma");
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

async function subscribeAppToWaba(token, wabaId) {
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
  const verify = await checkWabaWebhookSubscription(token, cleanWaba, cleanEnv("WHATSAPP_PHONE_NUMBER_ID"));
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

async function proxyMediaDownload(req, res) {
  const token = cleanEnv("WHATSAPP_ACCESS_TOKEN");
  const mediaId = String((req.query && req.query.id) || "").trim();
  if (!token) {
    return res.status(500).json({ ok: false, error: "Falta WHATSAPP_ACCESS_TOKEN en Vercel" });
  }
  if (!/^[a-zA-Z0-9_-]{5,120}$/.test(mediaId)) {
    return res.status(400).json({ ok: false, error: "mediaId inválido" });
  }

  const metaResp = await fetch(`https://graph.facebook.com/${GRAPH_VERSION}/${encodeURIComponent(mediaId)}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const metaData = await metaResp.json().catch(() => ({}));
  if (!metaResp.ok || !metaData.url) {
    return res.status(metaResp.status || 404).json({
      ok: false,
      error: (metaData.error && metaData.error.message) || "No se pudo obtener la URL del archivo en Meta"
    });
  }

  const binResp = await fetch(metaData.url, {
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!binResp.ok) {
    return res.status(binResp.status).json({ ok: false, error: "Error descargando archivo desde Meta" });
  }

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
  const token = cleanEnv("WHATSAPP_ACCESS_TOKEN");
  const phoneNumberId = cleanEnv("WHATSAPP_PHONE_NUMBER_ID");
  const envWabaId = cleanEnv("WHATSAPP_WABA_ID");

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
      persistence,
      configured: {
        hasToken: Boolean(token),
        tokenLength: token.length,
        tokenStartsWithEAA: token.startsWith("EAA"),
        hasPhoneNumberId: Boolean(phoneNumberId),
        phoneNumberIdSuffix: phoneNumberId ? phoneNumberId.slice(-4) : "",
        hasWabaId: Boolean(envWabaId),
        wabaIdSuffix: envWabaId ? envWabaId.slice(-4) : "",
        hasVerifyToken: Boolean(cleanEnv("META_VERIFY_TOKEN")),
        hasAppSecret: Boolean(cleanEnv("META_APP_SECRET")),
        hasBridgeApiKey: Boolean(cleanEnv("BRIDGE_API_KEY")),
        hasRedis: hasRedis()
      },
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
      if (wabaCheck) result.wabaCheck = wabaCheck;
    }

    return res.status(200).json(result);
  }

  if (!isAuthorized(req)) {
    return res.status(401).json({ ok: false, error: "No autorizado (revisa BRIDGE_API_KEY / Bearer Token)" });
  }

  if (req.method === "GET") {
    if (action === "media") {
      try {
        return await proxyMediaDownload(req, res);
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
      webhookStats: summarizeWebhookLogs(webhookLogs, phoneNumberId),
      serverTime: Date.now()
    });
  }

  if (req.method === "POST") {
    const body = await readParsedBody(req);

    if (body && body.action === "clear_webhook_log") {
      const persistence = await clearWebhookLogs();
      return res.status(200).json({ ok: true, cleared: true, persistence });
    }

    if (body && body.action === "subscribe_waba") {
      const targetWaba = String(body.wabaId || envWabaId || "").trim();
      const subRes = await subscribeAppToWaba(token, targetWaba);
      return res.status(subRes.status || (subRes.ok ? 200 : 400)).json(subRes);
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
          return res.status(audioResult.status || 500).json({
            ok: false,
            error: audioResult.error,
            code: audioResult.code || null,
            hint: audioResult.hint || "",
            details: audioResult.details
          });
        }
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
          return res.status(mediaResult.status || 500).json({
            ok: false,
            error: mediaResult.error,
            code: mediaResult.code || null,
            hint: mediaResult.hint || "",
            details: mediaResult.details
          });
        }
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
          return res.status(tplResult.status || 500).json({
            ok: false,
            error: tplResult.error,
            code: tplResult.code || null,
            hint: tplResult.hint || "",
            details: tplResult.details
          });
        }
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
        return res.status(resp.status).json({
          ok: false,
          error: explained.message,
          code: explained.code,
          hint: explained.hint,
          details: data
        });
      }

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
