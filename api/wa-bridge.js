// api/wa-bridge.js
// Backend unificado y atómico para Meta WhatsApp Cloud API en Vercel (ESM).
// Requiere en package.json: "type": "module"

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
const SEEN_TTL_SEC = 60 * 60 * 24 * 7; // 7 días de deduplicación atómica en Redis

const REDIS_URL = cleanEnv("UPSTASH_REDIS_REST_URL", cleanEnv("KV_REST_API_URL")).replace(/\/+$/, "");
const REDIS_TOKEN = cleanEnv("UPSTASH_REDIS_REST_TOKEN", cleanEnv("KV_REST_API_TOKEN"));

const REDIS_KEYS = {
  INCOMING_LIST: "pulsedesk:wa:incoming:list:v2",
  STATUSES_LIST: "pulsedesk:wa:statuses:list:v2",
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
    seenIds: []
  });

if (memStore.seenIds instanceof Set) {
  memStore.seenIds = Array.from(memStore.seenIds).slice(-1000);
}
if (!Array.isArray(memStore.incoming)) memStore.incoming = [];
if (!Array.isArray(memStore.statuses)) memStore.statuses = [];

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
    const [rawList, rawLegacy] = await Promise.all([
      redisCommand(["LRANGE", listKey, String(-maxLen), "-1"]),
      redisCommand(["GET", legacyKey]).catch(() => null)
    ]);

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

    merged.sort((a, b) => Number(a.receivedAt || 0) - Number(b.receivedAt || 0));
    return { arr: merged.slice(-maxLen), persistence: "redis" };
  } catch (err) {
    console.warn(`[wa-bridge] Fallback LRANGE a memoria (${listKey}):`, err.message);
    return { arr: memFallback.slice(-maxLen), persistence: "memory" };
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

export async function readParsedBody(req) {
  const raw = req && req.body;
  if (raw !== undefined && raw !== null) {
    if (typeof Buffer !== "undefined" && Buffer.isBuffer(raw)) {
      try {
        return JSON.parse(raw.toString("utf8"));
      } catch (_) {
        return {};
      }
    }
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (!trimmed) return {};
      try {
        return JSON.parse(trimmed);
      } catch (_) {
        return {};
      }
    }
    if (typeof raw === "object") return raw;
  }

  // Fallback si Vercel no parseó el stream (p.ej. Content-Type atípico)
  if (req && typeof req.on === "function" && !req.readableEnded) {
    try {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) return {};
      return JSON.parse(text);
    } catch (_) {
      return {};
    }
  }
  return {};
}

function parseMaybeObject(rawBody) {
  if (!rawBody) return {};
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(rawBody)) {
    try { return JSON.parse(rawBody.toString("utf8")); } catch (_) { return {}; }
  }
  if (typeof rawBody === "string") {
    try { return JSON.parse(rawBody); } catch (_) { return {}; }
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

function resolveAudioFormat(mimeType, buffer) {
  const m = String(mimeType || "").toLowerCase();
  // Detectar bytes reales EBML (WebM) para evitar errores confusos en Meta
  const isWebmBytes = buffer && buffer.length >= 4 && buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3;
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
    131005: "Acceso denegado: tu WHATSAPP_ACCESS_TOKEN no tiene permisos (whatsapp_business_messaging) sobre este WHATSAPP_PHONE_NUMBER_ID, o pegaste el WABA ID en vez del Phone Number ID.",
    131026: "Meta no pudo entregar el mensaje al número destino (verifica que tenga WhatsApp activo).",
    131030: "En modo prueba de Meta, el número destino debe estar agregado a la lista de destinatarios permitidos ('Para').",
    131047: "Ventana de 24h cerrada: el cliente no te ha escrito recientemente. Envía una plantilla aprobada (ej. hello_world).",
    132000: "Los parámetros de la plantilla no coinciden con la plantilla aprobada en Meta.",
    132001: "No existe esa plantilla en ese idioma (prueba hello_world con en_US).",
    100: "Parámetro inválido en Meta Graph API (revisa WHATSAPP_PHONE_NUMBER_ID y número destino con código de país)."
  };
  const num = Number(code);
  return {
    code: Number.isFinite(num) && num > 0 ? num : null,
    hint: hints[num] || "",
    message: fallbackMsg || "Error al comunicarse con Meta Graph API"
  };
}

function extractIncomingDetails(msg) {
  if (!msg || typeof msg !== "object") {
    return { text: "[Mensaje vacío]", type: "unknown", mediaId: "", mimeType: "", filename: "" };
  }
  const type = String(msg.type || "text").toLowerCase();

  if (msg.text && msg.text.body) {
    return { text: String(msg.text.body), type: "text", mediaId: "", mimeType: "", filename: "" };
  }
  if (msg.button && msg.button.text) {
    return { text: String(msg.button.text), type: "button", mediaId: "", mimeType: "", filename: "" };
  }
  if (msg.interactive) {
    if (msg.interactive.button_reply && msg.interactive.button_reply.title) {
      return { text: String(msg.interactive.button_reply.title), type: "interactive", mediaId: "", mimeType: "", filename: "" };
    }
    if (msg.interactive.list_reply && msg.interactive.list_reply.title) {
      return { text: String(msg.interactive.list_reply.title), type: "interactive", mediaId: "", mimeType: "", filename: "" };
    }
  }
  if (msg.image) {
    return {
      text: msg.image.caption ? `[Imagen] ${msg.image.caption}` : "[Imagen recibida]",
      type: "image",
      mediaId: String(msg.image.id || ""),
      mimeType: String(msg.image.mime_type || "image/jpeg"),
      filename: ""
    };
  }
  if (msg.audio) {
    return {
      text: msg.audio.voice ? "[Nota de voz recibida]" : "[Audio recibido]",
      type: "audio",
      mediaId: String(msg.audio.id || ""),
      mimeType: String(msg.audio.mime_type || "audio/ogg"),
      filename: ""
    };
  }
  if (msg.video) {
    return {
      text: msg.video.caption ? `[Video] ${msg.video.caption}` : "[Video recibido]",
      type: "video",
      mediaId: String(msg.video.id || ""),
      mimeType: String(msg.video.mime_type || "video/mp4"),
      filename: ""
    };
  }
  if (msg.document) {
    const fn = String(msg.document.filename || "archivo");
    return {
      text: msg.document.caption ? `[Documento] ${msg.document.caption}` : `[Documento: ${fn}]`,
      type: "document",
      mediaId: String(msg.document.id || ""),
      mimeType: String(msg.document.mime_type || "application/octet-stream"),
      filename: fn
    };
  }
  if (msg.sticker) {
    return {
      text: "[Sticker recibido]",
      type: "sticker",
      mediaId: String(msg.sticker.id || ""),
      mimeType: String(msg.sticker.mime_type || "image/webp"),
      filename: ""
    };
  }
  if (msg.location) {
    const namePart = msg.location.name ? ` (${msg.location.name})` : "";
    return {
      text: `[Ubicación${namePart}: ${msg.location.latitude}, ${msg.location.longitude}]`,
      type: "location",
      mediaId: "",
      mimeType: "",
      filename: ""
    };
  }
  if (msg.reaction && msg.reaction.emoji) {
    return { text: `[Reacción: ${msg.reaction.emoji}]`, type: "reaction", mediaId: "", mimeType: "", filename: "" };
  }
  if (msg.contacts && Array.isArray(msg.contacts) && msg.contacts[0]) {
    const cName = (msg.contacts[0].name && msg.contacts[0].name.formatted_name) || "Contacto";
    return { text: `[Contacto compartido: ${cName}]`, type: "contacts", mediaId: "", mimeType: "", filename: "" };
  }
  if (msg.system && msg.system.body) {
    return { text: `[Sistema] ${msg.system.body}`, type: "system", mediaId: "", mimeType: "", filename: "" };
  }
  return { text: `[Mensaje tipo ${type || "desconocido"}]`, type, mediaId: "", mimeType: "", filename: "" };
}

export async function recordIncomingWhatsAppPayload(body) {
  const parsedBody = parseMaybeObject(body);
  const entries = Array.isArray(parsedBody && parsedBody.entry) ? parsedBody.entry : [];
  if (entries.length === 0) {
    return { added: 0, statusesAdded: 0, persistence: hasRedis() ? "redis" : "memory" };
  }

  let added = 0;
  let statusesAdded = 0;
  let persistence = hasRedis() ? "redis" : "memory";

  for (const entry of entries) {
    const changes = Array.isArray(entry && entry.changes) ? entry.changes : [];
    for (const change of changes) {
      const val = change && change.value ? change.value : {};
      const contacts = Array.isArray(val.contacts) ? val.contacts : [];
      const messages = Array.isArray(val.messages) ? val.messages : [];
      const msgStatuses = Array.isArray(val.statuses) ? val.statuses : [];

      for (const msg of messages) {
        const safeId = String(
          msg.id || `${msg.from || "wa"}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        );
        const cleanFrom = String(msg.from || "").replace(/\D/g, "");
        const contact = contacts.find(
          (c) => String((c && c.wa_id) || "").replace(/\D/g, "") === cleanFrom
        );
        const senderName = String(
          (contact && contact.profile && contact.profile.name) || cleanFrom || "WhatsApp"
        ).trim();
        const details = extractIncomingDetails(msg);
        const cleanText = String(details.text || "").trim();
        if (!cleanText) continue;

        const claim = await claimSeenId(safeId);
        if (!claim.isNew) continue;

        const record = {
          id: safeId,
          from: cleanFrom,
          senderName,
          text: cleanText,
          type: details.type,
          mediaId: details.mediaId,
          mimeType: details.mimeType,
          filename: details.filename,
          sentAt: normalizeTs(msg.timestamp),
          receivedAt: Date.now()
        };
        persistence = await pushRecordAtomic(REDIS_KEYS.INCOMING_LIST, record, MAX_MESSAGES, "incoming");
        added += 1;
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
        persistence = await pushRecordAtomic(REDIS_KEYS.STATUSES_LIST, statusRecord, MAX_STATUSES, "statuses");
        statusesAdded += 1;
      }
    }
  }

  return { added, statusesAdded, persistence };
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
      from: cleanFrom,
      senderName: senderName || cleanFrom || "WhatsApp",
      text: cleanText,
      type: String(item.type || "text"),
      mediaId: String(item.mediaId || ""),
      mimeType: String(item.mimeType || ""),
      filename: String(item.filename || ""),
      sentAt: normalizeTs(item.timestamp || item.receivedAt),
      receivedAt: Date.now()
    };
    persistence = await pushRecordAtomic(REDIS_KEYS.INCOMING_LIST, record, MAX_MESSAGES, "incoming");
    added += 1;
  }

  return { added, persistence };
}

async function sendWhatsAppAudioNote({ token, phoneNumberId, cleanTo, audioDataUrl, mimeType }) {
  const rawStr = String(audioDataUrl || "").trim();
  const match = rawStr.match(/^data:([^;]+);base64,(.+)$/);
  const rawMime = (match && match[1]) || String(mimeType || "audio/ogg").split(";")[0].trim();
  const base64Data = (match ? match[2] : rawStr).replace(/\s+/g, "");

  if (!base64Data) {
    return { ok: false, status: 400, error: "El contenido de audio base64 está vacío" };
  }

  const audioBuffer = Buffer.from(base64Data, "base64");
  if (!audioBuffer || audioBuffer.length === 0) {
    return { ok: false, status: 400, error: "No se pudo decodificar el archivo de audio" };
  }

  const fmt = resolveAudioFormat(rawMime, audioBuffer);
  if (!fmt.supported) {
    return {
      ok: false,
      status: 400,
      error: "Meta WhatsApp no acepta audio WebM nativo. Graba desde Firefox/Safari (OGG/MP4) o sube un archivo .ogg, .m4a, .mp3 o .aac."
    };
  }

  const fileName = `nota_de_voz.${fmt.ext}`;
  const formData = new FormData();
  formData.append("messaging_product", "whatsapp");
  if (typeof File !== "undefined") {
    formData.append("file", new File([audioBuffer], fileName, { type: fmt.type }), fileName);
  } else {
    formData.append("file", new Blob([audioBuffer], { type: fmt.type }), fileName);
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

  return { ok: true, status: 200, data: sendData };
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

  return { ok: true, status: 200, data: sendData };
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
      const errCode = data.error && data.error.code;
      const errMsg = (data.error && data.error.message) || `HTTP ${resp.status}`;
      const explained = explainMetaCode(errCode, errMsg);
      return {
        ok: false,
        httpStatus: resp.status,
        code: explained.code,
        error: explained.message,
        hint: explained.hint
      };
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

  // Diagnóstico (no expone secretos)
  if (req.method === "GET" && action === "health") {
    const [{ arr: incoming, persistence }, { arr: statuses }] = await Promise.all([
      readRecords(REDIS_KEYS.INCOMING_LIST, REDIS_KEYS.LEGACY_INCOMING, memStore.incoming, MAX_MESSAGES),
      readRecords(REDIS_KEYS.STATUSES_LIST, REDIS_KEYS.LEGACY_STATUSES, memStore.statuses, MAX_STATUSES)
    ]);

    const result = {
      ok: true,
      service: "wa-bridge",
      graphVersion: GRAPH_VERSION,
      persistence,
      configured: {
        hasToken: Boolean(token),
        tokenLength: token.length,
        tokenStartsWithEAA: token.startsWith("EAA"),
        hasPhoneNumberId: Boolean(phoneNumberId),
        phoneNumberIdSuffix: phoneNumberId ? phoneNumberId.slice(-4) : "",
        hasVerifyToken: Boolean(cleanEnv("META_VERIFY_TOKEN")),
        hasBridgeApiKey: Boolean(cleanEnv("BRIDGE_API_KEY")),
        hasRedis: hasRedis()
      },
      incomingCount: incoming.length,
      statusCount: statuses.length,
      serverTime: Date.now()
    };

    const wantsMetaCheck = String((req.query && req.query.checkMeta) || "") === "1";
    if (wantsMetaCheck) {
      result.metaCheck = await checkMetaCredentials(token, phoneNumberId);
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

    const since = Number((req.query && req.query.since) || 0);
    const [{ arr: incoming, persistence }, { arr: statuses }] = await Promise.all([
      readRecords(REDIS_KEYS.INCOMING_LIST, REDIS_KEYS.LEGACY_INCOMING, memStore.incoming, MAX_MESSAGES),
      readRecords(REDIS_KEYS.STATUSES_LIST, REDIS_KEYS.LEGACY_STATUSES, memStore.statuses, MAX_STATUSES)
    ]);

    const messages = since > 0 ? incoming.filter((m) => Number(m.receivedAt || 0) > since) : incoming;
    const filteredStatuses = since > 0 ? statuses.filter((s) => Number(s.receivedAt || 0) > since) : statuses;

    return res.status(200).json({
      ok: true,
      messages,
      statuses: filteredStatuses,
      persistence,
      serverTime: Date.now()
    });
  }

  if (req.method === "POST") {
    const body = await readParsedBody(req);

    if (body && body.__action === "record_incoming") {
      const result = await recordIncomingWhatsAppPayload(body.payload);
      return res.status(200).json({ ok: true, ...result });
    }

    // Recepción directa de payload de Webhook de Meta ({ object, entry: [...] })
    if (body && Array.isArray(body.entry)) {
      const result = await recordIncomingWhatsAppPayload(body);
      return res.status(200).json({ ok: true, ...result, mode: "meta_webhook" });
    }

    const cleanTo = String(body.to || body.phone || body.waPhone || "").replace(/\D/g, "");

    // Recepción directa / prueba interna de mensaje entrante
    const isExplicitIncoming =
      body &&
      body.action !== "send" &&
      body.type !== "template" &&
      (body.incoming === true ||
        body.direction === "inbound" ||
        body.direction === "incoming" ||
        body.event === "incoming_message" ||
        (body.from && !cleanTo && !body.audioDataUrl));

    if (isExplicitIncoming) {
      const result = await recordDirectIncomingObject(body);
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
      // Fix: soportar tanto text: "hola" como text: { body: "hola" } (formato Cloud API directo)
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

      if (type === "audio" || audioDataUrl) {
        if (!audioDataUrl) {
          return res.status(400).json({ ok: false, error: "Falta el audio (audioDataUrl)" });
        }
        const audioResult = await sendWhatsAppAudioNote({
          token,
          phoneNumberId,
          cleanTo,
          audioDataUrl,
          mimeType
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
        return res.status(200).json({ ok: true, data: audioResult.data });
      }

      if (type === "template" || templateName || (body.template && body.template.name)) {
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
        return res.status(200).json({ ok: true, data: tplResult.data });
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

      return res.status(200).json({ ok: true, data });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message || "Error de red" });
    }
  }

  return res.status(405).json({ ok: false, error: "Method Not Allowed" });
}
