// api/wa-bridge.js
// Backend unificado para Meta WhatsApp Cloud API en Vercel (ESM).
// Requiere en package.json: "type": "module"

const GRAPH_VERSION = process.env.WHATSAPP_GRAPH_VERSION || "v21.0";
const MAX_MESSAGES = 200;
const MAX_STATUSES = 200;
const MAX_SEEN_IDS = 1000;

// Persistencia opcional en Upstash Redis / Vercel KV (vía REST, sin dependencias extra)
const REDIS_URL = (
  process.env.UPSTASH_REDIS_REST_URL ||
  process.env.KV_REST_API_URL ||
  ""
).replace(/\/+$/, "");
const REDIS_TOKEN =
  process.env.UPSTASH_REDIS_REST_TOKEN ||
  process.env.KV_REST_API_TOKEN ||
  "";

const REDIS_KEYS = {
  INCOMING: "pulsedesk:wa:incoming:v1",
  STATUSES: "pulsedesk:wa:statuses:v1",
  SEEN: "pulsedesk:wa:seen:v1"
};

const memStore =
  globalThis.__pulsedeskWaBridgeStore ||
  (globalThis.__pulsedeskWaBridgeStore = {
    incoming: [],
    statuses: [],
    seenIds: []
  });

// Normalizar si había un Set heredado en memoria caliente
if (memStore.seenIds instanceof Set) {
  memStore.seenIds = Array.from(memStore.seenIds).slice(-MAX_SEEN_IDS);
}
if (!Array.isArray(memStore.incoming)) memStore.incoming = [];
if (!Array.isArray(memStore.statuses)) memStore.statuses = [];

function hasRedis() {
  return Boolean(REDIS_URL && REDIS_TOKEN);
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
    throw new Error(`Redis HTTP ${resp.status}`);
  }
  const data = await resp.json().catch(() => ({}));
  if (data && data.error) throw new Error(String(data.error));
  return data ? data.result : null;
}

async function loadJsonArray(redisKey, fallbackArr) {
  if (!hasRedis()) return { arr: fallbackArr.slice(), persistence: "memory" };
  try {
    const raw = await redisCommand(["GET", redisKey]);
    if (!raw) return { arr: [], persistence: "redis" };
    const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
    return { arr: Array.isArray(parsed) ? parsed : [], persistence: "redis" };
  } catch (err) {
    console.warn(`[wa-bridge] Fallback a memoria al leer ${redisKey}:`, err.message);
    return { arr: fallbackArr.slice(), persistence: "memory" };
  }
}

async function saveJsonArray(redisKey, arr, memProp) {
  memStore[memProp] = arr.slice();
  if (!hasRedis()) return "memory";
  try {
    await redisCommand(["SET", redisKey, JSON.stringify(arr)]);
    return "redis";
  } catch (err) {
    console.warn(`[wa-bridge] Fallback a memoria al guardar ${redisKey}:`, err.message);
    return "memory";
  }
}

export function applyCors(req, res) {
  const rawAllowed = String(process.env.ALLOWED_ORIGIN || "*").trim();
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
  const expected = String(process.env.BRIDGE_API_KEY || "").trim();
  if (!expected) return true; // Si no definiste BRIDGE_API_KEY, funciona abierto

  const authHeader = String((req.headers && req.headers.authorization) || "").trim();
  const bearer = authHeader.toLowerCase().startsWith("bearer ")
    ? authHeader.slice(7).trim()
    : "";
  const apiKeyHeader = String((req.headers && req.headers["x-api-key"]) || "").trim();

  return bearer === expected || apiKeyHeader === expected;
}

function parseRequestBody(rawBody) {
  if (!rawBody) return {};
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(rawBody)) {
    try {
      return JSON.parse(rawBody.toString("utf8"));
    } catch (_) {
      return {};
    }
  }
  if (typeof rawBody === "string") {
    try {
      return JSON.parse(rawBody);
    } catch (_) {
      return {};
    }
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

// Garantiza orden monótono según llegada al servidor (evita perder webhooks retrasados de Meta con ?since=)
function nextMonotonicReceivedAt(existingList) {
  const now = Date.now();
  const last = Array.isArray(existingList) && existingList.length > 0
    ? Number(existingList[existingList.length - 1].receivedAt || 0)
    : 0;
  return now > last ? now : last + 1;
}

function resolveAudioExtension(mimeType) {
  const m = String(mimeType || "").toLowerCase();
  if (m.includes("mp4") || m.includes("m4a")) return { ext: "m4a", type: "audio/mp4" };
  if (m.includes("mpeg") || m.includes("mp3")) return { ext: "mp3", type: "audio/mpeg" };
  if (m.includes("aac")) return { ext: "aac", type: "audio/aac" };
  if (m.includes("amr")) return { ext: "amr", type: "audio/amr" };
  if (m.includes("webm")) return { ext: "ogg", type: "audio/ogg" };
  if (m.includes("ogg") || m.includes("opus")) return { ext: "ogg", type: "audio/ogg" };
  return { ext: "ogg", type: "audio/ogg" };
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
  return { text: `[Mensaje tipo ${type || "desconocido"}]`, type, mediaId: "", mimeType: "", filename: "" };
}

export async function recordIncomingWhatsAppPayload(body) {
  const parsedBody = parseRequestBody(body);
  const entries = Array.isArray(parsedBody && parsedBody.entry) ? parsedBody.entry : [];
  if (entries.length === 0) {
    return { added: 0, statusesAdded: 0, persistence: hasRedis() ? "redis" : "memory" };
  }

  const [{ arr: incoming, persistence: p1 }, { arr: statuses }, { arr: seenArr }] =
    await Promise.all([
      loadJsonArray(REDIS_KEYS.INCOMING, memStore.incoming),
      loadJsonArray(REDIS_KEYS.STATUSES, memStore.statuses),
      loadJsonArray(REDIS_KEYS.SEEN, memStore.seenIds)
    ]);

  const seenSet = new Set(seenArr);
  let added = 0;
  let statusesAdded = 0;

  entries.forEach((entry) => {
    const changes = Array.isArray(entry.changes) ? entry.changes : [];
    changes.forEach((change) => {
      const val = change && change.value ? change.value : {};
      const contacts = Array.isArray(val.contacts) ? val.contacts : [];
      const messages = Array.isArray(val.messages) ? val.messages : [];
      const msgStatuses = Array.isArray(val.statuses) ? val.statuses : [];

      messages.forEach((msg) => {
        const safeId = String(msg.id || `${msg.from || "wa"}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
        if (seenSet.has(safeId)) return;

        const cleanFrom = String(msg.from || "").replace(/\D/g, "");
        const contact = contacts.find((c) => String(c.wa_id || "").replace(/\D/g, "") === cleanFrom);
        const senderName = String(
          (contact && contact.profile && contact.profile.name) || cleanFrom || "WhatsApp"
        ).trim();
        const details = extractIncomingDetails(msg);
        const cleanText = String(details.text || "").trim();
        if (!cleanText) return;

        seenSet.add(safeId);
        incoming.push({
          id: safeId,
          from: cleanFrom,
          senderName,
          text: cleanText,
          type: details.type,
          mediaId: details.mediaId,
          mimeType: details.mimeType,
          filename: details.filename,
          sentAt: normalizeTs(msg.timestamp),
          receivedAt: nextMonotonicReceivedAt(incoming)
        });
        added += 1;
      });

      msgStatuses.forEach((st) => {
        const wamid = String(st.id || "").trim();
        const statusName = String(st.status || "").trim().toLowerCase();
        if (!wamid || !statusName) return;

        const sentAt = normalizeTs(st.timestamp);
        const dedupKey = `st:${wamid}:${statusName}:${Math.floor(sentAt / 1000)}`;
        if (seenSet.has(dedupKey)) return;

        const firstErr = Array.isArray(st.errors) && st.errors[0] ? st.errors[0] : null;
        seenSet.add(dedupKey);
        statuses.push({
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
          receivedAt: nextMonotonicReceivedAt(statuses)
        });
        statusesAdded += 1;
      });
    });
  });

  let finalPersistence = p1;
  if (added > 0 || statusesAdded > 0) {
    const trimmedIncoming = incoming.slice(-MAX_MESSAGES);
    const trimmedStatuses = statuses.slice(-MAX_STATUSES);
    const trimmedSeen = Array.from(seenSet).slice(-MAX_SEEN_IDS);

    const saves = [];
    if (added > 0) saves.push(saveJsonArray(REDIS_KEYS.INCOMING, trimmedIncoming, "incoming"));
    if (statusesAdded > 0) saves.push(saveJsonArray(REDIS_KEYS.STATUSES, trimmedStatuses, "statuses"));
    saves.push(saveJsonArray(REDIS_KEYS.SEEN, trimmedSeen, "seenIds"));
    const results = await Promise.all(saves);
    finalPersistence = results.includes("redis") ? "redis" : "memory";
  }

  return { added, statusesAdded, persistence: finalPersistence };
}

async function recordDirectIncomingObject(body) {
  if (!body || typeof body !== "object") return { added: 0, persistence: hasRedis() ? "redis" : "memory" };

  const list = Array.isArray(body.incomingMessages)
    ? body.incomingMessages
    : Array.isArray(body.incoming)
      ? body.incoming
      : [body];

  const [{ arr: incoming, persistence: p1 }, { arr: seenArr }] = await Promise.all([
    loadJsonArray(REDIS_KEYS.INCOMING, memStore.incoming),
    loadJsonArray(REDIS_KEYS.SEEN, memStore.seenIds)
  ]);

  const seenSet = new Set(seenArr);
  let added = 0;

  list.forEach((item) => {
    if (!item || typeof item !== "object") return;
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
    if (!cleanFrom || !cleanText) return;

    const safeId = String(item.id || item.wamid || `${cleanFrom}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
    if (seenSet.has(safeId)) return;

    seenSet.add(safeId);
    incoming.push({
      id: safeId,
      from: cleanFrom,
      senderName: senderName || cleanFrom || "WhatsApp",
      text: cleanText,
      type: String(item.type || "text"),
      mediaId: String(item.mediaId || ""),
      mimeType: String(item.mimeType || ""),
      filename: String(item.filename || ""),
      sentAt: normalizeTs(item.timestamp || item.receivedAt),
      receivedAt: nextMonotonicReceivedAt(incoming)
    });
    added += 1;
  });

  let finalPersistence = p1;
  if (added > 0) {
    const [r1] = await Promise.all([
      saveJsonArray(REDIS_KEYS.INCOMING, incoming.slice(-MAX_MESSAGES), "incoming"),
      saveJsonArray(REDIS_KEYS.SEEN, Array.from(seenSet).slice(-MAX_SEEN_IDS), "seenIds")
    ]);
    finalPersistence = r1;
  }

  return { added, persistence: finalPersistence };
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

  const { ext, type: normalizedMime } = resolveAudioExtension(rawMime);
  const fileName = `nota_de_voz.${ext}`;

  const formData = new FormData();
  formData.append("messaging_product", "whatsapp");
  if (typeof File !== "undefined") {
    formData.append("file", new File([audioBuffer], fileName, { type: normalizedMime }), fileName);
  } else {
    formData.append("file", new Blob([audioBuffer], { type: normalizedMime }), fileName);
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
    return {
      ok: false,
      status: uploadResp.status || 400,
      error: (uploadData.error && uploadData.error.message) || `Error al subir audio a Meta (${rawMime || normalizedMime})`,
      details: uploadData
    };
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
    return {
      ok: false,
      status: sendResp.status || 400,
      error: (sendData.error && sendData.error.message) || "Error al enviar el audio por WhatsApp",
      details: sendData
    };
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
    return {
      ok: false,
      status: sendResp.status || 400,
      error: (sendData.error && sendData.error.message) || "Error al enviar plantilla por WhatsApp",
      details: sendData
    };
  }

  return { ok: true, status: 200, data: sendData };
}

async function proxyMediaDownload(req, res) {
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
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

  // Diagnóstico (no expone tokens)
  if (req.method === "GET" && action === "health") {
    const [{ arr: incoming, persistence }, { arr: statuses }] = await Promise.all([
      loadJsonArray(REDIS_KEYS.INCOMING, memStore.incoming),
      loadJsonArray(REDIS_KEYS.STATUSES, memStore.statuses)
    ]);
    return res.status(200).json({
      ok: true,
      service: "wa-bridge",
      graphVersion: GRAPH_VERSION,
      persistence,
      configured: {
        hasToken: Boolean(process.env.WHATSAPP_ACCESS_TOKEN),
        hasPhoneNumberId: Boolean(process.env.WHATSAPP_PHONE_NUMBER_ID),
        hasVerifyToken: Boolean(process.env.META_VERIFY_TOKEN),
        hasBridgeApiKey: Boolean(process.env.BRIDGE_API_KEY),
        hasRedis: hasRedis()
      },
      incomingCount: incoming.length,
      statusCount: statuses.length,
      serverTime: Date.now()
    });
  }

  // Requerir BRIDGE_API_KEY si está configurada en Vercel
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
      loadJsonArray(REDIS_KEYS.INCOMING, memStore.incoming),
      loadJsonArray(REDIS_KEYS.STATUSES, memStore.statuses)
    ]);

    const messages = incoming.filter((m) => Number(m.receivedAt || 0) > since);
    const filteredStatuses = statuses.filter((s) => Number(s.receivedAt || 0) > since);

    return res.status(200).json({
      ok: true,
      messages,
      statuses: filteredStatuses,
      persistence,
      serverTime: Date.now()
    });
  }

  if (req.method === "POST") {
    const body = parseRequestBody(req.body);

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

    // Recepción directa de mensaje entrante simplificado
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

    const token = process.env.WHATSAPP_ACCESS_TOKEN;
    const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;

    if (!token || !phoneNumberId) {
      return res.status(500).json({
        ok: false,
        error: "Configura WHATSAPP_ACCESS_TOKEN y WHATSAPP_PHONE_NUMBER_ID en las variables de entorno de Vercel"
      });
    }

    try {
      const { type, audioDataUrl, mimeType, templateName, languageCode, components } = body;
      const cleanText = String(body.text || body.message || body.body || "").trim();

      if (!cleanTo) {
        return res.status(400).json({
          ok: false,
          error: "Falta el número destino (to / phone) con código de país"
        });
      }

      // 1) Nota de voz / Audio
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
            details: audioResult.details
          });
        }
        return res.status(200).json({ ok: true, data: audioResult.data });
      }

      // 2) Plantilla aprobada de Meta (para nuevos chats o fuera de la ventana de 24h)
      if (type === "template" || templateName) {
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
            details: tplResult.details
          });
        }
        return res.status(200).json({ ok: true, data: tplResult.data });
      }

      // 3) Texto libre (ventana de 24h desde último mensaje del cliente)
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
        const errCode = data.error && data.error.code;
        return res.status(resp.status).json({
          ok: false,
          error: (data.error && data.error.message) || "Error al enviar por WhatsApp",
          code: errCode || null,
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
