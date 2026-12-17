const store =
  globalThis.__pulsedeskWaBridgeStore ||
  (globalThis.__pulsedeskWaBridgeStore = {
    incoming: [],
    seenIds: new Set()
  });

function parseRequestBody(rawBody) {
  if (!rawBody) return {};
  if (typeof rawBody === "string") {
    try {
      return JSON.parse(rawBody);
    } catch (_) {
      return {};
    }
  }
  return typeof rawBody === "object" ? rawBody : {};
}

function resolveAudioExtension(mimeType) {
  const m = String(mimeType || "").toLowerCase();
  if (m.includes("mp4") || m.includes("m4a")) return { ext: "m4a", type: "audio/mp4" };
  if (m.includes("mpeg") || m.includes("mp3")) return { ext: "mp3", type: "audio/mpeg" };
  if (m.includes("aac")) return { ext: "aac", type: "audio/aac" };
  if (m.includes("amr")) return { ext: "amr", type: "audio/amr" };
  if (m.includes("ogg") || m.includes("opus")) return { ext: "ogg", type: "audio/ogg" };
  return { ext: "ogg", type: "audio/ogg" };
}

function extractIncomingMessageText(msg) {
  if (!msg || typeof msg !== "object") return "[Mensaje vacío]";
  if (msg.text && msg.text.body) return String(msg.text.body);
  if (msg.button && msg.button.text) return String(msg.button.text);
  if (msg.interactive) {
    if (msg.interactive.button_reply && msg.interactive.button_reply.title) {
      return String(msg.interactive.button_reply.title);
    }
    if (msg.interactive.list_reply && msg.interactive.list_reply.title) {
      return String(msg.interactive.list_reply.title);
    }
  }
  if (msg.image) return msg.image.caption ? `[Imagen] ${msg.image.caption}` : "[Imagen recibida]";
  if (msg.audio) return msg.audio.voice ? "[Nota de voz recibida]" : "[Audio recibido]";
  if (msg.video) return msg.video.caption ? `[Video] ${msg.video.caption}` : "[Video recibido]";
  if (msg.document) return msg.document.caption ? `[Documento] ${msg.document.caption}` : `[Documento: ${msg.document.filename || "archivo"}]`;
  if (msg.location) return `[Ubicación: ${msg.location.latitude}, ${msg.location.longitude}]`;
  if (msg.reaction && msg.reaction.emoji) return `[Reacción: ${msg.reaction.emoji}]`;
  return `[Mensaje tipo ${msg.type || "desconocido"}]`;
}

function pushIncomingRecord({ id, from, senderName, text, timestamp }) {
  const safeId = String(id || `${from || "wa"}_${Date.now()}_${Math.random()}`);
  if (store.seenIds.has(safeId)) return false;
  store.seenIds.add(safeId);

  const cleanFrom = String(from || "").replace(/\D/g, "");
  const cleanName = String(senderName || cleanFrom || "WhatsApp").trim();
  const cleanText = String(text || "").trim();
  if (!cleanText) return false;

  const parsedTs = Number(timestamp);
  const receivedAt =
    Number.isFinite(parsedTs) && parsedTs > 0
      ? (parsedTs < 2e10 ? parsedTs * 1000 : parsedTs)
      : Date.now();

  store.incoming.push({
    id: safeId,
    from: cleanFrom,
    senderName: cleanName,
    text: cleanText,
    receivedAt
  });

  if (store.incoming.length > 200) {
    store.incoming = store.incoming.slice(-200);
  }
  return true;
}

export function recordIncomingWhatsAppPayload(body) {
  const parsedBody = parseRequestBody(body);
  const entries = Array.isArray(parsedBody && parsedBody.entry) ? parsedBody.entry : [];
  let added = 0;

  entries.forEach((entry) => {
    const changes = Array.isArray(entry.changes) ? entry.changes : [];
    changes.forEach((change) => {
      const val = change && change.value ? change.value : {};
      const contacts = Array.isArray(val.contacts) ? val.contacts : [];
      const messages = Array.isArray(val.messages) ? val.messages : [];

      messages.forEach((msg) => {
        const id = String(msg.id || `${msg.from || "wa"}_${Date.now()}_${Math.random()}`);
        const from = String(msg.from || "").replace(/\D/g, "");
        const contact = contacts.find((c) => String(c.wa_id || "") === from);
        const senderName =
          (contact && contact.profile && contact.profile.name) || from || "WhatsApp";
        const text = extractIncomingMessageText(msg);

        if (pushIncomingRecord({ id, from, senderName, text, timestamp: msg.timestamp })) {
          added += 1;
        }
      });
    });
  });

  return added;
}

function recordDirectIncomingObject(body) {
  if (!body || typeof body !== "object") return 0;

  const list = Array.isArray(body.incomingMessages)
    ? body.incomingMessages
    : Array.isArray(body.incoming)
      ? body.incoming
      : [body];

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
    const senderName = item.senderName || item.contactName || item.name || "";

    if (rawFrom && rawText) {
      const ok = pushIncomingRecord({
        id: item.id || item.wamid,
        from: rawFrom,
        senderName,
        text: rawText,
        timestamp: item.timestamp || item.receivedAt
      });
      if (ok) added += 1;
    }
  });

  return added;
}

async function sendWhatsAppAudioNote({ token, phoneNumberId, cleanTo, audioDataUrl, mimeType }) {
  const rawStr = String(audioDataUrl || "").trim();
  const match = rawStr.match(/^data:([^;]+);base64,(.+)$/);
  const rawMime = (match && match[1]) || String(mimeType || "audio/ogg").split(";")[0].trim();
  const base64Data = (match ? match[2] : rawStr).replace(/\s+/g, "");

  if (!base64Data) {
    return {
      ok: false,
      status: 400,
      error: "El contenido de audio base64 está vacío"
    };
  }

  const audioBuffer = Buffer.from(base64Data, "base64");
  if (!audioBuffer || audioBuffer.length === 0) {
    return {
      ok: false,
      status: 400,
      error: "No se pudo decodificar el archivo de audio"
    };
  }

  const { ext, type: normalizedMime } = resolveAudioExtension(rawMime);
  const fileName = `nota_de_voz.${ext}`;

  const formData = new FormData();
  formData.append("messaging_product", "whatsapp");

  if (typeof File !== "undefined") {
    const fileObj = new File([audioBuffer], fileName, { type: normalizedMime });
    formData.append("file", fileObj, fileName);
  } else {
    const blobObj = new Blob([audioBuffer], { type: normalizedMime });
    formData.append("file", blobObj, fileName);
  }

  const uploadResp = await fetch(
    `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneNumberId)}/media`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`
      },
      body: formData
    }
  );

  const uploadData = await uploadResp.json().catch(() => ({}));
  if (!uploadResp.ok || !uploadData.id) {
    return {
      ok: false,
      status: uploadResp.status || 400,
      error:
        (uploadData.error && uploadData.error.message) ||
        `Error al subir el audio a WhatsApp Media (${rawMime || normalizedMime})`,
      details: uploadData
    };
  }

  const sendResp = await fetch(
    `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneNumberId)}/messages`,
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
        audio: {
          id: uploadData.id
        }
      })
    }
  );

  const sendData = await sendResp.json().catch(() => ({}));
  if (!sendResp.ok) {
    return {
      ok: false,
      status: sendResp.status || 400,
      error:
        (sendData.error && sendData.error.message) ||
        "Error al enviar el audio por WhatsApp",
      details: sendData
    };
  }

  return { ok: true, status: 200, data: sendData };
}

export default async function handler(req, res) {
  if (req.method === "GET") {
    const since = Number((req.query && req.query.since) || 0);
    const messages = store.incoming.filter((m) => Number(m.receivedAt || 0) > since);
    return res.status(200).json({ ok: true, messages });
  }

  if (req.method === "POST") {
    const body = parseRequestBody(req.body);

    if (body && body.__action === "record_incoming") {
      const added = recordIncomingWhatsAppPayload(body.payload);
      return res.status(200).json({ ok: true, added });
    }

    // Recepción directa de payload de Webhook de Meta ({ object, entry: [...] })
    if (body && Array.isArray(body.entry)) {
      const added = recordIncomingWhatsAppPayload(body);
      return res.status(200).json({ ok: true, added, mode: "meta_webhook" });
    }

    // Recepción directa de mensaje entrante simplificado ({ incoming: true, from, text }) o ({ from, text } sin `to`)
    const isExplicitIncoming =
      body &&
      (body.incoming === true ||
        body.direction === "inbound" ||
        body.direction === "incoming" ||
        body.event === "incoming_message" ||
        (body.from && !body.to && !body.audioDataUrl));

    if (isExplicitIncoming) {
      const added = recordDirectIncomingObject(body);
      return res.status(200).json({ ok: true, added, mode: "direct_incoming" });
    }

    const token = process.env.WHATSAPP_ACCESS_TOKEN;
    const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;

    if (!token || !phoneNumberId) {
      return res.status(500).json({
        ok: false,
        error: "Configura WHATSAPP_ACCESS_TOKEN y WHATSAPP_PHONE_NUMBER_ID en Vercel"
      });
    }

    try {
      const { to, text, type, audioDataUrl, mimeType } = body;
      const cleanTo = String(to || "").replace(/\D/g, "");

      if (type === "audio" || audioDataUrl) {
        if (!cleanTo || !audioDataUrl) {
          return res.status(400).json({
            ok: false,
            error: "Falta el número destino (to) o el audio (audioDataUrl)"
          });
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

      const cleanText = String(text || "").trim();

      if (!cleanTo || !cleanText) {
        return res.status(400).json({
          ok: false,
          error: "Falta el número destino (to) o el texto (text)"
        });
      }

      const resp = await fetch(
        `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneNumberId)}/messages`,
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
        return res.status(resp.status).json({
          ok: false,
          error: (data.error && data.error.message) || "Error al enviar por WhatsApp",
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
