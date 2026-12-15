const store =
  globalThis.__pulsedeskWaBridgeStore ||
  (globalThis.__pulsedeskWaBridgeStore = {
    incoming: [],
    seenIds: new Set()
  });

export function recordIncomingWhatsAppPayload(body) {
  const entries = Array.isArray(body && body.entry) ? body.entry : [];
  let added = 0;

  entries.forEach((entry) => {
    const changes = Array.isArray(entry.changes) ? entry.changes : [];
    changes.forEach((change) => {
      const val = change && change.value ? change.value : {};
      const contacts = Array.isArray(val.contacts) ? val.contacts : [];
      const messages = Array.isArray(val.messages) ? val.messages : [];

      messages.forEach((msg) => {
        const id = String(msg.id || `${msg.from || "wa"}_${Date.now()}_${Math.random()}`);
        if (store.seenIds.has(id)) return;
        store.seenIds.add(id);

        const from = String(msg.from || "").replace(/\D/g, "");
        const contact = contacts.find((c) => String(c.wa_id || "") === from);
        const senderName =
          (contact && contact.profile && contact.profile.name) || from || "WhatsApp";

        const text =
          (msg.text && msg.text.body) ||
          (msg.button && msg.button.text) ||
          (msg.interactive &&
            ((msg.interactive.button_reply && msg.interactive.button_reply.title) ||
              (msg.interactive.list_reply && msg.interactive.list_reply.title))) ||
          `[Mensaje tipo ${msg.type || "desconocido"}]`;

        store.incoming.push({
          id,
          from,
          senderName,
          text,
          receivedAt: Date.now()
        });
        added += 1;
      });
    });
  });

  if (store.incoming.length > 200) {
    store.incoming = store.incoming.slice(-200);
  }

  return added;
}

async function sendWhatsAppAudioNote({ token, phoneNumberId, cleanTo, audioDataUrl, mimeType }) {
  const rawStr = String(audioDataUrl || "").trim();
  const match = rawStr.match(/^data:([^;]+);base64,(.+)$/);
  const resolvedMime = (match && match[1]) || String(mimeType || "audio/ogg").split(";")[0].trim() || "audio/ogg";
  const base64Data = match ? match[2] : rawStr;

  const audioBuffer = Buffer.from(base64Data, "base64");
  const ext = resolvedMime.includes("mp4")
    ? "m4a"
    : resolvedMime.includes("mpeg") || resolvedMime.includes("mp3")
      ? "mp3"
      : resolvedMime.includes("aac")
        ? "aac"
        : "ogg";

  const formData = new FormData();
  formData.append("messaging_product", "whatsapp");
  formData.append(
    "file",
    new Blob([audioBuffer], { type: resolvedMime }),
    `nota_de_voz.${ext}`
  );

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
      status: uploadResp.status,
      error:
        (uploadData.error && uploadData.error.message) ||
        "Error al subir el audio a WhatsApp Media",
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
      status: sendResp.status,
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
    if (req.body && req.body.__action === "record_incoming") {
      const added = recordIncomingWhatsAppPayload(req.body.payload);
      return res.status(200).json({ ok: true, added });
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
      const { to, text, type, audioDataUrl, mimeType } = req.body || {};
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
