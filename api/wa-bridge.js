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
      const { to, text } = req.body || {};
      const cleanTo = String(to || "").replace(/\D/g, "");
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
