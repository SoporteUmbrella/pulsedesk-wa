// api/webhook.js
// Callback URL para Meta WhatsApp Cloud API: https://pulsedesk-wa.vercel.app/api/webhook
// (También se incluye api/webhooks.js como alias para que singular y plural funcionen igual)

import { applyCors, readParsedBody, recordIncomingWhatsAppPayload } from "./wa-bridge.js";

function getVerifyToken() {
  const raw = process.env.META_VERIFY_TOKEN;
  if (!raw) return "pulsedesk_verify_token_2026";
  let s = String(raw).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s || "pulsedesk_verify_token_2026";
}

export default async function handler(req, res) {
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const VERIFY_TOKEN = getVerifyToken();

  // Verificación inicial exigida por Meta (hub.challenge en texto plano)
  if (req.method === "GET") {
    const mode = req.query && req.query["hub.mode"];
    const token = req.query && req.query["hub.verify_token"];
    const challenge = req.query && req.query["hub.challenge"];

    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      res.setHeader("Content-Type", "text/plain");
      return res.status(200).send(String(challenge || ""));
    }
    return res.status(403).send("Verification token mismatch");
  }

  // Recepción de mensajes y confirmaciones de estado desde Meta
  if (req.method === "POST") {
    try {
      const body = await readParsedBody(req);
      const entries = Array.isArray(body && body.entry) ? body.entry : [];
      const result = await recordIncomingWhatsAppPayload(body);

      console.log("[webhook] Evento Meta procesado:", JSON.stringify({
        object: (body && body.object) || "",
        entryCount: entries.length,
        added: result.added,
        statusesAdded: result.statusesAdded,
        persistence: result.persistence
      }));

      return res.status(200).json({
        ok: true,
        received: true,
        ...result
      });
    } catch (err) {
      console.error("[webhook] Error procesando evento:", err);
      // Meta requiere HTTP 200 para evitar reintentos infinitos
      return res.status(200).json({
        ok: false,
        received: true,
        error: err.message || "Error interno"
      });
    }
  }

  return res.status(405).send("Method Not Allowed");
}
