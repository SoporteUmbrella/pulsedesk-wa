// api/webhook.js
// Callback URL para Meta WhatsApp Cloud API: https://tu-proyecto.vercel.app/api/webhook
// (Si decides mantenerlo como api/webhooks.js en GitHub, usa /api/webhooks en Meta y en PulseFlow)

import { applyCors, recordIncomingWhatsAppPayload } from "./wa-bridge.js";

export default async function handler(req, res) {
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN || "pulsedesk_verify_token_2026";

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

  // Recepción de mensajes y estados (sent / delivered / read / failed) desde Meta
  if (req.method === "POST") {
    try {
      const result = await recordIncomingWhatsAppPayload(req.body || {});
      console.log("[webhook] Evento Meta procesado:", result);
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
