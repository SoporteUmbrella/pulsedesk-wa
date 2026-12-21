// api/tg-webhook.js
// Endpoint receptor de Webhooks de Telegram Bot API para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Configura esta URL (https://tu-app.vercel.app/api/tg-webhook) desde Conectar Telegram → Webhook & @BotFather.

import { handleTelegramWebhookPost } from "./tg-bridge.js";
import { applyCors, setSecurityHeaders } from "./auth.js";

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }
  if (req.method === "GET") {
    return res.status(200).json({
      ok: true,
      endpoint: "/api/tg-webhook",
      status: "Listo para recibir POST de Telegram Bot API."
    });
  }
  if (req.method === "POST") {
    return handleTelegramWebhookPost(req, res);
  }
  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
