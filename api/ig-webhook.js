// api/ig-webhook.js
// Endpoint receptor de Webhooks de Instagram Direct (Meta Graph API) para PulseFlow Enterprise (Vercel ESM).
// Configura https://tu-app.vercel.app/api/ig-webhook en Meta Developers → Instagram → Webhooks.

import { handleInstagramWebhookGet, handleInstagramWebhookPost } from "./ig-bridge.js";
import { applyCors, setSecurityHeaders } from "./auth.js";

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method === "GET") return handleInstagramWebhookGet(req, res);
  if (req.method === "POST") return handleInstagramWebhookPost(req, res);
  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
