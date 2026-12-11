import { recordIncomingWhatsAppPayload } from "./wa-bridge.js";

export default async function handler(req, res) {
  const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN || "pulsedesk_verify_token_2026";

  if (req.method === "GET") {
    const mode = req.query && req.query["hub.mode"];
    const token = req.query && req.query["hub.verify_token"];
    const challenge = req.query && req.query["hub.challenge"];

    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      return res.status(200).send(challenge);
    }
    return res.status(403).send("Verification token mismatch");
  }

  if (req.method === "POST") {
    try {
      const added = recordIncomingWhatsAppPayload(req.body || {});
      return res.status(200).json({ received: true, added });
    } catch (err) {
      return res.status(200).json({ received: true, error: err.message });
    }
  }

  return res.status(405).send("Method Not Allowed");
}
