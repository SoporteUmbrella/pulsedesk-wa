export default async function handler(req, res) {
  const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN || "pulsedesk_verify_token_2026";

  // 1. Verificación inicial de Meta (GET)
  if (req.method === "GET") {
    const mode = req.query && req.query["hub.mode"];
    const token = req.query && req.query["hub.verify_token"];
    const challenge = req.query && req.query["hub.challenge"];

    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      return res.status(200).send(challenge);
    }
    return res.status(403).send("Verification token mismatch");
  }

  // 2. Recepción de eventos/mensajes desde Meta (POST)
  if (req.method === "POST") {
    try {
      const host = req.headers["x-forwarded-host"] || req.headers.host;
      const proto = req.headers["x-forwarded-proto"] || "https";

      if (host) {
        await fetch(`${proto}://${host}/api/wa-bridge`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            __action: "record_incoming",
            payload: req.body || {}
          })
        }).catch(() => {});
      }

      return res.status(200).json({ received: true });
    } catch (err) {
      return res.status(200).json({ received: true });
    }
  }

  return res.status(405).send("Method Not Allowed");
}
