// api/webhook.js
// Callback URL para Meta WhatsApp Cloud API: https://pulsedesk-wa.vercel.app/api/webhook
// Registra cada GET y POST entrante en Redis para mostrarlo en vivo en el "Monitor de Webhook".

import crypto from "crypto";
import {
  applyCors,
  readParsedBody,
  recordIncomingWhatsAppPayload,
  recordWebhookLogEvent
} from "./wa-bridge.js";

function cleanEnv(name, fallback = "") {
  const raw = process.env[name];
  if (raw === undefined || raw === null) return fallback;
  let s = String(raw).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s || fallback;
}

function checkHubSignature(req, bodyObj) {
  const appSecret = cleanEnv("META_APP_SECRET");
  if (!appSecret) return "no_secret";
  const sigHeader = String((req.headers && (req.headers["x-hub-signature-256"] || req.headers["X-Hub-Signature-256"])) || "").trim();
  if (!sigHeader || !sigHeader.startsWith("sha256=")) return false;

  try {
    const rawStr = typeof req.rawBody === "string" || Buffer.isBuffer(req.rawBody)
      ? req.rawBody
      : (typeof req.body === "string" || Buffer.isBuffer(req.body) ? req.body : JSON.stringify(bodyObj || {}));
    const expected = "sha256=" + crypto.createHmac("sha256", appSecret).update(rawStr).digest("hex");
    const a = Buffer.from(sigHeader, "utf8");
    const b = Buffer.from(expected, "utf8");
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch (_) {
    return false;
  }
}

export default async function handler(req, res) {
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const VERIFY_TOKEN = cleanEnv("META_VERIFY_TOKEN", "pulsedesk_verify_token_2026");
  const reqPath = String(req.url || "/api/webhook").split("?")[0];

  if (req.method === "GET") {
    const mode = req.query && req.query["hub.mode"];
    const token = req.query && req.query["hub.verify_token"];
    const challenge = req.query && req.query["hub.challenge"];
    const tokenMatched = mode === "subscribe" && String(token || "").trim() === VERIFY_TOKEN;

    await recordWebhookLogEvent({
      method: "GET",
      path: reqPath,
      status: tokenMatched ? 200 : 403,
      mode: String(mode || ""),
      tokenMatched,
      object: "webhook_verify",
      error: tokenMatched ? "" : "Verify token mismatch o hub.mode inválido"
    }).catch(() => {});

    if (tokenMatched) {
      res.setHeader("Content-Type", "text/plain");
      return res.status(200).send(String(challenge || ""));
    }
    return res.status(403).send("Verification token mismatch");
  }

  if (req.method === "POST") {
    try {
      const body = await readParsedBody(req);
      const signatureCheck = checkHubSignature(req, body);
      const enforceSig = cleanEnv("ENFORCE_META_SIGNATURE") === "1";

      if (enforceSig && signatureCheck === false) {
        await recordWebhookLogEvent({
          method: "POST",
          path: reqPath,
          status: 403,
          object: String((body && body.object) || ""),
          signatureValid: false,
          error: "Firma x-hub-signature-256 inválida (rechazado por ENFORCE_META_SIGNATURE=1)"
        }).catch(() => {});
        return res.status(403).json({ ok: false, error: "Invalid signature" });
      }

      const result = await recordIncomingWhatsAppPayload(body);

      await recordWebhookLogEvent({
        method: "POST",
        path: reqPath,
        status: 200,
        object: String((body && body.object) || ""),
        entryIds: result.entryIds,
        fields: result.fields,
        metadataPhoneIds: result.metadataPhoneIds,
        displayPhones: result.displayPhones,
        msgCount: result.msgCount,
        echoCount: result.echoCount,
        statusCount: result.statusCount,
        added: result.added,
        echoesAdded: result.echoesAdded,
        statusesAdded: result.statusesAdded,
        fromSamples: result.fromSamples,
        typeSamples: result.typeSamples,
        signatureValid: signatureCheck,
        persistence: result.persistence
      }).catch(() => {});

      console.log("[webhook] Evento Meta procesado:", JSON.stringify({
        path: reqPath,
        object: (body && body.object) || "",
        fields: result.fields,
        phoneIds: result.metadataPhoneIds,
        added: result.added,
        echoesAdded: result.echoesAdded,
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
      await recordWebhookLogEvent({
        method: "POST",
        path: reqPath,
        status: 200,
        object: "error",
        error: String((err && err.message) || "Error interno")
      }).catch(() => {});
      return res.status(200).json({
        ok: false,
        received: true,
        error: err.message || "Error interno"
      });
    }
  }

  return res.status(405).send("Method Not Allowed");
}
