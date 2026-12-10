import { recordIncomingWhatsAppPayload } from "./wa-bridge.js";

export default function handler(req, res) {
  const VERIFY_TOKEN = process.env.META_VERIFY_TOKEN || "pulsedesk_verify_token_2026";

  // 1. Verificación inicial de Meta (GET)
  if (req.method === "GET") {
    const mode = req.query["hub.mode"];
    const token = req.query["hub.verify_token"];
    const challenge = req.query["hub.challenge"];

    if (mode === "subscribe" && token === VERIFY_TOKEN) {
      return res.status(200).send(challenge);
    }
    return res.status(403).send("Verification token mismatch");
  }

  // 2. Recepción de eventos/mensajes desde Meta (POST)
  if (req.method === "POST") {
    recordIncomingWhatsAppPayload(req.body);
    return res.status(200).json({ received: true });
  }

  return res.status(405).send("Method Not Allowed");
}
```[cite: 9, 10]

### Siguientes pasos para probar en tu WhatsApp

* **Guarda y despliega:** sube este cambio a `api/webhook.js` en GitHub, espera a que Vercel termine el despliegue en **Ready** (y haz **Redeploy** si agregaste o cambiaste `WHATSAPP_ACCESS_TOKEN` o `WHATSAPP_PHONE_NUMBER_ID`).
* **Prueba recibir:** envía un mensaje desde tu número de prueba autorizado hacia el número de WhatsApp de Meta y revisa que aparezca en tu aplicación o en `[https://pulsedesk-wa.vercel.app/api/wa-bridge](https://pulsedesk-wa.vercel.app/api/wa-bridge)`.
* **Prueba enviar:** ejecuta `window.sendWhatsAppTestMessage("TUNUMEROCONCODIGODEPAIS", "Hola prueba")` (o dispara el envío desde tu app) y comprueba que llegue a tu teléfono[cite: 10, 12, 13].

¿Quieres que revisemos también cómo quedó la línea `<script src="/wa-bridge.js" defer></script>` en tu `index.html` o ya vas a probar el envío y recepción?
