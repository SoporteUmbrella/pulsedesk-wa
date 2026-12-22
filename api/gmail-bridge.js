// api/gmail-bridge.js
// Puente seguro y persistente de Gmail API v1 para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Sin dependencias externas: construye MIME RFC 2822 multipart/mixed con adjuntos, enlace Drive y hash SHA-256.
//
// Variables de entorno opcionales (recomendadas para producción):
//   - GMAIL_CLIENT_ID / GOOGLE_CLIENT_ID
//   - GMAIL_CLIENT_SECRET / GOOGLE_CLIENT_SECRET
//   - GMAIL_REFRESH_TOKEN / GOOGLE_REFRESH_TOKEN
//   - GMAIL_SENDER_EMAIL     (correo Gmail / Google Workspace emisor)
//   - GMAIL_ARCHIVE_EMAIL    (correo de respaldo/verificación donde se guardan copias de archivos)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN
//   - AUTH_SESSION_SECRET    (misma que usa api/auth.js)

import crypto from "node:crypto";
import {
  ADMIN_ROLES,
  applyCors,
  authenticateRequest,
  cleanEnv,
  hasRedis,
  isOriginTrustedForMutation,
  isServerConfigured,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  CONFIG: "pulsedesk:gmail:config:v1",
  DRIVE_CONFIG_FALLBACK: "pulsedesk:drive:config:v1",
  MESSAGES: "pulsedesk:gmail:messages:v1",
  META: "pulsedesk:gmail:meta:v1"
};

const MAX_REGISTRY = 200;
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_ATTACH_BYTES = 3.5 * 1024 * 1024;

const mem =
  globalThis.__pfGmailMemStore ||
  (globalThis.__pfGmailMemStore = {
    config: null,
    messages: [],
    meta: { totalSent: 0, totalVerified: 0, lastSentAt: "", lastError: "" },
    cachedToken: null,
    cachedTokenKey: "",
    cachedTokenExpMs: 0
  });

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fallback; }
}

async function readLargeJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (_) { return {}; }
  }
  if (req && typeof req.on === "function" && !req.readableEnded) {
    try {
      const chunks = [];
      let total = 0;
      for await (const chunk of req) {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) return { __tooLarge: true };
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      return raw ? JSON.parse(raw) : {};
    } catch (_) { return {}; }
  }
  return {};
}

function maskSecret(val) {
  const s = String(val || "").trim();
  if (!s) return "";
  return s.length <= 10 ? "••••••" : `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

function isValidEmail(s) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(s || "").trim());
}

async function loadConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.CONFIG]), null);
      if (p) { saved = p; mem.config = p; }
    } catch (_) {}
  }
  saved = saved && typeof saved === "object" ? saved : {};

  let sharedDrive = null;
  if (saved.useSharedGoogleOAuth) {
    if (globalThis.__pfDriveMemStore && globalThis.__pfDriveMemStore.config) {
      sharedDrive = globalThis.__pfDriveMemStore.config;
    } else if (hasRedis()) {
      try { sharedDrive = safeParse(await redisCmd(["GET", KEYS.DRIVE_CONFIG_FALLBACK]), null); } catch (_) {}
    }
  }

  const clientId = cleanEnv("GMAIL_CLIENT_ID", "") || cleanEnv("GOOGLE_CLIENT_ID", "") || String(saved.clientId || (sharedDrive && sharedDrive.clientId) || "").trim();
  const clientSecret = cleanEnv("GMAIL_CLIENT_SECRET", "") || cleanEnv("GOOGLE_CLIENT_SECRET", "") || String(saved.clientSecret || (sharedDrive && sharedDrive.clientSecret) || "").trim();
  const refreshToken = cleanEnv("GMAIL_REFRESH_TOKEN", "") || cleanEnv("GOOGLE_REFRESH_TOKEN", "") || String(saved.refreshToken || (sharedDrive && sharedDrive.refreshToken) || "").trim();
  const directAccessToken = cleanEnv("GMAIL_ACCESS_TOKEN", "") || String(saved.accessToken || "").trim();
  const senderEmail = cleanEnv("GMAIL_SENDER_EMAIL", "") || String(saved.senderEmail || "").trim();
  const archiveEmail = cleanEnv("GMAIL_ARCHIVE_EMAIL", "") || String(saved.archiveEmail || senderEmail || "").trim();
  const subjectPrefix = String(saved.subjectPrefix || "[PulseFlow Enterprise]").trim().slice(0, 80);

  const hasOauth = Boolean(clientId && clientSecret && refreshToken);
  const hasDirect = Boolean(directAccessToken);
  const configured = hasOauth || hasDirect;
  const authMode = hasOauth ? "oauth2" : (hasDirect ? "access_token" : String(saved.authMode || "oauth2"));

  return {
    authMode,
    clientId,
    clientSecret,
    refreshToken,
    accessToken: directAccessToken,
    senderEmail,
    archiveEmail,
    subjectPrefix,
    useSharedGoogleOAuth: Boolean(saved.useSharedGoogleOAuth),
    autoSendFiles: saved.autoSendFiles !== false,
    autoVerifyFiles: saved.autoVerifyFiles !== false,
    configured,
    hasClientId: Boolean(clientId),
    hasClientSecret: Boolean(clientSecret),
    hasRefreshToken: Boolean(refreshToken),
    hasAccessToken: hasDirect,
    credentialSource: (cleanEnv("GMAIL_REFRESH_TOKEN", "") || cleanEnv("GOOGLE_REFRESH_TOKEN", "")) ? "env" : (saved.refreshToken || saved.accessToken ? "redis" : (sharedDrive && sharedDrive.refreshToken ? "shared_drive" : "none")),
    updatedAt: saved.updatedAt || "",
    updatedBy: saved.updatedBy || ""
  };
}

async function saveConfigRaw(obj) {
  mem.config = obj;
  mem.cachedToken = null;
  mem.cachedTokenExpMs = 0;
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(obj)]); return "redis"; } catch (_) {}
  }
  return "memory";
}

function publicConfig(cfg) {
  return {
    configured: cfg.configured,
    authMode: cfg.authMode,
    senderEmail: cfg.senderEmail,
    archiveEmail: cfg.archiveEmail,
    subjectPrefix: cfg.subjectPrefix,
    useSharedGoogleOAuth: cfg.useSharedGoogleOAuth,
    autoSendFiles: cfg.autoSendFiles,
    autoVerifyFiles: cfg.autoVerifyFiles,
    hasClientId: cfg.hasClientId,
    clientIdPreview: maskSecret(cfg.clientId),
    hasClientSecret: cfg.hasClientSecret,
    hasRefreshToken: cfg.hasRefreshToken,
    hasAccessToken: cfg.hasAccessToken,
    credentialSource: cfg.credentialSource,
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy
  };
}

async function loadMeta() {
  if (hasRedis()) {
    try {
      const m = safeParse(await redisCmd(["GET", KEYS.META]), null);
      if (m) mem.meta = Object.assign({ totalSent: 0, totalVerified: 0, lastSentAt: "", lastError: "" }, m);
    } catch (_) {}
  }
  return mem.meta;
}

async function saveMeta(patch) {
  mem.meta = Object.assign({}, mem.meta, patch);
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.META, JSON.stringify(mem.meta)]); } catch (_) {}
  }
}

async function loadRegistry() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.MESSAGES, "0", String(MAX_REGISTRY - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.messages = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.messages;
}

async function upsertRegistry(rec) {
  const list = await loadRegistry();
  const idx = list.findIndex((x) => x && x.id === rec.id);
  if (idx >= 0) list[idx] = Object.assign({}, list[idx], rec);
  else list.unshift(rec);
  const trimmed = list.slice(0, MAX_REGISTRY);
  mem.messages = trimmed;
  if (hasRedis()) {
    try {
      await redisCmd(["DEL", KEYS.MESSAGES]);
      await redisCmd(["RPUSH", KEYS.MESSAGES, ...trimmed.map((x) => JSON.stringify(x))]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

async function getAccessToken(cfg) {
  if (!cfg.configured) {
    throw new Error("Gmail API no está configurado. Abre Canales & Conexiones → Conectar Gmail.");
  }
  const cacheKey = `${cfg.authMode}:${cfg.clientId}:${cfg.refreshToken.slice(-8)}:${cfg.accessToken.slice(-8)}`;
  if (mem.cachedToken && mem.cachedTokenKey === cacheKey && mem.cachedTokenExpMs > Date.now() + 60_000) {
    return mem.cachedToken;
  }
  if (cfg.authMode === "access_token") return cfg.accessToken;

  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      refresh_token: cfg.refreshToken,
      grant_type: "refresh_token"
    })
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) {
    throw new Error(d.error_description || d.error || `OAuth2 Gmail token HTTP ${r.status}`);
  }
  mem.cachedToken = d.access_token;
  mem.cachedTokenKey = cacheKey;
  mem.cachedTokenExpMs = Date.now() + Math.max(300, Number(d.expires_in || 3600)) * 1000;
  return d.access_token;
}

function encodeMimeHeader(str) {
  const s = String(str || "").replace(/[\r\n]+/g, " ").trim();
  if (!s) return "";
  if (/^[\x20-\x7E]*$/.test(s)) return s;
  return `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;
}

function sanitizeFilename(name) {
  return String(name || "archivo").trim().replace(/[\\/:*?"<>|\r\n]+/g, "_").slice(0, 140) || "archivo";
}

function parseDataUrl(dataUrl, rawBase64, fallbackMime = "application/octet-stream") {
  let mime = String(fallbackMime || "application/octet-stream").trim();
  let b64 = "";
  if (dataUrl && typeof dataUrl === "string" && dataUrl.startsWith("data:")) {
    const comma = dataUrl.indexOf(",");
    if (comma > 0) {
      const m = dataUrl.slice(5, comma).split(";")[0].trim();
      if (m) mime = m;
      b64 = dataUrl.slice(comma + 1).trim();
    }
  } else if (rawBase64 && typeof rawBase64 === "string") {
    b64 = rawBase64.replace(/\s+/g, "");
  }
  if (!b64) return null;
  const buf = Buffer.from(b64, "base64");
  if (!buf.length || buf.length > MAX_ATTACH_BYTES) return { __tooLarge: true, size: buf.length };
  return { buf, mime };
}

function wrapB64Lines(b64) {
  return String(b64).match(/.{1,76}/g)?.join("\r\n") || "";
}

function escapeHtmlBasic(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function buildMimeMessage({ from, to, cc, subject, textBody, htmlBody, attachment, sha256, driveFileId, driveLink }) {
  const boundary = `pf_mime_${crypto.randomBytes(10).toString("hex")}`;
  const altBoundary = `pf_alt_${crypto.randomBytes(10).toString("hex")}`;
  const headers = [
    from ? `From: ${from}` : "",
    `To: ${to}`,
    cc ? `Cc: ${cc}` : "",
    `Subject: ${encodeMimeHeader(subject)}`,
    `MIME-Version: 1.0`,
    `Date: ${new Date().toUTCString()}`,
    `X-Mailer: PulseFlow Enterprise (Umbrella Technology LLC)`
  ].filter(Boolean);

  if (sha256) headers.push(`X-PulseFlow-SHA256: ${sha256}`);
  if (driveFileId) headers.push(`X-PulseFlow-Drive-Id: ${driveFileId}`);
  if (driveLink) headers.push(`X-PulseFlow-Drive-Link: ${driveLink}`);

  const lines = [];
  if (attachment && attachment.buf) {
    headers.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
    lines.push(...headers, "");
    lines.push(`--${boundary}`);
    lines.push(`Content-Type: multipart/alternative; boundary="${altBoundary}"`, "");
    lines.push(`--${altBoundary}`);
    lines.push(`Content-Type: text/plain; charset="UTF-8"`);
    lines.push(`Content-Transfer-Encoding: base64`, "");
    lines.push(wrapB64Lines(Buffer.from(textBody || "", "utf8").toString("base64")), "");
    lines.push(`--${altBoundary}`);
    lines.push(`Content-Type: text/html; charset="UTF-8"`);
    lines.push(`Content-Transfer-Encoding: base64`, "");
    lines.push(wrapB64Lines(Buffer.from(htmlBody || `<p>${escapeHtmlBasic(textBody)}</p>`, "utf8").toString("base64")), "");
    lines.push(`--${altBoundary}--`, "");

    const safeFn = sanitizeFilename(attachment.filename);
    lines.push(`--${boundary}`);
    lines.push(`Content-Type: ${attachment.mime}; name="${encodeMimeHeader(safeFn)}"`);
    lines.push(`Content-Disposition: attachment; filename="${safeFn}"`);
    lines.push(`Content-Transfer-Encoding: base64`, "");
    lines.push(wrapB64Lines(attachment.buf.toString("base64")), "");
    lines.push(`--${boundary}--`);
  } else {
    headers.push(`Content-Type: multipart/alternative; boundary="${altBoundary}"`);
    lines.push(...headers, "");
    lines.push(`--${altBoundary}`);
    lines.push(`Content-Type: text/plain; charset="UTF-8"`);
    lines.push(`Content-Transfer-Encoding: base64`, "");
    lines.push(wrapB64Lines(Buffer.from(textBody || "", "utf8").toString("base64")), "");
    lines.push(`--${altBoundary}`);
    lines.push(`Content-Type: text/html; charset="UTF-8"`);
    lines.push(`Content-Transfer-Encoding: base64`, "");
    lines.push(wrapB64Lines(Buffer.from(htmlBody || `<p>${escapeHtmlBasic(textBody)}</p>`, "utf8").toString("base64")), "");
    lines.push(`--${altBoundary}--`);
  }
  return Buffer.from(lines.join("\r\n"), "utf8").toString("base64url");
}

function headerMap(headersArr) {
  const out = {};
  (Array.isArray(headersArr) ? headersArr : []).forEach((h) => {
    if (h && h.name) out[String(h.name).toLowerCase()] = String(h.value || "");
  });
  return out;
}

function collectAttachments(part, out = []) {
  if (!part) return out;
  if (part.filename && part.body && part.body.attachmentId) {
    out.push({
      filename: part.filename,
      mimeType: part.mimeType || "application/octet-stream",
      size: Number(part.body.size || 0),
      attachmentId: part.body.attachmentId
    });
  }
  if (Array.isArray(part.parts)) part.parts.forEach((p) => collectAttachments(p, out));
  return out;
}

async function verifyGmailMessage(token, messageId, expected = {}) {
  const r = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(messageId)}?format=full`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.id) {
    return { ok: false, verified: false, error: (d.error && d.error.message) || `Mensaje no encontrado en Gmail (HTTP ${r.status})` };
  }
  const hm = headerMap(d.payload && d.payload.headers);
  const atts = collectAttachments(d.payload, []);
  const hdrSha = String(hm["x-pulseflow-sha256"] || "").toLowerCase();
  const expSha = String(expected.sha256 || "").toLowerCase();
  const expFn = String(expected.filename || "").toLowerCase();
  const shaOk = expSha ? (!hdrSha || hdrSha === expSha) : true;
  const attOk = expFn && atts.length ? atts.some((a) => String(a.filename || "").toLowerCase().includes(expFn)) : true;
  return {
    ok: true,
    verified: Boolean(d.id && shaOk),
    verifiedAt: new Date().toISOString(),
    checks: {
      existsInMailbox: true,
      sha256HeaderMatch: shaOk,
      attachmentPresent: atts.length > 0,
      filenameMatch: attOk
    },
    message: {
      id: d.id,
      threadId: d.threadId || "",
      labelIds: d.labelIds || [],
      subject: hm.subject || "",
      from: hm.from || "",
      to: hm.to || "",
      date: hm.date || "",
      snippet: d.snippet || "",
      sha256Header: hdrSha,
      driveLinkHeader: hm["x-pulseflow-drive-link"] || "",
      attachments: atts
    }
  };
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") return res.status(204).end();

  const srv = isServerConfigured();
  if (!srv.ok) {
    return res.status(503).json({ ok: false, code: "AUTH_NOT_CONFIGURED", error: `Configura primero AUTH_SESSION_SECRET en Vercel: ${srv.missing.join(", ")}` });
  }

  const auth = await authenticateRequest(req);
  if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida o expirada." });

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const cfg = await loadConfig();
  const meta = await loadMeta();
  const persistence = hasRedis() ? "redis" : "memory";

  if (req.method === "GET") {
    if (action === "status") {
      const reg = await loadRegistry();
      return res.status(200).json({
        ok: true,
        apiVersion: "v1",
        persistence,
        config: publicConfig(cfg),
        messageCount: reg.length,
        stats: meta
      });
    }

    if (action === "health") {
      if (!cfg.configured) {
        return res.status(200).json({
          ok: true,
          configured: false,
          persistence,
          config: publicConfig(cfg),
          gmailCheck: { ok: false, error: "Sin credenciales OAuth2 de Gmail configuradas." }
        });
      }
      try {
        const token = await getAccessToken(cfg);
        const r = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/profile", {
          headers: { Authorization: `Bearer ${token}` }
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.emailAddress) {
          const errMsg = (d.error && d.error.message) || `Gmail API HTTP ${r.status}`;
          await saveMeta({ lastError: errMsg });
          return res.status(200).json({ ok: false, configured: true, persistence, config: publicConfig(cfg), gmailCheck: { ok: false, error: errMsg } });
        }
        await saveMeta({ lastError: "" });
        return res.status(200).json({
          ok: true,
          configured: true,
          persistence,
          config: publicConfig(cfg),
          gmailCheck: {
            ok: true,
            emailAddress: d.emailAddress,
            messagesTotal: Number(d.messagesTotal || 0),
            threadsTotal: Number(d.threadsTotal || 0)
          }
        });
      } catch (err) {
        await saveMeta({ lastError: err.message });
        return res.status(200).json({ ok: false, configured: true, persistence, config: publicConfig(cfg), gmailCheck: { ok: false, error: err.message } });
      }
    }

    if (action === "messages") {
      const registry = await loadRegistry();
      if (req.query && req.query.sync === "1" && cfg.configured) {
        try {
          const token = await getAccessToken(cfg);
          const limit = Math.max(5, Math.min(25, Number(req.query.limit || 12)));
          const q = String(req.query.q || "").trim();
          const qs = `maxResults=${limit}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
          const lr = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages?${qs}`, {
            headers: { Authorization: `Bearer ${token}` }
          });
          const ld = await lr.json().catch(() => ({}));
          if (lr.ok && Array.isArray(ld.messages)) {
            const details = await Promise.all(
              ld.messages.slice(0, 12).map(async (m) => {
                const mr = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(m.id)}?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=X-PulseFlow-SHA256&metadataHeaders=X-PulseFlow-Drive-Link`, {
                  headers: { Authorization: `Bearer ${token}` }
                });
                const md = await mr.json().catch(() => ({}));
                if (!mr.ok || !md.id) return null;
                const hm = headerMap(md.payload && md.payload.headers);
                return {
                  id: md.id,
                  threadId: md.threadId || "",
                  labelIds: md.labelIds || [],
                  from: hm.from || "",
                  to: hm.to || "",
                  subject: hm.subject || "(Sin asunto)",
                  date: hm.date || "",
                  snippet: md.snippet || "",
                  sha256: hm["x-pulseflow-sha256"] || "",
                  driveLink: hm["x-pulseflow-drive-link"] || ""
                };
              })
            );
            return res.status(200).json({ ok: true, persistence, registry, liveMessages: details.filter(Boolean) });
          }
        } catch (_) {}
      }
      return res.status(200).json({ ok: true, persistence, registry, liveMessages: [] });
    }

    if (action === "verify") {
      const mid = String((req.query && req.query.id) || "").trim();
      if (!mid) return res.status(400).json({ ok: false, error: "Falta parámetro id de mensaje Gmail." });
      try {
        const token = await getAccessToken(cfg);
        const reg = await loadRegistry();
        const ex = reg.find((x) => x && x.id === mid) || {};
        const v = await verifyGmailMessage(token, mid, { sha256: (req.query && req.query.sha256) || ex.sha256 || "", filename: (req.query && req.query.filename) || ex.filename || "" });
        if (v.ok && ex.id) {
          await upsertRegistry({ id: ex.id, verified: v.verified, lastVerifiedAt: v.verifiedAt, checks: v.checks });
          if (v.verified) await saveMeta({ totalVerified: Number(meta.totalVerified || 0) + 1 });
        }
        return res.status(v.ok ? 200 : 404).json(v);
      } catch (err) {
        return res.status(502).json({ ok: false, verified: false, error: err.message });
      }
    }

    if (action === "attachment") {
      const mid = String((req.query && req.query.messageId) || "").trim();
      const aid = String((req.query && req.query.attachmentId) || "").trim();
      const fn = sanitizeFilename((req.query && req.query.filename) || "adjunto");
      if (!mid || !aid) return res.status(400).json({ ok: false, error: "Faltan messageId y attachmentId." });
      try {
        const token = await getAccessToken(cfg);
        const r = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(mid)}/attachments/${encodeURIComponent(aid)}`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.data) return res.status(r.status || 404).json({ ok: false, error: "Adjunto no encontrado." });
        const buf = Buffer.from(String(d.data), "base64url");
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("Content-Disposition", `attachment; filename="${fn}"`);
        return res.status(200).send(buf);
      } catch (err) {
        return res.status(502).json({ ok: false, error: err.message });
      }
    }

    return res.status(400).json({ ok: false, error: "Acción GET no válida." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    }
    const body = await readLargeJsonBody(req);
    if (body && body.__tooLarge) return res.status(413).json({ ok: false, error: "Adjunto excede el límite (~3.5 MB)." });
    const postAction = String((body && body.action) || "").trim().toLowerCase();

    if (postAction === "save_config") {
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar Gmail API." });
      }
      const prev = mem.config || (hasRedis() ? safeParse(await redisCmd(["GET", KEYS.CONFIG]), {}) : {}) || {};
      const next = Object.assign({}, prev, {
        senderEmail: body.senderEmail !== undefined ? String(body.senderEmail || "").trim() : (prev.senderEmail || ""),
        archiveEmail: body.archiveEmail !== undefined ? String(body.archiveEmail || "").trim() : (prev.archiveEmail || ""),
        subjectPrefix: body.subjectPrefix !== undefined ? String(body.subjectPrefix || "[PulseFlow Enterprise]").trim().slice(0, 80) : (prev.subjectPrefix || "[PulseFlow Enterprise]"),
        useSharedGoogleOAuth: body.useSharedGoogleOAuth !== undefined ? Boolean(body.useSharedGoogleOAuth) : Boolean(prev.useSharedGoogleOAuth),
        autoSendFiles: body.autoSendFiles !== undefined ? Boolean(body.autoSendFiles) : (prev.autoSendFiles !== false),
        autoVerifyFiles: body.autoVerifyFiles !== undefined ? Boolean(body.autoVerifyFiles) : (prev.autoVerifyFiles !== false),
        updatedAt: new Date().toISOString(),
        updatedBy: `${auth.user.name} (${auth.user.role})`
      });
      if (body.clientId !== undefined && String(body.clientId).trim() !== "") next.clientId = String(body.clientId).trim();
      if (body.clearClientSecret) next.clientSecret = "";
      else if (body.clientSecret !== undefined && String(body.clientSecret).trim() !== "") next.clientSecret = String(body.clientSecret).trim();
      if (body.clearRefreshToken) next.refreshToken = "";
      else if (body.refreshToken !== undefined && String(body.refreshToken).trim() !== "") next.refreshToken = String(body.refreshToken).trim();
      if (body.clearAccessToken) next.accessToken = "";
      else if (body.accessToken !== undefined && String(body.accessToken).trim() !== "") next.accessToken = String(body.accessToken).trim();

      const savedIn = await saveConfigRaw(next);
      return res.status(200).json({ ok: true, persistence: savedIn, config: publicConfig(await loadConfig()) });
    }

    if (postAction === "send" || postAction === "test_send") {
      try {
        const token = await getAccessToken(cfg);
        const to = String(body.to || cfg.archiveEmail || cfg.senderEmail || "").trim();
        if (!isValidEmail(to)) {
          return res.status(400).json({ ok: false, error: "Indica un correo destino válido (o configura el correo de respaldo en Conectar Gmail)." });
        }
        const fromEmail = cfg.senderEmail || "me";
        const isTest = postAction === "test_send";
        const subject = isTest
          ? `${cfg.subjectPrefix} Verificación Gmail API · ${new Date().toISOString().slice(0, 16)}`
          : String(body.subject || `${cfg.subjectPrefix} Respaldo de archivo`).trim().slice(0, 180);

        let att = null;
        let sha256 = String(body.sha256 || "").trim().toLowerCase();
        if (!isTest && (body.dataUrl || body.base64)) {
          const parsed = parseDataUrl(body.dataUrl, body.base64, body.mimeType);
          if (parsed && parsed.__tooLarge) {
            return res.status(413).json({ ok: false, error: `El adjunto pesa ${(parsed.size / 1024 / 1024).toFixed(2)} MB (máx. ~3.5 MB).` });
          }
          if (parsed && parsed.buf) {
            att = { buf: parsed.buf, mime: parsed.mime, filename: sanitizeFilename(body.filename || "archivo") };
            const srvSha = crypto.createHash("sha256").update(parsed.buf).digest("hex");
            if (sha256 && sha256 !== srvSha) {
              return res.status(422).json({ ok: false, code: "INTEGRITY_MISMATCH", error: "SHA-256 del adjunto no coincide." });
            }
            sha256 = srvSha;
          }
        }

        const driveLink = String(body.driveLink || "").trim();
        const driveFileId = String(body.driveFileId || "").trim();
        const textLines = isTest
          ? [
              "Prueba real de conexión Gmail API desde PulseFlow Enterprise · Umbrella Technology LLC.",
              `Enviado por: ${auth.user.name} (${auth.user.email})`,
              `Fecha: ${new Date().toISOString()}`
            ]
          : [
              String(body.text || "Archivo respaldado y verificado desde PulseFlow Enterprise.").trim(),
              "",
              body.clientName ? `Cliente / Chat: ${body.clientName} (${body.channel || "crm"})` : "",
              att ? `Archivo adjunto: ${att.filename} (${att.buf.length} bytes)` : "",
              sha256 ? `Hash SHA-256: ${sha256}` : "",
              driveLink ? `Enlace Google Drive: ${driveLink}` : "",
              driveFileId ? `ID Google Drive: ${driveFileId}` : ""
            ].filter((x, i) => x !== "" || i === 1);

        const textBody = textLines.join("\n");
        const htmlBody = `<div style="font-family:Inter,Arial,sans-serif;background:#070908;color:#f1f5f9;padding:20px;border-radius:12px;border:1px solid #1e2d28;">
          <h3 style="margin:0 0 10px;color:#34d399;">PulseFlow Enterprise · Umbrella Technology LLC</h3>
          <p style="margin:0 0 12px;font-size:13px;line-height:1.5;color:#e2e8f0;">${escapeHtmlBasic(isTest ? "Prueba de conexión y verificación Gmail API exitosa." : (body.text || "Respaldo y verificación de archivo desde Bandeja Omnicanal.")).replace(/\n/g, "<br>")}</p>
          ${(att || driveLink || sha256) ? `<div style="background:#0d1412;border:1px solid #1f332c;padding:12px;border-radius:8px;font-size:12px;color:#cbd5e1;">
            ${body.clientName ? `<div><strong>Cliente:</strong> ${escapeHtmlBasic(body.clientName)} (${escapeHtmlBasic(body.channel || "crm")})</div>` : ""}
            ${att ? `<div><strong>Adjunto:</strong> ${escapeHtmlBasic(att.filename)} (${att.buf.length} bytes)</div>` : ""}
            ${sha256 ? `<div><strong>SHA-256:</strong> <code style="color:#6ee7b7;">${escapeHtmlBasic(sha256)}</code></div>` : ""}
            ${driveLink ? `<div style="margin-top:8px;"><a href="${escapeHtmlBasic(driveLink)}" style="color:#34d399;font-weight:bold;">Abrir archivo verificado en Google Drive →</a></div>` : ""}
          </div>` : ""}
        </div>`;

        const raw = buildMimeMessage({
          from: isValidEmail(fromEmail) ? fromEmail : undefined,
          to,
          cc: body.cc && isValidEmail(body.cc) ? String(body.cc).trim() : undefined,
          subject,
          textBody,
          htmlBody,
          attachment: att,
          sha256,
          driveFileId,
          driveLink
        });

        const sr = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ raw })
        });
        const sd = await sr.json().catch(() => ({}));
        if (!sr.ok || !sd.id) {
          return res.status(sr.status || 502).json({ ok: false, error: (sd.error && sd.error.message) || `Error enviando Gmail (HTTP ${sr.status})` });
        }

        let ver = { verified: false, verifiedAt: "", checks: {} };
        if (body.autoVerify !== false && cfg.autoVerifyFiles) {
          const v = await verifyGmailMessage(token, sd.id, { sha256, filename: att ? att.filename : "" });
          if (v.ok) ver = { verified: v.verified, verifiedAt: v.verifiedAt, checks: v.checks };
        }

        const rec = {
          id: sd.id,
          threadId: sd.threadId || "",
          to,
          subject,
          filename: att ? att.filename : "",
          size: att ? att.buf.length : 0,
          sha256,
          driveFileId,
          driveLink,
          chatId: String(body.chatId || ""),
          clientName: String(body.clientName || "").slice(0, 120),
          sentBy: `${auth.user.name} (${auth.user.role})`,
          sentAt: new Date().toISOString(),
          verified: ver.verified,
          lastVerifiedAt: ver.verifiedAt,
          checks: ver.checks
        };
        const savedIn = await upsertRegistry(rec);
        await saveMeta({
          totalSent: Number(meta.totalSent || 0) + 1,
          totalVerified: Number(meta.totalVerified || 0) + (ver.verified ? 1 : 0),
          lastSentAt: rec.sentAt,
          lastError: ""
        });
        return res.status(200).json({ ok: true, persistence: savedIn, message: rec });
      } catch (err) {
        await saveMeta({ lastError: err.message });
        return res.status(502).json({ ok: false, error: err.message });
      }
    }

    if (postAction === "verify") {
      const mid = String(body.id || body.messageId || "").trim();
      if (!mid) return res.status(400).json({ ok: false, error: "Falta id de mensaje Gmail." });
      try {
        const token = await getAccessToken(cfg);
        const reg = await loadRegistry();
        const ex = reg.find((x) => x && x.id === mid) || {};
        const v = await verifyGmailMessage(token, mid, { sha256: body.sha256 || ex.sha256 || "", filename: body.filename || ex.filename || "" });
        if (v.ok && ex.id) {
          await upsertRegistry({ id: ex.id, verified: v.verified, lastVerifiedAt: v.verifiedAt, checks: v.checks });
        }
        return res.status(v.ok ? 200 : 404).json(v);
      } catch (err) {
        return res.status(502).json({ ok: false, verified: false, error: err.message });
      }
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
