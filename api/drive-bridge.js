// api/drive-bridge.js
// Puente seguro y persistente de Google Drive API v3 para PulseFlow Enterprise · Umbrella Technology LLC (Vercel ESM).
// Sin dependencias externas: usa Node.js crypto (JWT RS256 + SHA-256 + MD5) y Upstash Redis REST.
//
// Variables de entorno opcionales (recomendadas para producción):
//   - GOOGLE_DRIVE_CLIENT_ID / GOOGLE_CLIENT_ID
//   - GOOGLE_DRIVE_CLIENT_SECRET / GOOGLE_CLIENT_SECRET
//   - GOOGLE_DRIVE_REFRESH_TOKEN / GOOGLE_REFRESH_TOKEN
//   - GOOGLE_SERVICE_ACCOUNT_JSON  (alternativa sin OAuth interactivo; JSON completo de cuenta de servicio)
//   - GOOGLE_DRIVE_FOLDER_ID       (ID de carpeta destino opcional en Drive)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN
//   - AUTH_SESSION_SECRET          (misma que usa api/auth.js)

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
  CONFIG: "pulsedesk:drive:config:v1",
  GMAIL_CONFIG_FALLBACK: "pulsedesk:gmail:config:v1",
  FILES: "pulsedesk:drive:files:v1",
  META: "pulsedesk:drive:meta:v1"
};

const MAX_FILES_REGISTRY = 300;
const MAX_BODY_BYTES = 5 * 1024 * 1024; // ~5 MB JSON body (archivo efectivo ~3.5 MB base64 en Vercel)
const MAX_UPLOAD_BYTES = 3.5 * 1024 * 1024;

const mem =
  globalThis.__pfDriveMemStore ||
  (globalThis.__pfDriveMemStore = {
    config: null,
    files: [],
    meta: { totalUploads: 0, totalVerified: 0, lastUploadAt: "", lastError: "" },
    cachedToken: null,
    cachedTokenKey: "",
    cachedTokenExpMs: 0
  });

function safeParse(raw, fallback = null) {
  if (!raw) return fallback;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fallback; }
}

async function readLargeJsonBody(req, limitBytes = MAX_BODY_BYTES) {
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
        if (total > limitBytes) return { __tooLarge: true };
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return {};
      return JSON.parse(raw);
    } catch (_) {
      return {};
    }
  }
  return {};
}

function maskSecret(val) {
  const s = String(val || "").trim();
  if (!s) return "";
  if (s.length <= 10) return "••••••";
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

async function loadConfig() {
  let saved = mem.config;
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", KEYS.CONFIG]);
      const parsed = safeParse(raw, null);
      if (parsed) { saved = parsed; mem.config = parsed; }
    } catch (_) {}
  }
  saved = saved && typeof saved === "object" ? saved : {};

  // Opcional: reutilizar OAuth client/secret/refresh si se configuró en Gmail o en variables GOOGLE_*
  let sharedGmail = null;
  if (saved.useSharedGoogleOAuth) {
    if (globalThis.__pfGmailMemStore && globalThis.__pfGmailMemStore.config) {
      sharedGmail = globalThis.__pfGmailMemStore.config;
    } else if (hasRedis()) {
      try {
        sharedGmail = safeParse(await redisCmd(["GET", KEYS.GMAIL_CONFIG_FALLBACK]), null);
      } catch (_) {}
    }
  }

  const clientId = cleanEnv("GOOGLE_DRIVE_CLIENT_ID", "") || cleanEnv("GOOGLE_CLIENT_ID", "") || String(saved.clientId || (sharedGmail && sharedGmail.clientId) || "").trim();
  const clientSecret = cleanEnv("GOOGLE_DRIVE_CLIENT_SECRET", "") || cleanEnv("GOOGLE_CLIENT_SECRET", "") || String(saved.clientSecret || (sharedGmail && sharedGmail.clientSecret) || "").trim();
  const refreshToken = cleanEnv("GOOGLE_DRIVE_REFRESH_TOKEN", "") || cleanEnv("GOOGLE_REFRESH_TOKEN", "") || String(saved.refreshToken || (sharedGmail && sharedGmail.refreshToken) || "").trim();
  const directAccessToken = cleanEnv("GOOGLE_DRIVE_ACCESS_TOKEN", "") || String(saved.accessToken || "").trim();
  const saRaw = cleanEnv("GOOGLE_SERVICE_ACCOUNT_JSON", "") || String(saved.serviceAccountJson || "").trim();
  const folderId = String(saved.folderId || cleanEnv("GOOGLE_DRIVE_FOLDER_ID", "")).trim();
  const folderName = String(saved.folderName || "PulseFlow Enterprise · Archivos").trim().slice(0, 120);

  let serviceAccount = null;
  if (saRaw) {
    const parsedSa = safeParse(saRaw, null);
    if (parsedSa && parsedSa.client_email && parsedSa.private_key) {
      serviceAccount = parsedSa;
    }
  }

  let authMode = String(saved.authMode || "").trim();
  if (!authMode) {
    if (clientId && clientSecret && refreshToken) authMode = "oauth2";
    else if (serviceAccount) authMode = "service_account";
    else if (directAccessToken) authMode = "access_token";
    else authMode = "oauth2";
  }

  const hasOauth = Boolean(clientId && clientSecret && refreshToken);
  const hasSa = Boolean(serviceAccount);
  const hasDirect = Boolean(directAccessToken);
  const configured =
    (authMode === "oauth2" && hasOauth) ||
    (authMode === "service_account" && hasSa) ||
    (authMode === "access_token" && hasDirect) ||
    hasOauth || hasSa || hasDirect;

  const effectiveMode =
    (authMode === "oauth2" && hasOauth) ? "oauth2" :
    (authMode === "service_account" && hasSa) ? "service_account" :
    (authMode === "access_token" && hasDirect) ? "access_token" :
    (hasOauth ? "oauth2" : (hasSa ? "service_account" : (hasDirect ? "access_token" : authMode)));

  const credentialSource =
    (cleanEnv("GOOGLE_DRIVE_REFRESH_TOKEN", "") || cleanEnv("GOOGLE_REFRESH_TOKEN", "")) ? "env" :
    (cleanEnv("GOOGLE_SERVICE_ACCOUNT_JSON", "") ? "env" :
    (saved.refreshToken || saved.serviceAccountJson || saved.accessToken ? "redis" :
    (sharedGmail && sharedGmail.refreshToken ? "shared_gmail" : "none")));

  return {
    authMode: effectiveMode,
    clientId,
    clientSecret,
    refreshToken,
    accessToken: directAccessToken,
    serviceAccountJson: saRaw,
    serviceAccount,
    folderId,
    folderName,
    useSharedGoogleOAuth: Boolean(saved.useSharedGoogleOAuth),
    autoUploadFiles: saved.autoUploadFiles !== false,
    autoVerifyFiles: saved.autoVerifyFiles !== false,
    makeLinkReadable: Boolean(saved.makeLinkReadable),
    configured,
    hasClientId: Boolean(clientId),
    hasClientSecret: Boolean(clientSecret),
    hasRefreshToken: Boolean(refreshToken),
    hasServiceAccount: hasSa,
    hasAccessToken: hasDirect,
    serviceAccountEmail: serviceAccount ? String(serviceAccount.client_email) : "",
    credentialSource,
    updatedAt: saved.updatedAt || "",
    updatedBy: saved.updatedBy || ""
  };
}

async function saveConfigRaw(obj) {
  mem.config = obj;
  mem.cachedToken = null;
  mem.cachedTokenExpMs = 0;
  if (hasRedis()) {
    try {
      await redisCmd(["SET", KEYS.CONFIG, JSON.stringify(obj)]);
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

function publicConfig(cfg) {
  return {
    configured: cfg.configured,
    authMode: cfg.authMode,
    folderId: cfg.folderId,
    folderName: cfg.folderName,
    useSharedGoogleOAuth: cfg.useSharedGoogleOAuth,
    autoUploadFiles: cfg.autoUploadFiles,
    autoVerifyFiles: cfg.autoVerifyFiles,
    makeLinkReadable: cfg.makeLinkReadable,
    hasClientId: cfg.hasClientId,
    clientIdPreview: maskSecret(cfg.clientId),
    hasClientSecret: cfg.hasClientSecret,
    hasRefreshToken: cfg.hasRefreshToken,
    hasServiceAccount: cfg.hasServiceAccount,
    serviceAccountEmail: cfg.serviceAccountEmail,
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
      if (m) { mem.meta = Object.assign({ totalUploads: 0, totalVerified: 0, lastUploadAt: "", lastError: "" }, m); }
    } catch (_) {}
  }
  return mem.meta;
}

async function saveMeta(next) {
  mem.meta = Object.assign({}, mem.meta, next);
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.META, JSON.stringify(mem.meta)]); } catch (_) {}
  }
}

async function loadFilesRegistry() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.FILES, "0", String(MAX_FILES_REGISTRY - 1)]);
      if (Array.isArray(arr)) {
        const parsed = arr.map((s) => safeParse(s, null)).filter(Boolean);
        mem.files = parsed;
        return parsed;
      }
    } catch (_) {}
  }
  return mem.files;
}

async function saveFilesRegistry(list) {
  const trimmed = list.slice(0, MAX_FILES_REGISTRY);
  mem.files = trimmed;
  if (hasRedis()) {
    try {
      await redisCmd(["DEL", KEYS.FILES]);
      if (trimmed.length) {
        const args = ["RPUSH", KEYS.FILES, ...trimmed.map((x) => JSON.stringify(x))];
        await redisCmd(args);
      }
      return "redis";
    } catch (_) {}
  }
  return "memory";
}

async function upsertFileRecord(rec) {
  const list = await loadFilesRegistry();
  const idx = list.findIndex((x) => x && x.id === rec.id);
  if (idx >= 0) list[idx] = Object.assign({}, list[idx], rec);
  else list.unshift(rec);
  return saveFilesRegistry(list);
}

// =========================================================================
// AUTENTICACIÓN GOOGLE (OAUTH2 REFRESH TOKEN / SERVICE ACCOUNT JWT RS256)
// =========================================================================
function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

async function getGoogleAccessToken(cfg) {
  if (!cfg.configured) {
    throw new Error("Google Drive no está configurado. Abre Canales & Conexiones → Conectar Google Drive.");
  }
  const cacheKey = `${cfg.authMode}:${cfg.clientId}:${cfg.refreshToken.slice(-8)}:${cfg.serviceAccountEmail}:${cfg.accessToken.slice(-8)}`;
  if (mem.cachedToken && mem.cachedTokenKey === cacheKey && mem.cachedTokenExpMs > Date.now() + 60_000) {
    return mem.cachedToken;
  }

  if (cfg.authMode === "access_token") {
    if (!cfg.accessToken) throw new Error("Falta Access Token de Google Drive.");
    return cfg.accessToken;
  }

  if (cfg.authMode === "oauth2") {
    const body = new URLSearchParams({
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      refresh_token: cfg.refreshToken,
      grant_type: "refresh_token"
    });
    const resp = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.access_token) {
      throw new Error(data.error_description || data.error || `OAuth2 token HTTP ${resp.status}`);
    }
    mem.cachedToken = data.access_token;
    mem.cachedTokenKey = cacheKey;
    mem.cachedTokenExpMs = Date.now() + Math.max(300, Number(data.expires_in || 3600)) * 1000;
    return data.access_token;
  }

  if (cfg.authMode === "service_account") {
    const sa = cfg.serviceAccount;
    if (!sa || !sa.client_email || !sa.private_key) {
      throw new Error("JSON de Service Account inválido (requiere client_email y private_key).");
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = b64url(JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/drive",
      aud: sa.token_uri || "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600
    }));
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(`${header}.${claims}`);
    signer.end();
    const privateKey = String(sa.private_key).replace(/\\n/g, "\n");
    const sig = signer.sign(privateKey, "base64url");
    const assertion = `${header}.${claims}.${sig}`;

    const resp = await fetch(sa.token_uri || "https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.access_token) {
      throw new Error(data.error_description || data.error || `Service Account token HTTP ${resp.status}`);
    }
    mem.cachedToken = data.access_token;
    mem.cachedTokenKey = cacheKey;
    mem.cachedTokenExpMs = Date.now() + Math.max(300, Number(data.expires_in || 3600)) * 1000;
    return data.access_token;
  }

  throw new Error(`Modo de autenticación Google Drive no soportado: ${cfg.authMode}`);
}

function parseDataUrlOrBase64(dataUrl, rawBase64, fallbackMime = "application/octet-stream") {
  let mime = String(fallbackMime || "application/octet-stream").trim() || "application/octet-stream";
  let b64 = "";
  if (dataUrl && typeof dataUrl === "string" && dataUrl.startsWith("data:")) {
    const comma = dataUrl.indexOf(",");
    if (comma > 0) {
      const meta = dataUrl.slice(5, comma);
      const mimePart = meta.split(";")[0].trim();
      if (mimePart) mime = mimePart;
      b64 = dataUrl.slice(comma + 1).trim();
    }
  } else if (rawBase64 && typeof rawBase64 === "string") {
    b64 = rawBase64.replace(/\s+/g, "");
  }
  if (!b64) return null;
  const buf = Buffer.from(b64, "base64");
  if (!buf.length || buf.length > MAX_UPLOAD_BYTES) {
    return { __invalidSize: true, size: buf.length };
  }
  return { buf, mime };
}

function sanitizeFilename(name) {
  const cleaned = String(name || "archivo").trim().replace(/[\\/:*?"<>|\r\n]+/g, "_").slice(0, 140);
  return cleaned || "archivo";
}

function buildMultipartUploadBody(metadata, fileBuf, mimeType) {
  const boundary = `pf_drive_${crypto.randomBytes(12).toString("hex")}`;
  const part1 = Buffer.from(
    `--${boundary}\r\n` +
    `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
    `${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: ${mimeType}\r\n\r\n`,
    "utf8"
  );
  const part2 = Buffer.from(`\r\n--${boundary}--\r\n`, "utf8");
  return {
    contentType: `multipart/related; boundary=${boundary}`,
    body: Buffer.concat([part1, fileBuf, part2])
  };
}

async function verifyDriveFile(token, fileId, expected = {}) {
  const fields = "id,name,mimeType,size,md5Checksum,sha256Checksum,trashed,webViewLink,webContentLink,createdTime,modifiedTime,parents,appProperties";
  const resp = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?fields=${encodeURIComponent(fields)}&supportsAllDrives=true`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.id) {
    return {
      ok: false,
      verified: false,
      status: resp.status,
      error: (data.error && data.error.message) || `Archivo no encontrado en Drive (HTTP ${resp.status})`
    };
  }
  const propSha = (data.appProperties && data.appProperties.pf_sha256) || "";
  const driveSha = data.sha256Checksum || propSha || "";
  const expectedSha = String(expected.sha256 || propSha || "").toLowerCase();
  const expectedMd5 = String(expected.md5 || "").toLowerCase();
  const driveMd5 = String(data.md5Checksum || "").toLowerCase();
  const expectedSize = Number(expected.size || 0);
  const driveSize = Number(data.size || 0);

  const checks = {
    exists: true,
    notTrashed: !data.trashed,
    sizeMatch: expectedSize > 0 && driveSize > 0 ? driveSize === expectedSize : true,
    md5Match: expectedMd5 && driveMd5 ? driveMd5 === expectedMd5 : true,
    sha256Match: expectedSha && data.sha256Checksum ? String(data.sha256Checksum).toLowerCase() === expectedSha : (expectedSha && propSha ? propSha.toLowerCase() === expectedSha : true)
  };
  const verified = checks.exists && checks.notTrashed && checks.sizeMatch && checks.md5Match && checks.sha256Match;
  return {
    ok: true,
    verified,
    checks,
    verifiedAt: new Date().toISOString(),
    file: {
      id: data.id,
      name: data.name,
      mimeType: data.mimeType,
      size: driveSize,
      md5Checksum: data.md5Checksum || "",
      sha256Checksum: driveSha,
      trashed: Boolean(data.trashed),
      webViewLink: data.webViewLink || `https://drive.google.com/file/d/${encodeURIComponent(data.id)}/view`,
      webContentLink: data.webContentLink || "",
      createdTime: data.createdTime || "",
      parents: Array.isArray(data.parents) ? data.parents : []
    }
  };
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") return res.status(204).end();

  const srv = isServerConfigured();
  if (!srv.ok) {
    return res.status(503).json({
      ok: false,
      code: "AUTH_NOT_CONFIGURED",
      error: `Configura primero AUTH_SESSION_SECRET en Vercel: ${srv.missing.join(", ")}`
    });
  }

  const auth = await authenticateRequest(req);
  if (!auth) {
    return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida o expirada." });
  }

  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const cfg = await loadConfig();
  const meta = await loadMeta();
  const persistence = hasRedis() ? "redis" : "memory";

  if (req.method === "GET") {
    if (action === "status") {
      const files = await loadFilesRegistry();
      return res.status(200).json({
        ok: true,
        apiVersion: "v1",
        persistence,
        config: publicConfig(cfg),
        fileCount: files.length,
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
          driveCheck: { ok: false, error: "Sin credenciales de Google Drive configuradas." }
        });
      }
      try {
        const token = await getGoogleAccessToken(cfg);
        const r = await fetch("https://www.googleapis.com/drive/v3/about?fields=user,storageQuota", {
          headers: { Authorization: `Bearer ${token}` }
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) {
          const errMsg = (d.error && d.error.message) || `Google Drive HTTP ${r.status}`;
          await saveMeta({ lastError: errMsg });
          return res.status(200).json({
            ok: false,
            configured: true,
            persistence,
            config: publicConfig(cfg),
            driveCheck: { ok: false, status: r.status, error: errMsg }
          });
        }
        let folderCheck = null;
        if (cfg.folderId) {
          const fr = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(cfg.folderId)}?fields=id,name,mimeType,trashed&supportsAllDrives=true`, {
            headers: { Authorization: `Bearer ${token}` }
          });
          const fd = await fr.json().catch(() => ({}));
          folderCheck = fr.ok && fd.id && !fd.trashed
            ? { ok: true, id: fd.id, name: fd.name }
            : { ok: false, error: (fd.error && fd.error.message) || "Carpeta no accesible o en papelera." };
        }
        await saveMeta({ lastError: "" });
        return res.status(200).json({
          ok: true,
          configured: true,
          persistence,
          config: publicConfig(cfg),
          driveCheck: {
            ok: true,
            email: d.user ? d.user.emailAddress : cfg.serviceAccountEmail,
            displayName: d.user ? d.user.displayName : "Cuenta de Servicio",
            usageBytes: Number((d.storageQuota && d.storageQuota.usage) || 0),
            limitBytes: Number((d.storageQuota && d.storageQuota.limit) || 0),
            folderCheck
          }
        });
      } catch (err) {
        await saveMeta({ lastError: err.message });
        return res.status(200).json({
          ok: false,
          configured: true,
          persistence,
          config: publicConfig(cfg),
          driveCheck: { ok: false, error: err.message }
        });
      }
    }

    if (action === "files") {
      const files = await loadFilesRegistry();
      if (req.query && req.query.sync === "1" && cfg.configured) {
        try {
          const token = await getGoogleAccessToken(cfg);
          const qParts = ["trashed = false"];
          if (cfg.folderId) qParts.push(`'${cfg.folderId.replace(/'/g, "\\'")}' in parents`);
          const q = encodeURIComponent(qParts.join(" and "));
          const fields = encodeURIComponent("files(id,name,mimeType,size,md5Checksum,sha256Checksum,webViewLink,createdTime,appProperties)");
          const r = await fetch(`https://www.googleapis.com/drive/v3/files?q=${q}&pageSize=40&orderBy=createdTime%20desc&fields=${fields}&supportsAllDrives=true&includeItemsFromAllDrives=true`, {
            headers: { Authorization: `Bearer ${token}` }
          });
          const d = await r.json().catch(() => ({}));
          if (r.ok && Array.isArray(d.files)) {
            return res.status(200).json({ ok: true, persistence, files, driveLiveFiles: d.files });
          }
        } catch (_) {}
      }
      return res.status(200).json({ ok: true, persistence, files });
    }

    if (action === "verify") {
      const fileId = String((req.query && req.query.id) || "").trim();
      if (!fileId) return res.status(400).json({ ok: false, error: "Falta parámetro id de archivo Drive." });
      try {
        const token = await getGoogleAccessToken(cfg);
        const list = await loadFilesRegistry();
        const existing = list.find((x) => x && x.id === fileId) || {};
        const v = await verifyDriveFile(token, fileId, {
          sha256: (req.query && req.query.sha256) || existing.sha256 || "",
          md5: existing.md5 || "",
          size: (req.query && req.query.size) || existing.size || 0
        });
        if (v.ok && existing.id) {
          await upsertFileRecord({
            id: existing.id,
            verified: v.verified,
            lastVerifiedAt: v.verifiedAt,
            md5: v.file.md5Checksum || existing.md5,
            webViewLink: v.file.webViewLink || existing.webViewLink,
            checks: v.checks
          });
          if (v.verified) await saveMeta({ totalVerified: Number(meta.totalVerified || 0) + 1 });
        }
        return res.status(v.ok ? 200 : 404).json(v);
      } catch (err) {
        return res.status(502).json({ ok: false, verified: false, error: err.message });
      }
    }

    if (action === "download") {
      const fileId = String((req.query && req.query.id) || "").trim();
      if (!fileId) return res.status(400).json({ ok: false, error: "Falta parámetro id." });
      try {
        const token = await getGoogleAccessToken(cfg);
        const metaR = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?fields=name,mimeType&supportsAllDrives=true`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        const metaD = await metaR.json().catch(() => ({}));
        const fileR = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?alt=media&supportsAllDrives=true`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        if (!fileR.ok) return res.status(fileR.status).json({ ok: false, error: `Error descargando de Drive (HTTP ${fileR.status})` });
        const buf = Buffer.from(await fileR.arrayBuffer());
        const safeName = sanitizeFilename(metaD.name || `drive_${fileId}`);
        res.setHeader("Content-Type", metaD.mimeType || "application/octet-stream");
        res.setHeader("Content-Disposition", `attachment; filename="${safeName}"`);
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
    if (body && body.__tooLarge) {
      return res.status(413).json({ ok: false, error: "El archivo excede el límite permitido por la función serverless (~3.5 MB)." });
    }
    const postAction = String((body && body.action) || "").trim().toLowerCase();

    if (postAction === "save_config") {
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar la configuración de Google Drive." });
      }
      const prev = mem.config || (hasRedis() ? safeParse(await redisCmd(["GET", KEYS.CONFIG]), {}) : {}) || {};
      const next = Object.assign({}, prev, {
        authMode: ["oauth2", "service_account", "access_token"].includes(body.authMode) ? body.authMode : (prev.authMode || "oauth2"),
        folderId: body.folderId !== undefined ? String(body.folderId || "").trim() : (prev.folderId || ""),
        folderName: body.folderName !== undefined ? String(body.folderName || "").trim().slice(0, 120) : (prev.folderName || "PulseFlow Enterprise · Archivos"),
        useSharedGoogleOAuth: body.useSharedGoogleOAuth !== undefined ? Boolean(body.useSharedGoogleOAuth) : Boolean(prev.useSharedGoogleOAuth),
        autoUploadFiles: body.autoUploadFiles !== undefined ? Boolean(body.autoUploadFiles) : (prev.autoUploadFiles !== false),
        autoVerifyFiles: body.autoVerifyFiles !== undefined ? Boolean(body.autoVerifyFiles) : (prev.autoVerifyFiles !== false),
        makeLinkReadable: body.makeLinkReadable !== undefined ? Boolean(body.makeLinkReadable) : Boolean(prev.makeLinkReadable),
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
      if (body.clearServiceAccount) next.serviceAccountJson = "";
      else if (body.serviceAccountJson !== undefined && String(body.serviceAccountJson).trim() !== "") {
        const parsedSa = safeParse(String(body.serviceAccountJson).trim(), null);
        if (!parsedSa || !parsedSa.client_email || !parsedSa.private_key) {
          return res.status(400).json({ ok: false, error: "El JSON de Service Account no es válido (debe contener client_email y private_key)." });
        }
        next.serviceAccountJson = JSON.stringify(parsedSa);
      }
      const savedIn = await saveConfigRaw(next);
      const refreshed = await loadConfig();
      return res.status(200).json({ ok: true, persistence: savedIn, config: publicConfig(refreshed) });
    }

    if (postAction === "create_folder") {
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden crear la carpeta en Drive." });
      }
      try {
        const token = await getGoogleAccessToken(cfg);
        const fName = String(body.folderName || cfg.folderName || "PulseFlow Enterprise · Archivos").trim().slice(0, 120);
        const r = await fetch("https://www.googleapis.com/drive/v3/files?fields=id,name,webViewLink&supportsAllDrives=true", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            name: fName,
            mimeType: "application/vnd.google-apps.folder"
          })
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.id) {
          return res.status(r.status || 502).json({ ok: false, error: (d.error && d.error.message) || `Error creando carpeta (HTTP ${r.status})` });
        }
        const prev = mem.config || (hasRedis() ? safeParse(await redisCmd(["GET", KEYS.CONFIG]), {}) : {}) || {};
        await saveConfigRaw(Object.assign({}, prev, { folderId: d.id, folderName: d.name || fName, updatedAt: new Date().toISOString() }));
        return res.status(200).json({ ok: true, folder: d, config: publicConfig(await loadConfig()) });
      } catch (err) {
        return res.status(502).json({ ok: false, error: err.message });
      }
    }

    if (postAction === "upload" || postAction === "test_upload") {
      try {
        const token = await getGoogleAccessToken(cfg);
        let buf;
        let mime;
        let filename;
        if (postAction === "test_upload") {
          const ts = new Date().toISOString();
          buf = Buffer.from(
            `PulseFlow Enterprise · Umbrella Technology LLC\nArchivo de prueba de verificación Google Drive\nFecha: ${ts}\nUsuario: ${auth.user.name} (${auth.user.email})\n`,
            "utf8"
          );
          mime = "text/plain";
          filename = `pulseflow_verificacion_${Date.now()}.txt`;
        } else {
          const parsed = parseDataUrlOrBase64(body.dataUrl, body.base64, body.mimeType);
          if (!parsed) return res.status(400).json({ ok: false, error: "Archivo vacío o formato base64/dataUrl inválido." });
          if (parsed.__invalidSize) return res.status(413).json({ ok: false, error: `El archivo pesa ${(parsed.size / 1024 / 1024).toFixed(2)} MB (máx. ~3.5 MB por subida directa serverless).` });
          buf = parsed.buf;
          mime = parsed.mime;
          filename = sanitizeFilename(body.filename || "archivo");
        }

        const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
        const md5 = crypto.createHash("md5").update(buf).digest("hex");
        const clientSha = String(body.sha256Client || "").trim().toLowerCase();
        if (clientSha && clientSha !== sha256) {
          return res.status(422).json({
            ok: false,
            code: "INTEGRITY_MISMATCH",
            error: "El hash SHA-256 recibido no coincide con el calculado en el cliente (archivo alterado en tránsito)."
          });
        }

        const targetFolder = String(body.folderId || cfg.folderId || "").trim();
        const metadata = {
          name: filename,
          description: `PulseFlow Enterprise · Canal: ${body.channel || "crm"} · Cliente: ${body.clientName || "—"} · SHA-256: ${sha256}`,
          appProperties: {
            pf_app: "pulseflow",
            pf_sha256: sha256,
            pf_chat: String(body.chatId || "").slice(0, 80),
            pf_channel: String(body.channel || "").slice(0, 40)
          }
        };
        if (targetFolder) metadata.parents = [targetFolder];

        const mp = buildMultipartUploadBody(metadata, buf, mime);
        const fields = "id,name,mimeType,size,md5Checksum,sha256Checksum,webViewLink,webContentLink,createdTime,parents";
        const upR = await fetch(`https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=${encodeURIComponent(fields)}&supportsAllDrives=true`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": mp.contentType
          },
          body: mp.body
        });
        const upD = await upR.json().catch(() => ({}));
        if (!upR.ok || !upD.id) {
          return res.status(upR.status || 502).json({
            ok: false,
            error: (upD.error && upD.error.message) || `Error subiendo archivo a Google Drive (HTTP ${upR.status})`
          });
        }

        // Opcional: permiso de lectura por enlace
        if (cfg.makeLinkReadable) {
          try {
            await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(upD.id)}/permissions?supportsAllDrives=true`, {
              method: "POST",
              headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
              body: JSON.stringify({ role: "reader", type: "anyone" })
            });
          } catch (_) {}
        }

        // Verificación automática inmediata en Google Drive
        let verification = { verified: false, verifiedAt: "", checks: {} };
        if (body.autoVerify !== false && cfg.autoVerifyFiles) {
          const v = await verifyDriveFile(token, upD.id, { sha256, md5, size: buf.length });
          if (v.ok) verification = { verified: v.verified, verifiedAt: v.verifiedAt, checks: v.checks };
        }

        const webViewLink = upD.webViewLink || `https://drive.google.com/file/d/${encodeURIComponent(upD.id)}/view`;
        const record = {
          id: upD.id,
          name: upD.name || filename,
          mimeType: upD.mimeType || mime,
          size: Number(upD.size || buf.length),
          sha256,
          md5: upD.md5Checksum || md5,
          webViewLink,
          webContentLink: upD.webContentLink || "",
          folderId: targetFolder,
          chatId: String(body.chatId || ""),
          clientName: String(body.clientName || "").slice(0, 120),
          channel: String(body.channel || "crm").slice(0, 40),
          uploadedBy: `${auth.user.name} (${auth.user.role})`,
          uploadedAt: new Date().toISOString(),
          verified: verification.verified,
          lastVerifiedAt: verification.verifiedAt,
          checks: verification.checks,
          gmailMessageId: ""
        };
        const savedIn = await upsertFileRecord(record);
        await saveMeta({
          totalUploads: Number(meta.totalUploads || 0) + 1,
          totalVerified: Number(meta.totalVerified || 0) + (record.verified ? 1 : 0),
          lastUploadAt: record.uploadedAt,
          lastError: ""
        });

        return res.status(200).json({ ok: true, persistence: savedIn, file: record });
      } catch (err) {
        await saveMeta({ lastError: err.message });
        return res.status(502).json({ ok: false, error: err.message });
      }
    }

    if (postAction === "verify") {
      const fileId = String(body.id || body.fileId || "").trim();
      if (!fileId) return res.status(400).json({ ok: false, error: "Falta ID del archivo en Google Drive." });
      try {
        const token = await getGoogleAccessToken(cfg);
        const list = await loadFilesRegistry();
        const existing = list.find((x) => x && x.id === fileId) || {};
        const v = await verifyDriveFile(token, fileId, {
          sha256: body.sha256 || existing.sha256 || "",
          md5: body.md5 || existing.md5 || "",
          size: body.size || existing.size || 0
        });
        if (v.ok && existing.id) {
          await upsertFileRecord({
            id: existing.id,
            verified: v.verified,
            lastVerifiedAt: v.verifiedAt,
            md5: v.file.md5Checksum || existing.md5,
            webViewLink: v.file.webViewLink || existing.webViewLink,
            checks: v.checks
          });
        }
        return res.status(v.ok ? 200 : 404).json(v);
      } catch (err) {
        return res.status(502).json({ ok: false, verified: false, error: err.message });
      }
    }

    if (postAction === "link_gmail") {
      const fileId = String(body.id || "").trim();
      const gmailMessageId = String(body.gmailMessageId || "").trim();
      if (fileId && gmailMessageId) {
        await upsertFileRecord({ id: fileId, gmailMessageId, gmailVerified: Boolean(body.gmailVerified) });
      }
      return res.status(200).json({ ok: true });
    }

    if (postAction === "delete_file") {
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden eliminar registros." });
      }
      const fileId = String(body.id || "").trim();
      if (!fileId) return res.status(400).json({ ok: false, error: "Falta id." });
      if (body.trashInDrive && cfg.configured) {
        try {
          const token = await getGoogleAccessToken(cfg);
          await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?supportsAllDrives=true`, {
            method: "PATCH",
            headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
            body: JSON.stringify({ trashed: true })
          });
        } catch (_) {}
      }
      const list = (await loadFilesRegistry()).filter((x) => x && x.id !== fileId);
      await saveFilesRegistry(list);
      return res.status(200).json({ ok: true, deleted: fileId });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
