// api/auth.js
// Autenticación empresarial y lista blanca (RBAC) para PulseFlow Enterprise (Vercel ESM).
// Sin dependencias externas: usa Node.js crypto (scrypt + HMAC-SHA256 + timingSafeEqual) y Upstash Redis REST.
//
// Variables de entorno requeridas en Vercel:
//   - AUTH_SESSION_SECRET   (cadena aleatoria de 32+ caracteres)
//   - AUTH_ADMIN_EMAIL      (correo del SuperAdmin inicial)
//   - AUTH_ADMIN_PASSWORD   (contraseña inicial fuerte del SuperAdmin; se hashea con scrypt al sembrar en Redis)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN  (las mismas que ya usa api/wa-bridge.js)
//
// Opcionales:
//   - ALLOWED_ORIGIN        (ej. https://pulsedesk-wa.vercel.app)
//   - AUTH_SESSION_TTL_SEC  (por defecto 28800 = 8 horas)

import crypto from "node:crypto";

function cleanEnv(name, fallback = "") {
  const raw = process.env[name];
  if (raw === undefined || raw === null) return fallback;
  let s = String(raw).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s || fallback;
}

const COOKIE_NAME = "pf_session";
const SESSION_TTL_SEC = Math.max(900, Math.min(86400, Number(cleanEnv("AUTH_SESSION_TTL_SEC", "28800")) || 28800));
const FAIL_WINDOW_SEC = 15 * 60; // 15 min
const MAX_FAILS_EMAIL = 5;
const MAX_FAILS_IP = 15;
const MAX_AUDIT_LOGS = 300;
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

const ALLOWED_ROLES = new Set([
  "SuperAdmin",
  "Admin Empresa",
  "Supervisor",
  "Agente Ventas",
  "Agente Soporte",
  "Analista"
]);
const ALLOWED_AREAS = new Set(["Ventas", "Soporte", "Operaciones", "Facturación"]);
const ADMIN_ROLES = new Set(["SuperAdmin", "Admin Empresa"]);

const REDIS_URL = cleanEnv("UPSTASH_REDIS_REST_URL", cleanEnv("KV_REST_API_URL")).replace(/\/+$/, "");
const REDIS_TOKEN = cleanEnv("UPSTASH_REDIS_REST_TOKEN", cleanEnv("KV_REST_API_TOKEN"));

const KEYS = {
  USERS_HASH: "pulsedesk:auth:users:v1",
  SESS_PREFIX: "pulsedesk:auth:sess:v1:",
  FAIL_ACCT_PREFIX: "pulsedesk:auth:fail:acct:v1:",
  FAIL_IP_PREFIX: "pulsedesk:auth:fail:ip:v1:",
  AUDIT_LIST: "pulsedesk:auth:audit:v1"
};

const mem =
  globalThis.__pfAuthMemStore ||
  (globalThis.__pfAuthMemStore = {
    users: {},
    sessions: {},
    fails: {},
    audit: []
  });

function hasRedis() {
  return Boolean(REDIS_URL && REDIS_TOKEN && /^https?:\/\//i.test(REDIS_URL));
}

async function redisCmd(args) {
  const resp = await fetch(REDIS_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(args)
  });
  if (!resp.ok) {
    const errTxt = await resp.text().catch(() => "");
    throw new Error(`Redis HTTP ${resp.status}${errTxt ? `: ${errTxt.slice(0, 100)}` : ""}`);
  }
  const data = await resp.json().catch(() => ({}));
  if (data && data.error) throw new Error(String(data.error));
  return data ? data.result : null;
}

function getSessionSecret() {
  return cleanEnv("AUTH_SESSION_SECRET", "");
}

function isServerConfigured() {
  const missing = [];
  const secret = getSessionSecret();
  if (!secret || secret.length < 16) missing.push("AUTH_SESSION_SECRET (mín. 16 chars, recomendado 32+)");
  return { ok: missing.length === 0, missing, hasRedis: hasRedis() };
}

function setSecurityHeaders(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function applyCors(req, res) {
  const reqOrigin = String((req.headers && req.headers.origin) || "").trim();
  const host = String((req.headers && (req.headers["x-forwarded-host"] || req.headers.host)) || "").trim();
  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "");

  if (reqOrigin) {
    let originAllowed = false;
    try {
      const originHost = new URL(reqOrigin).host;
      if (host && originHost === host) originAllowed = true;
    } catch (_) {}
    if (!originAllowed && rawAllowed) {
      const allowedList = rawAllowed.split(",").map((s) => s.trim()).filter(Boolean);
      if (allowedList.includes(reqOrigin)) originAllowed = true;
    }
    if (originAllowed) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Vary", "Origin");
    }
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
  res.setHeader("Access-Control-Max-Age", "86400");
}

function isOriginTrustedForMutation(req) {
  const reqOrigin = String((req.headers && req.headers.origin) || "").trim();
  const xrw = String((req.headers && req.headers["x-requested-with"]) || "").trim();
  if (xrw !== "PulseFlow") return false;
  if (!reqOrigin) return true; // Petición same-origin sin cabecera Origin o curl administrativo
  const host = String((req.headers && (req.headers["x-forwarded-host"] || req.headers.host)) || "").trim();
  try {
    const originHost = new URL(reqOrigin).host;
    if (host && originHost === host) return true;
  } catch (_) {
    return false;
  }
  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "");
  if (rawAllowed) {
    const allowedList = rawAllowed.split(",").map((s) => s.trim()).filter(Boolean);
    if (allowedList.includes(reqOrigin)) return true;
  }
  return false;
}

function isHttpsRequest(req) {
  const proto = String((req.headers && req.headers["x-forwarded-proto"]) || "").toLowerCase();
  if (proto.includes("https")) return true;
  const host = String((req.headers && req.headers.host) || "");
  return !/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host);
}

function getClientIp(req) {
  const xff = String((req.headers && req.headers["x-forwarded-for"]) || "").trim();
  if (xff) return xff.split(",")[0].trim().slice(0, 64);
  return String((req.socket && req.socket.remoteAddress) || "unknown").slice(0, 64);
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(String(str)).digest("hex");
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 160;
}

function validateStrongPassword(pw) {
  const s = String(pw || "");
  if (s.length < 10) return "La contraseña debe tener al menos 10 caracteres.";
  if (s.length > 128) return "La contraseña no puede exceder 128 caracteres.";
  if (!/[A-Z]/.test(s)) return "Debe incluir al menos una letra mayúscula.";
  if (!/[a-z]/.test(s)) return "Debe incluir al menos una letra minúscula.";
  if (!/[0-9]/.test(s)) return "Debe incluir al menos un número.";
  if (!/[^A-Za-z0-9]/.test(s)) return "Debe incluir al menos un símbolo (ej. !@#$%&*).";
  return "";
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64, SCRYPT_OPTS).toString("hex");
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  if (!salt || !hexHash) return false;
  try {
    const derived = crypto.scryptSync(String(password), salt, 64, SCRYPT_OPTS);
    const expected = Buffer.from(hexHash, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch (_) {
    return false;
  }
}

// Dummy hash calculado una sola vez para mitigar timing attacks cuando el correo no existe
const DUMMY_HASH = hashPassword(crypto.randomBytes(24).toString("base64url"));

function base64UrlEncode(input) {
  return Buffer.from(input).toString("base64url");
}

function signToken(payloadObj) {
  const secret = getSessionSecret();
  const body = base64UrlEncode(JSON.stringify(payloadObj));
  const sig = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifySignedToken(token) {
  const secret = getSessionSecret();
  if (!secret || !token || typeof token !== "string") return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!body || !sig) return null;
  const expected = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  try {
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload || typeof payload !== "object") return null;
    if (Number(payload.exp || 0) <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

function parseCookies(req) {
  const header = String((req.headers && req.headers.cookie) || "");
  const out = {};
  if (!header) return out;
  header.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx <= 0) return;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch (_) { out[k] = v; }
  });
  return out;
}

function extractToken(req) {
  const auth = String((req.headers && req.headers.authorization) || "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    const bearer = auth.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req);
  return cookies[COOKIE_NAME] || "";
}

function setSessionCookie(req, res, token) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${SESSION_TTL_SEC}`
  ];
  if (isHttpsRequest(req)) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

function clearSessionCookie(req, res) {
  const parts = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    "Max-Age=0"
  ];
  if (isHttpsRequest(req)) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

async function readBody(req) {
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
        if (total > 64 * 1024) break; // Límite de 64 KB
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

// =========================================================================
// CAPA DE ALMACENAMIENTO (REDIS HASH ATÓMICO + FALLBACK MEMORIA)
// =========================================================================
function sanitizePublicUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    area: u.area,
    status: u.status,
    mustChangePassword: Boolean(u.mustChangePassword),
    tokenVersion: Number(u.tokenVersion || 1),
    createdAt: u.createdAt || null,
    lastAccess: u.lastAccess || "Nunca",
    lastIp: u.lastIp || ""
  };
}

async function getUserByEmail(email) {
  const key = normalizeEmail(email);
  if (!key) return null;
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["HGET", KEYS.USERS_HASH, key]);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch (err) {
      console.warn("[api/auth] Redis HGET fallback:", err.message);
    }
  }
  return mem.users[key] || null;
}

async function saveUser(userObj) {
  const key = normalizeEmail(userObj.email);
  const record = Object.assign({}, userObj, { email: key });
  mem.users[key] = record;
  if (hasRedis()) {
    await redisCmd(["HSET", KEYS.USERS_HASH, key, JSON.stringify(record)]);
    return "redis";
  }
  return "memory";
}

async function deleteUserByEmail(email) {
  const key = normalizeEmail(email);
  delete mem.users[key];
  if (hasRedis()) {
    await redisCmd(["HDEL", KEYS.USERS_HASH, key]);
  }
}

async function listAllUsers() {
  if (hasRedis()) {
    try {
      const flat = await redisCmd(["HGETALL", KEYS.USERS_HASH]);
      if (Array.isArray(flat)) {
        const list = [];
        for (let i = 0; i < flat.length; i += 2) {
          try {
            const obj = JSON.parse(flat[i + 1]);
            if (obj && obj.email) list.push(obj);
          } catch (_) {}
        }
        return list.sort((a, b) => String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
      }
      return [];
    } catch (err) {
      console.warn("[api/auth] Redis HGETALL fallback:", err.message);
    }
  }
  return Object.values(mem.users);
}

async function saveSession(sid, data) {
  mem.sessions[sid] = Object.assign({}, data, { expMs: Date.now() + SESSION_TTL_SEC * 1000 });
  if (hasRedis()) {
    await redisCmd(["SET", `${KEYS.SESS_PREFIX}${sid}`, JSON.stringify(data), "EX", String(SESSION_TTL_SEC)]);
  }
}

async function getSession(sid) {
  if (!sid) return null;
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", `${KEYS.SESS_PREFIX}${sid}`]);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch (_) {}
  }
  const s = mem.sessions[sid];
  if (!s || Number(s.expMs || 0) <= Date.now()) {
    delete mem.sessions[sid];
    return null;
  }
  return s;
}

async function deleteSession(sid) {
  if (!sid) return;
  delete mem.sessions[sid];
  if (hasRedis()) {
    try { await redisCmd(["DEL", `${KEYS.SESS_PREFIX}${sid}`]); } catch (_) {}
  }
}

async function appendAudit(entry) {
  const rec = {
    at: new Date().toISOString(),
    actor: String(entry.actor || "Sistema").slice(0, 120),
    action: String(entry.action || "AUTH_EVENT").slice(0, 60),
    severity: entry.severity || "Info",
    ip: String(entry.ip || ""),
    detail: String(entry.detail || "").slice(0, 260)
  };
  mem.audit.unshift(rec);
  if (mem.audit.length > MAX_AUDIT_LOGS) mem.audit = mem.audit.slice(0, MAX_AUDIT_LOGS);
  if (hasRedis()) {
    try {
      await redisCmd(["LPUSH", KEYS.AUDIT_LIST, JSON.stringify(rec)]);
      await redisCmd(["LTRIM", KEYS.AUDIT_LIST, "0", String(MAX_AUDIT_LOGS - 1)]);
    } catch (_) {}
  }
}

async function readAuditLogs() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.AUDIT_LIST, "0", "99"]);
      if (Array.isArray(arr)) {
        return arr.map((s) => { try { return JSON.parse(s); } catch (_) { return null; } }).filter(Boolean);
      }
    } catch (_) {}
  }
  return mem.audit.slice(0, 100);
}

// =========================================================================
// RATE LIMITING / BLOQUEO CONTRA FUERZA BRUTA
// =========================================================================
async function checkLockout(emailKey, ip) {
  const acctKey = `${KEYS.FAIL_ACCT_PREFIX}${sha256Hex(`${emailKey}|${ip}`).slice(0, 32)}`;
  const ipKey = `${KEYS.FAIL_IP_PREFIX}${sha256Hex(ip).slice(0, 32)}`;

  if (hasRedis()) {
    try {
      const [acctVal, ipVal] = await Promise.all([
        redisCmd(["GET", acctKey]),
        redisCmd(["GET", ipKey])
      ]);
      const acctCount = Number(acctVal || 0);
      const ipCount = Number(ipVal || 0);
      if (acctCount >= MAX_FAILS_EMAIL) {
        const ttl = Number(await redisCmd(["TTL", acctKey])) || FAIL_WINDOW_SEC;
        return { locked: true, retryAfterSec: Math.max(10, ttl), scope: "account" };
      }
      if (ipCount >= MAX_FAILS_IP) {
        const ttl = Number(await redisCmd(["TTL", ipKey])) || FAIL_WINDOW_SEC;
        return { locked: true, retryAfterSec: Math.max(10, ttl), scope: "ip" };
      }
      return { locked: false };
    } catch (_) {}
  }

  const now = Date.now();
  const aRec = mem.fails[acctKey];
  if (aRec && aRec.exp > now && aRec.count >= MAX_FAILS_EMAIL) {
    return { locked: true, retryAfterSec: Math.ceil((aRec.exp - now) / 1000), scope: "account" };
  }
  const iRec = mem.fails[ipKey];
  if (iRec && iRec.exp > now && iRec.count >= MAX_FAILS_IP) {
    return { locked: true, retryAfterSec: Math.ceil((iRec.exp - now) / 1000), scope: "ip" };
  }
  return { locked: false };
}

async function registerFailure(emailKey, ip) {
  const acctKey = `${KEYS.FAIL_ACCT_PREFIX}${sha256Hex(`${emailKey}|${ip}`).slice(0, 32)}`;
  const ipKey = `${KEYS.FAIL_IP_PREFIX}${sha256Hex(ip).slice(0, 32)}`;

  if (hasRedis()) {
    try {
      const a = Number(await redisCmd(["INCR", acctKey]));
      if (a === 1) await redisCmd(["EXPIRE", acctKey, String(FAIL_WINDOW_SEC)]);
      const b = Number(await redisCmd(["INCR", ipKey]));
      if (b === 1) await redisCmd(["EXPIRE", ipKey, String(FAIL_WINDOW_SEC)]);
      return { acctCount: a, ipCount: b };
    } catch (_) {}
  }

  const now = Date.now();
  const bump = (k) => {
    if (!mem.fails[k] || mem.fails[k].exp <= now) {
      mem.fails[k] = { count: 0, exp: now + FAIL_WINDOW_SEC * 1000 };
    }
    mem.fails[k].count += 1;
    return mem.fails[k].count;
  };
  return { acctCount: bump(acctKey), ipCount: bump(ipKey) };
}

async function clearAccountFailures(emailKey, ip) {
  const acctKey = `${KEYS.FAIL_ACCT_PREFIX}${sha256Hex(`${emailKey}|${ip}`).slice(0, 32)}`;
  delete mem.fails[acctKey];
  if (hasRedis()) {
    try { await redisCmd(["DEL", acctKey]); } catch (_) {}
  }
}

// =========================================================================
// BOOTSTRAP INICIAL DEL SUPERADMIN (DESDE VARIABLES DE ENTORNO DE VERCEL)
// =========================================================================
async function ensureBootstrapUsers() {
  const adminEmail = normalizeEmail(cleanEnv("AUTH_ADMIN_EMAIL", ""));
  const adminPass = cleanEnv("AUTH_ADMIN_PASSWORD", "");
  const adminName = cleanEnv("AUTH_ADMIN_NAME", "Administrador Principal");

  if (adminEmail && isValidEmail(adminEmail) && adminPass && adminPass.length >= 8) {
    const existing = await getUserByEmail(adminEmail);
    if (!existing) {
      await saveUser({
        id: `usr-${crypto.randomBytes(6).toString("hex")}`,
        name: adminName,
        email: adminEmail,
        role: "SuperAdmin",
        area: "Operaciones",
        status: "Activo",
        passwordHash: hashPassword(adminPass),
        mustChangePassword: false,
        tokenVersion: 1,
        createdAt: new Date().toISOString(),
        lastAccess: "Nunca"
      });
      await appendAudit({
        actor: "Bootstrap Vercel",
        action: "ADMIN_SEEDED",
        severity: "Info",
        detail: `SuperAdmin inicial creado desde variables de entorno: ${adminEmail}`
      });
    }
  }

  // Lista opcional extra de usuarios iniciales en JSON: AUTH_ALLOWED_USERS='[{"name":"...","email":"...","password":"...","role":"...","area":"..."}]'
  const extraRaw = cleanEnv("AUTH_ALLOWED_USERS", "");
  if (extraRaw) {
    try {
      const parsed = JSON.parse(extraRaw);
      if (Array.isArray(parsed)) {
        for (const item of parsed.slice(0, 50)) {
          const em = normalizeEmail(item && item.email);
          const pw = String((item && item.password) || "");
          if (!em || !isValidEmail(em) || pw.length < 8) continue;
          const exists = await getUserByEmail(em);
          if (exists) continue;
          const role = ALLOWED_ROLES.has(item.role) ? item.role : "Agente Soporte";
          const area = ALLOWED_AREAS.has(item.area) ? item.area : "Soporte";
          await saveUser({
            id: `usr-${crypto.randomBytes(6).toString("hex")}`,
            name: String(item.name || em.split("@")[0]).slice(0, 80),
            email: em,
            role,
            area,
            status: "Activo",
            passwordHash: hashPassword(pw),
            mustChangePassword: Boolean(item.mustChangePassword !== false),
            tokenVersion: 1,
            createdAt: new Date().toISOString(),
            lastAccess: "Nunca"
          });
        }
      }
    } catch (_) {}
  }
}

async function authenticateRequest(req) {
  const token = extractToken(req);
  if (!token) return null;
  const payload = verifySignedToken(token);
  if (!payload || !payload.sub || !payload.sid) return null;

  const [session, user] = await Promise.all([
    getSession(payload.sid),
    getUserByEmail(payload.sub)
  ]);
  if (!session || !user) return null;
  if (user.status !== "Activo") return null;
  if (Number(user.tokenVersion || 1) !== Number(payload.tv || 0)) return null;
  if (session.email !== user.email) return null;

  return { user, session, sid: payload.sid, token };
}

function issueSessionResponse(req, res, user) {
  const sid = crypto.randomBytes(24).toString("base64url");
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + SESSION_TTL_SEC;
  const payload = {
    sid,
    sub: user.email,
    uid: user.id,
    role: user.role,
    area: user.area,
    tv: Number(user.tokenVersion || 1),
    iat: nowSec,
    exp: expSec
  };
  const token = signToken(payload);
  setSessionCookie(req, res, token);
  return { sid, token, expiresAt: new Date(expSec * 1000).toISOString() };
}

// =========================================================================
// HANDLER PRINCIPAL
// =========================================================================
export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const cfg = isServerConfigured();
  const action = String((req.query && req.query.action) || "").trim().toLowerCase();
  const ip = getClientIp(req);

  if (req.method === "GET") {
    if (action === "status") {
      let userCount = 0;
      if (cfg.ok) {
        try {
          await ensureBootstrapUsers();
          userCount = (await listAllUsers()).length;
        } catch (_) {}
      }
      return res.status(cfg.ok ? 200 : 503).json({
        ok: cfg.ok,
        configured: cfg.ok,
        missing: cfg.missing,
        persistence: hasRedis() ? "redis" : "memory",
        hasAllowlistUsers: userCount > 0,
        sessionTtlSec: SESSION_TTL_SEC
      });
    }

    if (!cfg.ok) {
      return res.status(503).json({
        ok: false,
        code: "AUTH_NOT_CONFIGURED",
        error: `Configura en Vercel: ${cfg.missing.join(", ")}`,
        missing: cfg.missing
      });
    }

    await ensureBootstrapUsers();
    const auth = await authenticateRequest(req);

    if (action === "me") {
      if (!auth) {
        return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida o expirada." });
      }
      return res.status(200).json({
        ok: true,
        user: sanitizePublicUser(auth.user),
        persistence: hasRedis() ? "redis" : "memory"
      });
    }

    if (action === "users") {
      if (!auth) return res.status(401).json({ ok: false, error: "No autenticado." });
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Permisos insuficientes (requiere SuperAdmin o Admin Empresa)." });
      }
      const users = (await listAllUsers()).map(sanitizePublicUser);
      return res.status(200).json({
        ok: true,
        users,
        persistence: hasRedis() ? "redis" : "memory"
      });
    }

    if (action === "audit_log") {
      if (!auth) return res.status(401).json({ ok: false, error: "No autenticado." });
      if (!ADMIN_ROLES.has(auth.user.role) && auth.user.role !== "Supervisor") {
        return res.status(403).json({ ok: false, error: "Permisos insuficientes para ver auditoría." });
      }
      const logs = await readAuditLogs();
      return res.status(200).json({ ok: true, logs });
    }

    return res.status(400).json({ ok: false, error: "Acción GET no válida." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Solicitud rechazada por política de seguridad (Origin/CSRF)." });
    }
    if (!cfg.ok) {
      return res.status(503).json({
        ok: false,
        code: "AUTH_NOT_CONFIGURED",
        error: `Configura en Vercel: ${cfg.missing.join(", ")}`,
        missing: cfg.missing
      });
    }

    await ensureBootstrapUsers();
    const body = await readBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();

    // Registro público deshabilitado permanentemente (solo lista blanca administrada)
    if (postAction === "register") {
      return res.status(403).json({
        ok: false,
        code: "SELF_REGISTER_DISABLED",
        error: "El registro público está deshabilitado. Solicita acceso a un administrador."
      });
    }

    if (postAction === "login") {
      const email = normalizeEmail(body.email);
      const password = String(body.password || "");
      if (!email || !isValidEmail(email) || !password) {
        return res.status(400).json({ ok: false, error: "Ingresa un correo y contraseña válidos." });
      }

      const lock = await checkLockout(email, ip);
      if (lock.locked) {
        return res.status(429).json({
          ok: false,
          code: "LOCKED_OUT",
          retryAfterSec: lock.retryAfterSec,
          error: `Demasiados intentos fallidos. Acceso bloqueado temporalmente por ${Math.ceil(lock.retryAfterSec / 60)} min.`
        });
      }

      const allUsers = await listAllUsers();
      if (allUsers.length === 0) {
        return res.status(503).json({
          ok: false,
          code: "NO_USERS_SEEDED",
          error: "Aún no hay usuarios permitidos. Define AUTH_ADMIN_EMAIL y AUTH_ADMIN_PASSWORD en Vercel."
        });
      }

      const user = await getUserByEmail(email);
      const pwValid = user
        ? verifyPassword(password, user.passwordHash)
        : verifyPassword(password, DUMMY_HASH) && false;

      if (!user || !pwValid) {
        const failInfo = await registerFailure(email, ip);
        await appendAudit({
          actor: email,
          action: "LOGIN_FAILED",
          severity: failInfo.acctCount >= MAX_FAILS_EMAIL ? "Crítico" : "Advertencia",
          ip,
          detail: !user
            ? `Intento de ingreso con correo NO autorizado (${email}).`
            : `Contraseña incorrecta para ${email} (intento ${failInfo.acctCount}/${MAX_FAILS_EMAIL}).`
        });
        return res.status(401).json({
          ok: false,
          code: "INVALID_CREDENTIALS",
          error: "Credenciales inválidas o usuario no autorizado."
        });
      }

      if (user.status !== "Activo") {
        await appendAudit({
          actor: email,
          action: "LOGIN_BLOCKED_STATUS",
          severity: "Crítico",
          ip,
          detail: `Intento de ingreso de cuenta en estado "${user.status}".`
        });
        return res.status(403).json({
          ok: false,
          code: "ACCOUNT_DISABLED",
          error: "Tu cuenta se encuentra suspendida o sin autorización. Contacta al administrador."
        });
      }

      await clearAccountFailures(email, ip);
      user.lastAccess = new Date().toISOString();
      user.lastIp = ip;
      await saveUser(user);

      const sess = issueSessionResponse(req, res, user);
      await saveSession(sess.sid, { email: user.email, uid: user.id, ip, createdAt: new Date().toISOString() });

      await appendAudit({
        actor: `${user.name} (${user.role})`,
        action: "LOGIN_OK",
        severity: "Info",
        ip,
        detail: `Inicio de sesión verificado en servidor para ${user.email}.`
      });

      return res.status(200).json({
        ok: true,
        user: sanitizePublicUser(user),
        expiresAt: sess.expiresAt,
        persistence: hasRedis() ? "redis" : "memory"
      });
    }

    if (postAction === "logout") {
      const auth = await authenticateRequest(req);
      if (auth) {
        await deleteSession(auth.sid);
        await appendAudit({
          actor: `${auth.user.name} (${auth.user.role})`,
          action: "LOGOUT",
          severity: "Info",
          ip,
          detail: `Sesión cerrada para ${auth.user.email}.`
        });
      }
      clearSessionCookie(req, res);
      return res.status(200).json({ ok: true });
    }

    // Rutas que requieren sesión válida
    const auth = await authenticateRequest(req);
    if (!auth) {
      return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión expirada o revocada. Inicia sesión nuevamente." });
    }

    if (postAction === "change_password") {
      const currentPw = String(body.currentPassword || "");
      const newPw = String(body.newPassword || "");
      if (!verifyPassword(currentPw, auth.user.passwordHash)) {
        return res.status(401).json({ ok: false, error: "La contraseña actual no es correcta." });
      }
      const policyErr = validateStrongPassword(newPw);
      if (policyErr) return res.status(400).json({ ok: false, error: policyErr });
      if (currentPw === newPw) {
        return res.status(400).json({ ok: false, error: "La nueva contraseña debe ser diferente a la actual." });
      }

      auth.user.passwordHash = hashPassword(newPw);
      auth.user.mustChangePassword = false;
      auth.user.tokenVersion = Number(auth.user.tokenVersion || 1) + 1;
      await saveUser(auth.user);
      await deleteSession(auth.sid);

      // Emitir sesión fresca para mantener conectado al usuario en este dispositivo mientras invalida las demás
      const fresh = issueSessionResponse(req, res, auth.user);
      await saveSession(fresh.sid, { email: auth.user.email, uid: auth.user.id, ip, createdAt: new Date().toISOString() });

      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "PASSWORD_CHANGED",
        severity: "Advertencia",
        ip,
        detail: `Contraseña actualizada y sesiones previas invalidadas para ${auth.user.email}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(auth.user), expiresAt: fresh.expiresAt });
    }

    // A partir de aquí: solo SuperAdmin o Admin Empresa
    if (!ADMIN_ROLES.has(auth.user.role)) {
      return res.status(403).json({ ok: false, error: "Acción restringida a SuperAdmin o Admin Empresa." });
    }

    if (postAction === "create_user") {
      const name = String(body.name || "").trim().slice(0, 80);
      const email = normalizeEmail(body.email);
      const role = String(body.role || "Agente Soporte");
      const area = String(body.area || "Soporte");
      const tempPassword = String(body.tempPassword || "");

      if (!name || !isValidEmail(email)) {
        return res.status(400).json({ ok: false, error: "Nombre y correo válidos son obligatorios." });
      }
      if (!ALLOWED_ROLES.has(role)) return res.status(400).json({ ok: false, error: "Rol no permitido." });
      if (!ALLOWED_AREAS.has(area)) return res.status(400).json({ ok: false, error: "Área no permitida." });
      if (role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede crear otro SuperAdmin." });
      }
      const pwErr = validateStrongPassword(tempPassword);
      if (pwErr) return res.status(400).json({ ok: false, error: `Contraseña temporal inválida: ${pwErr}` });

      if (await getUserByEmail(email)) {
        return res.status(409).json({ ok: false, error: "Ya existe un usuario registrado con ese correo." });
      }

      const newUser = {
        id: `usr-${crypto.randomBytes(6).toString("hex")}`,
        name,
        email,
        role,
        area,
        status: "Activo",
        passwordHash: hashPassword(tempPassword),
        mustChangePassword: true,
        tokenVersion: 1,
        createdAt: new Date().toISOString(),
        lastAccess: "Nunca"
      };
      await saveUser(newUser);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "USER_CREATED",
        severity: "Info",
        ip,
        detail: `Usuario autorizado añadido: ${name} <${email}> (${role} · ${area}).`
      });
      return res.status(201).json({ ok: true, user: sanitizePublicUser(newUser) });
    }

    if (postAction === "update_user") {
      const targetEmail = normalizeEmail(body.email);
      const target = await getUserByEmail(targetEmail);
      if (!target) return res.status(404).json({ ok: false, error: "Usuario no encontrado." });
      if (target.role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede editar a otro SuperAdmin." });
      }
      const name = String(body.name || target.name).trim().slice(0, 80);
      const role = String(body.role || target.role);
      const area = String(body.area || target.area);
      if (!ALLOWED_ROLES.has(role) || !ALLOWED_AREAS.has(area)) {
        return res.status(400).json({ ok: false, error: "Rol o área inválidos." });
      }
      if (role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "No puedes otorgar el rol SuperAdmin." });
      }
      target.name = name;
      target.role = role;
      target.area = area;
      await saveUser(target);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "USER_UPDATED",
        severity: "Info",
        ip,
        detail: `Usuario actualizado: ${target.email} → ${role} / ${area}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(target) });
    }

    if (postAction === "set_status") {
      const targetEmail = normalizeEmail(body.email);
      const nextStatus = body.status === "Suspendido" ? "Suspendido" : "Activo";
      const target = await getUserByEmail(targetEmail);
      if (!target) return res.status(404).json({ ok: false, error: "Usuario no encontrado." });
      if (target.email === auth.user.email && nextStatus !== "Activo") {
        return res.status(400).json({ ok: false, error: "No puedes suspender tu propia cuenta activa." });
      }
      if (target.role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede suspender a otro SuperAdmin." });
      }
      target.status = nextStatus;
      if (nextStatus !== "Activo") {
        target.tokenVersion = Number(target.tokenVersion || 1) + 1;
      }
      await saveUser(target);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: nextStatus === "Suspendido" ? "USER_SUSPENDED" : "USER_REACTIVATED",
        severity: nextStatus === "Suspendido" ? "Crítico" : "Info",
        ip,
        detail: `Estado de ${target.email} cambiado a ${nextStatus}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(target) });
    }

    if (postAction === "revoke_sessions") {
      const targetEmail = normalizeEmail(body.email);
      const target = await getUserByEmail(targetEmail);
      if (!target) return res.status(404).json({ ok: false, error: "Usuario no encontrado." });
      if (target.role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede revocar sesiones de otro SuperAdmin." });
      }
      target.tokenVersion = Number(target.tokenVersion || 1) + 1;
      await saveUser(target);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "SESSIONS_REVOKED",
        severity: "Crítico",
        ip,
        detail: `Todas las sesiones activas fueron revocadas para ${target.email}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(target) });
    }

    if (postAction === "reset_password") {
      const targetEmail = normalizeEmail(body.email);
      const tempPassword = String(body.tempPassword || "");
      const target = await getUserByEmail(targetEmail);
      if (!target) return res.status(404).json({ ok: false, error: "Usuario no encontrado." });
      if (target.role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede resetear a otro SuperAdmin." });
      }
      const pwErr = validateStrongPassword(tempPassword);
      if (pwErr) return res.status(400).json({ ok: false, error: pwErr });
      target.passwordHash = hashPassword(tempPassword);
      target.mustChangePassword = true;
      target.status = "Activo";
      target.tokenVersion = Number(target.tokenVersion || 1) + 1;
      await saveUser(target);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "ADMIN_PASSWORD_RESET",
        severity: "Advertencia",
        ip,
        detail: `Contraseña temporal emitida (cambio obligatorio) para ${target.email}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(target) });
    }

    if (postAction === "delete_user") {
      const targetEmail = normalizeEmail(body.email);
      const target = await getUserByEmail(targetEmail);
      if (!target) return res.status(404).json({ ok: false, error: "Usuario no encontrado." });
      if (target.email === auth.user.email) {
        return res.status(400).json({ ok: false, error: "No puedes eliminar tu propia cuenta activa." });
      }
      if (target.role === "SuperAdmin" && auth.user.role !== "SuperAdmin") {
        return res.status(403).json({ ok: false, error: "Solo un SuperAdmin puede eliminar a otro SuperAdmin." });
      }
      if (target.role === "SuperAdmin") {
        const all = await listAllUsers();
        const activeSupers = all.filter((u) => u.role === "SuperAdmin" && u.status === "Activo" && u.email !== target.email);
        if (activeSupers.length === 0) {
          return res.status(400).json({ ok: false, error: "No puedes eliminar el último SuperAdmin activo." });
        }
      }
      await deleteUserByEmail(targetEmail);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "USER_DELETED",
        severity: "Crítico",
        ip,
        detail: `Usuario removido de la lista blanca: ${targetEmail}.`
      });
      return res.status(200).json({ ok: true, deleted: targetEmail });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
