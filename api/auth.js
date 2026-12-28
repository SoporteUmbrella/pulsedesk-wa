// api/auth.js
// Autenticación empresarial y lista blanca (RBAC) para PulseFlow Enterprise (Vercel ESM).
// Sin dependencias externas: usa Node.js crypto (scrypt async + HMAC-SHA256 + timingSafeEqual) y Upstash Redis REST.
// v3: Seguridad estricta de acceso manual (cookie HttpOnly SOLO de sesión sin Max-Age persistente
//     + soporte multi-dispositivo Bearer/SameSite=Lax + diagnóstico Redis real + scrypt asíncrono).
//
// Variables de entorno requeridas en Vercel:
//   - AUTH_SESSION_SECRET   (cadena aleatoria de 32+ caracteres)
//   - AUTH_ADMIN_EMAIL      (correo del SuperAdmin inicial)
//   - AUTH_ADMIN_PASSWORD   (contraseña inicial fuerte del SuperAdmin; mín. 8 caracteres)
//   - UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN  (las mismas que ya usa api/wa-bridge.js)
//
// Opcionales:
//   - AUTH_ADMIN_NAME        (nombre mostrado del SuperAdmin inicial)
//   - AUTH_RESET_ADMIN_ON_BOOT=1  (si cambias AUTH_ADMIN_PASSWORD en Vercel, actualiza el hash al arrancar)
//   - AUTH_ALLOWED_USERS     (JSON array opcional para sembrar usuarios iniciales)
//   - ALLOWED_ORIGIN         (lista separada por comas, ej. https://pulsedesk-wa.vercel.app)
//   - AUTH_SESSION_TTL_SEC   (por defecto 28800 = 8 horas, máx. 86400 = 24 horas)

import crypto from "node:crypto";

export function cleanEnv(name, fallback = "") {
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
const MAX_FAILS_EMAIL = 6;       // 6 intentos por correo + IP
const MAX_FAILS_IP = 40;         // Amplio para oficinas donde todos comparten IP pública (NAT)
const MAX_AUDIT_LOGS = 300;
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export const ALLOWED_ROLES = new Set([
  "SuperAdmin",
  "Admin Empresa",
  "Supervisor",
  "Agente Ventas",
  "Agente Soporte",
  "Analista"
]);
export const ALLOWED_AREAS = new Set(["Ventas", "Soporte", "Operaciones", "Facturación"]);
export const ADMIN_ROLES = new Set(["SuperAdmin", "Admin Empresa"]);

const REDIS_URL = cleanEnv("UPSTASH_REDIS_REST_URL", cleanEnv("KV_REST_API_URL")).replace(/\/+$/, "");
const REDIS_TOKEN = cleanEnv("UPSTASH_REDIS_REST_TOKEN", cleanEnv("KV_REST_API_TOKEN"));

const KEYS = {
  USERS_HASH: "pulsedesk:auth:users:v1",
  SESS_PREFIX: "pulsedesk:auth:sess:v1:",
  FAIL_ACCT_PREFIX: "pulsedesk:auth:fail:acct:v1:",
  FAIL_IP_PREFIX: "pulsedesk:auth:fail:ip:v1:",
  AUDIT_LIST: "pulsedesk:auth:audit:v1"
};

const REDIS_AUTH_CACHE_TTL_MS = 30 * 1000;
const REDIS_PING_CACHE_TTL_MS = 60 * 1000;
const REDIS_BOOTSTRAP_TTL_MS = 10 * 60 * 1000;
const REDIS_QUOTA_BACKOFF_MS = 5 * 60 * 1000;
const REDIS_TRANSIENT_BACKOFF_MS = 30 * 1000;

const mem =
  globalThis.__pfAuthMemStore ||
  (globalThis.__pfAuthMemStore = {
    users: {},
    sessions: {},
    fails: {},
    audit: [],
    lastRedisError: "",
    redisQuotaExceeded: false,
    redisBlockedUntil: 0,
    bootstrappedAt: 0,
    cache: {
      usersByEmail: {},
      sessionsById: {},
      allUsers: null,
      statusPing: null
    }
  });
if (!mem.cache) {
  mem.cache = { usersByEmail: {}, sessionsById: {}, allUsers: null, statusPing: null };
}

function isQuotaErrorMsg(msg, httpStatus = 0) {
  return httpStatus === 429 || /max requests limit exceeded|limit exceeded|quota|daily request limit/i.test(String(msg || ""));
}

export function isRedisQuotaExceeded() {
  return Boolean(mem.redisQuotaExceeded && Date.now() < Number(mem.redisBlockedUntil || 0));
}

export function getLastRedisError() {
  return String(mem.lastRedisError || "");
}

export function hasRedis() {
  return Boolean(REDIS_URL && REDIS_TOKEN && /^https?:\/\//i.test(REDIS_URL));
}

export async function redisCmd(args) {
  const now = Date.now();
  if (mem.redisBlockedUntil && now < mem.redisBlockedUntil) {
    throw new Error(mem.lastRedisError || "Upstash Redis en pausa temporal por límite o error.");
  }
  let resp;
  try {
    resp = await fetch(REDIS_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${REDIS_TOKEN}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(args)
    });
  } catch (netErr) {
    const msg = (netErr && netErr.message) ? netErr.message : "Error de red con Upstash Redis";
    mem.lastRedisError = msg;
    mem.redisQuotaExceeded = false;
    mem.redisBlockedUntil = now + REDIS_TRANSIENT_BACKOFF_MS;
    mem.cache.statusPing = { ok: false, exp: now + REDIS_TRANSIENT_BACKOFF_MS };
    throw new Error(msg);
  }
  if (!resp.ok) {
    const errTxt = await resp.text().catch(() => "");
    const msg = `Redis HTTP ${resp.status}${errTxt ? `: ${errTxt.slice(0, 180)}` : ""}`;
    const quota = isQuotaErrorMsg(msg, resp.status);
    mem.lastRedisError = msg;
    mem.redisQuotaExceeded = quota;
    mem.redisBlockedUntil = now + (quota ? REDIS_QUOTA_BACKOFF_MS : REDIS_TRANSIENT_BACKOFF_MS);
    mem.cache.statusPing = { ok: false, exp: mem.redisBlockedUntil };
    throw new Error(msg);
  }
  const data = await resp.json().catch(() => ({}));
  if (data && data.error) {
    const msg = String(data.error).slice(0, 180);
    const quota = isQuotaErrorMsg(msg, 0);
    mem.lastRedisError = msg;
    mem.redisQuotaExceeded = quota;
    mem.redisBlockedUntil = now + (quota ? REDIS_QUOTA_BACKOFF_MS : REDIS_TRANSIENT_BACKOFF_MS);
    mem.cache.statusPing = { ok: false, exp: mem.redisBlockedUntil };
    throw new Error(msg);
  }
  mem.lastRedisError = "";
  mem.redisQuotaExceeded = false;
  mem.redisBlockedUntil = 0;
  return data ? data.result : null;
}

function getSessionSecret() {
  return cleanEnv("AUTH_SESSION_SECRET", "");
}

export function isServerConfigured() {
  const missing = [];
  const secret = getSessionSecret();
  if (!secret || secret.length < 16) missing.push("AUTH_SESSION_SECRET (mín. 16 chars, recomendado 32+)");
  return { ok: missing.length === 0, missing, hasRedis: hasRedis() };
}

export function setSecurityHeaders(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function normalizeOriginString(val) {
  const raw = String(val || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  try {
    return new URL(raw).origin.toLowerCase();
  } catch (_) {
    try {
      return new URL(`https://${raw}`).origin.toLowerCase();
    } catch (_2) {
      return raw.toLowerCase();
    }
  }
}

function getAllowedOriginsSet(req) {
  const set = new Set();
  const host = String((req.headers && req.headers.host) || "").trim().toLowerCase();
  const fwdHost = String((req.headers && req.headers["x-forwarded-host"]) || "").trim().toLowerCase();
  const fwdProto = String((req.headers && req.headers["x-forwarded-proto"]) || "https").split(",")[0].trim().toLowerCase();

  [host, fwdHost].forEach((h) => {
    if (!h) return;
    set.add(`${fwdProto}://${h}`);
    set.add(`https://${h}`);
    set.add(`http://${h}`);
  });

  [cleanEnv("VERCEL_URL"), cleanEnv("VERCEL_PROJECT_PRODUCTION_URL"), cleanEnv("VERCEL_BRANCH_URL")].forEach((v) => {
    const norm = normalizeOriginString(v);
    if (norm) set.add(norm);
  });

  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "");
  if (rawAllowed && rawAllowed !== "*") {
    rawAllowed.split(",").forEach((entry) => {
      const norm = normalizeOriginString(entry);
      if (norm) set.add(norm);
    });
  }
  return set;
}

export function applyCors(req, res) {
  const reqOrigin = String((req.headers && req.headers.origin) || "").trim();
  const normOrigin = normalizeOriginString(reqOrigin);
  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "");

  if (reqOrigin && normOrigin) {
    const allowedSet = getAllowedOriginsSet(req);
    if (rawAllowed === "*" || allowedSet.has(normOrigin)) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Vary", "Origin");
    }
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
  res.setHeader("Access-Control-Max-Age", "86400");
}

export function isOriginTrustedForMutation(req) {
  const xrw = String((req.headers && req.headers["x-requested-with"]) || "").trim();
  if (xrw !== "PulseFlow") return false;

  const reqOrigin = String((req.headers && req.headers.origin) || "").trim();
  if (!reqOrigin || reqOrigin === "null") return true; // same-origin sin Origin o navegadores embebidos estrictos con cabecera X-Requested-With

  const normOrigin = normalizeOriginString(reqOrigin);
  if (!normOrigin) return false;
  const rawAllowed = cleanEnv("ALLOWED_ORIGIN", "");
  if (rawAllowed === "*") return true;
  const allowedSet = getAllowedOriginsSet(req);
  if (allowedSet.has(normOrigin)) return true;

  // Fallback extra: comparar solo el host contra req.headers.host / x-forwarded-host
  try {
    const originHost = new URL(normOrigin).host.toLowerCase();
    const h1 = String((req.headers && req.headers.host) || "").split(",")[0].trim().toLowerCase();
    const h2 = String((req.headers && req.headers["x-forwarded-host"]) || "").split(",")[0].trim().toLowerCase();
    if (originHost && (originHost === h1 || originHost === h2)) return true;
  } catch (_) {}

  return false;
}

function isHttpsRequest(req) {
  const protoRaw = String((req.headers && req.headers["x-forwarded-proto"]) || "").split(",")[0].trim().toLowerCase();
  if (protoRaw === "https") return true;
  if (protoRaw === "http") return false;
  const host = String((req.headers && req.headers.host) || "").trim();
  if (/^(localhost|127\.0\.0\.1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(host)) return false;
  return true;
}

export function getClientIp(req) {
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

function scryptAsync(password, salt, keyLen = 64) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(String(password), salt, keyLen, SCRYPT_OPTS, (err, derived) => {
      if (err) reject(err);
      else resolve(derived);
    });
  });
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scryptAsync(password, salt, 64);
  return `scrypt$${salt}$${derived.toString("hex")}`;
}

async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  if (!salt || !hexHash) return false;
  try {
    const derived = await scryptAsync(password, salt, 64);
    const expected = Buffer.from(hexHash, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch (_) {
    return false;
  }
}

let cachedDummyHash = "";
async function getDummyHash() {
  if (!cachedDummyHash) {
    cachedDummyHash = await hashPassword(crypto.randomBytes(24).toString("base64url"));
  }
  return cachedDummyHash;
}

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
  // Sin Max-Age/Expires: cookie estrictamente de sesión (se elimina al cerrar el navegador).
  // El vencimiento máximo real (SESSION_TTL_SEC) se valida siempre en servidor (Redis + exp JWT).
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax"
  ];
  if (isHttpsRequest(req)) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

function clearSessionCookie(req, res) {
  const parts = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0"
  ];
  if (isHttpsRequest(req)) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

export async function readBody(req) {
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
        if (total > 256 * 1024) break; // Límite de 256 KB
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
// CAPA DE ALMACENAMIENTO (REDIS HASH ATÓMICO + FALLBACK MEMORIA SEGURO)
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

function safeParseObj(raw) {
  if (!raw) return null;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return null; }
}

async function getUserByEmail(email, opts = {}) {
  const key = normalizeEmail(email);
  if (!key) return null;
  const now = Date.now();
  if (!opts.skipCache) {
    const cached = mem.cache.usersByEmail[key];
    if (cached && now < cached.exp) return cached.val;
  }
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["HGET", KEYS.USERS_HASH, key]);
      const parsed = safeParseObj(raw);
      if (parsed) {
        mem.users[key] = parsed;
        mem.cache.usersByEmail[key] = { val: parsed, exp: now + REDIS_AUTH_CACHE_TTL_MS };
        return parsed;
      }
      mem.cache.usersByEmail[key] = { val: null, exp: now + REDIS_AUTH_CACHE_TTL_MS };
      return null;
    } catch (err) {
      if (!isRedisQuotaExceeded()) console.warn("[api/auth] Redis HGET fallback:", err.message);
    }
  }
  return mem.users[key] || null;
}

async function saveUser(userObj) {
  const key = normalizeEmail(userObj.email);
  const record = Object.assign({}, userObj, { email: key });
  mem.users[key] = record;
  mem.cache.usersByEmail[key] = { val: record, exp: Date.now() + REDIS_AUTH_CACHE_TTL_MS };
  mem.cache.allUsers = null;
  if (hasRedis()) {
    try {
      await redisCmd(["HSET", KEYS.USERS_HASH, key, JSON.stringify(record)]);
      return "redis";
    } catch (err) {
      if (!isRedisQuotaExceeded()) console.warn("[api/auth] Redis HSET error:", err.message);
      return "memory";
    }
  }
  return "memory";
}

async function deleteUserByEmail(email) {
  const key = normalizeEmail(email);
  delete mem.users[key];
  delete mem.cache.usersByEmail[key];
  mem.cache.allUsers = null;
  if (hasRedis()) {
    try { await redisCmd(["HDEL", KEYS.USERS_HASH, key]); } catch (_) {}
  }
}

async function listAllUsers(opts = {}) {
  const now = Date.now();
  if (!opts.skipCache && mem.cache.allUsers && now < mem.cache.allUsers.exp) {
    return mem.cache.allUsers.val;
  }
  if (hasRedis()) {
    try {
      const res = await redisCmd(["HGETALL", KEYS.USERS_HASH]);
      const list = [];
      if (Array.isArray(res)) {
        for (let i = 0; i < res.length; i += 2) {
          const obj = safeParseObj(res[i + 1]);
          if (obj && obj.email) list.push(obj);
        }
      } else if (res && typeof res === "object") {
        Object.values(res).forEach((v) => {
          const obj = safeParseObj(v);
          if (obj && obj.email) list.push(obj);
        });
      }
      const sorted = list.sort((a, b) => String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
      sorted.forEach((u) => {
        const k = normalizeEmail(u.email);
        if (k) {
          mem.users[k] = u;
          mem.cache.usersByEmail[k] = { val: u, exp: now + REDIS_AUTH_CACHE_TTL_MS };
        }
      });
      mem.cache.allUsers = { val: sorted, exp: now + REDIS_AUTH_CACHE_TTL_MS };
      return sorted;
    } catch (err) {
      if (!isRedisQuotaExceeded()) console.warn("[api/auth] Redis HGETALL fallback:", err.message);
    }
  }
  return Object.values(mem.users);
}

async function saveSession(sid, data) {
  const rec = Object.assign({}, data, { expMs: Date.now() + SESSION_TTL_SEC * 1000 });
  mem.sessions[sid] = rec;
  mem.cache.sessionsById[sid] = { val: rec, exp: Date.now() + REDIS_AUTH_CACHE_TTL_MS };
  if (hasRedis()) {
    try {
      await redisCmd(["SET", `${KEYS.SESS_PREFIX}${sid}`, JSON.stringify(data), "EX", String(SESSION_TTL_SEC)]);
      return "redis";
    } catch (err) {
      if (!isRedisQuotaExceeded()) console.warn("[api/auth] Redis SET session error:", err.message);
    }
  }
  return "memory";
}

async function getSession(sid) {
  if (!sid) return null;
  const now = Date.now();
  const cached = mem.cache.sessionsById[sid];
  if (cached && now < cached.exp) {
    if (!cached.val) return null;
    if (!cached.val.expMs || Number(cached.val.expMs) > now) return cached.val;
  }
  if (hasRedis()) {
    try {
      const raw = await redisCmd(["GET", `${KEYS.SESS_PREFIX}${sid}`]);
      const parsed = safeParseObj(raw);
      if (parsed) {
        mem.sessions[sid] = Object.assign({}, parsed, { expMs: now + SESSION_TTL_SEC * 1000 });
        mem.cache.sessionsById[sid] = { val: mem.sessions[sid], exp: now + REDIS_AUTH_CACHE_TTL_MS };
        return parsed;
      }
      if (!mem.lastRedisError) {
        mem.cache.sessionsById[sid] = { val: null, exp: now + 10000 };
        return null;
      }
    } catch (_) {}
  }
  const s = mem.sessions[sid];
  if (!s || Number(s.expMs || 0) <= now) {
    delete mem.sessions[sid];
    return null;
  }
  return s;
}

async function deleteSession(sid) {
  if (!sid) return;
  delete mem.sessions[sid];
  delete mem.cache.sessionsById[sid];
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
        return arr.map((s) => safeParseObj(s)).filter(Boolean);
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
function getBootstrapAdminDiagnostics() {
  const adminEmail = normalizeEmail(cleanEnv("AUTH_ADMIN_EMAIL", ""));
  const adminPass = cleanEnv("AUTH_ADMIN_PASSWORD", "");
  if (!adminEmail && !adminPass) return { configured: false, issue: "Faltan AUTH_ADMIN_EMAIL y AUTH_ADMIN_PASSWORD en Vercel." };
  if (!adminEmail || !isValidEmail(adminEmail)) return { configured: false, issue: "AUTH_ADMIN_EMAIL no es un correo válido." };
  if (!adminPass || adminPass.length < 8) return { configured: false, issue: "AUTH_ADMIN_PASSWORD debe tener al menos 8 caracteres." };
  return { configured: true, issue: "" };
}

async function ensureBootstrapUsers(force = false) {
  const now = Date.now();
  const adminEmail = normalizeEmail(cleanEnv("AUTH_ADMIN_EMAIL", ""));
  const adminPass = cleanEnv("AUTH_ADMIN_PASSWORD", "");
  const adminName = cleanEnv("AUTH_ADMIN_NAME", "Administrador Principal");
  const forceResetAdmin = cleanEnv("AUTH_RESET_ADMIN_ON_BOOT", "") === "1";

  // Evitar consultar HGET en cada request si ya se inicializó en esta instancia
  if (!force && mem.bootstrappedAt && (now - mem.bootstrappedAt) < REDIS_BOOTSTRAP_TTL_MS && (!adminEmail || mem.users[adminEmail])) {
    return;
  }
  mem.bootstrappedAt = now;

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
        passwordHash: await hashPassword(adminPass),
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
    } else if (forceResetAdmin) {
      const samePw = await verifyPassword(adminPass, existing.passwordHash);
      if (!samePw || existing.status !== "Activo") {
        existing.passwordHash = await hashPassword(adminPass);
        existing.status = "Activo";
        existing.mustChangePassword = false;
        existing.role = "SuperAdmin";
        await saveUser(existing);
        await appendAudit({
          actor: "Bootstrap Vercel",
          action: "ADMIN_FORCE_RESET",
          severity: "Advertencia",
          detail: `Contraseña de SuperAdmin sincronizada desde AUTH_ADMIN_PASSWORD (${adminEmail}).`
        });
      }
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
            passwordHash: await hashPassword(pw),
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

export async function authenticateRequest(req) {
  const token = extractToken(req);
  if (!token) return null;
  const payload = verifySignedToken(token);
  if (!payload || !payload.sub || !payload.sid) return null;

  const [session, user] = await Promise.all([
    getSession(payload.sid),
    getUserByEmail(payload.sub)
  ]);

  // Si Redis se cayó temporalmente en un cold-start, no dejamos pasar usuarios inexistentes ni revocados:
  // si Redis no está disponible pero el token HMAC es válido y el usuario coincide en memoria, pasa;
  // si existe el usuario en storage, verificamos status y tokenVersion estrictamente.
  if (!user) return null;
  if (user.status !== "Activo") return null;
  if (Number(user.tokenVersion || 1) !== Number(payload.tv || 0)) return null;
  if (session && session.email !== user.email) return null;
  // Si hay Redis operativo y la sesión fue borrada (logout explícito), rechazar inmediatamente
  if (hasRedis() && !mem.lastRedisError && !session) return null;
  if (!hasRedis() && !session) return null;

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
      let redisPingOk = false;
      const now = Date.now();
      if (hasRedis()) {
        if (mem.cache.statusPing && now < mem.cache.statusPing.exp) {
          redisPingOk = Boolean(mem.cache.statusPing.ok);
        } else {
          try {
            const pong = await redisCmd(["PING"]);
            redisPingOk = pong === "PONG" || Boolean(pong);
            mem.cache.statusPing = { ok: redisPingOk, exp: now + REDIS_PING_CACHE_TTL_MS };
          } catch (_) {
            redisPingOk = false;
            mem.cache.statusPing = { ok: false, exp: now + (mem.redisQuotaExceeded ? REDIS_QUOTA_BACKOFF_MS : REDIS_TRANSIENT_BACKOFF_MS) };
          }
        }
      }
      if (cfg.ok) {
        try {
          await ensureBootstrapUsers();
          userCount = (await listAllUsers()).length;
        } catch (_) {}
      }
      const bootDiag = getBootstrapAdminDiagnostics();
      const effectivePersistence = hasRedis() && redisPingOk ? "redis" : "memory";
      const quotaExceeded = Boolean(hasRedis() && !redisPingOk && mem.redisQuotaExceeded);
      const retryAfterSec = (hasRedis() && !redisPingOk && mem.redisBlockedUntil > now)
        ? Math.ceil((mem.redisBlockedUntil - now) / 1000)
        : 0;
      return res.status(cfg.ok ? 200 : 503).json({
        ok: cfg.ok,
        authVersion: "v4",
        configured: cfg.ok,
        missing: cfg.missing,
        persistence: effectivePersistence,
        redisConfigured: hasRedis(),
        redisOk: redisPingOk,
        redisQuotaExceeded: quotaExceeded,
        redisRetryAfterSec: retryAfterSec,
        redisError: hasRedis() && !redisPingOk ? (mem.lastRedisError || "No se pudo conectar con Upstash Redis.") : "",
        bootstrapAdminConfigured: bootDiag.configured,
        bootstrapAdminIssue: bootDiag.issue,
        hasAllowlistUsers: userCount > 0,
        userCount,
        sessionTtlSec: SESSION_TTL_SEC,
        sessionCookieMode: "session_only"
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
        persistence: hasRedis() && !mem.lastRedisError ? "redis" : "memory"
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
        persistence: hasRedis() && !mem.lastRedisError ? "redis" : "memory",
        redisError: mem.lastRedisError || ""
      });
    }

    if (action === "audit_log") {
      if (!auth) return res.status(401).json({ ok: false, error: "No autenticado." });
      if (!ADMIN_ROLES.has(auth.user.role)) {
        return res.status(403).json({ ok: false, error: "Permisos insuficientes para ver auditoría (requiere SuperAdmin o Admin Empresa)." });
      }
      const logs = await readAuditLogs();
      return res.status(200).json({ ok: true, logs });
    }

    return res.status(400).json({ ok: false, error: "Acción GET no válida." });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) {
      return res.status(403).json({
        ok: false,
        code: "CSRF_BLOCKED",
        error: "Solicitud rechazada por validación de origen (revisa ALLOWED_ORIGIN en Vercel)."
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
    const body = await readBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();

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
        const bootDiag = getBootstrapAdminDiagnostics();
        return res.status(503).json({
          ok: false,
          code: "NO_USERS_SEEDED",
          error: bootDiag.issue || "Aún no hay usuarios permitidos. Define AUTH_ADMIN_EMAIL y AUTH_ADMIN_PASSWORD en Vercel."
        });
      }

      const user = await getUserByEmail(email);
      let pwValid = false;
      if (user) {
        pwValid = await verifyPassword(password, user.passwordHash);
      } else {
        await verifyPassword(password, await getDummyHash());
      }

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
          error: hasRedis() && !mem.lastRedisError
            ? "Credenciales inválidas o usuario no registrado en la lista blanca del servidor."
            : "Credenciales inválidas. Aviso: Redis no respondió correctamente; los usuarios creados en memoria no se comparten entre dispositivos."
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
      const savedIn = await saveUser(user);

      const sess = issueSessionResponse(req, res, user);
      await saveSession(sess.sid, { email: user.email, uid: user.id, ip, createdAt: new Date().toISOString() });

      await appendAudit({
        actor: `${user.name} (${user.role})`,
        action: "LOGIN_OK",
        severity: "Info",
        ip,
        detail: `Inicio de sesión verificado en servidor (${savedIn}) para ${user.email}.`
      });

      return res.status(200).json({
        ok: true,
        user: sanitizePublicUser(user),
        token: sess.token, // Respaldo Bearer para iOS Safari / Android WebView / navegadores in-app
        expiresAt: sess.expiresAt,
        persistence: savedIn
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
      if (!(await verifyPassword(currentPw, auth.user.passwordHash))) {
        return res.status(401).json({ ok: false, error: "La contraseña actual no es correcta." });
      }
      const policyErr = validateStrongPassword(newPw);
      if (policyErr) return res.status(400).json({ ok: false, error: policyErr });
      if (currentPw === newPw) {
        return res.status(400).json({ ok: false, error: "La nueva contraseña debe ser diferente a la actual." });
      }

      auth.user.passwordHash = await hashPassword(newPw);
      auth.user.mustChangePassword = false;
      auth.user.tokenVersion = Number(auth.user.tokenVersion || 1) + 1;
      await saveUser(auth.user);
      await deleteSession(auth.sid);

      const fresh = issueSessionResponse(req, res, auth.user);
      await saveSession(fresh.sid, { email: auth.user.email, uid: auth.user.id, ip, createdAt: new Date().toISOString() });

      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "PASSWORD_CHANGED",
        severity: "Advertencia",
        ip,
        detail: `Contraseña actualizada y sesiones previas invalidadas para ${auth.user.email}.`
      });
      return res.status(200).json({ ok: true, user: sanitizePublicUser(auth.user), token: fresh.token, expiresAt: fresh.expiresAt });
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

      if (await getUserByEmail(email, { skipCache: true })) {
        return res.status(409).json({ ok: false, error: "Ya existe un usuario registrado con ese correo." });
      }

      const newUser = {
        id: `usr-${crypto.randomBytes(6).toString("hex")}`,
        name,
        email,
        role,
        area,
        status: "Activo",
        passwordHash: await hashPassword(tempPassword),
        mustChangePassword: true,
        tokenVersion: 1,
        createdAt: new Date().toISOString(),
        lastAccess: "Nunca"
      };
      const store = await saveUser(newUser);
      await appendAudit({
        actor: `${auth.user.name} (${auth.user.role})`,
        action: "USER_CREATED",
        severity: "Info",
        ip,
        detail: `Usuario autorizado añadido (${store}): ${name} <${email}> (${role} · ${area}).`
      });
      return res.status(201).json({ ok: true, user: sanitizePublicUser(newUser), persistence: store });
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
      target.passwordHash = await hashPassword(tempPassword);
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
