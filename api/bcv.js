// api/bcv.js
// Sincronización automática de la tasa oficial del BCV (USD y EUR a Bolívares) para PulseFlow Enterprise (Vercel ESM).
// Soporta ejecución diaria vía Vercel Cron (vercel.json), caché en Upstash Redis, historial y ajuste manual SuperAdmin.

import {
  ADMIN_ROLES,
  applyCors,
  authenticateRequest,
  hasRedis,
  isOriginTrustedForMutation,
  isServerConfigured,
  readBody,
  redisCmd,
  setSecurityHeaders
} from "./auth.js";

const KEYS = {
  RATE: "pulsedesk:bcv:current:v1",
  HISTORY: "pulsedesk:bcv:history:v1"
};
const MAX_HISTORY = 90;
const STALE_MS = 6 * 60 * 60 * 1000; // 6 horas

const mem =
  globalThis.__pfBcvMemStore ||
  (globalThis.__pfBcvMemStore = { current: null, history: [] });

function safeParse(raw, fb = null) {
  if (!raw) return fb;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fb; }
}

async function loadCurrent() {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.RATE]), null);
      if (p && Number(p.usd) > 0) { mem.current = p; return p; }
    } catch (_) {}
  }
  return mem.current;
}

async function saveCurrent(rec) {
  mem.current = rec;
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.RATE, JSON.stringify(rec)]); } catch (_) {}
  }
  const hist = await loadHistory();
  if (!hist.length || hist[0].dateKey !== rec.dateKey || Math.abs(Number(hist[0].usd) - Number(rec.usd)) > 0.0001 || hist[0].source !== rec.source) {
    hist.unshift(rec);
    const trimmed = hist.slice(0, MAX_HISTORY);
    mem.history = trimmed;
    if (hasRedis()) {
      try {
        await redisCmd(["DEL", KEYS.HISTORY]);
        await redisCmd(["RPUSH", KEYS.HISTORY, ...trimmed.map((x) => JSON.stringify(x))]);
      } catch (_) {}
    }
  }
  return rec;
}

async function loadHistory() {
  if (hasRedis()) {
    try {
      const arr = await redisCmd(["LRANGE", KEYS.HISTORY, "0", String(MAX_HISTORY - 1)]);
      if (Array.isArray(arr)) {
        const list = arr.map((x) => safeParse(x, null)).filter(Boolean);
        mem.history = list;
        return list;
      }
    } catch (_) {}
  }
  return mem.history;
}

async function fetchWithTimeout(url, ms = 7000) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), ms);
  try {
    return await fetch(url, { signal: c.signal, headers: { "User-Agent": "PulseFlow-Enterprise/32" } });
  } finally {
    clearTimeout(t);
  }
}

async function fetchOfficialBcvFromProviders() {
  // 1) ve.dolarapi.com (rápido y JSON oficial espejo BCV)
  try {
    const r = await fetchWithTimeout("https://ve.dolarapi.com/v1/dolares/oficial", 6500);
    if (r.ok) {
      const d = await r.json().catch(() => ({}));
      const usd = Number(d && d.promedio);
      if (usd > 1 && usd < 100000) {
        let eur = 0;
        try {
          const er = await fetchWithTimeout("https://ve.dolarapi.com/v1/euros/oficial", 4500);
          if (er.ok) {
            const ed = await er.json().catch(() => ({}));
            if (Number(ed && ed.promedio) > 1) eur = Number(ed.promedio);
          }
        } catch (_) {}
        return {
          usd: Math.round(usd * 10000) / 10000,
          eur: eur > 0 ? Math.round(eur * 10000) / 10000 : 0,
          source: "ve.dolarapi.com (Oficial BCV)",
          valueDate: d.fechaActualizacion || new Date().toISOString(),
          isManual: false
        };
      }
    }
  } catch (_) {}

  // 2) Scraping directo bcv.org.ve (respaldo oficial)
  try {
    const r = await fetchWithTimeout("https://www.bcv.org.ve/", 7500);
    if (r.ok) {
      const html = await r.text();
      const usdM = html.match(/id=["']dolar["'][\s\S]{0,400}?<strong>\s*([0-9.,]+)\s*<\/strong>/i);
      const eurM = html.match(/id=["']euro["'][\s\S]{0,400}?<strong>\s*([0-9.,]+)\s*<\/strong>/i);
      const parseVeNum = (s) => Number(String(s || "").replace(/\./g, "").replace(",", ".").trim());
      const usd = usdM ? parseVeNum(usdM[1]) : 0;
      const eur = eurM ? parseVeNum(eurM[1]) : 0;
      if (usd > 1 && usd < 100000) {
        return {
          usd: Math.round(usd * 10000) / 10000,
          eur: eur > 1 ? Math.round(eur * 10000) / 10000 : 0,
          source: "bcv.org.ve (Directo)",
          valueDate: new Date().toISOString(),
          isManual: false
        };
      }
    }
  } catch (_) {}

  return null;
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const persistence = hasRedis() ? "redis" : "memory";
  const action = String((req.query && req.query.action) || "rate").trim().toLowerCase();
  const isCron = Boolean(req.headers && req.headers["x-vercel-cron"]);

  // Permitir Vercel Cron o usuario autenticado
  if (!isCron && req.method === "POST") {
    const authCfg = isServerConfigured();
    if (authCfg.ok) {
      const auth = await authenticateRequest(req);
      if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida." });
      req._pfAuth = auth;
    }
  }

  if (req.method === "GET") {
    if (action === "history") {
      const history = await loadHistory();
      return res.status(200).json({ ok: true, persistence, history });
    }
    let current = await loadCurrent();
    const force = req.query && req.query.refresh === "1" || isCron;
    const isStale = !current || !current.updatedAtMs || (Date.now() - Number(current.updatedAtMs) > STALE_MS);

    if ((force || isStale) && (!current || !current.isManual || force)) {
      const fresh = await fetchOfficialBcvFromProviders();
      if (fresh) {
        current = await saveCurrent({
          ...fresh,
          dateKey: new Date().toISOString().slice(0, 10),
          updatedAt: new Date().toISOString(),
          updatedAtMs: Date.now()
        });
      }
    }
    if (!current) {
      return res.status(200).json({
        ok: true,
        persistence,
        configured: false,
        rate: null,
        message: "No se pudo consultar BCV en este momento; ingresa una tasa manual de respaldo."
      });
    }
    return res.status(200).json({ ok: true, persistence, configured: true, rate: current });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const body = await readBody(req);
    const postAction = String((body && body.action) || "").trim().toLowerCase();
    const auth = req._pfAuth;
    const isAdmin = !isServerConfigured().ok || (auth && ADMIN_ROLES.has(auth.user.role));

    if (postAction === "refresh") {
      const fresh = await fetchOfficialBcvFromProviders();
      if (!fresh) {
        const fallback = await loadCurrent();
        return res.status(fallback ? 200 : 502).json({
          ok: Boolean(fallback),
          refreshed: false,
          persistence,
          rate: fallback,
          error: "Los proveedores del BCV no respondieron desde el servidor. Se conserva la última tasa guardada."
        });
      }
      const saved = await saveCurrent({
        ...fresh,
        dateKey: new Date().toISOString().slice(0, 10),
        updatedAt: new Date().toISOString(),
        updatedAtMs: Date.now(),
        updatedBy: auth ? auth.user.name : "Sincronización"
      });
      return res.status(200).json({ ok: true, refreshed: true, persistence, rate: saved });
    }

    if (postAction === "set_manual") {
      if (!isAdmin) return res.status(403).json({ ok: false, error: "Solo administradores pueden fijar la tasa manual." });
      const usd = Number(body.usd || body.rate || 0);
      const eur = Number(body.eur || body.eurRate || 0);
      if (!Number.isFinite(usd) || usd <= 0 || usd > 1000000) {
        return res.status(400).json({ ok: false, error: "Ingresa una tasa USD/Bs. válida mayor a 0." });
      }
      const saved = await saveCurrent({
        usd: Math.round(usd * 10000) / 10000,
        eur: eur > 0 ? Math.round(eur * 10000) / 10000 : 0,
        source: "Override manual (Admin)",
        notes: String(body.notes || "").slice(0, 200),
        isManual: true,
        dateKey: new Date().toISOString().slice(0, 10),
        valueDate: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        updatedAtMs: Date.now(),
        updatedBy: auth ? `${auth.user.name} (${auth.user.role})` : "Admin"
      });
      return res.status(200).json({ ok: true, persistence, rate: saved });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida en /api/bcv." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
