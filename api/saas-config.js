// api/saas-config.js
// Persistencia multi-empresa SaaS en Upstash Redis para PulseFlow Enterprise (Vercel ESM):
// Planes y cuotas por empresa, White-Label (logo/colores/subdominio), datos bancarios (Pago Móvil/Zelle/Binance),
// catálogo, respuestas rápidas /slash, reglas Round-Robin/SLA y registro de campañas.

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
  TENANTS: "pulsedesk:saas:tenants:v1",
  STATS_PREFIX: "pulsedesk:gemini:tstats:v2:"
};

const ALLOWED_SECTIONS = new Set(["plan", "branding", "payments", "routing", "catalog", "quickReplies", "campaigns"]);

const mem =
  globalThis.__pfSaasMemStore ||
  (globalThis.__pfSaasMemStore = { tenants: {} });

function safeParse(raw, fb = null) {
  if (!raw) return fb;
  if (typeof raw === "object") return raw;
  try { return JSON.parse(String(raw)); } catch (_) { return fb; }
}

function sanitizeTenantId(id) {
  return String(id || "umbrella-tech").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 64) || "umbrella-tech";
}

async function loadAllTenants() {
  if (hasRedis()) {
    try {
      const p = safeParse(await redisCmd(["GET", KEYS.TENANTS]), null);
      if (p && typeof p === "object") { mem.tenants = p; return p; }
    } catch (_) {}
  }
  return mem.tenants || {};
}

async function saveAllTenants(obj) {
  mem.tenants = obj;
  if (hasRedis()) {
    try { await redisCmd(["SET", KEYS.TENANTS, JSON.stringify(obj)]); return "redis"; } catch (_) {}
  }
  return "memory";
}

export default async function handler(req, res) {
  setSecurityHeaders(res);
  applyCors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();

  const persistence = hasRedis() ? "redis" : "memory";
  const action = String((req.query && req.query.action) || "tenant_bundle").trim().toLowerCase();

  // resolve_host puede consultarse antes del login para pintar marca blanca del subdominio
  if (req.method === "GET" && action === "resolve_host") {
    const host = String((req.headers && (req.headers["x-forwarded-host"] || req.headers.host)) || "").split(":")[0].toLowerCase().trim();
    const all = await loadAllTenants();
    const matchEntry = Object.entries(all).find(([, val]) => val && val.branding && String(val.branding.subdomain || "").toLowerCase().trim() === host);
    if (!matchEntry) return res.status(200).json({ ok: true, matched: false, host, tenantId: null, branding: null });
    return res.status(200).json({ ok: true, matched: true, host, tenantId: matchEntry[0], branding: matchEntry[1].branding });
  }

  const authCfg = isServerConfigured();
  let auth = null;
  if (authCfg.ok) {
    auth = await authenticateRequest(req);
    if (!auth) return res.status(401).json({ ok: false, code: "UNAUTHORIZED", error: "Sesión no válida." });
  }

  if (req.method === "GET") {
    const all = await loadAllTenants();
    if (action === "all_quotas") {
      const rows = [];
      for (const [tid, entry] of Object.entries(all)) {
        let stats = { totalCalls: 0, totalTokens: 0 };
        if (hasRedis()) {
          try {
            const p = safeParse(await redisCmd(["GET", `${KEYS.STATS_PREFIX}${tid}`]), null);
            if (p) stats = p;
          } catch (_) {}
        }
        rows.push({
          tenantId: tid,
          plan: (entry && entry.plan) || { name: "Enterprise", maxUsers: 25, maxChannels: 6, maxAiMessages: 10000, maxTokens: 5000000, priceUsd: 199 },
          branding: (entry && entry.branding) || null,
          usage: stats
        });
      }
      return res.status(200).json({ ok: true, persistence, tenants: rows });
    }
    const tid = sanitizeTenantId((req.query && req.query.tenantId) || "umbrella-tech");
    return res.status(200).json({ ok: true, persistence, tenantId: tid, data: all[tid] || {} });
  }

  if (req.method === "POST") {
    if (!isOriginTrustedForMutation(req)) return res.status(403).json({ ok: false, code: "CSRF_BLOCKED", error: "Origen no autorizado." });
    const body = await readBody(req);
    const postAction = String((body && body.action) || "save_tenant_section").trim().toLowerCase();
    const tid = sanitizeTenantId(body.tenantId || "umbrella-tech");
    const isAdmin = !authCfg.ok || (auth && ADMIN_ROLES.has(auth.user.role));

    if (postAction === "save_tenant_section") {
      const section = String(body.section || "").trim();
      if (!ALLOWED_SECTIONS.has(section)) return res.status(400).json({ ok: false, error: "Sección SaaS no válida." });
      if (["plan", "branding", "payments", "routing"].includes(section) && !isAdmin) {
        return res.status(403).json({ ok: false, error: "Solo SuperAdmin o Admin Empresa pueden modificar esta configuración." });
      }
      const all = await loadAllTenants();
      if (!all[tid] || typeof all[tid] !== "object") all[tid] = {};
      all[tid][section] = body.data;
      all[tid].updatedAt = new Date().toISOString();
      all[tid].updatedBy = auth ? `${auth.user.name} (${auth.user.role})` : "Sistema";
      const store = await saveAllTenants(all);
      return res.status(200).json({ ok: true, persistence: store, tenantId: tid, section });
    }

    return res.status(400).json({ ok: false, error: "Acción POST no válida." });
  }

  return res.status(405).json({ ok: false, error: "Método no permitido." });
}
