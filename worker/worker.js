const ALLOWED_ORIGINS = [
  "https://khadamat-dz.pro-web3.workers.dev",
  "https://khadamat-api.pro-web3.workers.dev",
  "https://imadd4943-create.github.io",
  "http://localhost:8787",
  "http://127.0.0.1:8787"
];

function getCorsOrigin(req) {
  const origin = (req && req.headers && req.headers.get("Origin")) || "";
  if (origin && ALLOWED_ORIGINS.includes(origin)) return origin;
  return ALLOWED_ORIGINS[0];
}

const BASE_SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function getCorsHeaders(req) {
  return {
    "Access-Control-Allow-Origin": getCorsOrigin(req),
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin",
    ...BASE_SECURITY_HEADERS,
  };
}

let CORS_HEADERS = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGINS[0],
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Vary": "Origin",
  ...BASE_SECURITY_HEADERS,
};

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return null; }
}

const SAFE_MIME_BY_EXT = {
  pdf: "application/pdf",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  webp: "image/webp",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  stl: "model/stl",
  obj: "model/obj",
  "3mf": "model/3mf",
  dxf: "application/dxf",
  svg: "image/svg+xml",
  zip: "application/zip",
};

const INLINE_SAFE_MIMES = new Set(["image/jpeg", "image/png", "image/webp", "application/pdf"]);

function verifyMagicBytes(ext, bytes) {
  if (!bytes || bytes.length < 4) return false;
  if (ext === "pdf") return bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46; // %PDF
  if (ext === "png") return bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47;
  if (ext === "jpg" || ext === "jpeg") return bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF;
  if (ext === "webp") {
    return bytes.length >= 12 &&
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
  }
  if (ext === "zip" || ext === "docx" || ext === "3mf") {
    return bytes[0] === 0x50 && bytes[1] === 0x4B && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07);
  }
  if (ext === "doc") {
    return bytes.length >= 8 && bytes[0] === 0xD0 && bytes[1] === 0xCF && bytes[2] === 0x11 && bytes[3] === 0xE0;
  }
  return true; // svg, stl, obj, dxf (forced attachment + sandbox CSP on download)
}

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours


async function checkEndpointRateLimit(db, bucketKey, maxHits, windowMs) {
  if (!db) return { allowed: true, retryAfterSec: 0 };
  const nowMs = Date.now();
  try {
    await db.prepare(
      "CREATE TABLE IF NOT EXISTS api_rate_limits (bucket_key TEXT PRIMARY KEY, hits INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL)"
    ).run();
    const row = await db.prepare(
      "SELECT hits, window_start FROM api_rate_limits WHERE bucket_key = ? LIMIT 1"
    ).bind(bucketKey).first();
    const expired = !row || (nowMs - Number(row.window_start)) > windowMs;
    const nextHits = expired ? 1 : Number(row.hits || 0) + 1;
    const nextWindow = expired ? nowMs : Number(row.window_start);
    if (!expired && Number(row.hits || 0) >= maxHits) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (nowMs - Number(row.window_start))) / 1000));
      return { allowed: false, retryAfterSec };
    }
    await db.prepare(
      "INSERT INTO api_rate_limits (bucket_key, hits, window_start) VALUES (?, ?, ?) ON CONFLICT(bucket_key) DO UPDATE SET hits = excluded.hits, window_start = excluded.window_start"
    ).bind(bucketKey, nextHits, nextWindow).run();
    return { allowed: true, retryAfterSec: 0 };
  } catch (_) {
    return { allowed: true, retryAfterSec: 0 };
  }
}

function getClientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0] ||
    "unknown"
  ).trim().slice(0, 64) || "unknown";
}

function rateLimitResponse(errorCode, retryAfterSec) {
  return new Response(
    JSON.stringify({ ok: false, error: errorCode, retryAfterSec }),
    {
      status: 429,
      headers: {
        ...CORS_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Retry-After": String(retryAfterSec),
      },
    }
  );
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" },
  });
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function getSigningSecret(env) {
  return String(env.SESSION_SECRET || env.ADMIN_PIN || "").trim();
}

async function hmacSign(message, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return toBase64Url(new Uint8Array(sig));
}

async function createSessionToken(role, env) {
  const secret = getSigningSecret(env);
  if (!secret) throw new Error("Missing ADMIN_PIN or SESSION_SECRET");
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const payloadBytes = new TextEncoder().encode(JSON.stringify({ role, exp: expiresAt }));
  const payloadB64 = toBase64Url(payloadBytes);
  const signature = await hmacSign(payloadB64, secret);
  return { token: payloadB64 + "." + signature, expiresAt };
}

async function verifyAdminRequest(request, env, requiredRoles = ["admin", "staff"]) {
  const authHeader = request.headers.get("Authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return { ok: false, status: 401, error: "MISSING_TOKEN" };
  }
  const secret = getSigningSecret(env);
  if (!secret) {
    return { ok: false, status: 500, error: "AUTH_NOT_CONFIGURED" };
  }
  const parts = match[1].trim().split(".");
  if (parts.length !== 2) {
    return { ok: false, status: 401, error: "INVALID_TOKEN_FORMAT" };
  }
  const [payloadB64, providedSig] = parts;
  const expectedSig = await hmacSign(payloadB64, secret);
  if (!safeEqual(providedSig, expectedSig)) {
    return { ok: false, status: 401, error: "INVALID_TOKEN_SIGNATURE" };
  }
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
  } catch {
    return { ok: false, status: 401, error: "INVALID_TOKEN_PAYLOAD" };
  }
  if (!payload || typeof payload.exp !== "number" || Date.now() > payload.exp) {
    return { ok: false, status: 401, error: "TOKEN_EXPIRED" };
  }
  if (!requiredRoles.includes(payload.role)) {
    return { ok: false, status: 403, error: "FORBIDDEN_ROLE" };
  }
  return { ok: true, role: payload.role };
}

// === Cloudflare D1 File Storage Routes (FREE, No Card, binding: DB) ===
async function ensureFilesTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS order_files (id INTEGER PRIMARY KEY AUTOINCREMENT, order_code TEXT NOT NULL, file_name TEXT NOT NULL, content_type TEXT NOT NULL, size INTEGER NOT NULL, data_b64 TEXT NOT NULL DEFAULT '', uploaded_at TEXT DEFAULT (datetime('now')), completed_at TEXT DEFAULT NULL)"
  ).run();
  await db.prepare("ALTER TABLE order_files ADD COLUMN completed_at TEXT DEFAULT NULL").run().catch(() => {});
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS order_file_chunks (file_id INTEGER NOT NULL, chunk_index INTEGER NOT NULL, chunk_b64 TEXT NOT NULL, PRIMARY KEY (file_id, chunk_index))"
  ).run();
}
async function markOrderFilesCompleted(db, orderCode, isDone) {
  if (!db || !orderCode) return;
  await ensureFilesTable(db);
  const code = String(orderCode).trim().toUpperCase();
  if (isDone) {
    await db.prepare(
      "UPDATE order_files SET completed_at = COALESCE(completed_at, datetime('now')) WHERE UPPER(order_code) = ?"
    ).bind(code).run();
  } else {
    await db.prepare(
      "UPDATE order_files SET completed_at = NULL WHERE UPPER(order_code) = ?"
    ).bind(code).run();
  }
}
async function purgeExpiredOrderFiles(env) {
  if (!env || !env.DB) return 0;
  await ensureFilesTable(env.DB);
  const { results } = await env.DB.prepare(
    "SELECT UPPER(order_code) AS order_code, COUNT(*) AS cnt FROM order_files WHERE completed_at IS NOT NULL AND datetime(completed_at, '+1 day') <= datetime('now') GROUP BY UPPER(order_code)"
  ).all();
  const expired = results || [];
  if (!expired.length) return 0;
  let totalDeleted = 0;
  for (const row of expired) {
    await env.DB.prepare(
      "DELETE FROM order_file_chunks WHERE file_id IN (SELECT id FROM order_files WHERE UPPER(order_code) = ? AND completed_at IS NOT NULL AND datetime(completed_at, '+1 day') <= datetime('now'))"
    ).bind(row.order_code).run().catch(() => {});
    await env.DB.prepare(
      "DELETE FROM order_files WHERE UPPER(order_code) = ? AND completed_at IS NOT NULL AND datetime(completed_at, '+1 day') <= datetime('now')"
    ).bind(row.order_code).run();
    totalDeleted += Number(row.cnt) || 0;
  }
  const adminChatId = env.TELEGRAM_CHAT_ID || env.TELEGRAM_ADMIN_ID;
  if (env.TELEGRAM_BOT_TOKEN && adminChatId && totalDeleted > 0) {
    const lines = expired.map(r => "• " + r.order_code + ": " + r.cnt + " ملف").join("\n");
    const msg = "تم حذف الوثائق المرفقة تلقائياً (مرور 24 ساعة بعد اكتمال الطلب)\n" + lines + "\nالإجمالي المحذوف: " + totalDeleted;
    await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: adminChatId, text: msg })
    }).catch(() => {});
  }
  return totalDeleted;
}
function bufToBase64(ab) {
  const bytes = new Uint8Array(ab);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}
function base64ToBytes(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}


async function ensureIssuesTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS admin_issues (id TEXT PRIMARY KEY, title TEXT NOT NULL, area TEXT DEFAULT 'أخرى', severity TEXT DEFAULT 'عادي', status TEXT DEFAULT 'مفتوحة', source TEXT DEFAULT 'يدوي', detail TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')))"
  ).run();
}
let __lastFilePurgeAt = 0;
export default {
  async fetch(request, env) {
    CORS_HEADERS = getCorsHeaders(request);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    try {
      // GET /promo (Dynamic Monthly Promo Code matching khadamat-ui-fix.js)
      if (request.method === "GET" && url.pathname.endsWith("/promo")) {
        const promoRl = await checkEndpointRateLimit(env.DB, "promo:" + getClientIp(request), 60, 10 * 60 * 1000);
        if (!promoRl.allowed) return rateLimitResponse("TOO_MANY_REQUESTS", promoRl.retryAfterSec);
        const MONTHS_EN = ["JAN","FEB","MAR","APR","MAY","JUN","JUL","AUG","SEP","OCT","NOV","DEC"];
        const now = new Date();
        const year = now.getUTCFullYear();
        const mIdx = now.getUTCMonth();
        const monthKey = `${year}-${String(mIdx + 1).padStart(2, "0")}`;
        const code = `KD-${MONTHS_EN[mIdx]}${String(year).slice(-2)}`;
        return new Response(
          JSON.stringify({ ok: true, monthKey, code, discountPct: 10 }),
          { status: 200, headers: { ...CORS_HEADERS, "Content-Type": "application/json", "Cache-Control": "no-store" } }
        );
      }

      // POST /verify-pin (Server-Side PIN Verification + D1 Rate Limit 5/10m per IP + Signed HMAC Session Token)
      if (request.method === "POST" && url.pathname.endsWith("/verify-pin")) {
        const RATE_MAX = 5;
        const RATE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
        const nowMs = Date.now();
        const clientIp = (
          request.headers.get("CF-Connecting-IP") ||
          (request.headers.get("X-Forwarded-For") || "").split(",")[0] ||
          "unknown"
        ).trim().slice(0, 64) || "unknown";

        let rlRow = null;
        if (env.DB) {
          try {
            await env.DB.prepare(
              "CREATE TABLE IF NOT EXISTS pin_rate_limits (ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0)"
            ).run();
            rlRow = await env.DB.prepare(
              "SELECT attempts, window_start, locked_until FROM pin_rate_limits WHERE ip = ? LIMIT 1"
            ).bind(clientIp).first();
            if (rlRow && Number(rlRow.locked_until) > nowMs) {
              const retryAfterSec = Math.max(1, Math.ceil((Number(rlRow.locked_until) - nowMs) / 1000));
              return new Response(
                JSON.stringify({ ok: false, error: "TOO_MANY_ATTEMPTS", retryAfterSec }),
                {
                  status: 429,
                  headers: {
                    ...CORS_HEADERS,
                    "Content-Type": "application/json; charset=utf-8",
                    "Retry-After": String(retryAfterSec),
                  },
                }
              );
            }
          } catch (rlErr) {
            console.error("PIN_RL_DB_ERROR", rlErr);
            return jsonResponse({ ok: false, error: "AUTH_SERVICE_UNAVAILABLE" }, 503);
          }
        }

        const body = await request.json().catch(() => ({}));
        const pin = String(body.pin || "").trim();
        if (!pin || pin.length < 4 || pin.length > 64) {
          return jsonResponse({ ok: false, error: "PIN_REQUIRED" }, 400);
        }

        const adminPin = String(env.ADMIN_PIN || "").trim();
        const staffPin = String(env.STAFF_PIN || "").trim();

        let role = "";
        if (adminPin && safeEqual(pin, adminPin)) {
          role = "admin";
        } else if (staffPin && safeEqual(pin, staffPin)) {
          role = "staff";
        }

        if (!role) {
          if (env.DB) {
            try {
              const expired = !rlRow || (nowMs - Number(rlRow.window_start)) > RATE_WINDOW_MS;
              const nextAttempts = expired ? 1 : Number(rlRow.attempts || 0) + 1;
              const nextWindow = expired ? nowMs : Number(rlRow.window_start);
              const nextLock = nextAttempts >= RATE_MAX ? nowMs + RATE_WINDOW_MS : 0;
              await env.DB.prepare(
                "INSERT INTO pin_rate_limits (ip, attempts, window_start, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET attempts = excluded.attempts, window_start = excluded.window_start, locked_until = excluded.locked_until"
              ).bind(clientIp, nextAttempts, nextWindow, nextLock).run();
              if (nextLock > nowMs) {
                const retryAfterSec = Math.ceil(RATE_WINDOW_MS / 1000);
                return new Response(
                  JSON.stringify({ ok: false, error: "TOO_MANY_ATTEMPTS", retryAfterSec }),
                  {
                    status: 429,
                    headers: {
                      ...CORS_HEADERS,
                      "Content-Type": "application/json; charset=utf-8",
                      "Retry-After": String(retryAfterSec),
                    },
                  }
                );
              }
            } catch (_) {}
          }
          return jsonResponse({ ok: false, error: "INVALID_PIN" }, 401);
        }

        if (env.DB) {
          try {
            await env.DB.prepare("DELETE FROM pin_rate_limits WHERE ip = ?").bind(clientIp).run();
          } catch (_) {}
        }

        const { token, expiresAt } = await createSessionToken(role, env);
        return jsonResponse({ ok: true, role, token, expiresAt }, 200);
      }


      // POST /files/upload (multipart/form-data OR JSON {order_code, name, type, dataUrl})
      if (request.method === "POST" && url.pathname.endsWith("/files/upload")) {
        const upRl = await checkEndpointRateLimit(env.DB, "upload:" + getClientIp(request), 20, 10 * 60 * 1000);
        if (!upRl.allowed) return rateLimitResponse("TOO_MANY_UPLOADS", upRl.retryAfterSec);
        const MAX_BYTES = 10 * 1024 * 1024; // 10MB max via D1 chunked storage
        const ct = (request.headers.get("Content-Type") || "").toLowerCase();
        let orderCode = "";
        let origName = "";
        let mimeType = "application/octet-stream";
        let size = 0;
        let b64 = "";

        if (ct.includes("multipart/form-data")) {
          const form = await request.formData();
          orderCode = String(form.get("order_code") || "").trim().toUpperCase();
          const f = form.get("file");
          if (!f || typeof f.arrayBuffer !== "function") {
            return jsonResponse({ ok: false, error: "Missing file field" }, 400);
          }
          origName = f.name || "document";
          mimeType = f.type || mimeType;
          const ab = await f.arrayBuffer();
          size = ab.byteLength;
          if (size > MAX_BYTES) {
            return jsonResponse({ ok: false, error: "File exceeds 10MB limit" }, 413);
          }
          b64 = bufToBase64(ab);
        } else {
          const body = await request.json().catch(() => ({}));
          orderCode = String(body.order_code || "").trim().toUpperCase();
          origName = String(body.name || "document");
          mimeType = String(body.type || mimeType);
          const dataUrl = String(body.dataUrl || "");
          const comma = dataUrl.indexOf(",");
          if (comma === -1) return jsonResponse({ ok: false, error: "Invalid dataUrl" }, 400);
          b64 = dataUrl.slice(comma + 1);
          size = Math.floor((b64.length * 3) / 4);
          if (size > MAX_BYTES) {
            return jsonResponse({ ok: false, error: "File exceeds 10MB limit" }, 413);
          }
        }

        if (!orderCode || !/^ORD-[A-Z0-9_-]{3,24}$/i.test(orderCode)) {
          return jsonResponse({ ok: false, error: "Invalid order_code" }, 400);
        }
        const safeName = origName.replace(/[^a-zA-Z0-9._\-\u0600-\u06FF]/g, "_").replace(/\.\./g, "_").slice(0, 120) || "document";
        const extMatch = safeName.toLowerCase().match(/\.([a-z0-9]{1,8})$/);
        const ext = extMatch ? extMatch[1] : "";
        if (!ext || !Object.prototype.hasOwnProperty.call(SAFE_MIME_BY_EXT, ext)) {
          return jsonResponse({ ok: false, error: "File type not allowed" }, 400);
        }
        // Normalize & validate base64 payload + verify magic bytes
        b64 = b64.replace(/\s+/g, "");
        if (!b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
          return jsonResponse({ ok: false, error: "Invalid file encoding" }, 400);
        }
        const headBytes = base64ToBytes(b64.slice(0, Math.min(b64.length, 64)));
        if (!verifyMagicBytes(ext, headBytes)) {
          return jsonResponse({ ok: false, error: "File content does not match its extension" }, 400);
        }
        mimeType = SAFE_MIME_BY_EXT[ext];
        const orderRow = await env.DB.prepare("SELECT order_code FROM orders WHERE UPPER(order_code) = UPPER(?) LIMIT 1").bind(orderCode).first();
        if (!orderRow) {
          return jsonResponse({ ok: false, error: "Order not found" }, 404);
        }
        await ensureFilesTable(env.DB);
        const cntRow = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM order_files WHERE UPPER(order_code) = UPPER(?)").bind(orderCode).first();
        if (cntRow && Number(cntRow.cnt) >= 6) {
          return jsonResponse({ ok: false, error: "Maximum 6 files per order" }, 429);
        }
        const CHUNK_LEN = 450000;
        if (b64.length <= CHUNK_LEN) {
          await env.DB.prepare(
            "INSERT INTO order_files (order_code, file_name, content_type, size, data_b64) VALUES (?, ?, ?, ?, ?)"
          ).bind(orderCode, safeName, mimeType, size, b64).run();
        } else {
          const ins = await env.DB.prepare(
            "INSERT INTO order_files (order_code, file_name, content_type, size, data_b64) VALUES (?, ?, ?, ?, '__CHUNKED__')"
          ).bind(orderCode, safeName, mimeType, size).run();
          const fileId = ins.meta && ins.meta.last_row_id;
          let idx = 0;
          for (let pos = 0; pos < b64.length; pos += CHUNK_LEN) {
            await env.DB.prepare(
              "INSERT INTO order_file_chunks (file_id, chunk_index, chunk_b64) VALUES (?, ?, ?)"
            ).bind(fileId, idx++, b64.slice(pos, pos + CHUNK_LEN)).run();
          }
        }

        return jsonResponse({
          ok: true,
          name: safeName,
          type: mimeType,
          size,
          url: "/files/" + encodeURIComponent(orderCode) + "/" + encodeURIComponent(safeName)
        }, 201);
      }

      // GET /files?order=ORD-XXXX (Admin/Staff list files for an order from D1)
      if (request.method === "GET" && url.pathname.endsWith("/files")) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureFilesTable(env.DB);
        if (Date.now() - __lastFilePurgeAt > 900000) { __lastFilePurgeAt = Date.now(); await purgeExpiredOrderFiles(env).catch(() => {}); }
        const orderCode = String(url.searchParams.get("order") || "").trim().toUpperCase();
        if (!orderCode) return jsonResponse({ ok: false, error: "Missing order param", files: [] }, 400);
        const { results } = await env.DB.prepare(
          "SELECT id, file_name, content_type, size, uploaded_at FROM order_files WHERE UPPER(order_code) = ? ORDER BY id DESC LIMIT 50"
        ).bind(orderCode).all();
        const out = (results || []).map(r => ({
          id: r.id,
          name: r.file_name,
          size: r.size,
          contentType: r.content_type || "application/octet-stream",
          uploaded: r.uploaded_at,
          url: "/files/" + encodeURIComponent(orderCode) + "/" + encodeURIComponent(r.file_name)
        }));
        return jsonResponse({ ok: true, files: out });
      }

      // GET /files/:orderCode/:filename (Admin/Staff ONLY via Authorization: Bearer header; query ?token= removed)
      const fileGetMatch = request.method === "GET" && url.pathname.match(/\/files\/([^/]+)\/(.+)$/);
      if (fileGetMatch) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureFilesTable(env.DB);
        const rawOrder = safeDecode(fileGetMatch[1]);
        const rawFile = safeDecode(fileGetMatch[2]);
        if (!rawOrder || !rawFile) return jsonResponse({ ok: false, error: "Invalid file path" }, 400);
        const orderCode = rawOrder.toUpperCase();
        const fileName = rawFile;
        const row = await env.DB.prepare(
          "SELECT id, content_type, data_b64 FROM order_files WHERE UPPER(order_code) = ? AND file_name = ? ORDER BY id DESC LIMIT 1"
        ).bind(orderCode, fileName).first();
        if (!row) return jsonResponse({ ok: false, error: "File not found" }, 404);
        let fullB64 = row.data_b64 || "";
        if (fullB64 === "__CHUNKED__") {
          const { results: chunks } = await env.DB.prepare(
            "SELECT chunk_b64 FROM order_file_chunks WHERE file_id = ? ORDER BY chunk_index ASC"
          ).bind(row.id).all();
          fullB64 = (chunks || []).map(c => c.chunk_b64).join("");
        }
        if (!fullB64) return jsonResponse({ ok: false, error: "File empty" }, 404);
        const bytes = base64ToBytes(fullB64);
        const extMatch = fileName.toLowerCase().match(/\.([a-z0-9]{1,8})$/);
        const canonicalMime = (extMatch && SAFE_MIME_BY_EXT[extMatch[1]]) || "application/octet-stream";
        const forceDownload = url.searchParams.get("download") === "1" || !INLINE_SAFE_MIMES.has(canonicalMime);
        const safeDlName = fileName.replace(/[\r\n"\\]/g, "_").slice(0, 120);
        const headers = new Headers(CORS_HEADERS);
        headers.set("Content-Type", canonicalMime);
        headers.set("Content-Disposition", (forceDownload ? "attachment" : "inline") + '; filename="' + safeDlName + '"');
        headers.set("Content-Security-Policy", "default-src 'none'; sandbox");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Cache-Control", "private, no-store");
        return new Response(bytes, { status: 200, headers });
      }


      // === Admin Issues / Incidents Tracker (Cloudflare D1, Admin/Staff protected) ===
      if (request.method === "GET" && url.pathname.endsWith("/issues")) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureIssuesTable(env.DB);
        const { results } = await env.DB.prepare(
          "SELECT id, title, area, severity, status, source, detail, created_at AS createdAt FROM admin_issues ORDER BY created_at DESC LIMIT 100"
        ).all();
        return jsonResponse({ ok: true, issues: results || [] });
      }
      if (request.method === "POST" && url.pathname.endsWith("/issues")) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureIssuesTable(env.DB);
        const body = await request.json().catch(() => ({}));
        const title = String(body.title || "").trim().slice(0, 180);
        if (!title) return jsonResponse({ ok: false, error: "Missing title" }, 400);
        const rawId = String(body.id || ("ISS-" + Math.floor(100000 + Math.random() * 900000))).trim();
        if (!/^ISS-[A-Z0-9_-]{3,24}$/i.test(rawId)) return jsonResponse({ ok: false, error: "Invalid issue id" }, 400);
        const allowedSeverities = ["عادي", "متوسط", "حرج", "عالي", "منخفض"];
        const allowedStatuses = ["مفتوحة", "قيد المعالجة", "تم الحل", "مغلقة"];
        const area = String(body.area || "أخرى").trim().slice(0, 60);
        const rawSev = String(body.severity || "عادي").trim().slice(0, 20);
        const severity = allowedSeverities.includes(rawSev) ? rawSev : "عادي";
        const rawStat = String(body.status || "مفتوحة").trim().slice(0, 30);
        const status = allowedStatuses.includes(rawStat) ? rawStat : "مفتوحة";
        const source = String(body.source || "يدوي").trim().slice(0, 20);
        const detail = String(body.detail || "").trim().slice(0, 500);
        const createdAt = new Date().toISOString().slice(0, 16).replace("T", " ");
        try {
          await env.DB.prepare(
            "INSERT INTO admin_issues (id, title, area, severity, status, source, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
          ).bind(rawId, title, area, severity, status, source, detail, createdAt).run();
        } catch (dbErr) {
          if (/UNIQUE/i.test(String(dbErr && dbErr.message || ""))) {
            return jsonResponse({ ok: false, error: "Issue ID already exists" }, 409);
          }
          throw dbErr;
        }
        return jsonResponse({ ok: true, id: rawId }, 201);
      }
      const issPatchMatch = request.method === "PATCH" && url.pathname.match(/\/issues\/([^/]+)$/);
      if (issPatchMatch) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureIssuesTable(env.DB);
        const id = safeDecode(issPatchMatch[1]);
        if (!id) return jsonResponse({ ok: false, error: "Invalid issue id" }, 400);
        const body = await request.json().catch(() => ({}));
        const allowedStatuses = ["مفتوحة", "قيد المعالجة", "تم الحل", "مغلقة"];
        const rawStat = String(body.status || "مفتوحة").trim().slice(0, 30);
        const status = allowedStatuses.includes(rawStat) ? rawStat : "مفتوحة";
        const upd = await env.DB.prepare("UPDATE admin_issues SET status = ? WHERE id = ?").bind(status, id).run();
        if (!upd.meta || !upd.meta.changes) return jsonResponse({ ok: false, error: "Issue not found" }, 404);
        return jsonResponse({ ok: true, id, status });
      }
      const issDelMatch = request.method === "DELETE" && url.pathname.match(/\/issues\/([^/]+)$/);
      if (issDelMatch) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) return jsonResponse({ ok: false, error: auth.error }, auth.status);
        await ensureIssuesTable(env.DB);
        const id = decodeURIComponent(issDelMatch[1]);
        if (id === "resolved") {
          await env.DB.prepare("DELETE FROM admin_issues WHERE status = 'تم الحل'").run();
          return jsonResponse({ ok: true, cleared: true });
        }
        await env.DB.prepare("DELETE FROM admin_issues WHERE id = ?").bind(id).run();
        return jsonResponse({ ok: true, id });
      }

      // POST /chat (Cloudflare Workers AI + rate limit + length cap)
      if (request.method === "POST" && url.pathname.endsWith("/chat")) {
        const chatRl = await checkEndpointRateLimit(env.DB, "chat:" + getClientIp(request), 20, 10 * 60 * 1000);
        if (!chatRl.allowed) return rateLimitResponse("TOO_MANY_MESSAGES", chatRl.retryAfterSec);
        const body = await request.json().catch(() => ({}));
        const userMsg = String(body.message || "").trim().slice(0, 600);
        if (!userMsg) return jsonResponse({ ok: false, error: "Missing message" }, 400);
        if (!env.AI) {
          return jsonResponse({ reply: null, fallback: true });
        }
        const isPiPlatform = String(body.platform || "national").toLowerCase() === "pi";
        const systemPrompt = isPiPlatform
          ? "أنت المساعد الذكي لمنصة الخدمات الرقمية Khadamat 3.0 بإدارة عماد الدين. أجب باللغة العربية الفصحى المبسطة باختصار ووضوح (3 جمل كحد أقصى). ساعد العملاء في اختيار الخدمات (تصميم CV، تنسيق المذكرات، خدمات إدارية، متاجر ومواقع)، والأسعار بالدينار دج وما يعادلها بالدولار واليورو وPi، وطرق الدفع (Pi Network، بريدي موب، Wise/Paysera، USDT)."
          : "أنت المساعد الذكي للمنصة الوطنية للخدمات الرقمية Khadamat 3.0 بإدارة عماد الدين في الجزائر. أجب باللغة العربية الفصحى المبسطة باختصار ووضوح (3 جمل كحد أقصى). ساعد العملاء في اختيار الخدمات والأسعار الوطنية بالدينار الجزائري (دج): التشغيل والضمان (ANEM/منحة البطالة 300 دج، CNAS/CASNOS 300 دج، CV احترافي 1000 دج)؛ الداخلية والعدل (حالة مدنية/بيومتري 350 دج، سوابق عدلية/مسابقات 400 دج، تنسيق وثائق PDF 400 دج)؛ التعليم والجامعة (تسجيلات ONEFD/BAC/BEM/التكوين 350 دج، منحة/WEBETU/WEBONOU/دكتوراه 400 دج، تنسيق مذكرات 2500 دج، عروض PPT 1500 دج، تدقيق لغوي 1200 دج)؛ الضرائب والتجارة (جبايتك/NIF/CNRC 1500 دج، هوية بصرية ≈10000 دج (شعار فرد 1000–3000، مؤسسة 5000–10000)، تصميم صفحة هبوط 5000–8000 وتطويرها 15000–50000 دج)؛ البريد والفواتير (الذهبية ECCP 400 دج، أتعاب تسديد الفواتير ADE/سونلغاز/EPAY 250 دج، تفعيل اشتراكات رقمية 800 دج)؛ ورشة التصنيع والطباعة بمغنية بأسعار السوق الجزائري (نسخ A4 أبيض وأسود 5 دج وجه/8 وجهين، كميات ≈3 دج، ملون 15/20 دج، صور 45–100 دج، شهادات 60 دج، تنسيق مذكرة ≈40 دج/صفحة، تجليد حلزوني ≈70 دج؛ طباعة تجارية: بطاقات 10–20 دج، فلاير 50–100 دج، ستيكر 1300–2000 دج/م²، بانر 1000–3000 دج/م²، فوركس 3500–6000 دج/م²، رول أب 3000–30000 دج؛ CNC وليزر للمتر المربع: خشب 3500–5000، فوركس 4000–7000، ألوكوبوند 6500–9000، أكريليك 9000–12000 دج، تغليف واجهة بالملصقات 2500 دج/م²؛ ضغط حراري: تيشيرت 1500–2000، وسادة 1300–1700، مئزر/قبعة 1000–1500، شريط 500–1200، كوب ≈950 دج؛ طباعة 3D من 500 دج والقطع الوظيفية 1000–5600 دج؛ عقود B2B بخصم مقترح 10–15%؛ بنود تُسعَّر ميدانياً وتُؤكَّد قبل الدفع: التجليد المقوّى للمذكرات، التغليف الحراري A4، المسح الضوئي Scan، تعبئة النماذج وحجز المواعيد، والتوصيل النهائي)، خيارات الاستلام (تسليم رقمي PDF/واتساب، استلام من مكتب مغنية مجاناً، توصيل محلي بمغنية، شحن 58 ولاية)، وطرق الدفع الوطنية فقط (بريدي موب / CCP، البطاقة الذهبية Edahabia، التحويل البنكي الوطني، والدفع نقداً عند التسليم). الروابط الحكومية الرسمية الجزائرية حسب القطاع عند طلبها: [التشغيل والضمان] تسجيل ANEM (https://wassitonline.anem.dz/Account/RegisterApplicant)، تجديد منحة البطالة (https://wassitonline.anem.dz/postulation/prolongationDemande)، موعد منحة البطالة وتغيير الهاتف (https://minha.anem.dz/)، انتساب CNAS (https://elhanaa.cnas.dz/)، عدم انتساب CNAS (https://elhanaa.cnas.dz/attestation_no_affiliation.xhtml)، عدم انتساب CASNOS (https://damancom.casnos.dz/non-affiliation). [الداخلية والعدل] الحالة المدنية والشباك عن بعد (https://services.interieur.gov.dz/ar/)، جواز السفر وبطاقة التعريف البيومتريين (https://passeport.interieur.gov.dz/fr/)، بوابة الرقمنة DZDS (https://sso.dzds.dz/ac/#/index)، السوابق العدلية (https://www.mjustice.gov.dz/ar/%d8%b5%d9%80%d8%ad%d9%8a%d9%81%d8%a9%d8%a7%d9%84%d8%b3%d9%88%d8%a7%d8%a8%d9%82-%d8%a7%d9%84%d9%82%d8%b6%d8%a7%d8%a6%d9%8a%d8%a9/)، مسابقة إدارة السجون (https://dgapr.mjustice.gov.dz/). [التعليم والجامعات والتكوين] مراسلة ONEFD (https://inscriptic.onefd.edu.dz/login)، فضاء الأولياء (https://awlyaa.education.dz/login)، دفع حقوق الامتحانات (https://epay.education.dz)، استدعاء BAC (https://bac.onec.dz)، استدعاء BEM (https://bem.onec.dz)، التوجيه الجامعي (https://www.orientation-esi.dz)، WEBETU (https://progres.mesrs.dz/webetu)، WEBONOU (https://progres.mesrs.dz/webonou)، المنحة الجامعية (https://progres.mesrs.dz/eminha/login.xhtml)، الدكتوراه (https://progres.mesrs.dz/webdoctorat/)، التكوين المهني (https://takwin.dz/). [الضرائب والتجارة] جبايتك (https://jibayatic.mf.gov.dz)، NIF (https://nifenligne.mf.gov.dz)، مساهمتك (https://moussahamatic.mfdgi.gov.dz)، DGI (https://www.mfdgi.gov.dz)، السجل التجاري Sidjilcom (https://sidjilcom.cnrc.dz/). [البريد والفواتير] الذهبية ECCP (https://eccp.poste.dz/login)، بريد نت (https://baridinet.poste.dz/)، دفع فاتورة الماء ADE (https://www.ade.dz/e-paiement)، سونلغاز (https://www.sonelgaz.dz/).";
        const aiRes = await env.AI.run("@cf/meta/llama-3.1-8b-instruct-fast", {
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userMsg },
          ],
        });
        return jsonResponse({ reply: aiRes?.response || null });
      }

      if (!env.DB) {
        return jsonResponse({ error: "D1 database binding 'DB' is not configured." }, 500);
      }

      // GET /orders?code=ORD-1025 (public tracking) | GET /orders (admin/staff ONLY)
      if (request.method === "GET" && url.pathname.endsWith("/orders")) {
        const code = url.searchParams.get("code");
        if (code) {
          const trkRl = await checkEndpointRateLimit(env.DB, "track:" + getClientIp(request), 30, 10 * 60 * 1000);
          if (!trkRl.allowed) return rateLimitResponse("TOO_MANY_REQUESTS", trkRl.retryAfterSec);
          const row = await env.DB.prepare(
            "SELECT order_code, service_id, service_title, package_id, package_label, price, days, status, created_at, completed_at, contact FROM orders WHERE UPPER(order_code) = UPPER(?) LIMIT 1"
          ).bind(code.trim()).first();
          if (!row) return jsonResponse({ order: null });
          const reqContact = (url.searchParams.get("contact") || "").replace(/\D/g, "");
          const storedContact = String(row.contact || "").replace(/\D/g, "");
          const isOwnerVerified = reqContact.length >= 6 && storedContact && storedContact.includes(reqContact);
          const safeOrder = {
            order_code: row.order_code,
            service_id: row.service_id,
            service_title: row.service_title,
            package_id: row.package_id,
            package_label: row.package_label,
            price: row.price,
            days: row.days,
            status: row.status,
            created_at: row.created_at,
            completed_at: row.completed_at,
            contact: isOwnerVerified ? row.contact : ""
          };
          return jsonResponse({ order: safeOrder });
        }
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) {
          return jsonResponse({ ok: false, error: auth.error }, auth.status);
        }
        if (Date.now() - __lastFilePurgeAt > 900000) { __lastFilePurgeAt = Date.now(); await purgeExpiredOrderFiles(env).catch(() => {}); }
        const { results } = await env.DB.prepare(
          "SELECT * FROM orders ORDER BY id DESC LIMIT 200"
        ).all();
        return jsonResponse({ orders: results || [] });
      }

      // POST /orders
      if (request.method === "POST" && url.pathname.endsWith("/orders")) {
        const ordRl = await checkEndpointRateLimit(env.DB, "orders:" + getClientIp(request), 10, 10 * 60 * 1000);
        if (!ordRl.allowed) return rateLimitResponse("TOO_MANY_ORDERS", ordRl.retryAfterSec);
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== "object") return jsonResponse({ ok: false, error: "INVALID_JSON" }, 400);
        const cleanOrdCode = String(body.order_code || "").trim().toUpperCase();
        const cleanPrice = Number(body.price);
        const cleanDays = Number(body.days || 1);
        if (!/^ORD-[A-Z0-9_-]{3,24}$/i.test(cleanOrdCode) || !Number.isFinite(cleanPrice) || cleanPrice < 0 || cleanPrice > 5000000 || !Number.isFinite(cleanDays) || cleanDays < 1 || cleanDays > 365) {
          return jsonResponse({ ok: false, error: "Invalid order fields" }, 400);
        }
        body.order_code = cleanOrdCode;
        body.price = Math.round(cleanPrice);
        body.days = Math.round(cleanDays);
        const cleanClient = String(body.client_name || "").trim().slice(0, 120);
        const cleanContact = String(body.contact || "").trim().slice(0, 80);
        const cleanServiceId = String(body.service_id || "").trim().slice(0, 60);
        const cleanServiceTitle = String(body.service_title || "").trim().slice(0, 160);
        const cleanPkgId = String(body.package_id || "basic").trim().slice(0, 40);
        const cleanPkgLabel = String(body.package_label || "الباقة الأساسية").trim().slice(0, 80);
        const cleanFiles = (Array.isArray(body.files) ? body.files : []).slice(0, 10).map(x => String(x || "").slice(0, 160));
        const cleanNotes = String(body.notes || "").trim().slice(0, 1500);
        const cleanPiUser = body.pi_username ? String(body.pi_username).trim().slice(0, 64) : null;
        if (!body.order_code || !cleanClient || !cleanServiceTitle) {
          return jsonResponse({ ok: false, error: "Missing required fields" }, 400);
        }
        try {
          await env.DB.prepare(
            "INSERT INTO orders (order_code, client_name, contact, service_id, service_title, package_id, package_label, price, days, files, notes, status, pi_username) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
          ).bind(
            body.order_code,
            cleanClient,
            cleanContact,
            cleanServiceId,
            cleanServiceTitle,
            cleanPkgId,
            cleanPkgLabel,
            body.price,
            body.days,
            JSON.stringify(cleanFiles),
            cleanNotes,
            "جديد", // Always force initial status server-side
            cleanPiUser
          ).run();
        } catch (dbErr) {
          if (/UNIQUE/i.test(String(dbErr && dbErr.message || ""))) {
            return jsonResponse({ ok: false, error: "Order code already exists" }, 409);
          }
          throw dbErr;
        }
        body.client_name = cleanClient;
        body.contact = cleanContact;
        body.service_title = cleanServiceTitle;
        body.status = "جديد";

        const adminChatId = env.TELEGRAM_CHAT_ID || env.TELEGRAM_ADMIN_ID;
        if (env.TELEGRAM_BOT_TOKEN && adminChatId) {
          const orderCodeStr = String(body.order_code || "").toUpperCase();
          const msg = "طلب جديد (" + orderCodeStr + ")\nالعميل: " + body.client_name + "\nالتواصل: " + (body.contact || "") + "\nالخدمة: " + body.service_title + "\nالسعر: " + body.price + " دج\nالحالة: " + (body.status || "جديد");
          const replyMarkup = {
            inline_keyboard: [[
              { text: "قيد المراجعة", callback_data: "st:" + orderCodeStr + ":rev" },
              { text: "قيد التنفيذ", callback_data: "st:" + orderCodeStr + ":prog" },
              { text: "مكتمل", callback_data: "st:" + orderCodeStr + ":done" }
            ]]
          };
          await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ chat_id: adminChatId, text: msg, reply_markup: replyMarkup }),
          }).catch(() => {});
        }

        return jsonResponse({ ok: true, order_code: body.order_code }, 201);
      }

      // PATCH /orders (admin/staff protected)
      if (request.method === "PATCH" && url.pathname.endsWith("/orders")) {
        const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
        if (!auth.ok) {
          return jsonResponse({ ok: false, error: auth.error }, auth.status);
        }
        const body = await request.json().catch(() => ({}));
        if (!body.order_code || !body.status) {
          return jsonResponse({ error: "Missing order_code or status" }, 400);
        }
        await env.DB.prepare(
          "UPDATE orders SET status = ? WHERE UPPER(order_code) = UPPER(?)"
        ).bind(body.status, body.order_code).run();
        await markOrderFilesCompleted(env.DB, body.order_code, String(body.status || '').trim() === 'مكتمل').catch(() => {});
        return jsonResponse({ ok: true });
      }

      // PATCH /orders/:code
      const patchMatch = url.pathname.match(/\/orders\/([^/]+)$/);
      if (request.method === "PATCH" && patchMatch) {
        const orderCode = decodeURIComponent(patchMatch[1]);
        const body = await request.json().catch(() => ({}));

        const hasStatus = typeof body.status === "string" && body.status.trim() !== "";
        const hasNotes = typeof body.notes === "string";
        const isCustomerTransferRefOnly =
          !hasStatus && hasNotes && body.notes.includes("[مرجع التحويل:");

        if (!isCustomerTransferRefOnly) {
          const auth = await verifyAdminRequest(request, env, ["admin", "staff"]);
          if (!auth.ok) {
            return jsonResponse({ ok: false, error: auth.error }, auth.status);
          }
        }

        if (hasStatus && hasNotes) {
          await env.DB.prepare(
            "UPDATE orders SET status = ?, notes = ? WHERE UPPER(order_code) = UPPER(?)"
          ).bind(body.status, body.notes, orderCode).run();
          await markOrderFilesCompleted(env.DB, orderCode, String(body.status || '').trim() === 'مكتمل').catch(() => {});
        } else if (hasStatus) {
          await env.DB.prepare(
            "UPDATE orders SET status = ? WHERE UPPER(order_code) = UPPER(?)"
          ).bind(body.status, orderCode).run();
          await markOrderFilesCompleted(env.DB, orderCode, String(body.status || '').trim() === 'مكتمل').catch(() => {});
        } else if (hasNotes) {
          if (isCustomerTransferRefOnly) {
            const refRl = await checkEndpointRateLimit(env.DB, "ref:" + getClientIp(request), 10, 10 * 60 * 1000);
            if (!refRl.allowed) return rateLimitResponse("TOO_MANY_ATTEMPTS", refRl.retryAfterSec);
            const existing = await env.DB.prepare(
              "SELECT notes, contact FROM orders WHERE UPPER(order_code) = UPPER(?) LIMIT 1"
            ).bind(orderCode).first();
            if (!existing) return jsonResponse({ ok: false, error: "Order not found" }, 404);
            const reqContact = String(body.contact || "").replace(/\D/g, "");
            const storedContact = String(existing.contact || "").replace(/\D/g, "");
            if (storedContact.length >= 6 && (reqContact.length < 6 || !storedContact.includes(reqContact))) {
              return jsonResponse({ ok: false, error: "ORDER_OWNERSHIP_REQUIRED" }, 403);
            }
            const refMatch = body.notes.match(/\[مرجع التحويل:[^\]]{1,120}\]/);
            const refSnippet = (refMatch ? refMatch[0] : "").trim();
            if (!refSnippet) return jsonResponse({ ok: false, error: "Invalid transfer reference" }, 400);
            const merged = (existing.notes ? (String(existing.notes) + " | " + refSnippet) : refSnippet).slice(0, 2000);
            await env.DB.prepare(
              "UPDATE orders SET notes = ? WHERE UPPER(order_code) = UPPER(?)"
            ).bind(merged, orderCode).run();
          } else {
            await env.DB.prepare(
              "UPDATE orders SET notes = ? WHERE UPPER(order_code) = UPPER(?)"
            ).bind(body.notes, orderCode).run();
          }
        } else {
          return jsonResponse({ error: "Nothing to update" }, 400);
        }
        return jsonResponse({ ok: true });
      }

      // DELETE /orders/:code (admin ONLY)
      const deleteMatch = url.pathname.match(/\/orders\/([^/]+)$/);
      if (request.method === "DELETE" && deleteMatch) {
        const auth = await verifyAdminRequest(request, env, ["admin"]);
        if (!auth.ok) {
          return jsonResponse({ ok: false, error: auth.error }, auth.status);
        }
        const orderCode = safeDecode(deleteMatch[1]);
        if (!orderCode) return jsonResponse({ ok: false, error: "Invalid order code" }, 400);
        await ensureFilesTable(env.DB);
        await env.DB.prepare(
          "DELETE FROM order_file_chunks WHERE file_id IN (SELECT id FROM order_files WHERE UPPER(order_code) = UPPER(?))"
        ).bind(orderCode).run().catch(() => {});
        await env.DB.prepare(
          "DELETE FROM order_files WHERE UPPER(order_code) = UPPER(?)"
        ).bind(orderCode).run().catch(() => {});
        await env.DB.prepare(
          "DELETE FROM orders WHERE UPPER(order_code) = UPPER(?)"
        ).bind(orderCode).run();
        return jsonResponse({ ok: true, deleted: orderCode });
      }

      // POST /payments/approve
      if (request.method === "POST" && url.pathname.endsWith("/payments/approve")) {
        if (!env.PI_API_KEY) {
          return jsonResponse({ error: "PI_API_KEY secret is not configured in Cloudflare Worker." }, 500);
        }
        const payBody = await request.json().catch(() => null);
        if (!payBody || typeof payBody !== "object") return jsonResponse({ ok: false, error: "INVALID_JSON" }, 400);
        const { paymentId } = payBody;
        if (!paymentId) return jsonResponse({ error: "Missing paymentId" }, 400);
        const res = await fetch("https://api.minepi.com/v2/payments/" + encodeURIComponent(paymentId) + "/approve", {
          method: "POST",
          headers: { Authorization: "Key " + env.PI_API_KEY, "Content-Type": "application/json" },
        });
        const data = await res.json().catch(() => ({}));
        return jsonResponse(data, res.status);
      }

      // POST /payments/complete
      if (request.method === "POST" && url.pathname.endsWith("/payments/complete")) {
        if (!env.PI_API_KEY) {
          return jsonResponse({ error: "PI_API_KEY secret is not configured in Cloudflare Worker." }, 500);
        }
        const compBody = await request.json().catch(() => null);
        if (!compBody || typeof compBody !== "object") return jsonResponse({ ok: false, error: "INVALID_JSON" }, 400);
        const { paymentId, txid, orderCode } = compBody;
        if (!paymentId || !txid) return jsonResponse({ error: "Missing paymentId or txid" }, 400);
        const res = await fetch("https://api.minepi.com/v2/payments/" + encodeURIComponent(paymentId) + "/complete", {
          method: "POST",
          headers: { Authorization: "Key " + env.PI_API_KEY, "Content-Type": "application/json" },
          body: JSON.stringify({ txid }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && orderCode) {
          await env.DB.prepare(
            "UPDATE orders SET notes = TRIM(COALESCE(notes, '') || ' | تم الدفع بـ Pi: ' || ?) WHERE order_code = ?"
          ).bind(txid, orderCode).run().catch(() => {});
        }
        return jsonResponse(data, res.status);
      }

      // POST /telegram/webhook (Interactive Telegram Bot + Admin Controls + Workers AI)
      if (request.method === "POST" && url.pathname.endsWith("/telegram/webhook")) {
        if (env.TELEGRAM_WEBHOOK_SECRET) {
          const gotSecret = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
          if (!safeEqual(gotSecret, String(env.TELEGRAM_WEBHOOK_SECRET))) {
            return jsonResponse({ ok: false, error: "Unauthorized webhook" }, 401);
          }
        }
        const update = await request.json().catch(() => ({}));
        if (!env.TELEGRAM_BOT_TOKEN) {
          return jsonResponse({ ok: true });
        }
        const adminChatId = String(env.TELEGRAM_CHAT_ID || env.TELEGRAM_ADMIN_ID || "").trim();
        const tgApi = "https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN;

        // A. Handle Admin Inline Button Clicks (Update Order Status in D1)
        if (update.callback_query) {
          const cb = update.callback_query;
          const cbId = cb.id;
          const fromId = String((cb.from && cb.from.id) || "");
          const chatId = String((cb.message && cb.message.chat && cb.message.chat.id) || "");
          const isAdmin = Boolean(adminChatId && (fromId === adminChatId || chatId === adminChatId));
          const data = String(cb.data || "");

          if (!isAdmin) {
            await fetch(tgApi + "/answerCallbackQuery", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ callback_query_id: cbId, text: "هذا الإجراء مخصّص للمدير فقط.", show_alert: true }),
            }).catch(() => {});
            return jsonResponse({ ok: true });
          }

          const parts = data.split(":");
          const statusMap = {
            rev: "قيد المراجعة",
            prog: "قيد التنفيذ",
            done: "مكتمل"
          };
          if (parts[0] === "st" && parts.length === 3 && statusMap[parts[2]] && env.DB) {
            const orderCode = parts[1].toUpperCase();
            const newStatus = statusMap[parts[2]];
            await env.DB.prepare(
              "UPDATE orders SET status = ? WHERE UPPER(order_code) = UPPER(?)"
            ).bind(newStatus, orderCode).run().catch(() => {});
            await markOrderFilesCompleted(env.DB, orderCode, String(newStatus || '').trim() === 'مكتمل').catch(() => {});

            await fetch(tgApi + "/answerCallbackQuery", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ callback_query_id: cbId, text: "تم تحديث " + orderCode + " إلى: " + newStatus }),
            }).catch(() => {});

            if (cb.message && cb.message.message_id && cb.message.chat) {
              const oldText = String(cb.message.text || ("الطلب " + orderCode));
              const updatedText = /الحالة.*:/.test(oldText)
                ? oldText.replace(/الحالة.*:.*/, "الحالة الحالية: " + newStatus)
                : oldText + "\nالحالة الحالية: " + newStatus;
              await fetch(tgApi + "/editMessageText", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  chat_id: cb.message.chat.id,
                  message_id: cb.message.message_id,
                  text: updatedText,
                  reply_markup: {
                    inline_keyboard: [[
                      { text: newStatus === "قيد المراجعة" ? "✓ قيد المراجعة" : "قيد المراجعة", callback_data: "st:" + orderCode + ":rev" },
                      { text: newStatus === "قيد التنفيذ" ? "✓ قيد التنفيذ" : "قيد التنفيذ", callback_data: "st:" + orderCode + ":prog" },
                      { text: newStatus === "مكتمل" ? "✓ مكتمل" : "مكتمل", callback_data: "st:" + orderCode + ":done" }
                    ]]
                  }
                }),
              }).catch(() => {});
            }
          } else {
            await fetch(tgApi + "/answerCallbackQuery", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ callback_query_id: cbId, text: "تعذّر تنفيذ الإجراء." }),
            }).catch(() => {});
          }
          return jsonResponse({ ok: true });
        }

        // B. Handle Text Messages (/start, /help, ORD-XXXX lookup, Workers AI Q&A)
        const msg = update.message || update.edited_message || null;
        if (!msg || !msg.chat || !msg.chat.id) {
          return jsonResponse({ ok: true });
        }
        const chatId = msg.chat.id;
        const isAdminChat = Boolean(adminChatId && String(chatId) === adminChatId);
        const text = String(msg.text || "").trim();
        let reply = "";
        let replyMarkup = null;

        if (text === "/start" || text === "/help") {
          reply = "مرحباً بك في بوت المنصة الوطنية للخدمات الرقمية Khadamat 3.0!\n\n" +
            "• أرسل رقم طلبك (مثال: ORD-1046) لمعرفة حالته فوراً.\n" +
            "• أو اسألني أي سؤال عن خدماتنا والأسعار وطرق الدفع الوطنية.\n" +
            "• الموقع الرسمي:\nhttps://khadamat-dz.pro-web3.workers.dev";
        } else if (/^ORD-\d+$/i.test(text) && env.DB) {
          const code = text.toUpperCase();
          const row = await env.DB.prepare(
            "SELECT order_code, service_title, price, status FROM orders WHERE UPPER(order_code) = UPPER(?) LIMIT 1"
          ).bind(code).first();
          if (row) {
            reply = "تفاصيل الطلب " + row.order_code + ":\n" +
              "• الخدمة: " + row.service_title + "\n" +
              "• المبلغ: " + row.price + " دج\n" +
              "• الحالة الحالية: " + row.status;
            if (isAdminChat) {
              replyMarkup = {
                inline_keyboard: [[
                  { text: row.status === "قيد المراجعة" ? "✓ قيد المراجعة" : "قيد المراجعة", callback_data: "st:" + row.order_code + ":rev" },
                  { text: row.status === "قيد التنفيذ" ? "✓ قيد التنفيذ" : "قيد التنفيذ", callback_data: "st:" + row.order_code + ":prog" },
                  { text: row.status === "مكتمل" ? "✓ مكتمل" : "مكتمل", callback_data: "st:" + row.order_code + ":done" }
                ]]
              };
            }
          } else {
            reply = "لم يتم العثور على طلب بالرقم " + code + ". تأكد من الرقم وأعد المحاولة.";
          }
        } else if (text && env.AI) {
          try {
            const systemPrompt = "أنت المساعد الذكي لبوت تلجرام الرسمي للمنصة الوطنية للخدمات الرقمية Khadamat 3.0 بإدارة عماد الدين في الجزائر (الموقع: https://khadamat-dz.pro-web3.workers.dev). أجب بنفس لغة رسالة المستخدم (العربية افتراضياً أو الفرنسية أو الإنجليزية) باختصار ووضوح في 3 جمل كحد أقصى. ساعد العملاء في اختيار الخدمات والأسعار الوطنية بالدينار الجزائري (دج): التشغيل والضمان (ANEM/منحة البطالة 300 دج، CNAS/CASNOS 300 دج، CV احترافي 1000 دج)؛ الداخلية والعدل (حالة مدنية/بيومتري 350 دج، سوابق عدلية/مسابقات 400 دج، تنسيق وثائق PDF 400 دج)؛ التعليم والجامعة (تسجيلات ONEFD/BAC/BEM/التكوين 350 دج، منحة/WEBETU/WEBONOU/دكتوراه 400 دج، تنسيق مذكرات 2500 دج، عروض PPT 1500 دج، تدقيق لغوي 1200 دج)؛ الضرائب والتجارة (جبايتك/NIF/CNRC 1500 دج، هوية بصرية ≈10000 دج (شعار فرد 1000–3000، مؤسسة 5000–10000)، تصميم صفحة هبوط 5000–8000 وتطويرها 15000–50000 دج)؛ البريد والفواتير (الذهبية ECCP 400 دج، أتعاب تسديد الفواتير ADE/سونلغاز/EPAY 250 دج، تفعيل اشتراكات رقمية 800 دج)؛ ورشة التصنيع والطباعة بمغنية بأسعار السوق الجزائري (نسخ A4 أبيض وأسود 5 دج وجه/8 وجهين، كميات ≈3 دج، ملون 15/20 دج، صور 45–100 دج، شهادات 60 دج، تنسيق مذكرة ≈40 دج/صفحة، تجليد حلزوني ≈70 دج؛ طباعة تجارية: بطاقات 10–20 دج، فلاير 50–100 دج، ستيكر 1300–2000 دج/م²، بانر 1000–3000 دج/م²، فوركس 3500–6000 دج/م²، رول أب 3000–30000 دج؛ CNC وليزر للمتر المربع: خشب 3500–5000، فوركس 4000–7000، ألوكوبوند 6500–9000، أكريليك 9000–12000 دج، تغليف واجهة بالملصقات 2500 دج/م²؛ ضغط حراري: تيشيرت 1500–2000، وسادة 1300–1700، مئزر/قبعة 1000–1500، شريط 500–1200، كوب ≈950 دج؛ طباعة 3D من 500 دج والقطع الوظيفية 1000–5600 دج؛ عقود B2B بخصم مقترح 10–15%؛ بنود تُسعَّر ميدانياً وتُؤكَّد قبل الدفع: التجليد المقوّى للمذكرات، التغليف الحراري A4، المسح الضوئي Scan، تعبئة النماذج وحجز المواعيد، والتوصيل النهائي)، خيارات الاستلام (تسليم رقمي PDF/واتساب، استلام من مكتب مغنية مجاناً، توصيل محلي بمغنية، شحن 58 ولاية)، وطرق الدفع الوطنية فقط (بريدي موب / CCP، البطاقة الذهبية Edahabia، التحويل البنكي الوطني، والدفع نقداً عند التسليم). وإذا أراد العميل تتبع طلبه، وجّهه لإرسال رقم الطلب مثل ORD-1046. الروابط الحكومية الرسمية الجزائرية حسب القطاع عند طلبها: [التشغيل والضمان] تسجيل ANEM (https://wassitonline.anem.dz/Account/RegisterApplicant)، تجديد منحة البطالة (https://wassitonline.anem.dz/postulation/prolongationDemande)، موعد منحة البطالة وتغيير الهاتف (https://minha.anem.dz/)، انتساب CNAS (https://elhanaa.cnas.dz/)، عدم انتساب CNAS (https://elhanaa.cnas.dz/attestation_no_affiliation.xhtml)، عدم انتساب CASNOS (https://damancom.casnos.dz/non-affiliation). [الداخلية والعدل] الحالة المدنية والشباك عن بعد (https://services.interieur.gov.dz/ar/)، جواز السفر وبطاقة التعريف البيومتريين (https://passeport.interieur.gov.dz/fr/)، بوابة الرقمنة DZDS (https://sso.dzds.dz/ac/#/index)، السوابق العدلية (https://www.mjustice.gov.dz/ar/%d8%b5%d9%80%d8%ad%d9%8a%d9%81%d8%a9%d8%a7%d9%84%d8%b3%d9%88%d8%a7%d8%a8%d9%82-%d8%a7%d9%84%d9%82%d8%b6%d8%a7%d8%a6%d9%8a%d8%a9/)، مسابقة إدارة السجون (https://dgapr.mjustice.gov.dz/). [التعليم والجامعات والتكوين] مراسلة ONEFD (https://inscriptic.onefd.edu.dz/login)، فضاء الأولياء (https://awlyaa.education.dz/login)، دفع حقوق الامتحانات (https://epay.education.dz)، استدعاء BAC (https://bac.onec.dz)، استدعاء BEM (https://bem.onec.dz)، التوجيه الجامعي (https://www.orientation-esi.dz)، WEBETU (https://progres.mesrs.dz/webetu)، WEBONOU (https://progres.mesrs.dz/webonou)، المنحة الجامعية (https://progres.mesrs.dz/eminha/login.xhtml)، الدكتوراه (https://progres.mesrs.dz/webdoctorat/)، التكوين المهني (https://takwin.dz/). [الضرائب والتجارة] جبايتك (https://jibayatic.mf.gov.dz)، NIF (https://nifenligne.mf.gov.dz)، مساهمتك (https://moussahamatic.mfdgi.gov.dz)، DGI (https://www.mfdgi.gov.dz)، السجل التجاري Sidjilcom (https://sidjilcom.cnrc.dz/). [البريد والفواتير] الذهبية ECCP (https://eccp.poste.dz/login)، بريد نت (https://baridinet.poste.dz/)، دفع فاتورة الماء ADE (https://www.ade.dz/e-paiement)، سونلغاز (https://www.sonelgaz.dz/).";
            const aiRes = await env.AI.run("@cf/meta/llama-3.1-8b-instruct-fast", {
              messages: [
                { role: "system", content: systemPrompt },
                { role: "user", content: text }
              ]
            });
            reply = String((aiRes && aiRes.response) || "").trim();
          } catch (e) {
            reply = "";
          }
          if (!reply) {
            reply = "لتتبع طلبك أرسل رقم الطلب مثل: ORD-1046\nأو تصفح خدماتنا عبر:\nhttps://khadamat-dz.pro-web3.workers.dev";
          }
        } else {
          reply = "لتتبع طلبك أرسل رقم الطلب مثل: ORD-1046\nأو تصفح خدماتنا عبر:\nhttps://khadamat-dz.pro-web3.workers.dev";
        }

        const payload = { chat_id: chatId, text: reply };
        if (replyMarkup) payload.reply_markup = replyMarkup;

        await fetch(tgApi + "/sendMessage", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }).catch(() => {});

        return jsonResponse({ ok: true });
      }

      return jsonResponse({ ok: true, message: "Khadamat Cloudflare Worker API" });
    } catch (err) {
      console.error("WORKER_ERROR", err);
      return jsonResponse({ ok: false, error: "INTERNAL_ERROR" }, 500);
    }
  },

  async scheduled(event, env, ctx) {
    if (ctx && ctx.waitUntil) {
      ctx.waitUntil(purgeExpiredOrderFiles(env));
    } else {
      await purgeExpiredOrderFiles(env);
    }
  },
};
