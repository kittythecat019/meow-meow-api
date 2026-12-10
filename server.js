
"use strict";

require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const GATEWAY_API_TOKEN = process.env.GATEWAY_API_TOKEN;
const GROQ_URL = (
  process.env.GROQ_BASE_URL || "https://api.groq.com/openai/v1"
).replace(/\/+$/, "");

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  throw new Error("ADMIN_PASSWORD must have at least 16 characters");
}

if (!GATEWAY_API_TOKEN || GATEWAY_API_TOKEN.length < 24) {
  throw new Error("GATEWAY_API_TOKEN must have at least 24 characters");
}

// ======================================
// FIXED ENVIRONMENT API KEYS
// ======================================

let configuredKeys;

try {
  configuredKeys = JSON.parse(process.env.GROQ_API_KEYS || "[]");
} catch {
  throw new Error("GROQ_API_KEYS must be valid JSON");
}

if (!Array.isArray(configuredKeys) || configuredKeys.length === 0) {
  throw new Error("GROQ_API_KEYS is empty. Add keys in Render Environment.");
}

const keys = configuredKeys.map((item, index) => {
  if (!item || typeof item.api_key !== "string" || !item.api_key.trim()) {
    throw new Error(`GROQ_API_KEYS item ${index + 1} has an invalid api_key`);
  }

  return {
    id: Number(item.id) || index + 1,
    label: String(item.label || `Groq Key ${index + 1}`).slice(0, 80),
    api_key: item.api_key.trim(),
    priority: Number.isFinite(Number(item.priority))
      ? Number(item.priority)
      : index + 1,

    // Runtime state: resets when Render restarts.
    enabled: item.enabled !== false,
    status: "unknown",
    lastError: null,
    lastUsedAt: null,
    cooldownUntil: null
  };
});

keys.sort((a, b) => a.priority - b.priority || a.id - b.id);

const logs = [];
let nextLogId = 1;

if (process.env.TRUST_PROXY === "1") {
  app.set("trust proxy", 1);
}

app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

// ======================================
// AUTHENTICATION
// ======================================

const sessions = new Map();

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function adminAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const expiry = sessions.get(token);

  if (!token || !expiry || expiry < Date.now()) {
    sessions.delete(token);
    return res.status(401).json({
      error: { message: "Unauthorized" }
    });
  }

  req.sessionToken = token;
  next();
}

function gatewayAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.replace(/^Bearer\s+/i, "");

  if (!safeEqual(token, GATEWAY_API_TOKEN)) {
    return res.status(401).json({
      error: { message: "Invalid Gateway API Token" }
    });
  }

  next();
}

// ======================================
// HELPERS
// ======================================

function maskKey(key) {
  if (key.length < 12) return "••••••••";
  return key.slice(0, 6) + "..." + key.slice(-4);
}

function addLog(key, status, outcome, detail = "") {
  logs.unshift({
    id: nextLogId++,
    created_at: new Date().toISOString(),
    key_id: key ? key.id : null,
    label: key ? key.label : null,
    status: status || null,
    outcome,
    detail: String(detail || "").slice(0, 500)
  });

  if (logs.length > 5000) logs.length = 5000;
}

function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return {
      error: { message: text || "Unknown upstream error" }
    };
  }
}

function parseRetryTime(response) {
  const now = Date.now();
  const retryAfter = response.headers.get("retry-after");

  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds)) {
      return now + Math.max(1, seconds) * 1000;
    }

    const date = Date.parse(retryAfter);
    if (Number.isFinite(date)) return Math.max(now + 1000, date);
  }

  const reset =
    response.headers.get("x-ratelimit-reset-requests") ||
    response.headers.get("x-ratelimit-reset-tokens");

  if (reset) {
    const match = reset.match(/(\d+(?:\.\d+)?)(ms|s|m|h)?/i);

    if (match) {
      const amount = Number(match[1]);
      const unit = (match[2] || "s").toLowerCase();
      const multiplier = {
        ms: 1,
        s: 1000,
        m: 60000,
        h: 3600000
      }[unit];

      return now + Math.max(1000, amount * multiplier);
    }
  }

  return now + 60000;
}

function updateKey(key, status, error = null, cooldown = null) {
  key.status = status;
  key.lastError = error;
  key.lastUsedAt = new Date().toISOString();
  key.cooldownUntil = cooldown
    ? new Date(cooldown).toISOString()
    : null;
}

// ======================================
// HEALTH
// ======================================

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "Meow Meow API",
    storage: "Render Environment + Memory",
    configuredKeys: keys.length
  });
});

// ======================================
// ADMIN LOGIN
// ======================================

app.post("/admin/login", (req, res) => {
  const password = req.body?.password;

  if (!password || !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({
      error: { message: "Sai mật khẩu quản trị" }
    });
  }

  const token = createToken();

  sessions.set(token, Date.now() + 12 * 60 * 60 * 1000);

  res.json({ token, expiresIn: 43200 });
});

app.post("/admin/logout", adminAuth, (req, res) => {
  sessions.delete(req.sessionToken);
  res.json({ ok: true });
});

// ======================================
// ADMIN: READ-ONLY KEY LIST
// ======================================

app.get("/admin/keys", adminAuth, (req, res) => {
  res.json(keys.map(key => ({
    id: key.id,
    label: key.label,
    maskedKey: maskKey(key.api_key),
    enabled: key.enabled,
    priority: key.priority,
    status: key.status,
    lastError: key.lastError,
    lastUsedAt: key.lastUsedAt,
    cooldownUntil: key.cooldownUntil
  })));
});

// Credentials cannot be changed through the dashboard.
app.post("/admin/keys", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are fixed in Render Environment. Edit GROQ_API_KEYS there."
    }
  });
});

app.patch("/admin/keys/:id", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are read-only. Edit GROQ_API_KEYS in Render Environment."
    }
  });
});

app.delete("/admin/keys/:id", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are read-only. Edit GROQ_API_KEYS in Render Environment."
    }
  });
});

// Reset runtime cooldown manually.
app.post("/admin/keys/:id/reset", adminAuth, (req, res) => {
  const key = keys.find(item => item.id === Number(req.params.id));

  if (!key) {
    return res.status(404).json({ error: "Không tìm thấy Key" });
  }

  key.cooldownUntil = null;
  key.status = key.enabled ? "ready" : "invalid";
  key.lastError = null;

  res.json({ ok: true });
});

// ======================================
// ADMIN: STATISTICS
// ======================================

app.get("/admin/stats", adminAuth, (req, res) => {
  const now = Date.now();
  const yesterday = now - 24 * 60 * 60 * 1000;

  const enabled = keys.filter(key => key.enabled);

  const ready = enabled.filter(key =>
    !key.cooldownUntil || Date.parse(key.cooldownUntil) <= now
  );

  const limited = enabled.filter(key =>
    key.cooldownUntil && Date.parse(key.cooldownUntil) > now
  );

  const recent = logs.filter(log =>
    Date.parse(log.created_at) > yesterday
  );

  const successes = recent.filter(log =>
    log.outcome === "success"
  ).length;

  res.json({
    keys: {
      total: keys.length,
      enabled: enabled.length,
      ready: ready.length,
      limited: limited.length
    },
    last24h: {
      requests: recent.length,
      successes,
      failures: recent.length - successes
    }
  });
});

// ======================================
// ADMIN: REQUEST HISTORY
// ======================================

app.get("/admin/logs", adminAuth, (req, res) => {
  res.json(logs.slice(0, 100));
});

// ======================================
// GROQ ROTATION ENGINE
// ======================================

app.post("/v1/chat/completions", gatewayAuth, async (req, res) => {
  if (req.body?.stream === true) {
    return res.status(400).json({
      error: {
        message: "Streaming chưa được hỗ trợ trong phiên bản này."
      }
    });
  }

  const enabledKeys = keys.filter(key => key.enabled);

  if (!enabledKeys.length) {
    return res.status(503).json({
      error: { message: "Không có Groq API Key đang bật." }
    });
  }

  const now = Date.now();

  const available = enabledKeys.filter(key =>
    !key.cooldownUntil || Date.parse(key.cooldownUntil) <= now
  );

  if (!available.length) {
    const nextTime = Math.min(
      ...enabledKeys.map(key =>
        key.cooldownUntil ? Date.parse(key.cooldownUntil) : now
      )
    );

    return res.status(503).json({
      error: {
        message: "Tất cả API Key đang bị giới hạn.",
        retry_after: Math.max(1, Math.ceil((nextTime - now) / 1000))
      }
    });
  }

  let lastError = null;

  for (const key of available) {
    let response;

    try {
      response = await fetch(`${GROQ_URL}/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${key.api_key}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify(req.body || {}),
        signal: AbortSignal.timeout(120000)
      });
    } catch (error) {
      updateKey(key, "network_error", error.message);
      addLog(key, 502, "network_error", error.message);

      lastError = {
        status: 502,
        body: { error: { message: "Không thể kết nối đến Groq." } }
      };

      continue;
    }

    const raw = await response.text();
    const body = safeJson(raw);

    if (response.status === 429) {
      const cooldown = parseRetryTime(response);

      updateKey(key, "rate_limited", "HTTP 429", cooldown);
      addLog(key, 429, "rate_limited", raw);

      lastError = { status: 429, body };
      continue;
    }

    if (response.status === 401) {
      key.enabled = false;
      updateKey(key, "invalid", "HTTP 401");
      addLog(key, 401, "invalid_key", raw);

      lastError = { status: 401, body };
      continue;
    }

    if (!response.ok) {
      updateKey(key, "error", `HTTP ${response.status}`);
      addLog(key, response.status, "upstream_error", raw);

      return res.status(response.status).json(body);
    }

    updateKey(key, "ready");
    addLog(key, response.status, "success");

    return res.status(response.status).json(body);
  }

  return res.status(lastError?.status || 503).json(
    lastError?.body || {
      error: { message: "Không còn API Key khả dụng." }
    }
  );
});

// ======================================
// STATIC WEBSITE
// ======================================

app.use(express.static(path.join(__dirname, "public")));

// ======================================
// ERROR HANDLER
// ======================================

app.use((error, req, res, next) => {
  console.error(error);

  if (!res.headersSent) {
    res.status(500).json({
      error: { message: "Internal server error" }
    });
  }
});

// ======================================
// START
// ======================================

app.listen(PORT, "0.0.0.0", () => {
  console.log("----------------------------------");
  console.log("Meow Meow API running");
  console.log("Port:", PORT);
  console.log("Storage: Render Environment + Memory");
  console.log("Configured Groq keys:", keys.length);
  console.log("----------------------------------");
});
