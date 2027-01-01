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

const list = value => value.split(",").map(x => x.trim()).filter(Boolean);

// Thứ tự trong mảng = thứ tự ưu tiên: Gemini trước, Groq sau.
// Trong mỗi nhà cung cấp, model mạnh nhất đứng đầu.
const PROVIDERS = [
  {
    name: "gemini",
    label: "Gemini",
    env: "GEMINI_API_KEYS",
    url: (process.env.GEMINI_BASE_URL ||
      "https://generativelanguage.googleapis.com/v1beta/openai").replace(/\/+$/, ""),
    models: list(process.env.GEMINI_MODELS ||
      "gemini-4-hydrogen,gemini-3.8-flash,gemini-3.5-flash-lite"),
    next: 0,       // Luân phiên API key
    modelNext: 0   // Luân phiên model
  },
  {
    name: "groq",
    label: "Groq",
    env: "GROQ_API_KEYS",
    url: GROQ_URL,
    models: list(process.env.MODEL_CHAIN ||
      "openai/gpt-oss-120b,qwen/qwen3.8-27b,openai/gpt-oss-20b"),
    next: 0,       // Luân phiên API key
    modelNext: 0   // Luân phiên model
  }
];

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  throw new Error("ADMIN_PASSWORD must have at least 16 characters");
}

if (!GATEWAY_API_TOKEN || GATEWAY_API_TOKEN.length < 24) {
  throw new Error("GATEWAY_API_TOKEN must have at least 24 characters");
}

// ======================================
// FIXED ENVIRONMENT API KEYS
// ======================================

function loadKeys(provider) {
  let items;

  try {
    items = JSON.parse(process.env[provider.env] || "[]");
  } catch {
    throw new Error(`${provider.env} must be valid JSON`);
  }

  if (!Array.isArray(items)) {
    throw new Error(`${provider.env} must be a JSON array`);
  }

  return items.map((item, index) => {
    if (!item || typeof item.api_key !== "string" || !item.api_key.trim()) {
      throw new Error(`${provider.env} item ${index + 1} has an invalid api_key`);
    }

    return {
      provider,
      label: String(item.label || `${provider.label} Key ${index + 1}`).slice(0, 80),
      api_key: item.api_key.trim(),
      priority: Number.isFinite(Number(item.priority))
        ? Number(item.priority)
        : index + 1,

      // Runtime state: resets when Render restarts.
      enabled: item.enabled !== false,
      status: "unknown",
      lastError: null,
      lastUsedAt: null,
      cooldowns: new Map() // model -> thời điểm hết chờ (ms)
    };
  }).sort((a, b) => a.priority - b.priority);
}

const keys = PROVIDERS.flatMap(loadKeys)
  .map((key, index) => ({ ...key, id: index + 1 }));

if (!keys.length) {
  throw new Error("Add GEMINI_API_KEYS or GROQ_API_KEYS in Render Environment.");
}

const logs = [];
let nextLogId = 1;

if (process.env.TRUST_PROXY === "1") {
  app.set("trust proxy", 1);
}

app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

// ======================================
// ANTI-SPAM / RATE LIMIT
// ======================================

const GATEWAY_LIMIT =
  Number(process.env.GATEWAY_RATE_LIMIT_PER_MINUTE) || 300;

const ADMIN_LOGIN_LIMIT =
  Number(process.env.ADMIN_LOGIN_LIMIT_PER_5_MINUTES) || 10;

const gatewayHits = new Map();
const adminLoginHits = new Map();

function getClientIp(req) {
  return req.ip || req.socket.remoteAddress || "unknown";
}

function rateLimit(map, limit, windowMs, message) {
  return (req, res, next) => {
    const ip = getClientIp(req);
    const now = Date.now();

    let entry = map.get(ip);

    if (!entry || now >= entry.resetAt) {
      entry = {
        count: 0,
        resetAt: now + windowMs
      };

      map.set(ip, entry);
    }

    entry.count++;

    if (entry.count > limit) {
      const wait = Math.max(
        1,
        Math.ceil((entry.resetAt - now) / 1000)
      );

      console.warn(
        `[RateLimit] ${ip} | ${req.path} | ${entry.count}`
      );

      res.set("Retry-After", String(wait));

      return res.status(429).json({
        error: {
          message: `${message} Thử lại sau ${wait} giây.`,
          retry_after: wait
        }
      });
    }

    next();
  };
}

// Dọn bộ đếm hết hạn.
setInterval(() => {
  const now = Date.now();

  for (const map of [gatewayHits, adminLoginHits]) {
    for (const [ip, entry] of map) {
      if (now >= entry.resetAt) {
        map.delete(ip);
      }
    }
  }
}, 60000).unref();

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

// "14m24s", "2m59.56s", "1h2m", "120ms" -> mili giây (null nếu không đọc được)
function parseDuration(text) {
  const units = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 };
  const value = String(text || "").trim().toLowerCase();

  if (!/^(\d+(\.\d+)?(ms|d|h|m|s))+$/.test(value)) return null;

  let total = 0;
  for (const [, amount, unit] of value.matchAll(/(\d+(?:\.\d+)?)(ms|d|h|m|s)/g)) {
    total += Number(amount) * units[unit];
  }
  return Math.ceil(total);
}

function parseRetryTime(response, message = "") {
  const waits = [];

  // 1. Header retry-after (giây)
  const seconds = Number(response.headers.get("retry-after"));
  if (seconds > 0) waits.push(seconds * 1000);

  // 2. Nội dung lỗi: "Please try again in 14m24s."
  const match = String(message).match(/try again in ((?:\d+(?:\.\d+)?(?:ms|d|h|m|s))+)/i);
  if (match) waits.push(parseDuration(match[1]));

  // 3. Dự phòng: chỉ dùng reset của loại giới hạn đã hết
  if (!waits.length) {
    for (const type of ["requests", "tokens"]) {
      if (response.headers.get(`x-ratelimit-remaining-${type}`) === "0") {
        const wait = parseDuration(response.headers.get(`x-ratelimit-reset-${type}`));
        if (wait) waits.push(wait);
      }
    }
  }

  // Lấy thời gian dài nhất, cộng 1 giây đệm
  return Date.now() + (waits.length ? Math.max(...waits) : 60000) + 1000;
}

// Hạn mức ngày của Gemini reset lúc nửa đêm giờ Thái Bình Dương.
function nextPacificMidnight() {
  const [h, m, sec] = new Date().toLocaleTimeString("en-GB", {
    timeZone: "America/Los_Angeles",
    hourCycle: "h23"
  }).split(":").map(Number);

  return Date.now() + (86400 - (h * 3600 + m * 60 + sec)) * 1000;
}

function geminiRetryTime(response, raw) {
  if (/per_?day/i.test(raw)) return nextPacificMidnight();

  const match = raw.match(/(?:retry in |"retryDelay":\s*")(\d+(?:\.\d+)?)s/i);
  return match
    ? Date.now() + Math.ceil(Number(match[1]) * 1000) + 1000
    : parseRetryTime(response);
}

function isCoolingDown(key, model) {
  return (key.cooldowns.get(model) || 0) > Date.now();
}

function activeCooldowns(key) {
  return [...key.cooldowns]
    .filter(([, until]) => until > Date.now())
    .map(([model, until]) => ({ model, until: new Date(until).toISOString() }));
}

// Key chỉ bị coi là giới hạn khi mọi model trong chuỗi đều đang chờ.
function isExhausted(key) {
  return key.provider.models.every(model => isCoolingDown(key, model));
}

function setCooldown(key, model, until) {
  key.cooldowns.set(model, Math.max(until, key.cooldowns.get(model) || 0));
}

// Không để API key lọt vào log hoặc thông báo lỗi.
function redact(key, text) {
  return String(text || "").split(key.api_key).join("***");
}

function updateKey(key, status, error = null) {
  key.status = status;
  key.lastError = error;
  key.lastUsedAt = new Date().toISOString();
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

app.post(
  "/admin/login",
  rateLimit(
    adminLoginHits,
    ADMIN_LOGIN_LIMIT,
    5 * 60 * 1000,
    "Bạn đăng nhập quá nhiều lần."
  ),
  (req, res) => {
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
    provider: key.provider.name,
    maskedKey: maskKey(key.api_key),
    enabled: key.enabled,
    priority: key.priority,
    status: key.status,
    lastError: key.lastError,
    lastUsedAt: key.lastUsedAt,
    cooldowns: activeCooldowns(key)
  })));
});

// Credentials cannot be changed through the dashboard.
app.post("/admin/keys", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are fixed in Render Environment. Edit GEMINI_API_KEYS / GROQ_API_KEYS there."
    }
  });
});

app.patch("/admin/keys/:id", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are read-only. Edit GEMINI_API_KEYS / GROQ_API_KEYS in Render Environment."
    }
  });
});

app.delete("/admin/keys/:id", adminAuth, (req, res) => {
  res.status(403).json({
    error: {
      message: "API Keys are read-only. Edit GEMINI_API_KEYS / GROQ_API_KEYS in Render Environment."
    }
  });
});

// Reset runtime cooldown manually.
app.post("/admin/keys/:id/reset", adminAuth, (req, res) => {
  const key = keys.find(item => item.id === Number(req.params.id));

  if (!key) {
    return res.status(404).json({ error: "Không tìm thấy Key" });
  }

  key.cooldowns.clear();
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

  const ready = enabled.filter(key => !isExhausted(key));
  const limited = enabled.filter(isExhausted);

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
// ROTATION ENGINE: GEMINI -> GROQ
// ======================================


app.post(
  "/v1/chat/completions",
  gatewayAuth,
  rateLimit(
    gatewayHits,
    GATEWAY_LIMIT,
    60000,
    "Gateway đang giới hạn số lượng request."
  ),
  async (req, res) => {
  if (req.body?.stream === true) {
    return res.status(400).json({
      error: {
        message: "Streaming chưa được hỗ trợ trong phiên bản này."
      }
    });
  }

  // Chỉ chấp nhận hai chế độ.
  // Mặc định là chat để các client cũ không vô tình gọi Gemini.
  const task = req.body?.task || "chat";

  if (!["chat", "code"].includes(task)) {
    return res.status(400).json({
      error: {
        message: 'task chỉ được là "chat" hoặc "code".'
      }
    });
  }

  // Chat: chỉ Groq.
  // Code: Gemini trước, Groq dự phòng.
  const routeProviders = task === "code"
    ? PROVIDERS
    : PROVIDERS.filter(provider => provider.name === "groq");

  // Chỉ lấy API key thuộc nhà cung cấp được phép dùng.
  const enabledKeys = keys.filter(key =>
    key.enabled && routeProviders.includes(key.provider)
  );

  if (!enabledKeys.length) {
    return res.status(503).json({
      error: {
        message: task === "chat"
          ? "Không có Groq API Key đang bật."
          : "Không có Gemini hoặc Groq API Key đang bật."
      }
    });
  }

  let lastError = null;
  const attempts = [];

  for (const provider of routeProviders) {
    const own = enabledKeys.filter(key => key.provider === provider);
    if (!own.length || !provider.models.length) continue;

    // Luân phiên API key.
    const start = provider.next++ % own.length;
    const rotated = [...own.slice(start), ...own.slice(0, start)];

    // Luân phiên model theo từng request.
    const modelStart = provider.modelNext++ % provider.models.length;
    const models = [
      ...provider.models.slice(modelStart),
      ...provider.models.slice(0, modelStart)
    ];

    for (const model of models) {
      for (const key of rotated) {
        attempts.push({ model, key });
      }
    }
  }

  // Loại bỏ task trước khi gửi request đến nhà cung cấp.
  const { task: _task, ...upstreamBody } = req.body || {};

  // Tổng thời gian phải ngắn hơn timeout 120 giây của server Katty.
  const deadline = Date.now() + 110000;

  for (const { model, key } of attempts) {
    const remaining = deadline - Date.now();
    if (remaining < 5000) break;
    if (!key.enabled || isCoolingDown(key, model)) continue;

    // Ghi nhận lỗi để trả về nếu không còn lựa chọn nào thành công.
    const fail = (status, detail) => {
      lastError = {
        status,
        body: {
          error: {
            message: `${key.provider.label} (${model}): ${detail.slice(0, 500)}`
          }
        }
      };
    };

    let response;
    let raw;

    try {
      response = await fetch(`${key.provider.url}/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${key.api_key}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          ...upstreamBody,
          model
        }),
        signal: AbortSignal.timeout(Math.min(45000, remaining))
      });

      raw = redact(key, await response.text());
    } catch (error) {
      const timedOut = error?.name === "TimeoutError";
      const detail = timedOut
        ? "Quá thời gian chờ"
        : redact(key, error?.message || "Lỗi mạng");

      setCooldown(key, model, Date.now() + 15000);
      updateKey(key, "network_error", detail);
      addLog(key, timedOut ? 504 : 502, "network_error", `${model}: ${detail}`);
      fail(timedOut ? 504 : 502, detail);
      continue;
    }

    let body = safeJson(raw);
    if (Array.isArray(body)) body = body[0];

    const detail = String(
      body?.error?.message || raw || `HTTP ${response.status}`
    );

    // Rate limit: đưa model vào cooldown rồi thử lựa chọn tiếp theo.
    if (response.status === 429) {
      const until = key.provider.name === "gemini"
        ? geminiRetryTime(response, raw)
        : parseRetryTime(response, body?.error?.message);

      setCooldown(key, model, until);
      updateKey(key, "rate_limited", "HTTP 429");
      addLog(key, 429, "rate_limited", `${model}: ${raw}`);
      fail(429, detail);
      continue;
    }

    // API key không hợp lệ.
    // Trả 502 để Katty không nhầm với lỗi hết phiên (401).
    if (
      response.status === 401 ||
      /API key not valid|API_KEY_INVALID/.test(raw)
    ) {
      key.enabled = false;
      updateKey(key, "invalid", "HTTP 401");
      addLog(key, 401, "invalid_key", raw);
      fail(502, `API key "${key.label}" không hợp lệ`);
      continue;
    }

    // Lỗi khác: thử model/key/provider tiếp theo.
    if (!response.ok) {
      // 503: model quá tải, chờ 30 giây. Lỗi máy chủ khác: 15 giây.
      if (response.status >= 500) {
        const wait = response.status === 503 ? 30000 : 15000;
        setCooldown(key, model, Date.now() + wait);
      }

      updateKey(key, "error", `HTTP ${response.status}: ${detail.slice(0, 300)}`);
      addLog(key, response.status, "upstream_error", `${model}: ${raw}`);
      fail(response.status === 403 ? 502 : response.status, detail);
      continue;
    }

    // Thành công.
    updateKey(key, "ready");
    addLog(key, response.status, "success", model);

    return res.status(response.status).json(body);
  }

  if (lastError) {
    return res.status(lastError.status).json(lastError.body);
  }

  // Tất cả lựa chọn của chế độ hiện tại đều đang cooldown.
  const times = enabledKeys.flatMap(key =>
    key.provider.models.map(model =>
      key.cooldowns.get(model) || 0
    )
  ).filter(until => until > Date.now());

  const retryAfter = times.length
    ? Math.ceil((Math.min(...times) - Date.now()) / 1000)
    : 1;

  return res.status(503).json({
    error: {
      message: `Mọi model đang bị giới hạn hoặc quá tải, thử lại sau ${retryAfter} giây.`,
      retry_after: retryAfter
    }
  });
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
  console.log("Configured keys:", keys.length);
  console.log("----------------------------------");
});
