
"use strict";

require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const GATEWAY_API_TOKEN = process.env.GATEWAY_API_TOKEN;

const GROQ_URL = (
  process.env.GROQ_BASE_URL ||
  "https://api.groq.com/openai/v1"
).replace(/\/+$/, "");

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "store.json");

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 16) {
  throw new Error("ADMIN_PASSWORD must have at least 16 characters");
}

if (!GATEWAY_API_TOKEN || GATEWAY_API_TOKEN.length < 24) {
  throw new Error("GATEWAY_API_TOKEN must have at least 24 characters");
}

if (process.env.TRUST_PROXY === "1") {
  app.set("trust proxy", 1);
}

app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

// ======================================
// JSON STORAGE
// ======================================

let store = {
  keys: [],
  logs: [],
  nextKeyId: 1,
  nextLogId: 1
};

let writeQueue = Promise.resolve();

async function initStorage() {
  await fs.promises.mkdir(DATA_DIR, { recursive: true });

  if (!fs.existsSync(DATA_FILE)) {
    await saveStore();
    return;
  }

  try {
    const content = await fs.promises.readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(content);

    store = {
      keys: Array.isArray(parsed.keys) ? parsed.keys : [],
      logs: Array.isArray(parsed.logs) ? parsed.logs : [],
      nextKeyId: Number(parsed.nextKeyId) || 1,
      nextLogId: Number(parsed.nextLogId) || 1
    };

    // Khôi phục bộ đếm ID nếu file cũ chưa có.
    if (store.keys.length) {
      store.nextKeyId = Math.max(
        store.nextKeyId,
        ...store.keys.map(k => Number(k.id) + 1)
      );
    }

    if (store.logs.length) {
      store.nextLogId = Math.max(
        store.nextLogId,
        ...store.logs.map(l => Number(l.id) + 1)
      );
    }

    console.log("JSON storage loaded.");
  } catch (error) {
    console.error("Cannot read store.json:", error);
    throw new Error(
      "Dữ liệu JSON bị lỗi. Hãy sao lưu store.json trước khi sửa."
    );
  }
}

async function saveStore() {
  const tempFile = DATA_FILE + ".tmp";

  const content = JSON.stringify(store, null, 2);

  await fs.promises.writeFile(tempFile, content, "utf8");
  await fs.promises.rename(tempFile, DATA_FILE);
}

// Đảm bảo các thao tác ghi không ghi đè dữ liệu của nhau.
function mutateStore(callback) {
  const operation = writeQueue.then(async () => {
    const result = callback(store);
    await saveStore();
    return result;
  });

  writeQueue = operation.catch(error => {
    console.error("JSON storage write error:", error);
  });

  return operation;
}

async function readStore() {
  await writeQueue;
  return store;
}

// ======================================
// AUTHENTICATION
// ======================================

const sessions = new Map();

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return (
    x.length === y.length &&
    crypto.timingSafeEqual(x, y)
  );
}

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function adminAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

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
      error: {
        message: "Invalid Gateway API Token"
      }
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

function parseRetryTime(response) {
  const now = Date.now();

  const retryAfter = response.headers.get("retry-after");

  if (retryAfter) {
    const seconds = Number(retryAfter);

    if (Number.isFinite(seconds)) {
      return now + Math.max(1, seconds) * 1000;
    }

    const date = Date.parse(retryAfter);

    if (Number.isFinite(date)) {
      return Math.max(now + 1000, date);
    }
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

function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return {
      error: {
        message: text || "Unknown upstream error"
      }
    };
  }
}

// ======================================
// KEY MANAGEMENT
// ======================================

async function getKeys() {
  const data = await readStore();

  return data.keys
    .filter(key => key.enabled)
    .sort((a, b) => {
      return a.priority - b.priority || a.id - b.id;
    });
}

async function updateKey(id, status, error, cooldown) {
  await mutateStore(data => {
    const key = data.keys.find(k => k.id === Number(id));

    if (!key) return;

    key.last_status = status;
    key.last_error = error || null;
    key.last_used_at = new Date().toISOString();
    key.cooldown_until = cooldown
      ? new Date(cooldown).toISOString()
      : null;
  });
}

async function logRequest(id, status, outcome, detail) {
  try {
    await mutateStore(data => {
      data.logs.unshift({
        id: data.nextLogId++,
        created_at: new Date().toISOString(),
        key_id: id || null,
        status: status || null,
        outcome,
        detail: String(detail || "").slice(0, 500)
      });

      // Chỉ giữ tối đa 5000 bản ghi.
      if (data.logs.length > 5000) {
        data.logs.length = 5000;
      }
    });
  } catch (error) {
    console.error("Log error:", error.message);
  }
}

// ======================================
// HEALTH CHECK
// ======================================

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "Groq API Manager",
    storage: "JSON"
  });
});

// ======================================
// ADMIN LOGIN
// ======================================

app.post("/admin/login", (req, res) => {
  const password = req.body?.password;

  if (!password || !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({
      error: {
        message: "Sai mật khẩu quản trị"
      }
    });
  }

  const token = createToken();

  sessions.set(
    token,
    Date.now() + 12 * 60 * 60 * 1000
  );

  res.json({
    token,
    expiresIn: 43200
  });
});

app.post("/admin/logout", adminAuth, (req, res) => {
  sessions.delete(req.sessionToken);
  res.json({ ok: true });
});

// ======================================
// GET API KEYS
// ======================================

app.get("/admin/keys", adminAuth, async (req, res, next) => {
  try {
    const data = await readStore();

    const keys = [...data.keys].sort((a, b) => {
      return a.priority - b.priority || a.id - b.id;
    });

    res.json(keys.map(key => ({
      id: key.id,
      label: key.label,
      maskedKey: maskKey(key.api_key),
      enabled: key.enabled,
      priority: key.priority,
      status: key.last_status,
      lastError: key.last_error,
      lastUsedAt: key.last_used_at,
      cooldownUntil: key.cooldown_until
    })));
  } catch (error) {
    next(error);
  }
});

// ======================================
// ADD API KEY
// ======================================

app.post("/admin/keys", adminAuth, async (req, res, next) => {
  try {
    const { label, apiKey, priority } = req.body || {};

    if (
      typeof apiKey !== "string" ||
      !apiKey.trim()
    ) {
      return res.status(400).json({
        error: "API Key không hợp lệ"
      });
    }

    const id = await mutateStore(data => {
      const newId = data.nextKeyId++;

      data.keys.push({
        id: newId,
        label: String(label || "Groq Key").trim().slice(0, 80),
        api_key: apiKey.trim(),
        enabled: true,
        priority: Number.isFinite(Number(priority))
          ? Number(priority)
          : 1,
        last_status: "unknown",
        last_error: null,
        last_used_at: null,
        cooldown_until: null,
        created_at: new Date().toISOString()
      });

      return newId;
    });

    res.json({
      ok: true,
      id
    });
  } catch (error) {
    next(error);
  }
});

// ======================================
// EDIT API KEY
// ======================================

app.patch("/admin/keys/:id", adminAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id)) {
      return res.status(400).json({
        error: "Invalid ID"
      });
    }

    const { enabled, label, priority, apiKey } = req.body || {};

    const updated = await mutateStore(data => {
      const key = data.keys.find(k => k.id === id);

      if (!key) return false;

      let changed = false;

      if (typeof enabled === "boolean") {
        key.enabled = enabled;
        changed = true;
      }

      if (typeof label === "string") {
        key.label = label.trim().slice(0, 80);
        changed = true;
      }

      if (
        priority !== undefined &&
        Number.isFinite(Number(priority))
      ) {
        key.priority = Number(priority);
        changed = true;
      }

      if (typeof apiKey === "string" && apiKey.trim()) {
        key.api_key = apiKey.trim();
        key.last_status = "unknown";
        key.last_error = null;
        key.cooldown_until = null;
        changed = true;
      }

      return changed;
    });

    if (updated === false) {
      const data = await readStore();
      const exists = data.keys.some(k => k.id === id);

      return res.status(exists ? 400 : 404).json({
        error: exists
          ? "Không có thay đổi"
          : "Không tìm thấy API Key"
      });
    }

    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// ======================================
// DELETE API KEY
// ======================================

app.delete("/admin/keys/:id", adminAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    await mutateStore(data => {
      data.keys = data.keys.filter(k => k.id !== id);
    });

    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// ======================================
// RESET COOLDOWN
// ======================================

app.post("/admin/keys/:id/reset", adminAuth, async (req, res, next) => {
  try {
    const id = Number(req.params.id);

    await mutateStore(data => {
      const key = data.keys.find(k => k.id === id);

      if (key) {
        key.cooldown_until = null;
        key.last_status = "ready";
        key.last_error = null;
      }
    });

    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// ======================================
// STATISTICS
// ======================================

app.get("/admin/stats", adminAuth, async (req, res, next) => {
  try {
    const data = await readStore();
    const now = Date.now();
    const yesterday = now - 24 * 60 * 60 * 1000;

    const total = data.keys.length;
    const enabled = data.keys.filter(k => k.enabled);

    const ready = enabled.filter(k => {
      return (
        !k.cooldown_until ||
        new Date(k.cooldown_until).getTime() <= now
      );
    });

    const limited = enabled.filter(k => {
      return (
        k.cooldown_until &&
        new Date(k.cooldown_until).getTime() > now
      );
    });

    const recentLogs = data.logs.filter(log => {
      return new Date(log.created_at).getTime() > yesterday;
    });

    const successes = recentLogs.filter(
      log => log.outcome === "success"
    ).length;

    res.json({
      keys: {
        total,
        enabled: enabled.length,
        ready: ready.length,
        limited: limited.length
      },
      last24h: {
        requests: recentLogs.length,
        successes,
        failures: recentLogs.length - successes
      }
    });
  } catch (error) {
    next(error);
  }
});

// ======================================
// REQUEST HISTORY
// ======================================

app.get("/admin/logs", adminAuth, async (req, res, next) => {
  try {
    const data = await readStore();

    const logs = data.logs.slice(0, 100).map(log => {
      const key = data.keys.find(k => k.id === log.key_id);

      return {
        id: log.id,
        created_at: log.created_at,
        status: log.status,
        outcome: log.outcome,
        detail: log.detail,
        label: key ? key.label : null
      };
    });

    res.json(logs);
  } catch (error) {
    next(error);
  }
});

// ======================================
// GROQ API ROTATION ENGINE
// ======================================

app.post("/v1/chat/completions", gatewayAuth, async (req, res, next) => {
  if (req.body?.stream === true) {
    return res.status(400).json({
      error: {
        message: "Streaming chưa được hỗ trợ trong phiên bản này."
      }
    });
  }

  let keys;

  try {
    keys = await getKeys();
  } catch (error) {
    return next(error);
  }

  if (!keys.length) {
    return res.status(503).json({
      error: {
        message: "Chưa có API Key Groq nào được cấu hình."
      }
    });
  }

  const now = Date.now();

  const available = keys.filter(key => {
    return (
      !key.cooldown_until ||
      new Date(key.cooldown_until).getTime() <= now
    );
  });

  if (!available.length) {
    const nextTime = Math.min(
      ...keys.map(key =>
        key.cooldown_until
          ? new Date(key.cooldown_until).getTime()
          : now
      )
    );

    const wait = Math.max(
      1,
      Math.ceil((nextTime - now) / 1000)
    );

    return res.status(503).json({
      error: {
        message: "Tất cả API Key đang bị giới hạn.",
        retry_after: wait
      }
    });
  }

  let lastError = null;

  // Thử lần lượt theo thứ tự ưu tiên.
  for (const key of available) {
    let response;

    try {
      response = await fetch(
        `${GROQ_URL}/chat/completions`,
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${key.api_key}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify(req.body || {}),
          signal: AbortSignal.timeout(120000)
        }
      );
    } catch (error) {
      await updateKey(
        key.id,
        "network_error",
        error.message,
        null
      );

      await logRequest(
        key.id,
        502,
        "network_error",
        error.message
      );

      lastError = {
        status: 502,
        body: {
          error: {
            message: "Không thể kết nối đến Groq."
          }
        }
      };

      continue;
    }

    // RATE LIMIT
    if (response.status === 429) {
      const bodyText = await response.text();
      const cooldown = parseRetryTime(response);

      await updateKey(
        key.id,
        "rate_limited",
        "HTTP 429",
        cooldown
      );

      await logRequest(
        key.id,
        429,
        "rate_limited",
        bodyText
      );

      lastError = {
        status: 429,
        body: safeJson(bodyText)
      };

      continue;
    }

    const raw = await response.text();
    const body = safeJson(raw);

    // KEY KHÔNG HỢP LỆ
    if (response.status === 401) {
      await mutateStore(data => {
        const currentKey = data.keys.find(k => k.id === key.id);

        if (currentKey) {
          currentKey.enabled = false;
          currentKey.last_status = "invalid";
          currentKey.last_error = "HTTP 401";
        }
      });

      await logRequest(
        key.id,
        401,
        "invalid_key",
        raw
      );

      lastError = {
        status: 401,
        body
      };

      continue;
    }

    // CÁC LỖI KHÁC
    if (!response.ok) {
      await updateKey(
        key.id,
        "error",
        `HTTP ${response.status}`,
        null
      );

      await logRequest(
        key.id,
        response.status,
        "upstream_error",
        raw
      );

      return res.status(response.status).json(body);
    }

    // THÀNH CÔNG
    await updateKey(
      key.id,
      "ready",
      null,
      null
    );

    await logRequest(
      key.id,
      response.status,
      "success",
      ""
    );

    return res.status(response.status).json(body);
  }

  const status = lastError?.status || 503;

  return res.status(status).json(
    lastError?.body || {
      error: {
        message: "Không còn API Key khả dụng."
      }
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
      error: {
        message: "Internal server error"
      }
    });
  }
});

// ======================================
// START SERVER
// ======================================

initStorage()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("----------------------------------");
      console.log("Groq API Manager running");
      console.log("Port:", PORT);
      console.log("Storage: JSON");
      console.log("Data file:", DATA_FILE);
      console.log("----------------------------------");
    });
  })
  .catch(error => {
    console.error("JSON storage initialization failed:", error);
    process.exit(1);
  });
