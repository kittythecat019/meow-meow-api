
"use strict";

const $ = id => document.getElementById(id);

let token = sessionStorage.getItem("groq_admin_token") || "";

function headers() {
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`
  };
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      ...headers(),
      ...(options.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));

  if (response.status === 401) {
    logout(false);
    throw new Error("Phiên đăng nhập đã hết hạn.");
  }

  if (!response.ok) {
    throw new Error(
      data.error?.message || data.error || `HTTP ${response.status}`
    );
  }

  return data;
}

// LOGIN
$("loginForm").addEventListener("submit", async event => {
  event.preventDefault();
  $("loginError").textContent = "";

  try {
    const response = await fetch("/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("password").value })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error?.message || "Đăng nhập thất bại");
    }

    token = data.token;
    sessionStorage.setItem("groq_admin_token", token);
    $("password").value = "";

    showApp();
  } catch (error) {
    $("loginError").textContent = error.message;
  }
});

// LOGOUT
function logout(callServer = true) {
  if (callServer && token) {
    fetch("/admin/logout", {
      method: "POST",
      headers: headers()
    }).catch(() => {});
  }

  token = "";
  sessionStorage.removeItem("groq_admin_token");

  $("appPanel").classList.add("hidden");
  $("logoutBtn").classList.add("hidden");
  $("loginPanel").classList.remove("hidden");
}

$("logoutBtn").onclick = () => logout();

// SHOW DASHBOARD
function showApp() {
  $("loginPanel").classList.add("hidden");
  $("appPanel").classList.remove("hidden");
  $("logoutBtn").classList.remove("hidden");

  $("endpoint").textContent =
    `${location.origin}/v1/chat/completions`;

  $("example").textContent =
    $("example").textContent.replaceAll(
      "https://YOUR-SERVICE.onrender.com",
      location.origin
    );

  refreshAll();
}

// REFRESH
$("refreshBtn").onclick = refreshAll;

async function refreshAll() {
  try {
    const [keys, stats, logs] = await Promise.all([
      api("/admin/keys"),
      api("/admin/stats"),
      api("/admin/logs")
    ]);

    $("totalKeys").textContent = stats.keys.total;
    $("readyKeys").textContent = stats.keys.ready;
    $("limitedKeys").textContent = stats.keys.limited;
    $("requestCount").textContent = stats.last24h.requests;
    $("successCount").textContent = stats.last24h.successes;
    $("failureCount").textContent = stats.last24h.failures;

    renderKeys(keys);
    renderLogs(logs);
  } catch (error) {
    console.error(error);
  }
}

// RENDER FIXED KEYS
function renderKeys(keys) {
  const list = $("keyList");
  list.replaceChildren();

  if (!keys.length) {
    list.textContent = "Chưa cấu hình API Key trong Render Environment.";
    return;
  }

  keys.forEach(key => {
    const row = document.createElement("div");
    row.className = "key-row";

    const name = document.createElement("div");

    const title = document.createElement("div");
    title.className = "key-title";
    title.textContent = key.label;

    const meta = document.createElement("div");
    meta.className = "key-meta";
    meta.textContent = `${key.maskedKey} · Ưu tiên ${key.priority}`;

    name.append(title, meta);

    const status = document.createElement("span");
    status.className = "key-status";

    const waiting = key.cooldowns.map(item => {
      const left = Math.max(0, Math.ceil((new Date(item.until) - Date.now()) / 1000));
      const h = Math.floor(left / 3600);
      const m = Math.floor((left % 3600) / 60);
      return `${item.model.split("/").pop()}: ${h}h ${m}m ${left % 60}s`;
    });

    if (!key.enabled) {
      status.textContent = "Key lỗi / đã tắt";
      status.classList.add("invalid");
    } else if (waiting.length) {
      status.textContent = "Đang chờ · " + waiting.join(" | ");
      status.classList.add("limited");
    } else if (key.status === "error" || key.status === "network_error") {
      status.textContent = "Có lỗi";
      status.classList.add("error");
    } else {
      status.textContent = "Sẵn sàng";
    }

    const last = document.createElement("div");
    last.className = "key-meta";
    last.textContent = key.lastUsedAt
      ? "Dùng: " + new Date(key.lastUsedAt).toLocaleString()
      : "Chưa sử dụng";

    const actions = document.createElement("div");
    actions.className = "key-actions";

    const reset = document.createElement("button");
    reset.className = "btn mini";
    reset.textContent = "Reset cooldown";

    reset.onclick = async () => {
      try {
        await api(`/admin/keys/${key.id}/reset`, { method: "POST" });
        await refreshAll();
      } catch (error) {
        alert(error.message);
      }
    };

    actions.append(reset);
    row.append(name, status, last, document.createElement("div"), actions);
    list.append(row);
  });
}

// RENDER LOGS
function renderLogs(logs) {
  const body = $("logsBody");
  body.replaceChildren();

  if (!logs.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty";
    cell.textContent = "Chưa có hoạt động.";
    row.append(cell);
    body.append(row);
    return;
  }

  logs.forEach(log => {
    const row = document.createElement("tr");

    const values = [
      new Date(log.created_at).toLocaleString(),
      log.label || "Không rõ",
      log.outcome,
      log.status || "—",
      log.detail || "—"
    ];

    values.forEach(value => {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    });

    body.append(row);
  });
}

// COPY
document.querySelectorAll("[data-copy]").forEach(button => {
  button.onclick = async () => {
    const text = $(button.dataset.copy).textContent;

    try {
      await navigator.clipboard.writeText(text);
      const old = button.textContent;
      button.textContent = "Đã sao chép";

      setTimeout(() => {
        button.textContent = old;
      }, 1200);
    } catch {
      alert("Không thể sao chép.");
    }
  };
});

// RESTORE SESSION
if (token) showApp();
