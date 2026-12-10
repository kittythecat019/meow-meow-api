
"use strict";

const $ = id => document.getElementById(id);

let token = sessionStorage.getItem("groq_admin_token") || "";

function headers() {
  return {
    "Content-Type": "application/json",
    "Authorization": `Bearer ${token}`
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
      data.error?.message ||
      data.error ||
      `HTTP ${response.status}`
    );
  }

  return data;
}

// ================================
// LOGIN
// ================================

$("loginForm").addEventListener("submit", async event => {
  event.preventDefault();

  $("loginError").textContent = "";

  try {
    const response = await fetch("/admin/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        password: $("password").value
      })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.error?.message || "Đăng nhập thất bại"
      );
    }

    token = data.token;

    sessionStorage.setItem(
      "groq_admin_token",
      token
    );

    $("password").value = "";

    showApp();

  } catch (error) {
    $("loginError").textContent = error.message;
  }
});

// ================================
// LOGOUT
// ================================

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

// ================================
// SHOW DASHBOARD
// ================================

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

// ================================
// ADD KEY FORM
// ================================

$("showAdd").onclick = () => {
  $("addBox").classList.toggle("hidden");
};

$("addForm").addEventListener("submit", async event => {
  event.preventDefault();

  try {
    await api("/admin/keys", {
      method: "POST",
      body: JSON.stringify({
        label: $("keyLabel").value,
        apiKey: $("apiKey").value,
        priority: Number($("priority").value)
      })
    });

    $("addForm").reset();
    $("priority").value = 1;

    $("addBox").classList.add("hidden");

    await refreshAll();

  } catch (error) {
    alert(error.message);
  }
});

// ================================
// REFRESH DATA
// ================================

$("refreshBtn").onclick = refreshAll;

async function refreshAll() {
  try {
    const [keys, stats, logs] = await Promise.all([
      api("/admin/keys"),
      api("/admin/stats"),
      api("/admin/logs")
    ]);

    $("totalKeys").textContent =
      stats.keys.total;

    $("readyKeys").textContent =
      stats.keys.ready;

    $("limitedKeys").textContent =
      stats.keys.limited;

    $("requestCount").textContent =
      stats.last24h.requests;

    $("successCount").textContent =
      stats.last24h.successes;

    $("failureCount").textContent =
      stats.last24h.failures;

    renderKeys(keys);
    renderLogs(logs);

  } catch (error) {
    console.error(error);
  }
}

// ================================
// RENDER API KEYS
// ================================

function renderKeys(keys) {
  const list = $("keyList");

  list.replaceChildren();

  if (!keys.length) {
    list.innerHTML = `
      <div class="empty">
        Chưa có API Key.
        Hãy thêm Key đầu tiên.
      </div>
    `;
    return;
  }

  keys.forEach(key => {
    const row = document.createElement("div");
    row.className = "key-row";

    // NAME

    const name = document.createElement("div");

    const title = document.createElement("div");
    title.className = "key-title";
    title.textContent = key.label;

    const meta = document.createElement("div");
    meta.className = "key-meta";
    meta.textContent =
      `${key.maskedKey} · Ưu tiên ${key.priority}`;

    name.append(title, meta);

    // STATUS

    const status = document.createElement("span");
    status.className = "key-status";

    const cooldown =
      key.cooldownUntil &&
      new Date(key.cooldownUntil) > new Date();

    if (!key.enabled) {
      status.textContent = "Đã tắt";
      status.classList.add("limited");
    } else if (cooldown) {
      status.textContent = "Rate Limited";
      status.classList.add("limited");
    } else if (key.status === "invalid") {
      status.textContent = "Key lỗi";
      status.classList.add("invalid");
    } else if (key.status === "error") {
      status.textContent = "Có lỗi";
      status.classList.add("error");
    } else {
      status.textContent = "Sẵn sàng";
    }

    // LAST USED

    const last = document.createElement("div");
    last.className = "key-meta";

    last.textContent = key.lastUsedAt
      ? "Dùng: " + new Date(
          key.lastUsedAt
        ).toLocaleString()
      : "Chưa sử dụng";

    // ACTION BUTTONS

    const actions = document.createElement("div");
    actions.className = "key-actions";

    const toggle = document.createElement("button");
    toggle.className = "btn mini";
    toggle.textContent = key.enabled ? "Tắt" : "Bật";

    toggle.onclick = async () => {
      try {
        await api(`/admin/keys/${key.id}`, {
          method: "PATCH",
          body: JSON.stringify({
            enabled: !key.enabled
          })
        });

        await refreshAll();

      } catch (error) {
        alert(error.message);
      }
    };

    const reset = document.createElement("button");
    reset.className = "btn mini";
    reset.textContent = "Reset";

    reset.onclick = async () => {
      try {
        await api(
          `/admin/keys/${key.id}/reset`,
          { method: "POST" }
        );

        await refreshAll();

      } catch (error) {
        alert(error.message);
      }
    };

    const remove = document.createElement("button");
    remove.className = "btn mini";
    remove.textContent = "Xóa";

    remove.onclick = async () => {
      if (!confirm(`Xóa ${key.label}?`)) {
        return;
      }

      try {
        await api(`/admin/keys/${key.id}`, {
          method: "DELETE"
        });

        await refreshAll();

      } catch (error) {
        alert(error.message);
      }
    };

    actions.append(toggle, reset, remove);

    row.append(
      name,
      status,
      last,
      document.createElement("div"),
      actions
    );

    list.append(row);
  });
}

// ================================
// RENDER LOGS
// ================================

function renderLogs(logs) {
  const body = $("logsBody");

  body.replaceChildren();

  if (!logs.length) {
    body.innerHTML = `
      <tr>
        <td colspan="5" class="empty">
          Chưa có hoạt động.
        </td>
      </tr>
    `;
    return;
  }

  logs.forEach(log => {
    const row = document.createElement("tr");

    const values = [
      new Date(log.created_at).toLocaleString(),
      log.label || "Key đã xóa",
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

// ================================
// COPY BUTTON
// ================================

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

// ================================
// AUTO LOGIN RESTORE
// ================================

if (token) {
  showApp();
}
