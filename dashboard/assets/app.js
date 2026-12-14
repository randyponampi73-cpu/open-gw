(() => {
  const state = {
    csrfToken: sessionStorage.getItem("open_csrf") || "",
    activeTab: "overview",
    projects: [],
    activeProjectId: null,
    selectedConversationId: null,
    providers: [],
    overview: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  function setView(viewId) {
    for (const id of ["view-loading", "view-setup", "view-login", "view-dashboard"]) {
      $(id).classList.toggle("hidden", id !== viewId);
    }
  }

  function showSecretBanner(secret) {
    if (!secret) return;
    $("banner-secret-value").textContent = secret;
    $("banner-secret").classList.remove("hidden");
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (opts.method && !["GET", "HEAD"].includes(opts.method.toUpperCase()) && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...opts,
      headers,
    });
    const text = await resp.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = {}; }
    if (!resp.ok) {
      const msg = (data && data.error && data.error.message) || `Request failed (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.error && data.error.code;
      throw err;
    }
    return data;
  }

  function esc(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch { return iso; }
  }

  function generateStrongPassword() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-";
    const bytes = new Uint8Array(20);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => chars[b % chars.length]).join("");
  }

  // Theme initialization
  const savedTheme = localStorage.getItem("open_theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("open_theme", next);
  });

  $("btn-gen-pw").addEventListener("click", () => {
    const pw = generateStrongPassword();
    const input = $("setup-password");
    input.value = pw;
    input.type = "text";
    $("btn-toggle-pw").textContent = "Hide";
    showToast("Generated 20-character strong password — save it securely");
  });

  $("btn-toggle-pw").addEventListener("click", () => {
    const input = $("setup-password");
    const isPw = input.type === "password";
    input.type = isPw ? "text" : "password";
    $("btn-toggle-pw").textContent = isPw ? "Hide" : "Show";
  });

  $("btn-copy-secret").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("banner-secret-value").textContent);
      showToast("API key copied to clipboard");
    } catch {
      showToast("Select and copy the key manually");
    }
  });

  $("btn-dismiss-secret").addEventListener("click", () => {
    $("banner-secret").classList.add("hidden");
    $("banner-secret-value").textContent = "";
  });

  $("btn-copy-base").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("endpoint-base-url").textContent);
      showToast("Base URL copied");
    } catch {}
  });

  // One-click setup form
  $("form-setup").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("setup-error").classList.add("hidden");
    $("btn-setup-submit").disabled = true;
    try {
      const res = await api("/admin/api/setup", {
        method: "POST",
        body: JSON.stringify({
          username: $("setup-username").value.trim(),
          email: $("setup-email").value.trim() || null,
          workspace_name: $("setup-workspace").value.trim(),
          project_name: $("setup-project").value.trim(),
          password: $("setup-password").value,
          create_default_api_key: $("setup-create-key").checked,
        }),
      });
      state.csrfToken = res.csrf_token || "";
      sessionStorage.setItem("open_csrf", state.csrfToken);
      if (res.starter_api_key) {
        showSecretBanner(res.starter_api_key);
      }
      await enterDashboard();
      showToast("OPEN Gateway initialized and signed in!");
    } catch (err) {
      $("setup-error").textContent = err.message;
      $("setup-error").classList.remove("hidden");
    } finally {
      $("btn-setup-submit").disabled = false;
    }
  });

  // Login form
  $("form-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").classList.add("hidden");
    try {
      const res = await api("/admin/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("login-username").value.trim(),
          password: $("login-password").value,
        }),
      });
      state.csrfToken = res.csrf_token || "";
      sessionStorage.setItem("open_csrf", state.csrfToken);
      $("login-password").value = "";
      await enterDashboard();
    } catch (err) {
      $("login-error").textContent = err.message;
      $("login-error").classList.remove("hidden");
    }
  });

  // Logout
  $("btn-logout").addEventListener("click", async () => {
    try { await api("/admin/api/auth/logout", { method: "POST" }); } catch {}
    state.csrfToken = "";
    sessionStorage.removeItem("open_csrf");
    setView("view-login");
  });

  // Navigation tabs
  const tabMeta = {
    overview: ["Overview", "Live gateway health, usage accounting, and recent executions"],
    providers: ["Providers", "Authorized provider catalog, encrypted BYO connections, and model capabilities"],
    keys: ["API Keys", "Project-scoped OPEN API keys (sk-open-…) with constant-time verification"],
    conversations: ["Conversations", "Canonical shared conversation history resumable across providers"],
    settings: ["Settings", "Routing policies, verified live SQLite backups, security posture, and audit logs"],
  };

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
    });
  });

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    for (const id of Object.keys(tabMeta)) {
      $(`tab-${id}`).classList.toggle("hidden", id !== tab);
    }
    const [title, subtitle] = tabMeta[tab] || ["Overview", ""];
    $("page-title").textContent = title;
    $("page-subtitle").textContent = subtitle;
    refreshActiveTab();
  }

  $("btn-refresh").addEventListener("click", () => refreshActiveTab());
  $("global-project-select").addEventListener("change", (e) => {
    state.activeProjectId = e.target.value;
    state.selectedConversationId = null;
    refreshActiveTab();
  });

  async function enterDashboard() {
    setView("view-dashboard");
    const baseUrl = `${window.location.origin}/v1`;
    $("endpoint-base-url").textContent = baseUrl;
    $("quick-curl-snippet").textContent =
`curl ${baseUrl}/chat/completions \\
  -H "Authorization: Bearer sk-open-YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"model":"open-auto","messages":[{"role":"user","content":"Hello OPEN!"}]}'`;

    const projRes = await api("/admin/api/projects");
    state.projects = projRes.projects || [];
    const sel = $("global-project-select");
    sel.innerHTML = state.projects
      .map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.slug)})</option>`)
      .join("");
    if (state.projects.length > 0 && !state.activeProjectId) {
      state.activeProjectId = state.projects[0].id;
    }
    sel.value = state.activeProjectId || "";
    await refreshActiveTab();
  }

  async function refreshActiveTab() {
    try {
      if (state.activeTab === "overview") await loadOverview();
      else if (state.activeTab === "providers") await loadProviders();
      else if (state.activeTab === "keys") await loadKeys();
      else if (state.activeTab === "conversations") await loadConversations();
      else if (state.activeTab === "settings") await loadSettings();
    } catch (err) {
      if (err.status === 401) {
        setView("view-login");
      } else {
        showToast(err.message);
      }
    }
  }

  async function loadOverview() {
    const q = state.activeProjectId ? `?project_id=${encodeURIComponent(state.activeProjectId)}` : "";
    const data = await api(`/admin/api/overview${q}`);
    state.overview = data;
    $("sidebar-version").textContent = `v${data.version} · schema v${data.schema_version}`;
    $("sidebar-mode-label").textContent = `${String(data.mode || "local").toUpperCase()} MODE`;

    const tokensText = data.usage.total_tokens === null || data.usage.total_tokens === undefined
      ? "UNKNOWN"
      : data.usage.total_tokens.toLocaleString();
    const tokenSub = data.usage.total_tokens === null
      ? `${data.usage.unknown_events} unknown event(s) — never fabricated as 0`
      : `${data.usage.reported_events} reported · ${data.usage.unknown_events} unknown`;

    $("overview-kpis").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Gateway Health</div>
        <div class="kpi-value" style="color:var(--ok)">${esc(data.database_status.toUpperCase())}</div>
        <div class="kpi-sub">SQLite WAL · Schema v${esc(data.schema_version)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Providers Connected</div>
        <div class="kpi-value">${data.counts.providers_connected} <span class="muted small">/ ${data.counts.providers_catalog}</span></div>
        <div class="kpi-sub">${data.counts.models_available} active model(s) ready</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Active API Keys</div>
        <div class="kpi-value">${data.counts.api_keys}</div>
        <div class="kpi-sub">Across ${data.counts.projects} project(s)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Total Requests</div>
        <div class="kpi-value">${data.usage.total_requests.toLocaleString()}</div>
        <div class="kpi-sub">${data.usage.succeeded_requests} ok · ${data.usage.failed_requests} failed</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Tracked Tokens</div>
        <div class="kpi-value">${esc(tokensText)}</div>
        <div class="kpi-sub">${esc(tokenSub)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Shared Conversations</div>
        <div class="kpi-value">${data.counts.conversations}</div>
        <div class="kpi-sub">Project-isolated history</div>
      </div>
    `;

    const reqs = data.recent_requests || [];
    $("overview-req-count").textContent = `${reqs.length} recent`;
    if (reqs.length === 0) {
      $("overview-requests-body").innerHTML = `<tr><td colspan="6" class="empty-state">No gateway requests recorded for this project yet.</td></tr>`;
    } else {
      $("overview-requests-body").innerHTML = reqs.map((r) => {
        const badge = r.status === "succeeded" ? "badge-ok" : (r.status === "cancelled" ? "badge-warn" : "badge-danger");
        return `<tr>
          <td><code>${esc(r.resolved_model_id || r.requested_model)}</code></td>
          <td>${esc(r.resolved_provider_id || "—")}</td>
          <td><span class="badge badge-neutral">${r.stream ? "SSE" : "Sync"}</span></td>
          <td><span class="badge ${badge}">${esc(r.status)} (${r.http_status})</span></td>
          <td>${r.duration_ms} ms</td>
          <td class="muted">${esc(fmtTime(r.created_at))}</td>
        </tr>`;
      }).join("");
    }

    const cds = data.cooldowns || [];
    if (cds.length === 0) {
      $("overview-cooldowns").innerHTML = `<div class="empty-state">No active provider cooldowns — all connected targets healthy.</div>`;
    } else {
      $("overview-cooldowns").innerHTML = cds.map((c) => {
        const cls = c.state === "cooldown" ? "badge-warn" : "badge-ok";
        return `<div class="copy-line">
          <span><code>${esc(c.provider_id)}/${esc(c.model_id)}</code></span>
          <span class="badge ${cls}">${esc(c.state)}${c.last_latency_ms ? ` · ${c.last_latency_ms}ms` : ""}</span>
        </div>`;
      }).join("");
    }
  }

  async function loadProviders() {
    const [provRes, modRes] = await Promise.all([
      api("/admin/api/providers"),
      api("/admin/api/providers/models"),
    ]);
    state.providers = provRes.providers || [];
    const models = modRes.models || [];

    $("providers-grid").innerHTML = state.providers.map((p) => {
      const st = p.connection_status || "not_connected";
      let badgeCls = "badge-neutral";
      let badgeText = st.replaceAll("_", " ");
      if (st === "connected") badgeCls = "badge-ok";
      else if (st === "error") badgeCls = "badge-danger";
      else if (p.integration_status !== "supported") {
        badgeCls = "badge-warn";
        badgeText = "Unsupported (Unverified)";
      }

      const connectable = p.integration_status === "supported";
      const isConnected = st === "connected";

      return `<div class="provider-card">
        <div class="provider-card-top">
          <div>
            <div class="provider-name">${esc(p.name)}</div>
            <div class="muted tiny"><code>${esc(p.id)}</code></div>
          </div>
          <span class="badge ${badgeCls}">${esc(badgeText)}</span>
        </div>
        <div class="muted small">${esc(p.description)}</div>
        <div class="muted tiny">Auth: ${esc((p.auth_methods || []).join(", ") || "none")} · Models: ${p.model_count || 0}</div>
        <div class="provider-actions">
          ${connectable && !isConnected ? `<button class="btn btn-primary btn-sm" data-connect="${esc(p.id)}">Connect BYO Key</button>` : ""}
          ${connectable && isConnected ? `<button class="btn btn-secondary btn-sm" data-test="${esc(p.id)}">Test</button><button class="btn btn-danger btn-sm" data-disconnect="${esc(p.id)}">Disconnect</button>` : ""}
          ${!connectable ? `<button class="btn btn-ghost btn-sm" disabled title="Blocked by PRD policy until verified against official docs">Not Verified Yet</button>` : ""}
        </div>
      </div>`;
    }).join("");

    document.querySelectorAll("[data-connect]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const pid = btn.dataset.connect;
        const p = state.providers.find((x) => x.id === pid);
        $("wizard-provider-id").value = pid;
        $("wizard-title").textContent = `Connect ${p ? p.name : pid}`;
        $("wizard-subtitle").textContent = p && p.docs_url ? `Official docs: ${p.docs_url}` : "Verified BYO API key connection";
        $("wizard-display-name").value = p ? p.name : pid;
        $("wizard-api-key").value = "";
        $("provider-wizard-card").classList.remove("hidden");
      });
    });

    document.querySelectorAll("[data-test]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const res = await api(`/admin/api/providers/${encodeURIComponent(btn.dataset.test)}/test`, { method: "POST" });
          showToast(res.ok ? `Connection healthy (${res.latency_ms} ms)` : `Test failed: ${res.detail}`);
        } catch (err) { showToast(err.message); }
      });
    });

    document.querySelectorAll("[data-disconnect]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!confirm(`Disconnect provider '${btn.dataset.disconnect}' and wipe its encrypted credential?`)) return;
        try {
          await api(`/admin/api/providers/${encodeURIComponent(btn.dataset.disconnect)}`, { method: "DELETE" });
          showToast("Provider disconnected and credentials wiped");
          await loadProviders();
        } catch (err) { showToast(err.message); }
      });
    });

    if (models.length === 0) {
      $("models-body").innerHTML = `<tr><td colspan="5" class="empty-state">No discovered models yet. Connect a verified provider above.</td></tr>`;
    } else {
      $("models-body").innerHTML = models.map((m) => {
        let caps = {};
        try { caps = JSON.parse(m.capabilities_json || "{}"); } catch {}
        const pills = Object.entries(caps)
          .filter(([, v]) => v === "supported")
          .map(([k]) => `<span class="badge badge-accent">${esc(k)}</span>`)
          .join(" ");
        return `<tr>
          <td><code>${esc(m.provider_id)}/${esc(m.model_id)}</code></td>
          <td>${esc(m.provider_id)}</td>
          <td>${m.context_window ? m.context_window.toLocaleString() : "UNKNOWN"}</td>
          <td>${pills || '<span class="muted tiny">text</span>'}</td>
          <td><span class="badge ${m.is_enabled && m.is_available ? "badge-ok" : "badge-neutral"}">${m.is_enabled && m.is_available ? "available" : "disabled"}</span></td>
        </tr>`;
      }).join("");
    }
  }

  $("btn-wizard-close").addEventListener("click", () => $("provider-wizard-card").classList.add("hidden"));
  $("form-provider-connect").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pid = $("wizard-provider-id").value;
    try {
      await api(`/admin/api/providers/${encodeURIComponent(pid)}/connect/api-key`, {
        method: "POST",
        body: JSON.stringify({
          display_name: $("wizard-display-name").value.trim() || null,
          api_key: $("wizard-api-key").value,
        }),
      });
      $("wizard-api-key").value = "";
      $("provider-wizard-card").classList.add("hidden");
      showToast(`Provider '${pid}' connected and encrypted`);
      await loadProviders();
    } catch (err) { showToast(err.message); }
  });

  async function loadKeys() {
    if (!state.activeProjectId) return;
    const res = await api(`/admin/api/projects/${encodeURIComponent(state.activeProjectId)}/api-keys`);
    const keys = res.api_keys || [];
    if (keys.length === 0) {
      $("keys-body").innerHTML = `<tr><td colspan="6" class="empty-state">No API keys in this project yet.</td></tr>`;
      return;
    }
    $("keys-body").innerHTML = keys.map((k) => {
      let scopes = [];
      try { scopes = JSON.parse(k.scopes_json || "[]"); } catch {}
      const revoked = Boolean(k.revoked_at);
      return `<tr>
        <td><strong>${esc(k.name)}</strong></td>
        <td><code>sk-open-${esc(k.lookup_id)}_••••</code></td>
        <td>${scopes.map((s) => `<span class="badge badge-neutral">${esc(s)}</span>`).join(" ")}</td>
        <td class="muted">${esc(fmtTime(k.last_used_at))}</td>
        <td><span class="badge ${revoked ? "badge-danger" : "badge-ok"}">${revoked ? "revoked" : "active"}</span></td>
        <td>${revoked ? "—" : `<button class="btn btn-danger btn-xs" data-revoke-key="${esc(k.id)}">Revoke</button>`}</td>
      </tr>`;
    }).join("");

    document.querySelectorAll("[data-revoke-key]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!confirm("Revoke this OPEN API key immediately?")) return;
        try {
          await api(`/admin/api/projects/${encodeURIComponent(state.activeProjectId)}/api-keys/${encodeURIComponent(btn.dataset.revokeKey)}`, { method: "DELETE" });
          showToast("API key revoked");
          await loadKeys();
        } catch (err) { showToast(err.message); }
      });
    });
  }

  $("form-create-key").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeProjectId) return;
    const scopes = Array.from(document.querySelectorAll(".key-scope:checked")).map((c) => c.value);
    const expRaw = $("key-expiry").value.trim();
    try {
      const res = await api(`/admin/api/projects/${encodeURIComponent(state.activeProjectId)}/api-keys`, {
        method: "POST",
        body: JSON.stringify({
          name: $("key-name").value.trim(),
          scopes,
          expires_in_days: expRaw ? Number(expRaw) : null,
        }),
      });
      $("key-name").value = "";
      $("key-expiry").value = "";
      showSecretBanner(res.api_key);
      showToast("OPEN API key created");
      await loadKeys();
    } catch (err) { showToast(err.message); }
  });

  async function loadConversations() {
    const q = state.activeProjectId ? `?project_id=${encodeURIComponent(state.activeProjectId)}` : "";
    const res = await api(`/admin/api/conversations${q}`);
    const convs = res.conversations || [];
    $("conv-count").textContent = String(convs.length);

    if (convs.length === 0) {
      $("conv-list").innerHTML = `<div class="empty-state">No stateful conversations yet. Pass <code>open.create_conversation: true</code> on <code>/v1/chat/completions</code>.</div>`;
      $("conv-detail-title").textContent = "No conversations";
      $("conv-messages").innerHTML = `<div class="empty-state">Conversations created via the Gateway API will appear here.</div>`;
      $("btn-conv-delete").classList.add("hidden");
      return;
    }

    if (!state.selectedConversationId || !convs.some((c) => c.id === state.selectedConversationId)) {
      state.selectedConversationId = convs[0].id;
    }

    $("conv-list").innerHTML = convs.map((c) => `
      <button class="conv-item ${c.id === state.selectedConversationId ? "active" : ""}" data-conv="${esc(c.id)}">
        <div class="conv-title">${esc(c.title)}</div>
        <div class="muted tiny"><code>${esc(c.id)}</code> · ${esc(fmtTime(c.updated_at))}</div>
      </button>
    `).join("");

    document.querySelectorAll("[data-conv]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedConversationId = btn.dataset.conv;
        loadConversations();
      });
    });

    await loadConversationDetail(state.selectedConversationId);
  }

  async function loadConversationDetail(convId) {
    const res = await api(`/admin/api/conversations/${encodeURIComponent(convId)}/messages`);
    $("conv-detail-title").textContent = res.conversation.title;
    $("conv-detail-meta").textContent = `ID: ${res.conversation.id} · Project: ${res.conversation.project_id}`;
    $("btn-conv-delete").classList.remove("hidden");

    const msgs = res.messages || [];
    if (msgs.length === 0) {
      $("conv-messages").innerHTML = `<div class="empty-state">This conversation has no messages yet.</div>`;
      return;
    }

    $("conv-messages").innerHTML = msgs.map((m) => {
      const text = (m.parts || []).map((p) => p.text || (p.data_or_url ? "[Image Attachment]" : "")).join("\n");
      const attr = m.provider_id ? `<span class="badge badge-accent">${esc(m.provider_id)}/${esc(m.model_id || "")}</span>` : "";
      const tok = m.total_tokens !== null && m.total_tokens !== undefined
        ? `<span class="badge badge-neutral">${m.total_tokens} tok</span>`
        : "";
      return `<div class="msg-bubble ${esc(m.role)}">
        <div class="msg-head">
          <strong>${esc(m.role.toUpperCase())}</strong>
          <div>${attr} ${tok}</div>
        </div>
        <div class="msg-body">${esc(text)}</div>
      </div>`;
    }).join("");
  }

  $("btn-conv-delete").addEventListener("click", async () => {
    if (!state.selectedConversationId) return;
    if (!confirm("Delete this conversation?")) return;
    try {
      await api(`/admin/api/conversations/${encodeURIComponent(state.selectedConversationId)}`, { method: "DELETE" });
      state.selectedConversationId = null;
      showToast("Conversation deleted");
      await loadConversations();
    } catch (err) { showToast(err.message); }
  });

  async function loadSettings() {
    const [settings, audit, policyRes] = await Promise.all([
      api("/admin/api/settings"),
      api("/admin/api/audit-logs?limit=20"),
      state.activeProjectId
        ? api(`/admin/api/projects/${encodeURIComponent(state.activeProjectId)}/routing-policy`)
        : Promise.resolve(null),
    ]);

    if (policyRes && policyRes.policy) {
      const p = policyRes.policy;
      $("routing-mode").value = p.mode || "priority";
      $("routing-name").value = p.name || "default";
      $("routing-retries").value = String(p.max_retries ?? 1);
      $("routing-cooldown").value = String(p.cooldown_secs ?? 30);
      $("routing-targets").value = (p.targets || []).map((t) => `${t.provider_id}/${t.model_id}`).join("\n");
    }

    $("settings-posture").innerHTML = `
      <dt>Version</dt><dd>v${esc(settings.version)}</dd>
      <dt>Mode</dt><dd>${esc(String(settings.mode).toUpperCase())}</dd>
      <dt>Master Key</dt><dd>${settings.master_key_configured ? `Active (${esc(settings.active_key_id)})` : "Not configured"}</dd>
      <dt>Cookie Secure</dt><dd>${settings.cookie_secure ? "Enabled (HTTPS)" : "Local loopback"}</dd>
      <dt>Session TTL</dt><dd>${settings.session_ttl_hours} hours</dd>
      <dt>Max Request Body</dt><dd>${Math.round(settings.max_body_bytes / 1024)} KB</dd>
      <dt>Request Timeout</dt><dd>${settings.request_timeout_secs} s</dd>
    `;

    const logs = audit.audit_logs || [];
    $("audit-logs-body").innerHTML = logs.length === 0
      ? `<tr><td colspan="5" class="empty-state">No audit logs recorded yet.</td></tr>`
      : logs.map((a) => `<tr>
          <td class="muted">${esc(fmtTime(a.created_at))}</td>
          <td><code>${esc(a.action)}</code></td>
          <td>${esc(a.resource_type)}</td>
          <td><span class="badge ${a.outcome === "success" ? "badge-ok" : "badge-danger"}">${esc(a.outcome)}</span></td>
          <td class="muted tiny"><code>${esc(a.request_id || "—")}</code></td>
        </tr>`).join("");
  }

  $("form-routing-policy").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeProjectId) return;
    const targets = $("routing-targets").value
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.includes("/"))
      .map((l) => {
        const idx = l.indexOf("/");
        return { provider_id: l.slice(0, idx).trim(), model_id: l.slice(idx + 1).trim() };
      });
    try {
      await api(`/admin/api/projects/${encodeURIComponent(state.activeProjectId)}/routing-policy`, {
        method: "PUT",
        body: JSON.stringify({
          name: $("routing-name").value.trim(),
          mode: $("routing-mode").value,
          targets,
          max_retries: Number($("routing-retries").value),
          cooldown_secs: Number($("routing-cooldown").value),
        }),
      });
      showToast("Routing policy saved");
    } catch (err) { showToast(err.message); }
  });

  $("btn-create-backup").addEventListener("click", async () => {
    const btn = $("btn-create-backup");
    btn.disabled = true;
    try {
      const res = await api("/admin/api/backups", { method: "POST" });
      const b = res.backup;
      $("backup-result").innerHTML = `<strong>Backup verified (integrity_check: ok)</strong><br/><code>${esc(b.path)}</code> (${Math.max(1, Math.round(b.size_bytes / 1024))} KB · schema v${esc(b.schema_version)})`;
      $("backup-result").classList.remove("hidden");
      showToast("Verified SQLite backup created");
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
    }
  });

  // Boot sequence: check setup status -> check session -> show appropriate screen
  async function boot() {
    try {
      const status = await api("/admin/api/setup/status");
      if (!status.initialized && status.web_setup_allowed) {
        setView("view-setup");
        return;
      }
      try {
        await api("/admin/api/auth/me");
        await enterDashboard();
      } catch {
        setView("view-login");
      }
    } catch {
      setView("view-login");
    }
  }

  boot();
})();
