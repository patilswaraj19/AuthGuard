"use strict";

const state = {
  user: null,
  csrfToken: "",
  currentView: "overview",
  alertSeverity: "",
  mfaChallengeToken: "",
  mfaSetupData: null,
  pwTimer: null,
  pollTimer: null,
};

const VIEW_META = {
  overview: ["Security Overview", "Real-time authentication health, active alerts, and hardening posture."],
  alerts: ["Security Alerts", "Severity-tagged threat events detected by AuthGuard's monitoring engine."],
  audit: ["Audit Logs", "Immutable trail of authentication attempts, policy decisions, and admin actions."],
  sessions: ["Active Sessions", "Manage signed-in devices. Tokens are stored strictly as SHA-256 hashes."],
  settings: ["Security Settings", "Configure RFC 6238 Two-Factor Authentication (TOTP) and rotate your password."],
  backend: ["Backend & Users", "SQLite database proof-of-work, salted scrypt hash previews, and SIEM dispatch log."],
};

// Strictly XSS-safe DOM helper (uses textContent & safe attribute setters only)
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(
      child instanceof Node ? child : document.createTextNode(String(child))
    );
  }
  return node;
}

function clearNode(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

function formatUtc(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19);
}

function severityBadgeClass(sev) {
  const map = {
    CRITICAL: "badge-critical",
    HIGH: "badge-danger",
    MEDIUM: "badge-warning",
    LOW: "badge-info",
    INFO: "badge-neutral",
  };
  return map[sev] || "badge-neutral";
}

function statusBadgeClass(status) {
  if (status === "SUCCESS") return "badge-success";
  if (status === "BLOCKED" || status === "LOCKED") return "badge-critical";
  if (status === "FAILED" || status === "WARNING") return "badge-warning";
  return "badge-info";
}

function showBanner(msg, type = "error") {
  const b = document.getElementById("auth-banner");
  b.className = `banner banner-${type}`;
  b.textContent = msg;
}

function hideBanner() {
  const b = document.getElementById("auth-banner");
  b.classList.add("hidden");
  b.textContent = "";
}

let toastTimer = null;
function showToast(msg, type = "info") {
  const t = document.getElementById("app-toast");
  t.className = `toast ${type === "error" ? "toast-error" : type === "success" ? "toast-success" : ""}`;
  t.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 3400);
}

async function api(url, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const resp = await fetch(url, {
    method,
    headers,
    credentials: "same-origin",
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = {};
  }
  if (!resp.ok) {
    const err = new Error(data.error || `Request failed (${resp.status})`);
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return data;
}

// ==================== Auth View Logic ====================
function switchAuthTab(mode) {
  hideBanner();
  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");
  const mfaForm = document.getElementById("mfa-form");
  const tabLogin = document.getElementById("tab-login");
  const tabReg = document.getElementById("tab-register");

  mfaForm.classList.add("hidden");
  if (mode === "register") {
    tabLogin.classList.remove("active");
    tabLogin.setAttribute("aria-selected", "false");
    tabReg.classList.add("active");
    tabReg.setAttribute("aria-selected", "true");
    loginForm.classList.add("hidden");
    regForm.classList.remove("hidden");
  } else {
    tabReg.classList.remove("active");
    tabReg.setAttribute("aria-selected", "false");
    tabLogin.classList.add("active");
    tabLogin.setAttribute("aria-selected", "true");
    regForm.classList.add("hidden");
    loginForm.classList.remove("hidden");
  }
}

function showMfaStep(challengeToken, message) {
  state.mfaChallengeToken = challengeToken;
  document.getElementById("login-form").classList.add("hidden");
  document.getElementById("register-form").classList.add("hidden");
  document.getElementById("mfa-form").classList.remove("hidden");
  document.getElementById("mfa-code").value = "";
  document.getElementById("mfa-code").focus();
  showBanner(message || "Enter your 6-digit verification code.", "warning");
}

function applyPasswordEvalUI(res, barEl, labelEl, entropyEl, checklistEl) {
  const pct = Math.max(0, Math.min(100, res.score || 0));
  if (barEl) {
    barEl.style.width = `${pct}%`;
    barEl.style.background =
      pct >= 85 ? "#059669" : pct >= 65 ? "#2563eb" : pct >= 40 ? "#d97706" : "#dc2626";
  }
  if (labelEl) labelEl.textContent = `Strength: ${res.label} (${pct}/100)`;
  if (entropyEl) entropyEl.textContent = `${res.entropy_bits} bits`;
  if (checklistEl && res.checks) {
    checklistEl.querySelectorAll("li").forEach((li) => {
      const key = li.getAttribute("data-check");
      li.classList.toggle("pass", Boolean(res.checks[key]));
    });
  }
}

async function checkPasswordLive(password, username, email, targets) {
  try {
    const res = await api("/api/password/evaluate", {
      method: "POST",
      body: { password, username, email },
    });
    applyPasswordEvalUI(res, targets.bar, targets.label, targets.entropy, targets.checklist);
  } catch {
    // ignore transient errors while typing
  }
}

function enterApp(user, csrfToken) {
  state.user = user;
  if (csrfToken) state.csrfToken = csrfToken;

  document.getElementById("auth-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");

  document.getElementById("user-avatar").textContent = (user.full_name || user.username || "U").charAt(0).toUpperCase();
  document.getElementById("user-display-name").textContent = user.full_name || user.username;
  document.getElementById("user-display-role").textContent = `${user.role} account`;

  const isAdmin = user.role === "admin";
  document.querySelectorAll(".admin-only").forEach((node) => {
    node.classList.toggle("hidden", !isAdmin);
  });

  navigate(state.currentView === "backend" && !isAdmin ? "overview" : state.currentView);

  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(() => {
    if (state.user && state.currentView === "overview") loadOverview();
    if (state.user && state.currentView === "alerts") loadAlerts();
  }, 15000);
}

function exitApp() {
  state.user = null;
  state.csrfToken = "";
  state.mfaSetupData = null;
  clearInterval(state.pollTimer);
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("auth-view").classList.remove("hidden");
  switchAuthTab("login");
}

function navigate(view) {
  state.currentView = view;
  const meta = VIEW_META[view] || VIEW_META.overview;
  document.getElementById("page-title").textContent = meta[0];
  document.getElementById("page-subtitle").textContent = meta[1];

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-view") === view);
  });
  document.querySelectorAll(".page-section").forEach((sec) => {
    sec.classList.toggle("hidden", sec.id !== `view-${view}`);
  });

  if (view === "overview") loadOverview();
  else if (view === "alerts") loadAlerts();
  else if (view === "audit") loadAuditLogs();
  else if (view === "sessions") loadSessions();
  else if (view === "settings") renderMfaSettings();
  else if (view === "backend") loadBackendInspector();
}

// ==================== Renderers ====================
function renderAlertItem(a, compact = false) {
  const actions = [];
  if (!compact && !a.is_read) {
    actions.push(
      el("button", {
        type: "button",
        class: "btn btn-secondary btn-xs",
        text: "Acknowledge",
        onClick: async () => {
          try {
            await api(`/api/alerts/${a.id}/read`, { method: "POST" });
            showToast("Alert acknowledged.", "success");
            loadAlerts();
            loadOverview();
          } catch (err) {
            showToast(err.message, "error");
          }
        },
      })
    );
  }
  return el(
    "div",
    { class: `alert-item sev-${a.severity}${a.is_read ? "" : " unread"}` },
    el(
      "div",
      { class: "alert-main" },
      el(
        "div",
        { class: "alert-head" },
        el("span", { class: `badge ${severityBadgeClass(a.severity)}`, text: a.severity }),
        el("span", { class: "alert-type", text: a.alert_type.replaceAll("_", " ") }),
        !a.is_read ? el("span", { class: "badge badge-info", text: "NEW" }) : null
      ),
      el("p", { class: "alert-msg", text: a.message }),
      el("div", {
        class: "alert-meta",
        text: `${formatUtc(a.created_at)} UTC  •  IP: ${a.ip_address}${a.username_attempted ? `  •  Target: ${a.username_attempted}` : ""}`,
      })
    ),
    actions.length ? el("div", {}, actions) : null
  );
}

async function loadOverview() {
  try {
    const [summary, alertsRes] = await Promise.all([
      api("/api/dashboard"),
      api("/api/alerts?limit=4"),
    ]);

    const badge = document.getElementById("nav-alert-badge");
    if (summary.unread_alerts > 0) {
      badge.textContent = String(summary.unread_alerts);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    const kpiGrid = document.getElementById("kpi-grid");
    clearNode(kpiGrid);
    const kpis = [
      {
        label: "Security Posture",
        value: `${summary.posture_score}/100`,
        foot: summary.posture_score >= 85 ? "Strong hardened profile" : "Enable 2FA to reach 85+",
        cls: summary.posture_score >= 80 ? "kpi-success" : "kpi-primary",
      },
      {
        label: "Unread Alerts",
        value: String(summary.unread_alerts),
        foot: `${summary.high_alerts} high / critical total`,
        cls: summary.unread_alerts > 0 ? "kpi-danger" : "kpi-success",
      },
      {
        label: "Blocked / Failed Events",
        value: String(summary.blocked_events),
        foot: `Out of ${summary.total_events} audit events`,
        cls: summary.blocked_events > 0 ? "kpi-warning" : "kpi-success",
      },
      {
        label: state.user?.role === "admin" ? "Active Sessions / Users" : "My Active Sessions",
        value: state.user?.role === "admin" ? `${summary.active_sessions} / ${summary.total_users}` : String(summary.my_active_sessions),
        foot: state.user?.role === "admin"
          ? `${summary.mfa_users} MFA enabled • ${summary.locked_users} locked`
          : "All tokens SHA-256 hashed",
        cls: "kpi-primary",
      },
    ];
    kpis.forEach((k) => {
      kpiGrid.appendChild(
        el(
          "div",
          { class: `kpi-card ${k.cls}` },
          el("div", { class: "kpi-label", text: k.label }),
          el("div", { class: "kpi-value", text: k.value }),
          el("div", { class: "kpi-foot", text: k.foot })
        )
      );
    });

    const ovAlerts = document.getElementById("overview-alerts-list");
    clearNode(ovAlerts);
    if (!alertsRes.alerts.length) {
      ovAlerts.appendChild(el("div", { class: "empty-state", text: "No security alerts recorded." }));
    } else {
      alertsRes.alerts.forEach((a) => ovAlerts.appendChild(renderAlertItem(a, true)));
    }

    const postureFill = document.getElementById("posture-fill");
    postureFill.style.width = `${summary.posture_score}%`;
    postureFill.style.background =
      summary.posture_score >= 85 ? "#059669" : summary.posture_score >= 65 ? "#2563eb" : "#d97706";
    const pBadge = document.getElementById("posture-badge");
    pBadge.textContent = `Score: ${summary.posture_score}/100`;
    pBadge.className = `badge ${summary.posture_score >= 85 ? "badge-success" : "badge-info"}`;

    const recList = document.getElementById("recommendations-list");
    clearNode(recList);
    summary.recommendations.forEach((r) => {
      recList.appendChild(
        el(
          "div",
          { class: "rec-item" },
          el(
            "div",
            { class: "rec-item-top" },
            el("strong", { text: r.title }),
            el("span", { class: `badge ${severityBadgeClass(r.priority)}`, text: r.priority })
          ),
          el("p", { text: r.description })
        )
      );
    });

    const pGrid = document.getElementById("policy-grid");
    clearNode(pGrid);
    const p = summary.policy;
    const tiles = [
      ["Password KDF", p.kdf],
      ["Per-User Salt", `${p.salt_bytes} bytes (CSPRNG)`],
      ["Min Password Length", `${p.min_password_length} chars + policy`],
      ["Brute-Force Lockout", `${p.max_failed_attempts} tries → ${p.lockout_minutes} min`],
      ["IP Rate Limit", p.rate_limit],
      ["Session Expiry", `${p.session_ttl_hours}h max / ${p.session_idle_minutes}m idle`],
      ["Cookie Protection", "HttpOnly; SameSite=Strict"],
      ["Web Hardening", "CSP + CSRF + Param SQL"],
    ];
    tiles.forEach(([label, val]) => {
      pGrid.appendChild(
        el(
          "div",
          { class: "policy-tile" },
          el("div", { class: "policy-tile-label", text: label }),
          el("div", { class: "policy-tile-val", text: val })
        )
      );
    });
  } catch (err) {
    if (err.status === 401) exitApp();
    else showToast(err.message, "error");
  }
}

async function loadAlerts() {
  try {
    const q = state.alertSeverity ? `?severity=${encodeURIComponent(state.alertSeverity)}&limit=100` : "?limit=100";
    const res = await api(`/api/alerts${q}`);
    const container = document.getElementById("alerts-container");
    clearNode(container);
    if (!res.alerts.length) {
      container.appendChild(el("div", { class: "empty-state", text: "No alerts match the selected filter." }));
      return;
    }
    res.alerts.forEach((a) => container.appendChild(renderAlertItem(a, false)));
  } catch (err) {
    if (err.status === 401) exitApp();
    else showToast(err.message, "error");
  }
}

async function loadAuditLogs() {
  try {
    const res = await api("/api/audit-logs?limit=120");
    document.getElementById("audit-count-badge").textContent = `${res.logs.length} events`;
    const tbody = document.getElementById("audit-tbody");
    clearNode(tbody);
    if (!res.logs.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "6", class: "empty-state", text: "No audit events recorded." })));
      return;
    }
    res.logs.forEach((log) => {
      tbody.appendChild(
        el(
          "tr",
          {},
          el("td", { class: "mono-sm", text: formatUtc(log.created_at) }),
          el("td", {}, el("strong", { text: log.event_type })),
          el("td", {}, el("span", { class: `badge ${statusBadgeClass(log.status)}`, text: log.status })),
          el("td", { class: "mono-sm", text: log.username_attempted || "—" }),
          el("td", { class: "mono-sm", text: log.ip_address }),
          el("td", { text: log.details })
        )
      );
    });
  } catch (err) {
    if (err.status === 401) exitApp();
    else showToast(err.message, "error");
  }
}

async function loadSessions() {
  try {
    const res = await api("/api/sessions");
    const tbody = document.getElementById("sessions-tbody");
    clearNode(tbody);
    if (!res.sessions.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "7", class: "empty-state", text: "No active sessions found." })));
      return;
    }
    res.sessions.forEach((s) => {
      tbody.appendChild(
        el(
          "tr",
          {},
          el("td", {}, el("strong", { text: s.username }), " ", s.is_current ? el("span", { class: "badge badge-success", text: "THIS DEVICE" }) : null),
          el("td", {}, el("span", { class: "hash-cell", text: s.token_hash_preview, title: s.token_hash_preview })),
          el("td", { class: "mono-sm", text: s.ip_address }),
          el("td", { text: (s.user_agent || "").slice(0, 42) }),
          el("td", { class: "mono-sm", text: formatUtc(s.last_active_at) }),
          el("td", { class: "mono-sm", text: formatUtc(s.expires_at) }),
          el(
            "td",
            {},
            s.is_current
              ? el("span", { class: "badge badge-neutral", text: "Active" })
              : el("button", {
                  type: "button",
                  class: "btn btn-danger-outline btn-xs",
                  text: "Revoke",
                  onClick: async () => {
                    try {
                      await api(`/api/sessions/${s.id}/revoke`, { method: "POST" });
                      showToast("Session revoked remotely.", "success");
                      loadSessions();
                    } catch (err) {
                      showToast(err.message, "error");
                    }
                  },
                })
          )
        )
      );
    });
  } catch (err) {
    if (err.status === 401) exitApp();
    else showToast(err.message, "error");
  }
}

function renderMfaSettings() {
  const container = document.getElementById("mfa-settings-body");
  const statusBadge = document.getElementById("mfa-status-badge");
  clearNode(container);
  if (!state.user) return;

  if (state.user.totp_enabled) {
    statusBadge.className = "badge badge-success";
    statusBadge.textContent = "Enabled (TOTP)";
    container.appendChild(
      el(
        "form",
        {
          class: "stacked-form",
          style: "margin-top:12px",
          onSubmit: async (e) => {
            e.preventDefault();
            const pw = document.getElementById("disable-mfa-pw").value;
            try {
              await api("/api/user/2fa/disable", { method: "POST", body: { password: pw } });
              state.user.totp_enabled = false;
              showToast("Two-factor authentication disabled.", "info");
              renderMfaSettings();
              loadOverview();
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
        el("div", { class: "banner banner-success", text: "Your account is protected with RFC 6238 Two-Factor Authentication." }),
        el(
          "div",
          { class: "field" },
          el("label", { for: "disable-mfa-pw", text: "Confirm password to disable 2FA" }),
          el("input", { id: "disable-mfa-pw", type: "password", autocomplete: "current-password", required: true })
        ),
        el("button", { type: "submit", class: "btn btn-danger-outline", text: "Disable Two-Factor Authentication" })
      )
    );
    return;
  }

  statusBadge.className = "badge badge-warning";
  statusBadge.textContent = "Disabled";

  if (!state.mfaSetupData) {
    container.appendChild(
      el(
        "div",
        { style: "margin-top:14px" },
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Set Up TOTP Authenticator",
          onClick: async () => {
            try {
              state.mfaSetupData = await api("/api/user/2fa/setup", { method: "POST" });
              renderMfaSettings();
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        })
      )
    );
    return;
  }

  const d = state.mfaSetupData;
  container.appendChild(
    el(
      "div",
      { class: "mfa-box" },
      el("strong", { text: "1. Add this setup key to Google Authenticator / Authy:" }),
      el("div", { class: "mfa-secret", text: d.secret }),
      el(
        "div",
        { style: "display:flex; justify-content:center;" },
        el("button", {
          type: "button",
          class: "btn btn-secondary btn-xs",
          text: "Copy Setup Key",
          onClick: async () => {
            try {
              await navigator.clipboard.writeText(d.secret);
              showToast("Setup key copied to clipboard.", "success");
            } catch {
              showToast("Select and copy the setup key above manually.", "info");
            }
          },
        })
      ),
      el("div", { class: "mfa-uri", text: d.otpauth_uri }),
      el("div", {
        class: "banner banner-warning",
        style: "margin-bottom:4px",
        text: `One-time setup preview code (expires in ≤30s): ${d.demo_current_code}. Save the setup key in Google Authenticator / Authy first — future logins require a fresh code every 30s and matching device clock.`,
      }),
      el(
        "form",
        {
          class: "stacked-form",
          onSubmit: async (e) => {
            e.preventDefault();
            const code = document.getElementById("enable-mfa-code").value.trim();
            try {
              await api("/api/user/2fa/enable", { method: "POST", body: { code } });
              state.user.totp_enabled = true;
              state.mfaSetupData = null;
              showToast("Two-Factor Authentication enabled successfully!", "success");
              renderMfaSettings();
              loadOverview();
            } catch (err) {
              showToast(err.message, "error");
            }
          },
        },
        el(
          "div",
          { class: "field" },
          el("label", { for: "enable-mfa-code", text: "2. Enter 6-digit code to activate 2FA" }),
          el("input", {
            id: "enable-mfa-code",
            type: "text",
            inputmode: "numeric",
            maxlength: "6",
            class: "code-input",
            placeholder: "000000",
            value: d.demo_current_code || "",
            required: true,
          })
        ),
        el("button", { type: "submit", class: "btn btn-primary", text: "Verify & Activate 2FA" })
      )
    )
  );
}

async function loadBackendInspector() {
  try {
    const [inspector, notifRes] = await Promise.all([
      api("/api/admin/db-inspector"),
      api("/api/admin/notifications-log"),
    ]);

    document.getElementById("db-engine-badge").textContent = inspector.db_file;
    const statsGrid = document.getElementById("db-stats-grid");
    clearNode(statsGrid);
    Object.entries(inspector.table_counts).forEach(([tbl, count]) => {
      statsGrid.appendChild(
        el(
          "div",
          { class: "kpi-card kpi-primary" },
          el("div", { class: "kpi-label", text: `table: ${tbl}` }),
          el("div", { class: "kpi-value", text: String(count) }),
          el("div", { class: "kpi-foot", text: "SQLite rows" })
        )
      );
    });

    const tbody = document.getElementById("admin-users-tbody");
    clearNode(tbody);
    inspector.users_preview.forEach((u) => {
      const statusBadge = u.is_locked
        ? el("span", { class: "badge badge-critical", text: `LOCKED (${u.failed_attempts} fails)` })
        : u.failed_attempts > 0
          ? el("span", { class: "badge badge-warning", text: `ACTIVE (${u.failed_attempts} fails)` })
          : el("span", { class: "badge badge-success", text: "ACTIVE (0 fails)" });

      tbody.appendChild(
        el(
          "tr",
          {},
          el("td", {}, el("strong", { text: u.username }), el("div", { class: "mono-sm", text: u.email })),
          el("td", {}, el("span", { class: `badge ${u.role === "admin" ? "badge-info" : "badge-neutral"}`, text: u.role })),
          el("td", {}, el("span", { class: `badge ${u.totp_enabled ? "badge-success" : "badge-warning"}`, text: u.totp_enabled ? "ON" : "OFF" })),
          el("td", {}, statusBadge),
          el("td", {}, el("span", { class: "hash-cell", text: u.password_hash_preview, title: u.password_hash_preview })),
          el("td", { class: "mono-sm", text: u.salt_preview }),
          el(
            "td",
            {},
            u.is_locked || u.failed_attempts > 0
              ? el("button", {
                  type: "button",
                  class: "btn btn-secondary btn-xs",
                  text: "Unlock / Reset",
                  onClick: async () => {
                    try {
                      await api(`/api/admin/users/${u.id}/unlock`, { method: "POST" });
                      showToast(`Unlocked account '${u.username}'.`, "success");
                      loadBackendInspector();
                    } catch (err) {
                      showToast(err.message, "error");
                    }
                  },
                })
              : el("span", { class: "mono-sm", text: "Healthy" })
          )
        )
      );
    });

    const logBox = document.getElementById("notifications-log-box");
    logBox.textContent = notifRes.notifications.length
      ? notifRes.notifications.join("\n")
      : "No outbound alerts recorded yet. Trigger failed logins or SQLi tests to generate live alert notifications.";
  } catch (err) {
    if (err.status === 401) exitApp();
    else showToast(err.message, "error");
  }
}

// ==================== Event Binding ====================
function bindEvents() {
  document.getElementById("tab-login").addEventListener("click", () => switchAuthTab("login"));
  document.getElementById("tab-register").addEventListener("click", () => switchAuthTab("register"));

  document.getElementById("fill-admin-btn").addEventListener("click", () => {
    switchAuthTab("login");
    document.getElementById("login-identifier").value = "admin@authguard.local";
    document.getElementById("login-password").value = "Admin@Guard2026!";
  });

  document.getElementById("fill-user-btn").addEventListener("click", () => {
    switchAuthTab("login");
    document.getElementById("login-identifier").value = "swaraj@authguard.local";
    document.getElementById("login-password").value = "Swaraj@Sec2026!";
  });

  document.querySelectorAll(".toggle-pw").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-target"));
      const showing = target.type === "text";
      target.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
    });
  });

  // Live password strength check on Registration
  const regPw = document.getElementById("reg-password");
  const regUser = document.getElementById("reg-username");
  const regEmail = document.getElementById("reg-email");
  const regTargets = {
    bar: document.getElementById("reg-strength-bar"),
    label: document.getElementById("reg-strength-label"),
    entropy: document.getElementById("reg-strength-entropy"),
    checklist: document.getElementById("reg-policy-list"),
  };
  const triggerRegPwCheck = () => {
    clearTimeout(state.pwTimer);
    state.pwTimer = setTimeout(() => {
      checkPasswordLive(regPw.value, regUser.value, regEmail.value, regTargets);
    }, 120);
  };
  regPw.addEventListener("input", triggerRegPwCheck);
  regUser.addEventListener("input", triggerRegPwCheck);
  regEmail.addEventListener("input", triggerRegPwCheck);

  // Live password strength check on Change Password
  const cpwNew = document.getElementById("cpw-new");
  cpwNew.addEventListener("input", () => {
    checkPasswordLive(cpwNew.value, state.user?.username || "", state.user?.email || "", {
      label: document.getElementById("cpw-strength-label"),
      entropy: document.getElementById("cpw-strength-entropy"),
    });
  });

  // Login submit
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    hideBanner();
    const btn = document.getElementById("login-submit-btn");
    btn.disabled = true;
    try {
      const identifier = document.getElementById("login-identifier").value;
      const password = document.getElementById("login-password").value;
      const res = await api("/api/auth/login", { method: "POST", body: { identifier, password } });
      if (res.mfa_required) {
        showMfaStep(res.challenge_token, res.message);
      } else {
        enterApp(res.user, res.csrf_token);
        showToast("Signed in securely.", "success");
      }
    } catch (err) {
      let msg = err.message;
      if (err.data?.attempts_remaining !== undefined && err.data?.attempts_remaining !== null) {
        msg += ` (${err.data.attempts_remaining} attempt(s) left before automatic lockout.)`;
      }
      showBanner(msg, err.status === 423 || err.status === 429 ? "warning" : "error");
    } finally {
      btn.disabled = false;
    }
  });

  // MFA challenge submit
  document.getElementById("mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    hideBanner();
    const btn = document.getElementById("mfa-submit-btn");
    btn.disabled = true;
    try {
      const code = document.getElementById("mfa-code").value.trim();
      const res = await api("/api/auth/2fa/verify", {
        method: "POST",
        body: { challenge_token: state.mfaChallengeToken, code },
      });
      enterApp(res.user, res.csrf_token);
      showToast("2FA verified. Signed in securely.", "success");
    } catch (err) {
      showBanner(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("mfa-cancel-btn").addEventListener("click", () => switchAuthTab("login"));

  // Register submit
  document.getElementById("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    hideBanner();
    const btn = document.getElementById("register-submit-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/auth/register", {
        method: "POST",
        body: {
          full_name: document.getElementById("reg-fullname").value,
          username: document.getElementById("reg-username").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-password").value,
          confirm_password: document.getElementById("reg-confirm").value,
        },
      });
      enterApp(res.user, res.csrf_token);
      showToast(res.message || "Account created!", "success");
    } catch (err) {
      showBanner(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Sidebar navigation
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => navigate(btn.getAttribute("data-view")));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => navigate(btn.getAttribute("data-jump")));
  });

  document.getElementById("refresh-btn").addEventListener("click", () => {
    navigate(state.currentView);
    showToast("Refreshed security data.", "info");
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {
      // clear UI regardless
    }
    exitApp();
  });

  // Alert filters
  document.querySelectorAll("#alert-filters .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#alert-filters .pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.alertSeverity = pill.getAttribute("data-severity") || "";
      loadAlerts();
    });
  });

  document.getElementById("mark-all-read-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/alerts/read-all", { method: "POST" });
      showToast(`Marked ${res.updated} alert(s) as read.`, "success");
      loadAlerts();
      loadOverview();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("revoke-others-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/sessions/revoke-others", { method: "POST" });
      showToast(`Revoked ${res.revoked} other session(s).`, "success");
      loadSessions();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/user/change-password", {
        method: "POST",
        body: {
          current_password: document.getElementById("cpw-current").value,
          new_password: document.getElementById("cpw-new").value,
          confirm_password: document.getElementById("cpw-confirm").value,
        },
      });
      e.target.reset();
      document.getElementById("cpw-strength-label").textContent = "Enter new password";
      document.getElementById("cpw-strength-entropy").textContent = "0 bits";
      showToast(`Password updated. Revoked ${res.revoked_sessions} other session(s).`, "success");
      loadOverview();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

async function boot() {
  bindEvents();
  try {
    const res = await api("/api/auth/me");
    if (res.authenticated && res.user) {
      enterApp(res.user, res.csrf_token);
    }
  } catch {
    // stay on auth view
  }
}

document.addEventListener("DOMContentLoaded", boot);
