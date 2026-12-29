(() => {
  const U_TOK = "bi_web_session_token";
  const A_TOK = "bi_admin_session_token";
  let challengeToken = "";

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.dataset.view).classList.add("active");
    });
  });

  async function api(path, method = "GET", body = null, token = "") {
    const headers = { "Content-Type": "application/json" };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  async function loadHealth() {
    const r = await api("/api/v1/health");
    if (!r.ok) return;
    document.getElementById("svc-pill").textContent = `Service: ${r.data.status}`;
    document.getElementById("db-badge").textContent = `DB: ${r.data.db_engine} (${r.data.storage_persistence})`;
    document.getElementById("email-badge").textContent = `Email: ${r.data.email_mode}`;
    document.getElementById("email-status-detail").textContent =
      `Adapter: ${r.data.email_mode} | Schema v${r.data.schema_version} | Production Ready: ${r.data.production_ready}`;
  }

  async function loadUserDashboard() {
    const tok = sessionStorage.getItem(U_TOK) || "";
    if (!tok) return;
    const r = await api("/api/v1/user/dashboard", "GET", null, tok);
    if (!r.ok) {
      sessionStorage.removeItem(U_TOK);
      return;
    }
    const { profile, usage, recent_events } = r.data;
    document.getElementById("u-protection").textContent = "Protected (Unlimited Core AV)";
    document.getElementById("u-tier").textContent = profile.tier;
    document.getElementById("u-quota").textContent = usage.unlimited ? "Unlimited" : `${usage.used_today}/${usage.daily_limit} used today (UTC)`;
    document.getElementById("u-email").textContent = profile.email;
    document.getElementById("u-logout-btn").classList.remove("hidden");
    const tbody = document.getElementById("u-events-body");
    tbody.innerHTML = recent_events.length
      ? recent_events.map((e) => `<tr><td>${e.event_type}</td><td>${e.severity}</td><td>${e.details}</td></tr>`).join("")
      : `<tr><td colspan="3" class="muted">No events recorded yet.</td></tr>`;
  }

  async function loadAdminData() {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const ov = await api("/api/v1/admin/overview", "GET", null, tok);
    if (!ov.ok) return;
    document.getElementById("admin-auth-box").classList.add("hidden");
    document.getElementById("admin-data-box").classList.remove("hidden");
    document.getElementById("a-users").textContent = ov.data.total_users;
    document.getElementById("a-verified").textContent = ov.data.verified_users;
    document.getElementById("a-otp").textContent = `${ov.data.email_otp_accepted} / ${ov.data.email_otp_rejected}`;
    document.getElementById("a-errors").textContent = ov.data.error_events;

    const bars = [
      ["Users", ov.data.total_users],
      ["Verified", ov.data.verified_users],
      ["OTP OK", ov.data.email_otp_accepted],
      ["Errors", ov.data.error_events],
    ];
    const maxVal = Math.max(1, ...bars.map((b) => b[1]));
    document.getElementById("admin-chart").innerHTML = bars
      .map(([lbl, val], idx) => {
        const h = Math.round((val / maxVal) * 70);
        const x = 40 + idx * 140;
        return `<rect x="${x}" y="${90 - h}" width="48" height="${h}" fill="#d4af37" rx="4"/><text x="${x}" y="110" fill="#9ca3af" font-size="11">${lbl} (${val})</text>`;
      })
      .join("");

    const usersRes = await api("/api/v1/admin/users", "GET", null, tok);
    if (usersRes.ok) {
      document.getElementById("a-users-body").innerHTML = (usersRes.data.users || [])
        .map((u) => `<tr><td>${u.email}</td><td>${u.email_verified ? "Yes" : "No"}</td><td>${u.account_status}</td><td>${u.tier}</td></tr>`)
        .join("");
    }
    const smsRes = await api("/api/v1/admin/sms-providers", "GET", null, tok);
    if (smsRes.ok) {
      document.getElementById("sms-providers-list").innerHTML = (smsRes.data.providers || [])
        .map((p) => `<p><strong>${p.name}</strong>: ${p.india_otp_rate} | DLT: ${p.dlt_required ? "Required" : "Optional"} | Configured: ${p.configured}</p>`)
        .join("");
    }
    await loadLogs();
  }

  async function loadLogs() {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const qs = new URLSearchParams();
    const sev = document.getElementById("f-severity").value;
    const evt = document.getElementById("f-event").value.trim();
    const usr = document.getElementById("f-user").value.trim();
    if (sev) qs.set("severity", sev);
    if (evt) qs.set("event_type", evt);
    if (usr) qs.set("user", usr);
    const res = await api(`/api/v1/admin/logs?${qs.toString()}`, "GET", null, tok);
    if (res.ok) {
      document.getElementById("logs-body").innerHTML = (res.data.logs || [])
        .map((l) => `<tr><td>${new Date(l.created_at * 1000).toISOString()}</td><td>${l.event_type}</td><td>${l.severity}</td><td>${l.user_email}</td><td>${l.details}</td></tr>`)
        .join("") || `<tr><td colspan="5" class="muted">No matching logs.</td></tr>`;
    }
  }

  document.getElementById("u-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await api("/api/v1/auth/login", "POST", {
      email: document.getElementById("u-login-email").value.trim(),
      password: document.getElementById("u-login-pass").value,
    });
    if (r.ok && r.data.session_token) {
      sessionStorage.setItem(U_TOK, r.data.session_token);
      document.getElementById("u-login-msg").textContent = "Signed in.";
      await loadUserDashboard();
    } else {
      document.getElementById("u-login-msg").textContent = r.data.error || "Sign in failed.";
    }
  });

  document.getElementById("u-logout-btn").addEventListener("click", async () => {
    await api("/api/v1/auth/logout", "POST", {}, sessionStorage.getItem(U_TOK) || "");
    sessionStorage.removeItem(U_TOK);
    location.reload();
  });

  document.getElementById("a-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const totp = document.getElementById("a-totp").value.trim();
    const msgEl = document.getElementById("a-auth-msg");
    if (!challengeToken || !totp) {
      const r = await api("/api/v1/admin/login", "POST", {
        username: document.getElementById("a-user").value.trim(),
        password: document.getElementById("a-pass").value,
      });
      if (r.ok && r.data.challenge_token) {
        challengeToken = r.data.challenge_token;
        msgEl.textContent = "Enter your 6-digit TOTP code and click Authenticate Admin again.";
      } else {
        msgEl.textContent = r.data.error || "Admin login failed.";
      }
      return;
    }
    const r2 = await api("/api/v1/admin/2fa/verify", "POST", { challenge_token: challengeToken, totp_code: totp });
    if (r2.ok && r2.data.session_token) {
      sessionStorage.setItem(A_TOK, r2.data.session_token);
      await loadAdminData();
    } else {
      msgEl.textContent = r2.data.error || "2FA verification failed.";
    }
  });

  document.getElementById("f-apply").addEventListener("click", loadLogs);

  loadHealth();
  loadUserDashboard();
  loadAdminData();
})();
