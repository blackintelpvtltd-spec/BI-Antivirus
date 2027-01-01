(() => {
  const U_TOK = "bi_web_session_token";
  const A_TOK = "bi_admin_session_token";
  let challengeToken = "";
  let cachedUserEvents = [];
  let cachedAdminUsers = [];
  let cachedAdminPayments = [];
  let supportPage = 1;
  let activeTicketCode = "";

  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const openBtn = document.getElementById("sidebar-open");
  const closeBtn = document.getElementById("sidebar-close");

  function setDrawer(open) {
    if (!sidebar || !backdrop) return;
    sidebar.classList.toggle("open", open);
    backdrop.classList.toggle("hidden", !open);
  }
  if (openBtn) openBtn.addEventListener("click", () => setDrawer(true));
  if (closeBtn) closeBtn.addEventListener("click", () => setDrawer(false));
  if (backdrop) backdrop.addEventListener("click", () => setDrawer(false));

  function showToast(msg, isErr = false) {
    const root = document.getElementById("toast-root");
    if (!root) return;
    const t = document.createElement("div");
    t.className = `toast${isErr ? " err" : ""}`;
    t.textContent = msg;
    root.appendChild(t);
    setTimeout(() => t.remove(), 4000);
  }

  function esc(val) {
    return String(val ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.dataset.view).classList.add("active");
      setDrawer(false);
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
    if (!r.ok) {
      document.getElementById("svc-pill").innerHTML = `<span class="dot" style="background:#ef4444"></span>Service: offline`;
      return;
    }
    const d = r.data;
    document.getElementById("svc-pill").innerHTML = `<span class="dot"></span>Service: ${esc(d.status)}`;
    document.getElementById("db-badge").textContent = `DB: ${d.db_engine} (${d.storage_persistence})`;
    document.getElementById("email-badge").textContent = `Email: ${d.email_mode}`;
    document.getElementById("email-mode-pill").textContent = d.email_mode || "Unknown";
    document.getElementById("email-status-detail").textContent =
      `Adapter: ${d.email_mode} | Schema v${d.schema_version} | DB Engine: ${d.db_engine} (${d.storage_persistence})`;
    const warn = document.getElementById("storage-warning");
    if (warn) warn.classList.toggle("hidden", d.storage_persistence === "persistent_postgres");
  }

  function renderUserEvents(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const rows = cachedUserEvents.filter(
      (e) => !q || String(e.event_type).toLowerCase().includes(q) || String(e.details).toLowerCase().includes(q)
    );
    const tbody = document.getElementById("u-events-body");
    tbody.innerHTML = rows.length
      ? rows
          .map(
            (e) =>
              `<tr><td class="mono">${esc(e.event_type)}</td><td><span class="badge sev-${esc(e.severity)}">${esc(e.severity)}</span></td><td>${esc(e.details)}</td></tr>`
          )
          .join("")
      : `<tr><td colspan="3" class="muted">${cachedUserEvents.length ? "No matching events." : "No events recorded yet."}</td></tr>`;
  }

  async function loadUserDashboard() {
    const tok = sessionStorage.getItem(U_TOK) || "";
    if (!tok) return;
    const skel = document.getElementById("u-events-skel");
    if (skel) skel.classList.remove("hidden");
    const r = await api("/api/v1/user/dashboard", "GET", null, tok);
    if (skel) skel.classList.add("hidden");
    if (!r.ok) {
      sessionStorage.removeItem(U_TOK);
      return;
    }
    const { profile, usage, recent_events } = r.data;
    document.getElementById("u-protection").textContent = "Protected (Unlimited Core AV)";
    document.getElementById("u-tier").textContent = profile.tier;
    document.getElementById("u-quota").textContent = usage.unlimited ? "Unlimited" : `${usage.used_today}/${usage.daily_limit} used today (UTC)`;
    const pct = usage.unlimited ? 100 : Math.min(100, Math.round((usage.used_today / Math.max(1, usage.daily_limit)) * 100));
    document.getElementById("u-quota-bar").style.width = `${pct}%`;
    document.getElementById("u-email").textContent = profile.email;
    document.getElementById("u-logout-btn").classList.remove("hidden");
    cachedUserEvents = recent_events || [];
    renderUserEvents(document.getElementById("u-event-search").value);
  }

  function renderAdminUsers(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const rows = cachedAdminUsers.filter((u) => !q || String(u.email).toLowerCase().includes(q));
    document.getElementById("a-users-body").innerHTML = rows.length
      ? rows
          .map(
            (u) =>
              `<tr><td class="mono">${esc(u.email)}</td><td>${u.email_verified ? "Yes" : "No"}</td><td>${esc(u.account_status)}</td><td><span class="badge badge-gold">${esc(u.tier)}</span></td></tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">No matching accounts.</td></tr>`;
  }

  async function loadAdminData() {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const ov = await api("/api/v1/admin/overview", "GET", null, tok);
    if (!ov.ok) {
      sessionStorage.removeItem(A_TOK);
      return;
    }
    document.getElementById("admin-auth-box").classList.add("hidden");
    document.getElementById("admin-data-box").classList.remove("hidden");
    document.getElementById("a-users").textContent = ov.data.total_users;
    document.getElementById("a-verified").textContent = ov.data.verified_users;
    document.getElementById("a-otp").textContent = `${ov.data.email_otp_accepted} / ${ov.data.email_otp_rejected}`;
    document.getElementById("a-errors").textContent = ov.data.error_events;

    const bars = [
      ["Total Users", ov.data.total_users, "#d4af37"],
      ["Verified", ov.data.verified_users, "#10b981"],
      ["OTP Accepted", ov.data.email_otp_accepted, "#f3cf65"],
      ["OTP Rejected", ov.data.email_otp_rejected, "#f59e0b"],
      ["Errors", ov.data.error_events, "#ef4444"],
    ];
    const maxVal = Math.max(1, ...bars.map((b) => b[1]));
    const grid = [30, 60, 90, 115].map((y) => `<line x1="24" y1="${y}" x2="616" y2="${y}" stroke="#1d202d" stroke-width="1"/>`).join("");
    const svgBars = bars
      .map(([lbl, val, color], idx) => {
        const h = Math.max(2, Math.round((val / maxVal) * 84));
        const x = 44 + idx * 116;
        return `<rect x="${x}" y="${115 - h}" width="46" height="${h}" fill="${color}" rx="5"><title>${esc(lbl)}: ${val}</title></rect><text x="${x + 23}" y="${108 - h}" text-anchor="middle" fill="#f3f4f6" font-size="11" font-weight="600">${val}</text><text x="${x + 23}" y="135" text-anchor="middle" fill="#9ca3af" font-size="11">${esc(lbl)}</text>`;
      })
      .join("");
    document.getElementById("admin-chart").innerHTML = grid + svgBars;

    const [usersRes, smsRes, emailRes] = await Promise.all([
      api("/api/v1/admin/users", "GET", null, tok),
      api("/api/v1/admin/sms-providers", "GET", null, tok),
      api("/api/v1/admin/email-logs", "GET", null, tok),
    ]);
    if (usersRes.ok) {
      cachedAdminUsers = usersRes.data.users || [];
      renderAdminUsers(document.getElementById("a-user-search").value);
    }
    if (smsRes.ok) {
      document.getElementById("sms-providers-list").innerHTML = (smsRes.data.providers || [])
        .map(
          (p) =>
            `<div style="padding:8px 0;border-bottom:1px solid #232634"><strong>${esc(p.name)}</strong> — ${esc(p.india_otp_rate)}<br><span class="muted">DLT: ${p.dlt_required ? "Mandatory" : "Optional"} | Live: ${p.configured ? "Configured" : "Disabled"}</span></div>`
        )
        .join("");
    }
    if (emailRes.ok) {
      const elogs = emailRes.data.email_logs || [];
      document.getElementById("a-email-logs-body").innerHTML = elogs.length
        ? elogs
            .slice(0, 15)
            .map(
              (m) =>
                `<tr><td class="mono">${esc(m.recipient)}</td><td>${esc(m.purpose)}</td><td><span class="badge ${m.status === "SENT" ? "sev-INFO" : "sev-WARN"}">${esc(m.status)}</span></td></tr>`
            )
            .join("")
        : `<tr><td colspan="3" class="muted">No email delivery logs recorded.</td></tr>`;
    }
    await loadLogs();
    await loadAdminPayments();
    await loadAdminSupport();
  }

  function renderAdminPayments() {
    const q = (document.getElementById("p-search")?.value || "").trim().toLowerCase();
    const st = (document.getElementById("p-status")?.value || "").trim().toUpperCase();
    const rows = cachedAdminPayments.filter((p) => {
      if (st && String(p.status).toUpperCase() !== st) return false;
      if (q && !(String(p.email).toLowerCase().includes(q) || String(p.payment_id).toLowerCase().includes(q) || String(p.order_id).toLowerCase().includes(q))) return false;
      return true;
    });
    const tbody = document.getElementById("p-tx-body");
    if (!tbody) return;
    tbody.innerHTML = rows.length
      ? rows.map((p) => {
          const verAt = p.verified_at ? new Date(p.verified_at * 1000).toISOString().slice(0, 16).replace("T", " ") : "—";
          const wh = p.webhook_status || "PENDING";
          const actBtn = p.status === "PENDING" || p.status === "PAID"
            ? `<button type="button" class="btn-outline btn-sm" data-reconcile="${esc(p.order_id)}" data-payid="${esc(p.payment_id || "")}">Reconcile</button>`
            : "—";
          return `<tr><td class="mono">${esc(p.email)}</td><td>${esc(p.plan_id)}</td><td>${esc(p.method)}</td><td>${esc(p.currency)} ${(Number(p.amount_paise || 0) / 100).toFixed(2)}</td><td class="mono">${esc(p.payment_id || p.receipt_id || p.order_id)}<br><span class="muted small">${esc(p.payment_link_id || "")}</span></td><td><span class="badge">${esc(p.status)}</span><br><span class="muted small">WH: ${esc(wh)} (${esc(verAt)})</span></td><td>${actBtn}</td></tr>`;
        }).join("")
      : `<tr><td colspan="7" class="muted">No matching payment transactions.</td></tr>`;
    tbody.querySelectorAll("button[data-reconcile]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tok = sessionStorage.getItem(A_TOK) || "";
        const oid = btn.dataset.reconcile;
        const pid = btn.dataset.payid || "";
        const r = await api("/api/v1/admin/payments/reconcile", "POST", { order_id: oid, payment_id: pid }, tok);
        if (r.ok) {
          showToast("Payment reconciled and subscription updated.");
          await loadAdminPayments();
        } else {
          showToast(r.data.error || "Reconciliation requires verified payment.", true);
        }
      });
    });
  }

  async function loadAdminPayments() {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const res = await api("/api/v1/admin/payments/analytics", "GET", null, tok);
    if (!res.ok) return;
    const a = res.data;
    document.getElementById("p-revenue").textContent = `₹${Number(a.total_verified_revenue_inr || 0).toFixed(2)}`;
    document.getElementById("p-paid-pend").textContent = `${a.total_successful_payments || 0} / ${a.pending_payments || 0}`;
    document.getElementById("p-fail-ref").textContent = `${a.failed_payments || 0} / ${a.refunded_payments || 0}`;
    document.getElementById("p-subs").textContent = `${a.active_premium_subscriptions || 0} / ${a.expired_subscriptions || 0}`;
    cachedAdminPayments = a.transactions || [];
    renderAdminPayments();
    const subsBody = document.getElementById("p-subs-body");
    if (subsBody) {
      const subs = a.subscriptions || [];
      subsBody.innerHTML = subs.length
        ? subs.map((s) => `<tr><td class="mono">${esc(s.email)}</td><td>${esc(s.plan_id)}</td><td>${esc(s.tier)}</td><td>${esc(s.status)}</td><td class="mono">${s.activated_at ? esc(new Date(s.activated_at * 1000).toISOString().slice(0, 10)) : "—"}</td><td class="mono">${s.expires_at ? esc(new Date(s.expires_at * 1000).toISOString().slice(0, 10)) : "—"}</td></tr>`).join("")
        : `<tr><td colspan="6" class="muted">No subscriptions recorded.</td></tr>`;
    }
  }

  async function loadAdminSupport() {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const qs = new URLSearchParams();
    qs.set("page", String(supportPage));
    qs.set("page_size", "20");
    const q = (document.getElementById("s-search")?.value || "").trim();
    const st = document.getElementById("s-status")?.value || "";
    const cat = document.getElementById("s-category")?.value || "";
    const sort = document.getElementById("s-sort")?.value || "newest";
    if (q) qs.set("q", q);
    if (st) qs.set("status", st);
    if (cat) qs.set("category", cat);
    qs.set("sort", sort);
    const res = await api(`/api/v1/admin/support/tickets?${qs.toString()}`, "GET", null, tok);
    if (!res.ok) return;
    const sum = res.data.summary || {};
    document.getElementById("s-tot-unans").textContent = `${sum.total || 0} / ${sum.unanswered || 0}`;
    document.getElementById("s-open").textContent = sum.open || 0;
    document.getElementById("s-prog").textContent = sum.in_progress || 0;
    document.getElementById("s-res-cls").textContent = `${sum.resolved || 0} / ${sum.closed || 0}`;
    document.getElementById("s-page-label").textContent = `Page ${res.data.page || 1} (${res.data.total_filtered || 0} total)`;
    const body = document.getElementById("s-tickets-body");
    const tks = res.data.tickets || [];
    body.innerHTML = tks.length
      ? tks.map((t) => `<tr><td class="mono">${esc(t.ticket_code)}</td><td class="mono">${esc(t.email)}</td><td>${esc(t.category)}</td><td>${esc(t.subject)}</td><td><span class="badge">${esc(t.status)}</span></td><td><button type="button" class="btn-outline btn-sm" data-ticket="${esc(t.ticket_code)}">Open</button></td></tr>`).join("")
      : `<tr><td colspan="6" class="muted">No support tickets match the filters.</td></tr>`;
    body.querySelectorAll("button[data-ticket]").forEach((btn) => {
      btn.addEventListener("click", () => openAdminTicketDetail(btn.dataset.ticket));
    });
  }

  async function openAdminTicketDetail(ticketCode) {
    const tok = sessionStorage.getItem(A_TOK) || "";
    if (!tok) return;
    const res = await api(`/api/v1/admin/support/ticket?ticket_code=${encodeURIComponent(ticketCode)}`, "GET", null, tok);
    if (!res.ok) {
      showToast(res.data.error || "Unable to load ticket.", true);
      return;
    }
    const t = res.data;
    activeTicketCode = t.ticket_code;
    document.getElementById("s-detail-card").classList.remove("hidden");
    document.getElementById("sd-title").textContent = `${t.ticket_code} — ${t.subject}`;
    document.getElementById("sd-status-badge").textContent = t.status;
    document.getElementById("sd-meta").textContent = `Customer: ${t.email} | Plan: ${t.customer?.tier || "FREE"} | Category: ${t.category}${t.payment_ref ? " | Ref: " + t.payment_ref : ""}`;
    document.getElementById("sd-desc").textContent = t.description;
    document.getElementById("sd-reply-status").value = t.status === "OPEN" ? "IN_PROGRESS" : t.status;
    document.getElementById("sd-replies").innerHTML = (t.replies || [])
      .map((r) => `<div style="padding:8px;border-left:2px solid #d4af37;margin-bottom:6px"><strong>${esc(r.sender_role)}</strong>: ${esc(r.message)}</div>`)
      .join("") || `<p class="muted small">No replies yet.</p>`;
    document.getElementById("sd-notes").innerHTML = (t.internal_notes || [])
      .map((n) => `<div style="padding:8px;border-left:2px solid #6b7280;margin-bottom:6px"><strong>Internal Note (${esc(n.admin_username)})</strong>: ${esc(n.note)}</div>`)
      .join("");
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
      const logs = res.data.logs || [];
      document.getElementById("logs-count-badge").textContent = `${logs.length} rows`;
      document.getElementById("logs-body").innerHTML = logs.length
        ? logs
            .map(
              (l) =>
                `<tr><td class="mono">${esc(new Date(l.created_at * 1000).toISOString())}</td><td class="mono">${esc(l.event_type)}</td><td><span class="badge sev-${esc(l.severity)}">${esc(l.severity)}</span></td><td class="mono">${esc(l.user_email)}</td><td>${esc(l.details)}</td></tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="muted">No matching logs.</td></tr>`;
    }
  }

  document.getElementById("u-event-search").addEventListener("input", (e) => renderUserEvents(e.target.value));
  document.getElementById("a-user-search").addEventListener("input", (e) => renderAdminUsers(e.target.value));
  document.getElementById("refresh-health-btn").addEventListener("click", async () => {
    await loadHealth();
    showToast("Telemetry refreshed.");
  });

  document.getElementById("u-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("u-login-btn");
    btn.disabled = true;
    try {
      const r = await api("/api/v1/auth/login", "POST", {
        email: document.getElementById("u-login-email").value.trim(),
        password: document.getElementById("u-login-pass").value,
      });
      if (r.ok && r.data.session_token) {
        sessionStorage.setItem(U_TOK, r.data.session_token);
        document.getElementById("u-login-msg").textContent = "Signed in.";
        showToast("User dashboard synced.");
        await loadUserDashboard();
      } else {
        document.getElementById("u-login-msg").textContent = r.data.error || "Sign in failed.";
        showToast(r.data.error || "Sign in failed.", true);
      }
    } finally {
      btn.disabled = false;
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
    const btn = document.getElementById("a-login-btn");
    btn.disabled = true;
    try {
      if (!challengeToken || !totp) {
        const r = await api("/api/v1/admin/login", "POST", {
          username: document.getElementById("a-user").value.trim(),
          password: document.getElementById("a-pass").value,
        });
        if (r.ok && r.data.challenge_token) {
          challengeToken = r.data.challenge_token;
          msgEl.textContent = "Step 2: Enter your 6-digit TOTP code and click Authenticate Admin.";
          showToast("Password verified. Enter 6-digit TOTP.");
        } else {
          msgEl.textContent = r.data.error || "Admin login failed.";
          showToast(r.data.error || "Admin login failed.", true);
        }
        return;
      }
      const r2 = await api("/api/v1/admin/2fa/verify", "POST", { challenge_token: challengeToken, totp_code: totp });
      if (r2.ok && r2.data.session_token) {
        sessionStorage.setItem(A_TOK, r2.data.session_token);
        showToast("Admin 2FA authenticated.");
        await loadAdminData();
      } else {
        msgEl.textContent = r2.data.error || "2FA verification failed.";
        showToast(r2.data.error || "2FA verification failed.", true);
      }
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("a-logout-btn").addEventListener("click", async () => {
    await api("/api/v1/admin/logout", "POST", {}, sessionStorage.getItem(A_TOK) || "");
    sessionStorage.removeItem(A_TOK);
    location.reload();
  });

  document.getElementById("f-apply").addEventListener("click", loadLogs);
  document.getElementById("p-search")?.addEventListener("input", renderAdminPayments);
  document.getElementById("p-status")?.addEventListener("change", renderAdminPayments);
  document.getElementById("s-apply")?.addEventListener("click", () => { supportPage = 1; loadAdminSupport(); });
  document.getElementById("s-prev")?.addEventListener("click", () => { if (supportPage > 1) { supportPage -= 1; loadAdminSupport(); } });
  document.getElementById("s-next")?.addEventListener("click", () => { supportPage += 1; loadAdminSupport(); });
  document.getElementById("sd-reply-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeTicketCode) return;
    const tok = sessionStorage.getItem(A_TOK) || "";
    const msg = document.getElementById("sd-reply-msg").value.trim();
    const st = document.getElementById("sd-reply-status").value;
    const idem = `web-${activeTicketCode}-${Date.now()}`;
    const r = await api("/api/v1/admin/support/reply", "POST", { ticket_code: activeTicketCode, message: msg, status: st, idempotency_key: idem }, tok);
    if (r.ok) {
      document.getElementById("sd-reply-msg").value = "";
      showToast("Reply sent and status updated.");
      await openAdminTicketDetail(activeTicketCode);
      await loadAdminSupport();
    } else {
      showToast(r.data.error || "Reply failed.", true);
    }
  });
  document.getElementById("sd-note-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeTicketCode) return;
    const tok = sessionStorage.getItem(A_TOK) || "";
    const note = document.getElementById("sd-note-msg").value.trim();
    const r = await api("/api/v1/admin/support/note", "POST", { ticket_code: activeTicketCode, note }, tok);
    if (r.ok) {
      document.getElementById("sd-note-msg").value = "";
      showToast("Internal admin note saved.");
      await openAdminTicketDetail(activeTicketCode);
    } else {
      showToast(r.data.error || "Note save failed.", true);
    }
  });
  document.getElementById("f-reset").addEventListener("click", () => {
    document.getElementById("f-severity").value = "";
    document.getElementById("f-event").value = "";
    document.getElementById("f-user").value = "";
    loadLogs();
  });

  loadHealth();
  loadUserDashboard();
  loadAdminData();
})();
