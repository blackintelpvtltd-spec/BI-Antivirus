(() => {
  const TOKEN_KEY = "bi_web_session_token";
  let mode = "login";

  const healthEl = document.getElementById("backend-health-text");
  const form = document.getElementById("auth-form");
  const nameField = document.getElementById("name-field");
  const passField = document.getElementById("password-field");
  const otpField = document.getElementById("otp-field");
  const submitBtn = document.getElementById("auth-submit");
  const feedbackEl = document.getElementById("auth-feedback");
  const dashGuest = document.getElementById("dash-guest");
  const dashUser = document.getElementById("dash-user");

  function setFeedback(msg, isErr = false) {
    feedbackEl.textContent = msg || "";
    feedbackEl.classList.toggle("err", isErr);
  }

  function setMode(next) {
    mode = next;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
    nameField.classList.toggle("hidden", mode !== "register");
    passField.classList.toggle("hidden", mode === "otp");
    otpField.classList.toggle("hidden", mode !== "otp");
    submitBtn.textContent = mode === "register" ? "Create Free Account & Send OTP" : mode === "otp" ? "Verify 6-Digit OTP" : "Sign In";
    setFeedback("");
  }

  document.querySelectorAll(".tab").forEach((btn) => btn.addEventListener("click", () => setMode(btn.dataset.mode)));

  async function api(path, method = "GET", body = null) {
    const headers = { "Content-Type": "application/json" };
    const tok = sessionStorage.getItem(TOKEN_KEY);
    if (tok) headers["Authorization"] = `Bearer ${tok}`;
    const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  async function refreshDashboard() {
    const tok = sessionStorage.getItem(TOKEN_KEY);
    if (!tok) {
      dashGuest.classList.remove("hidden");
      dashUser.classList.add("hidden");
      return;
    }
    const sess = await api("/api/v1/auth/session");
    if (!sess.ok || !sess.data.valid) {
      sessionStorage.removeItem(TOKEN_KEY);
      dashGuest.classList.remove("hidden");
      dashUser.classList.add("hidden");
      return;
    }
    const prof = sess.data.profile || {};
    const usage = await api("/api/v1/usage/status");
    document.getElementById("dash-email").textContent = prof.email || "";
    document.getElementById("dash-plan").textContent = prof.tier === "PREMIUM" ? "BI Antivirus Premium" : "BI Antivirus Free Plan";
    document.getElementById("dash-usage").textContent = usage.ok
      ? (usage.data.unlimited ? "Unlimited (Premium)" : `${usage.data.used_today} / ${usage.data.daily_limit} used today (UTC)`)
      : "Unavailable";
    dashGuest.classList.add("hidden");
    dashUser.classList.remove("hidden");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("email-input").value.trim();
    const password = document.getElementById("password-input").value;
    const display_name = document.getElementById("display-name").value.trim();
    const otp_code = document.getElementById("otp-input").value.trim();

    if (mode === "register") {
      const r = await api("/api/v1/auth/register", "POST", { email, password, display_name });
      if (r.ok && r.data.otp_dispatched) {
        setFeedback(r.data.message || "OTP sent. Check your email.");
        setMode("otp");
      } else {
        setFeedback(r.data.error || r.data.message || "Registration failed.", true);
      }
    } else if (mode === "otp") {
      const r = await api("/api/v1/auth/otp/verify", "POST", { email, otp_code, purpose: "verify_email" });
      if (r.ok && r.data.verified) {
        if (r.data.session_token) sessionStorage.setItem(TOKEN_KEY, r.data.session_token);
        setFeedback("Email verified and signed in.");
        await refreshDashboard();
      } else {
        setFeedback(r.data.error || "OTP verification failed.", true);
      }
    } else {
      const r = await api("/api/v1/auth/login", "POST", { email, password });
      if (r.ok && r.data.session_token) {
        sessionStorage.setItem(TOKEN_KEY, r.data.session_token);
        setFeedback("Signed in.");
        await refreshDashboard();
      } else {
        setFeedback(r.data.error || "Sign in failed.", true);
      }
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await api("/api/v1/auth/logout", "POST", {});
    sessionStorage.removeItem(TOKEN_KEY);
    await refreshDashboard();
  });

  (async () => {
    try {
      const h = await api("/api/v1/health");
      if (h.ok) {
        healthEl.textContent = `Status: ${h.data.status} | Email: ${h.data.email_mode} | DB: ${h.data.db_engine} (${h.data.storage_persistence})`;
      } else {
        healthEl.textContent = "Backend health check unavailable.";
      }
    } catch {
      healthEl.textContent = "Backend health check unavailable.";
    }
    await refreshDashboard();
  })();
})();
