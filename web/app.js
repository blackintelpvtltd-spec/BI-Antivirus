(() => {
  const TOKEN_KEY = "bi_web_session_token";
  let mode = "login";
  let cooldownTimer = null;

  const healthEl = document.getElementById("backend-health-text");
  const healthSkel = document.getElementById("health-skeleton");
  const healthPill = document.getElementById("health-pill");
  const form = document.getElementById("auth-form");
  const nameField = document.getElementById("name-field");
  const passField = document.getElementById("password-field");
  const passLabel = document.getElementById("password-label");
  const passInput = document.getElementById("password-input");
  const otpField = document.getElementById("otp-field");
  const submitBtn = document.getElementById("auth-submit");
  const resendBtn = document.getElementById("resend-otp-btn");
  const feedbackEl = document.getElementById("auth-feedback");
  const dashGuest = document.getElementById("dash-guest");
  const dashUser = document.getElementById("dash-user");
  const dashBadge = document.getElementById("dash-badge");
  const navToggle = document.getElementById("mobile-nav-toggle");
  const primaryNav = document.getElementById("primary-nav");

  function showToast(message, isErr = false) {
    const root = document.getElementById("toast-root");
    if (!root) return;
    const t = document.createElement("div");
    t.className = `toast${isErr ? " err" : ""}`;
    t.textContent = message;
    root.appendChild(t);
    setTimeout(() => t.remove(), 4200);
  }

  if (navToggle && primaryNav) {
    navToggle.addEventListener("click", () => {
      const open = primaryNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(open));
    });
    primaryNav.querySelectorAll("a").forEach((a) =>
      a.addEventListener("click", () => {
        primaryNav.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      })
    );
  }

  function setFeedback(msg, isErr = false) {
    feedbackEl.textContent = msg || "";
    feedbackEl.classList.toggle("err", isErr);
  }

  function setMode(next) {
    mode = next;
    document.querySelectorAll(".tab").forEach((b) => {
      const active = b.dataset.mode === mode;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    nameField.classList.toggle("hidden", mode !== "register");
    passField.classList.toggle("hidden", mode === "otp");
    passInput.required = mode !== "otp" && mode !== "reset";
    passLabel.textContent = mode === "reset" ? "New Password (optional until OTP step)" : "Password (min 8 chars)";
    otpField.classList.toggle("hidden", mode !== "otp" && mode !== "reset");
    resendBtn.classList.toggle("hidden", mode !== "otp");
    submitBtn.textContent =
      mode === "register"
        ? "Create Free Account & Send OTP"
        : mode === "otp"
        ? "Verify 6-Digit OTP"
        : mode === "reset"
        ? "Request / Confirm Reset"
        : "Sign In";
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

  function startResendCooldown(seconds = 60) {
    clearInterval(cooldownTimer);
    let left = seconds;
    resendBtn.disabled = true;
    resendBtn.textContent = `Resend (${left}s)`;
    cooldownTimer = setInterval(() => {
      left -= 1;
      if (left <= 0) {
        clearInterval(cooldownTimer);
        resendBtn.disabled = false;
        resendBtn.textContent = "Resend OTP";
      } else {
        resendBtn.textContent = `Resend (${left}s)`;
      }
    }, 1000);
  }

  resendBtn.addEventListener("click", async () => {
    const email = document.getElementById("email-input").value.trim();
    if (!email) {
      setFeedback("Enter your email address first.", true);
      return;
    }
    resendBtn.disabled = true;
    const r = await api("/api/v1/auth/otp/send", "POST", { email, purpose: "verify_email" });
    if (r.ok && r.data.otp_dispatched) {
      setFeedback("Verification OTP resent. Check your inbox.");
      showToast("OTP email dispatched.");
      startResendCooldown(60);
    } else {
      resendBtn.disabled = false;
      setFeedback(r.data.error || r.data.message || "Could not resend OTP.", true);
    }
  });

  async function refreshDashboard() {
    const tok = sessionStorage.getItem(TOKEN_KEY);
    if (!tok) {
      dashGuest.classList.remove("hidden");
      dashUser.classList.add("hidden");
      dashBadge.textContent = "Guest Mode";
      dashBadge.className = "badge badge-muted";
      return;
    }
    const sess = await api("/api/v1/auth/session");
    if (!sess.ok || !sess.data.valid) {
      sessionStorage.removeItem(TOKEN_KEY);
      dashGuest.classList.remove("hidden");
      dashUser.classList.add("hidden");
      dashBadge.textContent = "Guest Mode";
      dashBadge.className = "badge badge-muted";
      return;
    }
    const prof = sess.data.profile || {};
    const usage = await api("/api/v1/usage/status");
    document.getElementById("dash-email").textContent = prof.email || "";
    document.getElementById("dash-plan").textContent = prof.tier === "PREMIUM" ? "BI Antivirus Premium" : "BI Antivirus Free Plan";
    const pct = usage.ok
      ? usage.data.unlimited
        ? 100
        : Math.min(100, Math.round((usage.data.used_today / Math.max(1, usage.data.daily_limit)) * 100))
      : 0;
    document.getElementById("dash-progress").style.width = `${pct}%`;
    document.getElementById("dash-usage").textContent = usage.ok
      ? usage.data.unlimited
        ? "Unlimited (Premium)"
        : `${usage.data.used_today} / ${usage.data.daily_limit} used today (UTC)`
      : "Unavailable";
    dashBadge.textContent = "Authenticated";
    dashBadge.className = "badge badge-safe";
    dashGuest.classList.add("hidden");
    dashUser.classList.remove("hidden");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("email-input").value.trim();
    const password = passInput.value;
    const display_name = document.getElementById("display-name").value.trim();
    const otp_code = document.getElementById("otp-input").value.trim();
    submitBtn.disabled = true;

    try {
      if (mode === "register") {
        const r = await api("/api/v1/auth/register", "POST", { email, password, display_name });
        if (r.ok && r.data.otp_dispatched) {
          setFeedback(r.data.message || "OTP sent. Check your email.");
          showToast("Account created. Enter your 6-digit OTP.");
          setMode("otp");
          startResendCooldown(60);
        } else {
          setFeedback(r.data.error || r.data.message || "Registration failed.", true);
        }
      } else if (mode === "otp") {
        const r = await api("/api/v1/auth/otp/verify", "POST", { email, otp_code, purpose: "verify_email" });
        if (r.ok && r.data.verified) {
          if (r.data.session_token) sessionStorage.setItem(TOKEN_KEY, r.data.session_token);
          setFeedback("Email verified and signed in.");
          showToast("Email verified & signed in.");
          await refreshDashboard();
        } else {
          setFeedback(r.data.error || "OTP verification failed.", true);
        }
      } else if (mode === "reset") {
        if (otp_code && password) {
          const r = await api("/api/v1/auth/password-reset/confirm", "POST", { email, otp_code, new_password: password });
          if (r.ok && r.data.reset) {
            setFeedback("Password updated. You can now sign in.");
            showToast("Password reset successful.");
            setMode("login");
          } else {
            setFeedback(r.data.error || "Password reset failed.", true);
          }
        } else {
          const r = await api("/api/v1/auth/password-reset/request", "POST", { email });
          if (r.ok) {
            setFeedback(r.data.message || "Reset OTP sent if the account exists.");
            showToast("Password reset OTP requested.");
          } else {
            setFeedback(r.data.error || "Could not request password reset.", true);
          }
        }
      } else {
        const r = await api("/api/v1/auth/login", "POST", { email, password });
        if (r.ok && r.data.session_token) {
          sessionStorage.setItem(TOKEN_KEY, r.data.session_token);
          setFeedback("Signed in.");
          showToast("Signed in to BI Antivirus.");
          await refreshDashboard();
        } else {
          setFeedback(r.data.error || "Sign in failed.", true);
        }
      }
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await api("/api/v1/auth/logout", "POST", {});
    sessionStorage.removeItem(TOKEN_KEY);
    showToast("Signed out.");
    await refreshDashboard();
  });

  (async () => {
    try {
      const [h, plans] = await Promise.all([api("/api/v1/health"), api("/api/v1/subscriptions/plans")]);
      if (healthSkel) healthSkel.classList.add("hidden");
      healthEl.classList.remove("hidden");
      if (h.ok) {
        healthEl.textContent = `Status: ${h.data.status} | Email: ${h.data.email_mode} | DB: ${h.data.db_engine} (${h.data.storage_persistence})`;
        document.getElementById("tele-db").textContent = `${h.data.db_engine} (${h.data.storage_persistence})`;
        document.getElementById("tele-email").textContent = h.data.email_mode || "—";
        document.getElementById("tele-schema").textContent = `v${h.data.schema_version}`;
        healthPill.textContent = h.data.status === "ok" ? "Online" : "Degraded";
        healthPill.className = h.data.status === "ok" ? "badge badge-safe" : "badge badge-muted";
      } else {
        healthEl.textContent = "Backend health check unavailable.";
        healthPill.textContent = "Offline";
      }
      if (plans.ok && Array.isArray(plans.data.plans)) {
        const premEl = document.getElementById("premium-price-label");
        const prem = plans.data.plans.find((p) => p.tier === "PREMIUM");
        if (premEl && prem && prem.price_display) {
          premEl.textContent = prem.price_display;
        }
      }
    } catch {
      if (healthSkel) healthSkel.classList.add("hidden");
      healthEl.classList.remove("hidden");
      healthEl.textContent = "Backend health check unavailable.";
      healthPill.textContent = "Offline";
    }
    await refreshDashboard();
  })();
})();
