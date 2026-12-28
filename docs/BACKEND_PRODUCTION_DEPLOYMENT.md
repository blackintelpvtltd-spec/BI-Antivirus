# BI Antivirus — Backend Production Readiness & Deployment Guide

## 1. Architecture Overview
- **Server:** `bi_antivirus/backend/update_server.py` (`CentralUpdateHTTPSServer`, TLS 1.2+ with optional mTLS client certs, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, configurable `BI_CORS_ALLOWED_ORIGIN`).
- **Account, OTP & Subscription Service:** `bi_antivirus/backend/account_service.py` (`AccountDatabase` SQLite + `AccountService`).
- **Cryptography:**
  - Passwords hashed with `PBKDF2-HMAC-SHA256` (200,000 iterations + per-user 16-byte random salt).
  - 6-digit email OTPs stored as salted `HMAC-SHA256` digests only (`OTP_EXPIRY_SECONDS=300`, `OTP_RESEND_COOLDOWN_SECONDS=60`, `OTP_MAX_ATTEMPTS=5`).
  - Session tokens stored as `HMAC-SHA256` digests (`SESSION_TTL_SECONDS=604800`).
  - Never embeds email-provider or payment API keys in Android APKs or Windows binaries.

## 2. Required Environment Variables (Server Only)
| Variable | Purpose | Required for Production |
|---|---|---|
| `BI_BACKEND_MASTER_KEY` | Base64-encoded 32-byte AES-256-GCM key for at-rest admin/TOTP encryption | Yes (or DPAPI on Windows host) |
| `BI_RESEND_API_KEY` | Resend API key for live 6-digit OTP email delivery | Yes for live email (`MockEmailAdapter` used if unset) |
| `BI_EMAIL_FROM` | Verified sender address/domain in Resend (e.g., `BI Antivirus <security@yourdomain.com>`) | Yes for live email |
| `BI_PREMIUM_PLANS_JSON` | JSON array of owner-approved Premium plans & pricing | Optional (paid plans stay inactive if unset) |
| `BI_CORS_ALLOWED_ORIGIN` | Allowed CORS origin for web clients (omit to disable CORS) | Optional |
| `BI_ACCOUNT_API_URL` | Client-side HTTPS backend URL for Android/Windows sync | Yes for remote sync (Local QA mode if unset) |

Use `validate_production_env()` in `bi_antivirus/backend/account_service.py` to check readiness without logging secret values.

## 3. API Endpoints
- `GET /api/v1/health` — Returns service health, TLS status, `accounts_db`, and `email_mode`.
- `POST /api/v1/auth/register` — Register account, auto-activate `FREE` plan, issue 6-digit OTP.
- `POST /api/v1/auth/otp/send` — Send/resend 6-digit OTP (60s cooldown, hourly rate limit).
- `POST /api/v1/auth/otp/verify` — Verify 6-digit OTP (5-min expiry, max 5 attempts).
- `POST /api/v1/auth/login` — Authenticate verified account (5-attempt brute-force lockout).
- `POST /api/v1/auth/logout` — Revoke bearer session token.
- `POST /api/v1/auth/password-reset/request` & `/confirm` — OTP-verified password reset + old session revocation.
- `GET /api/v1/account/profile` — Fetch authenticated profile & active plan.
- `GET /api/v1/subscriptions/plans` — List Free Plan + configurable Premium plan catalog.
- `GET /api/v1/subscriptions/status` & `POST /api/v1/subscriptions/verify` — Server-side entitlement verification (`BI-LIC-V2`, expiry reversion, cancellation).

## 4. Client Backend Configuration
- **Android (`AccountManager.kt`):** Call `setBackendBaseUrl("https://your-backend.example")` (rejects non-HTTPS except `10.0.2.2` / `127.0.0.1` local testing). When unset, runs in Local QA Test Mode.
- **Windows (`WindowsAccountClient` / `AccountDialog`):** Set `BI_ACCOUNT_API_URL=https://your-backend.example` in the environment. When unset, uses encrypted local QA mode.

## 5. Email OTP Setup (Resend)
1. Verify your sending domain in Resend (SPF/DKIM/DMARC).
2. Set `BI_RESEND_API_KEY` and `BI_EMAIL_FROM` on the backend host only.
3. Verify `/api/v1/health` reports `"email_mode": "RESEND_LIVE"`.

## 6. Database Setup, Backup & Recovery
- `AccountDatabase.backup_database(backup_path)` performs an online SQLite backup.
- `AccountDatabase.restore_database(backup_path, target_path)` restores from a verified backup.
- Schema upgrades are tracked in `schema_meta` and executed non-destructively.

## 7. Premium Plan Activation
- Paid plans stay inactive (`active = False`, `price_display = None`) until the owner provides official plan names, pricing, billing periods, and payment-gateway/webhook credentials (`PaymentProviderAdapter.verify_webhook_signature`).
