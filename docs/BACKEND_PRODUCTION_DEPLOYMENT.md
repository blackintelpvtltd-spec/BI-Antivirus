# BI Antivirus — Backend Production Readiness & Deployment Guide

## 1. Architecture Overview
- **Server:** `bi_antivirus/backend/update_server.py` (`CentralUpdateHTTPSServer`, TLS 1.2+ with optional mTLS client certs).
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
| `BI_EMAIL_FROM` | Verified sender address/domain in Resend (e.g., `security@yourdomain.com`) | Yes for live email |
| `BI_PREMIUM_PLANS_JSON` | JSON array of owner-approved Premium plans & pricing | Optional (paid plans stay inactive if unset) |

## 3. API Endpoints
- `POST /api/v1/auth/register` — Register account, auto-activate `FREE` plan, issue 6-digit OTP.
- `POST /api/v1/auth/otp/send` — Send/resend 6-digit OTP (60s cooldown, hourly rate limit).
- `POST /api/v1/auth/otp/verify` — Verify 6-digit OTP (5-min expiry, max 5 attempts).
- `POST /api/v1/auth/login` — Authenticate verified account (5-attempt brute-force lockout).
- `POST /api/v1/auth/logout` — Revoke bearer session token.
- `POST /api/v1/auth/password-reset/request` & `/confirm` — OTP-verified password reset + old session revocation.
- `GET /api/v1/account/profile` — Fetch authenticated profile & active plan.
- `GET /api/v1/subscriptions/plans` — List Free Plan + configurable Premium plan catalog.
- `GET /api/v1/subscriptions/status` & `POST /api/v1/subscriptions/verify` — Server-side entitlement verification (`BI-LIC-V2`).

## 4. Database Backup & Recovery
- `AccountDatabase.backup_database(backup_path)` performs an online SQLite backup.
- `AccountDatabase.restore_database(backup_path, target_path)` restores from a verified backup.
- Schema upgrades are tracked in `schema_meta` and executed non-destructively.
