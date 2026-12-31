# BI Antivirus — Resend & Cloudflare DNS Verification Report

**Verification Date:** 2026-12-31  
**Domain:** `send.theblackintel.com` (sub-domain of `theblackintel.com`)  
**Backend:** `https://bi-antivirus.onrender.com`

---

## 1. Authoritative DNS Verification (Live Lookup via `1.1.1.1`)

- **Authoritative Nameservers (`theblackintel.com`):**
  - `bryce.ns.cloudflare.com`
  - `pearl.ns.cloudflare.com`
- **DKIM TXT (`resend._domainkey.send.theblackintel.com`):**
  - `p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC39bwd7lEjAi1b9m0uC342Xs4u7fvaDCvkjb6/FJqeQLfUSEyMICTMuLtA40Z0xMABWLx+t8ngTVpym5vEfN5GALu4p9se4EO9TZwTSOOK1hoyC8K3kQjD/B6T7wtsgeV4ObkMvEYbKqnu8YacUlFFGQn4us9aWiYaP7dm/Yp5ywIDAQAB`
- **Return-Path / Bounce CNAME (`rsend.send.theblackintel.com`):**
  - `rsend-apne1.forge.rmta.net`
- **Tracking / Sending CNAME (`send.send.theblackintel.com`):**
  - `send.forge.rmta.net`

---

## 2. Resend & Render Configuration Status

- **Resend Domain (`send.theblackintel.com`):** Owner-reported **VERIFIED** (DKIM VERIFIED, both CNAME records VERIFIED, Resend Forge READY).
- **Render `BI_EMAIL_FROM`:** Owner-reported `Black Intel Security <security@send.theblackintel.com>`.
- **Live Render Health (`GET /api/v1/health`):**
  - `status`: `ok`
  - `tls`: `true`, `proxy_tls`: `true`
  - `db_engine`: `postgresql` (`schema_version: 5`, `schema_ready: true`, `durable_persistence: true`)
  - `email_mode`: `RESEND_LIVE`
  - `production_ready`: `true`

---

## 3. Pending Verification

- End-to-end physical Android device registration/login OTP delivery to an external Gmail address remains pending physical-phone QA.
