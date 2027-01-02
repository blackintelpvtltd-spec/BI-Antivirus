"""
BI Antivirus - Secure Account, 6-Digit Email OTP, Subscription Entitlements,
Email Provider Adapter (Resend / Mock QA), and SQLite Persistence.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from bi_antivirus.backend.db_adapter import open_postgres_connection
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("bi_antivirus.backend.account_service")

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
SENDER_WITH_NAME_RE = re.compile(r"^[^<>]{1,64}\s*<[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}>$")
OTP_EXPIRY_SECONDS = 300
OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_MAX_ATTEMPTS = 5
LOGIN_MAX_FAILED_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300
SESSION_TTL_SECONDS = 86400 * 7
PBKDF2_ITERATIONS = 200_000


class EmailProviderAdapter:
    """Abstract email delivery adapter (never embeds provider API keys in source)."""

    mode_name: str = "UNCONFIGURED"

    def send_otp_email(self, to_email: str, otp_code: str, purpose: str) -> Tuple[bool, str]:
        raise NotImplementedError


class ResendEmailAdapter(EmailProviderAdapter):
    """Resend HTTPS email adapter configured strictly via environment variables."""

    mode_name = "RESEND_LIVE"

    def __init__(self, api_key: Optional[str] = None, from_email: Optional[str] = None):
        self.api_key = (api_key or os.environ.get("BI_RESEND_API_KEY", "")).strip()
        self.from_email = (from_email or os.environ.get("BI_EMAIL_FROM", "")).strip()
        self.last_provider_id: str = ""

    def is_valid_sender(self) -> bool:
        return bool(EMAIL_RE.match(self.from_email) or SENDER_WITH_NAME_RE.match(self.from_email))

    def is_configured(self) -> bool:
        return bool(self.api_key and self.from_email and self.is_valid_sender())

    @staticmethod
    def build_otp_templates(otp_code: str, purpose: str) -> Tuple[str, str, str]:
        if purpose == "password_reset":
            subject = "BI Antivirus — Password Reset Verification Code"
            heading = "Password Reset Verification"
            action_note = "Use the 6-digit code below to reset your BI Antivirus account password."
        else:
            subject = "BI Antivirus — Verify Your Email"
            heading = "Email Verification"
            action_note = "Use the 6-digit code below to verify your BI Antivirus account email."
        text_body = (
            f"BI Antivirus — {heading}\n\n"
            f"{action_note}\n"
            f"Verification Code: {otp_code}\n\n"
            f"This code expires in 5 minutes. Never share this code with anyone."
        )
        html_body = (
            f"<div style='font-family:Arial,sans-serif;background:#0a0a0c;color:#ffffff;padding:24px;'>"
            f"<h2 style='color:#d4af37;margin:0 0 12px 0;'>BI ANTIVIRUS — {heading}</h2>"
            f"<p style='color:#cccccc;'>{action_note}</p>"
            f"<div style='font-size:28px;font-weight:bold;letter-spacing:6px;color:#d4af37;"
            f"background:#181a22;padding:12px 18px;display:inline-block;border-radius:8px;'>{otp_code}</div>"
            f"<p style='color:#999999;font-size:12px;margin-top:16px;'>Expires in 5 minutes. Never share this code with anyone.</p>"
            f"</div>"
        )
        return subject, text_body, html_body

    def send_otp_email(self, to_email: str, otp_code: str, purpose: str) -> Tuple[bool, str]:
        if not self.api_key or not self.from_email:
            return False, "Resend credentials (BI_RESEND_API_KEY / BI_EMAIL_FROM) are not configured."
        if not self.is_valid_sender():
            return False, "Invalid BI_EMAIL_FROM sender address format."
        subject, text_body, html_body = self.build_otp_templates(otp_code, purpose)
        body = {
            "from": self.from_email,
            "to": [to_email],
            "subject": subject,
            "text": text_body,
            "html": html_body,
        }
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "BIAntivirus-Backend/2.8.0 (+https://bi-antivirus.onrender.com)",
            },
            method="POST",
        )
        last_err = "Email delivery failed. Please try again later."
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw_ok = resp.read().decode("utf-8", errors="ignore")
                    try:
                        parsed_ok = json.loads(raw_ok) if raw_ok.strip().startswith("{") else {}
                        self.last_provider_id = str(parsed_ok.get("id", "")).strip()
                    except Exception:
                        self.last_provider_id = ""
                    if 200 <= resp.status < 300:
                        return True, "Verification code sent via Resend."
                    if resp.status < 500:
                        return False, f"Email provider rejected request (HTTP {resp.status})."
                    last_err = f"Email provider temporary error (HTTP {resp.status})."
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    raw_err = exc.read().decode("utf-8", errors="ignore")
                    parsed_err = json.loads(raw_err) if raw_err.strip().startswith("{") else {}
                    detail = str(parsed_err.get("message") or parsed_err.get("error") or "").strip()[:180]
                except Exception:
                    detail = ""
                logger.warning("Resend HTTP error %s%s", exc.code, f": {detail}" if detail else "")
                suffix = f" ({detail})" if detail else ""
                if exc.code < 500 and exc.code != 429:
                    return False, f"Email provider rejected request (HTTP {exc.code}){suffix}."
                last_err = f"Email provider temporary error (HTTP {exc.code}){suffix}."
            except (TimeoutError, urllib.error.URLError) as exc:
                logger.warning("Resend network/timeout error (attempt %d): %s", attempt + 1, type(exc).__name__)
                last_err = "Email provider timeout or network error. Please try again later."
            except Exception as exc:
                logger.warning("Resend delivery failed (attempt %d): %s", attempt + 1, type(exc).__name__)
                last_err = "Email provider temporarily unavailable. Please try again later."
            if attempt == 0:
                time.sleep(0.2)
        return False, last_err


class UnconfiguredEmailAdapter(EmailProviderAdapter):
    """Fail-closed production adapter when Resend credentials are missing (never uses mock delivery)."""

    mode_name = "UNCONFIGURED"

    def send_otp_email(self, to_email: str, otp_code: str, purpose: str) -> Tuple[bool, str]:
        return False, "Live email OTP service (Resend) is not configured on the backend."


class MockEmailAdapter(EmailProviderAdapter):
    """Local QA/test-mode email adapter (records dispatches in memory without claiming live delivery)."""

    mode_name = "MOCK_TEST_MODE"

    def __init__(self):
        self.sent_messages: List[Dict[str, Any]] = []

    def send_otp_email(self, to_email: str, otp_code: str, purpose: str) -> Tuple[bool, str]:
        self.sent_messages.append(
            {
                "to_email": to_email,
                "otp_code": otp_code,
                "purpose": purpose,
                "sent_at": time.time(),
            }
        )
        return True, "Mock test-mode OTP queued (live email delivery requires BI_RESEND_API_KEY + BI_EMAIL_FROM)."


class PaymentProviderAdapter:
    """Configurable payment adapter; keeps paid plans inactive until owner supplies pricing & credentials."""

    mode_name: str = "TEST_MODE_UNCONFIGURED"

    @staticmethod
    def verify_webhook_signature(payload_bytes: bytes, signature_header: str, webhook_secret: str) -> bool:
        if not webhook_secret or not signature_header:
            return False
        expected = hmac.new(webhook_secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
        provided = signature_header.strip().lower().removeprefix("sha256=")
        return hmac.compare_digest(expected, provided)

    def verify_purchase_receipt(self, user_id: int, plan_id: str, receipt_token: str) -> Tuple[bool, str]:
        return False, "Paid subscription checkout is inactive until official pricing and payment credentials are configured."


def validate_production_env(env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Validate backend production environment variables without returning secret values."""
    src = env if env is not None else os.environ
    master_b64 = (src.get("BI_BACKEND_MASTER_KEY") or "").strip()
    resend_key = (src.get("BI_RESEND_API_KEY") or "").strip()
    email_from = (src.get("BI_EMAIL_FROM") or "").strip()
    plans_json = (src.get("BI_PREMIUM_PLANS_JSON") or "").strip()

    master_ok = False
    if master_b64:
        try:
            master_ok = len(base64.b64decode(master_b64)) == 32
        except Exception:
            master_ok = False

    sender_ok = bool(email_from and (EMAIL_RE.match(email_from) or SENDER_WITH_NAME_RE.match(email_from)))
    resend_ok = bool(resend_key and sender_ok)
    plans_ok = False
    if plans_json:
        try:
            parsed = json.loads(plans_json)
            plans_ok = isinstance(parsed, list)
        except Exception:
            plans_ok = False

    return {
        "master_key_configured": master_ok,
        "resend_configured": resend_ok,
        "sender_valid": sender_ok,
        "premium_plans_configured": plans_ok,
        "production_ready": master_ok and resend_ok,
    }


@dataclass
class SubscriptionPlan:
    plan_id: str
    name: str
    tier: str  # FREE or PREMIUM
    active: bool
    price_display: Optional[str]  # Never invented; None until owner provides pricing
    billing_period: Optional[str]
    benefits: List[str]


class AccountDatabase:
    """SQLite persistence for accounts, hashed OTPs, sessions, subscriptions, audit log, and rate limits."""

    SCHEMA_VERSION = 10

    def __init__(self, db_path: Path, database_url: Optional[str] = None):
        self.db_path = Path(db_path)
        self.database_url = (
            database_url
            if database_url is not None
            else (os.environ.get("BI_DATABASE_URL") or os.environ.get("DATABASE_URL") or "")
        ).strip()
        self.is_postgres = self.database_url.startswith(("postgres://", "postgresql://"))
        if os.environ.get("BI_REQUIRE_POSTGRES", "").strip() == "1" and not self.is_postgres:
            raise RuntimeError(
                "BI_REQUIRE_POSTGRES=1 requires DATABASE_URL or BI_DATABASE_URL to be configured as a PostgreSQL URI."
            )
        self.engine_name = "postgresql" if self.is_postgres else "sqlite"
        if not self.is_postgres:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_and_migrate()

    @contextlib.contextmanager
    def _connect(self):
        if self.is_postgres:
            conn = open_postgres_connection(self.database_url)
        else:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_and_migrate(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER PRIMARY KEY)")
            row = conn.execute("SELECT MAX(version) AS v FROM schema_meta").fetchone()
            current = int(row["v"]) if row and row["v"] is not None else 0

            if current < 1:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT UNIQUE NOT NULL,
                        display_name TEXT NOT NULL DEFAULT '',
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        email_verified INTEGER NOT NULL DEFAULT 0,
                        failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until REAL NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS email_otps (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL,
                        purpose TEXT NOT NULL,
                        otp_hash TEXT NOT NULL,
                        otp_salt TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        max_attempts INTEGER NOT NULL DEFAULT 5,
                        expires_at REAL NOT NULL,
                        created_at REAL NOT NULL,
                        consumed INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS sessions (
                        session_hash TEXT PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        expires_at REAL NOT NULL,
                        created_at REAL NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS subscriptions (
                        user_id INTEGER PRIMARY KEY,
                        plan_id TEXT NOT NULL,
                        tier TEXT NOT NULL,
                        status TEXT NOT NULL,
                        license_token_hash TEXT NOT NULL DEFAULT '',
                        activated_at REAL NOT NULL,
                        expires_at REAL NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS account_audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        details TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS rate_limits (
                        bucket_key TEXT PRIMARY KEY,
                        count INTEGER NOT NULL,
                        window_start REAL NOT NULL
                    );
                    """
                )
            if current < 2:
                # Non-destructive v1 -> v2 migration: add recovery_hint column if missing
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
                if "recovery_version" not in cols:
                    conn.execute("ALTER TABLE users ADD COLUMN recovery_version INTEGER NOT NULL DEFAULT 1")
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (2,))
            if current < 3:
                # Non-destructive v2 -> v3 migration: subscription lifecycle, Razorpay payments, webhooks, admin config
                user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
                if "account_status" not in user_cols:
                    conn.execute("ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'ACTIVE'")
                sub_cols = {r["name"] for r in conn.execute("PRAGMA table_info(subscriptions)").fetchall()}
                if "cancel_at_period_end" not in sub_cols:
                    conn.execute("ALTER TABLE subscriptions ADD COLUMN cancel_at_period_end INTEGER NOT NULL DEFAULT 0")
                if "grace_until" not in sub_cols:
                    conn.execute("ALTER TABLE subscriptions ADD COLUMN grace_until REAL NOT NULL DEFAULT 0")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS payments (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        order_id TEXT UNIQUE NOT NULL,
                        payment_id TEXT DEFAULT '',
                        user_id INTEGER NOT NULL,
                        email TEXT NOT NULL,
                        plan_id TEXT NOT NULL,
                        amount_paise INTEGER NOT NULL,
                        currency TEXT NOT NULL DEFAULT 'INR',
                        method TEXT NOT NULL DEFAULT 'upi',
                        status TEXT NOT NULL,
                        receipt_id TEXT DEFAULT '',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS webhook_events (
                        event_id TEXT PRIMARY KEY,
                        event_type TEXT NOT NULL,
                        processed_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS subscription_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        email TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        status TEXT NOT NULL,
                        details TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS admin_plan_configs (
                        plan_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        price_paise INTEGER NOT NULL,
                        billing_period TEXT NOT NULL,
                        active INTEGER NOT NULL DEFAULT 0,
                        pricing_confirmed INTEGER NOT NULL DEFAULT 0,
                        updated_at REAL NOT NULL
                    );
                    """
                )
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (3,))
            if current < 4:
                # Non-destructive v3 -> v4 migration: atomic server-side daily Free usage tracking (UTC date)
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS daily_feature_usage (
                        user_id INTEGER NOT NULL,
                        usage_date_utc TEXT NOT NULL,
                        used_count INTEGER NOT NULL DEFAULT 0,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (user_id, usage_date_utc)
                    );
                    """
                )
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (4,))
            if current < 5:
                # Non-destructive v4 -> v5 migration: email delivery metadata & centralized append-only security logs
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS email_delivery_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL,
                        purpose TEXT NOT NULL,
                        status TEXT NOT NULL,
                        provider_id TEXT NOT NULL DEFAULT '',
                        error_reason TEXT NOT NULL DEFAULT '',
                        correlation_id TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS central_security_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_type TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT 'INFO',
                        user_email TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'backend',
                        details TEXT NOT NULL DEFAULT '',
                        correlation_id TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL
                    );
                    """
                )
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (5,))
            if current < 6:
                # Non-destructive v5 -> v6 migration: payment link metadata + Help & Support ticket system
                pay_cols = {r["name"] for r in conn.execute("PRAGMA table_info(payments)").fetchall()}
                if "payment_link_id" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN payment_link_id TEXT NOT NULL DEFAULT ''")
                if "gateway" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN gateway TEXT NOT NULL DEFAULT 'razorpay'")
                if "failure_reason" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN failure_reason TEXT NOT NULL DEFAULT ''")
                if "refunded_amount_paise" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN refunded_amount_paise INTEGER NOT NULL DEFAULT 0")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS support_tickets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_code TEXT UNIQUE NOT NULL,
                        user_id INTEGER NOT NULL,
                        email TEXT NOT NULL,
                        category TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        description TEXT NOT NULL,
                        payment_ref TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'OPEN',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS support_ticket_replies (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id INTEGER NOT NULL,
                        sender_role TEXT NOT NULL,
                        sender_email TEXT NOT NULL,
                        message TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_payments_user_id ON payments(user_id);
                    CREATE INDEX IF NOT EXISTS idx_payments_link_id ON payments(payment_link_id);
                    CREATE INDEX IF NOT EXISTS idx_support_tickets_user_id ON support_tickets(user_id);
                    CREATE INDEX IF NOT EXISTS idx_support_tickets_status ON support_tickets(status);
                    CREATE INDEX IF NOT EXISTS idx_support_replies_ticket_id ON support_ticket_replies(ticket_id);
                    """
                )
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (6,))
            if current < 7:
                # Non-destructive v6 -> v7 migration: internal admin notes, status history, and reply idempotency
                rep_cols = {r["name"] for r in conn.execute("PRAGMA table_info(support_ticket_replies)").fetchall()}
                if "idempotency_key" not in rep_cols:
                    conn.execute("ALTER TABLE support_ticket_replies ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS support_ticket_notes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id INTEGER NOT NULL,
                        admin_username TEXT NOT NULL,
                        note TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS support_ticket_status_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket_id INTEGER NOT NULL,
                        old_status TEXT NOT NULL,
                        new_status TEXT NOT NULL,
                        changed_by TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_support_notes_ticket_id ON support_ticket_notes(ticket_id);
                    CREATE INDEX IF NOT EXISTS idx_support_history_ticket_id ON support_ticket_status_history(ticket_id);
                    """
                )
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (7,))
            if current < 8:
                # Non-destructive v7 -> v8 migration: webhook verification audit fields on payments
                pay_cols = {r["name"] for r in conn.execute("PRAGMA table_info(payments)").fetchall()}
                if "webhook_status" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN webhook_status TEXT NOT NULL DEFAULT 'PENDING'")
                if "verified_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN verified_at REAL NOT NULL DEFAULT 0")
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (8,))
            if current < 9:
                # Non-destructive v8 -> v9 migration: complete per-transaction payment audit fields
                pay_cols = {r["name"] for r in conn.execute("PRAGMA table_info(payments)").fetchall()}
                if "duration_days" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN duration_days INTEGER NOT NULL DEFAULT 0")
                if "actual_amount_paise" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN actual_amount_paise INTEGER NOT NULL DEFAULT 0")
                if "reconciliation_status" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN reconciliation_status TEXT NOT NULL DEFAULT 'PENDING'")
                if "paid_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN paid_at REAL NOT NULL DEFAULT 0")
                if "activated_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN activated_at REAL NOT NULL DEFAULT 0")
                if "expires_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN expires_at REAL NOT NULL DEFAULT 0")
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (9,))
            if current < 10:
                # Non-destructive v9 -> v10 migration: 15-minute link expiry, Razorpay order ID, refund audit & indexes
                pay_cols = {r["name"] for r in conn.execute("PRAGMA table_info(payments)").fetchall()}
                if "link_expires_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN link_expires_at REAL NOT NULL DEFAULT 0")
                if "razorpay_order_id" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN razorpay_order_id TEXT NOT NULL DEFAULT ''")
                if "refund_status" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN refund_status TEXT NOT NULL DEFAULT 'NONE'")
                if "refunded_at" not in pay_cols:
                    conn.execute("ALTER TABLE payments ADD COLUMN refunded_at REAL NOT NULL DEFAULT 0")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_payments_user_status ON payments(user_id, status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_payments_link_id ON payments(payment_link_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_payments_receipt_id ON payments(receipt_id)")
                conn.execute("INSERT OR REPLACE INTO schema_meta(version) VALUES (?)", (self.SCHEMA_VERSION,))
            conn.commit()

    def backup_database(self, backup_path: Path) -> Path:
        backup_path = Path(backup_path)
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connect() as src, contextlib.closing(sqlite3.connect(str(backup_path))) as dst:
            src.backup(dst)
        return backup_path

    @staticmethod
    def restore_database(backup_path: Path, target_path: Path) -> Path:
        backup_path = Path(backup_path)
        target_path = Path(target_path)
        if not backup_path.exists():
            raise FileNotFoundError(f"Backup not found: {backup_path}")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_path, target_path)
        return target_path


class AccountService:
    """Backend service for account auth, 6-digit OTP lifecycle, sessions, and subscriptions."""

    def __init__(
        self,
        db: AccountDatabase,
        email_adapter: Optional[EmailProviderAdapter] = None,
        payment_adapter: Optional[PaymentProviderAdapter] = None,
        session_secret: Optional[bytes] = None,
        premium_plans_json: Optional[str] = None,
        production_mode: Optional[bool] = None,
    ):
        self.db = db
        if production_mode is None:
            self.production_mode = os.environ.get("BI_PRODUCTION_MODE", "").strip().lower() in ("1", "true", "yes")
        else:
            self.production_mode = production_mode
        if email_adapter is not None:
            self.email_adapter = email_adapter
        else:
            resend = ResendEmailAdapter()
            if resend.is_configured():
                self.email_adapter = resend
            elif self.production_mode:
                self.email_adapter = UnconfiguredEmailAdapter()
            else:
                self.email_adapter = MockEmailAdapter()
        self.payment_adapter = payment_adapter or PaymentProviderAdapter()
        self._session_secret = session_secret or secrets.token_bytes(32)
        self._premium_plans_json = premium_plans_json or os.environ.get("BI_PREMIUM_PLANS_JSON", "")

    @staticmethod
    def _normalize_email(email: str) -> str:
        return (email or "").strip().lower()

    @staticmethod
    def _log_event(event: str, correlation_id: str, **fields: Any) -> None:
        safe = {"event": event, "correlation_id": correlation_id}
        for k, v in fields.items():
            if any(s in k.lower() for s in ("otp", "token", "secret", "password", "key")):
                continue
            safe[k] = v
        logger.info("BI_AUTH_EVENT %s", json.dumps(safe, sort_keys=True))

    @staticmethod
    def _hash_password(password: str, salt_hex: str) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_hex.encode("utf-8"),
            PBKDF2_ITERATIONS,
        ).hex()

    @staticmethod
    def _hash_otp(otp_code: str, salt_hex: str, email: str, purpose: str) -> str:
        payload = f"{email}:{purpose}:{otp_code}".encode("utf-8")
        return hmac.new(salt_hex.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def _hash_session_token(self, token: str) -> str:
        return hmac.new(self._session_secret, token.encode("utf-8"), hashlib.sha256).hexdigest()

    def _check_rate_limit(self, conn: sqlite3.Connection, bucket_key: str, max_hits: int, window_sec: float, now: float) -> bool:
        row = conn.execute("SELECT count, window_start FROM rate_limits WHERE bucket_key = ?", (bucket_key,)).fetchone()
        if not row or (now - float(row["window_start"])) > window_sec:
            conn.execute(
                "INSERT OR REPLACE INTO rate_limits(bucket_key, count, window_start) VALUES (?, 1, ?)",
                (bucket_key, now),
            )
            return True
        if int(row["count"]) >= max_hits:
            return False
        conn.execute("UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?", (bucket_key,))
        return True

    def _audit(self, conn: sqlite3.Connection, email: str, event_type: str, details: str, now: float) -> None:
        conn.execute(
            "INSERT INTO account_audit_log(email, event_type, details, created_at) VALUES (?, ?, ?, ?)",
            (email, event_type, details, now),
        )

    def get_plan_catalog(self) -> List[Dict[str, Any]]:
        plans: List[Dict[str, Any]] = [
            {
                "plan_id": "free_standard",
                "name": "BI Antivirus Free Plan",
                "tier": "FREE",
                "active": True,
                "price_display": "Free",
                "billing_period": "Ongoing",
                "benefits": [
                    "On-demand App & File Malware Scanning (up to 5 scans/day)",
                    "Trusted Developer Certificate Verification",
                    "Privacy Permission Auditor & Quarantine Vault",
                    "Wi-Fi & DNS Security Checks",
                ],
            }
        ]
        # Configurable Premium plan architecture — never invent prices; stay inactive unless owner configures them
        if self._premium_plans_json.strip():
            try:
                loaded = json.loads(self._premium_plans_json)
                if isinstance(loaded, list):
                    for item in loaded:
                        if isinstance(item, dict) and item.get("plan_id") and item.get("name"):
                            plans.append(item)
                    return plans
            except Exception:
                pass
        plans.append(
            {
                "plan_id": "premium_configurable",
                "name": "BI Antivirus Premium",
                "tier": "PREMIUM",
                "active": False,
                "price_display": None,
                "billing_period": None,
                "pricing_configured": False,
                "benefits": [
                    "Unlimited Daily Malware & Storage Scans",
                    "Priority Signed Threat Intelligence Updates",
                    "Configurable Enterprise & Multi-Device Entitlements",
                ],
            }
        )
        return plans

    def register(
        self,
        email: str,
        password: str,
        display_name: str = "",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        clean_email = self._normalize_email(email)
        if not EMAIL_RE.match(clean_email):
            return False, {"error": "Please enter a valid email address."}
        if not password or len(password) < 8:
            return False, {"error": "Password must be at least 8 characters."}

        now = now_ts if now_ts is not None else time.time()
        salt = secrets.token_hex(16)
        pw_hash = self._hash_password(password, salt)

        with self.db._lock, self.db._connect() as conn:
            if not self._check_rate_limit(conn, f"reg:{clean_email}", max_hits=5, window_sec=3600, now=now):
                return False, {"error": "Too many registration attempts. Please try again later."}
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing:
                return False, {"error": "An account with this email already exists."}

            cur = conn.execute(
                """
                INSERT INTO users(email, display_name, password_hash, password_salt, email_verified, created_at, updated_at)
                VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (clean_email, display_name.strip()[:64], pw_hash, salt, now, now),
            )
            user_id = cur.lastrowid
            # Automatically activate Free Plan for every newly registered user (never paid plan)
            conn.execute(
                """
                INSERT INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at)
                VALUES (?, 'free_standard', 'FREE', 'ACTIVE', ?, 0)
                """,
                (user_id, now),
            )
            self._audit(conn, clean_email, "REGISTER", "Account created with Free Plan", now)
            conn.commit()

        otp_ok, otp_res = self.send_otp(clean_email, purpose="verify_email", now_ts=now)
        res_payload: Dict[str, Any] = {
            "email": clean_email,
            "email_verified": False,
            "plan": "FREE",
            "otp_dispatched": otp_ok,
            "delivery_mode": self.email_adapter.mode_name,
            "message": otp_res.get("message", "Account registered. Verify email with 6-digit OTP."),
        }
        if not otp_ok:
            res_payload["error"] = otp_res.get("error") or otp_res.get("message") or "Email OTP delivery failed."
        return True, res_payload

    def send_otp(
        self,
        email: str,
        purpose: str = "verify_email",
        now_ts: Optional[float] = None,
        client_ip: str = "",
    ) -> Tuple[bool, Dict[str, Any]]:
        clean_email = self._normalize_email(email)
        corr_id = secrets.token_hex(6)
        self._log_event("otp_request_received", corr_id, purpose=purpose)
        if purpose not in ("verify_email", "password_reset", "login_otp"):
            return False, {"error": "Invalid OTP purpose.", "correlation_id": corr_id}
        now = now_ts if now_ts is not None else time.time()

        with self.db._lock, self.db._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if client_ip and not self._check_rate_limit(conn, f"otp_ip:{client_ip}", max_hits=30, window_sec=3600, now=now):
                conn.rollback()
                return False, {"error": "Too many verification requests from this network. Please try again later.", "correlation_id": corr_id}

            user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                conn.rollback()
                # Generic response to prevent email enumeration
                return True, {
                    "message": "If an account exists for this email, a 6-digit verification code has been issued.",
                    "correlation_id": corr_id,
                }

            if not self._check_rate_limit(conn, f"otp_hour:{clean_email}", max_hits=10, window_sec=3600, now=now):
                conn.rollback()
                return False, {"error": "Too many verification code requests. Please wait before trying again.", "correlation_id": corr_id}

            latest = conn.execute(
                "SELECT created_at FROM email_otps WHERE email = ? AND purpose = ? ORDER BY id DESC LIMIT 1",
                (clean_email, purpose),
            ).fetchone()
            if latest and (now - float(latest["created_at"])) < OTP_RESEND_COOLDOWN_SECONDS:
                wait_sec = int(OTP_RESEND_COOLDOWN_SECONDS - (now - float(latest["created_at"]))) + 1
                conn.rollback()
                return False, {"error": f"Please wait {wait_sec}s before requesting a new code.", "cooldown_seconds": wait_sec, "correlation_id": corr_id}

            # Invalidate any older unconsumed OTPs for the same email & purpose
            conn.execute(
                "UPDATE email_otps SET consumed = 1 WHERE email = ? AND purpose = ? AND consumed = 0",
                (clean_email, purpose),
            )
            otp_code = f"{secrets.randbelow(1_000_000):06d}"
            otp_salt = secrets.token_hex(16)
            otp_hash = self._hash_otp(otp_code, otp_salt, clean_email, purpose)
            cur = conn.execute(
                """
                INSERT INTO email_otps(email, purpose, otp_hash, otp_salt, attempts, max_attempts, expires_at, created_at, consumed)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?, 0)
                """,
                (clean_email, purpose, otp_hash, otp_salt, OTP_MAX_ATTEMPTS, now + OTP_EXPIRY_SECONDS, now),
            )
            challenge_id = f"ch_{cur.lastrowid}"
            self._audit(conn, clean_email, "OTP_ISSUED", f"purpose={purpose} challenge={challenge_id} mode={self.email_adapter.mode_name}", now)
            conn.commit()
            self._log_event("otp_challenge_created", corr_id, challenge_id=challenge_id, purpose=purpose)

        self._log_event("otp_delivery_attempted", corr_id, challenge_id=challenge_id, mode=self.email_adapter.mode_name)
        sent, msg = self.email_adapter.send_otp_email(clean_email, otp_code, purpose)
        provider_id = getattr(self.email_adapter, "last_provider_id", "")
        with self.db._lock, self.db._connect() as conn:
            conn.execute(
                """
                INSERT INTO email_delivery_logs(email, purpose, status, provider_id, error_reason, correlation_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_email,
                    purpose,
                    "ACCEPTED" if sent else "REJECTED",
                    provider_id if sent else "",
                    "" if sent else msg[:200],
                    corr_id,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO central_security_logs(event_type, severity, user_email, source, details, correlation_id, created_at)
                VALUES (?, ?, ?, 'otp', ?, ?, ?)
                """,
                (
                    "OTP_DISPATCH_ACCEPTED" if sent else "OTP_DISPATCH_REJECTED",
                    "INFO" if sent else "WARN",
                    clean_email,
                    f"purpose={purpose} mode={self.email_adapter.mode_name}",
                    corr_id,
                    now,
                ),
            )
            conn.commit()
        if sent:
            self._log_event("otp_provider_accepted", corr_id, challenge_id=challenge_id, mode=self.email_adapter.mode_name)
        else:
            self._log_event("otp_provider_rejected", corr_id, challenge_id=challenge_id, reason=msg[:120])
        payload: Dict[str, Any] = {
            "success": sent,
            "challenge_id": challenge_id,
            "correlation_id": corr_id,
            "message": msg,
            "expires_in_seconds": OTP_EXPIRY_SECONDS,
            "cooldown_seconds": OTP_RESEND_COOLDOWN_SECONDS,
            "delivery_mode": self.email_adapter.mode_name,
        }
        if not sent:
            payload["error"] = msg
        return sent, payload

    def verify_otp(
        self,
        email: str,
        otp_code: str,
        purpose: str = "verify_email",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        clean_email = self._normalize_email(email)
        clean_otp = (otp_code or "").strip()
        if not clean_otp.isdigit() or len(clean_otp) != 6:
            return False, {"error": "Verification code must be 6 digits."}
        now = now_ts if now_ts is not None else time.time()

        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM email_otps
                WHERE email = ? AND purpose = ? AND consumed = 0
                ORDER BY id DESC LIMIT 1
                """,
                (clean_email, purpose),
            ).fetchone()
            if not row:
                return False, {"error": "No active verification code found. Please request a new code."}

            if now > float(row["expires_at"]):
                conn.execute("UPDATE email_otps SET consumed = 1 WHERE id = ?", (row["id"],))
                conn.commit()
                self._log_event("otp_verification_expired", f"ch_{row['id']}", purpose=purpose)
                return False, {"error": "Verification code expired (5-minute limit). Please request a new code."}

            attempts = int(row["attempts"])
            max_attempts = int(row["max_attempts"])
            if attempts >= max_attempts:
                conn.execute("UPDATE email_otps SET consumed = 1 WHERE id = ?", (row["id"],))
                conn.commit()
                self._log_event("otp_verification_failed", f"ch_{row['id']}", reason="max_attempts")
                return False, {"error": "Maximum verification attempts exceeded. Please request a new code."}

            expected = self._hash_otp(clean_otp, row["otp_salt"], clean_email, purpose)
            if not hmac.compare_digest(expected, row["otp_hash"]):
                new_attempts = attempts + 1
                consumed = 1 if new_attempts >= max_attempts else 0
                conn.execute(
                    "UPDATE email_otps SET attempts = ?, consumed = ? WHERE id = ?",
                    (new_attempts, consumed, row["id"]),
                )
                self._audit(conn, clean_email, "OTP_FAILED", f"purpose={purpose} attempt={new_attempts}", now)
                conn.commit()
                self._log_event("otp_verification_failed", f"ch_{row['id']}", attempt=new_attempts)
                rem = max(0, max_attempts - new_attempts)
                if rem == 0:
                    return False, {"error": "Maximum verification attempts exceeded. Please request a new code."}
                return False, {"error": f"Invalid verification code. {rem} attempt(s) remaining."}

            conn.execute("UPDATE email_otps SET consumed = 1 WHERE id = ?", (row["id"],))
            resp: Dict[str, Any] = {"verified": True, "email": clean_email, "purpose": purpose}
            if purpose in ("verify_email", "login_otp"):
                conn.execute("UPDATE users SET email_verified = 1, updated_at = ? WHERE email = ?", (now, clean_email))
                user = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
                if user and ("account_status" in user.keys() and str(user["account_status"]).upper() == "SUSPENDED"):
                    conn.commit()
                    return False, {"error": "This account has been suspended."}
                if user:
                    raw_token = secrets.token_urlsafe(32)
                    tok_hash = self._hash_session_token(raw_token)
                    conn.execute(
                        "INSERT INTO sessions(session_hash, user_id, expires_at, created_at, revoked) VALUES (?, ?, ?, ?, 0)",
                        (tok_hash, user["id"], now + SESSION_TTL_SECONDS, now),
                    )
                    sub = conn.execute("SELECT * FROM subscriptions WHERE user_id = ?", (user["id"],)).fetchone()
                    self._log_event("session_created", f"ch_{row['id']}", source="otp_verify")
                    resp.update(
                        {
                            "session_token": raw_token,
                            "expires_in": SESSION_TTL_SECONDS,
                            "user": {
                                "email": user["email"],
                                "display_name": user["display_name"],
                                "email_verified": True,
                            },
                            "subscription": {
                                "plan_id": sub["plan_id"] if sub else "free_standard",
                                "tier": sub["tier"] if sub else "FREE",
                                "status": sub["status"] if sub else "ACTIVE",
                            },
                        }
                    )
            self._audit(conn, clean_email, "OTP_VERIFIED", f"purpose={purpose}", now)
            conn.commit()
            self._log_event("otp_verification_succeeded", f"ch_{row['id']}", purpose=purpose)
            return True, resp

    def login(
        self,
        email: str,
        password: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        clean_email = self._normalize_email(email)
        now = now_ts if now_ts is not None else time.time()

        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                return False, {"error": "Invalid email or password."}

            if "account_status" in user.keys() and str(user["account_status"]).upper() == "SUSPENDED":
                self._audit(conn, clean_email, "LOGIN_BLOCKED_SUSPENDED", "Suspended account attempted sign-in", now)
                conn.commit()
                return False, {"error": "This account has been suspended by an administrator."}

            if float(user["locked_until"]) > now:
                rem = int(float(user["locked_until"]) - now) + 1
                return False, {"error": f"Account temporarily locked due to failed logins. Retry in {rem}s."}

            expected_pw = self._hash_password(password or "", user["password_salt"])
            if not hmac.compare_digest(expected_pw, user["password_hash"]):
                fails = int(user["failed_login_attempts"]) + 1
                locked_until = (now + LOGIN_LOCKOUT_SECONDS) if fails >= LOGIN_MAX_FAILED_ATTEMPTS else 0.0
                conn.execute(
                    "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                    (fails, locked_until, user["id"]),
                )
                self._audit(conn, clean_email, "LOGIN_FAILED", f"attempts={fails}", now)
                conn.commit()
                return False, {"error": "Invalid email or password."}

            if int(user["email_verified"]) != 1:
                return False, {
                    "error": "Email verification required before sign-in.",
                    "email_verification_required": True,
                }

            raw_token = secrets.token_urlsafe(32)
            tok_hash = self._hash_session_token(raw_token)
            conn.execute(
                "UPDATE users SET failed_login_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?",
                (now, user["id"]),
            )
            conn.execute(
                "INSERT INTO sessions(session_hash, user_id, expires_at, created_at, revoked) VALUES (?, ?, ?, ?, 0)",
                (tok_hash, user["id"], now + SESSION_TTL_SECONDS, now),
            )
            sub = conn.execute("SELECT * FROM subscriptions WHERE user_id = ?", (user["id"],)).fetchone()
            self._audit(conn, clean_email, "LOGIN_SUCCESS", "Session issued", now)
            conn.commit()

            return True, {
                "session_token": raw_token,
                "expires_in": SESSION_TTL_SECONDS,
                "user": {
                    "email": clean_email,
                    "display_name": user["display_name"],
                    "email_verified": True,
                },
                "subscription": {
                    "plan_id": sub["plan_id"] if sub else "free_standard",
                    "tier": sub["tier"] if sub else "FREE",
                    "status": sub["status"] if sub else "ACTIVE",
                },
            }

    def logout(self, session_token: str) -> bool:
        if not session_token:
            return False
        tok_hash = self._hash_session_token(session_token)
        with self.db._lock, self.db._connect() as conn:
            cur = conn.execute("UPDATE sessions SET revoked = 1 WHERE session_hash = ?", (tok_hash,))
            conn.commit()
            return cur.rowcount > 0

    def get_profile(self, session_token: str, now_ts: Optional[float] = None) -> Optional[Dict[str, Any]]:
        if not session_token:
            return None
        now = now_ts if now_ts is not None else time.time()
        tok_hash = self._hash_session_token(session_token)
        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.email, u.display_name, u.email_verified, s.expires_at,
                       sub.plan_id, sub.tier, sub.status
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                LEFT JOIN subscriptions sub ON sub.user_id = u.id
                WHERE s.session_hash = ? AND s.revoked = 0 AND s.expires_at > ?
                """,
                (tok_hash, now),
            ).fetchone()
            if not row:
                return None
            return {
                "email": row["email"],
                "display_name": row["display_name"],
                "email_verified": bool(row["email_verified"]),
                "plan_id": row["plan_id"] or "free_standard",
                "tier": row["tier"] or "FREE",
                "subscription_status": row["status"] or "ACTIVE",
            }

    def request_password_reset(self, email: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        return self.send_otp(email, purpose="password_reset", now_ts=now_ts)

    def confirm_password_reset(
        self,
        email: str,
        otp_code: str,
        new_password: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        if not new_password or len(new_password) < 8:
            return False, {"error": "New password must be at least 8 characters."}
        ok, res = self.verify_otp(email, otp_code, purpose="password_reset", now_ts=now_ts)
        if not ok:
            return False, res

        clean_email = self._normalize_email(email)
        now = now_ts if now_ts is not None else time.time()
        new_salt = secrets.token_hex(16)
        new_hash = self._hash_password(new_password, new_salt)
        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                return False, {"error": "Account not found."}
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, password_salt = ?, failed_login_attempts = 0, locked_until = 0,
                    recovery_version = recovery_version + 1, updated_at = ?
                WHERE id = ?
                """,
                (new_hash, new_salt, now, user["id"]),
            )
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user["id"],))
            self._audit(conn, clean_email, "PASSWORD_RESET", "Password updated and old sessions revoked", now)
            conn.commit()
        return True, {"reset": True, "message": "Password updated. Please sign in with your new password."}

    def activate_subscription(
        self,
        email: str,
        plan_id: str,
        tier: str = "PREMIUM",
        expires_at: float = 0.0,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Activate a configured subscription only when an active plan exists in the catalog."""
        clean_email = self._normalize_email(email)
        catalog = {p["plan_id"]: p for p in self.get_plan_catalog()}
        plan = catalog.get(plan_id)
        if not plan or not plan.get("active"):
            return False, {"error": "Selected subscription plan is not active."}
        now = now_ts if now_ts is not None else time.time()
        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                return False, {"error": "Account not found."}
            conn.execute(
                """
                INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at)
                VALUES (?, ?, ?, 'ACTIVE', ?, ?)
                """,
                (user["id"], plan_id, tier.upper(), now, expires_at),
            )
            self._audit(conn, clean_email, "SUBSCRIPTION_ACTIVATED", f"plan={plan_id} tier={tier}", now)
            conn.commit()
        return True, {"plan_id": plan_id, "tier": tier.upper(), "status": "ACTIVE", "expires_at": expires_at}

    def cancel_subscription(self, email: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        clean_email = self._normalize_email(email)
        now = now_ts if now_ts is not None else time.time()
        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                return False, {"error": "Account not found."}
            conn.execute(
                """
                INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at)
                VALUES (?, 'free_standard', 'FREE', 'ACTIVE', ?, 0)
                """,
                (user["id"], now),
            )
            self._audit(conn, clean_email, "SUBSCRIPTION_CANCELLED", "Reverted to Free Plan", now)
            conn.commit()
        return True, {"plan_id": "free_standard", "tier": "FREE", "status": "ACTIVE"}

    def verify_server_entitlement(
        self,
        session_token: str,
        license_token: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Server-side entitlement verification (never trusts client-side boolean flags)."""
        now = now_ts if now_ts is not None else time.time()
        profile = self.get_profile(session_token, now_ts=now)
        if not profile:
            return False, {"error": "Valid authenticated session required."}

        # Check subscription expiry in DB
        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                """
                SELECT sub.plan_id, sub.tier, sub.status, sub.expires_at, u.id AS uid
                FROM subscriptions sub
                JOIN users u ON u.id = sub.user_id
                WHERE u.email = ?
                """,
                (profile["email"],),
            ).fetchone()
            if row and float(row["expires_at"]) > 0.0 and now > float(row["expires_at"]):
                conn.execute(
                    "UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'ACTIVE', expires_at = 0 WHERE user_id = ?",
                    (row["uid"],),
                )
                self._audit(conn, profile["email"], "SUBSCRIPTION_EXPIRED", "Reverted expired plan to Free Plan", now)
                conn.commit()
                profile["tier"] = "FREE"
                profile["plan_id"] = "free_standard"
                profile["subscription_status"] = "ACTIVE"

        if license_token:
            try:
                from bi_antivirus.core.licensing import LicenseManager
                valid, edition, msg = LicenseManager.validate_token(license_token)
                if not valid or edition.value != "PREMIUM":
                    return False, {"error": msg, "tier": profile["tier"]}
                tok_digest = hashlib.sha256(license_token.strip().encode("utf-8")).hexdigest()
                now = now_ts if now_ts is not None else time.time()
                with self.db._lock, self.db._connect() as conn:
                    user = conn.execute("SELECT id FROM users WHERE email = ?", (profile["email"],)).fetchone()
                    if user:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, license_token_hash, activated_at, expires_at)
                            VALUES (?, 'premium_licensed', 'PREMIUM', 'ACTIVE', ?, ?, 0)
                            """,
                            (user["id"], tok_digest, now),
                        )
                        self._audit(conn, profile["email"], "ENTITLEMENT_VERIFIED", "Signed BI-LIC-V2 verified", now)
                        conn.commit()
                return True, {"tier": "PREMIUM", "plan_id": "premium_licensed", "status": "ACTIVE", "message": msg}
            except Exception as exc:
                return False, {"error": f"Entitlement verification failed: {exc}"}

        return True, {
            "tier": profile["tier"],
            "plan_id": profile["plan_id"],
            "status": profile["subscription_status"],
            "pricing_configured": False,
        }

    @staticmethod
    def _utc_day_and_reset(now_ts: float) -> Tuple[str, int]:
        from datetime import datetime, timedelta, timezone

        dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        day_str = dt.strftime("%Y-%m-%d")
        next_midnight = datetime(dt.year, dt.month, dt.day, tzinfo=timezone.utc) + timedelta(days=1)
        reset_secs = max(1, int((next_midnight - dt).total_seconds()))
        return day_str, reset_secs

    @staticmethod
    def get_configured_free_daily_limit() -> int:
        try:
            return max(1, int(os.environ.get("BI_FREE_DAILY_LIMIT", "5")))
        except ValueError:
            return 5

    def get_usage_status(
        self,
        session_token: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Return server-authoritative daily advanced-feature usage for the authenticated user."""
        now = now_ts if now_ts is not None else time.time()
        profile = self.get_profile(session_token, now_ts=now)
        if not profile:
            return False, {"error": "Authentication required."}

        limit = self.get_configured_free_daily_limit()
        day_str, reset_secs = self._utc_day_and_reset(now)
        if profile["tier"] == "PREMIUM":
            return True, {
                "allowed": True,
                "unlimited": True,
                "tier": "PREMIUM",
                "daily_limit": -1,
                "used_today": 0,
                "remaining": -1,
                "limit_reached": False,
                "usage_date_utc": day_str,
                "reset_in_seconds": reset_secs,
            }

        with self.db._lock, self.db._connect() as conn:
            u = conn.execute("SELECT id FROM users WHERE email = ?", (profile["email"],)).fetchone()
            if not u:
                return False, {"error": "Account not found."}
            row = conn.execute(
                "SELECT used_count FROM daily_feature_usage WHERE user_id = ? AND usage_date_utc = ?",
                (u["id"], day_str),
            ).fetchone()
            used = int(row["used_count"]) if row else 0
            remaining = max(0, limit - used)
            return True, {
                "allowed": remaining > 0,
                "unlimited": False,
                "tier": "FREE",
                "daily_limit": limit,
                "used_today": used,
                "remaining": remaining,
                "limit_reached": remaining <= 0,
                "usage_date_utc": day_str,
                "reset_in_seconds": reset_secs,
            }

    def consume_feature_usage(
        self,
        session_token: str,
        feature_id: str = "advanced_feature",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Atomically enforce and increment the per-account daily Free limit (never blocks core AV)."""
        now = now_ts if now_ts is not None else time.time()
        profile = self.get_profile(session_token, now_ts=now)
        if not profile:
            return False, {"error": "Authentication required."}

        limit = self.get_configured_free_daily_limit()
        day_str, reset_secs = self._utc_day_and_reset(now)
        if profile["tier"] == "PREMIUM":
            return True, {
                "allowed": True,
                "unlimited": True,
                "tier": "PREMIUM",
                "feature_id": feature_id,
                "daily_limit": -1,
                "used_today": 0,
                "remaining": -1,
                "limit_reached": False,
                "usage_date_utc": day_str,
                "reset_in_seconds": reset_secs,
            }

        with self.db._lock, self.db._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            u = conn.execute("SELECT id FROM users WHERE email = ?", (profile["email"],)).fetchone()
            if not u:
                conn.rollback()
                return False, {"error": "Account not found."}
            row = conn.execute(
                "SELECT used_count FROM daily_feature_usage WHERE user_id = ? AND usage_date_utc = ?",
                (u["id"], day_str),
            ).fetchone()
            used = int(row["used_count"]) if row else 0
            if used >= limit:
                conn.rollback()
                return False, {
                    "error": f"Daily Free limit reached ({used}/{limit} advanced uses today). Upgrade to Premium for unlimited access.",
                    "allowed": False,
                    "unlimited": False,
                    "tier": "FREE",
                    "feature_id": feature_id,
                    "daily_limit": limit,
                    "used_today": used,
                    "remaining": 0,
                    "limit_reached": True,
                    "usage_date_utc": day_str,
                    "reset_in_seconds": reset_secs,
                }
            new_used = used + 1
            conn.execute(
                """
                INSERT INTO daily_feature_usage(user_id, usage_date_utc, used_count, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, usage_date_utc)
                DO UPDATE SET used_count = excluded.used_count, updated_at = excluded.updated_at
                """,
                (u["id"], day_str, new_used, now),
            )
            self._audit(conn, profile["email"], "FREE_USAGE_CONSUMED", f"feature={feature_id} used={new_used}/{limit} date={day_str}", now)
            conn.execute(
                "INSERT INTO central_security_logs(event_type, severity, user_email, source, details, correlation_id, created_at) VALUES (?, 'INFO', ?, 'quota', ?, '', ?)",
                ("FEATURE_USAGE", profile["email"], f"feature={feature_id} used={new_used}/{limit}", now),
            )
            conn.commit()
            return True, {
                "allowed": True,
                "unlimited": False,
                "tier": "FREE",
                "feature_id": feature_id,
                "daily_limit": limit,
                "used_today": new_used,
                "remaining": max(0, limit - new_used),
                "limit_reached": False,
                "usage_date_utc": day_str,
                "reset_in_seconds": reset_secs,
            }

    def record_central_log(
        self,
        event_type: str,
        severity: str = "INFO",
        user_email: str = "",
        source: str = "backend",
        details: str = "",
        correlation_id: str = "",
        now_ts: Optional[float] = None,
    ) -> None:
        now = now_ts if now_ts is not None else time.time()
        sev = (severity or "INFO").strip().upper()
        if sev not in ("INFO", "WARN", "ERROR", "CRITICAL"):
            sev = "INFO"
        with self.db._lock, self.db._connect() as conn:
            conn.execute(
                """
                INSERT INTO central_security_logs(event_type, severity, user_email, source, details, correlation_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (event_type[:64], sev, self._normalize_email(user_email), source[:32], details[:300], correlation_id[:32], now),
            )
            conn.commit()

    def get_user_dashboard_data(self, session_token: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        profile = self.get_profile(session_token, now_ts=now)
        if not profile:
            return False, {"error": "Authentication required."}
        _, usage = self.get_usage_status(session_token, now_ts=now)
        with self.db._lock, self.db._connect() as conn:
            logs = conn.execute(
                """
                SELECT id, event_type, severity, source, details, created_at
                FROM central_security_logs WHERE user_email = ?
                ORDER BY id DESC LIMIT 25
                """,
                (profile["email"],),
            ).fetchall()
            emails = conn.execute(
                """
                SELECT id, purpose, status, provider_id, error_reason, created_at
                FROM email_delivery_logs WHERE email = ?
                ORDER BY id DESC LIMIT 15
                """,
                (profile["email"],),
            ).fetchall()
        return True, {
            "profile": profile,
            "usage": usage,
            "protection_status": {
                "core_antivirus": "UNLIMITED_FREE",
                "threat_intel": "SIGNED_ED25519_ECDSA",
                "payments_enabled": False,
            },
            "recent_events": [dict(r) for r in logs],
            "email_deliveries": [dict(r) for r in emails],
        }

    def query_central_logs(
        self,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        user_email: Optional[str] = None,
        date_from: Optional[float] = None,
        date_to: Optional[float] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if user_email:
            clauses.append("user_email = ?")
            params.append(self._normalize_email(user_email))
        if date_from is not None:
            clauses.append("created_at >= ?")
            params.append(float(date_from))
        if date_to is not None:
            clauses.append("created_at <= ?")
            params.append(float(date_to))
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(500, int(limit))))
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute(
                f"SELECT id, event_type, severity, user_email, source, details, correlation_id, created_at FROM central_security_logs {where_sql} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def query_email_delivery_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute(
                "SELECT id, email, purpose, status, provider_id, error_reason, correlation_id, created_at FROM email_delivery_logs ORDER BY id DESC LIMIT ?",
                (max(1, min(500, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_admin_overview(self) -> Dict[str, Any]:
        with self.db._lock, self.db._connect() as conn:
            total_users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
            verified_users = conn.execute("SELECT COUNT(*) AS c FROM users WHERE email_verified = 1").fetchone()["c"]
            premium_subs = conn.execute("SELECT COUNT(*) AS c FROM subscriptions WHERE tier = 'PREMIUM' AND status = 'ACTIVE'").fetchone()["c"]
            total_payments = conn.execute("SELECT COUNT(*) AS c FROM payments").fetchone()["c"]
            otp_accepted = conn.execute("SELECT COUNT(*) AS c FROM email_delivery_logs WHERE status = 'ACCEPTED'").fetchone()["c"]
            otp_rejected = conn.execute("SELECT COUNT(*) AS c FROM email_delivery_logs WHERE status = 'REJECTED'").fetchone()["c"]
            error_events = conn.execute("SELECT COUNT(*) AS c FROM central_security_logs WHERE severity IN ('ERROR','CRITICAL')").fetchone()["c"]
        return {
            "total_users": int(total_users),
            "verified_users": int(verified_users),
            "active_premium_subscriptions": int(premium_subs),
            "total_payments": int(total_payments),
            "email_otp_accepted": int(otp_accepted),
            "email_otp_rejected": int(otp_rejected),
            "error_events": int(error_events),
            "db_engine": self.db.engine_name,
            "schema_version": self.db.SCHEMA_VERSION,
            "email_mode": self.email_adapter.mode_name,
        }

    CORE_FREE_FEATURES = (
        "core_app_scan",
        "core_file_scan",
        "core_folder_scan",
        "core_quarantine",
        "posture_audit",
        "scan_history",
    )
    ADDITIONAL_FREE_FEATURES = (
        "privacy_audit",
        "wifi_security",
    )
    PREMIUM_ONLY_FEATURES = (
        "web_shield",
        "qr_scanner",
        "oem_shield",
        "rocket_boost",
        "performance_center",
    )

    def request_email_otp_login(
        self,
        email: str,
        now_ts: Optional[float] = None,
        client_ip: str = "",
    ) -> Tuple[bool, Dict[str, Any]]:
        """Passwordless Gmail/email OTP sign-in: preserves existing accounts and provisions Free accounts safely."""
        clean_email = self._normalize_email(email)
        if not EMAIL_RE.match(clean_email):
            return False, {"error": "Please enter a valid email address."}
        now = now_ts if now_ts is not None else time.time()
        with self.db._lock, self.db._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT id, account_status FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing and "account_status" in existing.keys() and str(existing["account_status"]).upper() == "SUSPENDED":
                conn.rollback()
                return False, {"error": "This account has been suspended."}
            if not existing:
                pw_salt = secrets.token_hex(16)
                pw_hash = self._hash_password(secrets.token_urlsafe(32), pw_salt)
                cur = conn.execute(
                    """
                    INSERT INTO users(email, display_name, password_hash, password_salt, email_verified, created_at, updated_at, account_status)
                    VALUES (?, '', ?, ?, 0, ?, ?, 'ACTIVE')
                    """,
                    (clean_email, pw_hash, pw_salt, now, now),
                )
                conn.execute(
                    """
                    INSERT INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at)
                    VALUES (?, 'free_standard', 'FREE', 'ACTIVE', ?, 0)
                    """,
                    (cur.lastrowid, now),
                )
                self._audit(conn, clean_email, "ACCOUNT_PROVISIONED_OTP_LOGIN", "Free plan assigned", now)
            conn.commit()
        return self.send_otp(clean_email, purpose="login_otp", now_ts=now, client_ip=client_ip)

    def get_user_entitlements(
        self,
        session_token: str,
        feature_id: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Authoritative server-side feature-based Free vs. Premium entitlement check."""
        now = now_ts if now_ts is not None else time.time()
        prof = self.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}
        is_premium = str(prof.get("tier", "FREE")).upper() == "PREMIUM" and str(prof.get("subscription_status", "")).upper() == "ACTIVE"
        free_set = set(self.CORE_FREE_FEATURES) | set(self.ADDITIONAL_FREE_FEATURES)
        payload: Dict[str, Any] = {
            "tier": "PREMIUM" if is_premium else "FREE",
            "plan_id": prof.get("plan_id", "free_standard"),
            "status": prof.get("subscription_status", "ACTIVE"),
            "core_antivirus_unlimited": True,
            "free_features": list(self.CORE_FREE_FEATURES) + list(self.ADDITIONAL_FREE_FEATURES),
            "premium_features": list(self.PREMIUM_ONLY_FEATURES),
        }
        if feature_id:
            fid = feature_id.strip().lower()
            is_free_feature = fid in free_set
            allowed = is_premium or is_free_feature
            payload["feature_id"] = fid
            payload["allowed"] = allowed
            payload["requires_premium"] = not is_free_feature
            if not allowed:
                payload["reason"] = "This feature requires BI Antivirus Premium."
        return True, payload

    # --- Help & Support Ticket System ---

    SUPPORT_TICKET_STATUSES = ("OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED")
    SUPPORT_ISSUE_CATEGORIES = ("Account", "Login", "OTP", "Payment", "Subscription", "Antivirus Scan", "App Bug", "Other")

    @staticmethod
    def get_support_info() -> Dict[str, Any]:
        configured_contact = os.environ.get("BI_SUPPORT_CONTACT", "").strip()
        faqs = [
            {
                "id": "account_login",
                "category": "Account",
                "question": "How do I sign in or switch from Guest Mode?",
                "answer": "Open Account from the dashboard header or choose Login / Register. Guest Mode is read-only and never creates an account.",
            },
            {
                "id": "login_otp",
                "category": "OTP",
                "question": "Not receiving my 6-digit OTP or seeing a cooldown?",
                "answer": "Check your Spam/Promotions folder and verify your email spelling. Resend has a 60-second cooldown and each OTP is valid for 5 minutes (max 5 attempts).",
            },
            {
                "id": "password_recovery",
                "category": "Login",
                "question": "I forgot my password. How do I reset it?",
                "answer": "On the Login screen, tap 'Forgot Password?', enter your registered email address, request a 6-digit OTP, and set a new password (8+ characters).",
            },
            {
                "id": "premium_plans",
                "category": "Subscription",
                "question": "What stays free and what does Premium unlock?",
                "answer": "Core App Scan, File/APK Scan, Folder Scan, Quarantine Vault, Privacy Audit, Wi-Fi Security, and Device Posture are always unlimited and free. Premium unlocks Web & Link Shield, QR Threat Scanner, OEM Shield, Rocket Boost, and Performance Center.",
            },
            {
                "id": "payment_pending",
                "category": "Payment",
                "question": "My payment is pending or succeeded, but Premium is not active yet.",
                "answer": "Premium activates automatically only after Razorpay confirms the payment via our server webhook. Tap 'Refresh' on the Subscription screen. If it remains pending, submit a Support Ticket below with your payment reference.",
            },
            {
                "id": "scan_help",
                "category": "Antivirus Scan",
                "question": "How do I scan apps or report a false positive?",
                "answer": "Tap Quick Smart Scan on the dashboard to inspect all installed apps, or Scan File to check APKs and documents. You can report false positives directly from the scan result card.",
            },
        ]
        return {
            "support_contact": configured_contact if configured_contact else None,
            "ticket_channel_available": True,
            "categories": list(AccountService.SUPPORT_ISSUE_CATEGORIES),
            "faqs": faqs,
        }

    def create_support_ticket(
        self,
        session_token: str,
        category: str,
        subject: str,
        description: str,
        payment_ref: str = "",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        prof = self.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Authentication required to submit a support ticket."}
        clean_cat = (category or "GENERAL").strip()[:60] or "GENERAL"
        clean_subj = (subject or "").strip()
        clean_desc = (description or "").strip()
        clean_ref = (payment_ref or "").strip()[:120]
        if len(clean_subj) < 3:
            return False, {"error": "Please enter a clear ticket subject (at least 3 characters)."}
        if len(clean_desc) < 10:
            return False, {"error": "Please describe your issue in at least 10 characters."}

        ticket_code = f"TKT-{time.strftime('%Y%m%d', time.gmtime(now))}-{secrets.token_hex(3).upper()}"
        with self.db._lock, self.db._connect() as conn:
            urow = conn.execute("SELECT id FROM users WHERE email = ?", (prof["email"],)).fetchone()
            if not urow:
                return False, {"error": "User account not found."}
            uid = int(urow["id"])
            cur = conn.execute(
                """
                INSERT INTO support_tickets(
                    ticket_code, user_id, email, category, subject, description, payment_ref, status, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (ticket_code, uid, prof["email"], clean_cat, clean_subj[:140], clean_desc[:2000], clean_ref, now, now),
            )
            ticket_id = cur.lastrowid
            conn.execute(
                """
                INSERT INTO support_ticket_status_history(ticket_id, old_status, new_status, changed_by, created_at)
                VALUES (?, '', 'OPEN', ?, ?)
                """,
                (ticket_id, prof["email"], now),
            )
            self._audit(conn, prof["email"], "SUPPORT_TICKET_CREATED", f"ticket={ticket_code} category={clean_cat}", now)
            conn.commit()
        return True, {
            "id": ticket_id,
            "ticket_code": ticket_code,
            "category": clean_cat,
            "subject": clean_subj[:140],
            "description": clean_desc[:2000],
            "payment_ref": clean_ref,
            "status": "OPEN",
            "created_at": now,
            "updated_at": now,
            "replies": [],
            "status_history": [{"old_status": "", "new_status": "OPEN", "changed_by": prof["email"], "created_at": now}],
        }

    def list_user_support_tickets(self, session_token: str, now_ts: Optional[float] = None) -> Tuple[bool, List[Dict[str, Any]]]:
        now = now_ts if now_ts is not None else time.time()
        prof = self.get_profile(session_token, now_ts=now)
        if not prof:
            return False, []
        with self.db._lock, self.db._connect() as conn:
            urow = conn.execute("SELECT id FROM users WHERE email = ?", (prof["email"],)).fetchone()
            if not urow:
                return False, []
            uid = int(urow["id"])
            rows = conn.execute(
                "SELECT * FROM support_tickets WHERE user_id = ? ORDER BY id DESC",
                (uid,),
            ).fetchall()
            tickets: List[Dict[str, Any]] = []
            for r in rows:
                t = dict(r)
                replies = conn.execute(
                    "SELECT id, sender_role, sender_email, message, created_at FROM support_ticket_replies WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
                hist = conn.execute(
                    "SELECT old_status, new_status, changed_by, created_at FROM support_ticket_status_history WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
                t["replies"] = [dict(rep) for rep in replies]
                t["status_history"] = [dict(h) for h in hist]
                tickets.append(t)
            return True, tickets

    def get_user_support_ticket(
        self,
        session_token: str,
        ticket_code: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        prof = self.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Authentication required."}
        with self.db._lock, self.db._connect() as conn:
            urow = conn.execute("SELECT id FROM users WHERE email = ?", (prof["email"],)).fetchone()
            if not urow:
                return False, {"error": "User account not found."}
            uid = int(urow["id"])
            row = conn.execute(
                "SELECT * FROM support_tickets WHERE ticket_code = ? AND user_id = ?",
                (ticket_code.strip().upper(), uid),
            ).fetchone()
            if not row:
                return False, {"error": "Support ticket not found."}
            t = dict(row)
            replies = conn.execute(
                "SELECT id, sender_role, sender_email, message, created_at FROM support_ticket_replies WHERE ticket_id = ? ORDER BY id ASC",
                (t["id"],),
            ).fetchall()
            hist = conn.execute(
                "SELECT old_status, new_status, changed_by, created_at FROM support_ticket_status_history WHERE ticket_id = ? ORDER BY id ASC",
                (t["id"],),
            ).fetchall()
            t["replies"] = [dict(rep) for rep in replies]
            t["status_history"] = [dict(h) for h in hist]
            return True, t

    def admin_list_support_tickets(
        self,
        q: str = "",
        status_filter: Optional[str] = None,
        category_filter: Optional[str] = None,
        date_from: Optional[float] = None,
        date_to: Optional[float] = None,
        sort: str = "newest",
        page: int = 1,
        page_size: int = 25,
    ) -> Dict[str, Any]:
        with self.db._lock, self.db._connect() as conn:
            all_rows = [dict(r) for r in conn.execute("SELECT * FROM support_tickets ORDER BY id DESC").fetchall()]
            reply_counts = {
                int(r["ticket_id"]): int(r["cnt"])
                for r in conn.execute("SELECT ticket_id, COUNT(*) AS cnt FROM support_ticket_replies GROUP BY ticket_id").fetchall()
            }
            summary = {
                "total": len(all_rows),
                "open": sum(1 for r in all_rows if r["status"] == "OPEN"),
                "in_progress": sum(1 for r in all_rows if r["status"] == "IN_PROGRESS"),
                "resolved": sum(1 for r in all_rows if r["status"] == "RESOLVED"),
                "closed": sum(1 for r in all_rows if r["status"] == "CLOSED"),
                "unanswered": sum(1 for r in all_rows if reply_counts.get(int(r["id"]), 0) == 0),
            }

            q_low = (q or "").strip().lower()
            st_up = (status_filter or "").strip().upper()
            cat_low = (category_filter or "").strip().lower()
            filtered = []
            for r in all_rows:
                if st_up and r["status"].upper() != st_up:
                    continue
                if cat_low and r["category"].lower() != cat_low:
                    continue
                if date_from is not None and float(r["created_at"]) < date_from:
                    continue
                if date_to is not None and float(r["created_at"]) > date_to:
                    continue
                if q_low and not (
                    q_low in r["ticket_code"].lower()
                    or q_low in r["email"].lower()
                    or q_low in r["subject"].lower()
                ):
                    continue
                r["reply_count"] = reply_counts.get(int(r["id"]), 0)
                filtered.append(r)

            if (sort or "").strip().lower() == "oldest":
                filtered.sort(key=lambda x: float(x["created_at"]))

            safe_size = max(1, min(100, int(page_size)))
            safe_page = max(1, int(page))
            start = (safe_page - 1) * safe_size
            paged = filtered[start : start + safe_size]

            for t in paged:
                replies = conn.execute(
                    "SELECT id, sender_role, sender_email, message, created_at FROM support_ticket_replies WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
                t["replies"] = [dict(rep) for rep in replies]

            return {
                "summary": summary,
                "tickets": paged,
                "total_filtered": len(filtered),
                "page": safe_page,
                "page_size": safe_size,
            }

    def admin_get_support_ticket(self, ticket_code: str) -> Tuple[bool, Dict[str, Any]]:
        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                "SELECT * FROM support_tickets WHERE ticket_code = ?",
                (ticket_code.strip().upper(),),
            ).fetchone()
            if not row:
                return False, {"error": "Support ticket not found."}
            t = dict(row)
            user_row = conn.execute(
                """
                SELECT u.email, u.display_name, u.email_verified, u.account_status, u.created_at,
                       COALESCE(sub.plan_id, 'free_standard') AS plan_id,
                       COALESCE(sub.tier, 'FREE') AS tier,
                       COALESCE(sub.status, 'FREE') AS subscription_status
                FROM users u LEFT JOIN subscriptions sub ON sub.user_id = u.id
                WHERE u.id = ?
                """,
                (t["user_id"],),
            ).fetchone()
            t["customer"] = dict(user_row) if user_row else {"email": t["email"]}
            t["replies"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, sender_role, sender_email, message, created_at FROM support_ticket_replies WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
            ]
            t["status_history"] = [
                dict(h)
                for h in conn.execute(
                    "SELECT old_status, new_status, changed_by, created_at FROM support_ticket_status_history WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
            ]
            t["internal_notes"] = [
                dict(n)
                for n in conn.execute(
                    "SELECT id, admin_username, note, created_at FROM support_ticket_notes WHERE ticket_id = ? ORDER BY id ASC",
                    (t["id"],),
                ).fetchall()
            ]
            return True, t

    def admin_add_support_note(
        self,
        ticket_code: str,
        note: str,
        admin_username: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        clean_note = (note or "").strip()
        if not clean_note:
            return False, {"error": "Internal note cannot be empty."}
        with self.db._lock, self.db._connect() as conn:
            row = conn.execute("SELECT * FROM support_tickets WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
            if not row:
                return False, {"error": "Support ticket not found."}
            conn.execute(
                "INSERT INTO support_ticket_notes(ticket_id, admin_username, note, created_at) VALUES (?, ?, ?, ?)",
                (row["id"], admin_username, clean_note[:2000], now),
            )
            conn.execute("UPDATE support_tickets SET updated_at = ? WHERE id = ?", (now, row["id"]))
            self._audit(conn, row["email"], "ADMIN_SUPPORT_NOTE", f"ticket={row['ticket_code']} by={admin_username}", now)
            conn.commit()
            return True, {"ticket_code": row["ticket_code"], "noted_at": now}

    def admin_reply_support_ticket(
        self,
        ticket_code: str,
        message: str,
        new_status: str,
        admin_username: str,
        idempotency_key: str = "",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        clean_msg = (message or "").strip()
        if not clean_msg:
            return False, {"error": "Reply message cannot be empty."}
        clean_status = (new_status or "IN_PROGRESS").strip().upper()
        if clean_status not in self.SUPPORT_TICKET_STATUSES:
            return False, {"error": f"Invalid status. Must be one of {self.SUPPORT_TICKET_STATUSES}."}
        clean_idem = (idempotency_key or "").strip()[:80]

        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                "SELECT * FROM support_tickets WHERE ticket_code = ?",
                (ticket_code.strip().upper(),),
            ).fetchone()
            if not row:
                return False, {"error": "Support ticket not found."}
            if clean_idem:
                dup = conn.execute(
                    "SELECT id FROM support_ticket_replies WHERE ticket_id = ? AND idempotency_key = ?",
                    (row["id"], clean_idem),
                ).fetchone()
                if dup:
                    return True, {"ticket_code": row["ticket_code"], "status": row["status"], "duplicate_ignored": True}
            conn.execute(
                """
                INSERT INTO support_ticket_replies(ticket_id, sender_role, sender_email, message, idempotency_key, created_at)
                VALUES (?, 'ADMIN', ?, ?, ?, ?)
                """,
                (row["id"], admin_username, clean_msg[:2000], clean_idem, now),
            )
            old_status = row["status"]
            if old_status != clean_status:
                conn.execute(
                    """
                    INSERT INTO support_ticket_status_history(ticket_id, old_status, new_status, changed_by, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (row["id"], old_status, clean_status, admin_username, now),
                )
            conn.execute(
                "UPDATE support_tickets SET status = ?, updated_at = ? WHERE id = ?",
                (clean_status, now, row["id"]),
            )
            self._audit(conn, row["email"], "ADMIN_SUPPORT_REPLY", f"ticket={row['ticket_code']} status={clean_status} by={admin_username}", now)
            conn.commit()
            return True, {"ticket_code": row["ticket_code"], "status": clean_status, "replied_at": now}
