"""
BI Antivirus - Razorpay UPI/Card Payment Integration, 6-State Subscription Lifecycle,
Duplicate-Protected Webhooks, and Audited Admin Subscription Management.

Distribution Policy Note:
- Google Play Store builds must follow Google Play Billing / India alternative-billing policies.
- Direct APK / Windows channels use Razorpay only after owner pricing & legal confirmation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("bi_antivirus.backend.subscriptions")

SUBSCRIPTION_STATUSES = ("FREE", "PENDING", "ACTIVE", "PAST_DUE", "CANCELLED", "EXPIRED")
SUPPORTED_PAYMENT_METHODS = ("UPI", "CARD", "NETBANKING")
SUPPORTED_GATEWAYS = ("razorpay", "cashfree")
SUPPORTED_PLATFORMS = ("android", "web", "ios")
DEFAULT_GRACE_PERIOD_SECONDS = 3 * 86400
RENEWAL_REMINDER_WINDOW_SECONDS = 7 * 86400

RAZORPAY_PAYMENT_LINK_CATALOG: Dict[str, Dict[str, Any]] = {
    "trial_7d": {
        "plan_id": "trial_7d",
        "name": "BI Antivirus 7-Day Paid Trial",
        "tier": "PREMIUM",
        "amount_paise": 100,
        "price_display": "₹1",
        "currency": "INR",
        "duration_days": 7,
        "billing_period": "7_DAYS_TRIAL",
        "payment_link_id": "aAOKXgPb",
        "razorpay_plink_id": "plink_UIekMu2a6rxwCX",
        "payment_link_url": "https://rzp.io/rzp/aAOKXgPb",
        "is_trial": True,
    },
    "premium_monthly": {
        "plan_id": "premium_monthly",
        "name": "BI Antivirus Premium (Monthly)",
        "tier": "PREMIUM",
        "amount_paise": 9900,
        "price_display": "₹99",
        "currency": "INR",
        "duration_days": 30,
        "billing_period": "MONTHLY",
        "payment_link_id": "YLdek4E",
        "razorpay_plink_id": "plink_UIdLCR9EjgYfZC",
        "payment_link_url": "https://rzp.io/rzp/YLdek4E",
        "is_trial": False,
    },
    "premium_3_months": {
        "plan_id": "premium_3_months",
        "name": "BI Antivirus Premium (3 Months)",
        "tier": "PREMIUM",
        "amount_paise": 24900,
        "price_display": "₹249",
        "currency": "INR",
        "duration_days": 90,
        "billing_period": "3_MONTHS",
        "payment_link_id": "M3uHlvi",
        "razorpay_plink_id": "plink_UIeljr5sSUUu13",
        "payment_link_url": "https://rzp.io/rzp/M3uHlvi",
        "is_trial": False,
    },
    "premium_6_months": {
        "plan_id": "premium_6_months",
        "name": "BI Antivirus Premium (6 Months)",
        "tier": "PREMIUM",
        "amount_paise": 39900,
        "price_display": "₹399",
        "currency": "INR",
        "duration_days": 180,
        "billing_period": "6_MONTHS",
        "payment_link_id": "hHD7XNK",
        "razorpay_plink_id": "plink_UIemRherh4XV6H",
        "payment_link_url": "https://rzp.io/rzp/hHD7XNK",
        "is_trial": False,
    },
}


class CashfreeAdapter:
    """Backup Cashfree PG REST & HMAC webhook adapter (credentials via env vars only)."""

    def __init__(
        self,
        app_id: Optional[str] = None,
        secret_key: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        api_base: Optional[str] = None,
    ):
        self.app_id = (app_id if app_id is not None else os.environ.get("BI_CASHFREE_APP_ID", "")).strip()
        self.secret_key = (secret_key if secret_key is not None else os.environ.get("BI_CASHFREE_SECRET_KEY", "")).strip()
        self.webhook_secret = (
            webhook_secret if webhook_secret is not None else os.environ.get("BI_CASHFREE_WEBHOOK_SECRET", "")
        ).strip()
        self.api_base = (api_base or os.environ.get("BI_CASHFREE_API_BASE", "https://sandbox.cashfree.com/pg")).strip().rstrip("/")

    def is_configured(self) -> bool:
        return bool(self.app_id and self.secret_key)

    def create_order(
        self,
        order_id: str,
        amount_inr: float,
        currency: str,
        customer_id: str,
        customer_email: str,
    ) -> Tuple[bool, Dict[str, Any]]:
        if not self.is_configured():
            return False, {"error": "Cashfree credentials are not configured on backend."}
        payload = {
            "order_id": order_id,
            "order_amount": round(amount_inr, 2),
            "order_currency": currency,
            "customer_details": {
                "customer_id": customer_id,
                "customer_email": customer_email,
            },
        }
        req = urllib.request.Request(
            f"{self.api_base}/orders",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "x-client-id": self.app_id,
                "x-client-secret": self.secret_key,
                "x-api-version": "2023-08-01",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            logger.warning("Cashfree order creation failed: %s", type(exc).__name__)
            return False, {"error": "Unable to initialize Cashfree payment order."}

    def verify_webhook_signature(self, raw_body: bytes, signature_header: str, timestamp_header: str = "") -> bool:
        if not self.webhook_secret or not signature_header:
            return False
        signed_payload = (timestamp_header.encode("utf-8") + raw_body) if timestamp_header else raw_body
        digest = hmac.new(self.webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).digest()
        expected_b64 = base64.b64encode(digest).decode("ascii")
        expected_hex = digest.hex()
        provided = signature_header.strip()
        return hmac.compare_digest(expected_b64, provided) or hmac.compare_digest(expected_hex, provided.lower())


class RazorpayAdapter:
    """Server-side Razorpay REST & HMAC signature adapter (credentials via env vars only)."""

    def __init__(
        self,
        key_id: Optional[str] = None,
        key_secret: Optional[str] = None,
        webhook_secret: Optional[str] = None,
    ):
        self.key_id = (key_id if key_id is not None else os.environ.get("BI_RAZORPAY_KEY_ID", "")).strip()
        self.key_secret = (key_secret if key_secret is not None else os.environ.get("BI_RAZORPAY_KEY_SECRET", "")).strip()
        self.webhook_secret = (
            webhook_secret if webhook_secret is not None else os.environ.get("BI_RAZORPAY_WEBHOOK_SECRET", "")
        ).strip()

    def is_configured(self) -> bool:
        return bool(self.key_id and self.key_secret)

    def create_order(self, amount_paise: int, currency: str, receipt: str, notes: Dict[str, str]) -> Tuple[bool, Dict[str, Any]]:
        if not self.is_configured():
            return False, {"error": "Razorpay credentials (BI_RAZORPAY_KEY_ID / BI_RAZORPAY_KEY_SECRET) are not configured."}
        if amount_paise <= 0:
            return False, {"error": "Order amount must be greater than zero."}

        auth_b64 = base64.b64encode(f"{self.key_id}:{self.key_secret}".encode("utf-8")).decode("ascii")
        payload = json.dumps(
            {
                "amount": int(amount_paise),
                "currency": currency,
                "receipt": receipt[:40],
                "notes": notes,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.razorpay.com/v1/orders",
            data=payload,
            headers={
                "Authorization": f"Basic {auth_b64}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return True, data
        except urllib.error.HTTPError as exc:
            logger.warning("Razorpay order creation HTTP %s", exc.code)
            return False, {"error": f"Payment gateway rejected order (HTTP {exc.code})."}
        except Exception as exc:
            logger.warning("Razorpay order creation failed: %s", type(exc).__name__)
            return False, {"error": "Payment gateway temporarily unavailable."}

    def create_payment_link(
        self,
        amount_paise: int,
        currency: str,
        description: str,
        reference_id: str,
        customer_email: str,
        notes: Dict[str, str],
    ) -> Tuple[bool, Dict[str, Any]]:
        """Create a fresh per-user Razorpay Payment Link via POST /v1/payment_links."""
        if not self.is_configured():
            return False, {"error": "Razorpay API credentials are not configured."}
        auth_b64 = base64.b64encode(f"{self.key_id}:{self.key_secret}".encode("utf-8")).decode("ascii")
        payload = json.dumps(
            {
                "amount": int(amount_paise),
                "currency": currency,
                "description": description[:120],
                "reference_id": reference_id[:40],
                "customer": {"email": customer_email},
                "notify": {"email": False, "sms": False},
                "notes": notes,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.razorpay.com/v1/payment_links",
            data=payload,
            headers={
                "Authorization": f"Basic {auth_b64}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            logger.warning("Razorpay payment_link creation HTTP %s", exc.code)
            return False, {"error": f"Payment gateway rejected payment link (HTTP {exc.code})."}
        except Exception as exc:
            logger.warning("Razorpay payment_link creation failed: %s", type(exc).__name__)
            return False, {"error": "Payment gateway temporarily unavailable."}

    def verify_checkout_signature(self, order_id: str, payment_id: str, signature: str) -> bool:
        if not self.key_secret or not order_id or not payment_id or not signature:
            return False
        msg = f"{order_id}|{payment_id}".encode("utf-8")
        expected = hmac.new(self.key_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature.strip().lower())

    def verify_webhook_signature(self, raw_body: bytes, signature_header: str) -> bool:
        if not self.webhook_secret or not signature_header:
            return False
        expected = hmac.new(self.webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header.strip().lower())


class SubscriptionPaymentService:
    """Manages 6-state subscriptions, Razorpay UPI/Card orders, webhooks, refunds, and Admin operations."""

    def __init__(
        self,
        account_service: Any,
        razorpay: Optional[RazorpayAdapter] = None,
        cashfree: Optional[CashfreeAdapter] = None,
        grace_period_seconds: Optional[int] = None,
    ):
        self.accounts = account_service
        self.db = account_service.db
        self.razorpay = razorpay or RazorpayAdapter()
        self.cashfree = cashfree or CashfreeAdapter()
        self.grace_period_seconds = (
            grace_period_seconds
            if grace_period_seconds is not None
            else int(os.environ.get("BI_GRACE_PERIOD_SECONDS", str(DEFAULT_GRACE_PERIOD_SECONDS)))
        )

    @staticmethod
    def is_live_payments_enabled() -> bool:
        return os.environ.get("BI_PAYMENTS_LIVE_ENABLED", "0").strip() == "1"

    @staticmethod
    def is_international_approved() -> bool:
        return os.environ.get("BI_INTERNATIONAL_PAYMENTS_APPROVED", "0").strip() == "1"

    def get_payment_gateway_capabilities(self) -> Dict[str, Any]:
        return {
            "primary_gateway": "razorpay",
            "backup_gateway": "cashfree",
            "razorpay_configured": self.razorpay.is_configured(),
            "webhook_secret_configured": bool(self.razorpay.webhook_secret),
            "cashfree_configured": self.cashfree.is_configured(),
            "live_payments_enabled": self.is_live_payments_enabled(),
            "autopay_enabled": False,
            "international_payments_approved": self.is_international_approved(),
            "supported_methods": list(SUPPORTED_PAYMENT_METHODS),
            "supported_platforms": list(SUPPORTED_PLATFORMS),
            "status": "PENDING_OWNER_APPROVAL" if not self.is_live_payments_enabled() else "ACTIVE",
        }

    def _log_sub_event(self, conn, user_id: int, email: str, event_type: str, status: str, details: str, now: float) -> None:
        conn.execute(
            """
            INSERT INTO subscription_events(user_id, email, event_type, status, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, email, event_type, status, details, now),
        )

    def get_configurable_plans(self) -> List[Dict[str, Any]]:
        """Return Free Plan + configurable Premium plans (proposed prices stay inactive until owner-confirmed)."""
        plans: List[Dict[str, Any]] = [
            {
                "plan_id": "free_standard",
                "name": "BI Antivirus Free Plan",
                "tier": "FREE",
                "active": True,
                "pricing_confirmed": True,
                "price_paise": 0,
                "price_display": "Free",
                "billing_period": "ONGOING",
                "benefits": [
                    "Essential Antivirus & App Security Scanning",
                    "Trusted Developer Certificate Verification",
                    "Privacy Auditor, Wi-Fi Security & Quarantine Vault",
                ],
            }
        ]
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute("SELECT * FROM admin_plan_configs ORDER BY plan_id").fetchall()
            if rows:
                for r in rows:
                    plans.append(
                        {
                            "plan_id": r["plan_id"],
                            "name": r["name"],
                            "tier": "PREMIUM",
                            "active": bool(r["active"]),
                            "pricing_confirmed": bool(r["pricing_confirmed"]),
                            "price_paise": r["price_paise"],
                            "price_display": f"INR {r['price_paise'] // 100}" if (r["pricing_confirmed"] and r["price_paise"]) else None,
                            "billing_period": r["billing_period"],
                            "benefits": [
                                "Advanced Scanning & Full Storage/Archive Deep Inspection",
                                "Priority Signed Threat Intelligence & Telemetry History",
                                "Subscription & Payment Receipt Management",
                            ],
                        }
                    )
                return plans

        # Approved display catalog (checkout remains disabled while BI_PAYMENTS_LIVE_ENABLED=0)
        plans.extend(
            [
                {
                    "plan_id": "premium_monthly",
                    "name": "BI Antivirus Premium (Monthly)",
                    "tier": "PREMIUM",
                    "active": False,
                    "checkout_enabled": False,
                    "pricing_confirmed": True,
                    "payment_gateway_status": "DISABLED_BY_CONFIG",
                    "original_price_paise": 14900,
                    "price_paise": 9900,
                    "original_price_display": "₹149",
                    "price_display": "₹99",
                    "duration_label": "1 month",
                    "billing_period": "MONTHLY",
                    "benefits": [
                        "Web & Link Shield, QR Threat Scanner & OEM Background Shield",
                        "Rocket Boost Optimizer & Performance Center",
                        "Unlimited Core Antivirus + Priority Signed Threat Intelligence",
                    ],
                },
                {
                    "plan_id": "premium_3_months",
                    "name": "BI Antivirus Premium (3 Months)",
                    "tier": "PREMIUM",
                    "active": False,
                    "checkout_enabled": False,
                    "pricing_confirmed": True,
                    "payment_gateway_status": "DISABLED_BY_CONFIG",
                    "original_price_paise": 39900,
                    "price_paise": 24900,
                    "original_price_display": "₹399",
                    "price_display": "₹249",
                    "duration_label": "3 months",
                    "billing_period": "QUARTERLY",
                    "benefits": [
                        "All Premium Security & Optimization Modules for 3 months",
                        "Unlimited Core Antivirus + Priority Signed Threat Intelligence",
                        "No automatic renewal activated",
                    ],
                },
                {
                    "plan_id": "premium_6_months",
                    "name": "BI Antivirus Premium (6 Months)",
                    "tier": "PREMIUM",
                    "active": False,
                    "checkout_enabled": False,
                    "pricing_confirmed": True,
                    "payment_gateway_status": "DISABLED_BY_CONFIG",
                    "original_price_paise": 79900,
                    "price_paise": 49900,
                    "original_price_display": "₹799",
                    "price_display": "₹499",
                    "duration_label": "6 months",
                    "billing_period": "SEMI_ANNUAL",
                    "benefits": [
                        "All Premium Security & Optimization Modules for 6 months",
                        "Unlimited Core Antivirus + Priority Signed Threat Intelligence",
                        "No automatic renewal activated",
                    ],
                },
                {
                    "plan_id": "premium_7day_trial",
                    "name": "7-Day Paid Trial",
                    "tier": "PREMIUM",
                    "active": False,
                    "checkout_enabled": False,
                    "pricing_confirmed": True,
                    "is_paid_trial": True,
                    "payment_gateway_status": "DISABLED_BY_CONFIG",
                    "original_price_paise": None,
                    "price_paise": 100,
                    "original_price_display": None,
                    "price_display": "₹1",
                    "duration_label": "7 days",
                    "billing_period": "TRIAL_7_DAYS",
                    "benefits": [
                        "Paid 7-day trial access to all Premium security tools (not a ₹0 free trial)",
                        "Payment gateway disabled pending owner activation",
                    ],
                },
            ]
        )
        return plans

    def get_user_subscription_state(self, session_token: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}

        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                """
                SELECT sub.*, u.id AS uid, u.account_status
                FROM users u
                LEFT JOIN subscriptions sub ON sub.user_id = u.id
                WHERE u.email = ?
                """,
                (prof["email"],),
            ).fetchone()
            if not row:
                return False, {"error": "Account not found."}
            if row["account_status"] == "SUSPENDED":
                return False, {"error": "Account is suspended."}

            status = row["status"] or "FREE"
            tier = row["tier"] or "FREE"
            plan_id = row["plan_id"] or "free_standard"
            if tier == "FREE" and status == "ACTIVE":
                status = "FREE"
            expires_at = float(row["expires_at"] or 0.0)
            grace_until = float(row["grace_until"] or 0.0)
            cancel_at_end = bool(row["cancel_at_period_end"] or 0)

            # Timezone-safe UTC expiry & grace transition
            if status in ("ACTIVE", "CANCELLED") and expires_at > 0.0 and now > expires_at:
                status = "EXPIRED"
                tier = "FREE"
                plan_id = "free_standard"
                conn.execute(
                    "UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'EXPIRED' WHERE user_id = ?",
                    (row["uid"],),
                )
                self._log_sub_event(conn, row["uid"], prof["email"], "SUBSCRIPTION_EXPIRED", "EXPIRED", "Paid period ended; downgraded to FREE", now)
                conn.commit()
            elif status == "PAST_DUE" and grace_until > 0.0 and now > grace_until:
                status = "EXPIRED"
                tier = "FREE"
                plan_id = "free_standard"
                conn.execute(
                    "UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'EXPIRED' WHERE user_id = ?",
                    (row["uid"],),
                )
                self._log_sub_event(conn, row["uid"], prof["email"], "GRACE_EXPIRED", "EXPIRED", "Grace period ended; downgraded to FREE", now)
                conn.commit()

            entitled_premium = (tier == "PREMIUM") and (status in ("ACTIVE", "CANCELLED", "PAST_DUE"))
            reminder_due = bool(
                entitled_premium and not cancel_at_end and expires_at > 0.0 and (expires_at - now) <= RENEWAL_REMINDER_WINDOW_SECONDS
            )

            return True, {
                "email": prof["email"],
                "plan_id": plan_id,
                "tier": "PREMIUM" if entitled_premium else "FREE",
                "status": status,
                "entitled_premium": entitled_premium,
                "expires_at": expires_at,
                "cancel_at_period_end": cancel_at_end,
                "renewal_reminder_due": reminder_due,
            }

    def create_razorpay_order(
        self,
        session_token: str,
        plan_id: str,
        payment_method: str = "UPI",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        if not self.is_live_payments_enabled():
            return False, {
                "error": "Payments are currently disabled pending owner approval.",
                "payments_enabled": False,
                "autopay_enabled": False,
            }
        now = now_ts if now_ts is not None else time.time()
        method = (payment_method or "").strip().upper()
        if method not in SUPPORTED_PAYMENT_METHODS:
            return False, {"error": "Unsupported payment method. Use UPI, CARD, or NETBANKING."}

        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}

        plans = {p["plan_id"]: p for p in self.get_configurable_plans()}
        plan = plans.get(plan_id)
        if not plan or plan["tier"] != "PREMIUM" or not plan.get("active") or not plan.get("pricing_confirmed"):
            return False, {"error": "Selected Premium plan is inactive or awaiting owner pricing confirmation."}

        amount_paise = int(plan["price_paise"] or 0)
        if amount_paise <= 0:
            return False, {"error": "Plan pricing is not configured."}

        receipt = f"bi_{secrets.token_hex(6)}"
        ok_gw, gw_res = self.razorpay.create_order(
            amount_paise=amount_paise,
            currency="INR",
            receipt=receipt,
            notes={"email": prof["email"], "plan_id": plan_id, "method": method},
        )
        if not ok_gw:
            return False, gw_res

        order_id = gw_res.get("id", "")
        with self.db._lock, self.db._connect() as conn:
            uid = conn.execute("SELECT id FROM users WHERE email = ?", (prof["email"],)).fetchone()["id"]
            conn.execute(
                """
                INSERT INTO payments(order_id, payment_id, user_id, email, plan_id, amount_paise, currency, method, status, receipt_id, created_at, updated_at)
                VALUES (?, '', ?, ?, ?, ?, 'INR', ?, 'CREATED', ?, ?, ?)
                """,
                (order_id, uid, prof["email"], plan_id, amount_paise, method, receipt, now, now),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at, cancel_at_period_end, grace_until)
                VALUES (?, ?, 'FREE', 'PENDING', ?, 0, 0, 0)
                """,
                (uid, plan_id, now),
            )
            self._log_sub_event(conn, uid, prof["email"], "ORDER_CREATED", "PENDING", f"order={order_id} method={method}", now)
            conn.commit()

        return True, {
            "order_id": order_id,
            "amount_paise": amount_paise,
            "currency": "INR",
            "method": method,
            "receipt": receipt,
            "razorpay_key_id": self.razorpay.key_id,
        }

    def create_payment_order(
        self,
        session_token: str,
        plan_id: str,
        payment_method: str = "UPI",
        gateway: str = "razorpay",
        payment_type: str = "SUBSCRIPTION",
        currency: str = "INR",
        client_platform: str = "android",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Unified multi-platform (Android/Web/iOS) payment order router (Primary: Razorpay, Backup: Cashfree)."""
        if not self.is_live_payments_enabled():
            return False, {
                "error": "Payments are currently disabled pending owner approval.",
                "payments_enabled": False,
                "autopay_enabled": False,
            }
        clean_currency = (currency or "INR").strip().upper()
        if clean_currency != "INR" and not self.is_international_approved():
            return False, {"error": "International payments require gateway approval and RBI/FEMA compliance."}
        clean_platform = (client_platform or "android").strip().lower()
        if clean_platform not in SUPPORTED_PLATFORMS:
            return False, {"error": "Unsupported client platform."}
        clean_gw = (gateway or "razorpay").strip().lower()
        if clean_gw not in SUPPORTED_GATEWAYS:
            return False, {"error": "Unsupported payment gateway. Use razorpay or cashfree."}
        if clean_gw == "razorpay":
            ok, res = self.create_razorpay_order(session_token, plan_id, payment_method, now_ts=now_ts)
            if ok:
                res["gateway"] = "razorpay"
                res["payment_type"] = payment_type.upper()
                res["client_platform"] = clean_platform
            return ok, res

        # Backup gateway: Cashfree
        now = now_ts if now_ts is not None else time.time()
        method = (payment_method or "").strip().upper()
        if method not in SUPPORTED_PAYMENT_METHODS:
            return False, {"error": "Unsupported payment method. Use UPI, CARD, or NETBANKING."}
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}
        plans = {p["plan_id"]: p for p in self.get_configurable_plans()}
        plan = plans.get(plan_id)
        if not plan or plan["tier"] != "PREMIUM" or not plan.get("active") or not plan.get("pricing_confirmed"):
            return False, {"error": "Selected Premium plan is inactive or awaiting owner pricing confirmation."}
        amount_paise = int(plan["price_paise"] or 0)
        order_id = f"cf_ord_{secrets.token_hex(8)}"
        receipt = f"bi_{secrets.token_hex(6)}"
        with self.db._lock, self.db._connect() as conn:
            uid = conn.execute("SELECT id FROM users WHERE email = ?", (prof["email"],)).fetchone()["id"]
            ok_gw, gw_res = self.cashfree.create_order(
                order_id=order_id,
                amount_inr=amount_paise / 100.0,
                currency=clean_currency,
                customer_id=f"user_{uid}",
                customer_email=prof["email"],
            )
            if not ok_gw:
                return False, gw_res
            conn.execute(
                """
                INSERT INTO payments(order_id, payment_id, user_id, email, plan_id, amount_paise, currency, method, status, receipt_id, created_at, updated_at)
                VALUES (?, '', ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
                """,
                (order_id, uid, prof["email"], plan_id, amount_paise, clean_currency, method, receipt, now, now),
            )
            conn.commit()
        return True, {
            "gateway": "cashfree",
            "order_id": order_id,
            "amount_paise": amount_paise,
            "currency": clean_currency,
            "method": method,
            "payment_type": payment_type.upper(),
            "client_platform": clean_platform,
            "receipt": receipt,
            "payment_session_id": gw_res.get("payment_session_id", ""),
        }

    def get_invoice_details(self, session_token: str, order_id: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        prof = self.accounts.get_profile(session_token, now_ts=now_ts)
        if not prof:
            return False, {"error": "Authentication required."}
        with self.db._lock, self.db._connect() as conn:
            pay = conn.execute("SELECT * FROM payments WHERE order_id = ? AND email = ?", (order_id, prof["email"])).fetchone()
            if not pay:
                return False, {"error": "Invoice not found."}
            return True, {
                "invoice_number": pay["receipt_id"] or pay["order_id"],
                "order_id": pay["order_id"],
                "payment_id": pay["payment_id"],
                "email": pay["email"],
                "plan_id": pay["plan_id"],
                "amount_paise": pay["amount_paise"],
                "currency": pay["currency"],
                "method": pay["method"],
                "status": pay["status"],
                "issued_at": pay["created_at"],
            }

    def process_cashfree_webhook(
        self,
        raw_body: bytes,
        signature_header: str,
        timestamp_header: str = "",
        event_id: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        if not self.cashfree.verify_webhook_signature(raw_body, signature_header, timestamp_header):
            return False, {"error": "Invalid Cashfree webhook signature."}
        payload = json.loads(raw_body.decode("utf-8"))
        resolved_event_id = (event_id or payload.get("id") or payload.get("data", {}).get("order", {}).get("order_id") or "").strip()
        if not resolved_event_id:
            return False, {"error": "Missing webhook event ID."}
        event_type = payload.get("type", "")
        order_id = payload.get("data", {}).get("order", {}).get("order_id", "")
        payment_id = str(payload.get("data", {}).get("payment", {}).get("cf_payment_id", ""))
        with self.db._lock, self.db._connect() as conn:
            if conn.execute("SELECT event_id FROM webhook_events WHERE event_id = ?", (resolved_event_id,)).fetchone():
                return True, {"duplicate": True, "event_id": resolved_event_id}
            conn.execute("INSERT INTO webhook_events(event_id, event_type, processed_at) VALUES (?, ?, ?)", (resolved_event_id, event_type, now))
            conn.commit()
        if event_type == "PAYMENT_SUCCESS_WEBHOOK" and order_id:
            return self._activate_paid_order(order_id=order_id, payment_id=payment_id, expected_email=None, now=now)
        elif event_type == "REFUND_STATUS_WEBHOOK" and order_id:
            refund_amt = payload.get("data", {}).get("refund", {}).get("refund_amount")
            with self.db._lock, self.db._connect() as conn:
                pay = conn.execute("SELECT * FROM payments WHERE order_id = ?", (order_id,)).fetchone()
                if pay:
                    refund_paise = int(round(float(refund_amt) * 100)) if refund_amt is not None else int(pay["amount_paise"])
                    if 0 < refund_paise < int(pay["amount_paise"]):
                        conn.execute("UPDATE payments SET status = 'PARTIALLY_REFUNDED', updated_at = ? WHERE id = ?", (now, pay["id"]))
                        self._log_sub_event(conn, pay["user_id"], pay["email"], "CASHFREE_PARTIAL_REFUND", "ACTIVE", f"order={order_id} amount={refund_paise}", now)
                        conn.commit()
                        return True, {"handled": event_type, "partial_refund": True, "refund_amount_paise": refund_paise}
                    conn.execute("UPDATE payments SET status = 'REFUNDED', updated_at = ? WHERE id = ?", (now, pay["id"]))
                    conn.execute(
                        "UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'EXPIRED', expires_at = 0 WHERE user_id = ?",
                        (pay["user_id"],),
                    )
                    self._log_sub_event(conn, pay["user_id"], pay["email"], "CASHFREE_REFUND", "EXPIRED", f"order={order_id}", now)
                    conn.commit()
            return True, {"handled": event_type, "downgraded": True, "status": "EXPIRED"}
        return True, {"handled": event_type, "order_id": order_id}

    def verify_cashfree_checkout(
        self,
        session_token: str,
        order_id: str,
        payment_id: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Server-side Cashfree order verification (never trusts client status)."""
        now = now_ts if now_ts is not None else time.time()
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}
        if not self.cashfree.is_configured():
            return False, {"error": "Cashfree credentials are not configured on backend."}
        req = urllib.request.Request(
            f"{self.cashfree.api_base}/orders/{order_id}",
            headers={
                "x-client-id": self.cashfree.app_id,
                "x-client-secret": self.cashfree.secret_key,
                "x-api-version": "2023-08-01",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                gw_order = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return False, {"error": "Unable to verify Cashfree order status."}
        if str(gw_order.get("order_status", "")).upper() != "PAID":
            return False, {"error": "Cashfree order is not paid yet."}
        gw_amt_paise = int(round(float(gw_order.get("order_amount", 0)) * 100)) if gw_order.get("order_amount") is not None else None
        gw_cur = gw_order.get("order_currency")
        return self._activate_paid_order(
            order_id=order_id,
            payment_id=payment_id,
            expected_email=prof["email"],
            now=now,
            expected_amount_paise=gw_amt_paise,
            expected_currency=str(gw_cur) if gw_cur else None,
        )

    def verify_razorpay_checkout(
        self,
        session_token: str,
        order_id: str,
        payment_id: str,
        signature: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}

        if not self.razorpay.verify_checkout_signature(order_id, payment_id, signature):
            with self.db._lock, self.db._connect() as conn:
                conn.execute(
                    "UPDATE payments SET status = 'FAILED', updated_at = ? WHERE order_id = ? AND email = ?",
                    (now, order_id, prof["email"]),
                )
                conn.commit()
            return False, {"error": "Payment signature verification failed. Premium not activated."}

        return self._activate_paid_order(order_id=order_id, payment_id=payment_id, expected_email=prof["email"], now=now)

    def _activate_paid_order(
        self,
        order_id: str,
        payment_id: str,
        expected_email: Optional[str],
        now: float,
        expected_amount_paise: Optional[int] = None,
        expected_currency: Optional[str] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        plans = {p["plan_id"]: p for p in self.get_configurable_plans()}
        with self.db._lock, self.db._connect() as conn:
            pay = conn.execute("SELECT * FROM payments WHERE order_id = ?", (order_id,)).fetchone()
            if not pay:
                return False, {"error": "Order not found."}
            if expected_email and pay["email"] != expected_email:
                return False, {"error": "Order does not belong to current account."}
            if int(pay["amount_paise"] or 0) <= 0:
                return False, {"error": "Invalid order amount."}
            if expected_amount_paise is not None and int(expected_amount_paise) != int(pay["amount_paise"]):
                return False, {"error": "Payment amount mismatch."}
            if expected_currency is not None and str(expected_currency).upper() != str(pay["currency"]).upper():
                return False, {"error": "Payment currency mismatch."}
            if pay["status"] == "PAID":
                # Idempotent: prevent duplicate Premium activation
                return True, {"status": "ACTIVE", "tier": "PREMIUM", "duplicate_ignored": True}

            plan = plans.get(pay["plan_id"], {})
            catalog_entry = RAZORPAY_PAYMENT_LINK_CATALOG.get(pay["plan_id"], {})
            if catalog_entry.get("duration_days"):
                duration = int(catalog_entry["duration_days"]) * 86400
            elif plan.get("billing_period") == "YEARLY":
                duration = 365 * 86400
            else:
                duration = 30 * 86400

            existing_sub = conn.execute("SELECT tier, status, expires_at FROM subscriptions WHERE user_id = ?", (pay["user_id"],)).fetchone()
            base_ts = now
            if existing_sub and existing_sub["tier"] == "PREMIUM" and existing_sub["status"] in ("ACTIVE", "CANCELLED"):
                existing_exp = float(existing_sub["expires_at"] or 0.0)
                if existing_exp > now:
                    base_ts = existing_exp
            expires_at = base_ts + duration

            dur_days = int(catalog_entry.get("duration_days") or (365 if plan.get("billing_period") == "YEARLY" else 30))
            actual_amt = int(expected_amount_paise if expected_amount_paise is not None else pay["amount_paise"])
            conn.execute(
                """
                UPDATE payments
                SET payment_id = ?, status = 'PAID', webhook_status = 'VERIFIED',
                    reconciliation_status = 'VERIFIED', duration_days = ?, actual_amount_paise = ?,
                    paid_at = ?, activated_at = ?, expires_at = ?, verified_at = ?, updated_at = ?
                WHERE order_id = ?
                """,
                (payment_id, dur_days, actual_amt, now, now, expires_at, now, now, order_id),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at, cancel_at_period_end, grace_until)
                VALUES (?, ?, 'PREMIUM', 'ACTIVE', ?, ?, 0, ?)
                """,
                (pay["user_id"], pay["plan_id"], now, expires_at, expires_at + self.grace_period_seconds),
            )
            self._log_sub_event(
                conn, pay["user_id"], pay["email"], "PAYMENT_CAPTURED", "ACTIVE", f"order={order_id} payment={payment_id}", now
            )
            conn.commit()
            return True, {
                "status": "ACTIVE",
                "tier": "PREMIUM",
                "plan_id": pay["plan_id"],
                "expires_at": expires_at,
                "receipt_id": pay["receipt_id"],
            }

    @staticmethod
    def get_payment_link_catalog() -> List[Dict[str, Any]]:
        return [dict(v) for v in RAZORPAY_PAYMENT_LINK_CATALOG.values()]

    def create_payment_link_intent(
        self,
        session_token: str,
        plan_id: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Record a PENDING Razorpay Payment Link intent for an authenticated user (never grants Premium)."""
        now = now_ts if now_ts is not None else time.time()
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Authentication required before starting payment."}
        plan = RAZORPAY_PAYMENT_LINK_CATALOG.get((plan_id or "").strip())
        if not plan:
            return False, {"error": "Unknown subscription plan selected."}

        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT id, email FROM users WHERE email = ?", (prof["email"],)).fetchone()
            if not user:
                return False, {"error": "User account not found."}
            if plan.get("is_trial"):
                prior_trial = conn.execute(
                    "SELECT id FROM payments WHERE user_id = ? AND plan_id = 'trial_7d' AND status IN ('PAID', 'REFUNDED', 'PARTIALLY_REFUNDED')",
                    (user["id"],),
                ).fetchone()
                if prior_trial:
                    return False, {"error": "The ₹1 7-day trial can only be used once per account."}

            ref_id = f"BIPL-{user['id']}-{int(now)}-{secrets.token_hex(3).upper()}"
            order_id = f"pl_intent_{secrets.token_hex(6)}"
            link_id = plan["payment_link_id"]
            link_url = plan["payment_link_url"]
            is_dynamic = False

            # When Razorpay API keys are configured, generate a fresh per-user Payment Link so it is never pre-consumed
            if self.razorpay.is_configured():
                ok_dyn, dyn = self.razorpay.create_payment_link(
                    amount_paise=int(plan["amount_paise"]),
                    currency=plan["currency"],
                    description=plan["name"],
                    reference_id=ref_id,
                    customer_email=user["email"],
                    notes={
                        "user_id": str(user["id"]),
                        "email": user["email"],
                        "plan_id": plan["plan_id"],
                        "reference_id": ref_id,
                    },
                )
                if ok_dyn and dyn.get("short_url") and dyn.get("id"):
                    link_id = str(dyn["id"]).strip()
                    link_url = str(dyn["short_url"]).strip()
                    is_dynamic = True

            conn.execute(
                """
                INSERT INTO payments(
                    order_id, payment_id, user_id, email, plan_id, duration_days, amount_paise, currency,
                    method, status, receipt_id, payment_link_id, gateway, reconciliation_status, created_at, updated_at
                )
                VALUES (?, '', ?, ?, ?, ?, ?, ?, 'payment_link', 'PENDING', ?, ?, 'razorpay', 'PENDING', ?, ?)
                """,
                (
                    order_id,
                    user["id"],
                    user["email"],
                    plan["plan_id"],
                    int(plan["duration_days"]),
                    int(plan["amount_paise"]),
                    plan["currency"],
                    ref_id,
                    link_id,
                    now,
                    now,
                ),
            )
            self._log_sub_event(
                conn,
                user["id"],
                user["email"],
                "PAYMENT_LINK_INTENT",
                "PENDING",
                f"plan={plan['plan_id']} link={link_id} dynamic={is_dynamic} ref={ref_id}",
                now,
            )
            conn.commit()
        return True, {
            "plan_id": plan["plan_id"],
            "name": plan["name"],
            "price_display": plan["price_display"],
            "amount_paise": plan["amount_paise"],
            "currency": plan["currency"],
            "duration_days": plan["duration_days"],
            "payment_link_id": link_id,
            "payment_link_url": link_url,
            "dynamic_link": is_dynamic,
            "reference_id": ref_id,
            "order_id": order_id,
            "status": "PENDING",
            "message": "Payment link ready. Premium activates automatically only after Razorpay webhook verification.",
        }

    def _resolve_payment_link_webhook(
        self,
        payload: Dict[str, Any],
        event_type: str,
        now: float,
    ) -> Tuple[bool, Dict[str, Any]]:
        pl_entity = payload.get("payload", {}).get("payment_link", {}).get("entity", {}) or {}
        pay_entity = payload.get("payload", {}).get("payment", {}).get("entity", {}) or {}

        raw_link_id = str(
            pl_entity.get("id")
            or pay_entity.get("payment_link_id")
            or (pay_entity.get("notes") or {}).get("payment_link_id")
            or ""
        ).strip()
        short_url = str(pl_entity.get("short_url") or "").strip().rstrip("/")
        short_slug = short_url.rsplit("/", 1)[-1] if short_url else ""
        link_candidates = {x for x in (raw_link_id, short_slug) if x}

        matched_plan = None
        for plan in RAZORPAY_PAYMENT_LINK_CATALOG.values():
            if plan["payment_link_id"] in link_candidates or plan.get("razorpay_plink_id", "") in link_candidates:
                matched_plan = plan
                break
        if not matched_plan and link_candidates:
            with self.db._lock, self.db._connect() as conn:
                for cand in link_candidates:
                    dyn_row = conn.execute(
                        "SELECT plan_id FROM payments WHERE payment_link_id = ? ORDER BY id DESC LIMIT 1",
                        (cand,),
                    ).fetchone()
                    if dyn_row and dyn_row["plan_id"] in RAZORPAY_PAYMENT_LINK_CATALOG:
                        matched_plan = dict(RAZORPAY_PAYMENT_LINK_CATALOG[dyn_row["plan_id"]])
                        matched_plan["payment_link_id"] = cand
                        break
        if not matched_plan:
            return False, {"error": "Unrecognized Razorpay payment-link ID."}

        payment_id = str(pay_entity.get("id") or pl_entity.get("payment_id") or "").strip()
        method = str(pay_entity.get("method") or "payment_link").strip().lower()
        amt_raw = pay_entity.get("amount") if pay_entity.get("amount") is not None else pl_entity.get("amount_paid", pl_entity.get("amount"))
        cur_raw = str(pay_entity.get("currency") or pl_entity.get("currency") or "INR").strip().upper()
        if amt_raw is None or int(amt_raw) != int(matched_plan["amount_paise"]):
            return False, {"error": "Payment amount mismatch."}
        if cur_raw != matched_plan["currency"]:
            return False, {"error": "Payment currency mismatch."}

        notes = dict(pl_entity.get("notes") or {})
        notes.update(dict(pay_entity.get("notes") or {}))
        ref_id = str(pl_entity.get("reference_id") or notes.get("reference_id") or "").strip()
        note_user_id = notes.get("user_id")
        note_email = str(notes.get("email") or "").strip().lower()
        cust_email = str((pl_entity.get("customer") or {}).get("email") or pay_entity.get("email") or "").strip().lower()

        with self.db._lock, self.db._connect() as conn:
            intent_row = None
            if ref_id:
                intent_row = conn.execute("SELECT * FROM payments WHERE receipt_id = ?", (ref_id,)).fetchone()
            target_user = None
            if intent_row:
                target_user = conn.execute("SELECT id, email FROM users WHERE id = ?", (intent_row["user_id"],)).fetchone()
                if note_user_id is not None and str(note_user_id).isdigit() and int(note_user_id) != int(intent_row["user_id"]):
                    return False, {"error": "Wrong-user payment association rejected."}
                if note_email and target_user and note_email != target_user["email"].lower():
                    return False, {"error": "Wrong-user payment association rejected."}
            elif note_user_id is not None and str(note_user_id).isdigit():
                target_user = conn.execute("SELECT id, email FROM users WHERE id = ?", (int(note_user_id),)).fetchone()
                if note_email and target_user and note_email != target_user["email"].lower():
                    return False, {"error": "Wrong-user payment association rejected."}
            elif note_email:
                target_user = conn.execute("SELECT id, email FROM users WHERE email = ?", (note_email,)).fetchone()
            elif cust_email:
                target_user = conn.execute("SELECT id, email FROM users WHERE email = ?", (cust_email,)).fetchone()
            else:
                # Unambiguous recent PENDING intent fallback for static Razorpay Payment Links when UPI omits email
                recent_intents = conn.execute(
                    """
                    SELECT * FROM payments
                    WHERE payment_link_id = ? AND amount_paise = ? AND status = 'PENDING' AND created_at >= ?
                    ORDER BY id DESC
                    """,
                    (matched_plan["payment_link_id"], int(amt_raw), now - 1800),
                ).fetchall()
                if len(recent_intents) == 1:
                    intent_row = recent_intents[0]
                    target_user = conn.execute("SELECT id, email FROM users WHERE id = ?", (intent_row["user_id"],)).fetchone()

            if not target_user:
                return False, {"error": "Unable to associate payment with a registered user."}

            if event_type in ("payment_link.cancelled", "payment_link.expired"):
                new_status = "CANCELLED" if event_type == "payment_link.cancelled" else "EXPIRED"
                if intent_row:
                    conn.execute(
                        "UPDATE payments SET status = ?, method = ?, updated_at = ? WHERE id = ?",
                        (new_status, method, now, intent_row["id"]),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO payments(
                            order_id, payment_id, user_id, email, plan_id, amount_paise, currency,
                            method, status, receipt_id, payment_link_id, gateway, created_at, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'razorpay', ?, ?)
                        """,
                        (
                            f"pl_{secrets.token_hex(6)}",
                            payment_id,
                            target_user["id"],
                            target_user["email"],
                            matched_plan["plan_id"],
                            int(amt_raw),
                            cur_raw,
                            method,
                            new_status,
                            ref_id,
                            matched_plan["payment_link_id"],
                            now,
                            now,
                        ),
                    )
                self._log_sub_event(conn, target_user["id"], target_user["email"], event_type.upper(), new_status, f"link={matched_plan['payment_link_id']}", now)
                conn.commit()
                return True, {"handled": event_type, "status": new_status, "tier": "FREE"}

            if matched_plan.get("is_trial"):
                prior_trial = conn.execute(
                    "SELECT id FROM payments WHERE user_id = ? AND plan_id = 'trial_7d' AND status IN ('PAID', 'REFUNDED', 'PARTIALLY_REFUNDED')",
                    (target_user["id"],),
                ).fetchone()
                if prior_trial:
                    return False, {"error": "Trial abuse rejected: ₹1 7-day trial already used by this account."}

            if payment_id:
                existing_paid = conn.execute(
                    "SELECT id FROM payments WHERE payment_id = ? AND status = 'PAID'",
                    (payment_id,),
                ).fetchone()
                if existing_paid:
                    return True, {"status": "ACTIVE", "tier": "PREMIUM", "duplicate_ignored": True}

            if intent_row:
                order_id = intent_row["order_id"]
                conn.execute(
                    "UPDATE payments SET payment_id = ?, method = ?, payment_link_id = ?, updated_at = ? WHERE id = ?",
                    (payment_id, method, matched_plan["payment_link_id"], now, intent_row["id"]),
                )
            else:
                order_id = f"pl_{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO payments(
                        order_id, payment_id, user_id, email, plan_id, amount_paise, currency,
                        method, status, receipt_id, payment_link_id, gateway, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, 'razorpay', ?, ?)
                    """,
                    (
                        order_id,
                        payment_id,
                        target_user["id"],
                        target_user["email"],
                        matched_plan["plan_id"],
                        int(amt_raw),
                        cur_raw,
                        method,
                        ref_id or f"BIPL-{target_user['id']}-{int(now)}",
                        matched_plan["payment_link_id"],
                        now,
                        now,
                    ),
                )
            conn.commit()
        return self._activate_paid_order(
            order_id=order_id,
            payment_id=payment_id,
            expected_email=target_user["email"],
            now=now,
            expected_amount_paise=int(amt_raw),
            expected_currency=cur_raw,
        )

    def process_razorpay_webhook(
        self,
        raw_body: bytes,
        signature_header: str,
        event_id: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        if not self.razorpay.verify_webhook_signature(raw_body, signature_header):
            return False, {"error": "Invalid Razorpay webhook signature."}

        payload = json.loads(raw_body.decode("utf-8"))
        resolved_event_id = (event_id or payload.get("id") or "").strip()
        if not resolved_event_id:
            return False, {"error": "Missing webhook event ID."}
        event_type = payload.get("event", "")
        pl_entity = payload.get("payload", {}).get("payment_link", {}).get("entity", {}) or {}
        entity = payload.get("payload", {}).get("payment", {}).get("entity", {}) or {}
        order_id = entity.get("order_id", "")
        payment_id = entity.get("id", "")
        has_payment_link = bool(
            event_type.startswith("payment_link.")
            or pl_entity.get("id")
            or entity.get("payment_link_id")
            or (entity.get("notes") or {}).get("payment_link_id")
        )

        with self.db._lock, self.db._connect() as conn:
            dup = conn.execute("SELECT event_id FROM webhook_events WHERE event_id = ?", (resolved_event_id,)).fetchone()
            if dup:
                return True, {"duplicate": True, "duplicate_webhook": True, "event_id": resolved_event_id}
            conn.execute(
                "INSERT INTO webhook_events(event_id, event_type, processed_at) VALUES (?, ?, ?)",
                (resolved_event_id, event_type, now),
            )
            conn.commit()

        if has_payment_link and event_type in (
            "payment_link.paid",
            "payment_link.cancelled",
            "payment_link.expired",
            "payment.captured",
        ):
            return self._resolve_payment_link_webhook(payload, event_type, now)
        if event_type == "payment_link.partially_paid":
            return True, {"handled": event_type, "status": "PENDING", "tier": "FREE"}

        if event_type == "payment.captured" and order_id:
            ent_amt = entity.get("amount")
            ent_cur = entity.get("currency")
            return self._activate_paid_order(
                order_id=order_id,
                payment_id=payment_id,
                expected_email=None,
                now=now,
                expected_amount_paise=int(ent_amt) if ent_amt is not None else None,
                expected_currency=str(ent_cur) if ent_cur is not None else None,
            )
        elif event_type == "payment.failed" and order_id:
            with self.db._lock, self.db._connect() as conn:
                pay = conn.execute("SELECT * FROM payments WHERE order_id = ?", (order_id,)).fetchone()
                if pay:
                    conn.execute("UPDATE payments SET status = 'FAILED', updated_at = ? WHERE order_id = ?", (now, order_id))
                    sub = conn.execute("SELECT status FROM subscriptions WHERE user_id = ?", (pay["user_id"],)).fetchone()
                    if sub and sub["status"] in ("ACTIVE", "CANCELLED"):
                        conn.execute(
                            "UPDATE subscriptions SET status = 'PAST_DUE', grace_until = ? WHERE user_id = ?",
                            (now + self.grace_period_seconds, pay["user_id"]),
                        )
                    self._log_sub_event(conn, pay["user_id"], pay["email"], "PAYMENT_FAILED", "PAST_DUE", f"order={order_id}", now)
                    conn.commit()
            return True, {"handled": "payment.failed", "order_id": order_id, "status": "PAST_DUE"}
        elif event_type in ("refund.processed", "payment.dispute.lost") and (payment_id or order_id):
            refund_amt_raw = entity.get("amount_refunded") if entity.get("amount_refunded") is not None else entity.get("amount")
            with self.db._lock, self.db._connect() as conn:
                pay = conn.execute(
                    "SELECT * FROM payments WHERE payment_id = ? OR order_id = ?",
                    (payment_id, order_id),
                ).fetchone()
                if pay:
                    is_partial = (
                        event_type == "refund.processed"
                        and refund_amt_raw is not None
                        and 0 < int(refund_amt_raw) < int(pay["amount_paise"])
                    )
                    if is_partial:
                        conn.execute("UPDATE payments SET status = 'PARTIALLY_REFUNDED', updated_at = ? WHERE id = ?", (now, pay["id"]))
                        self._log_sub_event(
                            conn, pay["user_id"], pay["email"], "PARTIAL_REFUND", "ACTIVE", f"payment={payment_id} amount={refund_amt_raw}", now
                        )
                        conn.commit()
                        return True, {"handled": event_type, "partial_refund": True, "refund_amount_paise": int(refund_amt_raw)}
                    conn.execute("UPDATE payments SET status = 'REFUNDED', updated_at = ? WHERE id = ?", (now, pay["id"]))
                    conn.execute(
                        "UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'EXPIRED', expires_at = 0 WHERE user_id = ?",
                        (pay["user_id"],),
                    )
                    self._log_sub_event(conn, pay["user_id"], pay["email"], "REFUND_DOWNGRADE", "EXPIRED", f"payment={payment_id}", now)
                    conn.commit()
            return True, {"handled": event_type, "downgraded": True, "status": "EXPIRED"}

        return True, {"ignored_event": event_type}

    def cancel_user_subscription(self, session_token: str, now_ts: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        """Cancel auto-renewal while preserving already-paid Premium access until expires_at."""
        now = now_ts if now_ts is not None else time.time()
        prof = self.accounts.get_profile(session_token, now_ts=now)
        if not prof:
            return False, {"error": "Valid authenticated session required."}

        with self.db._lock, self.db._connect() as conn:
            row = conn.execute(
                "SELECT sub.*, u.id AS uid FROM users u JOIN subscriptions sub ON sub.user_id = u.id WHERE u.email = ?",
                (prof["email"],),
            ).fetchone()
            if not row or row["tier"] != "PREMIUM":
                return False, {"error": "No active Premium subscription to cancel."}
            conn.execute(
                "UPDATE subscriptions SET status = 'CANCELLED', cancel_at_period_end = 1 WHERE user_id = ?",
                (row["uid"],),
            )
            self._log_sub_event(
                conn, row["uid"], prof["email"], "USER_CANCELLED", "CANCELLED", f"Access preserved until {row['expires_at']}", now
            )
            conn.commit()
            return True, {
                "status": "CANCELLED",
                "tier": "PREMIUM",
                "expires_at": float(row["expires_at"]),
                "cancel_at_period_end": True,
            }

    def get_user_payment_history(self, session_token: str, now_ts: Optional[float] = None) -> Tuple[bool, List[Dict[str, Any]]]:
        prof = self.accounts.get_profile(session_token, now_ts=now_ts)
        if not prof:
            return False, []
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute(
                """
                SELECT order_id, payment_id, payment_link_id, gateway, plan_id, amount_paise, currency,
                       method, status, receipt_id, failure_reason, refunded_amount_paise, created_at, updated_at
                FROM payments WHERE email = ? ORDER BY id DESC
                """,
                (prof["email"],),
            ).fetchall()
            return True, [dict(r) for r in rows]

    def get_admin_payment_analytics(self, now_ts: Optional[float] = None) -> Dict[str, Any]:
        """Protected admin-only revenue, subscription, method, and plan breakdown."""
        now = now_ts if now_ts is not None else time.time()
        with self.db._lock, self.db._connect() as conn:
            total_users = int(conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"])
            pay_rows = [dict(r) for r in conn.execute("SELECT * FROM payments ORDER BY id DESC").fetchall()]
            sub_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT u.email, sub.plan_id, sub.tier, sub.status, sub.activated_at, sub.expires_at
                    FROM subscriptions sub JOIN users u ON u.id = sub.user_id
                    ORDER BY sub.activated_at DESC
                    """
                ).fetchall()
            ]
        paid = [p for p in pay_rows if p["status"] == "PAID"]
        pending = [p for p in pay_rows if p["status"] == "PENDING"]
        failed = [p for p in pay_rows if p["status"] in ("FAILED", "CANCELLED", "EXPIRED")]
        refunded = [p for p in pay_rows if p["status"] in ("REFUNDED", "PARTIALLY_REFUNDED")]
        total_revenue_paise = sum(int(p.get("amount_paise") or 0) for p in paid)

        plan_rev: Dict[str, int] = {}
        method_counts: Dict[str, int] = {}
        for p in paid:
            pid = str(p.get("plan_id") or "unknown")
            plan_rev[pid] = plan_rev.get(pid, 0) + int(p.get("amount_paise") or 0)
            m = str(p.get("method") or "unknown").upper()
            method_counts[m] = method_counts.get(m, 0) + 1

        active_premium = sum(
            1 for s in sub_rows if s["tier"] == "PREMIUM" and s["status"] in ("ACTIVE", "CANCELLED") and float(s["expires_at"] or 0) > now
        )
        expired_subs = sum(1 for s in sub_rows if s["status"] == "EXPIRED" or (s["tier"] == "PREMIUM" and 0 < float(s["expires_at"] or 0) <= now))

        return {
            "total_registered_users": total_users,
            "total_successful_payments": len(paid),
            "pending_payments": len(pending),
            "failed_payments": len(failed),
            "refunded_payments": len(refunded),
            "total_verified_revenue_paise": total_revenue_paise,
            "total_verified_revenue_inr": round(total_revenue_paise / 100.0, 2),
            "active_premium_subscriptions": active_premium,
            "expired_subscriptions": expired_subs,
            "plan_wise_revenue_paise": plan_rev,
            "payment_method_breakdown": method_counts,
            "transactions": pay_rows,
            "subscriptions": sub_rows,
        }

    def get_user_payment_status(
        self,
        session_token: str,
        order_id: str = "",
        reference_id: str = "",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        ok_sub, sub_state = self.get_user_subscription_state(session_token, now_ts=now)
        if not ok_sub:
            return False, sub_state
        with self.db._lock, self.db._connect() as conn:
            pay = None
            if order_id.strip():
                pay = conn.execute(
                    "SELECT * FROM payments WHERE order_id = ? AND email = ? ORDER BY id DESC LIMIT 1",
                    (order_id.strip(), sub_state["email"]),
                ).fetchone()
            elif reference_id.strip():
                pay = conn.execute(
                    "SELECT * FROM payments WHERE receipt_id = ? AND email = ? ORDER BY id DESC LIMIT 1",
                    (reference_id.strip(), sub_state["email"]),
                ).fetchone()
            else:
                pay = conn.execute(
                    "SELECT * FROM payments WHERE email = ? ORDER BY id DESC LIMIT 1",
                    (sub_state["email"],),
                ).fetchone()
            pay_dict = dict(pay) if pay else None
        plan_meta = RAZORPAY_PAYMENT_LINK_CATALOG.get(
            (pay_dict or {}).get("plan_id") or sub_state.get("plan_id", ""),
            {},
        )
        return True, {
            "email": sub_state["email"],
            "payment_status": (pay_dict or {}).get("status", "NONE"),
            "order_id": (pay_dict or {}).get("order_id", ""),
            "reference_id": (pay_dict or {}).get("receipt_id", ""),
            "payment_id": (pay_dict or {}).get("payment_id", ""),
            "payment_link_id": (pay_dict or {}).get("payment_link_id", ""),
            "plan_id": (pay_dict or {}).get("plan_id") or sub_state.get("plan_id", "free_standard"),
            "plan_name": plan_meta.get("name", sub_state.get("plan_id", "BI Antivirus Free Plan")),
            "amount_paise": int((pay_dict or {}).get("amount_paise") or 0),
            "currency": (pay_dict or {}).get("currency", "INR"),
            "duration_days": int(plan_meta.get("duration_days") or 0),
            "webhook_status": (pay_dict or {}).get("webhook_status", "PENDING"),
            "verified_at": float((pay_dict or {}).get("verified_at") or 0.0),
            "subscription_status": sub_state["status"],
            "tier": sub_state["tier"],
            "activated_at": sub_state.get("activated_at", 0.0),
            "expires_at": sub_state.get("expires_at", 0.0),
        }

    def reconcile_user_payment(
        self,
        session_token: str,
        order_id: str = "",
        reference_id: str = "",
        payment_id: str = "",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Safely reconcile a user's payment from verified DB state or Razorpay server API (never trusts client)."""
        now = now_ts if now_ts is not None else time.time()
        ok_st, cur_state = self.get_user_payment_status(session_token, order_id=order_id, reference_id=reference_id, now_ts=now)
        if not ok_st:
            return False, cur_state

        # 1. If payment is already PAID in DB but subscription is not ACTIVE (delayed activation), repair atomically
        if cur_state["payment_status"] == "PAID" and cur_state["tier"] != "PREMIUM":
            with self.db._lock, self.db._connect() as conn:
                pay = conn.execute(
                    "SELECT * FROM payments WHERE order_id = ? AND email = ?",
                    (cur_state["order_id"], cur_state.get("email", "")),
                ).fetchone()
                if pay:
                    plan_meta = RAZORPAY_PAYMENT_LINK_CATALOG.get(pay["plan_id"], {})
                    dur = int(plan_meta.get("duration_days") or 30) * 86400
                    exp = now + dur
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at, cancel_at_period_end, grace_until)
                        VALUES (?, ?, 'PREMIUM', 'ACTIVE', ?, ?, 0, ?)
                        """,
                        (pay["user_id"], pay["plan_id"], now, exp, exp + self.grace_period_seconds),
                    )
                    self._log_sub_event(conn, pay["user_id"], pay["email"], "RECONCILED_ACTIVATION", "ACTIVE", f"order={pay['order_id']}", now)
                    conn.commit()
            return self.get_user_payment_status(session_token, order_id=cur_state["order_id"], now_ts=now)

        # 2. If still PENDING and Razorpay API credentials are configured + payment_id is known, query Razorpay server-side
        target_pay_id = (payment_id or cur_state.get("payment_id") or "").strip()
        if cur_state["payment_status"] == "PENDING" and target_pay_id and self.razorpay.is_configured():
            auth_b64 = base64.b64encode(f"{self.razorpay.key_id}:{self.razorpay.key_secret}".encode("utf-8")).decode("ascii")
            req = urllib.request.Request(
                f"https://api.razorpay.com/v1/payments/{target_pay_id}",
                headers={"Authorization": f"Basic {auth_b64}"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    rzp_pay = json.loads(resp.read().decode("utf-8"))
                if str(rzp_pay.get("status", "")).lower() == "captured":
                    self._activate_paid_order(
                        order_id=cur_state["order_id"],
                        payment_id=target_pay_id,
                        expected_email=None,
                        now=now,
                        expected_amount_paise=int(rzp_pay.get("amount") or 0),
                        expected_currency=str(rzp_pay.get("currency") or "INR"),
                    )
            except Exception as exc:
                logger.warning("Razorpay reconciliation query failed: %s", type(exc).__name__)

        return self.get_user_payment_status(session_token, order_id=cur_state.get("order_id", ""), reference_id=reference_id, now_ts=now)

    def admin_reconcile_payment(
        self,
        order_id: str,
        payment_id: str,
        admin_username: str,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Admin-only reconciliation for paid-but-unactivated orders (requires verified PAID state or Razorpay API confirmation)."""
        now = now_ts if now_ts is not None else time.time()
        with self.db._lock, self.db._connect() as conn:
            pay = conn.execute("SELECT * FROM payments WHERE order_id = ?", (order_id.strip(),)).fetchone()
            if not pay:
                return False, {"error": "Payment order not found."}
            if pay["status"] == "PAID":
                plan_meta = RAZORPAY_PAYMENT_LINK_CATALOG.get(pay["plan_id"], {})
                dur = int(plan_meta.get("duration_days") or 30) * 86400
                exp = now + dur
                conn.execute(
                    """
                    INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at, cancel_at_period_end, grace_until)
                    VALUES (?, ?, 'PREMIUM', 'ACTIVE', ?, ?, 0, ?)
                    """,
                    (pay["user_id"], pay["plan_id"], now, exp, exp + self.grace_period_seconds),
                )
                self._log_sub_event(conn, pay["user_id"], pay["email"], "ADMIN_RECONCILE", "ACTIVE", f"by={admin_username} order={order_id}", now)
                conn.commit()
                return True, {"reconciled": True, "order_id": order_id, "status": "ACTIVE", "tier": "PREMIUM"}

        target_pay_id = (payment_id or pay["payment_id"] or "").strip()
        if not self.razorpay.is_configured() or not target_pay_id:
            return False, {"error": "Razorpay API credentials and payment_id are required to verify a PENDING payment."}
        auth_b64 = base64.b64encode(f"{self.razorpay.key_id}:{self.razorpay.key_secret}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"https://api.razorpay.com/v1/payments/{target_pay_id}",
            headers={"Authorization": f"Basic {auth_b64}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                rzp_pay = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return False, {"error": "Unable to verify payment with Razorpay API."}
        if str(rzp_pay.get("status", "")).lower() != "captured":
            return False, {"error": f"Razorpay payment status is {rzp_pay.get('status', 'unknown')}, not captured."}
        return self._activate_paid_order(
            order_id=order_id.strip(),
            payment_id=target_pay_id,
            expected_email=None,
            now=now,
            expected_amount_paise=int(rzp_pay.get("amount") or 0),
            expected_currency=str(rzp_pay.get("currency") or "INR"),
        )

    # --- Admin APIs (Phase 8) ---

    def admin_list_users(self) -> List[Dict[str, Any]]:
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute(
                """
                SELECT u.id, u.email, u.display_name, u.email_verified, u.account_status, u.created_at,
                       COALESCE(sub.plan_id, 'free_standard') AS plan_id,
                       COALESCE(sub.tier, 'FREE') AS tier,
                       COALESCE(sub.status, 'FREE') AS subscription_status,
                       COALESCE(sub.expires_at, 0) AS expires_at
                FROM users u
                LEFT JOIN subscriptions sub ON sub.user_id = u.id
                ORDER BY u.id DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def admin_list_payments(self, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db._lock, self.db._connect() as conn:
            if status_filter:
                rows = conn.execute("SELECT * FROM payments WHERE status = ? ORDER BY id DESC", (status_filter.upper(),)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM payments ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def admin_list_subscription_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.db._lock, self.db._connect() as conn:
            rows = conn.execute("SELECT * FROM subscription_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def admin_configure_plan(
        self,
        plan_id: str,
        name: str,
        price_paise: int,
        billing_period: str,
        active: bool,
        pricing_confirmed: bool,
        admin_username: str,
    ) -> Dict[str, Any]:
        now = time.time()
        with self.db._lock, self.db._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO admin_plan_configs(plan_id, name, price_paise, billing_period, active, pricing_confirmed, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (plan_id, name, int(price_paise), billing_period.upper(), 1 if active else 0, 1 if pricing_confirmed else 0, now),
            )
            self.accounts._audit(conn, admin_username, "ADMIN_PLAN_CONFIG", f"plan={plan_id} active={active} confirmed={pricing_confirmed}", now)
            conn.commit()
        return {"plan_id": plan_id, "active": active, "pricing_confirmed": pricing_confirmed, "price_paise": price_paise}

    def admin_set_account_status(self, email: str, status: str, reason: str, admin_username: str) -> Tuple[bool, Dict[str, Any]]:
        clean_status = status.strip().upper()
        if clean_status not in ("ACTIVE", "SUSPENDED"):
            return False, {"error": "Status must be ACTIVE or SUSPENDED."}
        clean_email = email.strip().lower()
        now = time.time()
        with self.db._lock, self.db._connect() as conn:
            user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if not user:
                return False, {"error": "User not found."}
            conn.execute("UPDATE users SET account_status = ?, updated_at = ? WHERE id = ?", (clean_status, now, user["id"]))
            if clean_status == "SUSPENDED":
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user["id"],))
            self.accounts._audit(conn, clean_email, f"ADMIN_{clean_status}", f"by={admin_username} reason={reason}", now)
            conn.commit()
        return True, {"email": clean_email, "account_status": clean_status}
