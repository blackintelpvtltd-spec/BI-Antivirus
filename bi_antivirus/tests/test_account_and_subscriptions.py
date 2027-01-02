import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from bi_antivirus.backend.account_service import (
    AccountDatabase,
    AccountService,
    MockEmailAdapter,
    OTP_EXPIRY_SECONDS,
    OTP_MAX_ATTEMPTS,
    OTP_RESEND_COOLDOWN_SECONDS,
    ResendEmailAdapter,
)
from bi_antivirus.core.account_client import WindowsAccountClient


class AccountAndSubscriptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp_path = Path(self.tmp.name)
        self.db = AccountDatabase(self.tmp_path / "accounts.db")
        self.mock_email = MockEmailAdapter()
        self.svc = AccountService(db=self.db, email_adapter=self.mock_email)

    def tearDown(self):
        self.tmp.cleanup()

    def test_register_auto_free_plan_and_hashed_otp_lifecycle(self):
        t0 = 1_700_000_000.0
        ok, reg = self.svc.register("user@example.com", "StrongPass123!", "Alice", now_ts=t0)
        self.assertTrue(ok)
        self.assertEqual("FREE", reg["plan"])
        self.assertFalse(reg["email_verified"])
        self.assertEqual(1, len(self.mock_email.sent_messages))
        otp_code = self.mock_email.sent_messages[0]["otp_code"]
        self.assertEqual(6, len(otp_code))
        self.assertTrue(otp_code.isdigit())

        # Verify OTP & password are never stored in plaintext in SQLite
        import contextlib
        with contextlib.closing(sqlite3.connect(self.db.db_path)) as conn:
            raw_otps = conn.execute("SELECT otp_hash FROM email_otps").fetchall()
            self.assertNotEqual(otp_code, raw_otps[0][0])
            raw_pws = conn.execute("SELECT password_hash FROM users").fetchall()
            self.assertNotEqual("StrongPass123!", raw_pws[0][0])

        # 60s resend cooldown enforced
        ok_cd, res_cd = self.svc.send_otp("user@example.com", now_ts=t0 + 10)
        self.assertFalse(ok_cd)
        self.assertIn("cooldown_seconds", res_cd)

        # Unverified user cannot log in
        ok_login, res_login = self.svc.login("user@example.com", "StrongPass123!", now_ts=t0 + 15)
        self.assertFalse(ok_login)
        self.assertTrue(res_login.get("email_verification_required"))

        # Verify 6-digit OTP & login
        ok_v, _ = self.svc.verify_otp("user@example.com", otp_code, now_ts=t0 + 20)
        self.assertTrue(ok_v)
        ok_l, login_res = self.svc.login("user@example.com", "StrongPass123!", now_ts=t0 + 25)
        self.assertTrue(ok_l)
        self.assertEqual("FREE", login_res["subscription"]["tier"])

        tok = login_res["session_token"]
        prof = self.svc.get_profile(tok, now_ts=t0 + 30)
        self.assertIsNotNone(prof)
        self.assertEqual("FREE", prof["tier"])
        self.assertTrue(self.svc.logout(tok))
        self.assertIsNone(self.svc.get_profile(tok, now_ts=t0 + 35))

    def test_otp_expiry_and_max_attempts(self):
        t0 = 1_700_001_000.0
        self.svc.register("bob@example.com", "StrongPass123!", now_ts=t0)
        otp1 = self.mock_email.sent_messages[-1]["otp_code"]

        # Expiry after 5 minutes
        ok_exp, res_exp = self.svc.verify_otp("bob@example.com", otp1, now_ts=t0 + OTP_EXPIRY_SECONDS + 1)
        self.assertFalse(ok_exp)
        self.assertIn("expired", res_exp["error"].lower())

        # Resend after cooldown and fail 5 attempts
        ok_s, _ = self.svc.send_otp("bob@example.com", now_ts=t0 + OTP_EXPIRY_SECONDS + OTP_RESEND_COOLDOWN_SECONDS + 2)
        self.assertTrue(ok_s)
        otp2 = self.mock_email.sent_messages[-1]["otp_code"]
        wrong = "000000" if otp2 != "000000" else "111111"
        for i in range(OTP_MAX_ATTEMPTS):
            ok_try, _ = self.svc.verify_otp("bob@example.com", wrong, now_ts=t0 + OTP_EXPIRY_SECONDS + OTP_RESEND_COOLDOWN_SECONDS + 3 + i)
            self.assertFalse(ok_try)
        # Even the right OTP is now rejected after 5 failed attempts
        ok_after, _ = self.svc.verify_otp("bob@example.com", otp2, now_ts=t0 + OTP_EXPIRY_SECONDS + OTP_RESEND_COOLDOWN_SECONDS + 10)
        self.assertFalse(ok_after)

    def test_password_reset_revokes_old_sessions_and_backup_restore(self):
        t0 = 1_700_002_000.0
        self.svc.register("carol@example.com", "OldPass123!", now_ts=t0)
        self.svc.verify_otp("carol@example.com", self.mock_email.sent_messages[-1]["otp_code"], now_ts=t0 + 5)
        _, login_res = self.svc.login("carol@example.com", "OldPass123!", now_ts=t0 + 10)
        old_tok = login_res["session_token"]

        ok_req, _ = self.svc.request_password_reset("carol@example.com", now_ts=t0 + 70)
        self.assertTrue(ok_req)
        reset_otp = self.mock_email.sent_messages[-1]["otp_code"]
        ok_rst, _ = self.svc.confirm_password_reset("carol@example.com", reset_otp, "NewPass456!", now_ts=t0 + 80)
        self.assertTrue(ok_rst)
        self.assertIsNone(self.svc.get_profile(old_tok, now_ts=t0 + 85))

        # Backup & restore preserves user record
        backup_file = self.tmp_path / "backup_accounts.db"
        self.db.backup_database(backup_file)
        restored_path = self.tmp_path / "restored_accounts.db"
        AccountDatabase.restore_database(backup_file, restored_path)
        restored_svc = AccountService(db=AccountDatabase(restored_path), email_adapter=self.mock_email)
        ok_l, _ = restored_svc.login("carol@example.com", "NewPass456!", now_ts=t0 + 90)
        self.assertTrue(ok_l)

    def test_subscription_catalog_has_no_invented_prices_and_resend_unconfigured_is_safe(self):
        catalog = self.svc.get_plan_catalog()
        premium = [p for p in catalog if p["tier"] == "PREMIUM"][0]
        self.assertFalse(premium["active"])
        self.assertIsNone(premium["price_display"])

        resend = ResendEmailAdapter(api_key="", from_email="")
        self.assertFalse(resend.is_configured())
        ok, msg = resend.send_otp_email("x@example.com", "123456", "verify_email")
        self.assertFalse(ok)
        self.assertIn("not configured", msg.lower())

    def test_windows_account_client_encrypted_session(self):
        client = WindowsAccountClient(data_dir=self.tmp_path / "win_client")
        ok, _ = client.register("win@example.com", "WinStrong123!", "WinUser")
        self.assertTrue(ok)
        otp = client._local_mock_email.sent_messages[-1]["otp_code"]
        self.assertTrue(client.verify_otp("win@example.com", otp)[0])
        ok_l, _ = client.login("win@example.com", "WinStrong123!")
        self.assertTrue(ok_l)
        summary = client.get_current_account_summary()
        self.assertTrue(summary["signed_in"])
        self.assertEqual("FREE", summary["tier"])
        self.assertTrue(client.logout())
        self.assertFalse(client.get_current_account_summary()["signed_in"])

    def test_resend_success_retry_and_rate_limit(self):
        from unittest.mock import MagicMock, patch
        import urllib.error

        resend = ResendEmailAdapter(api_key="re_test_dummy_only", from_email="security@example.com")
        self.assertTrue(resend.is_configured())

        # 1. Transient 502 then 200 OK retry succeeds
        ok_resp = MagicMock()
        ok_resp.status = 200
        ok_resp.__enter__ = lambda s: ok_resp
        ok_resp.__exit__ = lambda s, *a: False

        err_502 = urllib.error.HTTPError("https://api.resend.com/emails", 502, "Bad Gateway", {}, None)
        with patch("urllib.request.urlopen", side_effect=[err_502, ok_resp]) as m_open:
            ok, msg = resend.send_otp_email("u@example.com", "123456", "verify_email")
            self.assertTrue(ok)
            self.assertEqual(2, m_open.call_count)

        # 2. Client 400 error does not retry
        err_400 = urllib.error.HTTPError("https://api.resend.com/emails", 400, "Bad Request", {}, None)
        with patch("urllib.request.urlopen", side_effect=[err_400]) as m_open2:
            ok2, msg2 = resend.send_otp_email("u@example.com", "123456", "verify_email")
            self.assertFalse(ok2)
            self.assertEqual(1, m_open2.call_count)

    def test_cross_platform_https_sync_and_error_states(self):
        import datetime
        import ipaddress
        import ssl
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from bi_antivirus.backend.update_server import CentralUpdateBackend, CentralUpdateHTTPSServer

        tls_dir = self.tmp_path / "tls"
        tls_dir.mkdir(parents=True, exist_ok=True)
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_dt - datetime.timedelta(minutes=5))
            .not_valid_after(now_dt + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(priv, hashes.SHA256())
        )
        cert_path = tls_dir / "cert.pem"
        key_path = tls_dir / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )

        backend = CentralUpdateBackend(backend_dir=self.tmp_path / "backend")
        mock_email = MockEmailAdapter()
        backend.accounts.email_adapter = mock_email

        server = CentralUpdateHTTPSServer(backend, certfile=cert_path, keyfile=key_path, host="127.0.0.1", port=0)
        port = server.start()
        try:
            ctx = ssl._create_unverified_context()
            win_client = WindowsAccountClient(
                data_dir=self.tmp_path / "win_remote",
                backend_url=f"https://127.0.0.1:{port}",
                ssl_context=ctx,
            )
            # Same-account registration + OTP + login
            ok, _ = win_client.register("sync@example.com", "SyncStrong123!", "SyncUser")
            self.assertTrue(ok)
            otp = mock_email.sent_messages[-1]["otp_code"]
            self.assertTrue(win_client.verify_otp("sync@example.com", otp)[0])
            self.assertTrue(win_client.login("sync@example.com", "SyncStrong123!")[0])

            # Second device/platform client logs into the exact same account
            second_client = WindowsAccountClient(
                data_dir=self.tmp_path / "android_sim",
                backend_url=f"https://127.0.0.1:{port}",
                ssl_context=ctx,
            )
            ok2, _ = second_client.login("sync@example.com", "SyncStrong123!")
            self.assertTrue(ok2)
            prof = second_client.get_current_account_summary()
            self.assertEqual("sync@example.com", prof["email"])
            self.assertEqual("FREE", prof["tier"])

            # Invalid credentials & unauthorized request rejected
            self.assertFalse(second_client.login("sync@example.com", "WrongPass999!")[0])
            ok_unauth, _ = second_client._get_json("/api/v1/account/profile", token="invalid-token")
            self.assertFalse(ok_unauth)

            # Logout revokes session
            self.assertTrue(win_client.logout())
        finally:
            server.stop()
            try:
                backend.db._conn.close()
            except Exception:
                pass

        # Backend unavailable handled gracefully without crash
        down_client = WindowsAccountClient(
            data_dir=self.tmp_path / "win_down",
            backend_url=f"https://127.0.0.1:{port}",
        )
        ok_down, res_down = down_client.login("sync@example.com", "SyncStrong123!")
        self.assertFalse(ok_down)
        self.assertIn("network error", res_down["error"].lower())

    def test_resend_templates_timeout_and_invalid_sender(self):
        from unittest.mock import patch

        bad_sender = ResendEmailAdapter(api_key="re_test_dummy", from_email="not-an-email")
        self.assertFalse(bad_sender.is_configured())
        ok_bad, msg_bad = bad_sender.send_otp_email("u@example.com", "123456", "verify_email")
        self.assertFalse(ok_bad)
        self.assertIn("sender", msg_bad.lower())

        good = ResendEmailAdapter(api_key="re_test_dummy", from_email="BI Antivirus <security@example.com>")
        self.assertTrue(good.is_configured())
        subj, txt, html = good.build_otp_templates("654321", "password_reset")
        self.assertIn("Password Reset", subj)
        self.assertIn("654321", txt)
        self.assertIn("654321", html)

        with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")) as m_timeout:
            ok_to, msg_to = good.send_otp_email("u@example.com", "654321", "password_reset")
            self.assertFalse(ok_to)
            self.assertEqual(2, m_timeout.call_count)
            self.assertIn("timeout", msg_to.lower())

    def test_premium_lifecycle_webhook_expiry_cancel_and_env_validation(self):
        import base64
        import hashlib
        import hmac
        import json
        from bi_antivirus.backend.account_service import PaymentProviderAdapter, validate_production_env

        # 1. Production env validation
        empty_check = validate_production_env({})
        self.assertFalse(empty_check["production_ready"])
        valid_b64 = base64.b64encode(b"0" * 32).decode("ascii")
        ok_check = validate_production_env(
            {
                "BI_BACKEND_MASTER_KEY": valid_b64,
                "BI_RESEND_API_KEY": "re_test_only",
                "BI_EMAIL_FROM": "security@example.com",
            }
        )
        self.assertTrue(ok_check["production_ready"])

        # 2. Webhook HMAC-SHA256 verification
        payload = b'{"event":"subscription.activated"}'
        secret = "test_webhook_secret"
        sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        self.assertTrue(PaymentProviderAdapter.verify_webhook_signature(payload, sig, secret))
        self.assertFalse(PaymentProviderAdapter.verify_webhook_signature(payload, "sha256=deadbeef", secret))
        self.assertFalse(PaymentProviderAdapter.verify_webhook_signature(payload, sig, ""))

        # 3. Inactive paid plan blocked by default; configured active plan activates, expires, and cancels
        t0 = 1_700_005_000.0
        self.svc.register("prem@example.com", "StrongPass123!", now_ts=t0)
        self.svc.verify_otp("prem@example.com", self.mock_email.sent_messages[-1]["otp_code"], now_ts=t0 + 5)
        _, login_res = self.svc.login("prem@example.com", "StrongPass123!", now_ts=t0 + 10)
        tok = login_res["session_token"]

        ok_inact, _ = self.svc.activate_subscription("prem@example.com", "premium_configurable", now_ts=t0 + 15)
        self.assertFalse(ok_inact)

        configured_plans = json.dumps(
            [{"plan_id": "pro_test", "name": "Test Pro", "tier": "PREMIUM", "active": True, "price_display": None, "billing_period": None, "benefits": []}]
        )
        svc_cfg = AccountService(
            db=self.db,
            email_adapter=self.mock_email,
            session_secret=self.svc._session_secret,
            premium_plans_json=configured_plans,
        )
        ok_act, _ = svc_cfg.activate_subscription("prem@example.com", "pro_test", tier="PREMIUM", expires_at=t0 + 100, now_ts=t0 + 20)
        self.assertTrue(ok_act)
        _, ent_active = svc_cfg.verify_server_entitlement(tok, now_ts=t0 + 50)
        self.assertEqual("PREMIUM", ent_active["tier"])

        # After expiry -> reverts to FREE
        _, ent_exp = svc_cfg.verify_server_entitlement(tok, now_ts=t0 + 200)
        self.assertEqual("FREE", ent_exp["tier"])

        # Cancel reverts to FREE
        svc_cfg.activate_subscription("prem@example.com", "pro_test", tier="PREMIUM", expires_at=t0 + 500, now_ts=t0 + 210)
        ok_can, can_res = svc_cfg.cancel_subscription("prem@example.com", now_ts=t0 + 220)
        self.assertTrue(ok_can)
        self.assertEqual("FREE", can_res["tier"])

    def test_production_mode_blocks_mock_fallback_and_surfaces_email_error(self):
        prod_svc = AccountService(db=self.db, email_adapter=None, production_mode=True)
        self.assertEqual("UNCONFIGURED", prod_svc.email_adapter.mode_name)
        ok_reg, reg_res = prod_svc.register("prod@example.com", "StrongPass123!")
        self.assertTrue(ok_reg)
        self.assertFalse(reg_res["otp_dispatched"])
        self.assertIn("error", reg_res)
        self.assertIn("not configured", reg_res["error"].lower())

    def test_v2_to_v3_migration_preserves_existing_records(self):
        import sqlite3

        v2_db_path = self.tmp_path / "v2_accounts.db"
        conn = sqlite3.connect(str(v2_db_path))
        try:
            conn.executescript(
                """
                CREATE TABLE schema_meta (version INTEGER PRIMARY KEY);
                INSERT INTO schema_meta(version) VALUES (2);
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    password_salt TEXT NOT NULL,
                    email_verified INTEGER NOT NULL DEFAULT 0,
                    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    recovery_version INTEGER NOT NULL DEFAULT 1
                );
                INSERT INTO users(email, display_name, password_hash, password_salt, email_verified, created_at, updated_at)
                VALUES ('legacy@example.com', 'Legacy', 'h', 's', 1, 100.0, 100.0);
                CREATE TABLE email_otps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    otp_hash TEXT NOT NULL,
                    otp_salt TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    sent_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE sessions (
                    session_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    created_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE subscriptions (
                    user_id INTEGER PRIMARY KEY,
                    plan_id TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    license_token_hash TEXT NOT NULL DEFAULT '',
                    activated_at REAL NOT NULL,
                    expires_at REAL NOT NULL DEFAULT 0
                );
                INSERT INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at)
                VALUES (1, 'free', 'FREE', 'ACTIVE', 100.0, 0);
                CREATE TABLE account_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE rate_limits (
                    bucket_key TEXT PRIMARY KEY,
                    count INTEGER NOT NULL,
                    window_start REAL NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        migrated_db = AccountDatabase(v2_db_path)
        self.assertEqual(10, migrated_db.SCHEMA_VERSION)
        with migrated_db._connect() as mconn:
            ver = mconn.execute("SELECT MAX(version) FROM schema_meta").fetchone()[0]
            self.assertEqual(10, ver)
            u = mconn.execute("SELECT email, account_status FROM users WHERE email = 'legacy@example.com'").fetchone()
            self.assertIsNotNone(u)
            self.assertEqual("ACTIVE", u["account_status"])
            tables = {r[0] for r in mconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            for expected in ("payments", "webhook_events", "subscription_events", "admin_plan_configs", "daily_feature_usage", "email_delivery_logs", "central_security_logs"):
                self.assertIn(expected, tables)

    def test_subscription_6_states_razorpay_checkout_webhooks_and_cancel(self):
        import hashlib
        import hmac
        import json
        from unittest.mock import MagicMock, patch
        from bi_antivirus.backend.subscription_payment_service import RazorpayAdapter, SubscriptionPaymentService

        rzp = RazorpayAdapter(key_id="rzp_test_123", key_secret="rzp_secret_123", webhook_secret="wh_secret_123")
        sub_svc = SubscriptionPaymentService(self.svc, razorpay=rzp)

        t0 = 1_700_010_000.0
        self.svc.register("buyer@example.com", "StrongPass123!", now_ts=t0)
        self.svc.verify_otp("buyer@example.com", self.mock_email.sent_messages[-1]["otp_code"], now_ts=t0 + 2)
        _, login_res = self.svc.login("buyer@example.com", "StrongPass123!", now_ts=t0 + 5)
        tok = login_res["session_token"]

        # 1. Default FREE state & unconfirmed pricing cannot start checkout
        ok_st, st = sub_svc.get_user_subscription_state(tok, now_ts=t0 + 10)
        self.assertTrue(ok_st)
        self.assertEqual("FREE", st["status"])

        ok_ord_blocked, ord_blocked = sub_svc.create_razorpay_order(tok, "premium_monthly", "upi", now_ts=t0 + 12)
        self.assertFalse(ok_ord_blocked)
        self.assertIn("disabled", ord_blocked["error"].lower())
        with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "1"}):
            ok_inact, err_inact = sub_svc.create_razorpay_order(tok, "premium_monthly", "upi", now_ts=t0 + 13)
            self.assertFalse(ok_inact)
            self.assertIn("inactive", err_inact["error"].lower())

        # 2. Admin configures & confirms plan pricing
        cfg_res = sub_svc.admin_configure_plan("premium_monthly", "BI Premium Monthly", 9900, "monthly", active=True, pricing_confirmed=True, admin_username="secadmin")
        self.assertTrue(cfg_res["active"])

        # 3. Create Razorpay order (mock Razorpay HTTP API with BI_PAYMENTS_LIVE_ENABLED=1)
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"id": "order_test_001", "amount": 9900, "currency": "INR"}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "1"}), patch("urllib.request.urlopen", return_value=mock_resp):
            ok_ord, ord_res = sub_svc.create_razorpay_order(tok, "premium_monthly", "upi", now_ts=t0 + 20)
        self.assertTrue(ok_ord)
        self.assertEqual("order_test_001", ord_res["order_id"])

        # 4. Checkout signature verification -> ACTIVE
        bad_verify, _ = sub_svc.verify_razorpay_checkout(tok, "order_test_001", "pay_test_001", "bad_sig", now_ts=t0 + 25)
        self.assertFalse(bad_verify)

        good_sig = hmac.new(b"rzp_secret_123", b"order_test_001|pay_test_001", hashlib.sha256).hexdigest()
        ok_verify, ver_res = sub_svc.verify_razorpay_checkout(tok, "order_test_001", "pay_test_001", good_sig, now_ts=t0 + 30)
        self.assertTrue(ok_verify)
        self.assertEqual("ACTIVE", ver_res["status"])
        self.assertEqual("PREMIUM", ver_res["tier"])

        # 5. Cancel preserves access until expires_at (CANCELLED state)
        ok_can, can_res = sub_svc.cancel_user_subscription(tok, now_ts=t0 + 40)
        self.assertTrue(ok_can)
        self.assertEqual("CANCELLED", can_res["status"])
        self.assertTrue(can_res["cancel_at_period_end"])
        _, st_can = sub_svc.get_user_subscription_state(tok, now_ts=t0 + 50)
        self.assertEqual("CANCELLED", st_can["status"])
        self.assertEqual("PREMIUM", st_can["tier"])

        # 6. Payment history
        ok_hist, hist_list = sub_svc.get_user_payment_history(tok, now_ts=t0 + 55)
        self.assertTrue(ok_hist)
        self.assertEqual(1, len(hist_list))
        self.assertEqual("PAID", hist_list[0]["status"])

        # 7. Webhook duplicate protection + payment.failed (PAST_DUE -> EXPIRED) + refund.processed
        fail_payload = json.dumps({
            "id": "evt_fail_001",
            "event": "payment.failed",
            "payload": {"payment": {"entity": {"order_id": "order_test_001", "id": "pay_test_001"}}},
        }).encode("utf-8")
        fail_sig = hmac.new(b"wh_secret_123", fail_payload, hashlib.sha256).hexdigest()
        ok_wh1, wh1 = sub_svc.process_razorpay_webhook(fail_payload, fail_sig, now_ts=t0 + 60)
        self.assertTrue(ok_wh1)
        self.assertEqual("PAST_DUE", wh1["status"])

        # Duplicate event_id is ignored
        ok_dup, dup_res = sub_svc.process_razorpay_webhook(fail_payload, fail_sig, now_ts=t0 + 61)
        self.assertTrue(ok_dup)
        self.assertTrue(dup_res.get("duplicate"))

        # Grace period check -> EXPIRED after grace_until
        _, st_past = sub_svc.get_user_subscription_state(tok, now_ts=t0 + 70)
        self.assertEqual("PAST_DUE", st_past["status"])
        _, st_exp = sub_svc.get_user_subscription_state(tok, now_ts=t0 + (4 * 86400))
        self.assertEqual("EXPIRED", st_exp["status"])
        self.assertEqual("FREE", st_exp["tier"])

        # Refund webhook
        ref_payload = json.dumps({
            "id": "evt_ref_001",
            "event": "refund.processed",
            "payload": {"payment": {"entity": {"order_id": "order_test_001", "id": "pay_test_001"}}},
        }).encode("utf-8")
        ref_sig = hmac.new(b"wh_secret_123", ref_payload, hashlib.sha256).hexdigest()
        ok_ref, ref_res = sub_svc.process_razorpay_webhook(ref_payload, ref_sig, now_ts=t0 + 80)
        self.assertTrue(ok_ref)
        self.assertEqual("EXPIRED", ref_res["status"])

    def test_admin_routes_and_razorpay_https_endpoints(self):
        import datetime
        import ipaddress
        import json
        import ssl
        import urllib.error
        import urllib.request
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from bi_antivirus.backend.security import compute_totp
        from bi_antivirus.backend.update_server import CentralUpdateBackend, CentralUpdateHTTPSServer

        cert_path = self.tmp_path / "srv.crt"
        key_path = self.tmp_path / "srv.key"
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_dt - datetime.timedelta(minutes=5))
            .not_valid_after(now_dt + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(priv, hashes.SHA256())
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        backend = CentralUpdateBackend(backend_dir=self.tmp_path / "admin_backend")
        backend.accounts.email_adapter = self.mock_email
        admin_info = backend.auth.create_admin("secadmin", "AdminStrongPass99!", role="SUPER_ADMIN")
        totp_secret = admin_info["totp_secret"]
        ok_login, challenge = backend.auth.begin_login("secadmin", "AdminStrongPass99!")
        self.assertTrue(ok_login)
        ok_2fa, sess = backend.auth.complete_2fa(challenge["challenge_token"], totp_code=compute_totp(totp_secret))
        self.assertTrue(ok_2fa)
        admin_token = sess["session_token"]

        srv = CentralUpdateHTTPSServer(backend, cert_path, key_path, host="127.0.0.1", port=0)
        port = srv.start()
        ssl_ctx = ssl._create_unverified_context()
        try:
            # 1. Admin route without token -> 403
            req_unauth = urllib.request.Request(f"https://127.0.0.1:{port}/api/v1/admin/users", method="GET")
            with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                urllib.request.urlopen(req_unauth, context=ssl_ctx, timeout=5)
            self.assertEqual(403, ctx_err.exception.code)

            # 2. Register user, verify, then suspend via Admin API
            backend.accounts.register("target@example.com", "StrongPass123!")
            backend.accounts.verify_otp("target@example.com", self.mock_email.sent_messages[-1]["otp_code"])

            req_users = urllib.request.Request(
                f"https://127.0.0.1:{port}/api/v1/admin/users",
                headers={"Authorization": f"Bearer {admin_token}"},
                method="GET",
            )
            with urllib.request.urlopen(req_users, context=ssl_ctx, timeout=5) as r:
                users_data = json.loads(r.read().decode("utf-8"))
            self.assertEqual(1, len(users_data["users"]))

            susp_body = json.dumps({"email": "target@example.com", "status": "SUSPENDED"}).encode("utf-8")
            req_susp = urllib.request.Request(
                f"https://127.0.0.1:{port}/api/v1/admin/users/status",
                data=susp_body,
                headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_susp, context=ssl_ctx, timeout=5) as r:
                self.assertEqual(200, r.status)

            ok_login_susp, err_susp = backend.accounts.login("target@example.com", "StrongPass123!")
            self.assertFalse(ok_login_susp)
            self.assertIn("suspended", err_susp["error"].lower())

            # 3. Webhook with invalid signature -> 400
            req_wh = urllib.request.Request(
                f"https://127.0.0.1:{port}/api/v1/payments/razorpay/webhook",
                data=b'{"id":"evt_x"}',
                headers={"X-Razorpay-Signature": "invalid", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as wh_err:
                urllib.request.urlopen(req_wh, context=ssl_ctx, timeout=5)
            self.assertEqual(400, wh_err.exception.code)
        finally:
            srv.stop()

    def test_production_server_render_entrypoint_and_otp_autologin(self):
        import json
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "render_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        port = srv.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/health",
                headers={"X-Forwarded-Proto": "https"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
            self.assertEqual("ok", health["status"])
            self.assertTrue(health["tls"])
            self.assertTrue(health["proxy_tls"])

            # Verify verify_otp issues session_token for automatic login
            srv.backend.accounts.register("autologin@example.com", "StrongPass123!", "Auto User")
            otp_code = self.mock_email.sent_messages[-1]["otp_code"]
            ok_v, ver_res = srv.backend.accounts.verify_otp("autologin@example.com", otp_code, purpose="verify_email")
            self.assertTrue(ok_v)
            self.assertTrue(ver_res["verified"])
            self.assertIn("session_token", ver_res)
            prof = srv.backend.accounts.get_profile(ver_res["session_token"])
            self.assertIsNotNone(prof)
            self.assertEqual("autologin@example.com", prof["email"])
        finally:
            srv.stop()

    def test_free_daily_limit_atomic_concurrency_utc_reset_and_guest_rejection(self):
        import concurrent.futures
        import json
        import urllib.error
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "limit_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        port = srv.start()
        try:
            # 1. Guest (unauthenticated) rejected with 401 on usage endpoints
            for path, method in (("/api/v1/usage/status", "GET"), ("/api/v1/usage/consume", "POST")):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=(b'{"feature_id":"privacy_audit"}' if method == "POST" else None),
                    headers={"Content-Type": "application/json"},
                    method=method,
                )
                with self.assertRaises(urllib.error.HTTPError) as err:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(401, err.exception.code)

            # 2. Register + verify OTP -> auto-login session_token
            srv.backend.accounts.register("freeuser@example.com", "StrongPass123!", "Free User")
            otp = self.mock_email.sent_messages[-1]["otp_code"]
            ok_v, ver = srv.backend.accounts.verify_otp("freeuser@example.com", otp, purpose="verify_email")
            self.assertTrue(ok_v)
            tok = ver["session_token"]

            # 3. Concurrent requests cannot bypass the 5/day limit
            def hit_once(_):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/usage/consume",
                    data=b'{"feature_id":"privacy_audit"}',
                    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status
                except urllib.error.HTTPError as e:
                    return e.code

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                codes = list(pool.map(hit_once, range(8)))
            self.assertEqual(5, codes.count(200))
            self.assertEqual(3, codes.count(429))

            # 4. Next UTC day resets usage to 0/5
            import time
            tomorrow = time.time() + 86400
            ok_next, next_st = srv.backend.accounts.get_usage_status(tok, now_ts=tomorrow)
            self.assertTrue(ok_next)
            self.assertEqual(0, next_st["used_today"])
            self.assertEqual(5, next_st["remaining"])
        finally:
            srv.stop()

    def test_resend_error_body_extraction_and_user_agent(self):
        import io
        import urllib.error
        from unittest.mock import patch

        resend = ResendEmailAdapter(api_key="re_secret_123", from_email="onboarding@resend.dev")
        err_body = io.BytesIO(b'{"message":"You can only send testing emails to your own email address."}')
        http_403 = urllib.error.HTTPError("https://api.resend.com/emails", 403, "Forbidden", {}, err_body)

        captured_headers = {}

        def fake_urlopen(req, timeout=10):
            captured_headers.update(dict(req.header_items()))
            raise http_403

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ok, msg = resend.send_otp_email("other@example.com", "123456", "verify_email")
        self.assertFalse(ok)
        self.assertIn("User-agent", captured_headers)
        self.assertIn("HTTP 403", msg)
        self.assertIn("testing emails", msg.lower())
        self.assertNotIn("re_secret_123", msg)

    def test_auth_session_endpoint_and_otp_challenge_observability(self):
        import json
        import urllib.error
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "sess_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        port = srv.start()
        try:
            # 1. Health reports schema_version=5, schema_ready=True, storage_persistence
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=5) as r:
                h = json.loads(r.read().decode("utf-8"))
            self.assertEqual(10, h["schema_version"])
            self.assertTrue(h["schema_ready"])
            self.assertEqual("ephemeral_testing", h["storage_persistence"])

            # 2. /api/v1/auth/session returns 401 when unauthenticated
            with self.assertRaises(urllib.error.HTTPError) as unauth:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/auth/session", timeout=5)
            self.assertEqual(401, unauth.exception.code)

            # 3. Register + verify OTP -> session_token -> /api/v1/auth/session returns 200 -> logout -> 401
            srv.backend.accounts.register("sess@example.com", "StrongPass123!", "Sess User")
            otp = self.mock_email.sent_messages[-1]["otp_code"]
            ok_v, ver = srv.backend.accounts.verify_otp("sess@example.com", otp, purpose="verify_email")
            self.assertTrue(ok_v)
            tok = ver["session_token"]

            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/auth/session",
                headers={"Authorization": f"Bearer {tok}"},
                method="GET",
            )
            with urllib.request.urlopen(req_ok, timeout=5) as r_ok:
                sess_json = json.loads(r_ok.read().decode("utf-8"))
            self.assertTrue(sess_json["valid"])
            self.assertEqual("sess@example.com", sess_json["profile"]["email"])

            srv.backend.accounts.logout(tok)
            with self.assertRaises(urllib.error.HTTPError) as rev_err:
                urllib.request.urlopen(req_ok, timeout=5)
            self.assertEqual(401, rev_err.exception.code)
        finally:
            srv.stop()

    def test_cashfree_backup_gateway_netbanking_rbi_fema_and_multiplatform(self):
        import base64
        import hashlib
        import hmac
        import json
        from unittest.mock import MagicMock, patch
        from bi_antivirus.backend.subscription_payment_service import CashfreeAdapter, SubscriptionPaymentService

        cf = CashfreeAdapter(app_id="cf_test_id", secret_key="cf_test_sec", webhook_secret="cf_wh_sec")
        sub_svc = SubscriptionPaymentService(self.svc, cashfree=cf)

        caps = sub_svc.get_payment_gateway_capabilities()
        self.assertEqual("razorpay", caps["primary_gateway"])
        self.assertEqual("cashfree", caps["backup_gateway"])
        self.assertFalse(caps["live_payments_enabled"])
        self.assertFalse(caps["autopay_enabled"])
        self.assertIn("NETBANKING", caps["supported_methods"])
        self.assertEqual(["android", "web", "ios"], caps["supported_platforms"])

        t0 = 1_700_020_000.0
        self.svc.register("cfbuyer@example.com", "StrongPass123!", now_ts=t0)
        self.svc.verify_otp("cfbuyer@example.com", self.mock_email.sent_messages[-1]["otp_code"], now_ts=t0 + 2)
        _, login_res = self.svc.login("cfbuyer@example.com", "StrongPass123!", now_ts=t0 + 5)
        tok = login_res["session_token"]

        sub_svc.admin_configure_plan("premium_yearly", "BI Premium Yearly", 59900, "YEARLY", active=True, pricing_confirmed=True, admin_username="secadmin")

        # 1. International currency blocked without RBI/FEMA approval
        with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "1"}):
            ok_usd, err_usd = sub_svc.create_payment_order(tok, "premium_yearly", "CARD", gateway="cashfree", currency="USD", client_platform="web", now_ts=t0 + 10)
            self.assertFalse(ok_usd)
            self.assertIn("rbi/fema", err_usd["error"].lower())

        # 2. Backup Cashfree order with NETBANKING on web channel
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"payment_session_id": "session_cf_001"}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "1"}), patch("urllib.request.urlopen", return_value=mock_resp):
            ok_ord, ord_res = sub_svc.create_payment_order(tok, "premium_yearly", "NETBANKING", gateway="cashfree", currency="INR", client_platform="web", now_ts=t0 + 15)
        self.assertTrue(ok_ord)
        self.assertEqual("cashfree", ord_res["gateway"])
        self.assertEqual("web", ord_res["client_platform"])
        oid = ord_res["order_id"]

        # 3. Cashfree webhook activates subscription + duplicate blocked + invoice works
        wh_body = json.dumps({
            "id": "cf_evt_001",
            "type": "PAYMENT_SUCCESS_WEBHOOK",
            "data": {"order": {"order_id": oid}, "payment": {"cf_payment_id": "cf_pay_999"}},
        }).encode("utf-8")
        ts = "1700020020"
        sig_b64 = base64.b64encode(hmac.new(b"cf_wh_sec", ts.encode("utf-8") + wh_body, hashlib.sha256).digest()).decode("ascii")
        ok_wh, wh_res = sub_svc.process_cashfree_webhook(wh_body, sig_b64, ts, now_ts=t0 + 20)
        self.assertTrue(ok_wh)
        self.assertEqual("ACTIVE", wh_res["status"])

        ok_dup, dup_res = sub_svc.process_cashfree_webhook(wh_body, sig_b64, ts, now_ts=t0 + 21)
        self.assertTrue(ok_dup)
        self.assertTrue(dup_res.get("duplicate"))

        ok_inv, inv = sub_svc.get_invoice_details(tok, oid, now_ts=t0 + 25)
        self.assertTrue(ok_inv)
        self.assertEqual(59900, inv["amount_paise"])
        self.assertEqual("PAID", inv["status"])

    def test_payments_disabled_by_default_blocks_all_gateways_without_network(self):
        import json
        import urllib.error
        import urllib.request
        from unittest.mock import patch
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "pay_disabled_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        port = srv.start()
        try:
            srv.backend.accounts.register("nopay@example.com", "StrongPass123!", "NoPay")
            otp = self.mock_email.sent_messages[-1]["otp_code"]
            _, ver = srv.backend.accounts.verify_otp("nopay@example.com", otp, purpose="verify_email")
            tok = ver["session_token"]

            with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "0"}), patch("urllib.request.urlopen", wraps=urllib.request.urlopen) as m_open:
                # Service-level checks
                ok_rzp, res_rzp = srv.backend.subscriptions.create_razorpay_order(tok, "premium_monthly", "UPI")
                self.assertFalse(ok_rzp)
                self.assertFalse(res_rzp["payments_enabled"])

                ok_cf, res_cf = srv.backend.subscriptions.create_payment_order(tok, "premium_yearly", "NETBANKING", gateway="cashfree")
                self.assertFalse(ok_cf)
                self.assertFalse(res_cf["payments_enabled"])

                # HTTP route checks (must return 403 and make zero gateway calls)
                for path, body in (
                    ("/api/v1/payments/order", {"plan_id": "premium_monthly", "gateway": "razorpay"}),
                    ("/api/v1/payments/order", {"plan_id": "premium_yearly", "gateway": "cashfree"}),
                    ("/api/v1/payments/razorpay/order", {"plan_id": "premium_monthly"}),
                    ("/api/v1/payments/link", {"plan_id": "premium_monthly"}),
                ):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=json.dumps(body).encode("utf-8"),
                        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(403, err.exception.code)
        finally:
            srv.stop()

    def test_db_adapter_postgres_sql_translation_backup_and_restart_persistence(self):
        import json
        from bi_antivirus.backend.db_adapter import export_sqlite_to_json_backup, translate_sql_for_postgres
        from bi_antivirus.backend.production_server import create_production_server

        # 1. PostgreSQL SQL translation checks
        pg_create, ret1 = translate_sql_for_postgres("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, x TEXT)")
        self.assertIn("SERIAL PRIMARY KEY", pg_create)
        self.assertFalse(ret1)

        pg_upsert, _ = translate_sql_for_postgres(
            "INSERT OR REPLACE INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
        )
        self.assertIn("ON CONFLICT (user_id) DO UPDATE SET", pg_upsert)
        self.assertIn("%s", pg_upsert)

        pg_ins, ret2 = translate_sql_for_postgres("INSERT INTO users(email) VALUES (?)")
        self.assertTrue(ret2)
        self.assertIn("RETURNING id", pg_ins)

        pg_pragma, _ = translate_sql_for_postgres("PRAGMA table_info(users)")
        self.assertIn("information_schema.columns", pg_pragma)

        # 2. Restart persistence + non-destructive JSON backup
        bdir = self.tmp_path / "persist_srv"
        srv1 = create_production_server(host="127.0.0.1", port=0, backend_dir=bdir)
        srv1.backend.accounts.email_adapter = self.mock_email
        srv1.backend.accounts.register("persist@example.com", "StrongPass123!", "Persist User")
        otp = self.mock_email.sent_messages[-1]["otp_code"]
        _, ver = srv1.backend.accounts.verify_otp("persist@example.com", otp, purpose="verify_email")
        srv1.backend.accounts.consume_feature_usage(ver["session_token"], "privacy_audit")
        srv1.stop()

        # Re-open fresh backend instance on same directory (simulating process restart)
        srv2 = create_production_server(host="127.0.0.1", port=0, backend_dir=bdir)
        ok_login, login2 = srv2.backend.accounts.login("persist@example.com", "StrongPass123!")
        self.assertTrue(ok_login)
        ok_u, u_st = srv2.backend.accounts.get_usage_status(login2["session_token"])
        self.assertTrue(ok_u)
        self.assertEqual(1, u_st["used_today"])
        srv2.stop()

        backup_file = export_sqlite_to_json_backup(bdir / "accounts.db", self.tmp_path / "backup.json")
        dump = json.loads(backup_file.read_text(encoding="utf-8"))
        self.assertEqual(1, len(dump["tables"]["users"]))
        self.assertEqual("persist@example.com", dump["tables"]["users"][0]["email"])

    def test_cashfree_checkout_verify_partial_refund_and_amount_tamper_rejection(self):
        import base64
        import hashlib
        import hmac
        import json
        from unittest.mock import MagicMock, patch
        from bi_antivirus.backend.subscription_payment_service import CashfreeAdapter, RazorpayAdapter, SubscriptionPaymentService

        cf = CashfreeAdapter(app_id="cf_id", secret_key="cf_sec", webhook_secret="cf_wh")
        rzp = RazorpayAdapter(key_id="rzp_id", key_secret="rzp_sec", webhook_secret="rzp_wh")
        sub_svc = SubscriptionPaymentService(self.svc, razorpay=rzp, cashfree=cf)

        t0 = 1_700_030_000.0
        self.svc.register("refund@example.com", "StrongPass123!", now_ts=t0)
        self.svc.verify_otp("refund@example.com", self.mock_email.sent_messages[-1]["otp_code"], now_ts=t0 + 2)
        _, login_res = self.svc.login("refund@example.com", "StrongPass123!", now_ts=t0 + 5)
        tok = login_res["session_token"]
        sub_svc.admin_configure_plan("premium_monthly", "BI Premium Monthly", 9900, "MONTHLY", active=True, pricing_confirmed=True, admin_username="secadmin")

        mock_ord = MagicMock()
        mock_ord.read.return_value = json.dumps({"payment_session_id": "cf_sess_1"}).encode("utf-8")
        mock_ord.__enter__.return_value = mock_ord
        with patch.dict("os.environ", {"BI_PAYMENTS_LIVE_ENABLED": "1"}), patch("urllib.request.urlopen", return_value=mock_ord):
            ok_o, o_res = sub_svc.create_payment_order(tok, "premium_monthly", "UPI", gateway="cashfree", now_ts=t0 + 10)
        self.assertTrue(ok_o)
        oid = o_res["order_id"]

        # Tampered amount rejected
        tampered_get = MagicMock()
        tampered_get.read.return_value = json.dumps({"order_status": "PAID", "order_amount": 1.0, "order_currency": "INR"}).encode("utf-8")
        tampered_get.__enter__.return_value = tampered_get
        with patch("urllib.request.urlopen", return_value=tampered_get):
            ok_tamp, err_tamp = sub_svc.verify_cashfree_checkout(tok, oid, "cf_pay_1", now_ts=t0 + 15)
        self.assertFalse(ok_tamp)
        self.assertIn("amount mismatch", err_tamp["error"].lower())

        # Valid Cashfree verify activates Premium
        valid_get = MagicMock()
        valid_get.read.return_value = json.dumps({"order_status": "PAID", "order_amount": 99.0, "order_currency": "INR"}).encode("utf-8")
        valid_get.__enter__.return_value = valid_get
        with patch("urllib.request.urlopen", return_value=valid_get):
            ok_v, v_res = sub_svc.verify_cashfree_checkout(tok, oid, "cf_pay_1", now_ts=t0 + 20)
        self.assertTrue(ok_v)
        self.assertEqual("ACTIVE", v_res["status"])

        # Partial refund via Cashfree webhook -> PARTIALLY_REFUNDED
        part_wh = json.dumps({"id": "cf_ref_part", "type": "REFUND_STATUS_WEBHOOK", "data": {"order": {"order_id": oid}, "refund": {"refund_amount": 49.0}}}).encode("utf-8")
        sig_p = base64.b64encode(hmac.new(b"cf_wh", b"1700030025" + part_wh, hashlib.sha256).digest()).decode("ascii")
        ok_p, p_res = sub_svc.process_cashfree_webhook(part_wh, sig_p, "1700030025", now_ts=t0 + 25)
        self.assertTrue(ok_p)
        self.assertTrue(p_res["partial_refund"])

        # Full refund via Cashfree webhook -> EXPIRED
        full_wh = json.dumps({"id": "cf_ref_full", "type": "REFUND_STATUS_WEBHOOK", "data": {"order": {"order_id": oid}, "refund": {"refund_amount": 99.0}}}).encode("utf-8")
        sig_f = base64.b64encode(hmac.new(b"cf_wh", b"1700030030" + full_wh, hashlib.sha256).digest()).decode("ascii")
        ok_f, f_res = sub_svc.process_cashfree_webhook(full_wh, sig_f, "1700030030", now_ts=t0 + 30)
        self.assertTrue(ok_f)
        self.assertEqual("EXPIRED", f_res["status"])

    def test_website_static_routes_unpublished_pricing_and_migrate_neon_dry_run(self):
        import json
        import urllib.request
        from bi_antivirus.backend.migrate_neon import main as migrate_main
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "web_srv")
        port = srv.start()
        try:
            for path, expected in (
                ("/", "BI ANTIVIRUS"),
                ("/styles.css", "#d4af37"),
                ("/app.js", "/api/v1/auth/login"),
                ("/privacy", "Privacy Policy"),
                ("/terms", "Terms of Service"),
                ("/refund", "Refund"),
            ):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                    self.assertEqual(200, r.status)
                    self.assertIn(expected, r.read().decode("utf-8"))

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/subscriptions/plans", timeout=5) as r:
                plans = json.loads(r.read().decode("utf-8"))["plans"]
            by_id = {p["plan_id"]: p for p in plans}
            self.assertEqual("₹149", by_id["premium_monthly"]["original_price_display"])
            self.assertEqual("₹99", by_id["premium_monthly"]["price_display"])
            self.assertEqual("1 month", by_id["premium_monthly"]["duration_label"])
            self.assertEqual("₹399", by_id["premium_3_months"]["original_price_display"])
            self.assertEqual("₹249", by_id["premium_3_months"]["price_display"])
            self.assertEqual("3 months", by_id["premium_3_months"]["duration_label"])
            self.assertEqual("₹799", by_id["premium_6_months"]["original_price_display"])
            self.assertEqual("₹499", by_id["premium_6_months"]["price_display"])
            self.assertEqual("6 months", by_id["premium_6_months"]["duration_label"])
            self.assertEqual("₹1", by_id["premium_7day_trial"]["price_display"])
            self.assertEqual("7 days", by_id["premium_7day_trial"]["duration_label"])
            self.assertTrue(by_id["premium_7day_trial"]["is_paid_trial"])
            for p in plans:
                if p["tier"] == "PREMIUM":
                    self.assertFalse(p["active"])
                    self.assertFalse(p["checkout_enabled"])
        finally:
            srv.stop()

        rc = migrate_main(["--sqlite", str(self.tmp_path / "web_srv" / "accounts.db"), "--backup", str(self.tmp_path / "neon_bak.json"), "--dry-run"])
        self.assertEqual(0, rc)
        self.assertTrue((self.tmp_path / "neon_bak.json").exists())

    def test_centralized_logging_user_isolation_admin_2fa_and_sms_adapter(self):
        import json
        import urllib.error
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server
        from bi_antivirus.backend.security import compute_totp
        from bi_antivirus.backend.sms_otp_adapter import Msg91SmsAdapter, TwoFactorSmsAdapter

        # 1. SMS OTP adapters stay disabled by default and validate +91 numbers
        msg91 = Msg91SmsAdapter(auth_key="k", template_id="tpl")
        ok_s, err_s = msg91.send_sms_otp("+919876543210", "123456")
        self.assertFalse(ok_s)
        self.assertIn("disabled", err_s.lower())
        self.assertTrue(Msg91SmsAdapter.is_valid_indian_phone("+919876543210"))
        self.assertFalse(TwoFactorSmsAdapter.is_valid_indian_phone("+14155551234"))

        # 2. Dashboard routes + User isolation + Admin 2FA gating
        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "cmd_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        admin_info = srv.backend.auth.create_admin("cmdadmin", "AdminStrongPass99!", role="SUPER_ADMIN")
        _, ch = srv.backend.auth.begin_login("cmdadmin", "AdminStrongPass99!")
        _, a_sess = srv.backend.auth.complete_2fa(ch["challenge_token"], totp_code=compute_totp(admin_info["totp_secret"]))
        admin_tok = a_sess["session_token"]

        port = srv.start()
        try:
            for p in ("/dashboard", "/dashboard.css", "/dashboard.js"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{p}", timeout=5) as r:
                    self.assertEqual(200, r.status)

            srv.backend.accounts.register("u1@example.com", "StrongPass123!", "U1")
            otp1 = self.mock_email.sent_messages[-1]["otp_code"]
            _, v1 = srv.backend.accounts.verify_otp("u1@example.com", otp1, purpose="verify_email")
            u1_tok = v1["session_token"]

            # User dashboard succeeds for user, but admin routes return 403 for normal user
            req_ud = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/user/dashboard", headers={"Authorization": f"Bearer {u1_tok}"})
            with urllib.request.urlopen(req_ud, timeout=5) as r:
                ud = json.loads(r.read().decode("utf-8"))
            self.assertEqual("u1@example.com", ud["profile"]["email"])
            self.assertTrue(len(ud["email_deliveries"]) >= 1)

            req_adm_fail = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/admin/overview", headers={"Authorization": f"Bearer {u1_tok}"})
            with self.assertRaises(urllib.error.HTTPError) as err_403:
                urllib.request.urlopen(req_adm_fail, timeout=5)
            self.assertEqual(403, err_403.exception.code)

            # Admin 2FA routes return real counts, logs, email metadata (no OTP!), and SMS catalog
            req_ov = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/admin/overview", headers={"Authorization": f"Bearer {admin_tok}"})
            with urllib.request.urlopen(req_ov, timeout=5) as r:
                ov = json.loads(r.read().decode("utf-8"))
            self.assertEqual(1, ov["total_users"])
            self.assertEqual(10, ov["schema_version"])

            req_el = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/admin/email-logs", headers={"Authorization": f"Bearer {admin_tok}"})
            with urllib.request.urlopen(req_el, timeout=5) as r:
                el_raw = r.read().decode("utf-8")
            self.assertNotIn(otp1, el_raw)

            req_sms = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/admin/sms-providers", headers={"Authorization": f"Bearer {admin_tok}"})
            with urllib.request.urlopen(req_sms, timeout=5) as r:
                sms_data = json.loads(r.read().decode("utf-8"))
            self.assertFalse(sms_data["live_enabled"])
            self.assertEqual(3, len(sms_data["providers"]))
        finally:
            srv.stop()

    def test_neon_manifest_active_filtering_sequences_rollback_and_require_postgres(self):
        import os
        import sqlite3
        import time
        from bi_antivirus.backend.db_adapter import (
            MIGRATION_MANIFEST,
            inspect_sqlite_manifest_counts,
            migrate_sqlite_to_postgres,
            verify_migration_integrity,
        )
        from bi_antivirus.backend.migrate_neon import TABLES

        # 1. Single authoritative 18-table manifest parity
        self.assertEqual(18, len(MIGRATION_MANIFEST))
        self.assertEqual(tuple(s.name for s in MIGRATION_MANIFEST), TABLES)
        for req in ("schema_meta", "email_otps", "sessions", "rate_limits", "email_delivery_logs", "central_security_logs"):
            self.assertIn(req, TABLES)

        # 2. Build a SQLite DB with active + expired OTPs/sessions, empty tables, and missing table check
        db_path = self.tmp_path / "manifest_test.db"
        adb = AccountDatabase(db_path)
        now = time.time()
        with adb._connect() as conn:
            conn.execute(
                "INSERT INTO users(id, email, display_name, password_hash, password_salt, email_verified, created_at, updated_at) "
                "VALUES (10, 'u10@example.com', 'U10', 'h', 's', 1, ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO subscriptions(user_id, plan_id, tier, status, activated_at, expires_at) VALUES (10, 'free', 'FREE', 'ACTIVE', ?, 0)",
                (now,),
            )
            conn.execute(
                "INSERT INTO email_otps(id, email, purpose, otp_hash, otp_salt, expires_at, created_at, consumed) VALUES (1, 'u10@example.com', 'verify_email', 'h1', 's1', ?, ?, 0)",
                (now + 300, now),
            )
            conn.execute(
                "INSERT INTO email_otps(id, email, purpose, otp_hash, otp_salt, expires_at, created_at, consumed) VALUES (2, 'u10@example.com', 'verify_email', 'h2', 's2', ?, ?, 0)",
                (now - 60, now - 360),
            )
            conn.execute(
                "INSERT INTO sessions(session_hash, user_id, expires_at, created_at, revoked) VALUES ('sess_active', 10, ?, ?, 0)",
                (now + 600, now),
            )
            conn.execute(
                "INSERT INTO sessions(session_hash, user_id, expires_at, created_at, revoked) VALUES ('sess_revoked', 10, ?, ?, 1)",
                (now + 600, now),
            )
            conn.execute("INSERT INTO rate_limits(bucket_key, count, window_start) VALUES ('login:u10', 2, ?)", (now,))
            conn.commit()

        rep = inspect_sqlite_manifest_counts(db_path, now_ts=now)
        self.assertEqual(2, rep["email_otps"]["source_total"])
        self.assertEqual(1, rep["email_otps"]["eligible"])
        self.assertEqual(1, rep["email_otps"]["excluded_expired"])
        self.assertEqual(2, rep["sessions"]["source_total"])
        self.assertEqual(1, rep["sessions"]["eligible"])
        self.assertEqual(1, rep["sessions"]["excluded_expired"])

        # 3. Simulated Postgres connection: verify ON CONFLICT idempotency, setval() sequence sync, and integrity verification
        class _FakeCursor:
            def __init__(self, row):
                self._row = row

            def fetchone(self):
                return self._row

        class _FakePgConn:
            def __init__(self, fail_on_table=None, mismatch_table=None, orphan_table=None):
                self.executed = []
                self.committed = 0
                self.rolled_back = 0
                self.fail_on_table = fail_on_table
                self.mismatch_table = mismatch_table
                self.orphan_table = orphan_table
                self.counts = {s.name: 0 for s in MIGRATION_MANIFEST}
                self.seen_keys = set()

            def execute(self, sql, params=()):
                self.executed.append((sql, tuple(params)))
                if self.fail_on_table and f"INTO {self.fail_on_table}(" in sql:
                    raise RuntimeError("Simulated mid-migration failure")
                for s in MIGRATION_MANIFEST:
                    if f"INTO {s.name}(" in sql:
                        key = (s.name, tuple(params[: len(s.pk_columns)]))
                        if key not in self.seen_keys:
                            self.seen_keys.add(key)
                            self.counts[s.name] += 1
                        return _FakeCursor(None)
                    if f"SELECT COUNT(*) AS cnt FROM {s.name} t WHERE NOT EXISTS" in sql:
                        return _FakeCursor({"cnt": 1 if self.orphan_table == s.name else 0})
                    if sql.strip() == f"SELECT COUNT(*) AS cnt FROM {s.name}":
                        cnt = 0 if self.mismatch_table == s.name else self.counts[s.name]
                        return _FakeCursor({"cnt": cnt})
                return _FakeCursor({"cnt": 0})

            def commit(self):
                self.committed += 1

            def rollback(self):
                self.rolled_back += 1

        pg = _FakePgConn()
        m1 = migrate_sqlite_to_postgres(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg)
        self.assertEqual(1, pg.committed)
        self.assertEqual(0, pg.rolled_back)
        self.assertEqual(1, m1["users"])
        self.assertEqual(1, m1["email_otps"])
        self.assertEqual(1, m1["sessions"])
        self.assertEqual(1, m1["rate_limits"])
        self.assertEqual(9, m1["schema_meta"])
        self.assertTrue(any("pg_get_serial_sequence('users', 'id')" in sql for sql, _ in pg.executed))
        self.assertTrue(any("pg_get_serial_sequence('email_otps', 'id')" in sql for sql, _ in pg.executed))

        # Idempotent rerun does not duplicate rows
        migrate_sqlite_to_postgres(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg)
        integ = verify_migration_integrity(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg)
        self.assertTrue(integ["verified"])
        self.assertTrue(integ["counts_ok"])
        self.assertTrue(integ["orphans_ok"])

        # Mismatched count & orphan detection fail verification
        pg_mismatch = _FakePgConn(mismatch_table="users")
        pg_mismatch.counts = dict(pg.counts)
        self.assertFalse(verify_migration_integrity(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg_mismatch)["verified"])

        pg_orphan = _FakePgConn(orphan_table="sessions")
        pg_orphan.counts = dict(pg.counts)
        self.assertFalse(verify_migration_integrity(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg_orphan)["orphans_ok"])

        # Interrupted migration rolls back cleanly
        pg_fail = _FakePgConn(fail_on_table="sessions")
        with self.assertRaises(RuntimeError):
            migrate_sqlite_to_postgres(db_path, "postgresql://unused", now_ts=now, pg_conn_override=pg_fail)
        self.assertEqual(1, pg_fail.rolled_back)
        self.assertEqual(0, pg_fail.committed)

        # Missing table in SQLite handled gracefully
        partial_db = self.tmp_path / "partial.db"
        pconn = sqlite3.connect(str(partial_db))
        pconn.execute("CREATE TABLE schema_meta (version INTEGER PRIMARY KEY)")
        pconn.execute("INSERT INTO schema_meta(version) VALUES (5)")
        pconn.commit()
        pconn.close()
        partial_rep = inspect_sqlite_manifest_counts(partial_db, now_ts=now)
        self.assertEqual(0, partial_rep["users"]["present"])
        self.assertEqual(1, partial_rep["schema_meta"]["source_total"])

        # 4. BI_REQUIRE_POSTGRES=1 blocks silent fallback to ephemeral SQLite
        prev = os.environ.get("BI_REQUIRE_POSTGRES")
        try:
            os.environ["BI_REQUIRE_POSTGRES"] = "1"
            with self.assertRaises(RuntimeError):
                AccountDatabase(self.tmp_path / "blocked.db", database_url="")
        finally:
            if prev is None:
                os.environ.pop("BI_REQUIRE_POSTGRES", None)
            else:
                os.environ["BI_REQUIRE_POSTGRES"] = prev

    def test_email_otp_login_and_feature_based_entitlements(self):
        import json
        import urllib.error
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "otp_ent_srv")
        srv.backend.accounts.email_adapter = self.mock_email
        port = srv.start()
        try:
            # 1. Passwordless Gmail/email OTP login creates Free account & returns session token
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/auth/email-otp/request",
                data=json.dumps({"email": "gmailuser@gmail.com"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(200, r.status)
            otp = self.mock_email.sent_messages[-1]["otp_code"]

            vreq = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/auth/email-otp/verify",
                data=json.dumps({"email": "gmailuser@gmail.com", "otp_code": otp}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(vreq, timeout=5) as r:
                vdata = json.loads(r.read().decode("utf-8"))
            self.assertTrue(vdata["verified"])
            tok = vdata["session_token"]
            self.assertEqual("FREE", vdata["subscription"]["tier"])

            # 2. Unauthenticated entitlement check -> 401
            with self.assertRaises(urllib.error.HTTPError) as unauth:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/entitlements?feature_id=web_shield", timeout=5)
            self.assertEqual(401, unauth.exception.code)

            # 3. Free user: Core AV & Privacy/Wi-Fi allowed; Premium-only features blocked
            for fid, expected_allowed in (("core_app_scan", True), ("privacy_audit", True), ("wifi_security", True), ("web_shield", False), ("qr_scanner", False), ("rocket_boost", False)):
                ereq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/entitlements?feature_id={fid}",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                with urllib.request.urlopen(ereq, timeout=5) as r:
                    ed = json.loads(r.read().decode("utf-8"))
                self.assertEqual(expected_allowed, ed["allowed"], msg=f"feature={fid}")
        finally:
            srv.stop()

    def test_guest_requests_rejected_on_all_protected_endpoints(self):
        import json
        import urllib.error
        import urllib.request
        from bi_antivirus.backend.production_server import create_production_server

        srv = create_production_server(host="127.0.0.1", port=0, backend_dir=self.tmp_path / "guest_srv")
        port = srv.start()
        try:
            # Public read-only endpoints succeed for guests
            for pub in ("/api/v1/health", "/api/v1/subscriptions/plans"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{pub}", timeout=5) as r:
                    self.assertEqual(200, r.status)

            # Protected GET endpoints reject guest / invalid tokens with 401/403
            for ep in (
                "/api/v1/auth/session",
                "/api/v1/user/dashboard",
                "/api/v1/entitlements?feature_id=core_app_scan",
                "/api/v1/usage/status",
                "/api/v1/subscriptions/status",
                "/api/v1/payments/history",
                "/api/v1/account/profile",
                "/api/v1/admin/overview",
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{ep}",
                    headers={"Authorization": "Bearer guest"},
                )
                with self.assertRaises(urllib.error.HTTPError, msg=f"GET {ep}") as err:
                    urllib.request.urlopen(req, timeout=5)
                self.assertIn(err.exception.code, (400, 401, 403))

            # Protected POST endpoints reject guest tokens with 401/403
            for ep, payload in (
                ("/api/v1/usage/consume", {"feature_id": "web_shield"}),
                ("/api/v1/subscriptions/cancel", {}),
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{ep}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer guest"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError, msg=f"POST {ep}") as err:
                    urllib.request.urlopen(req, timeout=5)
                self.assertIn(err.exception.code, (400, 401, 403))
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
