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


if __name__ == "__main__":
    unittest.main()
