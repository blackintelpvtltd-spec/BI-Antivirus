import hashlib
import hmac
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from bi_antivirus.backend.account_service import AccountDatabase, AccountService, MockEmailAdapter
from bi_antivirus.backend.db_adapter import MIGRATION_MANIFEST, translate_sql_for_postgres
from bi_antivirus.backend.subscription_payment_service import (
    RAZORPAY_PAYMENT_LINK_CATALOG,
    RazorpayAdapter,
    SubscriptionPaymentService,
)
from bi_antivirus.backend.update_server import CentralUpdateBackend, CentralUpdateHTTPSServer


def _sign_webhook(body: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class ProductionUpgradeBackendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp_path = Path(self.tmp.name)
        self.db = AccountDatabase(self.tmp_path / "accounts.db")
        self.email = MockEmailAdapter()
        self.accounts = AccountService(self.db, email_adapter=self.email, production_mode=False)
        self.webhook_secret = "whsec_test_secret_12345"
        self.rzp = RazorpayAdapter(key_id="rzp_test_1", key_secret="rzp_sec_1", webhook_secret=self.webhook_secret)
        self.subs = SubscriptionPaymentService(self.accounts, razorpay=self.rzp)
        self._dyn_counter = 0
        self._dyn_lock = threading.Lock()
        self._env_patch = patch.dict(os.environ, {"BI_PAYMENTS_LIVE_ENABLED": "1", "BI_PRODUCTION_MODE": "0"})
        self._env_patch.start()
        self._rzp_patch = patch.object(self.rzp, "create_payment_link", side_effect=self._fake_create_payment_link)
        self._rzp_patch.start()

    def _fake_create_payment_link(
        self,
        amount_paise: int,
        currency: str,
        description: str,
        reference_id: str,
        customer_email: str,
        notes: dict,
        expire_by=None,
        customer_name: str = "",
    ):
        with self._dyn_lock:
            self._dyn_counter += 1
            idx = self._dyn_counter
        plink_id = f"plink_dyn_{idx:04d}"
        return True, {
            "id": plink_id,
            "short_url": f"https://rzp.io/i/dyn{idx:04d}",
            "amount": amount_paise,
            "currency": currency,
            "reference_id": reference_id,
            "expire_by": expire_by,
            "status": "created",
        }

    def tearDown(self):
        self._rzp_patch.stop()
        self._env_patch.stop()
        self.tmp.cleanup()

    def _register_and_login(self, email: str, password: str = "StrongPass#123", now: float = 1_700_000_000.0) -> str:
        ok, res = self.accounts.register(email, password, "User", now_ts=now)
        self.assertTrue(ok, res)
        otp = self.email.sent_messages[-1]["otp_code"]
        ok_v, res_v = self.accounts.verify_otp(email, otp, purpose="verify_email", now_ts=now + 5)
        self.assertTrue(ok_v, res_v)
        ok_l, res_l = self.accounts.login(email, password, now_ts=now + 10)
        self.assertTrue(ok_l, res_l)
        return res_l["session_token"]

    def test_schema_v7_and_manifest_tables(self):
        names = {s.name for s in MIGRATION_MANIFEST}
        self.assertIn("support_tickets", names)
        self.assertIn("support_ticket_replies", names)
        self.assertIn("support_ticket_notes", names)
        self.assertIn("support_ticket_status_history", names)
        pg_sql, needs_ret = translate_sql_for_postgres("INSERT INTO support_ticket_notes(ticket_id) VALUES (?)")
        self.assertTrue(needs_ret)
        self.assertIn("RETURNING id", pg_sql)

    def test_auth_otp_cooldown_expiry_and_forgot_password(self):
        now = 1_700_000_000.0
        ok, _ = self.accounts.register("alice@example.com", "OldPass#123", "Alice", now_ts=now)
        self.assertTrue(ok)
        otp = self.email.sent_messages[-1]["otp_code"]

        # Cooldown enforced
        ok_cd, res_cd = self.accounts.send_otp("alice@example.com", purpose="verify_email", now_ts=now + 10)
        self.assertFalse(ok_cd)
        self.assertIn("wait", res_cd["error"].lower())

        # Invalid OTP
        ok_bad, _ = self.accounts.verify_otp("alice@example.com", "000000", purpose="verify_email", now_ts=now + 15)
        self.assertFalse(ok_bad)

        # Expired OTP
        ok_exp, res_exp = self.accounts.verify_otp("alice@example.com", otp, purpose="verify_email", now_ts=now + 350)
        self.assertFalse(ok_exp)
        self.assertIn("expired", res_exp["error"].lower())

        # Fresh OTP + Verify + Forgot Password
        ok_new, _ = self.accounts.send_otp("alice@example.com", purpose="verify_email", now_ts=now + 400)
        self.assertTrue(ok_new)
        otp2 = self.email.sent_messages[-1]["otp_code"]
        self.assertTrue(self.accounts.verify_otp("alice@example.com", otp2, purpose="verify_email", now_ts=now + 405)[0])

        ok_fp, _ = self.accounts.request_password_reset("alice@example.com", now_ts=now + 500)
        self.assertTrue(ok_fp)
        reset_otp = self.email.sent_messages[-1]["otp_code"]
        ok_conf, _ = self.accounts.confirm_password_reset("alice@example.com", reset_otp, "NewPass#456", now_ts=now + 510)
        self.assertTrue(ok_conf)

        self.assertFalse(self.accounts.login("alice@example.com", "OldPass#123", now_ts=now + 520)[0])
        self.assertTrue(self.accounts.login("alice@example.com", "NewPass#456", now_ts=now + 525)[0])

    def test_first_time_registration_gmail_otp_session_and_failures(self):
        now = 1_700_000_000.0
        # Invalid email & weak password
        self.assertFalse(self.accounts.register("bad-email", "Strong#123", "Alice", now_ts=now)[0])
        self.assertFalse(self.accounts.register("newuser@gmail.com", "short", "Alice", now_ts=now)[0])

        # Valid Gmail registration creates pending unverified account + dispatches OTP
        ok_reg, res_reg = self.accounts.register("newuser@gmail.com", "Strong#123", "New User", now_ts=now)
        self.assertTrue(ok_reg, res_reg)
        self.assertFalse(res_reg["email_verified"])
        self.assertTrue(res_reg["otp_dispatched"])
        otp1 = self.email.sent_messages[-1]["otp_code"]

        # Duplicate registration blocked
        ok_dup, _ = self.accounts.register("newuser@gmail.com", "Strong#123", "New User", now_ts=now + 5)
        self.assertFalse(ok_dup)

        # Unverified account cannot login before OTP verification
        ok_pre_login, res_pre = self.accounts.login("newuser@gmail.com", "Strong#123", now_ts=now + 10)
        self.assertFalse(ok_pre_login)
        self.assertTrue(res_pre.get("email_verification_required"))

        # 5 failed attempts consume the OTP
        for i in range(5):
            ok_fail, _ = self.accounts.verify_otp("newuser@gmail.com", "999999", purpose="verify_email", now_ts=now + 15 + i)
            self.assertFalse(ok_fail)

        # Resend after cooldown succeeds; Resend failure surfaces error
        ok_resend, _ = self.accounts.send_otp("newuser@gmail.com", purpose="verify_email", now_ts=now + 80)
        self.assertTrue(ok_resend)
        otp2 = self.email.sent_messages[-1]["otp_code"]

        # Correct OTP verification verifies email and issues session token automatically
        ok_ver, res_ver = self.accounts.verify_otp("newuser@gmail.com", otp2, purpose="verify_email", now_ts=now + 90)
        self.assertTrue(ok_ver, res_ver)
        tok = res_ver.get("session_token", "")
        self.assertTrue(bool(tok))
        prof = self.accounts.get_profile(tok, now_ts=now + 95)
        self.assertIsNotNone(prof)
        self.assertTrue(prof["email_verified"])

    def test_all_four_payment_link_intents_and_catalog(self):
        now = 1_700_000_000.0
        tok = self._register_and_login("plans@example.com", now=now)
        tok2 = self._register_and_login("otheruser@example.com", now=now + 1)
        expected = {
            "trial_7d": (100, 7),
            "premium_monthly": (9900, 30),
            "premium_3_months": (24900, 90),
            "premium_6_months": (39900, 180),
        }
        retired_slugs = ("aAOKXgPb", "YLdek4E", "M3uHlvi", "hHD7XNK")
        catalog = {c["plan_id"]: c for c in self.subs.get_payment_link_catalog()}
        self.assertEqual(set(expected.keys()), set(catalog.keys()))
        seen_urls = set()
        for pid, (exp_paise, exp_days) in expected.items():
            self.assertNotIn("payment_link_url", catalog[pid])
            self.assertTrue(catalog[pid]["dynamic_only"])
            self.assertEqual(exp_paise, catalog[pid]["amount_paise"])
            self.assertEqual(exp_days, catalog[pid]["duration_days"])
            ok, intent = self.subs.create_payment_link_intent(tok, pid, now_ts=now + 10)
            self.assertTrue(ok, intent)
            self.assertTrue(intent["dynamic_link"])
            self.assertTrue(intent["payment_link_url"].startswith("https://rzp.io/i/dyn"))
            for slug in retired_slugs:
                self.assertNotIn(slug, intent["payment_link_url"])
            self.assertEqual(exp_paise, intent["amount_paise"])
            self.assertEqual(int(now + 10) + 900, int(intent["expires_at"]))
            self.assertNotIn(intent["payment_link_url"], seen_urls)
            seen_urls.add(intent["payment_link_url"])

        # Two different Gmail accounts generate independent dynamic links
        ok2, int2 = self.subs.create_payment_link_intent(tok2, "premium_monthly", now_ts=now + 20)
        self.assertTrue(ok2, int2)
        self.assertNotIn(int2["payment_link_url"], seen_urls)

        # BI_PAYMENTS_LIVE_ENABLED=0 must block live dynamic link creation
        with patch.dict(os.environ, {"BI_PAYMENTS_LIVE_ENABLED": "0"}):
            ok_dis, res_dis = self.subs.create_payment_link_intent(tok, "premium_monthly", now_ts=now + 30)
            self.assertFalse(ok_dis)
            self.assertIn("disabled", res_dis["error"].lower())

        # Credential mode detection & blocking TEST credentials in production live mode
        self.assertEqual("TEST", self.rzp.credential_mode())
        self.assertEqual("LIVE", RazorpayAdapter(key_id="rzp_live_abc", key_secret="sec").credential_mode())
        self.assertEqual("UNCONFIGURED", RazorpayAdapter(key_id="", key_secret="").credential_mode())
        caps = self.subs.get_payment_gateway_capabilities()
        self.assertEqual("TEST", caps["razorpay_mode"])
        self.assertFalse(caps["live_ready"])
        with patch.dict(os.environ, {"BI_PRODUCTION_MODE": "1", "BI_PAYMENTS_LIVE_ENABLED": "1"}):
            ok_prod_test, res_prod_test = self.subs.create_payment_link_intent(tok, "premium_monthly", now_ts=now + 35)
            self.assertFalse(ok_prod_test)
            self.assertIn("test mode", res_prod_test["error"].lower())

    def test_payment_link_webhook_lifecycle_security_and_trial_abuse(self):
        now = 1_700_000_000.0
        tok = self._register_and_login("buyer@example.com", now=now)
        other_tok = self._register_and_login("other@example.com", now=now + 1)

        # Pending intent never grants Premium
        ok_i, intent = self.subs.create_payment_link_intent(tok, "trial_7d", now_ts=now + 20)
        self.assertTrue(ok_i, intent)
        self.assertTrue(intent["payment_link_url"].startswith("https://rzp.io/i/dyn"))
        self.assertEqual(intent["status"], "PENDING")
        self.assertEqual(self.accounts.get_user_entitlements(tok, "web_shield", now_ts=now + 25)[1]["allowed"], False)

        # Invalid signature rejected
        bad_body = json.dumps({"id": "evt_bad", "event": "payment_link.paid", "payload": {}}).encode("utf-8")
        ok_sig, _ = self.subs.process_razorpay_webhook(bad_body, "invalid_sig", now_ts=now + 30)
        self.assertFalse(ok_sig)

        # Wrong amount rejected
        wrong_amt_payload = {
            "id": "evt_wrong_amt",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                "payment": {"entity": {"id": "pay_wrong1", "amount": 50, "currency": "INR", "method": "upi"}},
            },
        }
        wb1 = json.dumps(wrong_amt_payload).encode("utf-8")
        ok_wa, res_wa = self.subs.process_razorpay_webhook(wb1, _sign_webhook(wb1, self.webhook_secret), now_ts=now + 35)
        self.assertFalse(ok_wa)
        self.assertIn("amount", res_wa["error"].lower())

        # Wrong currency rejected
        wrong_cur_payload = {
            "id": "evt_wrong_cur",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                "payment": {"entity": {"id": "pay_wrong_cur", "amount": 100, "currency": "USD", "method": "card"}},
            },
        }
        wbc = json.dumps(wrong_cur_payload).encode("utf-8")
        ok_wc, res_wc = self.subs.process_razorpay_webhook(wbc, _sign_webhook(wbc, self.webhook_secret), now_ts=now + 37)
        self.assertFalse(ok_wc)
        self.assertIn("currency", res_wc["error"].lower())

        # Retired static payment-link ID rejected
        wrong_link_payload = {
            "id": "evt_wrong_link",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": "aAOKXgPb", "reference_id": intent["reference_id"]}},
                "payment": {"entity": {"id": "pay_wrong2", "amount": 100, "currency": "INR", "method": "upi"}},
            },
        }
        wb2 = json.dumps(wrong_link_payload).encode("utf-8")
        ok_wl, _ = self.subs.process_razorpay_webhook(wb2, _sign_webhook(wb2, self.webhook_secret), now_ts=now + 40)
        self.assertFalse(ok_wl)

        # Wrong-user association rejected
        wrong_user_payload = {
            "id": "evt_wrong_user",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {
                    "entity": {
                        "id": intent["payment_link_id"],
                        "reference_id": intent["reference_id"],
                        "notes": {"email": "other@example.com"},
                    }
                },
                "payment": {"entity": {"id": "pay_wrong3", "amount": 100, "currency": "INR", "method": "upi"}},
            },
        }
        wb3 = json.dumps(wrong_user_payload).encode("utf-8")
        ok_wu, res_wu = self.subs.process_razorpay_webhook(wb3, _sign_webhook(wb3, self.webhook_secret), now_ts=now + 45)
        self.assertFalse(ok_wu)
        self.assertIn("wrong-user", res_wu["error"].lower())

        # Valid trial_7d webhook activates 7-day Premium
        valid_trial = {
            "id": "evt_trial_ok",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                "payment": {"entity": {"id": "pay_trial_1", "amount": 100, "currency": "INR", "method": "upi", "status": "captured"}},
            },
        }
        wb_ok = json.dumps(valid_trial).encode("utf-8")
        ok_act, res_act = self.subs.process_razorpay_webhook(wb_ok, _sign_webhook(wb_ok, self.webhook_secret), now_ts=now + 50)
        self.assertTrue(ok_act, res_act)
        self.assertEqual(res_act["tier"], "PREMIUM")
        self.assertTrue(self.accounts.get_user_entitlements(tok, "web_shield", now_ts=now + 55)[1]["allowed"])
        self.assertFalse(self.accounts.get_user_entitlements(other_tok, "web_shield", now_ts=now + 55)[1]["allowed"])

        # Duplicate webhook ignored idempotently
        ok_dup, res_dup = self.subs.process_razorpay_webhook(wb_ok, _sign_webhook(wb_ok, self.webhook_secret), now_ts=now + 60)
        self.assertTrue(ok_dup)
        self.assertTrue(res_dup.get("duplicate_webhook"))

        # Trial abuse blocked on second attempt
        ok_abuse, res_abuse = self.subs.create_payment_link_intent(tok, "trial_7d", now_ts=now + 70)
        self.assertFalse(ok_abuse)
        self.assertIn("once", res_abuse["error"].lower())

        # Renewal extends existing active subscription
        ok_m, m_intent = self.subs.create_payment_link_intent(tok, "premium_monthly", now_ts=now + 80)
        self.assertTrue(ok_m)
        renew_payload = {
            "id": "evt_renew_ok",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": m_intent["payment_link_id"], "reference_id": m_intent["reference_id"]}},
                "payment": {"entity": {"id": "pay_month_1", "amount": 9900, "currency": "INR", "method": "card"}},
            },
        }
        wb_ren = json.dumps(renew_payload).encode("utf-8")
        ok_r, res_r = self.subs.process_razorpay_webhook(wb_ren, _sign_webhook(wb_ren, self.webhook_secret), now_ts=now + 90)
        self.assertTrue(ok_r, res_r)
        self.assertGreater(res_r["expires_at"], now + 50 + 36 * 86400)

        # Cancelled link for other user does not grant Premium
        ok_c_int, c_intent = self.subs.create_payment_link_intent(other_tok, "premium_3_months", now_ts=now + 100)
        self.assertTrue(ok_c_int)
        cancel_payload = {
            "id": "evt_cancel_1",
            "event": "payment_link.cancelled",
            "payload": {
                "payment_link": {"entity": {"id": c_intent["payment_link_id"], "reference_id": c_intent["reference_id"]}},
                "payment": {"entity": {"amount": 24900, "currency": "INR", "method": "upi"}},
            },
        }
        wb_can = json.dumps(cancel_payload).encode("utf-8")
        ok_can, _ = self.subs.process_razorpay_webhook(wb_can, _sign_webhook(wb_can, self.webhook_secret), now_ts=now + 110)
        self.assertTrue(ok_can)
        self.assertFalse(self.accounts.get_user_entitlements(other_tok, "web_shield", now_ts=now + 115)[1]["allowed"])

        # Refund downgrades buyer back to FREE
        refund_payload = {
            "id": "evt_refund_1",
            "event": "refund.processed",
            "payload": {"payment": {"entity": {"id": "pay_month_1", "amount": 9900, "amount_refunded": 9900}}},
        }
        wb_ref = json.dumps(refund_payload).encode("utf-8")
        ok_ref, res_ref = self.subs.process_razorpay_webhook(wb_ref, _sign_webhook(wb_ref, self.webhook_secret), now_ts=now + 120)
        self.assertTrue(ok_ref, res_ref)
        self.assertFalse(self.accounts.get_user_entitlements(tok, "web_shield", now_ts=now + 125)[1]["allowed"])

        # Admin analytics aggregates cleanly
        analytics = self.subs.get_admin_payment_analytics(now_ts=now + 130)
        self.assertEqual(analytics["total_registered_users"], 2)
        self.assertEqual(analytics["total_successful_payments"], 1)
        self.assertEqual(analytics["refunded_payments"], 1)

    def test_upi_no_email_webhook_reconciliation_and_exact_durations(self):
        now = 1_700_000_000.0
        tok = self._register_and_login("upiuser@gmail.com", now=now)
        ok_i, intent = self.subs.create_payment_link_intent(tok, "premium_3_months", now_ts=now + 10)
        self.assertTrue(ok_i)
        upi_webhook = {
            "id": "evt_upi_no_email",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": intent["payment_link_id"]}},
                "payment": {"entity": {"id": "pay_upi_noemail_1", "amount": 24900, "currency": "INR", "method": "upi"}},
            },
        }
        wb = json.dumps(upi_webhook).encode("utf-8")
        ok_w, res_w = self.subs.process_razorpay_webhook(wb, _sign_webhook(wb, self.webhook_secret), now_ts=now + 20)
        self.assertTrue(ok_w, res_w)
        self.assertAlmostEqual(res_w["expires_at"], now + 20 + 90 * 86400, delta=5.0)

        # Delayed activation repair via reconcile_user_payment
        with self.db._lock, self.db._connect() as conn:
            conn.execute("UPDATE subscriptions SET plan_id = 'free_standard', tier = 'FREE', status = 'FREE', expires_at = 0")
            conn.commit()
        ok_st, st_before = self.subs.get_user_payment_status(tok, reference_id=intent["reference_id"], now_ts=now + 30)
        self.assertTrue(ok_st)
        self.assertEqual(st_before["payment_status"], "PAID")
        self.assertEqual(st_before["tier"], "FREE")

        ok_rec, rec = self.subs.reconcile_user_payment(tok, reference_id=intent["reference_id"], now_ts=now + 35)
        self.assertTrue(ok_rec, rec)
        self.assertEqual(rec["tier"], "PREMIUM")
        self.assertEqual(rec["subscription_status"], "ACTIVE")

        # 180-day renewal extends existing active subscription
        ok_6, int6 = self.subs.create_payment_link_intent(tok, "premium_6_months", now_ts=now + 40)
        self.assertTrue(ok_6)
        w6 = json.dumps({
            "id": "evt_6m_ok",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": int6["payment_link_id"], "reference_id": int6["reference_id"]}},
                "payment": {"entity": {"id": "pay_6m_1", "amount": 39900, "currency": "INR", "method": "netbanking"}},
            },
        }).encode("utf-8")
        ok_w6, res_w6 = self.subs.process_razorpay_webhook(w6, _sign_webhook(w6, self.webhook_secret), now_ts=now + 50)
        self.assertTrue(ok_w6, res_w6)
        self.assertGreater(res_w6["expires_at"], now + 35 + (90 + 180 - 1) * 86400)

    def test_repeated_monthly_purchases_plink_id_and_history_retention(self):
        now = 1_700_000_000.0
        tok = self._register_and_login("repeat@gmail.com", now=now)
        for idx in range(1, 4):
            ok_i, intent = self.subs.create_payment_link_intent(tok, "premium_monthly", now_ts=now + idx * 10)
            self.assertTrue(ok_i)
            payload = {
                "id": f"evt_rep_{idx}",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                    "payment": {"entity": {"id": f"pay_rep_{idx}", "amount": 9900, "currency": "INR", "method": "upi"}},
                },
            }
            wb = json.dumps(payload).encode("utf-8")
            ok_w, res_w = self.subs.process_razorpay_webhook(wb, _sign_webhook(wb, self.webhook_secret), now_ts=now + idx * 10 + 5)
            self.assertTrue(ok_w, res_w)

        ok_h, hist = self.subs.get_user_payment_history(tok, now_ts=now + 100)
        self.assertTrue(ok_h)
        self.assertEqual(len(hist), 3)
        self.assertTrue(all(h["status"] == "PAID" for h in hist))
        ok_s, sub = self.subs.get_user_subscription_state(tok, now_ts=now + 100)
        self.assertTrue(ok_s)
        self.assertEqual(sub["tier"], "PREMIUM")
        self.assertGreater(sub["expires_at"], now + 89 * 86400)

    def test_expiry_retry_delayed_webhook_refund_and_admin_filters(self):
        now = 1_700_000_000.0
        tok = self._register_and_login("expiry@gmail.com", now=now)

        # 1. Link expires after 15 minutes (900s) and never activates Premium
        ok_e, int_exp = self.subs.create_payment_link_intent(tok, "premium_monthly", now_ts=now + 10)
        self.assertTrue(ok_e)
        ok_st, st_exp = self.subs.get_user_payment_status(tok, reference_id=int_exp["reference_id"], now_ts=now + 915)
        self.assertTrue(ok_st)
        self.assertEqual(st_exp["payment_status"], "EXPIRED")
        self.assertTrue(st_exp["is_expired"])
        self.assertEqual(st_exp["tier"], "FREE")

        # 2. Retry ("Pay Again") creates a fresh link and new intent
        ok_r, int_retry = self.subs.create_payment_link_intent(tok, "premium_monthly", force_new=True, now_ts=now + 920)
        self.assertTrue(ok_r)
        self.assertNotEqual(int_retry["payment_link_id"], int_exp["payment_link_id"])
        self.assertNotEqual(int_retry["reference_id"], int_exp["reference_id"])

        # 3. Delayed webhook: if payment completed BEFORE expiry (created_at <= link_expires_at), it still activates
        ok_d, int_del = self.subs.create_payment_link_intent(tok, "premium_monthly", force_new=True, now_ts=now + 1000)
        self.assertTrue(ok_d)
        self.subs.get_user_payment_status(tok, reference_id=int_del["reference_id"], now_ts=now + 1905)
        delayed_wh = json.dumps({
            "id": "evt_delayed_ok",
            "event": "payment_link.paid",
            "payload": {
                "payment_link": {"entity": {"id": int_del["payment_link_id"], "reference_id": int_del["reference_id"]}},
                "payment": {
                    "entity": {
                        "id": "pay_delayed_1",
                        "amount": 9900,
                        "currency": "INR",
                        "method": "upi",
                        "created_at": int(now + 1500),
                    }
                },
            },
        }).encode("utf-8")
        ok_dw, res_dw = self.subs.process_razorpay_webhook(delayed_wh, _sign_webhook(delayed_wh, self.webhook_secret), now_ts=now + 1910)
        self.assertTrue(ok_dw, res_dw)
        self.assertEqual(res_dw["tier"], "PREMIUM")

        # 4. Refund downgrades user to FREE/EXPIRED
        refund_wh = json.dumps({
            "id": "evt_refund_full",
            "event": "refund.processed",
            "payload": {"payment": {"entity": {"id": "pay_delayed_1", "amount": 9900, "amount_refunded": 9900}}},
        }).encode("utf-8")
        ok_ref, res_ref = self.subs.process_razorpay_webhook(refund_wh, _sign_webhook(refund_wh, self.webhook_secret), now_ts=now + 1950)
        self.assertTrue(ok_ref, res_ref)
        self.assertEqual(res_ref["status"], "EXPIRED")
        self.assertFalse(self.accounts.get_user_entitlements(tok, "web_shield", now_ts=now + 1955)[1]["allowed"])

        # 5. Admin payment filters
        self.assertGreaterEqual(len(self.subs.admin_list_payments("EXPIRED")), 1)
        self.assertGreaterEqual(len(self.subs.admin_list_payments("REFUNDED")), 1)
        self.assertEqual(len(self.subs.admin_list_payments("PENDING")), 0)

    def test_razorpay_adapter_expire_by_buffer_and_http_400_logging(self):
        import io
        import urllib.error

        captured_payloads = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({"id": "plink_buf_1", "short_url": "https://rzp.io/i/buf1"}).encode("utf-8")

        def _fake_urlopen(req, timeout=12):
            captured_payloads.append(json.loads(req.data.decode("utf-8")))
            return _FakeResp()

        adapter = RazorpayAdapter(key_id="rzp_test_buf", key_secret="sec_buf")
        with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            ok, res = adapter.create_payment_link(
                amount_paise=100,
                currency="INR",
                description="BI Antivirus 7-Day Paid Trial",
                reference_id="BIPL-1-1700000000-ABC123",
                customer_email="u@gmail.com",
                notes={"plan_id": "trial_7d"},
                expire_by=1_700_000_900,
            )
        self.assertTrue(ok, res)
        self.assertEqual(1_700_000_960, captured_payloads[0]["expire_by"])

        err_body = json.dumps({
            "error": {
                "code": "BAD_REQUEST_ERROR",
                "description": "expire_by should be at least 15 minutes after current time",
            }
        }).encode("utf-8")
        http_err = urllib.error.HTTPError(
            url="https://api.razorpay.com/v1/payment_links",
            code=400,
            msg="Bad Request",
            hdrs=None,
            fp=io.BytesIO(err_body),
        )
        with patch("urllib.request.urlopen", side_effect=http_err):
            ok_err, res_err = adapter.create_payment_link(
                amount_paise=100,
                currency="INR",
                description="BI Antivirus 7-Day Paid Trial",
                reference_id="BIPL-1-1700000000-ERR",
                customer_email="u@gmail.com",
                notes={"plan_id": "trial_7d"},
                expire_by=1_700_000_900,
            )
        self.assertFalse(ok_err)
        self.assertEqual("BAD_REQUEST_ERROR", res_err.get("gateway_error_code"))
        self.assertIn("HTTP 400", res_err.get("error", ""))

    def test_all_four_plans_reject_wrong_amount_currency_user_and_reference_id(self):
        now = 1_700_000_000.0
        tok_a = self._register_and_login("plan_owner@gmail.com", now=now)
        tok_b = self._register_and_login("other_buyer@gmail.com", now=now + 1)
        plans = [
            ("trial_7d", 100, 7),
            ("premium_monthly", 9900, 30),
            ("premium_3_months", 24900, 90),
            ("premium_6_months", 39900, 180),
        ]
        for idx, (pid, amt_paise, days) in enumerate(plans):
            t = now + 20 + idx * 10
            ok_i, intent = self.subs.create_payment_link_intent(tok_a, pid, now_ts=t)
            self.assertTrue(ok_i, intent)
            self.assertEqual(pid, intent["plan_id"])
            self.assertEqual(amt_paise, intent["amount_paise"])
            self.assertEqual("INR", intent["currency"])
            self.assertEqual(days, intent["duration_days"])

            # 1. Wrong amount
            wb_amt = json.dumps({
                "id": f"evt_wamt_{pid}",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                    "payment": {"entity": {"id": f"pay_wamt_{pid}", "amount": amt_paise + 100, "currency": "INR", "method": "upi"}},
                },
            }).encode("utf-8")
            ok_a, res_a = self.subs.process_razorpay_webhook(wb_amt, _sign_webhook(wb_amt, self.webhook_secret), now_ts=t + 1)
            self.assertFalse(ok_a)
            self.assertIn("amount", res_a["error"].lower())

            # 2. Wrong currency
            wb_cur = json.dumps({
                "id": f"evt_wcur_{pid}",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"]}},
                    "payment": {"entity": {"id": f"pay_wcur_{pid}", "amount": amt_paise, "currency": "USD", "method": "card"}},
                },
            }).encode("utf-8")
            ok_c, res_c = self.subs.process_razorpay_webhook(wb_cur, _sign_webhook(wb_cur, self.webhook_secret), now_ts=t + 2)
            self.assertFalse(ok_c)
            self.assertIn("currency", res_c["error"].lower())

            # 3. Wrong user
            wb_usr = json.dumps({
                "id": f"evt_wusr_{pid}",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": intent["reference_id"], "notes": {"email": "other_buyer@gmail.com"}}},
                    "payment": {"entity": {"id": f"pay_wusr_{pid}", "amount": amt_paise, "currency": "INR", "method": "upi"}},
                },
            }).encode("utf-8")
            ok_u, res_u = self.subs.process_razorpay_webhook(wb_usr, _sign_webhook(wb_usr, self.webhook_secret), now_ts=t + 3)
            self.assertFalse(ok_u)
            self.assertIn("wrong-user", res_u["error"].lower())

            # 4. Wrong reference_id
            wb_ref = json.dumps({
                "id": f"evt_wref_{pid}",
                "event": "payment_link.paid",
                "payload": {
                    "payment_link": {"entity": {"id": intent["payment_link_id"], "reference_id": "BIPL-WRONG-REF-999"}},
                    "payment": {"entity": {"id": f"pay_wref_{pid}", "amount": amt_paise, "currency": "INR", "method": "upi"}},
                },
            }).encode("utf-8")
            ok_r, res_r = self.subs.process_razorpay_webhook(wb_ref, _sign_webhook(wb_ref, self.webhook_secret), now_ts=t + 4)
            self.assertFalse(ok_r)
            self.assertIn("reference_id", res_r["error"].lower())

            # Other user remains FREE throughout
            self.assertFalse(self.accounts.get_user_entitlements(tok_b, "web_shield", now_ts=t + 5)[1]["allowed"])

    def test_support_tickets_isolation_and_admin_auth(self):
        now = 1_700_000_000.0
        tok_a = self._register_and_login("usera@example.com", now=now)
        tok_b = self._register_and_login("userb@example.com", now=now + 1)

        ok_c, tkt = self.accounts.create_support_ticket(
            tok_a, "PAYMENT", "Payment pending", "Paid ₹99 via UPI and waiting for activation.", "pay_123", now_ts=now + 10
        )
        self.assertTrue(ok_c, tkt)
        self.assertTrue(tkt["ticket_code"].startswith("TKT-"))
        self.assertEqual(tkt["status"], "OPEN")

        # User B cannot see User A's ticket
        ok_b, list_b = self.accounts.list_user_support_tickets(tok_b, now_ts=now + 20)
        self.assertTrue(ok_b)
        self.assertEqual(len(list_b), 0)
        self.assertFalse(self.accounts.get_user_support_ticket(tok_b, tkt["ticket_code"], now_ts=now + 25)[0])

        # Admin reply updates status, prevents duplicate idempotency key, and internal note stays admin-only
        ok_rep, _ = self.accounts.admin_reply_support_ticket(
            tkt["ticket_code"], "Verified your transaction; Premium is now active.", "RESOLVED", "sec_admin", idempotency_key="idem-1", now_ts=now + 30
        )
        self.assertTrue(ok_rep)
        ok_dup, dup_res = self.accounts.admin_reply_support_ticket(
            tkt["ticket_code"], "Verified your transaction; Premium is now active.", "RESOLVED", "sec_admin", idempotency_key="idem-1", now_ts=now + 31
        )
        self.assertTrue(ok_dup)
        self.assertTrue(dup_res.get("duplicate_ignored"))
        ok_note, _ = self.accounts.admin_add_support_note(tkt["ticket_code"], "Internal check: UPI settled.", "sec_admin", now_ts=now + 32)
        self.assertTrue(ok_note)

        _, fetched = self.accounts.get_user_support_ticket(tok_a, tkt["ticket_code"], now_ts=now + 35)
        self.assertEqual(fetched["status"], "RESOLVED")
        self.assertEqual(len(fetched["replies"]), 1)
        self.assertNotIn("internal_notes", fetched)
        self.assertGreaterEqual(len(fetched["status_history"]), 2)

        adm_list = self.accounts.admin_list_support_tickets(q=tkt["ticket_code"], status_filter="RESOLVED")
        self.assertEqual(adm_list["summary"]["resolved"], 1)
        self.assertEqual(len(adm_list["tickets"]), 1)
        ok_adm_det, adm_det = self.accounts.admin_get_support_ticket(tkt["ticket_code"])
        self.assertTrue(ok_adm_det)
        self.assertEqual(len(adm_det["internal_notes"]), 1)

    def test_http_auth_enforcement_for_guest_and_admin_endpoints(self):
        backend = CentralUpdateBackend(backend_dir=self.tmp_path / "srv")
        srv = CentralUpdateHTTPSServer(backend=backend, host="127.0.0.1", port=0, use_tls=False)
        port = srv.start()
        try:
            import urllib.error
            import urllib.request

            # Public payment links & support info work
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/payments/links", timeout=5) as r:
                links_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(links_data["links"]), 4)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/support/info", timeout=5) as r:
                sup_data = json.loads(r.read().decode("utf-8"))
                self.assertGreaterEqual(len(sup_data["faqs"]), 4)

            # Unauthenticated / Guest rejected on protected endpoints
            for protected_url in (
                f"http://127.0.0.1:{port}/api/v1/support/tickets",
                f"http://127.0.0.1:{port}/api/v1/admin/payments/analytics",
                f"http://127.0.0.1:{port}/api/v1/admin/support/tickets",
            ):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(protected_url, timeout=5)
                self.assertIn(ctx.exception.code, (401, 403))
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
