package com.biantivirus.security

import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.core.Edition
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AccountAndOtpTest {

    @Test
    fun `register auto activates Free Plan, enforces 60s cooldown, 5min expiry, and 5 attempts`() {
        var now = 1_700_000_000_000L
        val mgr = AccountManager(context = null, timeProvider = { now })

        val reg = mgr.register("alice@example.com", "StrongPass123!", "Alice")
        assertTrue(reg.success)
        assertTrue(reg.requiresEmailVerification)
        assertNotNull(reg.qaTestOtp)
        assertEquals(6, reg.qaTestOtp!!.length)

        // Cooldown enforced within 60s
        now += 10_000L
        val resendEarly = mgr.sendOtp("alice@example.com", "verify_email")
        assertFalse(resendEarly.success)
        assertTrue(resendEarly.cooldownRemainingSeconds > 0)

        // Unverified login blocked
        val unverifiedLogin = mgr.login("alice@example.com", "StrongPass123!")
        assertFalse(unverifiedLogin.success)
        assertTrue(unverifiedLogin.requiresEmailVerification)

        // Verify 6-digit OTP & login
        val verify = mgr.verifyOtp("alice@example.com", reg.qaTestOtp!!, "verify_email")
        assertTrue(verify.success)

        val login = mgr.login("alice@example.com", "StrongPass123!")
        assertTrue(login.success)
        val ui = mgr.getUiState()
        assertTrue(ui.isSignedIn)
        assertEquals("alice@example.com", ui.email)
        assertEquals(Edition.FREE, ui.edition)
        assertTrue(ui.isLocalQaMode)

        mgr.logout()
        assertFalse(mgr.getUiState().isSignedIn)
    }

    @Test
    fun `expired OTP and 5 failed OTP attempts are rejected`() {
        var now = 1_700_001_000_000L
        val mgr = AccountManager(context = null, timeProvider = { now })
        val reg = mgr.register("bob@example.com", "StrongPass123!")
        val otp1 = reg.qaTestOtp!!

        // Expire after 5 minutes
        now += AccountManager.OTP_EXPIRY_MS + 1000L
        val exp = mgr.verifyOtp("bob@example.com", otp1, "verify_email")
        assertFalse(exp.success)

        // Resend and fail 5 times
        now += AccountManager.OTP_COOLDOWN_MS + 1000L
        val sent2 = mgr.sendOtp("bob@example.com", "verify_email")
        assertTrue(sent2.success)
        val otp2 = sent2.qaTestOtp!!
        val wrong = if (otp2 == "000000") "111111" else "000000"
        repeat(AccountManager.OTP_MAX_ATTEMPTS) {
            val bad = mgr.verifyOtp("bob@example.com", wrong, "verify_email")
            assertFalse(bad.success)
        }
        val locked = mgr.verifyOtp("bob@example.com", otp2, "verify_email")
        assertFalse(locked.success)
    }

    @Test
    fun `password reset via OTP updates password and clears session`() {
        var now = 1_700_002_000_000L
        val mgr = AccountManager(context = null, timeProvider = { now })
        val reg = mgr.register("carol@example.com", "OldPass123!")
        assertTrue(mgr.verifyOtp("carol@example.com", reg.qaTestOtp!!, "verify_email").success)
        assertTrue(mgr.login("carol@example.com", "OldPass123!").success)

        now += AccountManager.OTP_COOLDOWN_MS + 1000L
        val rstReq = mgr.sendOtp("carol@example.com", "password_reset")
        assertTrue(rstReq.success)
        val rstConfirm = mgr.resetPasswordWithOtp("carol@example.com", rstReq.qaTestOtp!!, "NewStrong456!")
        assertTrue(rstConfirm.success)
        assertFalse(mgr.getUiState().isSignedIn)
        assertFalse(mgr.login("carol@example.com", "OldPass123!").success)
        assertTrue(mgr.login("carol@example.com", "NewStrong456!").success)
    }

    @Test
    fun `backend URL validation rejects plaintext non-local HTTP`() {
        val mgr = AccountManager(context = null)
        assertFalse(mgr.setBackendBaseUrl("http://example.com"))
        assertTrue(mgr.setBackendBaseUrl("https://api.blackintel.example"))
        assertEquals("https://api.blackintel.example", mgr.getBackendBaseUrl())
        assertTrue(mgr.getUiState().backendConfigured)
        assertNull(mgr.sendOtp("nobody@example.com").qaTestOtp)
    }
}
