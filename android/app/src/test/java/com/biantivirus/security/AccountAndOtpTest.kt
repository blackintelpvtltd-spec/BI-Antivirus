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
        val mgr = AccountManager(context = null, timeProvider = { now }, backendUrlOverride = "")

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
        val mgr = AccountManager(context = null, timeProvider = { now }, backendUrlOverride = "")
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
        val mgr = AccountManager(context = null, timeProvider = { now }, backendUrlOverride = "")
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
        val mgr = AccountManager(context = null, backendUrlOverride = "")
        assertFalse(mgr.setBackendBaseUrl("http://example.com"))
        assertTrue(mgr.setBackendBaseUrl("https://api.blackintel.example"))
        assertEquals("https://api.blackintel.example", mgr.getBackendBaseUrl())
        assertTrue(mgr.getUiState().backendConfigured)
        assertNull(mgr.sendOtp("nobody@example.com").qaTestOtp)
    }

    @Test
    fun `remote HTTP backend registration, OTP, login, profile sync, logout, and unavailable error handling`() {
        val ss = java.net.ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
        val port = ss.localPort
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val worker = Thread {
            while (running.get()) {
                try {
                    val sock = ss.accept()
                    sock.use { s ->
                        val reader = s.getInputStream().bufferedReader()
                        val reqLine = reader.readLine() ?: ""
                        var line = reader.readLine()
                        var contentLen = 0
                        while (!line.isNullOrEmpty()) {
                            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                                contentLen = line.substringAfter(":").trim().toIntOrNull() ?: 0
                            }
                            line = reader.readLine()
                        }
                        if (contentLen > 0) {
                            val buf = CharArray(contentLen)
                            reader.read(buf, 0, contentLen)
                        }
                        val (status, body) = when {
                            reqLine.contains("/api/v1/health") -> 200 to """{"status":"ok","tls":true,"accounts_db":"ok","email_mode":"RESEND_LIVE","production_ready":true}"""
                            reqLine.contains("/api/v1/auth/register") -> 201 to """{"email":"remote@example.com","plan":"FREE","otp_dispatched":true,"delivery_mode":"RESEND_LIVE","message":"Verification code sent via Resend."}"""
                            reqLine.contains("/api/v1/auth/otp/verify") -> 200 to """{"verified":true}"""
                            reqLine.contains("/api/v1/auth/login") -> 200 to """{"session_token":"tok_abc123","user":{"email":"remote@example.com","display_name":"RemoteUser","email_verified":true},"subscription":{"tier":"FREE"}}"""
                            reqLine.contains("/api/v1/account/profile") -> 200 to """{"email":"remote@example.com","display_name":"RemoteUser","email_verified":true,"tier":"FREE"}"""
                            reqLine.contains("/api/v1/auth/logout") -> 200 to """{"revoked":true}"""
                            else -> 404 to """{"error":"Not found"}"""
                        }
                        val resp = "HTTP/1.1 $status OK\r\nContent-Type: application/json\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body"
                        s.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                        s.getOutputStream().flush()
                    }
                } catch (_: Exception) {
                }
            }
        }
        worker.isDaemon = true
        worker.start()

        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "")
            assertTrue(mgr.setBackendBaseUrl("http://127.0.0.1:$port"))
            val (healthy, healthMsg) = mgr.checkBackendHealth()
            assertTrue(healthy)
            assertTrue(healthMsg.contains("RESEND_LIVE"))
            assertTrue(mgr.register("remote@example.com", "StrongPass123!", "RemoteUser").success)
            assertTrue(mgr.verifyOtp("remote@example.com", "123456", "verify_email").success)
            assertTrue(mgr.login("remote@example.com", "StrongPass123!").success)
            assertTrue(mgr.syncProfile().success)
            val ui = mgr.getUiState()
            assertTrue(ui.isSignedIn)
            assertEquals("remote@example.com", ui.email)
            assertEquals(Edition.FREE, ui.edition)
            mgr.logout()
            assertFalse(mgr.getUiState().isSignedIn)
        } finally {
            running.set(false)
            try { ss.close() } catch (_: Exception) {}
        }

        // Backend unavailable returns safe error without crash
        val downMgr = AccountManager(context = null)
        assertTrue(downMgr.setBackendBaseUrl("http://127.0.0.1:$port"))
        val downRes = downMgr.login("remote@example.com", "StrongPass123!")
        assertFalse(downRes.success)
        assertTrue(downRes.message.contains("Network unavailable", ignoreCase = true))
    }

    @Test
    fun subscriptionStatusCancelAndPaymentHistoryViaHttp() {
        val server = java.net.ServerSocket(0)
        val port = server.localPort
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val serverThread = Thread {
            while (running.get()) {
                try {
                    val sock = server.accept()
                    val reader = sock.getInputStream().bufferedReader()
                    val reqLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val h = reader.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLen = h.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        reader.read(buf, 0, contentLen)
                    }
                    val (code, body) = when {
                        reqLine.contains("/api/v1/auth/login") -> 200 to """{"session_token":"tok_sub_1","user":{"email":"sub@example.com","tier":"FREE"}}"""
                        reqLine.contains("/api/v1/subscriptions/plans") -> 200 to """{"plans":[{"plan_id":"premium_monthly","name":"BI Premium","tier":"PREMIUM","active":true,"pricing_confirmed":true,"price_display":"₹99/month","billing_period":"monthly"}]}"""
                        reqLine.contains("/api/v1/subscriptions/status") -> 200 to """{"status":"ACTIVE","tier":"PREMIUM","plan_id":"premium_monthly","expires_at":1700500000.0,"cancel_at_period_end":false,"renewal_reminder_due":false}"""
                        reqLine.contains("/api/v1/payments/razorpay/order") -> 200 to """{"order_id":"order_123","amount_paise":9900,"currency":"INR","key_id":"rzp_test_1"}"""
                        reqLine.contains("/api/v1/payments/razorpay/verify") -> 200 to """{"status":"ACTIVE","tier":"PREMIUM","message":"Premium activated."}"""
                        reqLine.contains("/api/v1/subscriptions/cancel") -> 200 to """{"status":"CANCELLED","cancel_at_period_end":true,"message":"Cancelled at period end."}"""
                        reqLine.contains("/api/v1/payments/history") -> 200 to """{"payments":[{"order_id":"order_123","payment_id":"pay_123","plan_id":"premium_monthly","amount_paise":9900,"currency":"INR","method":"upi","status":"CAPTURED","created_at":1700000000.0}]}"""
                        else -> 404 to """{"error":"not found"}"""
                    }
                    val resp = "HTTP/1.1 $code OK\r\nContent-Type: application/json\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body"
                    sock.getOutputStream().write(resp.toByteArray())
                    sock.getOutputStream().flush()
                    sock.close()
                } catch (_: Throwable) {
                }
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "")
            assertTrue(mgr.setBackendBaseUrl("http://127.0.0.1:$port"))
            assertTrue(mgr.login("sub@example.com", "StrongPass123!").success)

            val (okPlans, plans) = mgr.fetchSubscriptionPlans()
            assertTrue(okPlans)
            assertEquals(1, plans.size)
            assertEquals("premium_monthly", plans[0].planId)

            val order = mgr.createRazorpayOrder("premium_monthly", "upi")
            assertTrue(order.success)
            assertEquals("order_123", order.orderId)

            val verify = mgr.verifyRazorpayPayment("order_123", "pay_123", "sig_123")
            assertTrue(verify.success)

            val st = mgr.fetchSubscriptionState()
            assertTrue(st.success)
            assertEquals("ACTIVE", st.status)

            val hist = mgr.fetchPaymentHistory()
            assertTrue(hist.success)
            assertEquals(1, hist.items.size)
            assertEquals("CAPTURED", hist.items[0].status)

            val can = mgr.cancelSubscription()
            assertTrue(can.success)
        } finally {
            running.set(false)
            try { server.close() } catch (_: Throwable) {}
        }
    }

    @Test
    fun usageStatusAndDailyLimitEnforcementViaHttp() {
        val server = java.net.ServerSocket(0)
        val port = server.localPort
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        var calls = 0
        val serverThread = Thread {
            while (running.get()) {
                try {
                    val sock = server.accept()
                    val reader = sock.getInputStream().bufferedReader()
                    val reqLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val h = reader.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLen = h.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        reader.read(buf, 0, contentLen)
                    }
                    val (code, body) = when {
                        reqLine.contains("/api/v1/auth/otp/verify") -> 200 to """{"verified":true,"session_token":"tok_auto_1","user":{"email":"u@example.com","display_name":"User"},"subscription":{"tier":"FREE"}}"""
                        reqLine.contains("/api/v1/usage/status") -> 200 to """{"allowed":true,"unlimited":false,"tier":"FREE","used_today":1,"daily_limit":5,"remaining":4,"limit_reached":false,"reset_in_seconds":3600}"""
                        reqLine.contains("/api/v1/usage/consume") -> {
                            calls++
                            if (calls == 1) {
                                200 to """{"allowed":true,"unlimited":false,"tier":"FREE","used_today":5,"daily_limit":5,"remaining":0,"limit_reached":false,"reset_in_seconds":3600}"""
                            } else {
                                429 to """{"error":"Daily Free limit reached (5/5).","allowed":false,"unlimited":false,"tier":"FREE","used_today":5,"daily_limit":5,"remaining":0,"limit_reached":true,"reset_in_seconds":3600}"""
                            }
                        }
                        else -> 404 to """{"error":"not found"}"""
                    }
                    val resp = "HTTP/1.1 $code OK\r\nContent-Type: application/json\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body"
                    sock.getOutputStream().write(resp.toByteArray())
                    sock.getOutputStream().flush()
                    sock.close()
                } catch (_: Throwable) {
                }
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "")
            assertTrue(mgr.setBackendBaseUrl("http://127.0.0.1:$port"))
            assertFalse(mgr.isSignedIn())

            val ver = mgr.verifyOtp("u@example.com", "123456", "verify_email")
            assertTrue(ver.success)
            assertTrue(mgr.isSignedIn())

            val st = mgr.fetchUsageStatus()
            assertTrue(st.success)
            assertEquals(1, st.usedToday)
            assertEquals(5, st.dailyLimit)

            val c1 = mgr.consumeAdvancedFeature("privacy_audit")
            assertTrue(c1.allowed)
            assertFalse(c1.limitReached)

            val c2 = mgr.consumeAdvancedFeature("privacy_audit")
            assertFalse(c2.allowed)
            assertTrue(c2.limitReached)
        } finally {
            running.set(false)
            try { server.close() } catch (_: Throwable) {}
        }
    }

    @Test
    fun validateSessionClearsStaleLocalSignInOn401() {
        val server = java.net.ServerSocket(0)
        val port = server.localPort
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        var allowSession = true
        val serverThread = Thread {
            while (running.get()) {
                try {
                    val sock = server.accept()
                    val reader = sock.getInputStream().bufferedReader()
                    val reqLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val h = reader.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLen = h.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        reader.read(buf, 0, contentLen)
                    }
                    val (code, body) = when {
                        reqLine.contains("/api/v1/auth/otp/verify") -> 200 to """{"verified":true,"session_token":"tok_val_1","user":{"email":"v@example.com"},"subscription":{"tier":"FREE"}}"""
                        reqLine.contains("/api/v1/auth/session") -> if (allowSession) {
                            200 to """{"valid":true,"profile":{"email":"v@example.com","tier":"FREE","email_verified":true}}"""
                        } else {
                            401 to """{"valid":false,"error":"Authentication required."}"""
                        }
                        else -> 404 to """{"error":"not found"}"""
                    }
                    val resp = "HTTP/1.1 $code OK\r\nContent-Type: application/json\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n$body"
                    sock.getOutputStream().write(resp.toByteArray())
                    sock.getOutputStream().flush()
                    sock.close()
                } catch (_: Throwable) {
                }
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "")
            assertTrue(mgr.setBackendBaseUrl("http://127.0.0.1:$port"))
            assertTrue(mgr.verifyOtp("v@example.com", "123456", "verify_email").success)
            assertTrue(mgr.isSignedIn())
            assertTrue(mgr.validateSession())

            allowSession = false
            assertFalse(mgr.validateSession())
            assertFalse(mgr.isSignedIn())
        } finally {
            running.set(false)
            try { server.close() } catch (_: Throwable) {}
        }
    }

    @Test
    fun `passwordless email otp login and feature based entitlements enforce free vs premium`() {
        var now = 2_000_000L
        val mgr = AccountManager(context = null, timeProvider = { now }, backendUrlOverride = "")

        val reqRes = mgr.requestEmailOtpLogin("newuser@gmail.com")
        assertTrue(reqRes.success)
        assertNotNull(reqRes.qaTestOtp)

        // Wrong OTP fails
        val bad = mgr.verifyEmailOtpLogin("newuser@gmail.com", "000000")
        assertFalse(bad.success)

        // Valid OTP logs in & creates session
        val ok = mgr.verifyEmailOtpLogin("newuser@gmail.com", reqRes.qaTestOtp!!)
        assertTrue(ok.success)
        assertTrue(mgr.isSignedIn())

        // Core & Additional Free features allowed on Free
        assertTrue(mgr.checkFeatureAccessLocal("core_app_scan", isPremiumActive = false).allowed)
        assertTrue(mgr.checkFeatureAccessLocal("privacy_audit", isPremiumActive = false).allowed)
        assertTrue(mgr.checkFeatureAccessLocal("wifi_security", isPremiumActive = false).allowed)

        // Premium-only features blocked on Free, unlocked on Premium
        val webFree = mgr.checkFeatureAccessLocal("web_shield", isPremiumActive = false)
        assertFalse(webFree.allowed)
        assertTrue(webFree.requiresPremium)
        assertTrue(mgr.checkFeatureAccessLocal("web_shield", isPremiumActive = true).allowed)
    }

    @Test
    fun `guest read-only mode restricts protected operations and resets cleanly on logout`() {
        val mgr = AccountManager(context = null, backendUrlOverride = "")

        val guestState = mgr.getUiState(isGuestMode = true)
        assertFalse(guestState.isSignedIn)
        assertTrue(guestState.isGuest)
        assertEquals("Guest — Read Only", guestState.activePlanName)
        assertEquals(Edition.FREE, guestState.edition)
        assertFalse(mgr.canExecuteProtectedOperation())
        assertTrue("DASHBOARD" in AccountManager.GUEST_ALLOWED_SCREENS)
        assertTrue("LICENSE" in AccountManager.GUEST_ALLOWED_SCREENS)
        assertFalse("SCANNER" in AccountManager.GUEST_ALLOWED_SCREENS)
        assertFalse("QUARANTINE" in AccountManager.GUEST_ALLOWED_SCREENS)

        // Authenticate via OTP -> protected operations allowed
        val reqRes = mgr.requestEmailOtpLogin("guest2user@gmail.com")
        assertTrue(reqRes.success)
        assertTrue(mgr.verifyEmailOtpLogin("guest2user@gmail.com", reqRes.qaTestOtp!!).success)
        assertTrue(mgr.canExecuteProtectedOperation())
        assertFalse(mgr.getUiState(isGuestMode = false).isGuest)

        // Logout -> resets to restricted unauthenticated state
        mgr.logout()
        assertFalse(mgr.isSignedIn())
        assertFalse(mgr.canExecuteProtectedOperation())
        assertFalse(mgr.getUiState(isGuestMode = false).isSignedIn)
    }
}
