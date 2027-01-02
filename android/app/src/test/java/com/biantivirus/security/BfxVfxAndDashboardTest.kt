package com.biantivirus.security

import androidx.compose.ui.graphics.Color
import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.storage.PreferencesManager
import com.biantivirus.security.ui.components.APPROVED_PREMIUM_PLANS
import com.biantivirus.security.ui.theme.BfxTransitions
import com.biantivirus.security.ui.theme.VfxCapabilities
import com.biantivirus.security.ui.theme.VfxTier
import com.biantivirus.security.ui.theme.resolveBIThemePalette
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

class BfxVfxAndDashboardTest {

    @Test
    fun `vfx capabilities resolve reduced and minimal tiers gracefully`() {
        assertEquals(
            VfxTier.MINIMAL,
            VfxCapabilities.resolveTier(
                animationsEnabled = false,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.MINIMAL,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 0f,
                isLowRamDevice = false,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.REDUCED,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = true,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.REDUCED,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 2
            )
        )
        assertEquals(
            VfxTier.FULL,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 4
            )
        )
    }

    @Test
    fun `bfx transitions return valid content transforms for enabled and reduced motion`() {
        listOf(true, false).forEach { enabled ->
            assertNotNull(BfxTransitions.silkPage(enabled))
            assertNotNull(BfxTransitions.portalZoom(enabled))
            assertNotNull(BfxTransitions.paperBurn(enabled))
        }
    }

    @Test
    fun `black and gold brand identity tokens and premium plans remain intact`() {
        val palette = resolveBIThemePalette(
            PreferencesManager.THEME_CLASSIC_BLACK_GOLD,
            PreferencesManager.ACCENT_GOLD
        )
        assertEquals(Color(0xFF0A0A0C), palette.bgDarkest)
        assertEquals(Color(0xFF181A22), palette.bgCard)
        assertEquals(Color(0xFFD4AF37), palette.accentPrimary)
        assertEquals(4, APPROVED_PREMIUM_PLANS.size)
        val byId = APPROVED_PREMIUM_PLANS.associateBy { it.id }
        assertEquals("", byId["trial_7d"]?.paymentLinkUrl)
        assertEquals("7-Day Paid Trial", byId["trial_7d"]?.title)
        assertEquals("7 days", byId["trial_7d"]?.duration)
        assertEquals("₹1", byId["trial_7d"]?.discountedPrice)
        assertEquals("", byId["premium_monthly"]?.paymentLinkUrl)
        assertEquals("1 Month Plan", byId["premium_monthly"]?.title)
        assertEquals("1 month", byId["premium_monthly"]?.duration)
        assertEquals("₹99", byId["premium_monthly"]?.discountedPrice)
        assertEquals("", byId["premium_3_months"]?.paymentLinkUrl)
        assertEquals("3 months", byId["premium_3_months"]?.duration)
        assertEquals("₹249", byId["premium_3_months"]?.discountedPrice)
        assertEquals("", byId["premium_6_months"]?.paymentLinkUrl)
        assertEquals("6 months", byId["premium_6_months"]?.duration)
        assertEquals("₹399", byId["premium_6_months"]?.discountedPrice)
    }

    @Test
    fun `payment link validation rejects static empty invalid and untrusted urls`() {
        AccountManager.VALID_PLAN_IDS.forEach { planId ->
            val dynUrl = "https://rzp.io/i/dyn_$planId"
            val (ok, res) = AccountManager.validatePaymentLinkResponse(planId, dynUrl)
            assertTrue(ok)
            assertEquals(dynUrl, res)
        }
        assertFalse(AccountManager.validatePaymentLinkResponse("trial_7d", "").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("trial_7d", "http://rzp.io/i/dyn123").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("trial_7d", "https://rzp.io/rzp/aAOKXgPb").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("premium_monthly", "https://rzp.io/rzp/YLdek4E").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("premium_3_months", "https://rzp.io/rzp/M3uHlvi").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("premium_6_months", "https://rzp.io/rzp/hHD7XNK").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("unknown_plan", "https://rzp.io/i/dyn123").first)
        assertTrue(AccountManager.validatePaymentLinkResponse("premium_monthly", "https://razorpay.com/payment-link/plink_dyn123").first)
        assertFalse(AccountManager.validatePaymentLinkResponse("premium_monthly", "https://evil.example/pay").first)
    }

    @Test
    fun `createPaymentLinkIntent verifies all four plans and handles api errors and mismatches`() {
        var nextStatus = 200
        var nextBody = ""
        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val worker = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try { server.accept() } catch (_: Exception) { break }
                try {
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val requestLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) {
                            contentLen = line.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        var read = 0
                        while (read < contentLen) {
                            val r = reader.read(buf, read, contentLen - read)
                            if (r <= 0) break
                            read += r
                        }
                    }
                    val (code, respBody) = when {
                        requestLine.contains("/api/v1/auth/login") ->
                            200 to """{"session_token":"tok_test_123","user":{"email":"u@example.com","email_verified":true},"subscription":{"tier":"FREE"}}"""
                        requestLine.contains("/api/v1/payments/links") ->
                            200 to """
                                {"links":[
                                  {"plan_id":"trial_7d","name":"Trial","price_display":"₹1","amount_paise":100,"duration_days":7,"dynamic_only":true,"is_trial":true},
                                  {"plan_id":"premium_monthly","name":"Monthly","price_display":"₹99","amount_paise":9900,"duration_days":30,"dynamic_only":true,"is_trial":false},
                                  {"plan_id":"premium_3_months","name":"3M","price_display":"₹249","amount_paise":24900,"duration_days":90,"dynamic_only":true,"is_trial":false},
                                  {"plan_id":"premium_6_months","name":"6M","price_display":"₹399","amount_paise":39900,"duration_days":180,"dynamic_only":true,"is_trial":false}
                                ]}
                            """.trimIndent()
                        else -> nextStatus to nextBody
                    }
                    val bodyBytes = respBody.toByteArray(Charsets.UTF_8)
                    val headers = "HTTP/1.1 $code OK\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                    sock.getOutputStream().use { out ->
                        out.write(headers.toByteArray(Charsets.UTF_8))
                        out.write(bodyBytes)
                        out.flush()
                    }
                } finally {
                    try { sock.close() } catch (_: Exception) {}
                }
            }
        }
        try {
            val baseUrl = "http://127.0.0.1:${server.localPort}"
            val mgr = AccountManager(context = null, backendUrlOverride = baseUrl)
            assertTrue(mgr.login("u@example.com", "Pass1234!").success)

            val (catOk, cat) = mgr.fetchPaymentLinkCatalog()
            assertTrue(catOk)
            assertEquals(4, cat.size)

            AccountManager.VALID_PLAN_IDS.forEach { pid ->
                val expectedUrl = "https://rzp.io/i/dyn_$pid"
                nextStatus = 200
                nextBody = """{"plan_id":"$pid","payment_link_id":"plink_$pid","payment_link_url":"$expectedUrl","dynamic_link":true,"reference_id":"REF-$pid","expires_at":1700000900.0}"""
                val res = mgr.createPaymentLinkIntent(pid)
                assertTrue("Expected success for $pid: ${res.message}", res.success)
                assertEquals(expectedUrl, res.paymentLinkUrl)
            }

            // Retired static URL returned by server must be blocked
            nextStatus = 200
            nextBody = """{"plan_id":"premium_monthly","payment_link_url":"https://rzp.io/rzp/YLdek4E","dynamic_link":true,"reference_id":"REF-BAD"}"""
            assertFalse(mgr.createPaymentLinkIntent("premium_monthly").success)

            // Empty JSON response must be blocked
            nextStatus = 200
            nextBody = "{}"
            assertFalse(mgr.createPaymentLinkIntent("premium_monthly").success)

            // API 400 error (e.g. trial abuse)
            nextStatus = 400
            nextBody = """{"error":"Trial already used."}"""
            val err400 = mgr.createPaymentLinkIntent("trial_7d")
            assertFalse(err400.success)
            assertTrue(err400.message.contains("Trial already used"))

            // API 401 expired session
            nextStatus = 401
            nextBody = """{"error":"Authentication required."}"""
            val err401 = mgr.createPaymentLinkIntent("premium_monthly")
            assertFalse(err401.success)
            assertTrue(err401.message.contains("session expired", ignoreCase = true))
        } finally {
            running.set(false)
            try { server.close() } catch (_: Exception) {}
            worker.join(1000)
        }
    }

    @Test
    fun `registration validation email masking and register-to-otp session flow work end to end`() {
        assertEquals("al***@gmail.com", AccountManager.maskEmail("alice@gmail.com"))
        assertEquals("a***@b.com", AccountManager.maskEmail("a@b.com"))

        assertNotNull(AccountManager.validateRegistrationInputs("A", "alice@gmail.com", "Strong#123", "Strong#123"))
        assertNotNull(AccountManager.validateRegistrationInputs("Alice", "bad-email", "Strong#123", "Strong#123"))
        assertNotNull(AccountManager.validateRegistrationInputs("Alice", "alice@gmail.com", "short", "short"))
        assertNotNull(AccountManager.validateRegistrationInputs("Alice", "alice@gmail.com", "Strong#123", "Different#1"))
        assertEquals(null, AccountManager.validateRegistrationInputs("Alice", "alice@gmail.com", "Strong#123", "Strong#123"))

        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val worker = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try { server.accept() } catch (_: Exception) { break }
                try {
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val requestLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) {
                            contentLen = line.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        var read = 0
                        while (read < contentLen) {
                            val r = reader.read(buf, read, contentLen - read)
                            if (r <= 0) break
                            read += r
                        }
                    }
                    val respBody = when {
                        requestLine.contains("/api/v1/auth/register") ->
                            """{"email":"alice@gmail.com","email_verified":false,"otp_dispatched":true,"delivery_mode":"RESEND_LIVE","message":"OTP sent."}"""
                        requestLine.contains("/api/v1/auth/otp/verify") ->
                            """{"verified":true,"session_token":"sess_reg_ok_999","user":{"email":"alice@gmail.com","display_name":"Alice","email_verified":true},"subscription":{"tier":"FREE"}}"""
                        else -> """{"valid":true}"""
                    }
                    val bodyBytes = respBody.toByteArray(Charsets.UTF_8)
                    val headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                    sock.getOutputStream().use { out ->
                        out.write(headers.toByteArray(Charsets.UTF_8))
                        out.write(bodyBytes)
                        out.flush()
                    }
                } finally {
                    try { sock.close() } catch (_: Exception) {}
                }
            }
        }
        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "http://127.0.0.1:${server.localPort}")
            val regRes = mgr.register("alice@gmail.com", "Strong#123", "Alice")
            assertTrue(regRes.success)
            assertTrue(regRes.requiresEmailVerification)
            assertFalse(mgr.isSignedIn())

            val verRes = mgr.verifyOtp("alice@gmail.com", "123456", purpose = "verify_email")
            assertTrue(verRes.success)
            assertTrue(mgr.isSignedIn())
            assertTrue(mgr.canExecuteProtectedOperation())
        } finally {
            running.set(false)
            try { server.close() } catch (_: Exception) {}
            worker.join(1000)
        }
    }

    @Test
    fun `android returning from razorpay reconciles pending payment and unlocks premium automatically`() {
        var reconciledPaid = false
        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val worker = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try { server.accept() } catch (_: Exception) { break }
                try {
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                    val requestLine = reader.readLine() ?: ""
                    var contentLen = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        if (line.lowercase().startsWith("content-length:")) {
                            contentLen = line.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val buf = CharArray(contentLen)
                        var read = 0
                        while (read < contentLen) {
                            val r = reader.read(buf, read, contentLen - read)
                            if (r <= 0) break
                            read += r
                        }
                    }
                    val respBody = when {
                        requestLine.contains("/api/v1/auth/login") ->
                            """{"session_token":"tok_prem_1","user":{"email":"prem@gmail.com","email_verified":true},"subscription":{"tier":"FREE"}}"""
                        requestLine.contains("/api/v1/payments/link/intent") ->
                            """{"plan_id":"premium_monthly","payment_link_id":"plink_dyn_99","payment_link_url":"https://rzp.io/i/dyn99","dynamic_link":true,"reference_id":"BIPL-99","expires_at":1700000900.0}"""
                        requestLine.contains("/api/v1/payments/reconcile") || requestLine.contains("/api/v1/payments/status") ->
                            if (!reconciledPaid) {
                                """{"payment_status":"PENDING","plan_id":"premium_monthly","plan_name":"BI Antivirus Premium (Monthly)","amount_paise":9900,"currency":"INR","duration_days":30,"subscription_status":"FREE","tier":"FREE"}"""
                            } else {
                                """{"payment_status":"PAID","plan_id":"premium_monthly","plan_name":"BI Antivirus Premium (Monthly)","amount_paise":9900,"currency":"INR","duration_days":30,"subscription_status":"ACTIVE","tier":"PREMIUM","activated_at":1700000000.0,"expires_at":1702592000.0}"""
                            }
                        else -> "{}"
                    }
                    val bodyBytes = respBody.toByteArray(Charsets.UTF_8)
                    val headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                    sock.getOutputStream().use { out ->
                        out.write(headers.toByteArray(Charsets.UTF_8))
                        out.write(bodyBytes)
                        out.flush()
                    }
                } finally {
                    try { sock.close() } catch (_: Exception) {}
                }
            }
        }
        try {
            val mgr = AccountManager(context = null, backendUrlOverride = "http://127.0.0.1:${server.localPort}")
            assertTrue(mgr.login("prem@gmail.com", "Strong#123").success)
            val intent = mgr.createPaymentLinkIntent("premium_monthly")
            assertTrue(intent.success)
            assertEquals("BIPL-99", mgr.getPendingPaymentRef())

            // Before webhook arrives: still PENDING, not PREMIUM
            val pendingRes = mgr.reconcilePayment(referenceId = "BIPL-99")
            assertTrue(pendingRes.success)
            assertEquals("PENDING", pendingRes.paymentStatus)
            assertEquals(com.biantivirus.security.core.Edition.FREE, mgr.getUiState().edition)
            assertEquals("BIPL-99", mgr.getPendingPaymentRef())

            // After webhook arrives: automatic Premium unlock & pending ref cleared
            reconciledPaid = true
            val paidRes = mgr.reconcilePayment(referenceId = "BIPL-99")
            assertTrue(paidRes.success)
            assertEquals("PAID", paidRes.paymentStatus)
            assertEquals("ACTIVE", paidRes.subscriptionStatus)
            assertEquals("PREMIUM", paidRes.tier)
            assertEquals(com.biantivirus.security.core.Edition.PREMIUM, mgr.getUiState().edition)
            assertEquals("", mgr.getPendingPaymentRef())
        } finally {
            running.set(false)
            try { server.close() } catch (_: Exception) {}
            worker.join(1000)
        }
    }
}
