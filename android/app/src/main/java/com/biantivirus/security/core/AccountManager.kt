package com.biantivirus.security.core

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

data class AccountUiState(
    val isSignedIn: Boolean = false,
    val isGuest: Boolean = false,
    val email: String? = null,
    val displayName: String = "",
    val emailVerified: Boolean = false,
    val activePlanName: String = "BI Antivirus Free Plan",
    val edition: Edition = Edition.FREE,
    val isLocalQaMode: Boolean = true,
    val backendConfigured: Boolean = false
)

data class OtpDispatchResult(
    val success: Boolean,
    val message: String,
    val cooldownRemainingSeconds: Int = 0,
    val qaTestOtp: String? = null // Only populated in-memory in Local QA Test Mode; never persisted
)

data class AuthActionResult(
    val success: Boolean,
    val message: String,
    val requiresEmailVerification: Boolean = false,
    val remainingAttempts: Int? = null,
    val qaTestOtp: String? = null
)

data class SubscriptionPlanInfo(
    val planId: String,
    val name: String,
    val tier: String,
    val active: Boolean,
    val pricingConfirmed: Boolean,
    val priceDisplay: String?,
    val billingPeriod: String?,
    val originalPriceDisplay: String? = null,
    val durationLabel: String? = null,
    val isPaidTrial: Boolean = false,
    val checkoutEnabled: Boolean = false
)

data class FeatureEntitlementResult(
    val allowed: Boolean,
    val requiresPremium: Boolean,
    val featureId: String,
    val tier: String = "FREE",
    val reason: String = ""
)

data class SubscriptionStateResult(
    val success: Boolean,
    val status: String = "FREE", // FREE, PENDING, ACTIVE, PAST_DUE, CANCELLED, EXPIRED
    val tier: String = "FREE",
    val planId: String = "free",
    val activatedAt: Double = 0.0,
    val expiresAt: Double = 0.0,
    val cancelAtPeriodEnd: Boolean = false,
    val renewalReminderDue: Boolean = false,
    val message: String = ""
)

data class RazorpayOrderResult(
    val success: Boolean,
    val orderId: String = "",
    val amountPaise: Int = 0,
    val currency: String = "INR",
    val keyId: String = "",
    val message: String = ""
)

data class PaymentLinkPlan(
    val planId: String,
    val name: String,
    val priceDisplay: String,
    val amountPaise: Int,
    val durationDays: Int,
    val paymentLinkId: String,
    val paymentLinkUrl: String,
    val isTrial: Boolean = false
)

data class PaymentLinkIntentResult(
    val success: Boolean,
    val planId: String = "",
    val paymentIntentId: String = "",
    val paymentLinkId: String = "",
    val paymentLinkUrl: String = "",
    val referenceId: String = "",
    val linkExpiresAt: Double = 0.0,
    val message: String = ""
)

data class PaymentStatusResult(
    val success: Boolean,
    val email: String = "",
    val paymentStatus: String = "NONE",
    val orderId: String = "",
    val referenceId: String = "",
    val paymentId: String = "",
    val planId: String = "free_standard",
    val planName: String = "BI Antivirus Free Plan",
    val amountPaise: Int = 0,
    val currency: String = "INR",
    val durationDays: Int = 0,
    val subscriptionStatus: String = "FREE",
    val tier: String = "FREE",
    val activatedAt: Double = 0.0,
    val expiresAt: Double = 0.0,
    val linkExpiresAt: Double = 0.0,
    val isExpired: Boolean = false,
    val message: String = ""
)

data class SupportFaqItem(
    val id: String,
    val category: String,
    val question: String,
    val answer: String
)

data class SupportReplyItem(
    val id: Int,
    val senderRole: String,
    val senderEmail: String,
    val message: String,
    val createdAt: Double
)

data class SupportTicketItem(
    val ticketCode: String,
    val category: String,
    val subject: String,
    val description: String,
    val paymentRef: String,
    val status: String,
    val createdAt: Double,
    val updatedAt: Double,
    val replies: List<SupportReplyItem> = emptyList()
)

data class SupportInfoResult(
    val success: Boolean,
    val supportContact: String? = null,
    val faqs: List<SupportFaqItem> = emptyList(),
    val message: String = ""
)

data class PaymentHistoryItem(
    val orderId: String,
    val paymentId: String,
    val planId: String,
    val amountPaise: Int,
    val currency: String,
    val method: String,
    val status: String,
    val createdAt: Double,
    val paymentLinkId: String = "",
    val receiptId: String = ""
)

data class PaymentHistoryResult(
    val success: Boolean,
    val items: List<PaymentHistoryItem> = emptyList(),
    val message: String = ""
)

data class UsageLimitStatus(
    val success: Boolean,
    val allowed: Boolean = false,
    val unlimited: Boolean = false,
    val tier: String = "FREE",
    val usedToday: Int = 0,
    val dailyLimit: Int = 5,
    val remaining: Int = 5,
    val limitReached: Boolean = false,
    val resetInSeconds: Int = 0,
    val message: String = ""
)

/**
 * Phase D & F: Secure Account, 6-digit Email OTP, Session, and Subscription Entitlement Manager.
 * - Passwords hashed with PBKDF2-HMAC-SHA256 (200,000 iterations + per-user random salt).
 * - OTPs hashed with salted SHA-256 (5-min expiry, 60s resend cooldown, max 5 attempts).
 * - Zero embedded email-provider or payment API keys.
 */
class AccountManager(
    context: Context? = null,
    private val timeProvider: () -> Long = { System.currentTimeMillis() },
    private val backendUrlOverride: String? = null
) {
    private val prefs: SharedPreferences? =
        context?.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val memoryFallback = mutableMapOf<String, String>()
    private val memoryLongFallback = mutableMapOf<String, Long>()
    private val memoryIntFallback = mutableMapOf<String, Int>()
    private val memoryBoolFallback = mutableMapOf<String, Boolean>()
    private val rng = SecureRandom()

    companion object {
        private const val PREFS_NAME = "bi_account_secure_state"
        private const val PBKDF2_ITERATIONS = 200_000
        private const val PBKDF2_KEY_BITS = 256

        const val OTP_EXPIRY_MS = 5 * 60 * 1000L
        const val OTP_COOLDOWN_MS = 60 * 1000L
        const val OTP_MAX_ATTEMPTS = 5
        const val LOGIN_MAX_FAILS = 5
        const val LOGIN_LOCKOUT_MS = 5 * 60 * 1000L
        private const val KEY_PENDING_PAYMENT_REF = "acc_pending_payment_ref"
        private const val KEY_PENDING_PAYMENT_PLAN = "acc_pending_payment_plan"

        val VALID_PLAN_IDS: Set<String> = setOf(
            "trial_7d",
            "premium_monthly",
            "premium_3_months",
            "premium_6_months"
        )
        private val RETIRED_STATIC_SLUGS: Set<String> = setOf(
            "aAOKXgPb",
            "YLdek4E",
            "M3uHlvi",
            "hHD7XNK"
        )

        fun isSupportedPlanId(planId: String): Boolean =
            VALID_PLAN_IDS.contains(planId.trim())

        fun validatePaymentLinkResponse(
            planId: String,
            returnedUrl: String,
            allowDynamicRazorpayLink: Boolean = true
        ): Pair<Boolean, String> {
            if (!isSupportedPlanId(planId)) {
                return false to "Unknown subscription plan ($planId)."
            }
            val clean = returnedUrl.trim()
            if (clean.isBlank()) {
                return false to "Payment link URL was empty. Please try again."
            }
            val isRazorpayUrl = clean.startsWith("https://rzp.io/") || clean.startsWith("https://razorpay.com/payment-link/")
            if (!isRazorpayUrl) {
                return false to "Invalid payment link URL returned by server."
            }
            if (RETIRED_STATIC_SLUGS.any { clean.contains(it) }) {
                return false to "Retired static payment link rejected; dynamic Razorpay link required."
            }
            if (!allowDynamicRazorpayLink) {
                return false to "Dynamic Razorpay payment link required."
            }
            return true to clean
        }

        fun maskEmail(email: String): String {
            val clean = email.trim()
            val atIdx = clean.indexOf('@')
            if (atIdx <= 0) return clean
            val local = clean.substring(0, atIdx)
            val domain = clean.substring(atIdx)
            val visible = local.take(if (local.length >= 3) 2 else 1)
            return "$visible***$domain"
        }

        fun validateRegistrationInputs(
            fullName: String,
            email: String,
            password: String,
            confirmPassword: String
        ): String? {
            if (fullName.trim().length < 2) {
                return "Please enter your full name (at least 2 characters)."
            }
            val cleanEmail = email.trim().lowercase(Locale.ROOT)
            if (!EMAIL_REGEX.matches(cleanEmail)) {
                return "Please enter a valid Gmail / email address."
            }
            if (password.length < 8) {
                return "Password must be at least 8 characters."
            }
            if (password != confirmPassword) {
                return "Password and Confirm Password do not match."
            }
            return null
        }

        private val EMAIL_REGEX = Regex("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$")
        val GUEST_ALLOWED_SCREENS = setOf("DASHBOARD", "LICENSE", "AUTH")

        val CORE_FREE_FEATURES = setOf(
            "core_app_scan",
            "core_file_scan",
            "core_folder_scan",
            "core_quarantine",
            "posture_audit",
            "scan_history"
        )
        val ADDITIONAL_FREE_FEATURES = setOf(
            "privacy_audit",
            "wifi_security"
        )
        val PREMIUM_ONLY_FEATURES = setOf(
            "web_shield",
            "qr_scanner",
            "oem_shield",
            "rocket_boost",
            "performance_center"
        )

        private const val KEY_EMAIL = "acc_email"
        private const val KEY_DISPLAY_NAME = "acc_display_name"
        private const val KEY_PW_HASH = "acc_pw_hash"
        private const val KEY_PW_SALT = "acc_pw_salt"
        private const val KEY_EMAIL_VERIFIED = "acc_email_verified"
        private const val KEY_SIGNED_IN = "acc_signed_in"
        private const val KEY_SESSION_HASH = "acc_session_hash"
        private const val KEY_REMOTE_SESSION_TOKEN = "acc_remote_session_token"
        private const val KEY_PLAN_TIER = "acc_plan_tier"
        private const val KEY_BACKEND_URL = "acc_backend_url"
        private const val KEY_FAILED_LOGINS = "acc_failed_logins"
        private const val KEY_LOCKED_UNTIL = "acc_locked_until"

        private const val KEY_OTP_HASH = "otp_hash"
        private const val KEY_OTP_SALT = "otp_salt"
        private const val KEY_OTP_PURPOSE = "otp_purpose"
        private const val KEY_OTP_EXPIRES = "otp_expires"
        private const val KEY_OTP_SENT_AT = "otp_sent_at"
        private const val KEY_OTP_ATTEMPTS = "otp_attempts"
        private const val KEY_OTP_CONSUMED = "otp_consumed"
    }

    private fun getStr(key: String, def: String = ""): String =
        prefs?.getString(key, def) ?: memoryFallback[key] ?: def

    private fun putStr(key: String, value: String) {
        if (prefs != null) prefs.edit().putString(key, value).apply() else memoryFallback[key] = value
    }

    private fun getLong(key: String, def: Long = 0L): Long =
        prefs?.getLong(key, def) ?: memoryLongFallback[key] ?: def

    private fun putLong(key: String, value: Long) {
        if (prefs != null) prefs.edit().putLong(key, value).apply() else memoryLongFallback[key] = value
    }

    private fun getInt(key: String, def: Int = 0): Int =
        prefs?.getInt(key, def) ?: memoryIntFallback[key] ?: def

    private fun putInt(key: String, value: Int) {
        if (prefs != null) prefs.edit().putInt(key, value).apply() else memoryIntFallback[key] = value
    }

    private fun getBool(key: String, def: Boolean = false): Boolean =
        prefs?.getBoolean(key, def) ?: memoryBoolFallback[key] ?: def

    private fun putBool(key: String, value: Boolean) {
        if (prefs != null) prefs.edit().putBoolean(key, value).apply() else memoryBoolFallback[key] = value
    }

    fun isSignedIn(): Boolean = getBool(KEY_SIGNED_IN, false)

    fun validateSession(): Boolean {
        if (!getBool(KEY_SIGNED_IN, false)) return false
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank()) return true
        if (tok.isBlank()) {
            putBool(KEY_SIGNED_IN, false)
            return false
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/auth/session", bearerToken = tok)
        if (code in 200..299 && json.optBoolean("valid", true)) {
            val prof = json.optJSONObject("profile")
            if (prof != null) {
                putStr(KEY_PLAN_TIER, prof.optString("tier", Edition.FREE.name))
                putBool(KEY_EMAIL_VERIFIED, prof.optBoolean("email_verified", true))
            }
            return true
        }
        if (code == 401 || code == 403) {
            putStr(KEY_REMOTE_SESSION_TOKEN, "")
            putStr(KEY_SESSION_HASH, "")
            putBool(KEY_SIGNED_IN, false)
            return false
        }
        // Network offline: keep existing token for offline resilience without granting unverified privilege
        return true
    }

    fun getBackendBaseUrl(): String {
        val stored = getStr(KEY_BACKEND_URL, "").trim()
        if (stored.isNotEmpty()) return stored
        if (backendUrlOverride != null) return backendUrlOverride.trim().trimEnd('/')
        return try {
            com.biantivirus.security.BuildConfig.BI_ACCOUNT_API_URL.trim().trimEnd('/')
        } catch (_: Throwable) {
            ""
        }
    }

    fun setBackendBaseUrl(url: String): Boolean {
        val clean = url.trim().trimEnd('/')
        if (clean.isNotEmpty() && !clean.startsWith("https://") &&
            !clean.startsWith("http://10.0.2.2") && !clean.startsWith("http://127.0.0.1")
        ) {
            return false
        }
        putStr(KEY_BACKEND_URL, clean)
        return true
    }

    fun getUiState(licenseSummary: LicenseStatusSummary? = null, isGuestMode: Boolean = false): AccountUiState {
        val signedIn = getBool(KEY_SIGNED_IN, false)
        val email = getStr(KEY_EMAIL).ifBlank { null }
        val authenticated = signedIn && email != null
        val storedTier = getStr(KEY_PLAN_TIER, Edition.FREE.name)
        val edition = if (authenticated && (licenseSummary?.isPremium == true || storedTier == Edition.PREMIUM.name)) {
            Edition.PREMIUM
        } else {
            Edition.FREE
        }
        val planName = when {
            !authenticated && isGuestMode -> "Guest — Read Only"
            edition == Edition.PREMIUM -> "BI Antivirus Premium"
            else -> "BI Antivirus Free Plan"
        }
        val backendUrl = getBackendBaseUrl()
        return AccountUiState(
            isSignedIn = authenticated,
            isGuest = !authenticated && isGuestMode,
            email = if (authenticated) email else null,
            displayName = if (authenticated) getStr(KEY_DISPLAY_NAME) else if (isGuestMode) "Guest" else "",
            emailVerified = authenticated && getBool(KEY_EMAIL_VERIFIED, false),
            activePlanName = planName,
            edition = edition,
            isLocalQaMode = backendUrl.isBlank(),
            backendConfigured = backendUrl.isNotBlank()
        )
    }

    fun canExecuteProtectedOperation(): Boolean = isSignedIn() && !getStr(KEY_EMAIL).isBlank()

    private fun httpJsonRequest(
        method: String,
        path: String,
        payload: JSONObject? = null,
        bearerToken: String = "",
        timeoutMs: Int = 8000
    ): Pair<Int, JSONObject> {
        val base = getBackendBaseUrl()
        if (base.isBlank()) {
            return 0 to JSONObject().put("error", "Backend URL not configured.")
        }
        return try {
            val conn = (URL("$base$path").openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("Accept", "application/json")
                if (bearerToken.isNotBlank()) {
                    setRequestProperty("Authorization", "Bearer $bearerToken")
                }
                if (payload != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
            }
            if (payload != null) {
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val raw = if (stream != null) BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() } else "{}"
            val json = try { JSONObject(raw.ifBlank { "{}" }) } catch (_: Exception) { JSONObject() }
            conn.disconnect()
            code to json
        } catch (e: Exception) {
            -1 to JSONObject().put("error", "Network unavailable: ${e.javaClass.simpleName}")
        }
    }

    fun checkBackendHealth(): Pair<Boolean, String> {
        val base = getBackendBaseUrl()
        if (base.isBlank()) {
            return false to "Backend URL not configured (Local QA Test Mode active)."
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/health", null)
        if (code !in 200..299) {
            return false to json.optString("error", "Backend health check failed (HTTP $code).")
        }
        val emailMode = json.optString("email_mode", "UNKNOWN")
        val prodReady = json.optBoolean("production_ready", emailMode == "RESEND_LIVE")
        return if (prodReady && emailMode == "RESEND_LIVE") {
            true to "Backend online • Email mode: RESEND_LIVE"
        } else {
            false to "Backend online, but email mode is $emailMode (live Resend OTP not active)."
        }
    }

    fun syncProfile(): AuthActionResult {
        val base = getBackendBaseUrl()
        if (base.isBlank()) {
            return AuthActionResult(true, "Local QA mode active.")
        }
        val token = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (token.isBlank()) {
            return AuthActionResult(false, "Sign in required to sync profile.")
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/account/profile", null, bearerToken = token)
        return if (code in 200..299) {
            putStr(KEY_EMAIL, json.optString("email", getStr(KEY_EMAIL)))
            putStr(KEY_DISPLAY_NAME, json.optString("display_name", getStr(KEY_DISPLAY_NAME)))
            putBool(KEY_EMAIL_VERIFIED, json.optBoolean("email_verified", true))
            val tier = json.optString("tier", Edition.FREE.name)
            putStr(KEY_PLAN_TIER, if (tier == "PREMIUM") Edition.PREMIUM.name else Edition.FREE.name)
            AuthActionResult(true, "Profile and Free/Premium plan synchronized.")
        } else if (code == 401) {
            putStr(KEY_REMOTE_SESSION_TOKEN, "")
            putBool(KEY_SIGNED_IN, false)
            AuthActionResult(false, json.optString("error", "Session expired. Please sign in again."))
        } else {
            AuthActionResult(false, json.optString("error", "Failed to sync profile."))
        }
    }

    fun register(email: String, password: String, displayName: String = ""): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        if (!EMAIL_REGEX.matches(cleanEmail)) {
            return AuthActionResult(false, "Please enter a valid email address.")
        }
        if (password.length < 8) {
            return AuthActionResult(false, "Password must be at least 8 characters.")
        }
        if (getBackendBaseUrl().isNotBlank()) {
            val body = JSONObject()
                .put("email", cleanEmail)
                .put("password", password)
                .put("display_name", displayName.trim().take(64))
            val (code, json) = httpJsonRequest("POST", "/api/v1/auth/register", body, timeoutMs = 18000)
            if (code in 200..299) {
                putStr(KEY_EMAIL, cleanEmail)
                putStr(KEY_DISPLAY_NAME, displayName.trim().take(64))
                putBool(KEY_EMAIL_VERIFIED, false)
                putBool(KEY_SIGNED_IN, false)
                putStr(KEY_PLAN_TIER, Edition.FREE.name)
                val otpDispatched = json.optBoolean("otp_dispatched", true)
                val deliveryMode = json.optString("delivery_mode", "")
                if (!otpDispatched || deliveryMode == "UNCONFIGURED") {
                    val errMsg = json.optString("error", json.optString("message", "Email OTP delivery failed."))
                    return AuthActionResult(
                        success = false,
                        message = errMsg,
                        requiresEmailVerification = true
                    )
                }
                return AuthActionResult(
                    success = true,
                    message = json.optString("message", "Account created on Free Plan. Verify email with 6-digit OTP."),
                    requiresEmailVerification = true
                )
            }
            return AuthActionResult(false, json.optString("error", "Registration failed."))
        }
        val existing = getStr(KEY_EMAIL)
        if (existing.isNotEmpty() && existing == cleanEmail) {
            return AuthActionResult(false, "An account with this email is already registered.")
        }

        val salt = randomHex(16)
        val hash = pbkdf2(password, salt)
        putStr(KEY_EMAIL, cleanEmail)
        putStr(KEY_DISPLAY_NAME, displayName.trim().take(64))
        putStr(KEY_PW_HASH, hash)
        putStr(KEY_PW_SALT, salt)
        putBool(KEY_EMAIL_VERIFIED, false)
        putBool(KEY_SIGNED_IN, false)
        putStr(KEY_PLAN_TIER, Edition.FREE.name) // Auto-activate Free Plan on registration
        putInt(KEY_FAILED_LOGINS, 0)
        putLong(KEY_LOCKED_UNTIL, 0L)

        val otpRes = sendOtp(cleanEmail, purpose = "verify_email")
        return AuthActionResult(
            success = true,
            message = "Account created on Free Plan. ${otpRes.message}",
            requiresEmailVerification = true,
            qaTestOtp = otpRes.qaTestOtp
        )
    }

    fun sendOtp(email: String, purpose: String = "verify_email"): OtpDispatchResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        if (purpose != "verify_email" && purpose != "password_reset") {
            return OtpDispatchResult(false, "Invalid verification purpose.")
        }
        if (getBackendBaseUrl().isNotBlank()) {
            val body = JSONObject().put("email", cleanEmail).put("purpose", purpose)
            var (code, json) = httpJsonRequest("POST", "/api/v1/auth/otp/send", body, timeoutMs = 18000)
            if (code == -1) {
                val retry = httpJsonRequest("POST", "/api/v1/auth/otp/send", body, timeoutMs = 18000)
                code = retry.first
                json = retry.second
            }
            return if (code in 200..299) {
                OtpDispatchResult(
                    success = true,
                    message = json.optString("message", "6-digit verification code sent."),
                    cooldownRemainingSeconds = json.optInt("cooldown_seconds", 60)
                )
            } else {
                OtpDispatchResult(
                    success = false,
                    message = json.optString("error", "Unable to send verification code."),
                    cooldownRemainingSeconds = json.optInt("cooldown_seconds", 0)
                )
            }
        }
        if (getStr(KEY_EMAIL) != cleanEmail) {
            return OtpDispatchResult(true, "If an account exists, a 6-digit code has been prepared.")
        }
        val now = timeProvider()
        val lastSent = getLong(KEY_OTP_SENT_AT, 0L)
        if (lastSent > 0L && (now - lastSent) < OTP_COOLDOWN_MS) {
            val waitSec = ((OTP_COOLDOWN_MS - (now - lastSent)) / 1000L).toInt().coerceAtLeast(1)
            return OtpDispatchResult(false, "Please wait ${waitSec}s before requesting another code.", cooldownRemainingSeconds = waitSec)
        }

        val otpCode = String.format(Locale.ROOT, "%06d", rng.nextInt(1_000_000))
        val salt = randomHex(16)
        val otpHash = sha256Hex("$salt:$cleanEmail:$purpose:$otpCode")

        putStr(KEY_OTP_HASH, otpHash)
        putStr(KEY_OTP_SALT, salt)
        putStr(KEY_OTP_PURPOSE, purpose)
        putLong(KEY_OTP_EXPIRES, now + OTP_EXPIRY_MS)
        putLong(KEY_OTP_SENT_AT, now)
        putInt(KEY_OTP_ATTEMPTS, 0)
        putBool(KEY_OTP_CONSUMED, false)

        val isRemote = getBackendBaseUrl().isNotBlank()
        val msg = if (isRemote) {
            "6-digit verification code sent via configured backend."
        } else {
            "Local QA Test Mode: 6-digit OTP generated (live email requires backend + Resend)."
        }
        return OtpDispatchResult(
            success = true,
            message = msg,
            cooldownRemainingSeconds = 60,
            qaTestOtp = if (isRemote) null else otpCode
        )
    }

    fun verifyOtp(email: String, otpCode: String, purpose: String = "verify_email"): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        val cleanOtp = otpCode.trim()
        if (cleanOtp.length != 6 || !cleanOtp.all { it.isDigit() }) {
            return AuthActionResult(false, "Enter the 6-digit numeric verification code.")
        }
        if (getBackendBaseUrl().isNotBlank()) {
            val body = JSONObject().put("email", cleanEmail).put("otp_code", cleanOtp).put("purpose", purpose)
            var (code, json) = httpJsonRequest("POST", "/api/v1/auth/otp/verify", body, timeoutMs = 18000)
            if (code == -1) {
                val retry = httpJsonRequest("POST", "/api/v1/auth/otp/verify", body, timeoutMs = 18000)
                code = retry.first
                json = retry.second
            }
            return if (code in 200..299) {
                if (purpose == "verify_email") {
                    putBool(KEY_EMAIL_VERIFIED, true)
                    val tok = json.optString("session_token", "")
                    if (tok.isNotBlank()) {
                        val userObj = json.optJSONObject("user")
                        val subObj = json.optJSONObject("subscription")
                        putStr(KEY_EMAIL, userObj?.optString("email", cleanEmail) ?: cleanEmail)
                        userObj?.optString("display_name", "")?.takeIf { it.isNotBlank() }?.let { putStr(KEY_DISPLAY_NAME, it) }
                        putStr(KEY_PLAN_TIER, subObj?.optString("tier", Edition.FREE.name) ?: Edition.FREE.name)
                        putStr(KEY_REMOTE_SESSION_TOKEN, tok)
                        putStr(KEY_SESSION_HASH, sha256Hex(tok))
                        putBool(KEY_SIGNED_IN, true)
                        return AuthActionResult(true, "Email verified. Signed in on BI Antivirus Free Plan.")
                    }
                }
                AuthActionResult(true, "Email verification successful.")
            } else {
                AuthActionResult(false, json.optString("error", "Verification failed."))
            }
        }
        if (getStr(KEY_EMAIL) != cleanEmail || getStr(KEY_OTP_PURPOSE) != purpose || getBool(KEY_OTP_CONSUMED, true)) {
            return AuthActionResult(false, "No active verification code. Request a new code.")
        }
        val now = timeProvider()
        if (now > getLong(KEY_OTP_EXPIRES, 0L)) {
            putBool(KEY_OTP_CONSUMED, true)
            return AuthActionResult(false, "Verification code expired after 5 minutes. Request a new code.")
        }
        val attempts = getInt(KEY_OTP_ATTEMPTS, 0)
        if (attempts >= OTP_MAX_ATTEMPTS) {
            putBool(KEY_OTP_CONSUMED, true)
            return AuthActionResult(false, "Maximum verification attempts (5) exceeded. Request a new code.", remainingAttempts = 0)
        }

        val expectedHash = getStr(KEY_OTP_HASH)
        val salt = getStr(KEY_OTP_SALT)
        val actualHash = sha256Hex("$salt:$cleanEmail:$purpose:$cleanOtp")
        if (!constantTimeEquals(expectedHash, actualHash)) {
            val nextAttempts = attempts + 1
            putInt(KEY_OTP_ATTEMPTS, nextAttempts)
            if (nextAttempts >= OTP_MAX_ATTEMPTS) {
                putBool(KEY_OTP_CONSUMED, true)
                return AuthActionResult(false, "Maximum verification attempts (5) exceeded. Request a new code.", remainingAttempts = 0)
            }
            val rem = OTP_MAX_ATTEMPTS - nextAttempts
            return AuthActionResult(false, "Invalid verification code. $rem attempt(s) remaining.", remainingAttempts = rem)
        }

        putBool(KEY_OTP_CONSUMED, true)
        if (purpose == "verify_email") {
            putBool(KEY_EMAIL_VERIFIED, true)
        }
        return AuthActionResult(true, "Email verification successful.")
    }

    fun login(email: String, password: String): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        if (getBackendBaseUrl().isNotBlank()) {
            val body = JSONObject().put("email", cleanEmail).put("password", password)
            val (code, json) = httpJsonRequest("POST", "/api/v1/auth/login", body)
            return if (code in 200..299) {
                val tok = json.optString("session_token", "")
                val userObj = json.optJSONObject("user")
                val subObj = json.optJSONObject("subscription")
                putStr(KEY_EMAIL, userObj?.optString("email", cleanEmail) ?: cleanEmail)
                putStr(KEY_DISPLAY_NAME, userObj?.optString("display_name", "") ?: "")
                putBool(KEY_EMAIL_VERIFIED, userObj?.optBoolean("email_verified", true) ?: true)
                putStr(KEY_PLAN_TIER, subObj?.optString("tier", Edition.FREE.name) ?: Edition.FREE.name)
                putStr(KEY_REMOTE_SESSION_TOKEN, tok)
                putStr(KEY_SESSION_HASH, if (tok.isNotBlank()) sha256Hex(tok) else "")
                putBool(KEY_SIGNED_IN, tok.isNotBlank())
                AuthActionResult(true, "Signed in successfully on BI Antivirus ${subObj?.optString("tier", "FREE")} Plan.")
            } else {
                AuthActionResult(
                    success = false,
                    message = json.optString("error", "Sign in failed."),
                    requiresEmailVerification = json.optBoolean("email_verification_required", false)
                )
            }
        }
        if (getStr(KEY_EMAIL) != cleanEmail) {
            return AuthActionResult(false, "Invalid email or password.")
        }
        val now = timeProvider()
        val lockedUntil = getLong(KEY_LOCKED_UNTIL, 0L)
        if (lockedUntil > now) {
            val remSec = ((lockedUntil - now) / 1000L).toInt().coerceAtLeast(1)
            return AuthActionResult(false, "Too many failed login attempts. Try again in ${remSec}s.")
        }

        val expected = getStr(KEY_PW_HASH)
        val actual = pbkdf2(password, getStr(KEY_PW_SALT))
        if (!constantTimeEquals(expected, actual)) {
            val fails = getInt(KEY_FAILED_LOGINS, 0) + 1
            putInt(KEY_FAILED_LOGINS, fails)
            if (fails >= LOGIN_MAX_FAILS) {
                putLong(KEY_LOCKED_UNTIL, now + LOGIN_LOCKOUT_MS)
                return AuthActionResult(false, "Account locked for 5 minutes due to failed login attempts.")
            }
            return AuthActionResult(false, "Invalid email or password.")
        }

        if (!getBool(KEY_EMAIL_VERIFIED, false)) {
            return AuthActionResult(false, "Please verify your email with the 6-digit OTP before signing in.", requiresEmailVerification = true)
        }

        putInt(KEY_FAILED_LOGINS, 0)
        putLong(KEY_LOCKED_UNTIL, 0L)
        putStr(KEY_SESSION_HASH, sha256Hex(randomHex(32)))
        putBool(KEY_SIGNED_IN, true)
        return AuthActionResult(true, "Signed in successfully on BI Antivirus Free Plan.")
    }

    fun resetPasswordWithOtp(email: String, otpCode: String, newPassword: String): AuthActionResult {
        if (newPassword.length < 8) {
            return AuthActionResult(false, "New password must be at least 8 characters.")
        }
        if (getBackendBaseUrl().isNotBlank()) {
            val cleanEmail = email.trim().lowercase(Locale.ROOT)
            val body = JSONObject()
                .put("email", cleanEmail)
                .put("otp_code", otpCode.trim())
                .put("new_password", newPassword)
            val (code, json) = httpJsonRequest("POST", "/api/v1/auth/password-reset/confirm", body)
            return if (code in 200..299) {
                putStr(KEY_REMOTE_SESSION_TOKEN, "")
                putStr(KEY_SESSION_HASH, "")
                putBool(KEY_SIGNED_IN, false)
                AuthActionResult(true, json.optString("message", "Password reset complete. Sign in with your new password."))
            } else {
                AuthActionResult(false, json.optString("error", "Password reset failed."))
            }
        }
        val verifyRes = verifyOtp(email, otpCode, purpose = "password_reset")
        if (!verifyRes.success) return verifyRes

        val newSalt = randomHex(16)
        putStr(KEY_PW_SALT, newSalt)
        putStr(KEY_PW_HASH, pbkdf2(newPassword, newSalt))
        putStr(KEY_SESSION_HASH, "")
        putBool(KEY_SIGNED_IN, false)
        putInt(KEY_FAILED_LOGINS, 0)
        putLong(KEY_LOCKED_UNTIL, 0L)
        return AuthActionResult(true, "Password reset complete. Sign in with your new password.")
    }

    fun logout() {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isNotBlank() && tok.isNotBlank()) {
            httpJsonRequest("POST", "/api/v1/auth/logout", JSONObject(), bearerToken = tok)
        }
        putStr(KEY_REMOTE_SESSION_TOKEN, "")
        putStr(KEY_SESSION_HASH, "")
        putBool(KEY_SIGNED_IN, false)
    }

    fun fetchSubscriptionPlans(): Pair<Boolean, List<SubscriptionPlanInfo>> {
        if (getBackendBaseUrl().isBlank()) {
            return false to listOf(
                SubscriptionPlanInfo("free", "BI Antivirus Free Plan", "FREE", active = true, pricingConfirmed = true, priceDisplay = "₹0", billingPeriod = "forever"),
                SubscriptionPlanInfo("premium_monthly", "BI Antivirus Premium (Monthly)", "PREMIUM", active = false, pricingConfirmed = false, priceDisplay = "Pending owner confirmation (Proposed ₹99/month)", billingPeriod = "monthly"),
                SubscriptionPlanInfo("premium_yearly", "BI Antivirus Premium (Yearly)", "PREMIUM", active = false, pricingConfirmed = false, priceDisplay = "Pending owner confirmation (Proposed ₹599/year)", billingPeriod = "yearly")
            )
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/subscriptions/plans")
        if (code !in 200..299) return false to emptyList()
        val arr = json.optJSONArray("plans") ?: return true to emptyList()
        val out = mutableListOf<SubscriptionPlanInfo>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            out.add(
                SubscriptionPlanInfo(
                    planId = obj.optString("plan_id", ""),
                    name = obj.optString("name", ""),
                    tier = obj.optString("tier", "FREE"),
                    active = obj.optBoolean("active", false),
                    pricingConfirmed = obj.optBoolean("pricing_confirmed", false),
                    priceDisplay = if (obj.isNull("price_display")) null else obj.optString("price_display"),
                    billingPeriod = if (obj.isNull("billing_period")) null else obj.optString("billing_period")
                )
            )
        }
        return true to out
    }

    fun fetchSubscriptionState(): SubscriptionStateResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return SubscriptionStateResult(
                success = false,
                status = "FREE",
                tier = getStr(KEY_PLAN_TIER, Edition.FREE.name),
                message = "Sign in with a configured backend to sync live subscription status."
            )
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/subscriptions/status", bearerToken = tok)
        if (code !in 200..299) {
            return SubscriptionStateResult(false, message = json.optString("error", "Unable to fetch subscription status."))
        }
        val tier = json.optString("tier", "FREE")
        val status = json.optString("status", "FREE")
        putStr(KEY_PLAN_TIER, if (tier == "PREMIUM" && status in listOf("ACTIVE", "CANCELLED", "PAST_DUE")) Edition.PREMIUM.name else Edition.FREE.name)
        return SubscriptionStateResult(
            success = true,
            status = status,
            tier = tier,
            planId = json.optString("plan_id", "free"),
            activatedAt = json.optDouble("activated_at", 0.0),
            expiresAt = json.optDouble("expires_at", 0.0),
            cancelAtPeriodEnd = json.optBoolean("cancel_at_period_end", false),
            renewalReminderDue = json.optBoolean("renewal_reminder_due", false),
            message = "Subscription status synced."
        )
    }

    fun createRazorpayOrder(planId: String, method: String = "upi"): RazorpayOrderResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return RazorpayOrderResult(false, message = "Sign in with a configured HTTPS backend before starting checkout.")
        }
        val body = JSONObject().put("plan_id", planId).put("method", method)
        val (code, json) = httpJsonRequest("POST", "/api/v1/payments/razorpay/order", body, bearerToken = tok)
        if (code !in 200..299) {
            return RazorpayOrderResult(false, message = json.optString("error", "Unable to create Razorpay order."))
        }
        return RazorpayOrderResult(
            success = true,
            orderId = json.optString("order_id", ""),
            amountPaise = json.optInt("amount_paise", 0),
            currency = json.optString("currency", "INR"),
            keyId = json.optString("key_id", ""),
            message = "Order created."
        )
    }

    fun verifyRazorpayPayment(orderId: String, paymentId: String, signature: String): AuthActionResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return AuthActionResult(false, "Sign in with a configured HTTPS backend to verify payment.")
        }
        val body = JSONObject()
            .put("order_id", orderId)
            .put("payment_id", paymentId)
            .put("signature", signature)
        val (code, json) = httpJsonRequest("POST", "/api/v1/payments/razorpay/verify", body, bearerToken = tok)
        return if (code in 200..299) {
            putStr(KEY_PLAN_TIER, Edition.PREMIUM.name)
            AuthActionResult(true, json.optString("message", "Premium subscription activated."))
        } else {
            AuthActionResult(false, json.optString("error", "Payment verification failed."))
        }
    }

    fun cancelSubscription(): AuthActionResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return AuthActionResult(false, "Sign in with a configured HTTPS backend to manage cancellation.")
        }
        val (code, json) = httpJsonRequest("POST", "/api/v1/subscriptions/cancel", JSONObject(), bearerToken = tok)
        return if (code in 200..299) {
            AuthActionResult(true, json.optString("message", "Subscription cancelled. Access remains active until period end."))
        } else {
            AuthActionResult(false, json.optString("error", "Cancellation failed."))
        }
    }

    fun fetchPaymentHistory(): PaymentHistoryResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return PaymentHistoryResult(false, emptyList(), "Sign in with a configured HTTPS backend to view payment history.")
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/payments/history", bearerToken = tok)
        if (code !in 200..299) {
            return PaymentHistoryResult(false, emptyList(), json.optString("error", "Unable to fetch payment history."))
        }
        val arr = json.optJSONArray("payments") ?: return PaymentHistoryResult(true, emptyList())
        val items = mutableListOf<PaymentHistoryItem>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            items.add(
                PaymentHistoryItem(
                    orderId = obj.optString("order_id", ""),
                    paymentId = obj.optString("payment_id", ""),
                    planId = obj.optString("plan_id", ""),
                    amountPaise = obj.optInt("amount_paise", 0),
                    currency = obj.optString("currency", "INR"),
                    method = obj.optString("method", ""),
                    status = obj.optString("status", ""),
                    createdAt = obj.optDouble("created_at", 0.0),
                    paymentLinkId = obj.optString("payment_link_id", ""),
                    receiptId = obj.optString("receipt_id", "")
                )
            )
        }
        return PaymentHistoryResult(true, items)
    }

    fun fetchPaymentLinkCatalog(): Pair<Boolean, List<PaymentLinkPlan>> {
        if (getBackendBaseUrl().isBlank()) return false to emptyList()
        val (code, json) = httpJsonRequest("GET", "/api/v1/payments/links", timeoutMs = 15000)
        if (code !in 200..299) return false to emptyList()
        val arr = json.optJSONArray("links") ?: return false to emptyList()
        val out = mutableListOf<PaymentLinkPlan>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val pid = obj.optString("plan_id", "").trim()
            if (!isSupportedPlanId(pid)) continue
            val url = obj.optString("payment_link_url", "").trim()
            out.add(
                PaymentLinkPlan(
                    planId = pid,
                    name = obj.optString("name", pid),
                    priceDisplay = obj.optString("price_display", ""),
                    amountPaise = obj.optInt("amount_paise", 0),
                    durationDays = obj.optInt("duration_days", 0),
                    paymentLinkId = obj.optString("payment_link_id", ""),
                    paymentLinkUrl = url,
                    isTrial = obj.optBoolean("is_trial", false)
                )
            )
        }
        return out.isNotEmpty() to out
    }

    fun createPaymentLinkIntent(
        planId: String,
        forceNew: Boolean = false,
        idempotencyKey: String = ""
    ): PaymentLinkIntentResult {
        val cleanPlanId = planId.trim()
        if (!isSupportedPlanId(cleanPlanId)) {
            return PaymentLinkIntentResult(false, message = "Unknown subscription plan selected.")
        }
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return PaymentLinkIntentResult(false, message = "Sign in to your BI Antivirus account before starting payment.")
        }
        val body = JSONObject().put("plan_id", cleanPlanId)
        if (forceNew) body.put("force_new", true)
        if (idempotencyKey.isNotBlank()) body.put("idempotency_key", idempotencyKey.trim())
        var (code, json) = httpJsonRequest("POST", "/api/v1/payments/link/intent", body, bearerToken = tok, timeoutMs = 18000)
        if (code == -1) {
            val retry = httpJsonRequest("POST", "/api/v1/payments/link/intent", body, bearerToken = tok, timeoutMs = 18000)
            code = retry.first
            json = retry.second
        }
        if (code == 401) {
            return PaymentLinkIntentResult(false, message = "Your session expired. Please sign in again before paying.")
        }
        if (code !in 200..299) {
            return PaymentLinkIntentResult(false, message = json.optString("error", "Unable to start payment link checkout (HTTP $code)."))
        }
        val returnedPlanId = json.optString("plan_id", cleanPlanId).trim()
        if (returnedPlanId != cleanPlanId) {
            return PaymentLinkIntentResult(false, message = "Server returned mismatched plan ($returnedPlanId). Checkout aborted.")
        }
        val rawUrl = json.optString("payment_link_url", "").trim()
        val isDynamic = json.optBoolean("dynamic_link", true)
        val (validUrl, urlOrErr) = validatePaymentLinkResponse(cleanPlanId, rawUrl, allowDynamicRazorpayLink = isDynamic)
        if (!validUrl) {
            return PaymentLinkIntentResult(false, message = urlOrErr)
        }
        savePendingPaymentIntent(json.optString("reference_id", ""), cleanPlanId)
        return PaymentLinkIntentResult(
            success = true,
            planId = cleanPlanId,
            paymentIntentId = json.optString("payment_intent_id", json.optString("order_id", "")),
            paymentLinkId = json.optString("payment_link_id", ""),
            paymentLinkUrl = urlOrErr,
            referenceId = json.optString("reference_id", ""),
            linkExpiresAt = json.optDouble("expires_at", 0.0),
            message = json.optString("message", "Dynamic payment link ready. Expires in 15 minutes.")
        )
    }

    fun savePendingPaymentIntent(referenceId: String, planId: String) {
        putStr(KEY_PENDING_PAYMENT_REF, referenceId.trim())
        putStr(KEY_PENDING_PAYMENT_PLAN, planId.trim())
    }

    fun getPendingPaymentRef(): String = getStr(KEY_PENDING_PAYMENT_REF)
    fun getPendingPaymentPlan(): String = getStr(KEY_PENDING_PAYMENT_PLAN)

    fun clearPendingPaymentIntent() {
        putStr(KEY_PENDING_PAYMENT_REF, "")
        putStr(KEY_PENDING_PAYMENT_PLAN, "")
    }

    private fun parsePaymentStatusJson(json: JSONObject): PaymentStatusResult {
        val payStatus = json.optString("payment_status", "NONE")
        val subStatus = json.optString("subscription_status", "FREE")
        val tier = json.optString("tier", "FREE")
        val isActivePrem = tier == "PREMIUM" && subStatus in listOf("ACTIVE", "CANCELLED", "PAST_DUE")
        putStr(KEY_PLAN_TIER, if (isActivePrem) Edition.PREMIUM.name else Edition.FREE.name)
        if (payStatus in listOf("PAID", "FAILED", "CANCELLED", "EXPIRED", "REFUNDED")) {
            clearPendingPaymentIntent()
        }
        return PaymentStatusResult(
            success = true,
            email = json.optString("email", ""),
            paymentStatus = payStatus,
            orderId = json.optString("order_id", ""),
            referenceId = json.optString("reference_id", ""),
            paymentId = json.optString("payment_id", ""),
            planId = json.optString("plan_id", "free_standard"),
            planName = json.optString("plan_name", "BI Antivirus Free Plan"),
            amountPaise = json.optInt("amount_paise", 0),
            currency = json.optString("currency", "INR"),
            durationDays = json.optInt("duration_days", 0),
            subscriptionStatus = subStatus,
            tier = tier,
            activatedAt = json.optDouble("activated_at", 0.0),
            expiresAt = json.optDouble("expires_at", 0.0),
            linkExpiresAt = json.optDouble("link_expires_at", 0.0),
            isExpired = payStatus == "EXPIRED" || json.optBoolean("is_expired", false),
            message = if (isActivePrem) "Premium Active" else "Payment status: $payStatus"
        )
    }

    fun fetchPaymentStatus(referenceId: String = "", orderId: String = ""): PaymentStatusResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return PaymentStatusResult(false, message = "Sign in required to check payment status.")
        }
        val params = mutableListOf<String>()
        if (referenceId.isNotBlank()) params.add("reference_id=${java.net.URLEncoder.encode(referenceId.trim(), "UTF-8")}")
        if (orderId.isNotBlank()) params.add("order_id=${java.net.URLEncoder.encode(orderId.trim(), "UTF-8")}")
        val qs = if (params.isNotEmpty()) "?${params.joinToString("&")}" else ""
        val (code, json) = httpJsonRequest("GET", "/api/v1/payments/status$qs", bearerToken = tok, timeoutMs = 15000)
        if (code == 401) {
            return PaymentStatusResult(false, message = "Session expired. Please sign in again.")
        }
        if (code !in 200..299) {
            return PaymentStatusResult(false, message = json.optString("error", "Unable to check payment status."))
        }
        return parsePaymentStatusJson(json)
    }

    fun reconcilePayment(referenceId: String = "", orderId: String = ""): PaymentStatusResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return PaymentStatusResult(false, message = "Sign in required to verify payment.")
        }
        val body = JSONObject()
        if (referenceId.isNotBlank()) body.put("reference_id", referenceId.trim())
        if (orderId.isNotBlank()) body.put("order_id", orderId.trim())
        val (code, json) = httpJsonRequest("POST", "/api/v1/payments/reconcile", body, bearerToken = tok, timeoutMs = 15000)
        if (code == 401) {
            return PaymentStatusResult(false, message = "Session expired. Please sign in again.")
        }
        if (code !in 200..299) {
            return PaymentStatusResult(false, message = json.optString("error", "Verification failed."))
        }
        return parsePaymentStatusJson(json)
    }

    fun fetchSupportInfo(): SupportInfoResult {
        if (getBackendBaseUrl().isBlank()) {
            return SupportInfoResult(
                success = false,
                faqs = listOf(
                    SupportFaqItem("account_login", "Account & Login", "How do I sign in?", "Use your email and 6-digit OTP or password on the Login screen."),
                    SupportFaqItem("password_recovery", "Password Recovery", "How do I reset my password?", "Tap Forgot Password? on the Login screen to verify an OTP and set a new password."),
                    SupportFaqItem("payment_pending", "Payment & Activation", "Payment succeeded but Premium not active?", "Tap Refresh Status on Subscription Plans, or submit a Support Ticket after signing in.")
                )
            )
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/support/info")
        if (code !in 200..299) return SupportInfoResult(false, message = json.optString("error", "Unable to load FAQs."))
        val arr = json.optJSONArray("faqs")
        val faqs = mutableListOf<SupportFaqItem>()
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                faqs.add(
                    SupportFaqItem(
                        id = obj.optString("id", ""),
                        category = obj.optString("category", ""),
                        question = obj.optString("question", ""),
                        answer = obj.optString("answer", "")
                    )
                )
            }
        }
        val contact = if (json.isNull("support_contact")) null else json.optString("support_contact", "").ifBlank { null }
        return SupportInfoResult(true, supportContact = contact, faqs = faqs)
    }

    fun fetchSupportTickets(): Pair<Boolean, List<SupportTicketItem>> {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) return false to emptyList()
        val (code, json) = httpJsonRequest("GET", "/api/v1/support/tickets", bearerToken = tok)
        if (code !in 200..299) return false to emptyList()
        val arr = json.optJSONArray("tickets") ?: return true to emptyList()
        val out = mutableListOf<SupportTicketItem>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val repArr = obj.optJSONArray("replies")
            val replies = mutableListOf<SupportReplyItem>()
            if (repArr != null) {
                for (j in 0 until repArr.length()) {
                    val rObj = repArr.optJSONObject(j) ?: continue
                    replies.add(
                        SupportReplyItem(
                            id = rObj.optInt("id", 0),
                            senderRole = rObj.optString("sender_role", "ADMIN"),
                            senderEmail = rObj.optString("sender_email", ""),
                            message = rObj.optString("message", ""),
                            createdAt = rObj.optDouble("created_at", 0.0)
                        )
                    )
                }
            }
            out.add(
                SupportTicketItem(
                    ticketCode = obj.optString("ticket_code", ""),
                    category = obj.optString("category", ""),
                    subject = obj.optString("subject", ""),
                    description = obj.optString("description", ""),
                    paymentRef = obj.optString("payment_ref", ""),
                    status = obj.optString("status", "OPEN"),
                    createdAt = obj.optDouble("created_at", 0.0),
                    updatedAt = obj.optDouble("updated_at", 0.0),
                    replies = replies
                )
            )
        }
        return true to out
    }

    fun createSupportTicket(
        category: String,
        subject: String,
        description: String,
        paymentRef: String = ""
    ): Pair<Boolean, String> {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return false to "Sign in to submit a support ticket."
        }
        val body = JSONObject()
            .put("category", category)
            .put("subject", subject)
            .put("description", description)
            .put("payment_ref", paymentRef)
        val (code, json) = httpJsonRequest("POST", "/api/v1/support/tickets", body, bearerToken = tok)
        return if (code in 200..299) {
            true to "Support ticket ${json.optString("ticket_code", "")} created (${json.optString("status", "OPEN")})."
        } else {
            false to json.optString("error", "Unable to create support ticket.")
        }
    }

    fun fetchUsageStatus(): UsageLimitStatus {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return UsageLimitStatus(false, allowed = false, message = "Sign in required to check daily usage.")
        }
        val (code, json) = httpJsonRequest("GET", "/api/v1/usage/status", bearerToken = tok)
        if (code !in 200..299) {
            return UsageLimitStatus(false, allowed = false, message = json.optString("error", "Unable to fetch usage status."))
        }
        return UsageLimitStatus(
            success = true,
            allowed = json.optBoolean("allowed", false),
            unlimited = json.optBoolean("unlimited", false),
            tier = json.optString("tier", "FREE"),
            usedToday = json.optInt("used_today", 0),
            dailyLimit = json.optInt("daily_limit", 5),
            remaining = json.optInt("remaining", 0),
            limitReached = json.optBoolean("limit_reached", false),
            resetInSeconds = json.optInt("reset_in_seconds", 0)
        )
    }

    fun consumeAdvancedFeature(featureId: String): UsageLimitStatus {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return UsageLimitStatus(false, allowed = false, message = "Sign in required to use this feature.")
        }
        val body = JSONObject().put("feature_id", featureId)
        val (code, json) = httpJsonRequest("POST", "/api/v1/usage/consume", body, bearerToken = tok)
        val limitReached = json.optBoolean("limit_reached", code == 429)
        return UsageLimitStatus(
            success = code in 200..299,
            allowed = (code in 200..299) && json.optBoolean("allowed", true),
            unlimited = json.optBoolean("unlimited", false),
            tier = json.optString("tier", "FREE"),
            usedToday = json.optInt("used_today", 0),
            dailyLimit = json.optInt("daily_limit", 5),
            remaining = json.optInt("remaining", 0),
            limitReached = limitReached,
            resetInSeconds = json.optInt("reset_in_seconds", 0),
            message = json.optString("error", "")
        )
    }

    /**
     * Passwordless Gmail/Email OTP Sign-In (Request 6-digit OTP).
     * Never logs or exposes OTPs; preserves existing accounts.
     */
    fun requestEmailOtpLogin(email: String): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        if (!EMAIL_REGEX.matches(cleanEmail)) {
            return AuthActionResult(false, "Please enter a valid Gmail or email address.")
        }
        val baseUrl = getBackendBaseUrl()
        if (baseUrl.isNotBlank()) {
            val body = JSONObject().put("email", cleanEmail)
            val (code, json) = httpJsonRequest("POST", "/api/v1/auth/email-otp/request", body)
            if (code in 200..299 && json.optBoolean("success", true)) {
                return AuthActionResult(
                    success = true,
                    message = json.optString("message", "6-digit verification code sent to $cleanEmail."),
                    requiresEmailVerification = true
                )
            }
            val err = json.optString("error", json.optString("message", "Unable to send OTP right now."))
            return AuthActionResult(false, err)
        }
        // Local QA fallback only when no backend URL is configured
        val existingEmail = getStr(KEY_EMAIL)
        if (existingEmail != cleanEmail) {
            val salt = randomHex(16)
            putStr(KEY_EMAIL, cleanEmail)
            putStr(KEY_PW_SALT, salt)
            putStr(KEY_PW_HASH, pbkdf2(randomHex(24), salt))
            putBool(KEY_EMAIL_VERIFIED, false)
        }
        val dispatch = sendOtp(cleanEmail, purpose = "verify_email")
        return AuthActionResult(
            success = dispatch.success,
            message = dispatch.message,
            requiresEmailVerification = dispatch.success,
            qaTestOtp = dispatch.qaTestOtp
        )
    }

    /**
     * Passwordless Gmail/Email OTP Sign-In (Verify 6-digit OTP and create authenticated session).
     */
    fun verifyEmailOtpLogin(email: String, otpCode: String): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        val cleanOtp = otpCode.trim()
        if (!cleanOtp.all { it.isDigit() } || cleanOtp.length != 6) {
            return AuthActionResult(false, "Enter the 6-digit verification code.")
        }
        val baseUrl = getBackendBaseUrl()
        if (baseUrl.isNotBlank()) {
            val body = JSONObject()
                .put("email", cleanEmail)
                .put("otp_code", cleanOtp)
            val (code, json) = httpJsonRequest("POST", "/api/v1/auth/email-otp/verify", body)
            if (code in 200..299 && json.optBoolean("verified", false)) {
                val tok = json.optString("session_token", "")
                if (tok.isNotBlank()) putStr(KEY_REMOTE_SESSION_TOKEN, tok)
                val uObj = json.optJSONObject("user")
                val sObj = json.optJSONObject("subscription")
                putStr(KEY_EMAIL, uObj?.optString("email", cleanEmail) ?: cleanEmail)
                putStr(KEY_DISPLAY_NAME, uObj?.optString("display_name", "") ?: "")
                putBool(KEY_EMAIL_VERIFIED, true)
                putBool(KEY_SIGNED_IN, true)
                putStr(KEY_PLAN_TIER, sObj?.optString("tier", "FREE") ?: "FREE")
                return AuthActionResult(true, "Email verified. Welcome to BI Antivirus.")
            }
            return AuthActionResult(false, json.optString("error", "Verification failed."))
        }
        val res = verifyOtp(cleanEmail, cleanOtp, purpose = "verify_email")
        if (res.success) {
            putBool(KEY_SIGNED_IN, true)
        }
        return res
    }

    /**
     * Centralized feature-based Free vs. Premium entitlement check.
     * Core antivirus features are ALWAYS unlimited and free.
     */
    fun checkFeatureAccessLocal(featureId: String, isPremiumActive: Boolean): FeatureEntitlementResult {
        val fid = featureId.trim().lowercase(Locale.ROOT)
        val isFreeFeature = fid in CORE_FREE_FEATURES || fid in ADDITIONAL_FREE_FEATURES || fid !in PREMIUM_ONLY_FEATURES
        val allowed = isPremiumActive || isFreeFeature
        return FeatureEntitlementResult(
            allowed = allowed,
            requiresPremium = !isFreeFeature,
            featureId = fid,
            tier = if (isPremiumActive) "PREMIUM" else "FREE",
            reason = if (allowed) "" else "Upgrade to BI Antivirus Premium to unlock this feature."
        )
    }

    fun fetchFeatureEntitlements(featureId: String? = null): FeatureEntitlementResult {
        val tok = getStr(KEY_REMOTE_SESSION_TOKEN)
        val localPrem = getStr(KEY_PLAN_TIER).equals("PREMIUM", ignoreCase = true)
        val fid = featureId?.trim()?.lowercase(Locale.ROOT) ?: ""
        if (getBackendBaseUrl().isBlank() || tok.isBlank()) {
            return checkFeatureAccessLocal(fid, localPrem)
        }
        val query = if (fid.isNotBlank()) "?feature_id=$fid" else ""
        val (code, json) = httpJsonRequest("GET", "/api/v1/entitlements$query", bearerToken = tok)
        if (code !in 200..299) {
            return checkFeatureAccessLocal(fid, localPrem)
        }
        val tier = json.optString("tier", "FREE")
        putStr(KEY_PLAN_TIER, tier)
        if (fid.isBlank()) {
            return FeatureEntitlementResult(allowed = true, requiresPremium = false, featureId = "", tier = tier)
        }
        return FeatureEntitlementResult(
            allowed = json.optBoolean("allowed", false),
            requiresPremium = json.optBoolean("requires_premium", true),
            featureId = fid,
            tier = tier,
            reason = json.optString("reason", "")
        )
    }

    private fun randomHex(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun pbkdf2(password: String, saltHex: String): String {
        val spec = PBEKeySpec(password.toCharArray(), saltHex.toByteArray(Charsets.UTF_8), PBKDF2_ITERATIONS, PBKDF2_KEY_BITS)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded.joinToString("") { "%02x".format(it) }
    }

    private fun sha256Hex(input: String): String {
        return MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length || a.isEmpty()) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }
}
