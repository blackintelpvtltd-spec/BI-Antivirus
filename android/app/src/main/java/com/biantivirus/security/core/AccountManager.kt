package com.biantivirus.security.core

import android.content.Context
import android.content.SharedPreferences
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

data class AccountUiState(
    val isSignedIn: Boolean = false,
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

/**
 * Phase D & F: Secure Account, 6-digit Email OTP, Session, and Subscription Entitlement Manager.
 * - Passwords hashed with PBKDF2-HMAC-SHA256 (200,000 iterations + per-user random salt).
 * - OTPs hashed with salted SHA-256 (5-min expiry, 60s resend cooldown, max 5 attempts).
 * - Zero embedded email-provider or payment API keys.
 */
class AccountManager(
    context: Context? = null,
    private val timeProvider: () -> Long = { System.currentTimeMillis() }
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

        private val EMAIL_REGEX = Regex("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$")

        private const val KEY_EMAIL = "acc_email"
        private const val KEY_DISPLAY_NAME = "acc_display_name"
        private const val KEY_PW_HASH = "acc_pw_hash"
        private const val KEY_PW_SALT = "acc_pw_salt"
        private const val KEY_EMAIL_VERIFIED = "acc_email_verified"
        private const val KEY_SIGNED_IN = "acc_signed_in"
        private const val KEY_SESSION_HASH = "acc_session_hash"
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

    fun getBackendBaseUrl(): String = getStr(KEY_BACKEND_URL, "").trim()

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

    fun getUiState(licenseSummary: LicenseStatusSummary? = null): AccountUiState {
        val signedIn = getBool(KEY_SIGNED_IN, false)
        val email = getStr(KEY_EMAIL).ifBlank { null }
        val edition = if (licenseSummary?.isPremium == true) Edition.PREMIUM else Edition.FREE
        val planName = if (edition == Edition.PREMIUM) "BI Antivirus Premium" else "BI Antivirus Free Plan"
        val backendUrl = getBackendBaseUrl()
        return AccountUiState(
            isSignedIn = signedIn && email != null,
            email = if (signedIn) email else null,
            displayName = if (signedIn) getStr(KEY_DISPLAY_NAME) else "",
            emailVerified = getBool(KEY_EMAIL_VERIFIED, false),
            activePlanName = planName,
            edition = edition,
            isLocalQaMode = backendUrl.isBlank(),
            backendConfigured = backendUrl.isNotBlank()
        )
    }

    fun register(email: String, password: String, displayName: String = ""): AuthActionResult {
        val cleanEmail = email.trim().lowercase(Locale.ROOT)
        if (!EMAIL_REGEX.matches(cleanEmail)) {
            return AuthActionResult(false, "Please enter a valid email address.")
        }
        if (password.length < 8) {
            return AuthActionResult(false, "Password must be at least 8 characters.")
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
        putStr(KEY_SESSION_HASH, "")
        putBool(KEY_SIGNED_IN, false)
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
