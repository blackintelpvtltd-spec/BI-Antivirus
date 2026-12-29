package com.biantivirus.security.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.core.AccountUiState
import com.biantivirus.security.ui.theme.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AuthScreen(
    accountManager: AccountManager,
    accountState: AccountUiState,
    onStateChanged: () -> Unit,
    onBackClick: () -> Unit,
    initialMode: String = "LOGIN",
    promptReason: String? = null,
    onSkipAsGuest: (() -> Unit)? = null
) {
    var mode by remember(initialMode) { mutableStateOf(initialMode) } // LOGIN, REGISTER, OTP, RESET
    var emailInput by remember { mutableStateOf(accountState.email ?: "") }
    var displayNameInput by remember { mutableStateOf(accountState.displayName) }
    var passwordInput by remember { mutableStateOf("") }
    var otpInput by remember { mutableStateOf("") }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }
    var qaOtpHint by remember { mutableStateOf<String?>(null) }
    var cooldownSeconds by remember { mutableIntStateOf(0) }
    var otpPurpose by remember { mutableStateOf("verify_email") }
    var isBusy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(cooldownSeconds) {
        if (cooldownSeconds > 0) {
            delay(1000)
            cooldownSeconds--
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BgDarkest)
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 640.dp)
                .align(Alignment.TopCenter)
                .padding(16.dp)
                .verticalScroll(rememberScrollState())
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBackClick) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text("BI Account & Plan", color = TextPrimary, fontSize = 18.sp, style = MaterialTheme.typography.titleMedium)
            }

            Spacer(modifier = Modifier.height(12.dp))

            if (!promptReason.isNullOrBlank() && !accountState.isSignedIn) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgCard)
                        .border(1.dp, GoldAccent, RoundedCornerShape(10.dp))
                        .padding(12.dp)
                ) {
                    Text(promptReason, color = GoldAccent, fontSize = 12.sp)
                }
                Spacer(modifier = Modifier.height(10.dp))
            }

            if (accountState.isSignedIn) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, StatusSafe, RoundedCornerShape(12.dp))
                        .padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.AccountCircle, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(32.dp))
                            Spacer(modifier = Modifier.width(10.dp))
                            Column {
                                Text(accountState.displayName.ifBlank { "Registered User" }, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                                Text(accountState.email ?: "", color = TextSecondary, fontSize = 12.sp)
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.VerifiedUser, contentDescription = null, tint = StatusSafe, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Email Verified • ${accountState.activePlanName}", color = StatusSafe, fontSize = 12.sp)
                        }
                        Button(
                            enabled = !isBusy,
                            onClick = {
                                scope.launch {
                                    isBusy = true
                                    withContext(Dispatchers.IO) {
                                        accountManager.logout()
                                    }
                                    onStateChanged()
                                    statusMessage = "Signed out safely."
                                    isError = false
                                    isBusy = false
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Sign Out")
                        }
                    }
                }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf("LOGIN" to "Sign In", "REGISTER" to "Sign Up", "RESET" to "Reset").forEach { (key, label) ->
                        val selected = mode == key
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) GoldAccent else BgCard)
                                .border(1.dp, if (selected) GoldAccent else BorderSubtle, RoundedCornerShape(8.dp))
                                .clickable {
                                    mode = key
                                    statusMessage = null
                                }
                                .padding(vertical = 10.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(label, color = if (selected) BgDarkest else TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(14.dp))

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                        .padding(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            text = if (accountState.isLocalQaMode) {
                                "Local QA Test Mode (live email delivery requires backend + Resend credentials)."
                            } else {
                                "Connected to BI Antivirus Account Backend"
                            },
                            color = TextMuted,
                            fontSize = 11.sp
                        )

                        OutlinedTextField(
                            value = emailInput,
                            onValueChange = { emailInput = it },
                            label = { Text("Email Address") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )

                        if (mode == "REGISTER") {
                            OutlinedTextField(
                                value = displayNameInput,
                                onValueChange = { displayNameInput = it },
                                label = { Text("Display Name (Optional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        if (mode == "LOGIN" || mode == "REGISTER" || mode == "RESET") {
                            OutlinedTextField(
                                value = passwordInput,
                                onValueChange = { passwordInput = it },
                                label = { Text(if (mode == "RESET") "New Password (min 8 chars)" else "Password (min 8 chars)") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        if (mode == "OTP" || mode == "RESET") {
                            OutlinedTextField(
                                value = otpInput,
                                onValueChange = { if (it.length <= 6 && it.all { c -> c.isDigit() }) otpInput = it },
                                label = { Text("6-Digit Email OTP (5 min expiry)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        if (qaOtpHint != null) {
                            Text("QA Test OTP (in-memory only): $qaOtpHint", color = GoldAccent, fontSize = 11.sp)
                        }

                        if (statusMessage != null) {
                            Text(statusMessage!!, color = if (isError) StatusDanger else StatusSafe, fontSize = 12.sp)
                        }

                        Button(
                            enabled = !isBusy,
                            onClick = {
                                scope.launch {
                                    isBusy = true
                                    when (mode) {
                                        "REGISTER" -> {
                                            val res = withContext(Dispatchers.IO) { accountManager.register(emailInput, passwordInput, displayNameInput) }
                                            isError = !res.success
                                            statusMessage = res.message
                                            qaOtpHint = res.qaTestOtp
                                            if (res.success) {
                                                otpPurpose = "verify_email"
                                                cooldownSeconds = 60
                                                mode = "OTP"
                                            }
                                        }
                                        "OTP" -> {
                                            val res = withContext(Dispatchers.IO) { accountManager.verifyOtp(emailInput, otpInput, otpPurpose) }
                                            isError = !res.success
                                            statusMessage = res.message
                                            if (res.success) {
                                                qaOtpHint = null
                                                otpInput = ""
                                                passwordInput = ""
                                                if (otpPurpose == "verify_email" && accountManager.isSignedIn()) {
                                                    onStateChanged()
                                                    onBackClick()
                                                } else {
                                                    mode = "LOGIN"
                                                }
                                            }
                                        }
                                        "LOGIN" -> {
                                            val res = withContext(Dispatchers.IO) { accountManager.login(emailInput, passwordInput) }
                                            isError = !res.success
                                            statusMessage = res.message
                                            if (res.requiresEmailVerification) {
                                                otpPurpose = "verify_email"
                                                mode = "OTP"
                                            } else if (res.success) {
                                                passwordInput = ""
                                                onStateChanged()
                                            }
                                        }
                                        "RESET" -> {
                                            val res = withContext(Dispatchers.IO) { accountManager.resetPasswordWithOtp(emailInput, otpInput, passwordInput) }
                                            isError = !res.success
                                            statusMessage = res.message
                                            if (res.success) {
                                                qaOtpHint = null
                                                passwordInput = ""
                                                otpInput = ""
                                                mode = "LOGIN"
                                            }
                                        }
                                    }
                                    isBusy = false
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                when (mode) {
                                    "REGISTER" -> "Create Free Account & Send OTP"
                                    "OTP" -> "Verify 6-Digit OTP"
                                    "RESET" -> "Verify OTP & Reset Password"
                                    else -> "Sign In"
                                }
                            )
                        }

                        if (mode == "OTP" || mode == "RESET") {
                            OutlinedButton(
                                enabled = cooldownSeconds == 0 && !isBusy,
                                onClick = {
                                    scope.launch {
                                        isBusy = true
                                        val purpose = if (mode == "RESET") "password_reset" else "verify_email"
                                        val disp = withContext(Dispatchers.IO) { accountManager.sendOtp(emailInput, purpose) }
                                        isError = !disp.success
                                        statusMessage = disp.message
                                        qaOtpHint = disp.qaTestOtp
                                        if (disp.cooldownRemainingSeconds > 0) cooldownSeconds = disp.cooldownRemainingSeconds
                                        isBusy = false
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    if (cooldownSeconds > 0) "Resend OTP in ${cooldownSeconds}s" else "Send / Resend 6-Digit OTP",
                                    color = GoldAccent
                                )
                            }
                        }
                    }
                }

                if (onSkipAsGuest != null) {
                    Spacer(modifier = Modifier.height(14.dp))
                    OutlinedButton(
                        enabled = !isBusy,
                        onClick = onSkipAsGuest,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = GoldAccent),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Skip / Continue as Guest", color = GoldAccent, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}
