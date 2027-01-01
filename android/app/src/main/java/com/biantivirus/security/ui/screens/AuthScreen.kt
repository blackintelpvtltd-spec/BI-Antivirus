package com.biantivirus.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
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
    initialMode: String = "OTP_LOGIN",
    promptReason: String? = null,
    onSkipAsGuest: (() -> Unit)? = null,
    isMandatoryGate: Boolean = false
) {
    val resolvedInitial = if (initialMode == "LOGIN" && isMandatoryGate) "OTP_LOGIN" else initialMode
    var mode by rememberSaveable(resolvedInitial) { mutableStateOf(resolvedInitial) } // OTP_LOGIN, LOGIN, REGISTER, OTP, RESET
    var emailInput by rememberSaveable { mutableStateOf(accountState.email ?: "") }
    var displayNameInput by rememberSaveable { mutableStateOf(accountState.displayName) }
    var passwordInput by remember { mutableStateOf("") }
    var confirmPasswordInput by remember { mutableStateOf("") }
    var otpInput by rememberSaveable { mutableStateOf("") }
    var otpSentStage by rememberSaveable { mutableStateOf(false) }
    var statusMessage by rememberSaveable { mutableStateOf<String?>(null) }
    var isError by rememberSaveable { mutableStateOf(false) }
    var qaOtpHint by rememberSaveable { mutableStateOf<String?>(null) }
    var cooldownSeconds by rememberSaveable { mutableIntStateOf(0) }
    var otpExpirySeconds by rememberSaveable { mutableIntStateOf(0) }
    var otpPurpose by rememberSaveable { mutableStateOf("verify_email") }
    var isBusy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(cooldownSeconds) {
        if (cooldownSeconds > 0) {
            delay(1000)
            cooldownSeconds--
        }
    }

    LaunchedEffect(otpExpirySeconds) {
        if (otpExpirySeconds > 0) {
            delay(1000)
            otpExpirySeconds--
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(BgDarkest, Color(0xFF10121A), BgDarkest)
                )
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 600.dp)
                .align(Alignment.TopCenter)
                .padding(horizontal = 20.dp, vertical = 18.dp)
                .verticalScroll(rememberScrollState())
        ) {
            if (!isMandatoryGate) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("BI Account & Session", color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                }
                Spacer(modifier = Modifier.height(10.dp))
            }

            // Branded Black Intel Welcome Header
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(
                        Brush.linearGradient(
                            colors = listOf(BgCard, BgElevated)
                        )
                    )
                    .border(1.dp, GoldAccent.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
            ) {
                ParticleBrandAccent(
                    animationsEnabled = true,
                    modifier = Modifier.matchParentSize()
                )
                Row(
                    modifier = Modifier.padding(18.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_black_intel_emblem),
                        contentDescription = "Black Intel Eagle Emblem",
                        modifier = Modifier
                            .size(54.dp)
                            .clip(RoundedCornerShape(12.dp))
                    )
                    Spacer(modifier = Modifier.width(14.dp))
                    Column {
                        Text("BI ANTIVIRUS", color = GoldAccent, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 0.8.sp)
                        ParticleIntelligenceBanner(text = "THE BLACK INTELLIGENCE", fontSize = 10.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = if (accountState.isSignedIn) "Authenticated Session Active" else "Verify your Gmail / email with a 6-digit OTP to continue",
                            color = if (accountState.isSignedIn) StatusSafe else TextPrimary,
                            fontSize = 12.sp
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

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
                Spacer(modifier = Modifier.height(12.dp))
            }

            if (accountState.isSignedIn) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(BgCard)
                        .border(1.dp, StatusSafe.copy(alpha = 0.6f), RoundedCornerShape(14.dp))
                        .padding(18.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.AccountCircle, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(36.dp))
                            Spacer(modifier = Modifier.width(12.dp))
                            Column {
                                Text(accountState.displayName.ifBlank { "Verified Member" }, color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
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
                                    withContext(Dispatchers.IO) { accountManager.logout() }
                                    otpSentStage = false
                                    otpInput = ""
                                    onStateChanged()
                                    statusMessage = "Signed out safely."
                                    isError = false
                                    isBusy = false
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Sign Out", fontWeight = FontWeight.Bold)
                        }
                    }
                }
            } else {
                // Mode selector: Primary Email OTP + existing Password/Register/Reset compatibility
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf(
                        "OTP_LOGIN" to "Email OTP",
                        "LOGIN" to "Login",
                        "REGISTER" to "Create Account",
                        "RESET" to "Reset"
                    ).forEach { (key, label) ->
                        val selected = mode == key
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (selected) GoldAccent else BgCard)
                                .border(1.dp, if (selected) GoldAccent else BorderSubtle, RoundedCornerShape(10.dp))
                                .clickable {
                                    mode = key
                                    statusMessage = null
                                    isError = false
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
                        .clip(RoundedCornerShape(14.dp))
                        .background(BgCard)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(14.dp))
                        .padding(18.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            text = if (accountState.isLocalQaMode) {
                                "Local QA Test Mode (live email delivery requires backend + Resend)."
                            } else {
                                "Secured by BI Antivirus Backend & Resend Email OTP"
                            },
                            color = TextMuted,
                            fontSize = 11.sp
                        )

                        if (mode != "OTP") {
                            OutlinedTextField(
                                value = emailInput,
                                onValueChange = { emailInput = it },
                                label = { Text("Gmail / Email Address") },
                                leadingIcon = { Icon(Icons.Default.Email, contentDescription = null, tint = GoldAccent) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        if (mode == "OTP_LOGIN") {
                            AnimatedVisibility(visible = otpSentStage) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = otpInput,
                                        onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) otpInput = it },
                                        label = { Text("6-Digit Verification OTP") },
                                        leadingIcon = { Icon(Icons.Default.Lock, contentDescription = null, tint = GoldAccent) },
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Text(
                                        "OTP expires in 5 minutes • Maximum 5 attempts",
                                        color = TextSecondary,
                                        fontSize = 11.sp
                                    )
                                }
                            }

                            if (!otpSentStage) {
                                Button(
                                    enabled = !isBusy,
                                    onClick = {
                                        scope.launch {
                                            isBusy = true
                                            val res = withContext(Dispatchers.IO) {
                                                accountManager.requestEmailOtpLogin(emailInput)
                                            }
                                            isBusy = false
                                            statusMessage = res.message
                                            isError = !res.success
                                            qaOtpHint = res.qaTestOtp
                                            if (res.success) {
                                                otpSentStage = true
                                                cooldownSeconds = 60
                                            }
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                    modifier = Modifier.fillMaxWidth().height(48.dp)
                                ) {
                                    if (isBusy) {
                                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = BgDarkest, strokeWidth = 2.dp)
                                        Spacer(modifier = Modifier.width(8.dp))
                                    }
                                    Text("Send 6-Digit OTP", fontWeight = FontWeight.Bold)
                                }
                            } else {
                                Button(
                                    enabled = !isBusy && otpInput.length == 6,
                                    onClick = {
                                        scope.launch {
                                            isBusy = true
                                            val res = withContext(Dispatchers.IO) {
                                                accountManager.verifyEmailOtpLogin(emailInput, otpInput)
                                            }
                                            isBusy = false
                                            statusMessage = res.message
                                            isError = !res.success
                                            if (res.success) {
                                                qaOtpHint = null
                                                onStateChanged()
                                            }
                                        }
                                    },
                                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                    modifier = Modifier.fillMaxWidth().height(48.dp)
                                ) {
                                    if (isBusy) {
                                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = BgDarkest, strokeWidth = 2.dp)
                                        Spacer(modifier = Modifier.width(8.dp))
                                    }
                                    Text("Verify OTP & Enter App", fontWeight = FontWeight.Bold)
                                }

                                OutlinedButton(
                                    enabled = !isBusy && cooldownSeconds == 0,
                                    onClick = {
                                        scope.launch {
                                            isBusy = true
                                            val res = withContext(Dispatchers.IO) {
                                                accountManager.requestEmailOtpLogin(emailInput)
                                            }
                                            isBusy = false
                                            statusMessage = res.message
                                            isError = !res.success
                                            qaOtpHint = res.qaTestOtp
                                            if (res.success) cooldownSeconds = 60
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = if (cooldownSeconds > 0) "Resend OTP in ${cooldownSeconds}s" else "Resend 6-Digit OTP",
                                        color = GoldAccent
                                    )
                                }
                            }
                        } else if (mode == "OTP") {
                            Text("Verify Your Email", color = GoldAccent, fontSize = 18.sp, fontWeight = FontWeight.ExtraBold)
                            Text(
                                text = "Enter the 6-digit code sent to ${AccountManager.maskEmail(emailInput)}",
                                color = TextPrimary,
                                fontSize = 13.sp
                            )
                            val expMin = otpExpirySeconds / 60
                            val expSec = otpExpirySeconds % 60
                            Text(
                                text = if (otpExpirySeconds > 0) {
                                    String.format(java.util.Locale.US, "Code expires in %02d:%02d • Max 5 attempts", expMin, expSec)
                                } else {
                                    "Code expired — tap Resend OTP to receive a fresh 6-digit code"
                                },
                                color = if (otpExpirySeconds > 0) TextSecondary else StatusThreat,
                                fontSize = 11.sp
                            )
                            OutlinedTextField(
                                value = otpInput,
                                onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) otpInput = it },
                                label = { Text("6-Digit Verification OTP") },
                                leadingIcon = { Icon(Icons.Default.Lock, contentDescription = null, tint = GoldAccent) },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                modifier = Modifier.fillMaxWidth()
                            )
                            Button(
                                enabled = !isBusy && otpInput.length == 6,
                                onClick = {
                                    scope.launch {
                                        isBusy = true
                                        val res = withContext(Dispatchers.IO) {
                                            accountManager.verifyOtp(emailInput, otpInput, purpose = otpPurpose)
                                        }
                                        isBusy = false
                                        statusMessage = res.message
                                        isError = !res.success
                                        if (res.success) {
                                            qaOtpHint = null
                                            otpExpirySeconds = 0
                                            onStateChanged()
                                        }
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                modifier = Modifier.fillMaxWidth().height(48.dp)
                            ) {
                                if (isBusy) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = BgDarkest, strokeWidth = 2.dp)
                                    Spacer(modifier = Modifier.width(8.dp))
                                }
                                Text("Verify & Continue", fontWeight = FontWeight.Bold)
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    enabled = !isBusy && cooldownSeconds == 0,
                                    onClick = {
                                        scope.launch {
                                            isBusy = true
                                            val res = withContext(Dispatchers.IO) {
                                                accountManager.sendOtp(emailInput, purpose = otpPurpose)
                                            }
                                            isBusy = false
                                            statusMessage = res.message
                                            isError = !res.success
                                            qaOtpHint = res.qaTestOtp
                                            if (res.success) {
                                                cooldownSeconds = 60
                                                otpExpirySeconds = 300
                                            }
                                        }
                                    },
                                    modifier = Modifier.weight(1.2f)
                                ) {
                                    Text(
                                        text = if (cooldownSeconds > 0) "Resend (${cooldownSeconds}s)" else "Resend OTP",
                                        color = GoldAccent,
                                        fontSize = 12.sp
                                    )
                                }
                                OutlinedButton(
                                    enabled = !isBusy,
                                    onClick = {
                                        mode = "REGISTER"
                                        otpInput = ""
                                        otpExpirySeconds = 0
                                        statusMessage = null
                                        isError = false
                                    },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Change Email", color = TextSecondary, fontSize = 12.sp)
                                }
                            }
                        } else {
                            if (mode == "REGISTER") {
                                OutlinedTextField(
                                    value = displayNameInput,
                                    onValueChange = { displayNameInput = it },
                                    label = { Text("Full Name") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }

                            OutlinedTextField(
                                value = passwordInput,
                                onValueChange = { passwordInput = it },
                                label = { Text(if (mode == "RESET") "New Password (min 8 chars)" else "Password (min 8 chars)") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )

                            if (mode == "REGISTER") {
                                OutlinedTextField(
                                    value = confirmPasswordInput,
                                    onValueChange = { confirmPasswordInput = it },
                                    label = { Text("Confirm Password") },
                                    visualTransformation = PasswordVisualTransformation(),
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }

                            if (mode == "LOGIN") {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.End
                                ) {
                                    TextButton(
                                        onClick = {
                                            mode = "RESET"
                                            statusMessage = null
                                            isError = false
                                        },
                                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp)
                                    ) {
                                        Text("Forgot Password?", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }

                            if (mode == "RESET") {
                                OutlinedTextField(
                                    value = otpInput,
                                    onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) otpInput = it },
                                    label = { Text("6-Digit Email OTP") },
                                    singleLine = true,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }

                            Button(
                                enabled = !isBusy,
                                onClick = {
                                    scope.launch {
                                        if (mode == "REGISTER") {
                                            val validationErr = AccountManager.validateRegistrationInputs(
                                                displayNameInput, emailInput, passwordInput, confirmPasswordInput
                                            )
                                            if (validationErr != null) {
                                                statusMessage = validationErr
                                                isError = true
                                                return@launch
                                            }
                                        }
                                        isBusy = true
                                        when (mode) {
                                            "REGISTER" -> {
                                                val res = withContext(Dispatchers.IO) {
                                                    accountManager.register(emailInput, passwordInput, displayNameInput)
                                                }
                                                statusMessage = res.message
                                                isError = !res.success
                                                qaOtpHint = res.qaTestOtp
                                                if (res.success) {
                                                    otpPurpose = "verify_email"
                                                    otpInput = ""
                                                    mode = "OTP"
                                                    cooldownSeconds = 60
                                                    otpExpirySeconds = 300
                                                }
                                            }
                                            "LOGIN" -> {
                                                val res = withContext(Dispatchers.IO) {
                                                    accountManager.login(emailInput, passwordInput)
                                                }
                                                statusMessage = res.message
                                                isError = !res.success
                                                if (res.requiresEmailVerification) {
                                                    otpPurpose = "verify_email"
                                                    otpInput = ""
                                                    mode = "OTP"
                                                    otpExpirySeconds = 300
                                                } else if (res.success) {
                                                    onStateChanged()
                                                }
                                            }
                                            "RESET" -> {
                                                if (otpInput.length == 6 && passwordInput.length >= 8) {
                                                    val res = withContext(Dispatchers.IO) {
                                                        accountManager.resetPasswordWithOtp(emailInput, otpInput, passwordInput)
                                                    }
                                                    statusMessage = res.message
                                                    isError = !res.success
                                                    if (res.success) mode = "LOGIN"
                                                } else {
                                                    val res = withContext(Dispatchers.IO) {
                                                        accountManager.sendOtp(emailInput, purpose = "password_reset")
                                                    }
                                                    statusMessage = res.message
                                                    isError = !res.success
                                                    qaOtpHint = res.qaTestOtp
                                                    if (res.success) {
                                                        cooldownSeconds = 60
                                                        otpExpirySeconds = 300
                                                    }
                                                }
                                            }
                                        }
                                        isBusy = false
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                modifier = Modifier.fillMaxWidth().height(48.dp)
                            ) {
                                if (isBusy) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = BgDarkest, strokeWidth = 2.dp)
                                    Spacer(modifier = Modifier.width(8.dp))
                                }
                                Text(
                                    when (mode) {
                                        "REGISTER" -> "Create Account"
                                        "RESET" -> if (otpInput.length == 6) "Confirm Password Reset" else "Send Reset OTP"
                                        else -> "Sign In with Password"
                                    },
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }

                        if (!qaOtpHint.isNullOrBlank() && accountState.isLocalQaMode) {
                            Text("Local QA Test OTP: $qaOtpHint", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }

                        if (!statusMessage.isNullOrBlank()) {
                            Text(
                                text = statusMessage ?: "",
                                color = if (isError) StatusThreat else StatusSafe,
                                fontSize = 12.sp
                            )
                        }
                    }
                }

                if (onSkipAsGuest != null) {
                    Spacer(modifier = Modifier.height(14.dp))
                    OutlinedButton(
                        onClick = onSkipAsGuest,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth().height(46.dp)
                    ) {
                        Text("Continue as Guest", color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Explore dashboard & plans in Read-Only mode. Login required for scans.",
                        color = TextSecondary,
                        fontSize = 11.sp,
                        modifier = Modifier.align(Alignment.CenterHorizontally)
                    )
                }
            }
        }
    }
}
