package com.biantivirus.security.ui.screens

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.biantivirus.security.core.PaymentStatusResult
import kotlinx.coroutines.delay
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.core.LicenseStatusSummary
import com.biantivirus.security.core.PaymentHistoryItem
import com.biantivirus.security.core.SubscriptionPlanInfo
import com.biantivirus.security.core.SubscriptionStateResult
import com.biantivirus.security.ui.components.APPROVED_PREMIUM_PLANS
import com.biantivirus.security.ui.theme.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LicenseScreen(
    status: LicenseStatusSummary,
    onActivateKey: (String) -> Pair<Boolean, String>,
    onDeactivate: () -> Unit,
    onBackClick: () -> Unit,
    accountManager: AccountManager? = null,
    isGuest: Boolean = false,
    onRequireAuthClick: () -> Unit = {},
    onSupportClick: () -> Unit = {},
    onEntitlementsUpdated: () -> Unit = {}
) {
    val scrollState = rememberScrollState()
    var keyInput by rememberSaveable { mutableStateOf("") }
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val acctMgr = remember(context, accountManager) { accountManager ?: AccountManager(context) }

    var subState by remember { mutableStateOf(SubscriptionStateResult(false)) }
    var plans by remember { mutableStateOf<List<SubscriptionPlanInfo>>(emptyList()) }
    var history by remember { mutableStateOf<List<PaymentHistoryItem>>(emptyList()) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var paymentBannerIsError by remember { mutableStateOf(false) }
    var activePaymentPlanId by remember { mutableStateOf<String?>(null) }
    var isVerifyingPayment by remember { mutableStateOf(false) }
    var pendingRef by rememberSaveable { mutableStateOf(acctMgr.getPendingPaymentRef()) }
    var retryPlanId by rememberSaveable { mutableStateOf(acctMgr.getPendingPaymentPlan()) }
    var paidSuccessResult by remember { mutableStateOf<PaymentStatusResult?>(null) }

    suspend fun verifyAndRefreshEntitlements(refId: String, poll: Boolean) {
        if (isGuest || isVerifyingPayment) return
        isVerifyingPayment = true
        paymentBannerIsError = false
        statusMessage = "Payment Verification in Progress..."
        try {
            val maxAttempts = if (poll) 6 else 1
            var lastRes: PaymentStatusResult? = null
            for (attempt in 1..maxAttempts) {
                val res = withContext(Dispatchers.IO) {
                    acctMgr.reconcilePayment(referenceId = refId)
                }
                lastRes = res
                if (res.success && res.paymentStatus == "PAID" && res.tier == "PREMIUM") {
                    subState = withContext(Dispatchers.IO) { acctMgr.fetchSubscriptionState() }
                    val h = withContext(Dispatchers.IO) { acctMgr.fetchPaymentHistory() }
                    if (h.success) history = h.items
                    pendingRef = ""
                    retryPlanId = ""
                    paidSuccessResult = res
                    paymentBannerIsError = false
                    val amtText = if (res.amountPaise > 0) " (₹${res.amountPaise / 100})" else ""
                    val gmailText = if (res.email.isNotBlank()) " for ${res.email}" else ""
                    statusMessage = "Payment Verified! ${res.planName}$amtText is now ACTIVE$gmailText."
                    onEntitlementsUpdated()
                    return
                }
                if (res.success && res.paymentStatus in listOf("FAILED", "CANCELLED", "EXPIRED", "REFUNDED")) {
                    pendingRef = ""
                    if (res.planId.isNotBlank() && res.planId != "free_standard") {
                        retryPlanId = res.planId
                    }
                    paymentBannerIsError = true
                    statusMessage = if (res.paymentStatus == "EXPIRED") {
                        "Payment link expired (15-min limit). Tap Pay Again to generate a fresh Razorpay link."
                    } else {
                        "Payment ${res.paymentStatus.lowercase()}. Premium was not activated."
                    }
                    val h = withContext(Dispatchers.IO) { acctMgr.fetchPaymentHistory() }
                    if (h.success) history = h.items
                    return
                }
                if (attempt < maxAttempts) delay(2500L)
            }
            subState = withContext(Dispatchers.IO) { acctMgr.fetchSubscriptionState() }
            val h = withContext(Dispatchers.IO) { acctMgr.fetchPaymentHistory() }
            if (h.success) history = h.items
            paymentBannerIsError = false
            statusMessage = lastRes?.message?.takeIf { it.isNotBlank() }
                ?: "Payment Verification in Progress — still PENDING. Tap Retry Verification once Razorpay confirms."
        } finally {
            isVerifyingPayment = false
        }
    }

    fun launchPlanPayment(planId: String, forceNew: Boolean = false) {
        if (isGuest) {
            onRequireAuthClick()
            return
        }
        if (activePaymentPlanId != null) return
        scope.launch {
            activePaymentPlanId = planId
            paymentBannerIsError = false
            retryPlanId = ""
            statusMessage = "Generating fresh 15-minute Razorpay payment link..."
            try {
                val intentRes = withContext(Dispatchers.IO) {
                    acctMgr.createPaymentLinkIntent(planId, forceNew = forceNew)
                }
                if (intentRes.success && intentRes.paymentLinkUrl.isNotBlank()) {
                    pendingRef = intentRes.referenceId
                    val browserIntent = Intent(Intent.ACTION_VIEW, Uri.parse(intentRes.paymentLinkUrl)).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    try {
                        context.startActivity(browserIntent)
                        paymentBannerIsError = false
                        statusMessage = "Payment link opened (${intentRes.referenceId}). Return to app after paying for automatic verification."
                    } catch (_: Exception) {
                        paymentBannerIsError = true
                        statusMessage = "No browser app found to open Razorpay link: ${intentRes.paymentLinkUrl}"
                    }
                    val h = withContext(Dispatchers.IO) { acctMgr.fetchPaymentHistory() }
                    if (h.success) history = h.items
                } else {
                    paymentBannerIsError = true
                    statusMessage = intentRes.message.ifBlank { "Unable to open payment link. Please try again." }
                }
            } finally {
                activePaymentPlanId = null
            }
        }
    }

    DisposableEffect(lifecycleOwner, pendingRef, isGuest) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && !isGuest && pendingRef.isNotBlank()) {
                scope.launch { verifyAndRefreshEntitlements(pendingRef, poll = true) }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            val (_, p) = acctMgr.fetchSubscriptionPlans()
            val s = acctMgr.fetchSubscriptionState()
            val h = acctMgr.fetchPaymentHistory()
            plans = p
            subState = s
            history = h.items
        }
        if (!isGuest && pendingRef.isNotBlank()) {
            verifyAndRefreshEntitlements(pendingRef, poll = true)
        }
    }

    val isPremium = !isGuest && (status.isPremium || (subState.tier == "PREMIUM" && subState.status in listOf("ACTIVE", "CANCELLED", "PAST_DUE")))
    val badgeColor = if (isPremium) StatusSafe else GoldAccent

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BgDarkest)
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 720.dp)
                .align(Alignment.TopCenter)
                .padding(16.dp)
                .verticalScroll(scrollState)
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = onBackClick) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = GoldAccent)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Column {
                    Text("SUBSCRIPTION & PLANS", color = GoldAccent, fontSize = 18.sp, style = MaterialTheme.typography.titleMedium)
                    Text("Black Intel Cyber Defense Entitlements", color = TextSecondary, fontSize = 12.sp)
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Current Status Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(BgCard)
                    .border(1.dp, if (isPremium) StatusSafe.copy(alpha = 0.5f) else GoldAccent.copy(alpha = 0.4f), RoundedCornerShape(14.dp))
                    .padding(18.dp)
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = if (isPremium) "PREMIUM EDITION" else "FREE EDITION",
                                color = badgeColor,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                            Text(
                                text = if (isPremium) "All Security & Optimization Tools Unlocked" else "Unlimited Core Antivirus Protection",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                        }
                        Icon(
                            imageVector = if (isPremium) Icons.Default.CheckCircle else Icons.Default.Star,
                            contentDescription = null,
                            tint = badgeColor,
                            modifier = Modifier.size(32.dp)
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    HorizontalDivider(color = BorderSubtle)
                    Spacer(modifier = Modifier.height(10.dp))

                    if (isPremium) {
                        Text("License Key: ${status.licenseKey ?: "Active"}", color = TextPrimary, fontSize = 13.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text("Entitlement: Unlimited Core + Premium Security Suite", color = StatusSafe, fontSize = 12.sp)
                    } else {
                        Text(
                            text = "Core Protection: App Integrity Scan, File/APK Scan, Folder Scan, Quarantine Vault, Privacy Audit & Wi-Fi Security are Unlimited on Free.",
                            color = StatusSafe,
                            fontSize = 12.sp
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Horizontally Scrollable Premium Plans Section
            Text("PREMIUM SUBSCRIPTION PLANS", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            Spacer(modifier = Modifier.height(4.dp))
            Text("Swipe horizontally to compare durations. Auto-renewal is disabled.", color = TextSecondary, fontSize = 11.sp)
            statusMessage?.let { msg ->
                Spacer(modifier = Modifier.height(8.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (paymentBannerIsError) StatusDanger.copy(alpha = 0.14f) else BgElevated)
                        .border(1.dp, if (paymentBannerIsError) StatusDanger else GoldAccent.copy(alpha = 0.55f), RoundedCornerShape(10.dp))
                        .padding(10.dp)
                ) {
                    Text(msg, color = if (paymentBannerIsError) StatusDanger else GoldAccent, fontSize = 11.sp)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))

            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                items(APPROVED_PREMIUM_PLANS) { plan ->
                    Box(
                        modifier = Modifier
                            .width(236.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(BgCard)
                            .border(1.dp, GoldAccent.copy(alpha = 0.55f), RoundedCornerShape(14.dp))
                            .padding(16.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(plan.title, color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            Text("Duration: ${plan.duration}", color = TextSecondary, fontSize = 12.sp)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(
                                    text = plan.originalPrice,
                                    color = TextMuted,
                                    fontSize = 14.sp,
                                    textDecoration = TextDecoration.LineThrough
                                )
                                Text(
                                    text = plan.discountedPrice,
                                    color = GoldAccent,
                                    fontSize = 24.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                            Text("• Web & Link Shield + QR Scanner", color = TextPrimary, fontSize = 11.sp)
                            Text("• OEM Shield + Rocket Boost", color = TextPrimary, fontSize = 11.sp)
                            Text("• Performance Center", color = TextPrimary, fontSize = 11.sp)
                            Spacer(modifier = Modifier.height(4.dp))
                            val isOpeningThis = activePaymentPlanId == plan.id
                            Button(
                                enabled = activePaymentPlanId == null,
                                onClick = { launchPlanPayment(plan.id) },
                                colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = when {
                                        isGuest -> "Sign In to Pay"
                                        isOpeningThis -> "Opening..."
                                        else -> "Pay Now • ${plan.discountedPrice}"
                                    },
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            // 7-Day Paid Trial Card (₹1)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(BgElevated)
                    .border(1.dp, GoldAccent.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                    .padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("7-DAY PAID TRIAL • ₹1", color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.ExtraBold)
                        Text("Duration: 7 days • One-time paid trial (anti-abuse protected)", color = TextPrimary, fontSize = 12.sp)
                        Text("Opens official Razorpay Payment Link. Premium activates only after webhook verification.", color = TextSecondary, fontSize = 11.sp)
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Button(
                        enabled = activePaymentPlanId == null,
                        onClick = { launchPlanPayment("trial_7d") },
                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text(
                            text = when {
                                isGuest -> "Sign In"
                                activePaymentPlanId == "trial_7d" -> "Opening..."
                                else -> "Pay ₹1"
                            },
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Feature-Based Edition Comparison
            Text("FEATURE-BASED ACCESS MATRIX", color = TextSecondary, fontSize = 12.sp, style = MaterialTheme.typography.labelMedium)
            Spacer(modifier = Modifier.height(10.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    ComparisonRow("Feature", "Free", "Premium", isHeader = true)
                    HorizontalDivider(color = BorderSubtle, modifier = Modifier.padding(vertical = 6.dp))
                    ComparisonRow("Core App, File & Folder Scans", "Unlimited", "Unlimited")
                    ComparisonRow("Quarantine & Posture Audit", "Unlimited", "Unlimited")
                    ComparisonRow("Privacy & Wi-Fi Audits", "Included", "Included")
                    ComparisonRow("Web Shield & QR Scanner", "Premium", "Unlocked")
                    ComparisonRow("OEM Shield & Rocket Boost", "Premium", "Unlocked")
                    ComparisonRow("Performance Center", "Premium", "Unlocked")
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // License Key Activation Card
            Text("LICENSE KEY ACTIVATION", color = TextSecondary, fontSize = 12.sp, style = MaterialTheme.typography.labelMedium)
            Spacer(modifier = Modifier.height(10.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    Text("Enter License Key", color = GoldAccent, fontSize = 14.sp, style = MaterialTheme.typography.titleSmall)
                    Text("Format: BI-PREM-XXXX-XXXX-XXXX-XXXX", color = TextSecondary, fontSize = 11.sp)
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = keyInput,
                        onValueChange = { keyInput = it.uppercase() },
                        placeholder = { Text("BI-PREM-7170-...", color = TextSecondary) },
                        modifier = Modifier.fillMaxWidth(),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = GoldAccent,
                            unfocusedBorderColor = BorderSubtle,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        ),
                        singleLine = true
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = {
                                if (isGuest) {
                                    onRequireAuthClick()
                                } else {
                                    val (ok, msg) = onActivateKey(keyInput)
                                    Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                    if (ok) keyInput = ""
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (isGuest) "Sign In to Activate" else "Activate Key", fontSize = 13.sp)
                        }
                        if (isPremium) {
                            OutlinedButton(
                                onClick = {
                                    onDeactivate()
                                    Toast.makeText(context, "Reverted to Free Edition.", Toast.LENGTH_SHORT).show()
                                },
                                shape = RoundedCornerShape(8.dp),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = StatusThreat),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Deactivate", fontSize = 13.sp)
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Account Subscription & Payment History Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(BgCard)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(12.dp))
                    .padding(16.dp)
            ) {
                Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Account Plan: ${subState.planId} (${subState.status})", color = GoldAccent, fontSize = 14.sp, style = MaterialTheme.typography.titleSmall)
                            if (subState.activatedAt > 0.0) {
                                val actFmt = SimpleDateFormat("dd MMM yyyy", Locale.US).format(Date((subState.activatedAt * 1000.0).toLong()))
                                Text("Activated: $actFmt", color = TextSecondary, fontSize = 11.sp)
                            }
                            if (subState.expiresAt > 0.0) {
                                val fmt = SimpleDateFormat("dd MMM yyyy", Locale.US).format(Date((subState.expiresAt * 1000.0).toLong()))
                                Text(
                                    text = if (subState.cancelAtPeriodEnd) "Cancels at period end ($fmt)" else "Expires: $fmt",
                                    color = TextSecondary,
                                    fontSize = 11.sp
                                )
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        subState = withContext(Dispatchers.IO) { acctMgr.fetchSubscriptionState() }
                                        val h = withContext(Dispatchers.IO) { acctMgr.fetchPaymentHistory() }
                                        history = h.items
                                        statusMessage = subState.message
                                    }
                                },
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Text("Refresh", color = GoldAccent, fontSize = 11.sp)
                            }
                            if (subState.status == "ACTIVE" && !subState.cancelAtPeriodEnd) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            val res = withContext(Dispatchers.IO) { acctMgr.cancelSubscription() }
                                            statusMessage = res.message
                                            if (res.success) {
                                                subState = withContext(Dispatchers.IO) { acctMgr.fetchSubscriptionState() }
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(8.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = StatusThreat)
                                ) {
                                    Text("Cancel", fontSize = 11.sp)
                                }
                            }
                        }
                    }

                    val pendingCount = history.count { it.status == "PENDING" }
                    if (pendingCount > 0 || pendingRef.isNotBlank()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (isVerifyingPayment) "Verifying payment..." else "Pending verification — tap Retry Verification after paying.",
                                color = StatusWarning,
                                fontSize = 11.sp,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            OutlinedButton(
                                enabled = !isVerifyingPayment,
                                onClick = { scope.launch { verifyAndRefreshEntitlements(pendingRef, poll = false) } },
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Text(if (isVerifyingPayment) "Checking..." else "Retry Verification", color = GoldAccent, fontSize = 11.sp)
                            }
                        }
                    }

                    statusMessage?.let { msg ->
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = msg,
                            color = if (paymentBannerIsError) StatusThreat else GoldAccent,
                            fontSize = 11.sp
                        )
                        if (paymentBannerIsError && retryPlanId.isNotBlank() && !isGuest) {
                            Spacer(modifier = Modifier.height(6.dp))
                            OutlinedButton(
                                onClick = { launchPlanPayment(retryPlanId, forceNew = true) },
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Text("Pay Again (Fresh Link)", color = GoldAccent, fontSize = 11.sp)
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = onSupportClick,
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Payment Issue or Pending? Open Help & Support", color = GoldAccent, fontSize = 12.sp)
                    }

                    if (history.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = BorderSubtle)
                        Spacer(modifier = Modifier.height(8.dp))
                        Text("Payment History & References", color = TextSecondary, fontSize = 11.sp)
                        val txFmt = SimpleDateFormat("dd MMM yyyy, HH:mm", Locale.US)
                        history.take(8).forEach { item ->
                            Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text("${item.planId} (${item.method.uppercase()})", color = TextPrimary, fontSize = 11.sp)
                                    Text("${item.currency} ${item.amountPaise / 100.0} • ${item.status}", color = GoldAccent, fontSize = 11.sp)
                                }
                                val refText = item.paymentId.ifBlank { item.receiptId.ifBlank { item.orderId } }
                                val dtText = if (item.createdAt > 0.0) txFmt.format(Date((item.createdAt * 1000.0).toLong())) else ""
                                Text("Ref: $refText • $dtText", color = TextMuted, fontSize = 10.sp)
                            }
                        }
                    }
                }
            }
        }
    }

    paidSuccessResult?.let { res ->
        val fmt = remember { SimpleDateFormat("dd MMM yyyy", Locale.US) }
        val actStr = if (res.activatedAt > 0.0) fmt.format(Date((res.activatedAt * 1000.0).toLong())) else "Today"
        val expStr = if (res.expiresAt > 0.0) fmt.format(Date((res.expiresAt * 1000.0).toLong())) else "—"
        AlertDialog(
            onDismissRequest = { paidSuccessResult = null },
            containerColor = BgCard,
            title = { Text("Payment Successful!", color = StatusSafe, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Plan: ${res.planName}", color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text("Amount Paid: ${res.currency} ${res.amountPaise / 100.0}", color = GoldAccent, fontSize = 13.sp)
                    if (res.durationDays > 0) {
                        Text("Duration: ${res.durationDays} days", color = TextSecondary, fontSize = 12.sp)
                    }
                    Text("Activated: $actStr", color = TextSecondary, fontSize = 12.sp)
                    Text("Expires: $expStr", color = TextSecondary, fontSize = 12.sp)
                    Text("Status: PREMIUM ACTIVE", color = StatusSafe, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            },
            confirmButton = {
                Button(
                    onClick = { paidSuccessResult = null },
                    colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest)
                ) {
                    Text("Continue", fontWeight = FontWeight.Bold)
                }
            }
        )
    }
}

@Composable
fun ComparisonRow(
    feature: String,
    free: String,
    premium: String,
    isHeader: Boolean = false
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = feature,
            color = if (isHeader) GoldAccent else TextPrimary,
            fontSize = 12.sp,
            style = if (isHeader) MaterialTheme.typography.titleSmall else MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1.4f)
        )
        Text(
            text = free,
            color = if (isHeader) TextSecondary else (if (free == "Premium") GoldAccent else StatusSafe),
            fontSize = 11.sp,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = premium,
            color = if (isHeader) GoldAccent else StatusSafe,
            fontSize = 11.sp,
            modifier = Modifier.weight(1f)
        )
    }
}
