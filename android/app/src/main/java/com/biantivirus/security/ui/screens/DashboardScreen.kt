package com.biantivirus.security.ui.screens

import android.os.Build
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.core.AccountUiState
import com.biantivirus.security.core.AppScanProgress
import com.biantivirus.security.core.LicenseStatusSummary
import com.biantivirus.security.core.SecurityScoreReport
import com.biantivirus.security.model.DevicePosture
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.ui.theme.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    scoreReport: SecurityScoreReport?,
    licenseSummary: LicenseStatusSummary?,
    onScanAllAppsClick: () -> Unit,
    onScanDocumentClick: () -> Unit,
    onScanDirectoryClick: () -> Unit,
    onAuditPostureClick: () -> Unit,
    onPrivacyClick: () -> Unit,
    onOEMShieldClick: () -> Unit,
    onQuarantineClick: () -> Unit,
    onHistoryClick: () -> Unit,
    onLicenseClick: () -> Unit,
    onSettingsClick: () -> Unit,
    onWebShieldClick: () -> Unit = {},
    onRocketBoostClick: () -> Unit = {},
    onPerformanceCenterClick: () -> Unit = {},
    onQrScannerClick: () -> Unit = {},
    onWifiSecurityClick: () -> Unit = {},
    accountState: AccountUiState? = null,
    lastScanSummary: String = "No scan completed yet",
    intelStatusLabel: String = "Offline + Signed Sync",
    animationsEnabled: Boolean = true,
    onAccountClick: () -> Unit = {},
    isAppScanning: Boolean = false,
    appScanProgress: AppScanProgress? = null,
    isSmartScanning: Boolean = false,
    smartProgressPercent: Int = 0,
    recentScans: List<ScanResult> = emptyList(),
    devicePosture: DevicePosture? = null,
    realTimeShieldEnabled: Boolean = true,
    onSupportClick: () -> Unit = {}
) {
    val scrollState = rememberScrollState()
    var showBreakdownDialog by remember { mutableStateOf(false) }
    var shieldBurstTrigger by remember { mutableIntStateOf(0) }

    val vfxTier = rememberVfxTier(animationsEnabled)
    val motionEnabled = vfxTier != VfxTier.MINIMAL

    val isGuest = accountState?.isGuest == true || accountState?.isSignedIn != true
    val isPremium = !isGuest && ((licenseSummary?.isPremium == true) || (accountState?.edition == com.biantivirus.security.core.Edition.PREMIUM))
    val hasRealScore = scoreReport != null
    val score = scoreReport?.overallScore ?: 0
    val statusText = scoreReport?.statusText ?: "READY"
    val scoreColor = when {
        !hasRealScore -> GoldAccent
        score >= 85 -> StatusSafe
        score >= 60 -> GoldAccent
        else -> StatusDanger
    }

    LaunchedEffect(hasRealScore, score) {
        if (hasRealScore && score >= 85 && motionEnabled) {
            shieldBurstTrigger += 1
        }
    }

    val sweepFraction by animateFloatAsState(
        targetValue = if (hasRealScore) (score.coerceIn(0, 100) / 100f) else 0.18f,
        animationSpec = tween(durationMillis = if (motionEnabled) 650 else 0),
        label = "scoreSweep"
    )

    val plainStatusTitle = when {
        isAppScanning || isSmartScanning -> "SCANNING YOUR DEVICE"
        statusText == "SECURE" -> "YOUR DEVICE IS PROTECTED"
        statusText == "ATTENTION" -> "ITEMS NEED ATTENTION"
        statusText == "READY" -> "PROTECTION READY"
        else -> "THREAT REVIEW NEEDED"
    }

    val plainStatusSubtitle = when {
        isAppScanning && appScanProgress != null ->
            "Checking ${appScanProgress.scannedCount} of ${appScanProgress.totalCount} apps..."
        isSmartScanning ->
            "Smart security check in progress ($smartProgressPercent%)..."
        !hasRealScore ->
            "No scan run yet. Tap Quick Smart Scan below to check your apps."
        score >= 85 ->
            "Last scan: $lastScanSummary. Everything looks healthy."
        else ->
            "Last scan: $lastScanSummary. Review recommendations below."
    }

    SunsetScrollBackdrop(
        scrollState = scrollState,
        modifier = Modifier.fillMaxSize()
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 780.dp)
                .align(Alignment.TopCenter)
                .padding(horizontal = 16.dp, vertical = 14.dp)
                .verticalScroll(scrollState)
        ) {
            // Branded Top Header with Eagle Seal & Particle Text
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(BgCard)
                            .border(1.5.dp, GoldAccent.copy(alpha = 0.7f), CircleShape)
                            .padding(2.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.ic_black_intel_seal),
                            contentDescription = "BI Antivirus Eagle Seal",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize().clip(CircleShape)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = "BI ANTIVIRUS",
                            color = GoldAccent,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 1.sp
                        )
                        ParticleIntelligenceBanner(
                            text = "THE BLACK INTELLIGENCE",
                            animationsEnabled = motionEnabled,
                            fontSize = 10.sp
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(
                                when {
                                    isGuest -> BgCard
                                    isPremium -> StatusSafe.copy(alpha = 0.16f)
                                    else -> GoldAccent.copy(alpha = 0.14f)
                                }
                            )
                            .border(
                                1.dp,
                                when {
                                    isGuest -> TextSecondary
                                    isPremium -> StatusSafe
                                    else -> GoldAccent
                                },
                                RoundedCornerShape(999.dp)
                            )
                            .clickable { if (isGuest) onAccountClick() else onLicenseClick() }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = when {
                                isGuest -> "GUEST • PREVIEW"
                                isPremium -> "PREMIUM"
                                else -> "FREE PLAN"
                            },
                            color = when {
                                isGuest -> GoldAccent
                                isPremium -> StatusSafe
                                else -> GoldAccent
                            },
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(modifier = Modifier.width(4.dp))
                    IconButton(onClick = onSettingsClick) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings", tint = GoldAccent)
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Hero Cybersecurity Control Center (Smoke & Ember + Electric Shield + Pond Ripple + Flashlight + Particle Burst)
            PondFlashlightSurface(
                animationsEnabled = motionEnabled,
                modifier = Modifier.fillMaxWidth()
            ) {
                SmokeEmberAtmosphere(
                    vfxTier = vfxTier,
                    modifier = Modifier.matchParentSize()
                )
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        // Interactive Shield + Score Ring with Electric Lightning & Gold Particle Burst
                        Box(
                            modifier = Modifier
                                .size(92.dp)
                                .semantics {
                                    contentDescription = if (hasRealScore) {
                                        "Security score $score out of 100"
                                    } else {
                                        "Protection ready. Tap to scan or view shield"
                                    }
                                }
                                .clickable {
                                    if (motionEnabled) shieldBurstTrigger += 1
                                    if (hasRealScore) showBreakdownDialog = true else onScanAllAppsClick()
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            ElectricShieldArc(
                                vfxTier = vfxTier,
                                accentColor = scoreColor,
                                modifier = Modifier.fillMaxSize()
                            )
                            GoldParticleBurst(
                                triggerKey = shieldBurstTrigger,
                                animationsEnabled = motionEnabled,
                                modifier = Modifier.fillMaxSize()
                            )
                            Canvas(modifier = Modifier.size(74.dp)) {
                                drawArc(
                                    color = BorderSubtle,
                                    startAngle = -90f,
                                    sweepAngle = 360f,
                                    useCenter = false,
                                    style = Stroke(width = 6.dp.toPx(), cap = StrokeCap.Round)
                                )
                                drawArc(
                                    color = scoreColor,
                                    startAngle = -90f,
                                    sweepAngle = 360f * sweepFraction,
                                    useCenter = false,
                                    style = Stroke(width = 6.dp.toPx(), cap = StrokeCap.Round)
                                )
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                if (hasRealScore) {
                                    Text(
                                        text = "$score",
                                        color = scoreColor,
                                        fontSize = 22.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                    Text(
                                        text = "SCORE",
                                        color = TextSecondary,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Default.Shield,
                                        contentDescription = null,
                                        tint = GoldAccent,
                                        modifier = Modifier.size(26.dp)
                                    )
                                    Text(
                                        text = "READY",
                                        color = GoldAccent,
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        }

                        Spacer(modifier = Modifier.width(16.dp))

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = plainStatusTitle,
                                color = scoreColor,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 0.4.sp
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = plainStatusSubtitle,
                                color = TextSecondary,
                                fontSize = 12.sp,
                                lineHeight = 17.sp
                            )
                            if (hasRealScore) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = "View Score Breakdown →",
                                    color = GoldAccent,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { showBreakdownDialog = true }
                                )
                            }
                        }
                    }

                    // Live Scan Progress Visualization (when active)
                    AnimatedVisibility(visible = isAppScanning || isSmartScanning) {
                        val pct = when {
                            isAppScanning && appScanProgress != null && appScanProgress.totalCount > 0 ->
                                (appScanProgress.scannedCount.toFloat() / appScanProgress.totalCount.toFloat()).coerceIn(0f, 1f)
                            isSmartScanning -> (smartProgressPercent / 100f).coerceIn(0f, 1f)
                            else -> 0.1f
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            LinearProgressIndicator(
                                progress = { pct },
                                color = GoldAccent,
                                trackColor = BorderSubtle,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(7.dp)
                                    .clip(RoundedCornerShape(999.dp))
                            )
                            if (isAppScanning && appScanProgress != null) {
                                Text(
                                    text = "Scanning: ${appScanProgress.currentAppName}",
                                    color = TextSecondary,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    // Primary Scan CTAs (Prominent & Touch-Friendly)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = onScanAllAppsClick,
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1.25f).height(48.dp)
                        ) {
                            Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (isAppScanning) "View Live Scan" else "Quick Smart Scan",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        OutlinedButton(
                            onClick = onScanDocumentClick,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f).height(48.dp)
                        ) {
                            Icon(Icons.Default.InsertDriveFile, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(17.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Scan File", color = GoldAccent, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    HorizontalDivider(color = BorderSubtle)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        TelemetryMiniCol("Threat Intel", intelStatusLabel, TextPrimary)
                        TelemetryMiniCol(
                            "Install Shield",
                            if (realTimeShieldEnabled) "ACTIVE" else "PAUSED",
                            if (realTimeShieldEnabled) StatusSafe else StatusWarning
                        )
                        TelemetryMiniCol("Storage Mode", "Safe Standard", GoldAccent)
                    }

                    HorizontalDivider(color = BorderSubtle)

                    // Account & Subscription Strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onAccountClick() },
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when {
                                    accountState?.isSignedIn == true -> accountState.email ?: "Signed In"
                                    else -> "Guest Mode — Read-Only Preview"
                                },
                                color = TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (accountState?.isSignedIn == true) {
                                    "${accountState.activePlanName} • Core Antivirus Unlimited"
                                } else {
                                    "Tap here to Sign In or Create Free Account to run scans"
                                },
                                color = TextSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Icon(Icons.Default.AccountCircle, contentDescription = "Account", tint = GoldAccent, modifier = Modifier.size(26.dp))
                    }
                }
            }

            // Friendly Guidance or Actionable Recommendation
            Spacer(modifier = Modifier.height(12.dp))
            InkRevealBlock(animationsEnabled = motionEnabled) {
                val guidanceText = scoreReport?.actionableRecommendations?.firstOrNull()
                    ?: if (isGuest) {
                        "Previewing as Guest: you can explore every screen freely. Sign in with your email when you are ready to run scans."
                    } else {
                        "New here? Tap Quick Smart Scan above to inspect installed apps, or Scan File to check any APK or document."
                    }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlass(shape = RoundedCornerShape(12.dp), accentBorder = GoldAccent.copy(alpha = 0.35f))
                        .padding(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Info, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = guidanceText,
                            color = TextPrimary,
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(18.dp))

            // Device Protection Info & Recent Activity (Paper Burn Reveal)
            PaperBurnReveal(animationsEnabled = motionEnabled) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SectionHeader("DEVICE & RECENT ACTIVITY", "Live Status", animationsEnabled = motionEnabled)

                    // Device Protection Info Card
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = BorderSubtle)
                            .clickable { onAuditPostureClick() }
                            .padding(14.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Device Protection Info",
                                    color = TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Spacer(modifier = Modifier.height(3.dp))
                                val postureLine = if (devicePosture != null) {
                                    "Android ${devicePosture.osVersion} • Posture ${devicePosture.overallScore}/100 (${devicePosture.statusText})"
                                } else {
                                    "Android ${Build.VERSION.RELEASE} • Tap to audit OS patch & Play Protect status"
                                }
                                Text(text = postureLine, color = TextSecondary, fontSize = 11.sp)
                            }
                            Icon(Icons.Default.VerifiedUser, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(20.dp))
                        }
                    }

                    // Recent Scan History Preview Card (Genuine History Only)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = BorderSubtle)
                            .clickable { onHistoryClick() }
                            .padding(14.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Recent Security Activity",
                                    color = TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = "View All →",
                                    color = GoldAccent,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            if (recentScans.isEmpty()) {
                                Text(
                                    text = "No scan records saved yet. Completed scans will appear here.",
                                    color = TextSecondary,
                                    fontSize = 11.sp
                                )
                            } else {
                                val fmt = remember { SimpleDateFormat("MMM dd, HH:mm", Locale.getDefault()) }
                                recentScans.take(3).forEach { item ->
                                    val (label, badgeCol) = when (item.verdict) {
                                        ScanVerdict.CLEAN -> "SAFE" to StatusSafe
                                        ScanVerdict.CAUTION, ScanVerdict.SUSPICIOUS -> "CAUTION" to StatusWarning
                                        ScanVerdict.THREAT_DETECTED -> "THREAT" to StatusDanger
                                        else -> "INFO" to TextSecondary
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = item.fileName,
                                                color = TextPrimary,
                                                fontSize = 12.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = fmt.format(Date(item.timestamp)),
                                                color = TextMuted,
                                                fontSize = 10.sp
                                            )
                                        }
                                        Box(
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(badgeCol.copy(alpha = 0.14f))
                                                .padding(horizontal = 8.dp, vertical = 2.dp)
                                        ) {
                                            Text(label, color = badgeCol, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Core Protection (Unlimited Free)
            SectionHeader("CORE ANTIVIRUS PROTECTION", "Unlimited & Free", animationsEnabled = motionEnabled)
            Spacer(modifier = Modifier.height(10.dp))

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Folder Security",
                    subtitle = "Scan directory & APKs",
                    icon = Icons.Default.FolderOpen,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onScanDirectoryClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Quarantine Vault",
                    subtitle = "Isolated threat files",
                    icon = Icons.Default.DeleteSweep,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onQuarantineClick,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Device Posture",
                    subtitle = "OS & patch audit",
                    icon = Icons.Default.VerifiedUser,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onAuditPostureClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Scan History",
                    subtitle = "Reports & CSV/JSON",
                    icon = Icons.Default.History,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onHistoryClick,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Privacy Audit",
                    subtitle = "Permission exposure",
                    icon = Icons.Default.PrivacyTip,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onPrivacyClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Wi-Fi Security",
                    subtitle = "DNS & network check",
                    icon = Icons.Default.Wifi,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    animationsEnabled = motionEnabled,
                    onClick = onWifiSecurityClick,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(modifier = Modifier.height(22.dp))

            // Premium Security Suite
            SectionHeader(
                title = "PREMIUM SECURITY SUITE",
                tag = if (isPremium) "Unlocked" else "Upgrade Available",
                animationsEnabled = motionEnabled
            )
            Spacer(modifier = Modifier.height(10.dp))

            val premBadge = if (isPremium) "UNLOCKED" else "PREMIUM"
            val premColor = if (isPremium) StatusSafe else GoldAccent

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Web & Link Shield",
                    subtitle = "DNS phishing defense",
                    icon = Icons.Default.Public,
                    badgeText = premBadge,
                    badgeColor = premColor,
                    animationsEnabled = motionEnabled,
                    onClick = onWebShieldClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "QR Threat Scanner",
                    subtitle = "Inspect QR payloads",
                    icon = Icons.Default.QrCodeScanner,
                    badgeText = premBadge,
                    badgeColor = premColor,
                    animationsEnabled = motionEnabled,
                    onClick = onQrScannerClick,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "OEM Background Shield",
                    subtitle = "Vendor battery setup",
                    icon = Icons.Default.BatteryChargingFull,
                    badgeText = premBadge,
                    badgeColor = premColor,
                    animationsEnabled = motionEnabled,
                    onClick = onOEMShieldClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Rocket Boost",
                    subtitle = "Memory optimization",
                    icon = Icons.Default.RocketLaunch,
                    badgeText = premBadge,
                    badgeColor = premColor,
                    animationsEnabled = motionEnabled,
                    onClick = onRocketBoostClick,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Performance Center",
                    subtitle = "RAM, storage & CPU",
                    icon = Icons.Default.Speed,
                    badgeText = premBadge,
                    badgeColor = premColor,
                    animationsEnabled = motionEnabled,
                    onClick = onPerformanceCenterClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Subscription Plans",
                    subtitle = "₹1 Trial • ₹99/mo",
                    icon = Icons.Default.Star,
                    badgeText = "PLANS",
                    badgeColor = GoldAccent,
                    animationsEnabled = motionEnabled,
                    onClick = onLicenseClick,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Help & Support Shortcut Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = GoldAccent.copy(alpha = 0.35f))
                    .clickable { onSupportClick() }
                    .padding(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.HelpOutline, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(22.dp))
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text("Help & Support", color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("FAQs, payment assistance & support tickets", color = TextSecondary, fontSize = 11.sp)
                        }
                    }
                    Text("Open →", color = GoldAccent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }

            Spacer(modifier = Modifier.height(22.dp))
        }
    }

    if (showBreakdownDialog && scoreReport != null) {
        AlertDialog(
            onDismissRequest = { showBreakdownDialog = false },
            containerColor = BgCard,
            title = { Text("Security Score Breakdown", color = GoldAccent, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Overall Score: ${scoreReport.overallScore}/100 (${scoreReport.statusText})", color = TextPrimary, fontSize = 13.sp)
                    scoreReport.actionableRecommendations.forEach { rec ->
                        Text("• $rec", color = TextSecondary, fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showBreakdownDialog = false }) {
                    Text("Close", color = GoldAccent)
                }
            }
        )
    }
}

@Composable
private fun TelemetryMiniCol(label: String, value: String, valueColor: Color) {
    Column {
        Text(label, color = TextSecondary, fontSize = 11.sp)
        Text(value, color = valueColor, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun SectionHeader(title: String, tag: String, animationsEnabled: Boolean = true) {
    InkRevealBlock(animationsEnabled = animationsEnabled) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(title, color = TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.6.sp)
            Text(tag, color = GoldAccent, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun ToolTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    badgeText: String,
    badgeColor: Color,
    animationsEnabled: Boolean = true,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .tilt3dInteractive(animationsEnabled = animationsEnabled)
            .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = BorderSubtle)
            .bfxInteractive(animationsEnabled = animationsEnabled, shape = RoundedCornerShape(14.dp), onClick = onClick)
            .padding(14.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(GoldAccent.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(icon, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(20.dp))
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(badgeColor.copy(alpha = 0.14f))
                        .border(1.dp, badgeColor.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
                        .padding(horizontal = 7.dp, vertical = 2.dp)
                ) {
                    Text(badgeText, color = badgeColor, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                }
            }
            Column {
                Text(title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text(subtitle, color = TextSecondary, fontSize = 11.sp)
            }
        }
    }
}
