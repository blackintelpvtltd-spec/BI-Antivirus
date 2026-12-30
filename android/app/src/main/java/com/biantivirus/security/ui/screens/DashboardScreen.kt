package com.biantivirus.security.ui.screens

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.core.AccountUiState
import com.biantivirus.security.core.LicenseStatusSummary
import com.biantivirus.security.core.SecurityScoreReport
import com.biantivirus.security.ui.theme.*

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
    onAccountClick: () -> Unit = {}
) {
    val scrollState = rememberScrollState()
    var showBreakdownDialog by remember { mutableStateOf(false) }

    val isGuest = accountState?.isGuest == true || accountState?.isSignedIn != true
    val isPremium = !isGuest && (licenseSummary?.isPremium ?: false)
    val hasRealScore = scoreReport != null
    val score = scoreReport?.overallScore ?: 0
    val statusText = scoreReport?.statusText ?: "READY"
    val scoreColor = when {
        !hasRealScore -> GoldAccent
        score >= 85 -> StatusSafe
        score >= 60 -> GoldAccent
        else -> StatusDanger
    }
    val sweepFraction by animateFloatAsState(
        targetValue = if (hasRealScore) (score.coerceIn(0, 100) / 100f) else 0.15f,
        animationSpec = tween(durationMillis = 650),
        label = "scoreSweep"
    )

    SunsetScrollBackdrop(
        scrollState = scrollState,
        modifier = Modifier.fillMaxSize()
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp)
                .align(Alignment.TopCenter)
                .padding(16.dp)
                .verticalScroll(scrollState)
        ) {
            // Branded Top Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_black_intel_emblem),
                        contentDescription = "Black Intel Eagle Emblem",
                        modifier = Modifier
                            .size(46.dp)
                            .clip(RoundedCornerShape(12.dp))
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = "BI ANTIVIRUS",
                            color = GoldAccent,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.8.sp
                        )
                        Text(
                            text = "BLACK INTEL • SOVEREIGN DEFENSE",
                            color = TextSecondary,
                            fontSize = 11.sp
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
                            .padding(horizontal = 10.dp, vertical = 5.dp)
                    ) {
                        Text(
                            text = when {
                                isGuest -> "GUEST • READ ONLY"
                                isPremium -> "PREMIUM"
                                else -> "FREE PLAN"
                            },
                            color = when {
                                isGuest -> GoldAccent
                                isPremium -> StatusSafe
                                else -> GoldAccent
                            },
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    IconButton(onClick = onSettingsClick) {
                        Icon(Icons.Default.Settings, contentDescription = "Settings", tint = GoldAccent)
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Hero Protection & Security Score Card (Liquid Glass + Pond Ripple + Flashlight Spotlight)
            PondFlashlightSurface(
                animationsEnabled = animationsEnabled,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier.size(82.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                drawArc(
                                    color = BorderSubtle,
                                    startAngle = -90f,
                                    sweepAngle = 360f,
                                    useCenter = false,
                                    style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round)
                                )
                                drawArc(
                                    color = scoreColor,
                                    startAngle = -90f,
                                    sweepAngle = 360f * sweepFraction,
                                    useCenter = false,
                                    style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round)
                                )
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = if (hasRealScore) "$score" else "--",
                                    color = scoreColor,
                                    fontSize = 22.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                                Text(
                                    text = if (hasRealScore) "SCORE" else "READY",
                                    color = TextSecondary,
                                    fontSize = 9.sp
                                )
                            }
                        }

                        Spacer(modifier = Modifier.width(16.dp))

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when (statusText) {
                                    "SECURE" -> "SYSTEM SECURE"
                                    "ATTENTION" -> "ATTENTION REQUIRED"
                                    "READY" -> "PROTECTION READY"
                                    else -> "ENDPOINT AT RISK"
                                },
                                color = scoreColor,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Spacer(modifier = Modifier.height(3.dp))
                            Text(
                                text = "Last scan: $lastScanSummary",
                                color = TextSecondary,
                                fontSize = 12.sp
                            )
                            if (hasRealScore) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = "View Score Breakdown",
                                    color = GoldAccent,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { showBreakdownDialog = true }
                                )
                            }
                        }
                    }

                    // Primary Scan CTAs (Always Free & Unlimited)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = onScanAllAppsClick,
                            colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1.2f).height(46.dp)
                        ) {
                            Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Quick Smart Scan", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = onScanDocumentClick,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f).height(46.dp)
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
                        TelemetryMiniCol("Real-Time Shield", "ACTIVE", StatusSafe)
                        TelemetryMiniCol("Storage Mode", "Standard Safe Mode", GoldAccent)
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
                                    else -> "Guest — Read Only"
                                },
                                color = TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = if (accountState?.isSignedIn == true) {
                                    "${accountState.activePlanName} • Core Antivirus Unlimited"
                                } else {
                                    "Preview mode • Tap to Sign In or Create Free Account"
                                },
                                color = TextSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Icon(Icons.Default.AccountCircle, contentDescription = "Account", tint = GoldAccent, modifier = Modifier.size(24.dp))
                    }
                }
            }

            AnimatedVisibility(visible = scoreReport != null && scoreReport.actionableRecommendations.isNotEmpty()) {
                Column {
                    Spacer(modifier = Modifier.height(14.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgElevated)
                            .border(1.dp, GoldAccent.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                            .padding(12.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Info, contentDescription = null, tint = GoldAccent, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = scoreReport?.actionableRecommendations?.firstOrNull() ?: "",
                                color = TextPrimary,
                                fontSize = 12.sp,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            // Core Protection (Unlimited Free)
            SectionHeader("CORE ANTIVIRUS PROTECTION", "Unlimited & Free")
            Spacer(modifier = Modifier.height(10.dp))

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ToolTile(
                    title = "Folder Security",
                    subtitle = "Scan directory & APKs",
                    icon = Icons.Default.FolderOpen,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    onClick = onScanDirectoryClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Quarantine Vault",
                    subtitle = "Isolated threat files",
                    icon = Icons.Default.DeleteSweep,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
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
                    onClick = onAuditPostureClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Scan History",
                    subtitle = "Reports & CSV/JSON",
                    icon = Icons.Default.History,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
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
                    onClick = onPrivacyClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Wi-Fi Security",
                    subtitle = "DNS & network check",
                    icon = Icons.Default.Wifi,
                    badgeText = "FREE",
                    badgeColor = StatusSafe,
                    onClick = onWifiSecurityClick,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(modifier = Modifier.height(22.dp))

            // Premium Security Suite
            SectionHeader(
                title = "PREMIUM SECURITY SUITE",
                tag = if (isPremium) "Unlocked" else "Upgrade Available"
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
                    onClick = onWebShieldClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "QR Threat Scanner",
                    subtitle = "Inspect QR payloads",
                    icon = Icons.Default.QrCodeScanner,
                    badgeText = premBadge,
                    badgeColor = premColor,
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
                    onClick = onOEMShieldClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Rocket Boost",
                    subtitle = "Memory optimization",
                    icon = Icons.Default.RocketLaunch,
                    badgeText = premBadge,
                    badgeColor = premColor,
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
                    onClick = onPerformanceCenterClick,
                    modifier = Modifier.weight(1f)
                )
                ToolTile(
                    title = "Subscription Plans",
                    subtitle = "₹99/mo • ₹1 7-day trial",
                    icon = Icons.Default.Star,
                    badgeText = "PLANS",
                    badgeColor = GoldAccent,
                    onClick = onLicenseClick,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(modifier = Modifier.height(20.dp))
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
private fun SectionHeader(title: String, tag: String) {
    InkRevealBlock(animationsEnabled = true) {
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
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .liquidGlass(shape = RoundedCornerShape(14.dp), accentBorder = BorderSubtle)
            .bfxInteractive(animationsEnabled = true, shape = RoundedCornerShape(14.dp), onClick = onClick)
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
