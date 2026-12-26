package com.biantivirus.security.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PrivacyTip
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.WifiLock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.ui.theme.*

private data class OnboardingBenefitPage(
    val title: String,
    val subtitle: String,
    val description: String,
    val icon: ImageVector
)

@Composable
fun OnboardingScreen(
    onActivateProtection: () -> Unit,
    notificationPermissionGranted: Boolean = true,
    cameraPermissionStatus: String = "Requested only when QR scanning starts",
    showNotificationPrompt: Boolean = false,
    onAllowNotificationsClick: () -> Unit = {}
) {
    val pages = remember {
        listOf(
            OnboardingBenefitPage(
                title = "Advanced Threat Detection",
                subtitle = "1 of 7 • Multi-Layer Engine",
                description = "Inspects APKs, files, and archives using SHA-256 signatures, X.509 certificate verification, and Dalvik bytecode heuristics.",
                icon = Icons.Default.Security
            ),
            OnboardingBenefitPage(
                title = "Application Security Scanner",
                subtitle = "2 of 7 • Installed App Audit",
                description = "Verifies Play Store, OEM system, and sideloaded applications with evidence-based classification and smart scan caching.",
                icon = Icons.Default.Apps
            ),
            OnboardingBenefitPage(
                title = "Privacy Protection",
                subtitle = "3 of 7 • Permission Exposure",
                description = "Audits granted sensitive permissions—camera, microphone, SMS, accessibility, and location—with zero telemetry.",
                icon = Icons.Default.PrivacyTip
            ),
            OnboardingBenefitPage(
                title = "Web & Scam Shield",
                subtitle = "4 of 7 • Phishing & QR Defense",
                description = "Checks suspicious URLs, QR payloads, raw IP links, and opt-in local DNS filtering before dangerous links open.",
                icon = Icons.Default.Language
            ),
            OnboardingBenefitPage(
                title = "Wi-Fi Security",
                subtitle = "5 of 7 • Network & DNS Audit",
                description = "Checks Wi-Fi encryption, Private DNS (DoT) status, and sourced telecom/public DNS resolvers.",
                icon = Icons.Default.WifiLock
            ),
            OnboardingBenefitPage(
                title = "App Lock & Biometrics",
                subtitle = "6 of 7 • Keystore Protection",
                description = "Optional PBKDF2-HMAC-SHA256 PIN and Android Biometric lock with Keystore-backed storage and backup recovery code.",
                icon = Icons.Default.Lock
            ),
            OnboardingBenefitPage(
                title = "Threat Intelligence Protection",
                subtitle = "7 of 7 • Signed Offline + Sync",
                description = "ECDSA-signed threat catalog and certificate allowlist updates with automatic rollback protection and offline fallback.",
                icon = Icons.Default.CloudSync
            )
        )
    }

    var currentPage by remember { mutableIntStateOf(0) }
    val scrollState = rememberScrollState()
    val page = pages[currentPage]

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
                .padding(24.dp)
                .verticalScroll(scrollState),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Image(
                            painter = painterResource(id = R.drawable.ic_black_intel_seal),
                            contentDescription = "BI Antivirus Seal",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .size(36.dp)
                                .clip(CircleShape)
                                .border(1.dp, GoldAccent, CircleShape)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text("BI ANTIVIRUS", color = GoldAccent, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    }
                    TextButton(onClick = onActivateProtection) {
                        Text("Skip", color = TextSecondary, fontSize = 13.sp)
                    }
                }

                Spacer(modifier = Modifier.height(28.dp))

                Box(
                    modifier = Modifier
                        .size(88.dp)
                        .clip(RoundedCornerShape(22.dp))
                        .background(BgCard)
                        .border(1.5.dp, GoldAccent, RoundedCornerShape(22.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = page.icon,
                        contentDescription = page.title,
                        tint = GoldAccent,
                        modifier = Modifier.size(44.dp)
                    )
                }

                Spacer(modifier = Modifier.height(20.dp))

                Text(
                    text = page.subtitle,
                    color = GoldAccent,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.sp
                )

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = page.title,
                    color = TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = page.description,
                    color = TextSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 8.dp)
                )

                Spacer(modifier = Modifier.height(24.dp))

                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    pages.indices.forEach { idx ->
                        val active = idx == currentPage
                        Box(
                            modifier = Modifier
                                .size(if (active) 10.dp else 7.dp)
                                .clip(CircleShape)
                                .background(if (active) GoldAccent else BorderSubtle)
                        )
                    }
                }

                if (currentPage == pages.lastIndex) {
                    Spacer(modifier = Modifier.height(20.dp))
                    PermissionSetupRow(
                        title = "Camera (Optional — QR Scanner Only)",
                        purpose = "Requested only when you tap QR Security Scan.",
                        status = cameraPermissionStatus
                    )
                    if (showNotificationPrompt && !notificationPermissionGranted) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(BgCard)
                                .border(1.dp, GoldAccent, RoundedCornerShape(12.dp))
                                .padding(14.dp)
                        ) {
                            Column {
                                Text(
                                    text = "Optional Permission: Scan Notifications",
                                    color = GoldAccent,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = "Used only to show progress when you manually run a scan. You can choose Not Now and still use all scanning features.",
                                    color = TextSecondary,
                                    fontSize = 12.sp
                                )
                                Spacer(modifier = Modifier.height(10.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Button(
                                        onClick = onAllowNotificationsClick,
                                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                                        shape = RoundedCornerShape(8.dp)
                                    ) { Text("Allow", fontSize = 12.sp, fontWeight = FontWeight.Bold) }
                                    OutlinedButton(
                                        onClick = onActivateProtection,
                                        shape = RoundedCornerShape(8.dp)
                                    ) { Text("Not Now", color = TextSecondary, fontSize = 12.sp) }
                                }
                            }
                        }
                    }
                }
            }

            Column(modifier = Modifier.fillMaxWidth()) {
                Spacer(modifier = Modifier.height(20.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    if (currentPage > 0) {
                        OutlinedButton(
                            onClick = { currentPage-- },
                            modifier = Modifier.weight(1f).height(50.dp),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Text("Previous", color = TextPrimary, fontSize = 14.sp)
                        }
                    }
                    Button(
                        onClick = {
                            if (currentPage < pages.lastIndex) {
                                currentPage++
                            } else {
                                onActivateProtection()
                            }
                        },
                        modifier = Modifier.weight(1f).height(50.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GoldAccent, contentColor = BgDarkest),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = if (currentPage < pages.lastIndex) "Next" else "Get Started",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
    }
}

@Composable
private fun PermissionSetupRow(title: String, purpose: String, status: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(BgCard)
            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Text(status, color = GoldAccent, fontSize = 10.sp, textAlign = TextAlign.End, modifier = Modifier.widthIn(max = 190.dp))
        }
        Text(purpose, color = TextSecondary, fontSize = 11.sp)
    }
}
