package com.biantivirus.security.ui.screens

import android.provider.Settings
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biantivirus.security.R
import com.biantivirus.security.ui.theme.BgCard
import com.biantivirus.security.ui.theme.BgDarkest
import com.biantivirus.security.ui.theme.GoldAccent
import com.biantivirus.security.ui.theme.TextSecondary

@Composable
fun SplashScreen(
    animationsEnabled: Boolean = true,
    onContinue: () -> Unit
) {
    val context = LocalContext.current
    val systemAnimScale = remember {
        try {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (_: Exception) {
            1f
        }
    }
    val useMotion = animationsEnabled && systemAnimScale > 0f

    var revealed by remember { mutableStateOf(!useMotion) }
    var navigated by remember { mutableStateOf(false) }

    LaunchedEffect(useMotion) {
        if (useMotion) revealed = true
    }

    val logoScale by animateFloatAsState(
        targetValue = if (revealed) 1f else 0.8f,
        animationSpec = tween(durationMillis = if (useMotion) 650 else 0, easing = FastOutSlowInEasing),
        label = "splashLogoScale"
    )
    val logoAlpha by animateFloatAsState(
        targetValue = if (revealed) 1f else 0f,
        animationSpec = tween(durationMillis = if (useMotion) 650 else 0),
        label = "splashLogoAlpha"
    )

    val glowAlpha = if (useMotion) {
        val infinite = rememberInfiniteTransition(label = "splashGlow")
        val pulse by infinite.animateFloat(
            initialValue = 0.45f,
            targetValue = 0.95f,
            animationSpec = infiniteRepeatable(
                animation = tween(1400, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "glowPulse"
        )
        pulse
    } else {
        0.85f
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BgDarkest)
            .semantics { contentDescription = "BI Antivirus Black Intel Security Splash. Tap anywhere to continue." }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null
            ) {
                if (!navigated) {
                    navigated = true
                    onContinue()
                }
            },
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Box(
                modifier = Modifier
                    .size(168.dp)
                    .scale(logoScale)
                    .alpha(logoAlpha)
                    .shadow(24.dp, CircleShape, ambientColor = GoldAccent, spotColor = GoldAccent)
                    .clip(CircleShape)
                    .background(BgCard)
                    .border(2.5.dp, GoldAccent.copy(alpha = glowAlpha), CircleShape)
                    .padding(6.dp),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(id = R.drawable.ic_black_intel_seal),
                    contentDescription = "BI Antivirus Official Black Intel Eagle Seal",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(CircleShape)
                )
            }

            Spacer(modifier = Modifier.height(28.dp))

            Text(
                text = "BI ANTIVIRUS",
                color = GoldAccent,
                fontSize = 28.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 2.sp,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = "BLACK INTEL SECURITY",
                color = TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 2.5.sp,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = "THE BLACK INTELLIGENCE",
                color = GoldAccent,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 2.2.sp,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(44.dp))

            Text(
                text = "Tap anywhere to continue",
                color = GoldAccent.copy(alpha = glowAlpha),
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 0.8.sp,
                textAlign = TextAlign.Center
            )
        }
    }
}
