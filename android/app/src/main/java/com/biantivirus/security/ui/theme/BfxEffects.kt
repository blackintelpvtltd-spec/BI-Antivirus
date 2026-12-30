package com.biantivirus.security.ui.theme

import androidx.compose.animation.ContentTransform
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * BFX Visual Effects System for BI Antivirus.
 * Respects reduced-motion (`animationsEnabled`) and keeps GPU/battery overhead minimal.
 */
object BfxTransitions {
    fun silkPage(animationsEnabled: Boolean): ContentTransform {
        if (!animationsEnabled) return fadeIn(tween(0)) togetherWith fadeOut(tween(0))
        return (fadeIn(tween(220, easing = FastOutSlowInEasing)) +
            slideInHorizontally(tween(220, easing = FastOutSlowInEasing)) { it / 14 }) togetherWith
            (fadeOut(tween(160)) + slideOutHorizontally(tween(160)) { -it / 18 })
    }

    fun portalZoom(animationsEnabled: Boolean): ContentTransform {
        if (!animationsEnabled) return fadeIn(tween(0)) togetherWith fadeOut(tween(0))
        return (fadeIn(tween(240)) + scaleIn(tween(240, easing = FastOutSlowInEasing), initialScale = 0.94f)) togetherWith
            (fadeOut(tween(160)) + scaleOut(tween(160), targetScale = 1.03f))
    }

    fun paperBurn(animationsEnabled: Boolean): ContentTransform {
        if (!animationsEnabled) return fadeIn(tween(0)) togetherWith fadeOut(tween(0))
        return (fadeIn(tween(260)) + scaleIn(tween(260), initialScale = 0.97f)) togetherWith
            fadeOut(tween(200))
    }
}

/** Liquid Glass translucent surface with top specular edge and gold hairline border. */
fun Modifier.liquidGlass(
    shape: Shape = RoundedCornerShape(16.dp),
    accentBorder: Color = GoldAccent.copy(alpha = 0.34f),
    surfaceColor: Color = BgCard.copy(alpha = 0.88f)
): Modifier = this
    .clip(shape)
    .background(
        Brush.verticalGradient(
            colors = listOf(
                surfaceColor.copy(alpha = 0.94f),
                BgElevated.copy(alpha = 0.86f)
            )
        )
    )
    .border(1.dp, accentBorder, shape)

/** Responsive Hover & Press elevation for desktop/tablet pointers and touch. */
fun Modifier.bfxInteractive(
    animationsEnabled: Boolean = true,
    shape: Shape = RoundedCornerShape(14.dp),
    onClick: () -> Unit
): Modifier = composed {
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val isPressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = when {
            !animationsEnabled -> 1f
            isPressed -> 0.985f
            isHovered -> 1.01f
            else -> 1f
        },
        animationSpec = tween(140),
        label = "bfxScale"
    )
    val borderColor = if (isHovered || isPressed) GoldAccent.copy(alpha = 0.72f) else BorderSubtle
    this
        .graphicsLayer {
            scaleX = scale
            scaleY = scale
        }
        .border(1.dp, borderColor, shape)
        .clickable(interactionSource = interactionSource, indication = null, onClick = onClick)
}

/** Sunset Scroll: scroll-driven ambient lighting gradient with zero continuous GPU loops. */
@Composable
fun SunsetScrollBackdrop(
    scrollState: ScrollState,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val progress = (scrollState.value / 1400f).coerceIn(0f, 1f)
    val topGlow = Color(
        red = (0x0E + (0x18 - 0x0E) * progress) / 255f,
        green = (0x10 + (0x14 - 0x10) * progress) / 255f,
        blue = (0x17 + (0x0D - 0x17) * progress) / 255f,
        alpha = 1f
    )
    Box(
        modifier = modifier.background(
            Brush.verticalGradient(
                colors = listOf(BgDarkest, topGlow, BgDarkest)
            )
        ),
        content = content
    )
}

/** Ink Reveal: smooth entrance alpha + subtle vertical settle for section headings and alerts. */
@Composable
fun InkRevealBlock(
    animationsEnabled: Boolean = true,
    delayMs: Int = 0,
    content: @Composable () -> Unit
) {
    var visible by remember { mutableStateOf(!animationsEnabled) }
    LaunchedEffect(animationsEnabled) {
        if (animationsEnabled) {
            if (delayMs > 0) kotlinx.coroutines.delay(delayMs.toLong())
            visible = true
        }
    }
    val alpha by animateFloatAsState(
        targetValue = if (visible) 1f else 0f,
        animationSpec = tween(durationMillis = if (animationsEnabled) 260 else 0),
        label = "inkAlpha"
    )
    val offsetY by animateDpAsState(
        targetValue = if (visible) 0.dp else 6.dp,
        animationSpec = tween(durationMillis = if (animationsEnabled) 260 else 0),
        label = "inkOffset"
    )
    Box(
        modifier = Modifier.graphicsLayer {
            this.alpha = alpha
            translationY = offsetY.toPx()
        }
    ) {
        content()
    }
}

/** Pond Ripple + Flashlight Mode interactive container for featured dark security cards. */
@Composable
fun PondFlashlightSurface(
    modifier: Modifier = Modifier,
    animationsEnabled: Boolean = true,
    cornerRadius: Dp = 18.dp,
    content: @Composable BoxScope.() -> Unit
) {
    var spotOffset by remember { mutableStateOf<Offset?>(null) }
    val rippleProgress = remember { Animatable(0f) }
    var rippleCenter by remember { mutableStateOf(Offset.Zero) }
    var triggerCount by remember { mutableStateOf(0) }

    LaunchedEffect(triggerCount) {
        if (triggerCount > 0 && animationsEnabled) {
            rippleProgress.snapTo(0f)
            rippleProgress.animateTo(1f, tween(420, easing = FastOutSlowInEasing))
        }
    }

    val shape = RoundedCornerShape(cornerRadius)
    Box(
        modifier = modifier
            .liquidGlass(shape = shape, accentBorder = GoldAccent.copy(alpha = 0.42f))
            .pointerInput(animationsEnabled) {
                awaitPointerEventScope {
                    while (true) {
                        val event = awaitPointerEvent()
                        val pos = event.changes.firstOrNull()?.position
                        if (pos != null) {
                            spotOffset = pos
                            if (event.changes.any { it.pressed && !it.previousPressed }) {
                                rippleCenter = pos
                                triggerCount += 1
                            }
                        }
                    }
                }
            }
            .drawBehind {
                if (animationsEnabled) {
                    spotOffset?.let { pt ->
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(GoldAccent.copy(alpha = 0.11f), Color.Transparent),
                                center = pt,
                                radius = 210f
                            ),
                            center = pt,
                            radius = 210f
                        )
                    }
                    val p = rippleProgress.value
                    if (p > 0f && p < 1f) {
                        drawCircle(
                            color = GoldAccent.copy(alpha = (1f - p) * 0.25f),
                            radius = 24f + p * 180f,
                            center = rippleCenter,
                            style = Stroke(width = 2.dp.toPx())
                        )
                    }
                }
            },
        content = content
    )
}

/** Particle Text / Crest Accent: subtle gold micro-particles behind brand headers (no continuous heavy loop). */
@Composable
fun ParticleBrandAccent(
    modifier: Modifier = Modifier,
    animationsEnabled: Boolean = true
) {
    if (!animationsEnabled) return
    val progress = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        progress.animateTo(1f, tween(700, easing = FastOutSlowInEasing))
    }
    Canvas(modifier = modifier) {
        val p = progress.value
        val seeds = listOf(
            0.12f to 0.28f, 0.24f to 0.72f, 0.38f to 0.20f,
            0.55f to 0.80f, 0.72f to 0.25f, 0.88f to 0.65f
        )
        seeds.forEachIndexed { idx, (fx, fy) ->
            val r = (1.5f + (idx % 3) * 0.8f) * p
            drawCircle(
                color = GoldAccent.copy(alpha = 0.35f * p),
                radius = r.dp.toPx(),
                center = Offset(size.width * fx, size.height * fy)
            )
        }
    }
}

/** Glass Shatter hairline accent for controlled threat alerts & premium reveals. */
@Composable
fun GlassShatterAccent(
    modifier: Modifier = Modifier,
    accentColor: Color = GoldAccent
) {
    Canvas(modifier = modifier) {
        val path = Path().apply {
            moveTo(0f, size.height * 0.2f)
            lineTo(size.width * 0.25f, size.height * 0.55f)
            lineTo(size.width * 0.45f, size.height * 0.3f)
            lineTo(size.width * 0.78f, size.height * 0.7f)
            lineTo(size.width, size.height * 0.4f)
        }
        drawPath(
            path = path,
            color = accentColor.copy(alpha = 0.22f),
            style = Stroke(width = 1.dp.toPx())
        )
    }
}
