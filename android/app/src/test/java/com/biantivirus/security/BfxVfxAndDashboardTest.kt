package com.biantivirus.security

import androidx.compose.ui.graphics.Color
import com.biantivirus.security.storage.PreferencesManager
import com.biantivirus.security.ui.components.APPROVED_PREMIUM_PLANS
import com.biantivirus.security.ui.theme.BfxTransitions
import com.biantivirus.security.ui.theme.VfxCapabilities
import com.biantivirus.security.ui.theme.VfxTier
import com.biantivirus.security.ui.theme.resolveBIThemePalette
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BfxVfxAndDashboardTest {

    @Test
    fun `vfx capabilities resolve reduced and minimal tiers gracefully`() {
        assertEquals(
            VfxTier.MINIMAL,
            VfxCapabilities.resolveTier(
                animationsEnabled = false,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.MINIMAL,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 0f,
                isLowRamDevice = false,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.REDUCED,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = true,
                cpuCores = 8
            )
        )
        assertEquals(
            VfxTier.REDUCED,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 2
            )
        )
        assertEquals(
            VfxTier.FULL,
            VfxCapabilities.resolveTier(
                animationsEnabled = true,
                systemAnimatorScale = 1f,
                isLowRamDevice = false,
                cpuCores = 4
            )
        )
    }

    @Test
    fun `bfx transitions return valid content transforms for enabled and reduced motion`() {
        listOf(true, false).forEach { enabled ->
            assertNotNull(BfxTransitions.silkPage(enabled))
            assertNotNull(BfxTransitions.portalZoom(enabled))
            assertNotNull(BfxTransitions.paperBurn(enabled))
        }
    }

    @Test
    fun `black and gold brand identity tokens and premium plans remain intact`() {
        val palette = resolveBIThemePalette(
            PreferencesManager.THEME_CLASSIC_BLACK_GOLD,
            PreferencesManager.ACCENT_GOLD
        )
        assertEquals(Color(0xFF0A0A0C), palette.bgDarkest)
        assertEquals(Color(0xFF181A22), palette.bgCard)
        assertEquals(Color(0xFFD4AF37), palette.accentPrimary)
        assertTrue(APPROVED_PREMIUM_PLANS.isNotEmpty())
    }
}
