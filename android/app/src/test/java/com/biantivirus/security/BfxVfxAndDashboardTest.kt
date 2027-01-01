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
        assertEquals(4, APPROVED_PREMIUM_PLANS.size)
        val byId = APPROVED_PREMIUM_PLANS.associateBy { it.id }
        assertEquals("https://rzp.io/rzp/aAOKXgPb", byId["trial_7d"]?.paymentLinkUrl)
        assertEquals("₹1", byId["trial_7d"]?.discountedPrice)
        assertEquals("https://rzp.io/rzp/YLdek4E", byId["premium_monthly"]?.paymentLinkUrl)
        assertEquals("₹99", byId["premium_monthly"]?.discountedPrice)
        assertEquals("https://rzp.io/rzp/M3uHlvi", byId["premium_3_months"]?.paymentLinkUrl)
        assertEquals("₹249", byId["premium_3_months"]?.discountedPrice)
        assertEquals("https://rzp.io/rzp/hHD7XNK", byId["premium_6_months"]?.paymentLinkUrl)
        assertEquals("₹399", byId["premium_6_months"]?.discountedPrice)
    }
}
