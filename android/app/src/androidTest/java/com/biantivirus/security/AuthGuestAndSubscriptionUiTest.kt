package com.biantivirus.security

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.biantivirus.security.core.AccountManager
import com.biantivirus.security.core.AccountUiState
import com.biantivirus.security.core.Edition
import com.biantivirus.security.core.LicenseStatusSummary
import com.biantivirus.security.ui.screens.AuthScreen
import com.biantivirus.security.ui.screens.LicenseScreen
import com.biantivirus.security.ui.theme.BIAntivirusTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AuthGuestAndSubscriptionUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun authScreenShowsSignInSignUpAndSkipGuestButton() {
        var skipped = false
        val mgr = AccountManager(context = null, backendUrlOverride = "")
        composeRule.setContent {
            BIAntivirusTheme {
                AuthScreen(
                    accountManager = mgr,
                    accountState = AccountUiState(isSignedIn = false, isLocalQaMode = false, backendConfigured = true),
                    onStateChanged = {},
                    onBackClick = {},
                    promptReason = "Login required to continue to Privacy Audit.",
                    onSkipAsGuest = { skipped = true }
                )
            }
        }
        composeRule.onAllNodesWithText("Sign In", substring = true)[0].assertIsDisplayed()
        composeRule.onNodeWithText("Sign Up").assertIsDisplayed()
        composeRule.onNodeWithText("Login required to continue to Privacy Audit.").assertIsDisplayed()
        composeRule.onNodeWithText("Skip / Continue as Guest").performScrollTo().assertIsDisplayed().performClick()
        assertTrue(skipped)
    }

    @Test
    fun licenseScreenDisplaysProposedPricingAndPendingPaymentState() {
        val mgr = AccountManager(context = null, backendUrlOverride = "")
        composeRule.setContent {
            BIAntivirusTheme {
                LicenseScreen(
                    status = LicenseStatusSummary(
                        edition = Edition.FREE,
                        isPremium = false,
                        licenseKey = null,
                        scansUsedToday = 0,
                        maxFreeScansPerDay = 5,
                        remainingScans = 5,
                        resetTimeRemainingText = "10h 0m",
                        isTamperDetected = false
                    ),
                    onActivateKey = { false to "Invalid" },
                    onDeactivate = {},
                    onBackClick = {},
                    accountManager = mgr
                )
            }
        }
        composeRule.onNodeWithText("Payment Integration: Pending", substring = true).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("99/month", substring = true).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("599/year", substring = true).performScrollTo().assertIsDisplayed()
    }
}
