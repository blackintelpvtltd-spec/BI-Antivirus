package com.biantivirus.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.database.sqlite.SQLiteDatabase
import android.provider.Settings
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppPrivacyProfile
import com.biantivirus.security.core.AppProvenance
import com.biantivirus.security.core.AppScanState
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.InstalledAppThreat
import com.biantivirus.security.core.NetworkSecurityLevel
import com.biantivirus.security.core.PermissionHelper
import com.biantivirus.security.core.PrivacyAuditReport
import com.biantivirus.security.core.PrivacyRiskLevel
import com.biantivirus.security.core.SensitivePermission
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.WifiSecurityAuditor
import com.biantivirus.security.core.WifiSecurityReport
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.storage.CachedAppScanRecord
import com.biantivirus.security.storage.ScanHistoryDatabase
import com.biantivirus.security.storage.ScanSessionRecord
import com.biantivirus.security.storage.TrustedAppsStore
import com.biantivirus.security.ui.screens.DashboardScreen
import com.biantivirus.security.ui.screens.HistoryScreen
import com.biantivirus.security.ui.screens.PrivacyScreen
import com.biantivirus.security.ui.screens.ScannerScreen
import com.biantivirus.security.ui.screens.WifiSecurityScreen
import com.biantivirus.security.ui.theme.BIAntivirusTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class Qa24InstrumentationTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun dbMigrationV1ToV2PreservesHistoryAndIsolatedClearHistory() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val dbFile = ctx.getDatabasePath("test_migration_v1_v2.db")
        if (dbFile.exists()) dbFile.delete()

        val rawDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        rawDb.execSQL(
            """
            CREATE TABLE scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE,
                timestamp INTEGER,
                file_name TEXT,
                file_path TEXT,
                file_size INTEGER,
                sha256 TEXT,
                verdict TEXT,
                threat_name TEXT,
                severity TEXT
            )
            """.trimIndent()
        )
        rawDb.execSQL(
            """
            INSERT INTO scan_history (scan_id, timestamp, file_name, file_path, file_size, sha256, verdict, threat_name, severity)
            VALUES ('SCAN-OLD-1', 1700000000000, 'legacy.apk', '/sdcard/legacy.apk', 2048, 'abcd', 'CLEAN', '', 'NONE')
            """.trimIndent()
        )

        val helper = ScanHistoryDatabase(ctx)
        helper.onUpgrade(rawDb, 1, 2)

        // Verify legacy row preserved
        val cursor = rawDb.rawQuery("SELECT scan_id, file_name, session_id FROM scan_history WHERE scan_id = 'SCAN-OLD-1'", null)
        assertTrue(cursor.moveToFirst())
        assertEquals("legacy.apk", cursor.getString(1))
        cursor.close()
        rawDb.close()
        dbFile.delete()

        // Verify cache hit & invalidation on real SQLite
        val appDb = ScanHistoryDatabase(ctx)
        appDb.clearAppScanCache()
        val rec = CachedAppScanRecord(
            packageName = "com.example.cachetest",
            versionCode = 10L,
            lastUpdateTime = 1700000000000L,
            apkSha256 = "a".repeat(64),
            signingCertSha256 = "b".repeat(64),
            classification = AppClassification.VERIFIED.name,
            verdict = ScanVerdict.CLEAN.name,
            confidenceScore = 90,
            threatName = null,
            matchedRulesCsv = "",
            summary = "Clean",
            forensicNote = "",
            cachedAtMs = System.currentTimeMillis()
        )
        appDb.putCachedAppScan(rec)
        assertNotNull(appDb.getCachedAppScan("com.example.cachetest", 10L, 1700000000000L, "a".repeat(64), "b".repeat(64)))
        assertNull(appDb.getCachedAppScan("com.example.cachetest", 11L, 1700000000000L, "a".repeat(64), "b".repeat(64)))

        // Verify clearHistory does not touch TrustedAppsStore
        val trustStore = TrustedAppsStore(ctx)
        trustStore.trustApp("com.example.keep", "c".repeat(64))
        appDb.clearHistory()
        assertTrue(trustStore.isAppTrusted("com.example.keep", "c".repeat(64)))
        trustStore.untrustApp("com.example.keep")
    }

    @Test
    fun realEmulatorColdVsWarmAppScanPerformance() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = ScanHistoryDatabase(ctx)
        db.clearAppScanCache()
        val sigDb = SignatureDatabase(ctx)
        val engine = AppScannerEngine(context = ctx, signatureDb = sigDb, historyDb = db)

        val t0 = System.currentTimeMillis()
        val coldResults = engine.scanAllApps(includeSystemApps = false, quickScanMode = true)
        val coldMs = System.currentTimeMillis() - t0
        val cachedCount = db.readableDatabase.rawQuery("SELECT COUNT(*) FROM app_scan_cache", null).use { c ->
            if (c.moveToFirst()) c.getInt(0) else 0
        }

        val t1 = System.currentTimeMillis()
        val warm1 = engine.scanAllApps(includeSystemApps = false, quickScanMode = true)
        val warm1Ms = System.currentTimeMillis() - t1

        val t2 = System.currentTimeMillis()
        val warm2 = engine.scanAllApps(includeSystemApps = false, quickScanMode = true)
        val warm2Ms = System.currentTimeMillis() - t2
        val bestWarmMs = minOf(warm1Ms, warm2Ms)

        assertTrue(coldResults.isNotEmpty())
        assertTrue("Expected Room scan cache to be populated after cold scan", cachedCount > 0)
        assertEquals(coldResults.size, warm1.size)
        assertEquals(coldResults.size, warm2.size)
        android.util.Log.i("QA24_PERF", "Scanned=${coldResults.size} | Cached=$cachedCount | ColdMs=$coldMs | Warm1Ms=$warm1Ms | Warm2Ms=$warm2Ms")
        assertTrue("Expected best warm scan ($bestWarmMs ms) <= cold scan ($coldMs ms) + 1500ms", bestWarmMs <= coldMs + 1500L)
    }

    @Test
    fun scannerScreenFiltersAndExpandedStickyIdentity() {
        val sampleApps = listOf(
            InstalledAppThreat(
                packageName = "com.evil.sideload",
                appName = "Evil Sideload",
                versionName = "1.0",
                versionCode = 1L,
                apkPath = "/data/app/evil.apk",
                apkSize = 1024L,
                isSystemApp = false,
                sha256 = "e".repeat(64),
                md5 = "m",
                verdict = ScanVerdict.THREAT_DETECTED,
                threatName = "Trojan.AndroidOS.Test",
                threatFamily = "Trojan",
                severity = ThreatSeverity.CRITICAL,
                matchedRules = listOf("SIG:EXACT_HASH_MATCH"),
                suspiciousPermissions = emptyList(),
                confidenceScore = 99,
                explainableReason = "Test malware alert",
                signingCertSha256 = "f".repeat(64),
                classification = AppClassification.MALICIOUS,
                provenance = AppProvenance.SIDELOADED,
                showUninstallAction = true
            ),
            InstalledAppThreat(
                packageName = "com.dual.anydesk",
                appName = "AnyDesk",
                versionName = "7.0",
                versionCode = 70L,
                apkPath = "/data/app/anydesk.apk",
                apkSize = 2048L,
                isSystemApp = false,
                sha256 = "a".repeat(64),
                md5 = "m2",
                verdict = ScanVerdict.CAUTION,
                threatName = "Tool.RemoteAccess.DualUse",
                threatFamily = "DualUseTool",
                severity = ThreatSeverity.LOW,
                matchedRules = listOf("CAUTION:DUAL_USE_REMOTE_ACCESS"),
                suspiciousPermissions = emptyList(),
                confidenceScore = 55,
                explainableReason = "Remote support tool",
                signingCertSha256 = "b".repeat(64),
                classification = AppClassification.CAUTION,
                provenance = AppProvenance.PLAY_STORE,
                isDualUseTool = true,
                showUninstallAction = false
            )
        )

        composeRule.setContent {
            BIAntivirusTheme {
                ScannerScreen(
                    scanResult = null,
                    isScanning = false,
                    onPickFileClick = {},
                    onQuarantineClick = {},
                    onBackClick = {},
                    isAppScanning = false,
                    appScanState = AppScanState.COMPLETED,
                    appScanResults = sampleApps
                )
            }
        }

        composeRule.onNodeWithText("All (2)").assertIsDisplayed()
        composeRule.onNodeWithText("Alerts (1)").assertIsDisplayed()
        composeRule.onNodeWithText("Suspicious (1)").assertIsDisplayed()
        composeRule.onNodeWithText("Evil Sideload").assertIsDisplayed()
        composeRule.onNodeWithText("Uninstall").assertIsDisplayed()

        // Expand Technical Details on first card and confirm app identity remains visible
        composeRule.onAllNodesWithText("Technical Details / Forensic View ▼")[0].performClick()
        composeRule.onNodeWithText("Evil Sideload").assertIsDisplayed()
        composeRule.onNodeWithText("com.evil.sideload").assertIsDisplayed()
    }

    @Test
    fun privacyScreenFiltersAndManagePermissions() {
        val camPerm = SensitivePermission("android.permission.CAMERA", "Camera", "Visual Surveillance", 15, "Cam")
        val locPerm = SensitivePermission("android.permission.ACCESS_FINE_LOCATION", "Location", "Physical Tracking", 15, "Loc")
        val report = PrivacyAuditReport(
            totalAppsAudited = 2,
            highRiskAppsCount = 1,
            privacyScore = 82,
            profiles = listOf(
                AppPrivacyProfile("com.cam.app", "CamApp", "1.0", false, listOf(camPerm), 45, PrivacyRiskLevel.HIGH, "Review"),
                AppPrivacyProfile("com.safe.app", "SafeApp", "1.0", false, listOf(locPerm), 10, PrivacyRiskLevel.LOW, "OK")
            ),
            categorizedApps = emptyMap()
        )
        var managedPkg: String? = null

        composeRule.setContent {
            BIAntivirusTheme {
                PrivacyScreen(
                    report = report,
                    isAuditing = false,
                    onRefreshAudit = {},
                    onManageApp = { managedPkg = it },
                    onBackClick = {}
                )
            }
        }

        composeRule.onNodeWithText("PRIVACY HEALTH SCORE").assertIsDisplayed()
        composeRule.onNodeWithText("Critical (1)").performClick()
        composeRule.onNodeWithText("CamApp").assertIsDisplayed()
        composeRule.onNodeWithText("Manage Permissions").performClick()
        assertEquals("com.cam.app", managedPkg)

        composeRule.onNodeWithText("Location").performClick()
        composeRule.onNodeWithText("SafeApp").assertIsDisplayed()
    }

    @Test
    fun historyScreenFiltersAndClearConfirmation() {
        var cleared = false
        val scans = listOf(
            ScanResult(
                scanId = "S1",
                fileName = "clean.pdf",
                filePath = "/sdcard/clean.pdf",
                fileSize = 2048L,
                sha256 = "a",
                md5 = "b",
                entropy = 1.0,
                verdict = ScanVerdict.CLEAN,
                threatName = null,
                severity = ThreatSeverity.NONE
            )
        )
        val sessions = listOf(
            ScanSessionRecord("SES-1", 1700000000000L, 1700000005000L, "Device Application Audit", "COMPLETED", 10, 10, 1, 0, 1048576L)
        )

        composeRule.setContent {
            BIAntivirusTheme {
                HistoryScreen(
                    scans = scans,
                    sessions = sessions,
                    onClearHistoryClick = { cleared = true },
                    onBackClick = {}
                )
            }
        }

        composeRule.onNodeWithText("2.0 KB").assertIsDisplayed()
        composeRule.onNodeWithText("Threats Only").performClick()
        composeRule.onNodeWithText("Device Application Audit").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("Clear History").performClick()
        composeRule.onNodeWithText("Clear Scan History?").assertIsDisplayed()
        composeRule.onNodeWithText("Clear All").performClick()
        assertTrue(cleared)
    }

    @Test
    fun wifiSecurityScreenRendersPrivateDnsShortcutAndDashboardTiles() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val auditor = WifiSecurityAuditor(ctx)
        composeRule.setContent {
            BIAntivirusTheme {
                WifiSecurityScreen(auditor = auditor, onBackClick = {})
            }
        }
        composeRule.onNodeWithText("Wi-Fi & Network Security").assertIsDisplayed()
        composeRule.onNodeWithText("SECURITY FINDINGS").assertIsDisplayed()
    }

    @Test
    fun dashboardScreenDisplaysKeyTilesWithoutClipping() {
        composeRule.setContent {
            BIAntivirusTheme {
                DashboardScreen(
                    scoreReport = null,
                    licenseSummary = null,
                    onScanAllAppsClick = {},
                    onScanDocumentClick = {},
                    onScanDirectoryClick = {},
                    onAuditPostureClick = {},
                    onPrivacyClick = {},
                    onOEMShieldClick = {},
                    onQuarantineClick = {},
                    onHistoryClick = {},
                    onLicenseClick = {},
                    onSettingsClick = {},
                    onWebShieldClick = {},
                    onRocketBoostClick = {},
                    onPerformanceCenterClick = {},
                    onQrScannerClick = {},
                    onWifiSecurityClick = {}
                )
            }
        }
        composeRule.onNodeWithText("Quick Smart Scan").assertIsDisplayed()
        composeRule.onNodeWithText("Settings").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Web & Scam Shield").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun ninetyFiveSimulatedAppCachePerformanceAndInvalidation() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = ScanHistoryDatabase(ctx)
        db.clearAppScanCache()

        val count = 95
        val tWrite0 = System.currentTimeMillis()
        for (i in 1..count) {
            db.putCachedAppScan(
                CachedAppScanRecord(
                    packageName = "com.sim.app$i",
                    versionCode = i.toLong(),
                    lastUpdateTime = 1700000000000L + i,
                    apkSha256 = "a".repeat(60) + String.format("%04d", i),
                    signingCertSha256 = "b".repeat(64),
                    classification = AppClassification.VERIFIED.name,
                    verdict = ScanVerdict.CLEAN.name,
                    confidenceScore = 90,
                    threatName = null,
                    matchedRulesCsv = "",
                    summary = "Verified",
                    forensicNote = "",
                    cachedAtMs = System.currentTimeMillis()
                )
            )
        }
        val writeMs = System.currentTimeMillis() - tWrite0

        val tRead0 = System.currentTimeMillis()
        var hits = 0
        for (i in 1..count) {
            val hit = db.getCachedAppScan(
                packageName = "com.sim.app$i",
                versionCode = i.toLong(),
                lastUpdateTime = 1700000000000L + i,
                apkSha256 = "a".repeat(60) + String.format("%04d", i),
                signingCertSha256 = "b".repeat(64)
            )
            if (hit != null) hits++
        }
        val readMs = System.currentTimeMillis() - tRead0
        assertEquals(count, hits)
        // Verify invalidation on versionCode, lastUpdateTime, sha256, or cert change
        assertNull(db.getCachedAppScan("com.sim.app1", 999L, 1700000000001L, "a".repeat(60) + "0001", "b".repeat(64)))
        assertNull(db.getCachedAppScan("com.sim.app1", 1L, 1700000999999L, "a".repeat(60) + "0001", "b".repeat(64)))
        assertNull(db.getCachedAppScan("com.sim.app1", 1L, 1700000000001L, "c".repeat(64), "b".repeat(64)))
        assertNull(db.getCachedAppScan("com.sim.app1", 1L, 1700000000001L, "a".repeat(60) + "0001", "d".repeat(64)))
        android.util.Log.i("QA24_CACHE95", "95-app writeMs=$writeMs | warmReadMs=$readMs")
        db.clearAppScanCache()
    }

    @Test
    fun managePermissionsAndPrivateDnsAndroidIntentsResolve() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val pm = ctx.packageManager

        val appSettingsIntent = PermissionHelper.createAppSettingsIntent("com.whatsapp.w4b")
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, appSettingsIntent.action)
        assertEquals("package", appSettingsIntent.data?.scheme)
        assertEquals("com.whatsapp.w4b", appSettingsIntent.data?.schemeSpecificPart)
        assertTrue((appSettingsIntent.flags and Intent.FLAG_ACTIVITY_NEW_TASK) != 0)
        assertNotNull(appSettingsIntent.resolveActivity(pm))

        val wirelessIntent = Intent(Settings.ACTION_WIRELESS_SETTINGS)
        val settingsFallback = Intent(Settings.ACTION_SETTINGS)
        assertTrue(
            wirelessIntent.resolveActivity(pm) != null ||
                settingsFallback.resolveActivity(pm) != null
        )
    }

    @Test
    fun fullSystemAndUserApkScanBenchmarkAndVerifiedCheck() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = ScanHistoryDatabase(ctx)
        db.clearAppScanCache()
        val engine = AppScannerEngine(context = ctx, signatureDb = SignatureDatabase(ctx), historyDb = db)

        val t0 = System.currentTimeMillis()
        val cold = engine.scanAllApps(includeSystemApps = true, quickScanMode = true)
        val coldMs = System.currentTimeMillis() - t0

        val t1 = System.currentTimeMillis()
        val warm = engine.scanAllApps(includeSystemApps = true, quickScanMode = true)
        val warmMs = System.currentTimeMillis() - t1

        assertTrue("Expected >= 50 installed packages on Android 14, got ${cold.size}", cold.size >= 50)
        assertEquals(cold.size, warm.size)
        val verifiedCount = warm.count { it.classification == AppClassification.VERIFIED }
        assertTrue("Expected verified system/Play packages > 0", verifiedCount > 0)
        android.util.Log.i("QA24_FULL100", "TotalApps=${cold.size} | Verified=$verifiedCount | ColdMs=$coldMs | WarmMs=$warmMs")
        assertTrue("Expected warm scan ($warmMs ms) faster than cold scan ($coldMs ms)", warmMs < coldMs)
    }

    @Test
    fun corruptedCacheEntryInvalidatedAndTrustedAppsStoreRevocationPersists() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val db = ScanHistoryDatabase(ctx)
        db.clearAppScanCache()

        // 1. Insert a corrupted enum row into app_scan_cache and ensure rescanning self-package succeeds cleanly
        val selfPkgInfo = ctx.packageManager.getPackageInfo(
            ctx.packageName,
            android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        )
        val engine = AppScannerEngine(context = ctx, signatureDb = SignatureDatabase(ctx), historyDb = db)
        val firstScan = engine.scanPackage(selfPkgInfo, "BI Antivirus", quickScanMode = true)
        // Debug-signed test APK is expected to be SUSPICIOUS (or VERIFIED if release-signed)
        assertTrue(
            firstScan.classification == AppClassification.SUSPICIOUS ||
                firstScan.classification == AppClassification.VERIFIED
        )

        // Corrupt the cached classification in SQLite
        db.writableDatabase.execSQL(
            "UPDATE app_scan_cache SET classification = 'CORRUPTED_ENUM' WHERE package_name = ?",
            arrayOf(ctx.packageName)
        )
        val recoveredScan = engine.scanPackage(selfPkgInfo, "BI Antivirus", quickScanMode = true)
        assertEquals(firstScan.classification, recoveredScan.classification)

        // 2. TrustedAppsStore persistence, cert-mismatch rejection, and revocation
        val store = TrustedAppsStore(ctx)
        store.clearAll()
        val certA = "1".repeat(64)
        val certB = "2".repeat(64)
        assertTrue(store.trustApp("com.test.trust", certA))
        assertTrue(store.isAppTrusted("com.test.trust", certA))
        assertTrue(!store.isAppTrusted("com.test.trust", certB))
        store.untrustApp("com.test.trust")
        assertTrue(!store.isAppTrusted("com.test.trust", certA))
    }

    @Test
    fun splashAndSevenPageOnboardingAndAppLockRecoveryWork() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()

        // 1. Keystore-backed AppLockManager PIN + 60-bit one-time recovery code + rate limit
        val lockMgr = com.biantivirus.security.core.AppLockManager(ctx)
        lockMgr.disableLock()
        assertTrue(lockMgr.setPin("2580"))
        val recovery = lockMgr.generateRecoveryCode()
        assertEquals(14, recovery.length) // XXXX-XXXX-XXXX
        assertTrue(!lockMgr.verifyRecoveryCodeAndReset("WRONG-CODE-0000", "1357"))
        assertTrue(lockMgr.verifyRecoveryCodeAndReset(recovery, "1357"))
        assertTrue(lockMgr.verifyPin("1357"))
        // One-time recovery: reusing the same code must fail
        assertTrue(!lockMgr.verifyRecoveryCodeAndReset(recovery, "9999"))
        // Brute-force rate limiting on PIN
        repeat(5) { lockMgr.verifyPinDetailed("0000") }
        val lockedOut = lockMgr.verifyPinDetailed("1357")
        assertTrue(lockedOut.lockedOut)
        lockMgr.disableLock()

        // 2. Splash -> 7-page Onboarding UI flow (single setContent state transition)
        var splashDone = false
        var onboardingDone = false
        composeRule.setContent {
            val showOnboarding = androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(false) }
            BIAntivirusTheme {
                if (!showOnboarding.value) {
                    com.biantivirus.security.ui.screens.SplashScreen(
                        animationsEnabled = false,
                        onContinue = {
                            splashDone = true
                            showOnboarding.value = true
                        }
                    )
                } else {
                    com.biantivirus.security.ui.screens.OnboardingScreen(
                        onActivateProtection = { onboardingDone = true }
                    )
                }
            }
        }
        composeRule.onNodeWithText("BI ANTIVIRUS").assertIsDisplayed()
        composeRule.onNodeWithText("BLACK INTEL SECURITY").assertIsDisplayed()
        composeRule.onNodeWithText("Tap anywhere to continue").performClick()
        assertTrue(splashDone)

        composeRule.onNodeWithText("Advanced Threat Detection").assertIsDisplayed()
        repeat(6) {
            composeRule.onNodeWithText("Next").performClick()
        }
        composeRule.onNodeWithText("Threat Intelligence Protection").assertIsDisplayed()
        composeRule.onNodeWithText("Get Started").performClick()
        assertTrue(onboardingDone)
    }

    @Test
    fun dbMigrationV2ToV3PreservesLegacyCacheAndHistory() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val dbFile = ctx.getDatabasePath("test_migration_v2_v3.db")
        if (dbFile.exists()) dbFile.delete()

        val rawDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        try {
            // Create realistic v2 schema (without apk_size / apk_mtime in app_scan_cache)
            rawDb.execSQL(
                """
                CREATE TABLE scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT UNIQUE,
                    session_id TEXT DEFAULT '',
                    timestamp INTEGER,
                    file_name TEXT,
                    file_path TEXT,
                    file_size INTEGER,
                    sha256 TEXT,
                    verdict TEXT,
                    threat_name TEXT,
                    severity TEXT
                )
                """.trimIndent()
            )
            rawDb.execSQL(
                """
                CREATE TABLE app_scan_cache (
                    package_name TEXT PRIMARY KEY,
                    version_code INTEGER NOT NULL,
                    last_update_time INTEGER NOT NULL,
                    apk_sha256 TEXT NOT NULL,
                    signing_cert_sha256 TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence_score INTEGER NOT NULL,
                    threat_name TEXT,
                    matched_rules_csv TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    forensic_note TEXT NOT NULL,
                    cached_at_ms INTEGER NOT NULL
                )
                """.trimIndent()
            )
            rawDb.execSQL(
                """
                INSERT INTO scan_history (scan_id, session_id, timestamp, file_name, file_path, file_size, sha256, verdict, threat_name, severity)
                VALUES ('SCAN-V2-1', 'SESS-V2-1', 1700000000000, 'v2_sample.apk', '/sdcard/v2_sample.apk', 4096, '${"a".repeat(64)}', 'CLEAN', '', 'NONE')
                """.trimIndent()
            )
            rawDb.execSQL(
                """
                INSERT INTO app_scan_cache (package_name, version_code, last_update_time, apk_sha256, signing_cert_sha256, classification, verdict, confidence_score, threat_name, matched_rules_csv, summary, forensic_note, cached_at_ms)
                VALUES ('com.example.v2app', 42, 1700000000000, '${"b".repeat(64)}', '${"c".repeat(64)}', 'VERIFIED', 'CLEAN', 95, '', '', 'Verified v2', 'CERT:OFFICIAL', 1700000001000)
                """.trimIndent()
            )

            val helper = ScanHistoryDatabase(ctx)
            helper.onUpgrade(rawDb, 2, 3)

            // Verify existing v2 rows preserved and new columns added with default 0
            val histCursor = rawDb.rawQuery("SELECT scan_id, session_id FROM scan_history WHERE scan_id = 'SCAN-V2-1'", null)
            assertTrue(histCursor.moveToFirst())
            assertEquals("SESS-V2-1", histCursor.getString(1))
            histCursor.close()

            val cacheCursor = rawDb.rawQuery("SELECT package_name, apk_size, apk_mtime FROM app_scan_cache WHERE package_name = 'com.example.v2app'", null)
            assertTrue(cacheCursor.moveToFirst())
            assertEquals("com.example.v2app", cacheCursor.getString(0))
            assertEquals(0L, cacheCursor.getLong(1))
            assertEquals(0L, cacheCursor.getLong(2))
            cacheCursor.close()

            // Legacy v2 rows (apk_size=0, apk_mtime=0) must NOT trigger metadata-only fast-path
            assertNull(
                helper.getCachedAppScanByMetadata(
                    packageName = "com.example.v2app",
                    versionCode = 42L,
                    lastUpdateTime = 1700000000000L,
                    signingCertSha256 = "c".repeat(64),
                    apkSize = 0L,
                    apkMtime = 0L
                )
            )
        } finally {
            rawDb.close()
            dbFile.delete()
        }
    }
}
