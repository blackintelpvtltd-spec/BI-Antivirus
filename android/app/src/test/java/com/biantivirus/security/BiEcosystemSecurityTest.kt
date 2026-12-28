package com.biantivirus.security

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.biantivirus.security.core.AppClassification
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.core.TrustedCertificateAllowlist
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.model.ThreatSignature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BiEcosystemSecurityTest {

    private val biOfficialCert = "246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917"

    @Test
    fun `trusted BI ecosystem package with verified developer cert is VERIFIED`() {
        val engine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            certHistoryLookup = { listOf(biOfficialCert) }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.biantivirus.security"
            versionName = "2.8.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "BI Antivirus")
        assertEquals(AppClassification.VERIFIED, res.classification)
        assertEquals(ScanVerdict.CLEAN, res.verdict)
        assertFalse(res.showUninstallAction)
        assertTrue(res.evidence.any { it.contains("CERT:OFFICIAL_PUBLISHER_VERIFIED") })
    }

    @Test
    fun `impersonated BI package with unexpected signing certificate is rejected as MALICIOUS`() {
        val forgedCert = "f".repeat(64)
        val engine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            certHistoryLookup = { listOf(forgedCert) }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.biantivirus.security"
            versionName = "2.8.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "Fake BI Antivirus")
        assertEquals(AppClassification.MALICIOUS, res.classification)
        assertEquals(ScanVerdict.THREAT_DETECTED, res.verdict)
        assertTrue(res.showUninstallAction)
        assertTrue(res.matchedRules.any { it.contains("SIG:REPACKAGED_CLONE_CERT_MISMATCH") })
    }

    @Test
    fun `modified BI APK matching malware signature hash is flagged MALICIOUS even with BI package name`() {
        val tempApk = File.createTempFile("bi_modified_", ".apk")
        try {
            tempApk.writeBytes("tampered-bi-apk-bytes".toByteArray())
            val digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(tempApk.readBytes())
                .joinToString("") { "%02x".format(it) }

            val sigDb = SignatureDatabase()
            sigDb.addSignature(
                ThreatSignature(
                    id = "BI-TEST-MOD-1",
                    name = "Trojan.AndroidOS.TamperedBI",
                    family = "Trojan",
                    severity = ThreatSeverity.CRITICAL,
                    sha256 = digest,
                    md5 = "",
                    description = "Modified test APK"
                )
            )
            val engine = AppScannerEngine(
                signatureDb = sigDb,
                certHistoryLookup = { listOf(biOfficialCert) }
            )
            val pkg = PackageInfo().apply {
                packageName = "com.biantivirus.security"
                versionName = "2.8.0"
                applicationInfo = ApplicationInfo().apply {
                    sourceDir = tempApk.absolutePath
                    targetSdkVersion = 34
                }
            }
            val res = engine.scanPackage(pkg, "BI Antivirus")
            assertEquals(AppClassification.MALICIOUS, res.classification)
            assertEquals(ScanVerdict.THREAT_DETECTED, res.verdict)
        } finally {
            tempApk.delete()
        }
    }

    @Test
    fun `unknown third-party package is never blindly trusted even if signed with BI cert`() {
        assertTrue(TrustedCertificateAllowlist.getTrustedSignersForPackage("com.unknown.thirdparty").isEmpty())
        val engine = AppScannerEngine(
            signatureDb = SignatureDatabase(),
            certHistoryLookup = { listOf(biOfficialCert) }
        )
        val pkg = PackageInfo().apply {
            packageName = "com.unknown.thirdparty"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply { targetSdkVersion = 34 }
        }
        val res = engine.scanPackage(pkg, "Unknown App")
        assertEquals(AppClassification.UNKNOWN, res.classification)
        assertTrue(res.classification != AppClassification.VERIFIED)
    }
}
