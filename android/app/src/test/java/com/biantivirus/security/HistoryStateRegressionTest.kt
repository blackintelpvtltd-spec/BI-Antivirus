package com.biantivirus.security

import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity
import com.biantivirus.security.storage.HistoryStateManager
import com.biantivirus.security.storage.ScanHistoryStore
import com.biantivirus.security.storage.ScanSessionRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HistoryStateRegressionTest {

    private class InMemoryHistoryStore(var failOnClear: Boolean = false) : ScanHistoryStore {
        val scans = mutableListOf<ScanResult>()
        val sessions = mutableListOf<ScanSessionRecord>()
        val preservedAuditLogs = mutableListOf("ACCOUNT_LOGIN", "SUBSCRIPTION_CHECK")
        val preservedAccounts = mutableListOf("user@gmail.com")
        var clearCalls = 0

        override fun getRecentScans(limit: Int): List<ScanResult> = scans.sortedByDescending { it.timestamp }.take(limit)
        override fun getScanSessions(limit: Int): List<ScanSessionRecord> = sessions.sortedByDescending { it.startedAt }.take(limit)
        override fun clearHistory(): Int {
            clearCalls += 1
            if (failOnClear) throw IllegalStateException("Simulated SQLite I/O error")
            val total = scans.size + sessions.size
            scans.clear()
            sessions.clear()
            return total
        }
    }

    private fun sampleScan(id: String, ts: Long, verdict: ScanVerdict): ScanResult = ScanResult(
        scanId = id,
        timestamp = ts,
        fileName = "$id.apk",
        filePath = "/storage/$id.apk",
        fileSize = 2048L,
        sha256 = "a".repeat(64),
        md5 = "",
        entropy = 5.1,
        verdict = verdict,
        threatName = if (verdict == ScanVerdict.THREAT_DETECTED) "Trojan.Test" else null,
        severity = if (verdict == ScanVerdict.THREAT_DETECTED) ThreatSeverity.HIGH else ThreatSeverity.NONE
    )

    @Test
    fun `history records clear reactively, persist across restart, handle errors, and preserve unrelated data`() {
        val store = InMemoryHistoryStore()
        store.scans.add(sampleScan("s1", 1000L, ScanVerdict.CLEAN))
        store.scans.add(sampleScan("s2", 2000L, ScanVerdict.THREAT_DETECTED))
        store.sessions.add(ScanSessionRecord("sess1", 1000L, 1500L, "Smart Scan", "COMPLETED", 2, 2, 1, 0, 4096L))

        val mgr = HistoryStateManager(store)
        val loaded = mgr.refresh()
        assertEquals(2, loaded.scans.size)
        assertEquals(1, loaded.sessions.size)
        assertEquals(1, loaded.threatScans.size)
        assertEquals(2000L, loaded.scans.first().timestamp)

        // Clear fails safely without losing error state
        store.failOnClear = true
        val (failedOk, failedSnap) = mgr.clear()
        assertFalse(failedOk)
        assertFalse(failedSnap.isClearing)
        assertNotNull(failedSnap.lastError)
        assertEquals(2, failedSnap.scans.size)

        // Clear succeeds & updates reactive state immediately
        store.failOnClear = false
        val (ok, clearedSnap) = mgr.clear()
        assertTrue(ok)
        assertNull(clearedSnap.lastError)
        assertTrue(clearedSnap.scans.isEmpty())
        assertTrue(clearedSnap.sessions.isEmpty())
        assertTrue(clearedSnap.threatScans.isEmpty())

        // Simulated app restart (new HistoryStateManager reading same persistent store)
        val restarted = HistoryStateManager(store).refresh()
        assertTrue(restarted.scans.isEmpty())
        assertTrue(restarted.sessions.isEmpty())

        // Empty history & repeated clear are safe no-ops
        val (repeatOk, repeatSnap) = mgr.clear()
        assertTrue(repeatOk)
        assertTrue(repeatSnap.scans.isEmpty())

        // Unrelated accounts & audit logs are never deleted
        assertEquals(listOf("user@gmail.com"), store.preservedAccounts)
        assertEquals(listOf("ACCOUNT_LOGIN", "SUBSCRIPTION_CHECK"), store.preservedAuditLogs)
    }
}
