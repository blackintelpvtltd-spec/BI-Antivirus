package com.biantivirus.security.storage

import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict

interface ScanHistoryStore {
    fun getRecentScans(limit: Int = 50): List<ScanResult>
    fun getScanSessions(limit: Int = 50): List<ScanSessionRecord>
    fun clearHistory(): Int
}

data class HistoryUiSnapshot(
    val scans: List<ScanResult> = emptyList(),
    val sessions: List<ScanSessionRecord> = emptyList(),
    val isClearing: Boolean = false,
    val lastError: String? = null
) {
    val threatScans: List<ScanResult>
        get() = scans.filter {
            it.verdict == ScanVerdict.THREAT_DETECTED ||
                it.verdict == ScanVerdict.SUSPICIOUS ||
                it.verdict == ScanVerdict.CAUTION
        }
}

/**
 * Coordinates reactive Scan History & Clear History state with transactional store operations,
 * preventing stale UI lists, rapid repeated clear races, and unhandled DB errors.
 */
class HistoryStateManager(private val store: ScanHistoryStore) {
    @Volatile
    var snapshot: HistoryUiSnapshot = HistoryUiSnapshot()
        private set

    fun refresh(): HistoryUiSnapshot {
        return try {
            val scans = store.getRecentScans()
            val sessions = store.getScanSessions()
            snapshot = snapshot.copy(scans = scans, sessions = sessions, lastError = null)
            snapshot
        } catch (e: Exception) {
            snapshot = snapshot.copy(lastError = e.message ?: "Unable to load scan history.")
            snapshot
        }
    }

    fun clear(): Pair<Boolean, HistoryUiSnapshot> {
        if (snapshot.isClearing) {
            return false to snapshot
        }
        snapshot = snapshot.copy(isClearing = true, lastError = null)
        return try {
            store.clearHistory()
            val scans = store.getRecentScans()
            val sessions = store.getScanSessions()
            snapshot = HistoryUiSnapshot(scans = scans, sessions = sessions, isClearing = false, lastError = null)
            true to snapshot
        } catch (e: Exception) {
            snapshot = snapshot.copy(isClearing = false, lastError = e.message ?: "Unable to clear scan history.")
            false to snapshot
        }
    }
}
