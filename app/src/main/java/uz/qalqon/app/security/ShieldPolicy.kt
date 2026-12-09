package uz.qalqon.app.security

/** Pure shield state policy, separately unit-testable without the Android runtime. */
object ShieldPolicy {
    enum class Level { BLUE, ORANGE, RED, GRAY }

    fun risk(verdict: Verdict, fromGooglePlay: Boolean): Int = when {
        verdict == Verdict.MALICIOUS -> 2
        verdict == Verdict.CLEAN -> 0
        // For official-store installs only an exact malicious-hash match elevates risk.
        fromGooglePlay -> 0
        verdict == Verdict.SUSPICIOUS || !fromGooglePlay -> 1
        else -> 0
    }

    /**
     * Deterministic 4-state shield priority:
     * 1. RED    — active dangerous threat (known malware or high-risk finding); never hidden even if guard is off.
     * 2. GRAY   — real-time guard is disabled, paused, missing permission, or disconnected (and no RED threat).
     * 3. ORANGE — guard is active, no RED threat, but suspicious/unverified findings exist, a scan has not
     *             completed yet, or the offline threat database was updated and needs a rescan.
     * 4. BLUE   — guard is active, scan completed on the current database, and zero active findings remain.
     */
    fun level(guardActive: Boolean, severity: Int, completeScan: Boolean,
              currentDatabase: Boolean): Level = when {
        severity >= 2 -> Level.RED
        !guardActive -> Level.GRAY
        severity > 0 -> Level.ORANGE
        !completeScan || !currentDatabase -> Level.ORANGE
        else -> Level.BLUE
    }

    fun dashboardLevel(status: Level, dangerous: Int, attention: Int): Level = when {
        dangerous > 0 || status == Level.RED -> Level.RED
        status == Level.GRAY -> Level.GRAY
        attention > 0 -> Level.ORANGE
        else -> status
    }

    /** After an app or APK file is removed, severity is recomputed from the remaining
     *  findings. It can only stay the same or go DOWN: a removal never raises an alert. */
    fun afterRemoval(current: Int, remainingRisks: Iterable<Int>): Int =
        minOf(current, remainingRisks.maxOrNull() ?: 0).coerceAtLeast(0)
}
