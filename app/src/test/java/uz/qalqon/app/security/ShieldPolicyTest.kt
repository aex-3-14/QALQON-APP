package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Test

class ShieldPolicyTest {

    @Test fun dashboardCombinesStoredStatusWithAppAndFileFindings() {
        for (status in ShieldPolicy.Level.entries) {
            assertEquals(status, ShieldPolicy.dashboardLevel(status, 0, 0))
            assertEquals(ShieldPolicy.Level.RED, ShieldPolicy.dashboardLevel(status, 1, 2))
        }
        assertEquals(ShieldPolicy.Level.RED, ShieldPolicy.dashboardLevel(ShieldPolicy.Level.RED, 0, 1))
        assertEquals(ShieldPolicy.Level.GRAY, ShieldPolicy.dashboardLevel(ShieldPolicy.Level.GRAY, 0, 1))
        assertEquals(ShieldPolicy.Level.ORANGE, ShieldPolicy.dashboardLevel(ShieldPolicy.Level.BLUE, 0, 1))
    }

    @Test
    fun redThreatAlwaysWinsEvenWhenGuardIsDisabledOrScanIncomplete() {
        assertEquals(
            ShieldPolicy.Level.RED,
            ShieldPolicy.level(guardActive = true, severity = 2, completeScan = true, currentDatabase = true)
        )
        assertEquals(
            ShieldPolicy.Level.RED,
            ShieldPolicy.level(guardActive = false, severity = 2, completeScan = false, currentDatabase = false)
        )
    }

    @Test
    fun grayShowsWhenGuardDisabledAndNoRedThreatExists() {
        assertEquals(
            ShieldPolicy.Level.GRAY,
            ShieldPolicy.level(guardActive = false, severity = 0, completeScan = true, currentDatabase = true)
        )
        assertEquals(
            ShieldPolicy.Level.GRAY,
            ShieldPolicy.level(guardActive = false, severity = 1, completeScan = true, currentDatabase = true)
        )
        assertEquals(
            ShieldPolicy.Level.GRAY,
            ShieldPolicy.level(guardActive = false, severity = 0, completeScan = false, currentDatabase = false)
        )
    }

    @Test
    fun orangeShowsWhenGuardActiveWithSuspiciousFindingsOrIncompleteScanOrUpdatedDb() {
        assertEquals(
            ShieldPolicy.Level.ORANGE,
            ShieldPolicy.level(guardActive = true, severity = 1, completeScan = true, currentDatabase = true)
        )
        assertEquals(
            ShieldPolicy.Level.ORANGE,
            ShieldPolicy.level(guardActive = true, severity = 0, completeScan = false, currentDatabase = true)
        )
        assertEquals(
            ShieldPolicy.Level.ORANGE,
            ShieldPolicy.level(guardActive = true, severity = 0, completeScan = true, currentDatabase = false)
        )
    }

    @Test
    fun blueShowsWhenGuardActiveCleanScanCompleteAndDatabaseCurrent() {
        assertEquals(
            ShieldPolicy.Level.BLUE,
            ShieldPolicy.level(guardActive = true, severity = 0, completeScan = true, currentDatabase = true)
        )
    }

    @Test
    fun afterRemovalClearsSeverityDownToZeroWhenAllDangerousAndSuspiciousAppsAreDeleted() {
        val afterDangerousDeleted = ShieldPolicy.afterRemoval(current = 2, remainingRisks = listOf(1, 0, 0))
        assertEquals(1, afterDangerousDeleted)

        val afterAllDeleted = ShieldPolicy.afterRemoval(current = afterDangerousDeleted, remainingRisks = listOf(0, 0))
        assertEquals(0, afterAllDeleted)

        val afterEmpty = ShieldPolicy.afterRemoval(current = 2, remainingRisks = emptyList())
        assertEquals(0, afterEmpty)

        // Shield must immediately transition back to BLUE once severity reaches 0.
        assertEquals(
            ShieldPolicy.Level.BLUE,
            ShieldPolicy.level(guardActive = true, severity = afterAllDeleted, completeScan = true, currentDatabase = true)
        )
    }

    @Test
    fun riskClassificationHandlesCleanOfficialStoreSideloadAndMalicious() {
        assertEquals(2, ShieldPolicy.risk(Verdict.MALICIOUS, fromGooglePlay = true))
        assertEquals(2, ShieldPolicy.risk(Verdict.MALICIOUS, fromGooglePlay = false))
        assertEquals(0, ShieldPolicy.risk(Verdict.CLEAN, fromGooglePlay = false))
        assertEquals(0, ShieldPolicy.risk(Verdict.UNKNOWN, fromGooglePlay = true))
        assertEquals(0, ShieldPolicy.risk(Verdict.SUSPICIOUS, fromGooglePlay = true))
        assertEquals(1, ShieldPolicy.risk(Verdict.UNKNOWN, fromGooglePlay = false))
        assertEquals(1, ShieldPolicy.risk(Verdict.SUSPICIOUS, fromGooglePlay = false))
    }
}
