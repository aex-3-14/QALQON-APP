package uz.qalqon.app.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanMemoryGuardTest {

    private val mib = 1024L * 1024L

    @Test
    fun allowsDetailedScanWhenSystemRamAndHeapAreHealthy() {
        val assessment = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 512L * mib,
                systemThresholdBytes = 64L * mib,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 64L * mib,
                heapMaxBytes = 256L * mib
            )
        )
        assertTrue(assessment.allowDetailedScan)
        assertFalse(assessment.criticalMemory)
    }

    @Test
    fun blocksDetailedScanWhenOsReportsLowMemory() {
        val assessment = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 256L * mib,
                systemThresholdBytes = 64L * mib,
                systemLowMemory = true,
                isLowRamDevice = false,
                heapUsedBytes = 32L * mib,
                heapMaxBytes = 256L * mib
            )
        )
        assertFalse(assessment.allowDetailedScan)
        assertTrue(assessment.criticalMemory)
        assertTrue(assessment.reason.contains("low system memory", ignoreCase = true))
    }

    @Test
    fun blocksDetailedScanAtOrBelowOsThreshold() {
        val assessment = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 140L * mib,
                systemThresholdBytes = 140L * mib,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 32L * mib,
                heapMaxBytes = 256L * mib
            )
        )
        assertFalse(assessment.allowDetailedScan)
        assertTrue(assessment.criticalMemory)
        assertTrue(assessment.reason.contains("OS low-memory threshold", ignoreCase = true))
    }

    @Test
    fun enforcesNormalAndLowRamSystemAvailThresholds() {
        val normalBlocked = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 100L * mib,
                systemThresholdBytes = 32L * mib,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 32L * mib,
                heapMaxBytes = 256L * mib
            )
        )
        assertFalse(normalBlocked.allowDetailedScan)
        assertTrue(normalBlocked.criticalMemory)

        val lowRamAllowed = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 96L * mib,
                systemThresholdBytes = 32L * mib,
                systemLowMemory = false,
                isLowRamDevice = true,
                heapUsedBytes = 64L * mib,
                heapMaxBytes = 96L * mib
            )
        )
        assertTrue(lowRamAllowed.allowDetailedScan)
        assertFalse(lowRamAllowed.criticalMemory)

        val lowRamBlockedBySystem = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 48L * mib,
                systemThresholdBytes = 24L * mib,
                systemLowMemory = false,
                isLowRamDevice = true,
                heapUsedBytes = 32L * mib,
                heapMaxBytes = 96L * mib
            )
        )
        assertFalse(lowRamBlockedBySystem.allowDetailedScan)
        assertTrue(lowRamBlockedBySystem.criticalMemory)

        val lowRamBlockedByHeap = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 96L * mib,
                systemThresholdBytes = 24L * mib,
                systemLowMemory = false,
                isLowRamDevice = true,
                heapUsedBytes = 80L * mib,
                heapMaxBytes = 96L * mib
            )
        )
        assertFalse(lowRamBlockedByHeap.allowDetailedScan)
        assertTrue(lowRamBlockedByHeap.criticalMemory)
    }

    @Test
    fun blocksDetailedScanWhenJvmHeapPercentageOrHeadroomIsCritical() {
        val highPercent = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 512L * mib,
                systemThresholdBytes = 64L * mib,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 440L * mib,
                heapMaxBytes = 512L * mib // 85% used even though 72 MiB headroom remains
            )
        )
        assertFalse(highPercent.allowDetailedScan)
        assertTrue(highPercent.criticalMemory)

        val lowHeadroom = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = 512L * mib,
                systemThresholdBytes = 64L * mib,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 88L * mib,
                heapMaxBytes = 128L * mib // 68% used, 40 MiB < 48 MiB required
            )
        )
        assertFalse(lowHeadroom.allowDetailedScan)
        assertTrue(lowHeadroom.criticalMemory)
    }

    @Test
    fun failsOpenOnUnavailableSystemMemoryInfoWhenHeapIsHealthy() {
        val assessment = ScanMemoryGuard.evaluate(
            ScanMemoryGuard.Snapshot(
                systemAvailBytes = -1L,
                systemThresholdBytes = -1L,
                systemLowMemory = false,
                isLowRamDevice = false,
                heapUsedBytes = 40L * mib,
                heapMaxBytes = 256L * mib
            )
        )
        assertTrue(assessment.allowDetailedScan)
        assertFalse(assessment.criticalMemory)
    }
}
