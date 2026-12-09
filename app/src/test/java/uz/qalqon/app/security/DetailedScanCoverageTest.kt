package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Test

class DetailedScanCoverageTest {

    @Test
    fun detailedScanWithoutOptionalStoragePermissionIsFullCoverageWhenAppsCheckedCleanly() {
        val coverage = DeviceScanner.computeOverallCoverage(
            scanInstalled = true,
            systemOnly = false,
            appsEmpty = false,
            includeSharedFiles = true,
            includeFiles = false,
            cancelled = false,
            skipped = 0,
            pending = false,
            notAnalyzed = 0,
            appsChecked = 42,
            filesChecked = 0
        )
        assertEquals(ScanCoverage.FULL, coverage)
    }

    @Test
    fun storageOnlyScanWithoutStoragePermissionIsNotAnalyzed() {
        val coverage = DeviceScanner.computeOverallCoverage(
            scanInstalled = false,
            systemOnly = false,
            appsEmpty = true,
            includeSharedFiles = true,
            includeFiles = false,
            cancelled = false,
            skipped = 0,
            pending = false,
            notAnalyzed = 0,
            appsChecked = 0,
            filesChecked = 0
        )
        assertEquals(ScanCoverage.NOT_ANALYZED, coverage)
    }

    @Test
    fun detailedScanWithSkippedOrCancelledFilesRemainsPartial() {
        val skippedCov = DeviceScanner.computeOverallCoverage(
            scanInstalled = true,
            systemOnly = false,
            appsEmpty = false,
            includeSharedFiles = true,
            includeFiles = true,
            cancelled = false,
            skipped = 2,
            pending = false,
            notAnalyzed = 0,
            appsChecked = 40,
            filesChecked = 5
        )
        assertEquals(ScanCoverage.PARTIAL, skippedCov)

        val cancelledCov = DeviceScanner.computeOverallCoverage(
            scanInstalled = true,
            systemOnly = false,
            appsEmpty = false,
            includeSharedFiles = true,
            includeFiles = false,
            cancelled = true,
            skipped = 0,
            pending = false,
            notAnalyzed = 0,
            appsChecked = 10,
            filesChecked = 0
        )
        assertEquals(ScanCoverage.PARTIAL, cancelledCov)
    }

    @Test
    fun historyVerdictLogsScanDoneForCompletedCleanDetailedScanEvenIfPartialCoverage() {
        val base = DeviceScanner.Summary(
            installedChecked = 40,
            fileApksChecked = 3,
            warnings = 0,
            unknown = 43,
            skipped = 1,
            sharedStorageIncluded = true,
            cancelled = false,
            issues = emptyList(),
            coverage = ScanCoverage.PARTIAL,
            mode = ManualScanWorker.MODE_DETAILED
        )
        assertEquals("SCAN_DONE", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_DETAILED, base))

        val cancelled = base.copy(cancelled = true)
        assertEquals("SCAN_PARTIAL", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_DETAILED, cancelled))

        val notAnalyzed = base.copy(installedChecked = 0, fileApksChecked = 0, coverage = ScanCoverage.NOT_ANALYZED)
        assertEquals("SCAN_PARTIAL", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_DETAILED, notAnalyzed))

        val warnings = base.copy(warnings = 1, suspiciousCount = 1)
        assertEquals("SCAN_WARNINGS", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_DETAILED, warnings))

        val threats = base.copy(warnings = 1, maliciousCount = 1)
        assertEquals("SCAN_THREATS", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_DETAILED, threats))

        val normalPartial = base.copy(mode = ManualScanWorker.MODE_NORMAL)
        assertEquals("SCAN_PARTIAL", ManualScanWorker.historyVerdict(ManualScanWorker.MODE_NORMAL, normalPartial))
    }
}
