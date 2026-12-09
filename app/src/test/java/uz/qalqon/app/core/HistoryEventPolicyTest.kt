package uz.qalqon.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.HeuristicPolicy
import uz.qalqon.app.security.ScanCoverage
import uz.qalqon.app.security.Verdict

class HistoryEventPolicyTest {

    @Test
    fun postInstallHidesRoutineCleanSystemAppUpdates() {
        val record = HistoryEventPolicy.forPostInstall(
            appName = "Google Play Store",
            pkg = "com.android.vending",
            verdict = Verdict.UNKNOWN,
            reason = "System app; no confirmed malicious hash match",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = true,
            playSource = false,
            sourceStore = "",
            group = "system"
        )
        assertNull(record)
    }

    @Test
    fun postInstallAlwaysRecordsMaliciousSystemAndOfficialStoreApps() {
        val systemMalicious = HistoryEventPolicy.forPostInstall(
            appName = "System Component",
            pkg = "com.example.sys",
            verdict = Verdict.MALICIOUS,
            reason = "Exact APK fingerprint matches bundled MalwareBazaar malicious database",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = true,
            playSource = false,
            sourceStore = "",
            group = "malicious"
        )
        assertNotNull(systemMalicious)
        assertEquals("MALICIOUS", systemMalicious!!.verdict)
        assertEquals("System Component", systemMalicious.title)

        val playMalicious = HistoryEventPolicy.forPostInstall(
            appName = "Fake Wallet",
            pkg = "com.example.wallet",
            verdict = Verdict.MALICIOUS,
            reason = "Exact APK fingerprint matches bundled Droidware malicious database",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "malicious"
        )
        assertNotNull(playMalicious)
        assertEquals("MALICIOUS", playMalicious!!.verdict)
    }

    @Test
    fun postInstallAlwaysRecordsScanFailuresRegardlessOfSource() {
        val systemFailure = HistoryEventPolicy.forPostInstall(
            appName = "Android Services",
            pkg = "android.ext.services",
            verdict = Verdict.UNKNOWN,
            reason = "Installed APK not readable",
            inspected = false,
            coverage = ScanCoverage.NOT_ANALYZED,
            systemApp = true,
            playSource = false,
            sourceStore = "",
            group = "system"
        )
        assertNotNull(systemFailure)
        assertEquals("APP_SCAN_FAILED", systemFailure!!.verdict)

        val systemPartialSplitFailure = HistoryEventPolicy.forPostInstall(
            appName = "Google Play Store",
            pkg = "com.android.vending",
            verdict = Verdict.UNKNOWN,
            reason = "Installed APK not readable",
            inspected = true,
            coverage = ScanCoverage.PARTIAL,
            systemApp = true,
            playSource = false,
            sourceStore = "",
            group = "system"
        )
        assertNotNull(systemPartialSplitFailure)
        assertEquals("APP_SCAN_FAILED", systemPartialSplitFailure!!.verdict)

        val officialFailure = HistoryEventPolicy.forPostInstall(
            appName = "Dr. Driving",
            pkg = "com.ansangha.drjb",
            verdict = Verdict.UNKNOWN,
            reason = "Could not calculate APK SHA-256",
            inspected = false,
            coverage = ScanCoverage.NOT_ANALYZED,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "play"
        )
        assertNotNull(officialFailure)
        assertEquals("APP_SCAN_FAILED", officialFailure!!.verdict)
    }

    @Test
    fun postInstallRecordsVerifiedOfficialStoreInstallWithRealNameAndStore() {
        val record = HistoryEventPolicy.forPostInstall(
            appName = "Dr. Driving",
            pkg = "com.ansangha.drjb",
            verdict = Verdict.UNKNOWN,
            reason = "No exact hash match; not proof of safety",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "play"
        )
        assertNotNull(record)
        assertEquals("Dr. Driving", record!!.title)
        assertEquals("APP_OFFICIAL_CLEAN", record.verdict)
        assertEquals("Official store: Google Play Store", record.detail)

        val resolved = HistoryEventPolicy.resolve(record.title, record.verdict, record.detail)
        assertEquals(HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN, resolved.kind)
        assertEquals("Dr. Driving", resolved.displayTitle)
        assertEquals("Google Play Store", resolved.officialStore)
    }

    @Test
    fun postInstallHidesRoutineCleanOfficialStoreUpdatesButLogsThreatsFailuresAndSideloadUpdates() {
        val cleanUpdate = HistoryEventPolicy.forPostInstall(
            appName = "Payme",
            pkg = "uz.dida.payme",
            verdict = Verdict.UNKNOWN,
            reason = "No exact hash match; not proof of safety",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "play",
            isUpdate = true
        )
        assertNull(cleanUpdate)

        val maliciousUpdate = HistoryEventPolicy.forPostInstall(
            appName = "Payme",
            pkg = "uz.dida.payme",
            verdict = Verdict.MALICIOUS,
            reason = "Exact APK fingerprint matches bundled MalwareBazaar malicious database",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "malicious",
            isUpdate = true
        )
        assertNotNull(maliciousUpdate)
        assertEquals("MALICIOUS", maliciousUpdate!!.verdict)

        val failedUpdate = HistoryEventPolicy.forPostInstall(
            appName = "Payme",
            pkg = "uz.dida.payme",
            verdict = Verdict.UNKNOWN,
            reason = "Installed APK not readable",
            inspected = false,
            coverage = ScanCoverage.NOT_ANALYZED,
            systemApp = false,
            playSource = true,
            sourceStore = "Google Play Store",
            group = "play",
            isUpdate = true
        )
        assertNotNull(failedUpdate)
        assertEquals("APP_SCAN_FAILED", failedUpdate!!.verdict)

        val sideloadOverlayUpdate = HistoryEventPolicy.forPostInstall(
            appName = "Floating Notes",
            pkg = "com.example.floating",
            verdict = Verdict.UNKNOWN,
            reason = "Overlay permission requested: this app can ask to appear over other apps. Review before granting.",
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = false,
            sourceStore = "",
            group = "review",
            isUpdate = true
        )
        assertNotNull(sideloadOverlayUpdate)
        assertEquals("APP_REVIEW", sideloadOverlayUpdate!!.verdict)
    }

    @Test
    fun postInstallAndManualApkOverlayAppsRecordAsReviewNeeded() {
        val overlayReason = "Overlay permission requested: this app can ask to appear over other apps. Review before granting."
        val postInstall = HistoryEventPolicy.forPostInstall(
            appName = "Floating Notes",
            pkg = "com.example.floating",
            verdict = Verdict.UNKNOWN,
            reason = overlayReason,
            inspected = true,
            coverage = ScanCoverage.FULL,
            systemApp = false,
            playSource = false,
            sourceStore = "",
            group = "review"
        )
        assertNotNull(postInstall)
        assertEquals("APP_REVIEW", postInstall!!.verdict)
        assertEquals("Floating Notes", postInstall.title)

        val manualApk = HistoryEventPolicy.forManualApkScan(
            label = "com.example.floating",
            sha256 = "0".repeat(64),
            verdict = Verdict.UNKNOWN,
            reasons = listOf(overlayReason)
        )
        assertEquals("APP_REVIEW", manualApk.verdict)

        val entry = AppVerdictStore.Entry(
            pkg = "com.example.floating",
            name = "Floating Notes",
            verdict = Verdict.UNKNOWN,
            playSource = false,
            reason = overlayReason,
            updateTime = 1L,
            checkedAt = 1L,
            inspected = true,
            dbRevision = 1L
        )
        assertEquals("review", entry.group)
        assertTrue(HeuristicPolicy.overlayRisk(true, setOf("android.permission.SYSTEM_ALERT_WINDOW")))
    }

    @Test
    fun legacyHistoryEntriesAreCorrectedUsingVerifiedMetadata() {
        // Legacy official-store install recorded as raw package + UNKNOWN
        val drDrivingMeta = HistoryEventPolicy.AppMetadata(
            label = "Dr. Driving",
            systemApp = false,
            officialStore = "Google Play Store",
            inspected = true
        )
        val playEvent = HistoryEventPolicy.resolve(
            source = "com.ansangha.drjb",
            rawVerdict = "UNKNOWN",
            detail = "No exact hash match; not proof of safety",
            meta = drDrivingMeta
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN, playEvent.kind)
        assertEquals("Dr. Driving", playEvent.displayTitle)
        assertEquals("Google Play Store", playEvent.officialStore)

        // Legacy routine clean system-app updates are hidden
        val vendingEvent = HistoryEventPolicy.resolve(
            source = "com.android.vending",
            rawVerdict = "UNKNOWN",
            detail = "System app; no confirmed malicious hash match",
            meta = HistoryEventPolicy.AppMetadata("Google Play Store", systemApp = true, officialStore = "", inspected = true)
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.HIDE, vendingEvent.kind)

        val extServicesEvent = HistoryEventPolicy.resolve(
            source = "android.ext.services",
            rawVerdict = "UNKNOWN",
            detail = "System app; no confirmed malicious hash match",
            meta = null
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.HIDE, extServicesEvent.kind)

        // Legacy system-app scan failure is NEVER hidden
        val failedSystemEvent = HistoryEventPolicy.resolve(
            source = "android.ext.services",
            rawVerdict = "UNKNOWN",
            detail = "System app; no confirmed malicious hash match",
            meta = HistoryEventPolicy.AppMetadata("Android Services Library", systemApp = true, officialStore = "", inspected = false)
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED, failedSystemEvent.kind)

        // Legacy post-install error is ALWAYS displayed as scan failure
        val errorEvent = HistoryEventPolicy.resolve(
            source = "com.example.broken",
            rawVerdict = "UNKNOWN",
            detail = "Post-install scan could not access APK",
            meta = HistoryEventPolicy.AppMetadata("Broken App", systemApp = false, officialStore = "", inspected = false)
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED, errorEvent.kind)
        assertEquals("Broken App", errorEvent.displayTitle)

        // Legacy sideload requesting SYSTEM_ALERT_WINDOW that previously fell through overlayOnly
        val legacyOverlay = HistoryEventPolicy.resolve(
            source = "com.example.overlay",
            rawVerdict = "UNKNOWN",
            detail = "Requests SYSTEM_ALERT_WINDOW (+10 heuristic)",
            meta = HistoryEventPolicy.AppMetadata("Overlay Helper", systemApp = false, officialStore = "", inspected = true)
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.APP_REVIEW, legacyOverlay.kind)
        assertEquals("Overlay Helper", legacyOverlay.displayTitle)
    }

    @Test
    fun nonAppHistoryEventsRemainUntouched() {
        val scan = HistoryEventPolicy.resolve("Phone scan", "SCAN_DONE", "Installed 40; warnings 0")
        assertEquals(HistoryEventPolicy.ResolvedKind.OTHER, scan.kind)

        val installer = HistoryEventPolicy.resolve("Installer", "UNKNOWN", "Could not dismiss the installer window")
        assertEquals(HistoryEventPolicy.ResolvedKind.OTHER, installer.kind)

        val paused = HistoryEventPolicy.resolve("Scanning and website protection", "PAUSED", "Paused for 5 minutes")
        assertEquals(HistoryEventPolicy.ResolvedKind.OTHER, paused.kind)
    }
}
