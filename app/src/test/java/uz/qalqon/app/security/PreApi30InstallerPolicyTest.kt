package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.File
import java.nio.file.Files

class PreApi30InstallerPolicyTest {

    private class MemoryStorage : QueueStorage {
        var data: String? = null
        override fun read(): String? = data
        override fun write(data: String): Boolean {
            this.data = data
            return true
        }
    }

    @Test
    fun api26To29NeverSkipsPostInstallScanEvenWhenInstallerPackageClaimsOfficialStore() {
        val verifiedStores = setOf("com.android.vending", "com.sec.android.app.samsungapps")
        for (sdk in 26..29) {
            for (store in verifiedStores) {
                assertFalse(
                    "API $sdk must NOT skip post-install scanning when getInstallerPackageName() returns $store",
                    OfficialAppStores.canSkipPostInstallScan(
                        sdkInt = sdk,
                        installingPackageName = store,
                        initiatingPackageName = null,
                        isVerifiedSystemPackage = { it in verifiedStores }
                    )
                )
                val decision = PostInstallScanPolicy.evaluate(
                    sdkInt = sdk,
                    isSystemApp = false,
                    alreadyScannedSameVersion = false,
                    installingPackageName = store,
                    initiatingPackageName = null,
                    isVerifiedSystemPackage = { it in verifiedStores }
                )
                assertTrue(decision.shouldScan)
                assertFalse(decision.skipHeuristicsAndDex)
            }
        }
    }

    @Test
    fun api30PlusKeepsInstallSourceInfoBehaviorUnchanged() {
        val verifiedStores = setOf("com.android.vending")
        for (sdk in 30..35) {
            val trusted = PostInstallScanPolicy.evaluate(
                sdkInt = sdk,
                isSystemApp = false,
                alreadyScannedSameVersion = false,
                installingPackageName = "com.android.vending",
                initiatingPackageName = "com.android.vending",
                isVerifiedSystemPackage = { it in verifiedStores }
            )
            assertTrue(trusted.shouldScan)
            assertTrue(trusted.skipHeuristicsAndDex)

            val shellSpoofed = PostInstallScanPolicy.evaluate(
                sdkInt = sdk,
                isSystemApp = false,
                alreadyScannedSameVersion = false,
                installingPackageName = "com.android.vending",
                initiatingPackageName = "com.android.shell",
                isVerifiedSystemPackage = { it in verifiedStores }
            )
            assertTrue(shellSpoofed.shouldScan)
            assertFalse(shellSpoofed.skipHeuristicsAndDex)
        }
    }

    @Test
    fun apiBelow30SkipsSystemAppsAndDeduplicatesByPackageAndLongVersionCode() {
        val tracker = PostInstallVersionTracker(MemoryStorage())
        val pkg = "com.example.userapp"

        // System apps are skipped post-install on API < 30 to keep device load low.
        val systemDecision = PostInstallScanPolicy.evaluate(
            sdkInt = 28,
            isSystemApp = true,
            alreadyScannedSameVersion = false,
            installingPackageName = "com.android.vending",
            initiatingPackageName = null,
            isVerifiedSystemPackage = { true }
        )
        assertFalse(systemDecision.shouldScan)

        // First install of version 100 -> must scan.
        assertFalse(tracker.hasScanned(pkg, versionCode = 100L, dbRevision = 5L))
        val firstInstall = PostInstallScanPolicy.evaluate(
            sdkInt = 28,
            isSystemApp = false,
            alreadyScannedSameVersion = tracker.hasScanned(pkg, 100L, 5L),
            installingPackageName = "com.android.vending",
            initiatingPackageName = null,
            isVerifiedSystemPackage = { true }
        )
        assertTrue(firstInstall.shouldScan)
        assertFalse(firstInstall.skipHeuristicsAndDex)

        // Mark version 100 scanned -> duplicate trigger for same version skips scanning.
        assertTrue(tracker.markScanned(pkg, versionCode = 100L, dbRevision = 5L))
        assertTrue(tracker.hasScanned(pkg, versionCode = 100L, dbRevision = 5L))
        val duplicateSameVersion = PostInstallScanPolicy.evaluate(
            sdkInt = 28,
            isSystemApp = false,
            alreadyScannedSameVersion = tracker.hasScanned(pkg, 100L, 5L),
            installingPackageName = "com.android.vending",
            initiatingPackageName = null,
            isVerifiedSystemPackage = { true }
        )
        assertFalse(duplicateSameVersion.shouldScan)

        // Updating to version 101 triggers a fresh scan.
        assertFalse(tracker.hasScanned(pkg, versionCode = 101L, dbRevision = 5L))
        val updatedVersion = PostInstallScanPolicy.evaluate(
            sdkInt = 28,
            isSystemApp = false,
            alreadyScannedSameVersion = tracker.hasScanned(pkg, 101L, 5L),
            installingPackageName = "com.android.vending",
            initiatingPackageName = null,
            isVerifiedSystemPackage = { true }
        )
        assertTrue(updatedVersion.shouldScan)

        // Uninstalling clears tracked version so reinstall scans again.
        assertTrue(tracker.remove(pkg))
        assertFalse(tracker.hasScanned(pkg, versionCode = 100L, dbRevision = 5L))
    }

    @Test
    fun adaptiveDexRunsOnlyWhenHighRiskPermissionsOrSuspiciousSignalsExist() {
        val dir = Files.createTempDirectory("qalqon_adaptive_dex").toFile()
        try {
            val classes = listOf(
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/test/Loader;",
                    insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                )
            )
            val methods = listOf(
                SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "loadClass"),
                SyntheticDexBuilder.MethodRefSpec("Ljava/lang/reflect/Method;", "invoke")
            )
            val apk = File(dir, "base.apk")
            SyntheticDexBuilder.writeApk(apk, dexEntries = mapOf("classes.dex" to SyntheticDexBuilder.build(classes, methods)))

            // Benign permission set: adaptive DEX does NOT run, keeping load low on old devices.
            assertFalse(HeuristicPolicy.needsAdaptiveDex(true, false, setOf("android.permission.INTERNET")))
            val benign = ScanEngine.scanPackageApks(
                label = "com.example.benign",
                apkFiles = listOf(apk),
                inspectCodePatterns = true,
                applyRiskHeuristics = true,
                isSideload = true,
                forceDexInspection = false,
                hashFile = { "a".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo("com.example.benign", setOf("android.permission.INTERNET"), false)
                }
            ).result
            assertEquals(Verdict.UNKNOWN, benign.verdict)
            assertFalse(benign.reasons.any { it.contains("DEX invoked API categories") || it.contains("Dynamic DEX") })

            // High-risk permission set: adaptive DEX DOES run and detects dynamic DEX + reflection.
            assertTrue(HeuristicPolicy.needsAdaptiveDex(true, false, setOf("android.permission.REQUEST_INSTALL_PACKAGES")))
            val risky = ScanEngine.scanPackageApks(
                label = "com.example.risky",
                apkFiles = listOf(apk),
                inspectCodePatterns = true,
                applyRiskHeuristics = true,
                isSideload = true,
                forceDexInspection = false,
                hashFile = { "b".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo("com.example.risky", setOf("android.permission.REQUEST_INSTALL_PACKAGES"), false)
                }
            ).result
            assertEquals(Verdict.SUSPICIOUS, risky.verdict)
            assertTrue(risky.reasons.any { it.contains("Dynamic DEX code loading") })
        } finally {
            dir.deleteRecursively()
        }
    }
}
