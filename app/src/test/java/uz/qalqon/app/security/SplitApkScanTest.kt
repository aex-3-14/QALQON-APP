package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.File
import java.nio.file.Files

class SplitApkScanTest {

    @Test
    fun maliciousSplitApkHashEscalatesEvenWhenBaseApkIsClean() {
        val dir = Files.createTempDirectory("qalqon_split_hash").toFile()
        try {
            val base = File(dir, "base.apk")
            val split = File(dir, "split_config.arm64_v8a.apk")
            val cleanDex = SyntheticDexBuilder.build(
                classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/app/Main;", insns = listOf(0x000e))),
                methods = emptyList()
            )
            SyntheticDexBuilder.writeApk(base, dexEntries = mapOf("classes.dex" to cleanDex))
            SyntheticDexBuilder.writeApk(split, includeManifest = false)

            val baseSha = "1".repeat(64)
            val splitSha = "2".repeat(64)
            val hashedFiles = mutableListOf<String>()

            val detail = ScanEngine.scanPackageApks(
                label = "com.example.splitapp",
                apkFiles = listOf(base, split),
                inspectCodePatterns = false,
                applyRiskHeuristics = false,
                hashFile = { file ->
                    hashedFiles += file.name
                    if (file.name == base.name) baseSha else splitSha
                },
                matchHash = { sha ->
                    if (sha == splitSha) ThreatStore.MatchSource.MALWAREBAZAAR else ThreatStore.MatchSource.NONE
                }
            )

            assertEquals(listOf("base.apk", "split_config.arm64_v8a.apk"), hashedFiles)
            assertEquals(Verdict.MALICIOUS, detail.result.verdict)
            assertEquals(splitSha, detail.result.sha256)
            assertTrue(detail.inspected)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun mergesDexFindingsAndCrossSplitInheritanceAcrossBaseAndSplitApks() {
        val dir = Files.createTempDirectory("qalqon_split_dex").toFile()
        try {
            val base = File(dir, "base.apk")
            val splitCode = File(dir, "split_feature.apk")
            val splitResources = File(dir, "split_config.xxhdpi.apk")

            // Base defines BaseAcc : AccessibilityService and invokes process-exec.
            val baseDex = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/split/BaseAcc;",
                        superDesc = "Landroid/accessibilityservice/AccessibilityService;",
                        insns = listOf(0x006e, 0, 0, 0x000e)
                    )
                ),
                methods = listOf(SyntheticDexBuilder.MethodRefSpec("Ljava/lang/Runtime;", "exec"))
            )
            // Split defines SubAcc : BaseAcc and calls SubAcc.performGlobalAction + DexClassLoader.
            val splitDex = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/split/SubAcc;",
                        superDesc = "Lcom/split/BaseAcc;",
                        insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                    )
                ),
                methods = listOf(
                    SyntheticDexBuilder.MethodRefSpec("Lcom/split/SubAcc;", "performGlobalAction"),
                    SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "findClass")
                )
            )
            SyntheticDexBuilder.writeApk(base, dexEntries = mapOf("classes.dex" to baseDex))
            SyntheticDexBuilder.writeApk(splitCode, includeManifest = false, dexEntries = mapOf("classes.dex" to splitDex))
            // Resource split has no classes.dex; must not mark DEX analysis failed.
            SyntheticDexBuilder.writeApk(splitResources, includeManifest = false)

            val detail = ScanEngine.scanPackageApks(
                label = "com.example.splitmerged",
                apkFiles = listOf(base, splitCode, splitResources),
                inspectCodePatterns = true,
                applyRiskHeuristics = true,
                isSideload = true,
                forceDexInspection = false,
                hashFile = { f ->
                    when (f.name) {
                        base.name -> "a".repeat(64)
                        splitCode.name -> "b".repeat(64)
                        else -> "c".repeat(64)
                    }
                },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo(
                        packageName = "com.example.splitmerged",
                        requestedPermissions = setOf("android.permission.REQUEST_INSTALL_PACKAGES"),
                        hasAccessibilityService = true
                    )
                }
            )

            assertEquals(Verdict.SUSPICIOUS, detail.result.verdict)
            assertEquals(ScanCoverage.FULL, detail.result.coverage)
            assertEquals(3, detail.apkHashes.size)
            assertTrue(detail.result.reasons.any { it.contains("Inherited sensitive API calls") })
            assertTrue(detail.result.reasons.any { it.contains("accessibility-control") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun collectApkFilesDeduplicatesSplitsAndPlacesBaseFirst() {
        val files = ScanEngine.collectApkFiles(
            "/data/app/base.apk",
            arrayOf("/data/app/split_a.apk", "/data/app/base.apk", "/data/app/split_a.apk", " ", "/data/app/split_b.apk")
        )
        assertEquals(listOf("base.apk", "split_a.apk", "split_b.apk"), files.map { it.name })
    }
}
