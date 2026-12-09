package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ZipBombProtectionTest {

    private fun buildSimpleZip(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { z ->
            for ((name, data) in entries) {
                z.putNextEntry(ZipEntry(name))
                z.write(data)
                z.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun validMinimalApkBytes(): ByteArray {
        val dex = SyntheticDexBuilder.build(
            classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/example/Clean;", insns = listOf(0x000e))),
            methods = emptyList()
        )
        return buildSimpleZip(
            listOf(
                "AndroidManifest.xml" to ByteArray(0), // replaced when manifest needed via provider
                "classes.dex" to dex,
                "assets/empty.marker" to ByteArray(0)
            )
        )
    }

    private fun patchCentralDirectoryOverlappingOffsets(zipBytes: ByteArray, secondOffsetOverride: Int? = null): ByteArray {
        val copy = zipBytes.copyOf()
        var eocdPos = -1
        for (i in copy.size - 22 downTo 0) {
            if (copy[i] == 0x50.toByte() && copy[i + 1] == 0x4B.toByte() &&
                copy[i + 2] == 0x05.toByte() && copy[i + 3] == 0x06.toByte()
            ) {
                eocdPos = i
                break
            }
        }
        assertTrue("EOCD not found", eocdPos >= 0)
        val eocd = ByteBuffer.wrap(copy, eocdPos, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
        val totalEntries = eocd.getShort(10).toInt() and 0xFFFF
        val cdOffset = eocd.getInt(16)
        assertTrue("Need at least 2 CD entries", totalEntries >= 2)

        var pos = cdOffset
        var firstLocalOff = 0
        for (idx in 0 until totalEntries) {
            val hb = ByteBuffer.wrap(copy, pos, 46).slice().order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(0x02014B50, hb.getInt(0))
            val nameLen = hb.getShort(28).toInt() and 0xFFFF
            val extraLen = hb.getShort(30).toInt() and 0xFFFF
            val commentLen = hb.getShort(32).toInt() and 0xFFFF
            if (idx == 0) {
                firstLocalOff = hb.getInt(42)
            } else if (idx == 1) {
                hb.putInt(42, secondOffsetOverride ?: firstLocalOff)
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        return copy
    }

    @Test
    fun rejectsNonApkOuterBombInSplitArchiveStreamInsteadOfDrainingSilently() {
        val hugeJunk = ByteArray(2 * 1024 * 1024) { 0x41 }
        val splitStreamBytes = buildSimpleZip(
            listOf(
                "assets/bomb.bin" to hugeJunk,
                "base.apk" to validMinimalApkBytes()
            )
        )
        val res = SplitArchiveScanner.scanSplitArchiveStream(
            input = splitStreamBytes.inputStream(),
            label = "outer_bomb.apks",
            allowLargeFiles = false,
            maxCompressionRatio = 10L
        )
        assertEquals(Verdict.UNKNOWN, res.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, res.coverage)
        assertTrue(res.primaryReason().contains("zip-bomb", ignoreCase = true))
    }

    @Test
    fun rejectsNonDexInnerBombInApkStreamAndSplitArchiveFile() {
        val hugeAsset = ByteArray(2 * 1024 * 1024) { 0x42 }
        val apkBombBytes = buildSimpleZip(
            listOf(
                "classes.dex" to SyntheticDexBuilder.build(
                    classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/example/A;", insns = listOf(0x000e))),
                    methods = emptyList()
                ),
                "assets/payload.bin" to hugeAsset
            )
        )
        val streamRes = SplitArchiveScanner.scanApkStream(
            input = apkBombBytes.inputStream(),
            label = "inner_bomb.apk",
            allowLargeFiles = false,
            maxCompressionRatio = 10L
        )
        assertEquals(ScanCoverage.NOT_ANALYZED, streamRes.coverage)
        assertTrue(streamRes.primaryReason().contains("zip-bomb", ignoreCase = true))

        val dir = Files.createTempDirectory("qalqon_inner_bomb").toFile()
        try {
            val splitFile = File(dir, "inner_bomb.apks")
            splitFile.writeBytes(buildSimpleZip(listOf("base.apk" to apkBombBytes)))
            val splitRes = SplitArchiveScanner.scanSplitArchiveFile(
                file = splitFile,
                maxCompressionRatio = 10L
            )
            assertEquals(ScanCoverage.NOT_ANALYZED, splitRes.coverage)
            assertTrue(splitRes.primaryReason().contains("zip-bomb", ignoreCase = true))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rejectsMultiEntrySubThresholdCumulativeRatioBomb() {
        // Each entry is 256 KB (< 1 MB per-entry ratio threshold), 16 entries total = 4 MB compressed to ~10 KB.
        val chunk = ByteArray(256 * 1024) { 0x43 }
        val entries = ArrayList<Pair<String, ByteArray>>()
        for (i in 0 until 16) {
            entries.add("assets/part_$i.bin" to chunk)
        }
        val bombApk = buildSimpleZip(entries)
        val streamRes = SplitArchiveScanner.scanApkStream(
            input = bombApk.inputStream(),
            label = "cumulative_bomb.apk",
            allowLargeFiles = false
        )
        assertEquals(ScanCoverage.NOT_ANALYZED, streamRes.coverage)
        assertTrue(streamRes.primaryReason().contains("zip-bomb", ignoreCase = true))
    }

    @Test
    fun detectsOverlappingLocalHeaderZipBombBeforeManifestOrDecompression() {
        val dir = Files.createTempDirectory("qalqon_overlap_bomb").toFile()
        try {
            val rawZip = buildSimpleZip(
                listOf(
                    "a.bin" to ByteArray(64) { 0x41 },
                    "b.bin" to ByteArray(64) { 0x42 }
                )
            )
            // Duplicate offset (Fifield style)
            val dupOffsetFile = File(dir, "dup_overlap.apk")
            dupOffsetFile.writeBytes(patchCentralDirectoryOverlappingOffsets(rawZip, secondOffsetOverride = 0))
            assertTrue(SplitArchiveScanner.inspectZipCentralDirectory(dupOffsetFile).zipBomb)

            // Partial overlap inside first entry payload
            val partialOverlapFile = File(dir, "partial_overlap.apk")
            partialOverlapFile.writeBytes(patchCentralDirectoryOverlappingOffsets(rawZip, secondOffsetOverride = 12))
            assertTrue(SplitArchiveScanner.inspectZipCentralDirectory(partialOverlapFile).zipBomb)

            var manifestCalled = false
            val downloadedRes = ScanEngine.scanDownloadedFileInternal(
                file = dupOffsetFile,
                manifestProvider = {
                    manifestCalled = true
                    null
                }
            )
            assertFalse("Manifest parser must not run on overlapping zip-bomb", manifestCalled)
            assertEquals(ScanCoverage.NOT_ANALYZED, downloadedRes.coverage)
            assertTrue(downloadedRes.primaryReason().contains("zip-bomb", ignoreCase = true))

            // Authoritative SHA-256 malware match still escalates even on zip-bomb APK
            val bombSha = ScanEngine.sha256(dupOffsetFile)!!
            val maliciousRes = ScanEngine.scanDownloadedFileInternal(
                file = dupOffsetFile,
                matchHash = { sha -> if (sha == bombSha) ThreatStore.MatchSource.DROIDWARE else ThreatStore.MatchSource.NONE }
            )
            assertEquals(Verdict.MALICIOUS, maliciousRes.verdict)

            val splitOverlapFile = File(dir, "overlap.apks")
            splitOverlapFile.writeBytes(patchCentralDirectoryOverlappingOffsets(rawZip, secondOffsetOverride = 0))
            val splitRes = SplitArchiveScanner.scanSplitArchiveFile(splitOverlapFile)
            assertEquals(ScanCoverage.NOT_ANALYZED, splitRes.coverage)
            assertTrue(splitRes.primaryReason().contains("zip-bomb", ignoreCase = true))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun installedSideloadWithZipBombDexStillFlagsManifestHeuristicsSafely() {
        val dir = Files.createTempDirectory("qalqon_installed_bomb").toFile()
        try {
            val rawZip = buildSimpleZip(
                listOf(
                    "AndroidManifest.xml" to ByteArray(32) { 0x01 },
                    "classes.dex" to ByteArray(256) { 0x41 }
                )
            )
            val overlapApk = File(dir, "installed_bomb.apk")
            overlapApk.writeBytes(patchCentralDirectoryOverlappingOffsets(rawZip, secondOffsetOverride = 0))

            val detail = ScanEngine.scanPackageApks(
                label = "com.evil.bombed",
                apkFiles = listOf(overlapApk),
                inspectCodePatterns = true,
                applyRiskHeuristics = true,
                isSideload = true,
                corruptAsNotScanned = false,
                hashFile = { "f".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo(
                        packageName = "com.evil.bombed",
                        requestedPermissions = setOf("android.permission.SEND_SMS"),
                        hasAccessibilityService = false
                    )
                }
            )
            assertEquals(Verdict.SUSPICIOUS, detail.result.verdict)
            assertTrue(detail.result.primaryReason().startsWith("High-risk:"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun safStreamDistinguishesSizeLimitFromZipBombAndAllowsValidEmptyMarkers() {
        // Streaming size limit exceeded when allowLargeFiles = false
        val validBytes = validMinimalApkBytes()
        val sizeBlocked = SplitArchiveScanner.scanApkStream(
            input = validBytes.inputStream(),
            label = "oversized.apk",
            allowLargeFiles = false,
            defaultMaxBytes = 128L
        )
        assertEquals(ScanCoverage.NOT_ANALYZED, sizeBlocked.coverage)
        assertTrue(sizeBlocked.primaryReason().contains("150 MB", ignoreCase = true))

        // Valid archive with empty 0-byte marker entries passes inspectZipCentralDirectory cleanly
        val dir = Files.createTempDirectory("qalqon_valid_markers").toFile()
        try {
            val validApk = File(dir, "valid_markers.apk")
            validApk.writeBytes(validBytes)
            val precheck = SplitArchiveScanner.inspectZipCentralDirectory(validApk)
            assertFalse(precheck.encrypted)
            assertFalse(precheck.zipBomb)
            assertFalse(precheck.entryLimitExceeded)
        } finally {
            dir.deleteRecursively()
        }
    }
}
