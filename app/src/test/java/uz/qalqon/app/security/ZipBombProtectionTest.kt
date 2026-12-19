package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Random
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
        assertEquals(Verdict.SUSPICIOUS, res.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, res.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, res.primaryReason())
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
        assertEquals(Verdict.SUSPICIOUS, streamRes.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, streamRes.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, streamRes.primaryReason())

        val dir = Files.createTempDirectory("qalqon_inner_bomb").toFile()
        try {
            val splitFile = File(dir, "inner_bomb.apks")
            splitFile.writeBytes(buildSimpleZip(listOf("base.apk" to apkBombBytes)))
            val splitRes = SplitArchiveScanner.scanSplitArchiveFile(
                file = splitFile,
                maxCompressionRatio = 10L
            )
            assertEquals(Verdict.SUSPICIOUS, splitRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, splitRes.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, splitRes.primaryReason())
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
        assertEquals(Verdict.SUSPICIOUS, streamRes.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, streamRes.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, streamRes.primaryReason())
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
            assertEquals(Verdict.SUSPICIOUS, downloadedRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, downloadedRes.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, downloadedRes.primaryReason())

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
            assertEquals(Verdict.SUSPICIOUS, splitRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, splitRes.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, splitRes.primaryReason())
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

    private fun buildSyntheticZip64WithUncompressedSize(
        declaredUncompressed: Long,
        useZip64Eocd: Boolean
    ): ByteArray {
        val nameBytes = "bomb.bin".toByteArray(Charsets.UTF_8)
        val payload = ByteArray(16) { 0x41 }
        val lfh = ByteBuffer.allocate(30 + nameBytes.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x04034B50)
            putShort(45)
            putShort(0)
            putShort(8) // deflate
            putShort(0); putShort(0)
            putInt(0)
            putInt(payload.size)
            putInt(if (declaredUncompressed > 0xFFFFFFFFL || declaredUncompressed < 0L) -1 else declaredUncompressed.toInt())
            putShort(nameBytes.size.toShort())
            putShort(0)
            put(nameBytes)
        }.array()

        val cdOffset = lfh.size + payload.size
        val z64Extra = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001)
            putShort(8)
            putLong(declaredUncompressed)
        }.array()
        val cd = ByteBuffer.allocate(46 + nameBytes.size + z64Extra.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x02014B50)
            putShort(45); putShort(45)
            putShort(0); putShort(8)
            putShort(0); putShort(0)
            putInt(0)
            putInt(payload.size)
            putInt(-1) // 0xFFFFFFFF sentinel -> read ZIP64 extra
            putShort(nameBytes.size.toShort())
            putShort(z64Extra.size.toShort())
            putShort(0)
            putShort(0); putShort(0); putInt(0)
            putInt(0) // localOffset
            put(nameBytes)
            put(z64Extra)
        }.array()

        val out = ByteArrayOutputStream()
        out.write(lfh)
        out.write(payload)
        out.write(cd)
        if (useZip64Eocd) {
            val z64EocdOff = cdOffset.toLong() + cd.size
            val z64Eocd = ByteBuffer.allocate(56).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x06064B50)
                putLong(44L)
                putShort(45); putShort(45)
                putInt(0); putInt(0)
                putLong(1L); putLong(1L)
                putLong(cd.size.toLong())
                putLong(cdOffset.toLong())
            }.array()
            val z64Loc = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x07064B50)
                putInt(0)
                putLong(z64EocdOff)
                putInt(1)
            }.array()
            out.write(z64Eocd)
            out.write(z64Loc)
        }
        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x06054B50)
            putShort(0); putShort(0)
            putShort(if (useZip64Eocd) -1 else 1)
            putShort(if (useZip64Eocd) -1 else 1)
            putInt(if (useZip64Eocd) -1 else cd.size)
            putInt(if (useZip64Eocd) -1 else cdOffset)
            putShort(0)
        }.array()
        out.write(eocd)
        return out.toByteArray()
    }

    @Test
    fun benignIncompressibleArchiveExceedingUncompressedCapIsNotFlaggedAsZipBomb() {
        val randomBytes = ByteArray(1536 * 1024)
        Random(42L).nextBytes(randomBytes) // incompressible (~1:1 ratio)
        val dir = Files.createTempDirectory("qalqon_benign_large").toFile()
        try {
            val splitFile = File(dir, "benign_large.apks")
            val apkBytes = validMinimalApkBytes()
            splitFile.writeBytes(buildSimpleZip(listOf("base.apk" to apkBytes, "assets/data.bin" to randomBytes)))

            val splitRes = SplitArchiveScanner.scanSplitArchiveFile(
                file = splitFile,
                maxTotalInflatedOverride = 512L * 1024L
            )
            assertEquals(Verdict.UNKNOWN, splitRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, splitRes.coverage)
            assertTrue(SplitArchiveScanner.isNotScannedReason(splitRes.primaryReason()))
            assertFalse(splitRes.primaryReason().contains("zip-bomb", ignoreCase = true))

            val zipStreamBytes = buildSimpleZip(listOf("data.bin" to randomBytes))
            val zipRes = SplitArchiveScanner.scanZipArchiveStream(
                input = zipStreamBytes.inputStream(),
                label = "benign_large.zip",
                maxTotalInflatedOverride = 512L * 1024L
            )
            assertEquals(Verdict.UNKNOWN, zipRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, zipRes.coverage)
            assertTrue(SplitArchiveScanner.isNotScannedReason(zipRes.primaryReason()))
            assertFalse(zipRes.primaryReason().contains("zip-bomb", ignoreCase = true))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun detectsZip64DeclaredBombInCentralDirectoryAndDownloadScan() {
        val dir = Files.createTempDirectory("qalqon_zip64_bomb").toFile()
        try {
            val extraOnly = File(dir, "zip64_extra.apk").apply {
                writeBytes(buildSyntheticZip64WithUncompressedSize(5L * 1024 * 1024 * 1024, useZip64Eocd = false))
            }
            val pre1 = SplitArchiveScanner.inspectZipCentralDirectory(extraOnly)
            assertTrue(pre1.zipBomb)
            val res1 = ScanEngine.scanDownloadedFileInternal(extraOnly)
            assertEquals(Verdict.SUSPICIOUS, res1.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, res1.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, res1.primaryReason())

            val fullZ64 = File(dir, "zip64_full.apk").apply {
                writeBytes(buildSyntheticZip64WithUncompressedSize(8L * 1024 * 1024 * 1024, useZip64Eocd = true))
            }
            val pre2 = SplitArchiveScanner.inspectZipCentralDirectory(fullZ64)
            assertTrue(pre2.zipBomb)
            val res2 = ScanEngine.scanDownloadedFileInternal(fullZ64)
            assertEquals(Verdict.SUSPICIOUS, res2.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, res2.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, res2.primaryReason())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun detectsOverlappingOffsetsZipBombInStreamingApkAndZipScans() {
        val rawZip = buildSimpleZip(
            listOf(
                "a.bin" to ByteArray(64) { 0x41 },
                "b.bin" to ByteArray(64) { 0x42 }
            )
        )
        val overlapStreamBytes = patchCentralDirectoryOverlappingOffsets(rawZip, secondOffsetOverride = 0)

        val apkRes = SplitArchiveScanner.scanApkStream(
            input = overlapStreamBytes.inputStream(),
            label = "overlap_stream.apk"
        )
        assertEquals(Verdict.SUSPICIOUS, apkRes.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, apkRes.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, apkRes.primaryReason())

        val zipRes = SplitArchiveScanner.scanZipArchiveStream(
            input = overlapStreamBytes.inputStream(),
            label = "overlap_stream.zip"
        )
        assertEquals(Verdict.SUSPICIOUS, zipRes.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, zipRes.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, zipRes.primaryReason())
    }

    @Test
    fun detectsRecursiveNestedZipBombAndFanout() {
        // 4 levels deep exceeding MAX_NESTING_DEPTH (= 3) with >= 4 nested archives -> zip-bomb
        var nested = buildSimpleZip(listOf("payload.txt" to ByteArray(2048) { 0x41 }))
        for (layer in 1..4) {
            nested = buildSimpleZip(listOf("layer_$layer.zip" to nested, "sibling_$layer.zip" to nested))
        }
        val res = SplitArchiveScanner.scanZipArchiveStream(
            input = nested.inputStream(),
            label = "nested_bomb.zip"
        )
        assertEquals(Verdict.SUSPICIOUS, res.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, res.coverage)
        assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, res.primaryReason())
    }

    @Test
    fun scanZipArchiveStreamInspectsApksInZipEncryptedZipAndCleanZip() {
        val innerApk = validMinimalApkBytes()
        val innerSha = MessageDigest.getInstance("SHA-256").digest(innerApk)
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }

        // 1. APK inside a ZIP archive matches known malware hash
        val zipWithApk = buildSimpleZip(listOf("folder/evil.apk" to innerApk, "readme.txt" to "hi".toByteArray()))
        val apkHit = SplitArchiveScanner.scanZipArchiveStream(
            input = zipWithApk.inputStream(),
            label = "bundle.zip",
            matchHash = { sha -> if (sha == innerSha) ThreatStore.MatchSource.DROIDWARE else ThreatStore.MatchSource.NONE }
        )
        assertEquals(Verdict.MALICIOUS, apkHit.verdict)

        // 2. APK inside a nested ZIP inside a ZIP archive matches known malware hash
        val outerNestedZip = buildSimpleZip(listOf("inner/archive.zip" to zipWithApk))
        val nestedHit = SplitArchiveScanner.scanZipArchiveStream(
            input = outerNestedZip.inputStream(),
            label = "outer.zip",
            matchHash = { sha -> if (sha == innerSha) ThreatStore.MatchSource.DROIDWARE else ThreatStore.MatchSource.NONE }
        )
        assertEquals(Verdict.MALICIOUS, nestedHit.verdict)

        // 3. Encrypted ZIP returns Not scanned
        val baseZip = buildSimpleZip(listOf("secret.txt" to "hello".toByteArray())).copyOf()
        val cdIdx = baseZip.indices.first { i ->
            i + 3 < baseZip.size && baseZip[i] == 0x50.toByte() && baseZip[i + 1] == 0x4B.toByte() &&
                baseZip[i + 2] == 0x01.toByte() && baseZip[i + 3] == 0x02.toByte()
        }
        val lfhIdx = baseZip.indices.first { i ->
            i + 3 < baseZip.size && baseZip[i] == 0x50.toByte() && baseZip[i + 1] == 0x4B.toByte() &&
                baseZip[i + 2] == 0x03.toByte() && baseZip[i + 3] == 0x04.toByte()
        }
        baseZip[cdIdx + 8] = (baseZip[cdIdx + 8].toInt() or 0x01).toByte()
        baseZip[lfhIdx + 6] = (baseZip[lfhIdx + 6].toInt() or 0x01).toByte()
        val encRes = SplitArchiveScanner.scanZipArchiveStream(
            input = baseZip.inputStream(),
            label = "encrypted.zip"
        )
        assertEquals(Verdict.UNKNOWN, encRes.verdict)
        assertEquals(ScanCoverage.NOT_ANALYZED, encRes.coverage)
        assertTrue(encRes.primaryReason().contains("encrypted", ignoreCase = true))

        // 4. Clean non-APK ZIP completes cleanly with FULL coverage and SHA-256
        val cleanZip = buildSimpleZip(listOf("docs/notes.txt" to "clean archive content".toByteArray()))
        val cleanRes = SplitArchiveScanner.scanZipArchiveStream(
            input = cleanZip.inputStream(),
            label = "clean.zip"
        )
        assertEquals(Verdict.UNKNOWN, cleanRes.verdict)
        assertEquals(ScanCoverage.FULL, cleanRes.coverage)
        assertEquals(SplitArchiveScanner.REASON_CLEAN_NON_APK_ZIP, cleanRes.primaryReason())
        assertNotNull(cleanRes.sha256)
    }
}
