package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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

class SplitArchiveScannerTest {

    private fun buildBinaryManifest(
        packageName: String,
        permissions: List<String> = emptyList(),
        hasAccessibilityService: Boolean = false
    ): ByteArray {
        val strings = ArrayList<String>()
        val resIds = ArrayList<Int>()
        fun addString(value: String, resId: Int = 0): Int {
            val existing = strings.indexOf(value)
            if (existing >= 0) return existing
            strings.add(value)
            resIds.add(resId)
            return strings.lastIndex
        }

        // Put resource-backed attribute names first so resourceMap aligns cleanly.
        val nameAttrIdx = addString("name", 0x01010003)
        val permAttrIdx = addString("permission", 0x01010006)
        val packageAttrIdx = addString("package", 0)
        val pkgValIdx = addString(packageName)
        val manifestTagIdx = addString("manifest")
        val usesPermTagIdx = addString("uses-permission")
        val serviceTagIdx = addString("service")
        val accValIdx = addString("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val permValIndices = permissions.map { addString(it) }

        // Build UTF-8 string pool chunk.
        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((idx, s) in strings.withIndex()) {
            offsets[idx] = poolData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            poolData.write(s.length and 0x7F)
            poolData.write(utf8.size and 0x7F)
            poolData.write(utf8)
            poolData.write(0)
        }
        while (poolData.size() % 4 != 0) poolData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + poolData.size()
        val poolChunk = ByteArray(poolSize)
        val pb = ByteBuffer.wrap(poolChunk).order(ByteOrder.LITTLE_ENDIAN)
        pb.putShort(0, 0x0001) // RES_STRING_POOL_TYPE
        pb.putShort(2, 28)
        pb.putInt(4, poolSize)
        pb.putInt(8, strings.size)
        pb.putInt(12, 0) // styleCount
        pb.putInt(16, 0x0100) // FLAG_UTF8
        pb.putInt(20, stringsStart)
        pb.putInt(24, 0)
        for (i in offsets.indices) pb.putInt(28 + i * 4, offsets[i])
        poolData.toByteArray().copyInto(poolChunk, stringsStart)

        // Build resource map chunk.
        val resMapSize = 8 + resIds.size * 4
        val resMapChunk = ByteArray(resMapSize)
        val rb = ByteBuffer.wrap(resMapChunk).order(ByteOrder.LITTLE_ENDIAN)
        rb.putShort(0, 0x0180)
        rb.putShort(2, 8)
        rb.putInt(4, resMapSize)
        for (i in resIds.indices) rb.putInt(8 + i * 4, resIds[i])

        fun startTagChunk(tagIdx: Int, attrs: List<Pair<Int, Int>>): ByteArray {
            val size = 36 + attrs.size * 20
            val buf = ByteArray(size)
            val b = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
            b.putShort(0, 0x0102)
            b.putShort(2, 16)
            b.putInt(4, size)
            b.putInt(8, 1) // lineNumber
            b.putInt(12, -1) // comment
            b.putInt(16, -1) // ns
            b.putInt(20, tagIdx)
            b.putShort(24, 20) // attrStart
            b.putShort(26, 20) // attrSize
            b.putShort(28, attrs.size.toShort())
            for ((i, attr) in attrs.withIndex()) {
                val aOff = 36 + i * 20
                b.putInt(aOff, -1)
                b.putInt(aOff + 4, attr.first)
                b.putInt(aOff + 8, attr.second)
                b.putInt(aOff + 12, (0x03 shl 24) or 8)
                b.putInt(aOff + 16, attr.second)
            }
            return buf
        }

        val body = ByteArrayOutputStream()
        body.write(poolChunk)
        body.write(resMapChunk)
        body.write(startTagChunk(manifestTagIdx, listOf(packageAttrIdx to pkgValIdx)))
        for (permIdx in permValIndices) {
            body.write(startTagChunk(usesPermTagIdx, listOf(nameAttrIdx to permIdx)))
        }
        if (hasAccessibilityService) {
            body.write(startTagChunk(serviceTagIdx, listOf(permAttrIdx to accValIdx)))
        }
        val bodyBytes = body.toByteArray()
        val totalSize = 8 + bodyBytes.size
        val full = ByteArray(totalSize)
        val hb = ByteBuffer.wrap(full).order(ByteOrder.LITTLE_ENDIAN)
        hb.putShort(0, 0x0003) // RES_XML_TYPE
        hb.putShort(2, 8)
        hb.putInt(4, totalSize)
        bodyBytes.copyInto(full, 8)
        return full
    }

    private fun buildApkBytes(manifestBytes: ByteArray?, dexEntries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            if (manifestBytes != null) {
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(manifestBytes)
                zip.closeEntry()
            }
            for ((name, bytes) in dexEntries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
            if (dexEntries.isEmpty()) {
                zip.putNextEntry(ZipEntry("resources.arsc"))
                zip.write(byteArrayOf(1, 2, 3, 4))
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun writeSplitArchive(archive: File, entries: Map<String, ByteArray>) {
        ZipOutputStream(archive.outputStream()).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
    }

    @Test
    fun binaryManifestParserExtractsPackagePermissionsAndAccessibilityFailSafely() {
        val bytes = buildBinaryManifest(
            packageName = "com.example.wallet",
            permissions = listOf("android.permission.INTERNET", "android.permission.SEND_SMS"),
            hasAccessibilityService = true
        )
        val info = BinaryManifestParser.parse(bytes)
        assertNotNull(info)
        assertEquals("com.example.wallet", info!!.packageName)
        assertTrue("android.permission.SEND_SMS" in info.requestedPermissions)
        assertTrue(info.hasAccessibilityService)

        assertNull(BinaryManifestParser.parse(byteArrayOf(0, 1, 2, 3)))
        assertNull(BinaryManifestParser.parse(ByteArray(0)))
    }

    @Test
    fun inspectsApksXapkApkmReadOnlyForEmbeddedHashesManifestAndDex() {
        val dir = Files.createTempDirectory("qalqon_split_archive").toFile()
        try {
            val baseManifest = buildBinaryManifest(
                packageName = "com.evil.splitdropper",
                permissions = listOf("android.permission.REQUEST_INSTALL_PACKAGES"),
                hasAccessibilityService = true
            )
            val baseDex = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/evil/DropperService;",
                        superDesc = "Landroid/accessibilityservice/AccessibilityService;",
                        insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                    )
                ),
                methods = listOf(
                    SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "loadClass"),
                    SyntheticDexBuilder.MethodRefSpec("Ljava/lang/reflect/Method;", "invoke")
                )
            )
            val splitDex = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/evil/Worker;",
                        insns = listOf(0x006e, 0, 0, 0x000e)
                    )
                ),
                methods = listOf(SyntheticDexBuilder.MethodRefSpec("Landroid/telephony/SmsManager;", "sendTextMessage"))
            )

            val baseApkBytes = buildApkBytes(baseManifest, mapOf("classes.dex" to baseDex))
            val splitApkBytes = buildApkBytes(null, mapOf("classes.dex" to splitDex))
            val splitApkFile = File(dir, "standalone_split.apk").apply { writeBytes(splitApkBytes) }
            val expectedSplitSha = ScanEngine.sha256(splitApkFile)!!

            for (ext in listOf("apks", "xapk", "apkm")) {
                val archive = File(dir, "sample.$ext")
                writeSplitArchive(
                    archive,
                    mapOf(
                        "base.apk" to baseApkBytes,
                        "split_config.arm64_v8a.apk" to splitApkBytes,
                        "manifest.json" to "{\"package_name\":\"com.evil.splitdropper\"}".toByteArray()
                    )
                )

                // Exact embedded split APK SHA-256 must match ScanEngine.sha256 bit-for-bit.
                val malicious = SplitArchiveScanner.scanSplitArchiveFile(
                    file = archive,
                    matchHash = { sha ->
                        if (sha == expectedSplitSha) ThreatStore.MatchSource.DROIDWARE
                        else ThreatStore.MatchSource.NONE
                    }
                )
                assertEquals(Verdict.MALICIOUS, malicious.verdict)
                assertEquals(expectedSplitSha, malicious.sha256)

                // Without a threat-DB hash hit, embedded manifest + DEX heuristics escalate to SUSPICIOUS.
                val suspicious = SplitArchiveScanner.scanSplitArchiveFile(
                    file = archive,
                    matchHash = { ThreatStore.MatchSource.NONE }
                )
                assertEquals(Verdict.SUSPICIOUS, suspicious.verdict)
                assertTrue(suspicious.reasons.any { it.contains("High-risk:") || it.contains("accessibility", ignoreCase = true) })
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unsupportedCorruptedEncryptedAndZipBombArchivesReturnNotScanned() {
        val dir = Files.createTempDirectory("qalqon_not_scanned").toFile()
        try {
            val rarFile = File(dir, "bundle.rar").apply { writeBytes(byteArrayOf(0x52, 0x61, 0x72, 0x21)) }
            val sevenZFile = File(dir, "bundle.7z").apply { writeBytes(byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte())) }
            val corruptApks = File(dir, "broken.apks").apply { writeBytes("not-a-zip-archive".toByteArray()) }
            val corruptApk = File(dir, "broken.apk").apply { writeBytes("not-a-zip-archive".toByteArray()) }

            for (bad in listOf(rarFile, sevenZFile, corruptApks, corruptApk)) {
                val res = ScanEngine.scanDownloadedFileInternal(bad)
                assertEquals(Verdict.UNKNOWN, res.verdict)
                assertEquals(ScanCoverage.NOT_ANALYZED, res.coverage)
                assertTrue("Expected Not scanned for ${bad.name}, got ${res.reasons}",
                    SplitArchiveScanner.isNotScannedReason(res.primaryReason()))
            }

            // Encrypted ZIP: flip bit 0 encryption flag in Central Directory and verify Not scanned.
            val encryptedApks = File(dir, "encrypted.apks")
            val validApkBytes = buildApkBytes(buildBinaryManifest("com.example.enc"), emptyMap())
            writeSplitArchive(encryptedApks, mapOf("base.apk" to validApkBytes))
            val raw = encryptedApks.readBytes()
            val cdIdx = findSignature(raw, byteArrayOf(0x50, 0x4B, 0x01, 0x02))
            assertTrue(cdIdx >= 0)
            raw[cdIdx + 8] = (raw[cdIdx + 8].toInt() or 0x01).toByte()
            encryptedApks.writeBytes(raw)

            assertTrue(SplitArchiveScanner.hasEncryptedZipEntry(encryptedApks))
            val encRes = ScanEngine.scanDownloadedFileInternal(encryptedApks)
            assertEquals(ScanCoverage.NOT_ANALYZED, encRes.coverage)
            assertTrue(encRes.primaryReason().contains("encrypted", ignoreCase = true))

            // Zip-bomb: embedded entry inflates beyond enforced budget.
            val bombApks = File(dir, "bomb.apks")
            val compressibleApk = buildApkBytes(
                buildBinaryManifest("com.example.bomb"),
                mapOf("assets.bin" to ByteArray(0))
            )
            // Create a highly-compressible 2 MB embedded APK.
            val bigPayload = ByteArray(2 * 1024 * 1024) { 0x41 }
            writeSplitArchive(bombApks, mapOf("base.apk" to bigPayload))
            val bombRes = SplitArchiveScanner.scanSplitArchiveFile(
                file = bombApks,
                maxTotalInflatedOverride = 512L * 1024L,
                maxCompressionRatio = 5L
            )
            assertEquals(Verdict.SUSPICIOUS, bombRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, bombRes.coverage)
            assertEquals(SplitArchiveScanner.REASON_HIGH_RISK_ZIP_BOMB, bombRes.primaryReason())
            assertEquals(ScanEngine.sha256(bombApks), bombRes.sha256)
            assertTrue(compressibleApk.isNotEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun oversizedFilesReturnNotScannedUnlessLargeFileToggleEnabled() {
        val dir = Files.createTempDirectory("qalqon_oversized").toFile()
        try {
            assertEquals(150L * 1024 * 1024, SplitArchiveScanner.DEFAULT_MAX_ARCHIVE_BYTES)

            val manifest = buildBinaryManifest(
                packageName = "com.example.large",
                permissions = listOf("android.permission.SEND_SMS")
            )
            val dex = SyntheticDexBuilder.build(
                classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/example/Big;", insns = listOf(0x000e))),
                methods = emptyList()
            )
            val apks = File(dir, "large.apks")
            writeSplitArchive(apks, mapOf("base.apk" to buildApkBytes(manifest, mapOf("classes.dex" to dex))))
            assertTrue(apks.length() > 300L)

            // Toggle OFF: oversized relative to limit returns Not scanned without opening contents.
            val blocked = ScanEngine.scanDownloadedFileInternal(
                file = apks,
                allowLargeFiles = false,
                defaultMaxBytes = 256L
            )
            assertEquals(Verdict.UNKNOWN, blocked.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, blocked.coverage)
            assertTrue(blocked.primaryReason().startsWith("Not scanned:"))

            // Toggle ON: scans the archive and surfaces the High-risk SMS finding.
            val scanned = ScanEngine.scanDownloadedFileInternal(
                file = apks,
                allowLargeFiles = true,
                defaultMaxBytes = 256L
            )
            assertEquals(Verdict.SUSPICIOUS, scanned.verdict)
            assertTrue(scanned.primaryReason().startsWith("High-risk:"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun streamingSafHelpersScanWithoutTempFiles() {
        val dir = Files.createTempDirectory("qalqon_stream").toFile()
        try {
            val manifest = buildBinaryManifest("com.example.stream", listOf("android.permission.READ_SMS"))
            val dex = SyntheticDexBuilder.build(
                classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/example/S;", insns = listOf(0x000e))),
                methods = emptyList()
            )
            val apkBytes = buildApkBytes(manifest, mapOf("classes.dex" to dex))
            val apkRes = SplitArchiveScanner.scanApkStream(
                input = apkBytes.inputStream(),
                label = "picked.apk"
            )
            assertEquals(Verdict.SUSPICIOUS, apkRes.verdict)
            assertTrue(apkRes.primaryReason().startsWith("High-risk:"))

            val splitOut = ByteArrayOutputStream()
            ZipOutputStream(splitOut).use { z ->
                z.putNextEntry(ZipEntry("base.apk"))
                z.write(apkBytes)
                z.closeEntry()
            }
            val splitRes = SplitArchiveScanner.scanSplitArchiveStream(
                input = splitOut.toByteArray().inputStream(),
                label = "picked.apks"
            )
            assertEquals(Verdict.SUSPICIOUS, splitRes.verdict)
            assertTrue(splitRes.primaryReason().startsWith("High-risk:"))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun findSignature(data: ByteArray, sig: ByteArray): Int {
        outer@ for (i in 0..(data.size - sig.size)) {
            for (j in sig.indices) {
                if (data[i + j] != sig[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
