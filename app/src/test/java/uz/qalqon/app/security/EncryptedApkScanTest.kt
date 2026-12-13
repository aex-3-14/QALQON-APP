package uz.qalqon.app.security

import android.content.pm.PackageManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipOutputStream

class EncryptedApkScanTest {

    private data class ZipSpec(
        val name: String,
        val data: ByteArray,
        val stored: Boolean = false
    )

    private fun buildZipBytes(entries: List<ZipSpec>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for (spec in entries) {
                val entry = ZipEntry(spec.name)
                if (spec.stored) {
                    entry.method = ZipEntry.STORED
                    entry.size = spec.data.size.toLong()
                    entry.compressedSize = spec.data.size.toLong()
                    entry.crc = CRC32().apply { update(spec.data) }.value
                }
                zip.putNextEntry(entry)
                zip.write(spec.data)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun patchEncryptionBit(
        zipBytes: ByteArray,
        patchCd: (String) -> Boolean,
        patchLfh: (String) -> Boolean
    ): ByteArray {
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
        var pos = cdOffset
        for (idx in 0 until totalEntries) {
            val hb = ByteBuffer.wrap(copy, pos, 46).slice().order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(0x02014B50, hb.getInt(0))
            val nameLen = hb.getShort(28).toInt() and 0xFFFF
            val extraLen = hb.getShort(30).toInt() and 0xFFFF
            val commentLen = hb.getShort(32).toInt() and 0xFFFF
            val localOff = hb.getInt(42)
            val name = String(copy, pos + 46, nameLen, Charsets.UTF_8)
            if (patchCd(name)) {
                copy[pos + 8] = (copy[pos + 8].toInt() or 0x01).toByte()
            }
            if (patchLfh(name)) {
                val lb = ByteBuffer.wrap(copy, localOff, 30).slice().order(ByteOrder.LITTLE_ENDIAN)
                assertEquals(0x04034B50, lb.getInt(0))
                copy[localOff + 6] = (copy[localOff + 6].toInt() or 0x01).toByte()
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        return copy
    }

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

        val nameAttrIdx = addString("name", 0x01010003)
        val permAttrIdx = addString("permission", 0x01010006)
        val packageAttrIdx = addString("package", 0)
        val pkgValIdx = addString(packageName)
        val manifestTagIdx = addString("manifest")
        val usesPermTagIdx = addString("uses-permission")
        val serviceTagIdx = addString("service")
        val accValIdx = addString("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val permValIndices = permissions.map { addString(it) }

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
        pb.putShort(0, 0x0001)
        pb.putShort(2, 28)
        pb.putInt(4, poolSize)
        pb.putInt(8, strings.size)
        pb.putInt(12, 0)
        pb.putInt(16, 0x0100)
        pb.putInt(20, stringsStart)
        pb.putInt(24, 0)
        for (i in offsets.indices) pb.putInt(28 + i * 4, offsets[i])
        poolData.toByteArray().copyInto(poolChunk, stringsStart)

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
            b.putInt(8, 1)
            b.putInt(12, -1)
            b.putInt(16, -1)
            b.putInt(20, tagIdx)
            b.putShort(24, 20)
            b.putShort(26, 20)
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
        hb.putShort(0, 0x0003)
        hb.putShort(2, 8)
        hb.putInt(4, totalSize)
        bodyBytes.copyInto(full, 8)
        return full
    }

    private fun simpleBenignDex(): ByteArray = SyntheticDexBuilder.build(
        classes = listOf(SyntheticDexBuilder.ClassDefSpec("Lcom/example/Safe;", insns = listOf(0x000e))),
        methods = emptyList()
    )

    @Test
    fun rawReaderExtractsDeflatedAndStoredDexIgnoringBit0AndDoesNotModifyFile() {
        val dir = Files.createTempDirectory("qalqon_raw_zip").toFile()
        try {
            val dexBytes = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/evil/Loader;",
                        insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                    )
                ),
                methods = listOf(
                    SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "loadClass"),
                    SyntheticDexBuilder.MethodRefSpec("Ljava/lang/Runtime;", "exec")
                )
            )
            val manifestBytes = buildBinaryManifest("com.evil.fakeenc", listOf("android.permission.INTERNET"))

            val deflatedRaw = patchEncryptionBit(
                buildZipBytes(
                    listOf(
                        ZipSpec("AndroidManifest.xml", manifestBytes, stored = false),
                        ZipSpec("classes.dex", dexBytes, stored = false),
                        ZipSpec("resources.arsc", byteArrayOf(1, 2, 3, 4), stored = false)
                    )
                ),
                patchCd = { true },
                patchLfh = { true }
            )
            val deflatedApk = File(dir, "deflated_fake_enc.apk").apply { writeBytes(deflatedRaw) }
            val shaBefore = ScanEngine.sha256(deflatedApk)

            RawApkZipReader(deflatedApk).use { reader ->
                assertTrue(reader.hasAnyEncryptionFlag())
                val dexEntries = reader.findDexEntries()
                assertEquals(listOf("classes.dex"), dexEntries.map { it.name })
                val readDex = reader.readEntryBytes(dexEntries.single())
                assertTrue(RawApkZipReader.isDexPayload(readDex))
                assertArrayEquals(dexBytes, readDex)
            }
            assertEquals(shaBefore, ScanEngine.sha256(deflatedApk))

            // Stored (uncompressed) DEX with bit 0x0001 set.
            val storedRaw = patchEncryptionBit(
                buildZipBytes(
                    listOf(
                        ZipSpec("AndroidManifest.xml", manifestBytes, stored = true),
                        ZipSpec("classes.dex", dexBytes, stored = true)
                    )
                ),
                patchCd = { it == "classes.dex" },
                patchLfh = { it == "classes.dex" }
            )
            val storedApk = File(dir, "stored_fake_enc.apk").apply { writeBytes(storedRaw) }
            RawApkZipReader(storedApk).use { reader ->
                assertTrue(reader.hasAnyEncryptionFlag())
                val readDex = reader.readEntryBytes(reader.findDexEntries().single())
                assertArrayEquals(dexBytes, readDex)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rawReaderDetectsLfhOnlyAndCdOnlyEncryptionFlagsAndTrailingBytesFallbackEocd() {
        val dir = Files.createTempDirectory("qalqon_lfh_cd").toFile()
        try {
            val dex = simpleBenignDex()
            val manifest = buildBinaryManifest("com.example.flags")
            val baseZip = buildZipBytes(
                listOf(
                    ZipSpec("AndroidManifest.xml", manifest),
                    ZipSpec("classes.dex", dex),
                    ZipSpec("resources.arsc", byteArrayOf(9, 8, 7, 6))
                )
            )

            // LFH-only on resources.arsc (CD flags remain 0x0000).
            val lfhOnly = File(dir, "lfh_only.apk").apply {
                writeBytes(patchEncryptionBit(baseZip, patchCd = { false }, patchLfh = { it == "resources.arsc" }))
            }
            RawApkZipReader(lfhOnly).use { reader ->
                assertTrue(reader.hasAnyEncryptionFlag())
            }

            // CD-only on resources.arsc (LFH flags remain 0x0000).
            val cdOnly = File(dir, "cd_only.apk").apply {
                writeBytes(patchEncryptionBit(baseZip, patchCd = { it == "resources.arsc" }, patchLfh = { false }))
            }
            RawApkZipReader(cdOnly).use { reader ->
                assertTrue(reader.hasAnyEncryptionFlag())
            }

            // EOCD with trailing bytes appended after EOCD (APK signing / overlay junk).
            val withTrailing = File(dir, "trailing_junk.apk").apply {
                val patched = patchEncryptionBit(baseZip, patchCd = { it == "classes.dex" }, patchLfh = { it == "classes.dex" })
                writeBytes(patched + ByteArray(64) { 0x5A })
            }
            RawApkZipReader(withTrailing).use { reader ->
                assertTrue(reader.hasAnyEncryptionFlag())
                assertArrayEquals(dex, reader.readEntryBytes(reader.findDexEntries().single()))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun multiDexFakeEncryptedApkMergesAllClassesDexIntoAnalyzer() {
        val dir = Files.createTempDirectory("qalqon_multidex").toFile()
        try {
            val manifest = buildBinaryManifest(
                packageName = "com.evil.multidex",
                permissions = listOf("android.permission.REQUEST_INSTALL_PACKAGES"),
                hasAccessibilityService = true
            )
            val dex1 = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/evil/BaseAcc;",
                        superDesc = "Landroid/accessibilityservice/AccessibilityService;",
                        insns = listOf(0x006e, 0, 0, 0x000e)
                    )
                ),
                methods = listOf(SyntheticDexBuilder.MethodRefSpec("Ljava/lang/Runtime;", "exec"))
            )
            val dex2 = SyntheticDexBuilder.build(
                classes = listOf(
                    SyntheticDexBuilder.ClassDefSpec(
                        "Lcom/evil/SubAcc;",
                        superDesc = "Lcom/evil/BaseAcc;",
                        insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                    )
                ),
                methods = listOf(
                    SyntheticDexBuilder.MethodRefSpec("Lcom/evil/SubAcc;", "performGlobalAction"),
                    SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "loadClass")
                )
            )
            val apkBytes = patchEncryptionBit(
                buildZipBytes(
                    listOf(
                        ZipSpec("AndroidManifest.xml", manifest),
                        ZipSpec("classes.dex", dex1),
                        ZipSpec("classes2.dex", dex2)
                    )
                ),
                patchCd = { true },
                patchLfh = { true }
            )
            val apk = File(dir, "multidex.apk").apply { writeBytes(apkBytes) }

            val res = ScanEngine.scanDownloadedFileInternal(apk)
            assertEquals(Verdict.SUSPICIOUS, res.verdict)
            assertFalse(SplitArchiveScanner.isNotScannedReason(res.primaryReason()))
            assertTrue(res.reasons.any { it.contains("Inherited sensitive API calls") })
            assertTrue(res.reasons.any { it.contains("accessibility-control") })
            assertTrue(res.reasons.any { it.contains("Anti-analysis:") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun packageManagerFallbackExtractsPermissionsAcrossApiLevelsAndContributesToScore() {
        val dir = Files.createTempDirectory("qalqon_pm_fallback").toFile()
        try {
            val dummyFile = File(dir, "sample.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val missingFile = File(dir, "missing.apk")

            assertNull(
                ApkManifestFallback.extractWithFetcher(
                    apkFile = missingFile,
                    sdkInt = 33,
                    legacyFetch = { _, _ -> error("Should not call legacy for missing file") },
                    api33Fetch = { _, _ -> error("Should not call api33 for missing file") }
                )
            )

            var legacyFlagsSeen = -1
            val api28Info = ApkManifestFallback.extractWithFetcher(
                apkFile = dummyFile,
                sdkInt = 28,
                legacyFetch = { path, flags ->
                    assertEquals(dummyFile.absolutePath, path)
                    legacyFlagsSeen = flags
                    ApkManifestFallback.ArchivePackageMetadata(
                        packageName = "com.evil.api28",
                        requestedPermissions = listOf("android.permission.SEND_SMS", "android.permission.INTERNET")
                    )
                },
                api33Fetch = { _, _ -> error("API 28 should not invoke API 33 flag path") }
            )
            assertEquals(PackageManager.GET_PERMISSIONS, legacyFlagsSeen)
            assertNotNull(api28Info)
            assertEquals("com.evil.api28", api28Info!!.packageName)
            assertTrue("android.permission.SEND_SMS" in api28Info.requestedPermissions)

            var api33FlagsSeen = -1L
            val api34Info = ApkManifestFallback.extractWithFetcher(
                apkFile = dummyFile,
                sdkInt = 34,
                legacyFetch = { _, _ -> error("API 34 should not invoke legacy path") },
                api33Fetch = { path, flags ->
                    assertEquals(dummyFile.absolutePath, path)
                    api33FlagsSeen = flags
                    ApkManifestFallback.ArchivePackageMetadata(
                        packageName = "com.evil.api34",
                        requestedPermissions = listOf("android.permission.REQUEST_INSTALL_PACKAGES")
                    )
                }
            )
            assertEquals(PackageManager.GET_PERMISSIONS.toLong(), api33FlagsSeen)
            assertNotNull(api34Info)
            assertTrue("android.permission.REQUEST_INSTALL_PACKAGES" in api34Info!!.requestedPermissions)

            // Exceptions inside PackageManager return null fail-safely.
            assertNull(
                ApkManifestFallback.extractWithFetcher(
                    apkFile = dummyFile,
                    sdkInt = 34,
                    legacyFetch = { _, _ -> null },
                    api33Fetch = { _, _ -> throw OutOfMemoryError("malformed manifest") }
                )
            )

            // Verify fallback triggers on fake-encrypted APK and returned permissions raise final score.
            val encApk = File(dir, "enc_pm.apk").apply {
                writeBytes(
                    patchEncryptionBit(
                        buildZipBytes(
                            listOf(
                                ZipSpec("AndroidManifest.xml", buildBinaryManifest("com.evil.placeholder")),
                                ZipSpec("classes.dex", simpleBenignDex())
                            )
                        ),
                        patchCd = { true },
                        patchLfh = { true }
                    )
                )
            }

            val baselineRes = ScanEngine.scanDownloadedFileInternal(
                file = encApk,
                encryptedManifestProvider = {
                    ScanEngine.ApkManifestInfo("com.evil.pm", setOf("android.permission.INTERNET"), false)
                }
            )
            var fallbackInvokedWithPath: String? = null
            val elevatedRes = ScanEngine.scanDownloadedFileInternal(
                file = encApk,
                encryptedManifestProvider = { f ->
                    fallbackInvokedWithPath = f.absolutePath
                    ScanEngine.ApkManifestInfo(
                        packageName = "com.evil.pm",
                        requestedPermissions = setOf(
                            "android.permission.REQUEST_INSTALL_PACKAGES",
                            "android.permission.SYSTEM_ALERT_WINDOW"
                        ),
                        hasAccessibilityService = false
                    )
                }
            )
            assertEquals(encApk.absolutePath, fallbackInvokedWithPath)
            assertEquals(Verdict.SUSPICIOUS, baselineRes.verdict)
            assertEquals(Verdict.SUSPICIOUS, elevatedRes.verdict)
            assertTrue(
                "Expected PackageManager permissions to raise risk score (${elevatedRes.score} > ${baselineRes.score})",
                elevatedRes.score > baselineRes.score
            )
            assertTrue(elevatedRes.reasons.any { it.contains("REQUEST_INSTALL_PACKAGES") })
            assertTrue(elevatedRes.reasons.any { it.contains("SYSTEM_ALERT_WINDOW") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun scoringPreventsNotScannedOnFakeOrGenuinelyEncryptedApksAndAppliesDoubleExtensionCombo() {
        val dir = Files.createTempDirectory("qalqon_scoring").toFile()
        try {
            val benignManifest = buildBinaryManifest("com.example.benign", listOf("android.permission.INTERNET"))
            val benignDex = simpleBenignDex()
            val cleanZipBytes = buildZipBytes(
                listOf(
                    ZipSpec("AndroidManifest.xml", benignManifest),
                    ZipSpec("classes.dex", benignDex)
                )
            )
            val fakeEncryptedBytes = patchEncryptionBit(cleanZipBytes, patchCd = { true }, patchLfh = { true })

            assertTrue(
                HeuristicPolicy.assessAntiAnalysis(
                    encryptionFlagDetected = true,
                    deceptiveDoubleExtension = false
                ).isHighRisk
            )

            val normalEncApk = File(dir, "normal_enc.apk").apply { writeBytes(fakeEncryptedBytes) }
            val normalEncRes = ScanEngine.scanDownloadedFileInternal(normalEncApk)
            assertEquals(Verdict.SUSPICIOUS, normalEncRes.verdict)
            assertFalse(SplitArchiveScanner.isNotScannedReason(normalEncRes.primaryReason()))
            assertTrue(normalEncRes.primaryReason().startsWith("High-risk:"))
            assertEquals(HeuristicPolicy.REASON_HIGH_RISK_FAKE_ENCRYPTION, normalEncRes.primaryReason())
            assertEquals(
                2,
                ProtectionStatus.rankStoredApk(
                    StoredApkStore.Entry(
                        path = normalEncApk.absolutePath,
                        packageName = normalEncRes.label,
                        verdict = normalEncRes.verdict,
                        reason = normalEncRes.primaryReason(),
                        size = normalEncApk.length(),
                        modified = normalEncApk.lastModified()
                    )
                )
            )
            assertTrue(normalEncRes.score >= HeuristicPolicy.SCORE_APK_FAKE_ENCRYPTION)
            assertTrue(normalEncRes.reasons.any { it.startsWith("Anti-analysis:") })

            val doubleExtEncApk = File(dir, "photo.jpeg.apk").apply { writeBytes(fakeEncryptedBytes) }
            val doubleExtEncRes = ScanEngine.scanDownloadedFileInternal(doubleExtEncApk)
            assertEquals(Verdict.SUSPICIOUS, doubleExtEncRes.verdict)
            assertFalse(SplitArchiveScanner.isNotScannedReason(doubleExtEncRes.primaryReason()))
            assertTrue(doubleExtEncRes.primaryReason().startsWith("High-risk:"))
            assertTrue(
                doubleExtEncRes.score >= HeuristicPolicy.SCORE_APK_FAKE_ENCRYPTION +
                    HeuristicPolicy.SCORE_DECEPTIVE_DOUBLE_EXTENSION +
                    HeuristicPolicy.SCORE_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO
            )
            assertTrue(doubleExtEncRes.score > normalEncRes.score)

            // Genuinely encrypted / corrupted APK where PM returns null and DEX fails to inflate:
            // must STILL return a scored SUSPICIOUS result, NEVER Not scanned.
            val genuinelyEncryptedBytes = patchEncryptionBit(
                buildZipBytes(
                    listOf(
                        ZipSpec("AndroidManifest.xml", ByteArray(128) { (it * 73 + 19).toByte() }, stored = true),
                        ZipSpec("classes.dex", ByteArray(256) { (it * 41 + 7).toByte() }, stored = false)
                    )
                ),
                patchCd = { true },
                patchLfh = { true }
            )
            val trulyEncApk = File(dir, "invoice.pdf.apk").apply { writeBytes(genuinelyEncryptedBytes) }
            val trulyEncRes = ScanEngine.scanDownloadedFileInternal(
                file = trulyEncApk,
                encryptedManifestProvider = { null }
            )
            assertEquals(Verdict.SUSPICIOUS, trulyEncRes.verdict)
            assertFalse(SplitArchiveScanner.isNotScannedReason(trulyEncRes.primaryReason()))
            assertTrue(trulyEncRes.primaryReason().startsWith("High-risk:"))
            assertTrue(trulyEncRes.score >= 95)

            // Direct SAF stream scanning on an encrypted APK must also never return Not scanned.
            val streamRes = SplitArchiveScanner.scanApkStream(
                input = fakeEncryptedBytes.inputStream(),
                label = "document.docx.apk"
            )
            assertEquals(Verdict.SUSPICIOUS, streamRes.verdict)
            assertFalse(SplitArchiveScanner.isNotScannedReason(streamRes.primaryReason()))
            assertTrue(streamRes.primaryReason().startsWith("High-risk:"))

            val plainStreamRes = SplitArchiveScanner.scanApkStream(
                input = fakeEncryptedBytes.inputStream(),
                label = "wedding_archive.apk"
            )
            assertEquals(Verdict.SUSPICIOUS, plainStreamRes.verdict)
            assertEquals(HeuristicPolicy.REASON_HIGH_RISK_FAKE_ENCRYPTION, plainStreamRes.primaryReason())

            // Deceptive double-extension detector cases.
            assertTrue(HeuristicPolicy.hasDeceptiveDoubleExtension("photo.jpeg.apk"))
            assertTrue(HeuristicPolicy.hasDeceptiveDoubleExtension("PHOTO.JPG.APK"))
            assertTrue(HeuristicPolicy.hasDeceptiveDoubleExtension("  invoice.pdf.apk  "))
            assertTrue(HeuristicPolicy.hasDeceptiveDoubleExtension("report\u202E.xlsx.apk"))
            assertTrue(HeuristicPolicy.hasDeceptiveDoubleExtension("receipt.png\u202E.apk\u200F"))
            assertFalse(HeuristicPolicy.hasDeceptiveDoubleExtension("bank.app.v2.apk"))
            assertFalse(HeuristicPolicy.hasDeceptiveDoubleExtension("photo.jpeg.apks"))
            assertFalse(HeuristicPolicy.hasDeceptiveDoubleExtension(".jpeg.apk"))

            // Encryption ZipException cause-chain helper.
            assertTrue(HeuristicPolicy.isEncryptionZipException(ZipException("Encrypted ZIP entry not supported")))
            assertTrue(HeuristicPolicy.isEncryptionZipException(RuntimeException(ZipException("Missing password for entry"))))
            assertTrue(HeuristicPolicy.isEncryptionZipException(IllegalStateException(ZipException("General purpose bit 0 is set"))))
            assertFalse(HeuristicPolicy.isEncryptionZipException(ZipException("invalid entry crc-32")))
            assertFalse(HeuristicPolicy.isEncryptionZipException(IllegalStateException("encrypted storage error")))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun zipBombLimitsAndMalformedFilesFailSafelyWithoutOomOrCrash() {
        val dir = Files.createTempDirectory("qalqon_raw_safety").toFile()
        try {
            // Entry exceeding maxBytes aborts cleanly in RawApkZipReader without OOM.
            val largeZeros = ByteArray(128 * 1024) { 0x41 }
            val bombBytes = patchEncryptionBit(
                buildZipBytes(listOf(ZipSpec("classes.dex", largeZeros))),
                patchCd = { true },
                patchLfh = { true }
            )
            val bombApk = File(dir, "dex_bomb.apk").apply { writeBytes(bombBytes) }
            RawApkZipReader(bombApk).use { reader ->
                val entry = reader.findDexEntries().single()
                var threw = false
                try {
                    reader.readEntryBytes(entry, maxBytes = 16 * 1024L)
                } catch (_: ZipException) {
                    threw = true
                }
                assertTrue("Expected ZipException when entry exceeds maxBytes", threw)
            }

            // Truncated / non-ZIP file fails cleanly in RawApkZipReader without crashing.
            val truncated = File(dir, "truncated.apk").apply { writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 1, 2)) }
            assertNull(RawApkZipReader.openOrNull(truncated))

            // Spoofed 2 GiB uncompressedSize in CD does not OOM readEntryBytes (capped initial buffer).
            val spoofedRaw = buildZipBytes(listOf(ZipSpec("classes.dex", simpleBenignDex()))).copyOf()
            var eocdPos = -1
            for (i in spoofedRaw.size - 22 downTo 0) {
                if (spoofedRaw[i] == 0x50.toByte() && spoofedRaw[i + 1] == 0x4B.toByte() &&
                    spoofedRaw[i + 2] == 0x05.toByte() && spoofedRaw[i + 3] == 0x06.toByte()
                ) {
                    eocdPos = i
                    break
                }
            }
            assertTrue(eocdPos >= 0)
            val cdOff = ByteBuffer.wrap(spoofedRaw, eocdPos, 22).slice().order(ByteOrder.LITTLE_ENDIAN).getInt(16)
            val cdBuf = ByteBuffer.wrap(spoofedRaw, cdOff, 46).slice().order(ByteOrder.LITTLE_ENDIAN)
            cdBuf.putShort(8, (cdBuf.getShort(8).toInt() or 0x0001).toShort())
            cdBuf.putInt(24, Int.MAX_VALUE) // spoofed uncompressedSize ~2 GiB
            val spoofedApk = File(dir, "spoofed_size.apk").apply { writeBytes(spoofedRaw) }
            RawApkZipReader(spoofedApk).use { reader ->
                val dexBytes = reader.readEntryBytes(reader.findDexEntries().single())
                assertArrayEquals(simpleBenignDex(), dexBytes)
            }

            // cdMethod unsupported (99) falls back to lfhMethod (8 Deflate) matching libziparchive.
            val fallbackMethodRaw = patchEncryptionBit(
                buildZipBytes(listOf(ZipSpec("classes.dex", simpleBenignDex()))),
                patchCd = { true },
                patchLfh = { true }
            ).copyOf()
            var eocd2 = -1
            for (i in fallbackMethodRaw.size - 22 downTo 0) {
                if (fallbackMethodRaw[i] == 0x50.toByte() && fallbackMethodRaw[i + 1] == 0x4B.toByte() &&
                    fallbackMethodRaw[i + 2] == 0x05.toByte() && fallbackMethodRaw[i + 3] == 0x06.toByte()
                ) {
                    eocd2 = i
                    break
                }
            }
            val cdOff2 = ByteBuffer.wrap(fallbackMethodRaw, eocd2, 22).slice().order(ByteOrder.LITTLE_ENDIAN).getInt(16)
            ByteBuffer.wrap(fallbackMethodRaw, cdOff2, 46).slice().order(ByteOrder.LITTLE_ENDIAN).putShort(10, 99.toShort())
            val methodFallbackApk = File(dir, "method_fallback.apk").apply { writeBytes(fallbackMethodRaw) }
            RawApkZipReader(methodFallbackApk).use { reader ->
                val dexBytes = reader.readEntryBytes(reader.findDexEntries().single())
                assertArrayEquals(simpleBenignDex(), dexBytes)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun legitimateApksAndEncryptedNonApkArchivesPreserveExistingBehavior() {
        val dir = Files.createTempDirectory("qalqon_regression").toFile()
        try {
            val manifest = buildBinaryManifest("com.example.clean", listOf("android.permission.INTERNET"))
            val dex = simpleBenignDex()
            val cleanBytes = buildZipBytes(
                listOf(
                    ZipSpec("AndroidManifest.xml", manifest),
                    ZipSpec("classes.dex", dex)
                )
            )
            val cleanApk = File(dir, "clean.apk").apply { writeBytes(cleanBytes) }

            RawApkZipReader(cleanApk).use { reader ->
                assertFalse(reader.hasAnyEncryptionFlag())
            }
            val cleanRes = ScanEngine.scanDownloadedFileInternal(cleanApk)
            assertEquals(Verdict.UNKNOWN, cleanRes.verdict)
            assertEquals(0, cleanRes.score)
            assertFalse(cleanRes.reasons.any { it.startsWith("Anti-analysis:") })

            // Encrypted regular .zip stream keeps Not scanned behavior.
            val encZipBytes = patchEncryptionBit(cleanBytes, patchCd = { true }, patchLfh = { true })
            val zipRes = SplitArchiveScanner.scanApkStream(
                input = encZipBytes.inputStream(),
                label = "archive.zip"
            )
            assertEquals(Verdict.UNKNOWN, zipRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, zipRes.coverage)
            assertTrue(SplitArchiveScanner.isNotScannedReason(zipRes.primaryReason()))
            assertTrue(zipRes.primaryReason().contains("encrypted", ignoreCase = true))

            // Encrypted .apks keeps Not scanned behavior.
            val encApks = File(dir, "bundle.apks").apply {
                val outer = buildZipBytes(listOf(ZipSpec("base.apk", cleanBytes)))
                writeBytes(patchEncryptionBit(outer, patchCd = { true }, patchLfh = { true }))
            }
            val apksRes = ScanEngine.scanDownloadedFileInternal(encApks)
            assertEquals(Verdict.UNKNOWN, apksRes.verdict)
            assertEquals(ScanCoverage.NOT_ANALYZED, apksRes.coverage)
            assertTrue(SplitArchiveScanner.isNotScannedReason(apksRes.primaryReason()))
        } finally {
            dir.deleteRecursively()
        }
    }
}
