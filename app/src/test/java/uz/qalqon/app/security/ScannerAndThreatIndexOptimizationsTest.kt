package uz.qalqon.app.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.CompactHashIndex
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ScannerAndThreatIndexOptimizationsTest {

    @Test
    fun exactByteAccumulatorCapsSpoofedHeaderAndReturnsExactBytes() {
        // Spoofed 30 MB uncompressed size backed by 512 compressed bytes must not pre-allocate 30 MB.
        assertEquals(
            256 * 1024,
            ExactByteAccumulator.computeInitialCapacity(
                maxBytes = 30 * 1024 * 1024,
                expectedSize = 30L * 1024 * 1024,
                compressedSize = 512L
            )
        )
        // Legitimate 10 MB DEX backed by 3 MB compressed bytes pre-allocates exact 10 MB.
        assertEquals(
            10 * 1024 * 1024,
            ExactByteAccumulator.computeInitialCapacity(
                maxBytes = 30 * 1024 * 1024,
                expectedSize = 10L * 1024 * 1024,
                compressedSize = 3L * 1024 * 1024
            )
        )

        val acc = ExactByteAccumulator(maxBytes = 10_000, expectedSize = 5_000, compressedSize = 2_000)
        val part1 = ByteArray(5_000) { (it and 0xFF).toByte() }
        val part2 = ByteArray(3_000) { ((it + 7) and 0xFF).toByte() }
        assertTrue(acc.append(part1, 0, part1.size))
        assertTrue(acc.append(part2, 0, part2.size))
        assertFalse(acc.append(ByteArray(2_001), 0, 2_001)) // exceeds maxBytes = 10_000

        val result = acc.takeExact()
        assertEquals(8_000, result.size)
        assertArrayEquals(part1 + part2, result)
        assertEquals(0, acc.bytesRead)
    }

    @Test
    fun reportAccumulatorMatchesMergeReportsAndResolvesCrossDexInheritance() {
        val dex1Parents = listOf("Landroid/telephony/SmsManager;")
        val r1 = DexLite.Report(
            references = setOf("network"),
            invoked = setOf("network"),
            methodCount = 10,
            inspectedCodeItems = 3,
            complete = true,
            status = DexLite.Status.COMPLETE,
            classParents = mapOf("Lcom/example/MySms;" to dex1Parents),
            unresolvedInvokedMethods = setOf("Lcom/example/SubSms;" to "sendTextMessage")
        )
        val r2 = DexLite.Report(
            references = setOf("device-id"),
            invoked = setOf("device-id"),
            methodCount = 5,
            inspectedCodeItems = 2,
            complete = false,
            note = "limited",
            status = DexLite.Status.LIMITED,
            classParents = mapOf(
                "Lcom/example/SubSms;" to listOf("Lcom/example/MySms;"),
                "Lcom/example/MySms;" to listOf("Ljava/lang/Object;")
            )
        )

        val mergedList = DexLite.mergeReports(listOf(r1, r2))
        val acc = DexLite.ReportAccumulator()
        acc.add(r1)
        acc.add(r2)
        val mergedAcc = acc.build()

        assertEquals(mergedList, mergedAcc)
        assertTrue("sms-send" in mergedAcc.inheritedInvoked)
        assertEquals(15, mergedAcc.methodCount)
        assertEquals(DexLite.Status.LIMITED, mergedAcc.status)
        // Input list passed from r1 must remain unmutated.
        assertEquals(listOf("Landroid/telephony/SmsManager;"), dex1Parents)
    }

    @Test
    fun bufferedCdReaderHandlesMultiRefillCentralDirectoryAndEncryptionFlags() {
        val dir = Files.createTempDirectory("qalqon_cd_buf").toFile()
        try {
            val out = ByteArrayOutputStream()
            // 1,200 entries with long names create a Central Directory well past the 32 KiB buffer.
            ZipOutputStream(out).use { z ->
                for (i in 0 until 1200) {
                    val name = "assets/folder_${i / 50}/long_entry_name_${i.toString().padStart(4, '0')}.bin"
                    z.putNextEntry(ZipEntry(name))
                    z.write(byteArrayOf(0x41, 0x42))
                    z.closeEntry()
                }
            }
            val cleanBytes = out.toByteArray()
            val cleanFile = File(dir, "many_entries.apk").apply { writeBytes(cleanBytes) }
            val cleanRes = SplitArchiveScanner.inspectZipCentralDirectory(cleanFile)
            assertFalse(cleanRes.encrypted)
            assertFalse(cleanRes.zipBomb)
            assertFalse(cleanRes.entryLimitExceeded)

            // Mark the last entry's CD encryption flag across buffer refill boundary.
            val encBytes = cleanBytes.copyOf()
            var lastCdIdx = -1
            for (i in encBytes.size - 46 downTo 0) {
                if (encBytes[i] == 0x50.toByte() && encBytes[i + 1] == 0x4B.toByte() &&
                    encBytes[i + 2] == 0x01.toByte() && encBytes[i + 3] == 0x02.toByte()
                ) {
                    lastCdIdx = i
                    break
                }
            }
            assertTrue(lastCdIdx >= 0)
            encBytes[lastCdIdx + 8] = (encBytes[lastCdIdx + 8].toInt() or 0x01).toByte()
            val encFile = File(dir, "many_entries_enc.apk").apply { writeBytes(encBytes) }
            assertTrue(SplitArchiveScanner.inspectZipCentralDirectory(encFile).encrypted)

            // Corrupt the last entry's local header offset to overlap offset 0.
            val bombBytes = cleanBytes.copyOf()
            ByteBuffer.wrap(bombBytes, lastCdIdx + 42, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(0)
            val bombFile = File(dir, "many_entries_bomb.apk").apply { writeBytes(bombBytes) }
            assertTrue(SplitArchiveScanner.inspectZipCentralDirectory(bombFile).zipBomb)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun builtinHashesAssetIsStrictlySortedAndLoadsFastPathCorrectly() {
        val assetFile = File("src/main/assets/builtin_hashes.txt")
        assertTrue("Expected ${assetFile.absolutePath} to exist", assetFile.isFile)
        val index = assetFile.inputStream().use { CompactHashIndex.loadTxt(it, initialCapacity = 124_685) }
        assertEquals(124_685, index.size)
        assertEquals(124_685 * CompactHashIndex.HASH_BYTES, index.memoryBytes())
        assertTrue(index.contains("000027d1da96332efcb54af76906a7298121ebcccdab3d7dce999f8043e74ee7"))
        assertTrue(index.contains("fffce64e7b4d927586e74f83a6ba45c868cb0d9a202fc611f7befa70cbeb1ec2"))

        // Verify fast-path fallback still handles comments, 64-char invalid lines, uppercase, and whitespace.
        val upper = "ABCDEF0123456789".repeat(4)
        val comment64 = "#" + "a".repeat(63)
        val bad64 = "z".repeat(64)
        val mixed = "$comment64\n$bad64\n  $upper  \n${upper.lowercase()}\n"
        val mixedIdx = CompactHashIndex.loadTxt(ByteArrayInputStream(mixed.toByteArray(Charsets.UTF_8)))
        assertEquals(1, mixedIdx.size)
        assertTrue(mixedIdx.contains(upper))
    }
}
