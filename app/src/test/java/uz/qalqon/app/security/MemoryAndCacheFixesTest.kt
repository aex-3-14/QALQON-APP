package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class MemoryAndCacheFixesTest {

    private fun buildAxmlStringPool(
        strings: List<String>,
        utf8: Boolean,
        customOffsets: IntArray? = null,
        rawPoolData: ByteArray? = null
    ): ByteArray {
        val dataOut = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        if (rawPoolData == null) {
            for (i in strings.indices) {
                offsets[i] = dataOut.size()
                val s = strings[i]
                if (utf8) {
                    val utf8Bytes = s.toByteArray(Charsets.UTF_8)
                    writeUtf8Len(dataOut, s.length)
                    writeUtf8Len(dataOut, utf8Bytes.size)
                    dataOut.write(utf8Bytes)
                    dataOut.write(0)
                } else {
                    val utf16Bytes = s.toByteArray(Charsets.UTF_16LE)
                    writeUtf16Len(dataOut, s.length)
                    dataOut.write(utf16Bytes)
                    dataOut.write(0)
                    dataOut.write(0)
                }
            }
        }
        val poolOffsets = customOffsets ?: offsets
        val poolData = rawPoolData ?: dataOut.toByteArray()
        val pad = (4 - (poolData.size % 4)) % 4
        val stringsStart = 28 + poolOffsets.size * 4
        val chunkSize = stringsStart + poolData.size + pad
        val buf = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0001) // RES_STRING_POOL_TYPE
        buf.putShort(28)
        buf.putInt(chunkSize)
        buf.putInt(poolOffsets.size)
        buf.putInt(0) // styleCount
        buf.putInt(if (utf8) 0x0100 else 0)
        buf.putInt(stringsStart)
        buf.putInt(0) // stylesStart
        for (off in poolOffsets) buf.putInt(off)
        buf.put(poolData)
        return buf.array()
    }

    private fun writeUtf8Len(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x80) {
            out.write(((len ushr 8) and 0x7F) or 0x80)
            out.write(len and 0xFF)
        } else {
            out.write(len)
        }
    }

    private fun writeUtf16Len(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x8000) {
            val high = ((len ushr 16) and 0x7FFF) or 0x8000
            val low = len and 0xFFFF
            out.write(high and 0xFF); out.write((high ushr 8) and 0xFF)
            out.write(low and 0xFF); out.write((low ushr 8) and 0xFF)
        } else {
            out.write(len and 0xFF); out.write((len ushr 8) and 0xFF)
        }
    }

    private fun buildStartElement(nameIdx: Int, attrs: List<Pair<Int, Int>>): ByteArray {
        val attrSize = 20
        val chunkSize = 36 + attrs.size * attrSize
        val buf = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0102) // RES_XML_START_ELEMENT_TYPE
        buf.putShort(16)
        buf.putInt(chunkSize)
        buf.putInt(1) // lineNumber
        buf.putInt(-1) // comment
        buf.putInt(-1) // ns
        buf.putInt(nameIdx)
        buf.putShort(20) // attributeStart (relative to offset + 16)
        buf.putShort(attrSize.toShort())
        buf.putShort(attrs.size.toShort())
        buf.putShort(0) // idIndex
        buf.putShort(0) // classIndex
        buf.putShort(0) // styleIndex
        for ((attrNameIdx, strValIdx) in attrs) {
            buf.putInt(-1) // ns
            buf.putInt(attrNameIdx)
            buf.putInt(strValIdx) // rawValue
            buf.putInt(0x03 shl 24) // TYPE_STRING
            buf.putInt(strValIdx)
        }
        return buf.array()
    }

    private fun wrapAxml(vararg chunks: ByteArray): ByteArray {
        val total = 8 + chunks.sumOf { it.size }
        val buf = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0003) // RES_XML_TYPE
        buf.putShort(8)
        buf.putInt(total)
        for (chunk in chunks) buf.put(chunk)
        return buf.array()
    }

    @Test
    fun binaryManifestParserParsesValidUtf8AndUtf16Manifests() {
        val strings = listOf(
            "manifest",
            "package",
            "com.example.app",
            "uses-permission",
            "name",
            "android.permission.INTERNET",
            "service",
            "permission",
            "android.permission.BIND_ACCESSIBILITY_SERVICE"
        )
        for (utf8 in listOf(true, false)) {
            val pool = buildAxmlStringPool(strings, utf8 = utf8)
            val manifestEl = buildStartElement(0, listOf(1 to 2))
            val permEl = buildStartElement(3, listOf(4 to 5))
            val serviceEl = buildStartElement(6, listOf(7 to 8))
            val parsed = BinaryManifestParser.parse(wrapAxml(pool, manifestEl, permEl, serviceEl))
            assertNotNull("Expected valid parse for utf8=$utf8", parsed)
            assertEquals("com.example.app", parsed!!.packageName)
            assertEquals(setOf("android.permission.INTERNET"), parsed.requestedPermissions)
            assertTrue(parsed.hasAccessibilityService)
        }
    }

    @Test
    fun binaryManifestParserHandlesDuplicateOffsetStringPoolBombWithoutOom() {
        val bigValue = "A".repeat(16_384)
        val strings = listOf("manifest", "package", "com.example.safe", bigValue)
        val basePool = buildAxmlStringPool(strings, utf8 = true)
        val baseBuf = ByteBuffer.wrap(basePool).order(ByteOrder.LITTLE_ENDIAN)
        val bigRelOff = baseBuf.getInt(28 + 3 * 4)

        // 50,000 duplicate offsets pointing to the same 16 KB string (~800 MB naive allocation).
        val bombCount = 50_000
        val offsets = IntArray(bombCount) { idx ->
            when (idx) {
                0 -> baseBuf.getInt(28 + 0 * 4)
                1 -> baseBuf.getInt(28 + 1 * 4)
                2 -> baseBuf.getInt(28 + 2 * 4)
                else -> bigRelOff
            }
        }
        val origStringsStart = baseBuf.getInt(20)
        val rawData = basePool.copyOfRange(origStringsStart, basePool.size)
        val bombPool = buildAxmlStringPool(List(bombCount) { "" }, utf8 = true, customOffsets = offsets, rawPoolData = rawData)
        val manifestEl = buildStartElement(0, listOf(1 to 2))

        val parsed = BinaryManifestParser.parse(wrapAxml(bombPool, manifestEl))
        assertNotNull(parsed)
        assertEquals("com.example.safe", parsed!!.packageName)
    }

    @Test
    fun binaryManifestParserRejectsOverlappingSliceAmplificationBomb() {
        // Craft UTF-16LE buffer where 200 distinct overlapping offsets each advertise a 16,384-char (32 KB) string.
        // Total referenced bytes = 200 * 32 KB = 6.4 MB > MAX_TOTAL_DECODED_BYTES (2 MB).
        val charLen = 16_384
        val sliceCount = 200
        val rawChars = ShortArray(sliceCount * 2 + charLen) { i ->
            if (i < sliceCount * 2 && i % 2 == 0) charLen.toShort() else 'x'.code.toShort()
        }
        val rawData = ByteBuffer.allocate(rawChars.size * 2).order(ByteOrder.LITTLE_ENDIAN).apply {
            for (c in rawChars) putShort(c)
        }.array()

        // First two indices: "manifest" and "package" encoded directly at the tail.
        val tailOut = ByteArrayOutputStream()
        tailOut.write(rawData)
        val manifestOff = tailOut.size()
        writeUtf16Len(tailOut, "manifest".length)
        tailOut.write("manifest".toByteArray(Charsets.UTF_16LE))
        tailOut.write(0); tailOut.write(0)
        val pkgAttrOff = tailOut.size()
        writeUtf16Len(tailOut, "package".length)
        tailOut.write("package".toByteArray(Charsets.UTF_16LE))
        tailOut.write(0); tailOut.write(0)

        val offsets = IntArray(2 + sliceCount) { idx ->
            when (idx) {
                0 -> manifestOff
                1 -> pkgAttrOff
                else -> (idx - 2) * 4 // distinct overlapping UTF-16LE offsets with length header = 16,384
            }
        }
        val pool = buildAxmlStringPool(List(offsets.size) { "" }, utf8 = false, customOffsets = offsets, rawPoolData = tailOut.toByteArray())
        val attrs = (0 until sliceCount).map { i -> 1 to (2 + i) }
        val manifestEl = buildStartElement(0, attrs)

        val parsed = BinaryManifestParser.parse(wrapAxml(pool, manifestEl))
        assertNull("Overlapping-slice amplification bomb must fail closed", parsed)
    }

    private fun entry(pkg: String, time: Long, reason: String = "ok") = AppVerdictStore.Entry(
        pkg = pkg,
        name = pkg,
        verdict = Verdict.CLEAN,
        playSource = false,
        reason = reason,
        updateTime = time,
        checkedAt = time,
        inspected = true,
        dbRevision = 1L
    )

    @Test
    fun appVerdictStoreMergeEntriesBatchesUpdatesAndCapsKeepingNewest() {
        val existing = listOf(
            entry("a", 1L, "old-a"),
            entry("b", 2L, "old-b"),
            entry("c", 3L, "old-c")
        )
        val updates = listOf(
            entry("b", 20L, "new-b"),
            entry("d", 21L, "new-d")
        )
        val merged = AppVerdictStore.mergeEntries(existing, updates, maxEntries = 3)
        assertEquals(listOf("c", "b", "d"), merged.map { it.pkg })
        assertEquals("new-b", merged.first { it.pkg == "b" }.reason)
        assertEquals("new-d", merged.first { it.pkg == "d" }.reason)
    }

    @Test
    fun scanCacheSelectKeysToEvictDropsExpiredMalformedAndOldestLiveEntriesWithinTtl() {
        val now = 10_000L
        val ttl = 5_000L
        val entries = listOf(
            "malformed" to null,
            "expired" to 4_000L, // age 6_000 > ttl
            "future" to 11_000L, // negative age
            "live-oldest" to 6_000L,
            "live-mid" to 7_000L,
            "live-newer" to 8_000L,
            "keep-me" to 5_500L // oldest live, but explicitly protected as keepKey
        )
        val evicted = ScanCache.selectKeysToEvict(
            entries = entries,
            nowMs = now,
            ttlMs = ttl,
            maxEntries = 3, // maxOthers = 2 when keepKey is set
            keepKey = "keep-me"
        ).toSet()
        assertEquals(setOf("malformed", "expired", "future", "live-oldest"), evicted)
    }
}
