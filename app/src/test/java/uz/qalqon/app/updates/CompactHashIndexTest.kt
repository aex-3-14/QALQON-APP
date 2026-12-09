package uz.qalqon.app.updates

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream

class CompactHashIndexTest {

    private fun gzip(bytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(bytes) }
        return out.toByteArray()
    }

    @Test
    fun loadsUnsortedTxtWithCommentsAndDuplicatesIntoPacked32ByteIndex() {
        val h1 = "a".repeat(64)
        val h2 = "0".repeat(64)
        val h3 = "f".repeat(64)
        val hUpper = "1234567890ABCDEF".repeat(4)
        val txt = buildString {
            appendLine("# comment")
            appendLine()
            appendLine(h1)
            appendLine("invalid_short")
            appendLine(hUpper)
            appendLine(h2)
            appendLine(h1) // duplicate
            appendLine("  $h3  ")
        }

        val index = CompactHashIndex.loadTxt(ByteArrayInputStream(txt.toByteArray(Charsets.UTF_8)))
        assertEquals(4, index.size)
        assertEquals(4 * 32, index.memoryBytes())
        assertTrue(index.contains(h2))
        assertTrue(index.contains(hUpper.lowercase()))
        assertTrue(index.contains(hUpper))
        assertTrue(index.contains(h1))
        assertTrue(index.contains(h3))
        assertFalse(index.contains("8".repeat(64)))
        assertFalse(index.contains("not-a-hash"))
    }

    @Test
    fun loadsGzipJsonlExtractingSha256RegardlessOfFieldOrder() {
        val h1 = "0004704d9c83f859a1460929d3a0684afb287982eadd3da32c9f02dc2ce24487"
        val h2 = "0007aff422a0c7ae9928eae16237ddd1a29e90180c44ede869ecb55c6182879d"
        val h3 = "ff1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd"
        val jsonl = buildString {
            appendLine("""{"sha256":"$h1","malwarebazaar_url":"https://bazaar.abuse.ch/sample/$h1/"}""")
            appendLine("""{"family":"Coper","extra":{"nested":"ok","sha256":"${"9".repeat(64)}"},"sha256":"$h2"}""")
            appendLine("""{"broken_json":true}""")
            appendLine("""{"sha256":"$h3","note":"escaped \"quote\" \\ test"}""")
        }
        val gzBytes = gzip(jsonl.toByteArray(Charsets.UTF_8))
        val index = CompactHashIndex.loadAuto("apk_hashes.jsonl.gz", ByteArrayInputStream(gzBytes))

        assertEquals(3, index.size)
        assertEquals(96, index.memoryBytes())
        assertTrue(index.contains(h1))
        assertTrue(index.contains(h2))
        assertTrue(index.contains(h3))
        assertFalse(index.contains("9".repeat(64))) // nested field must not match top-level
        assertFalse(index.contains("1".repeat(64)))
    }

    @Test
    fun loadsGzipTxtViaLoadAuto() {
        val h1 = "0123456789abcdef".repeat(4)
        val h2 = "fedcba9876543210".repeat(4)
        val gzBytes = gzip("$h2\n$h1\n".toByteArray(Charsets.UTF_8))

        val index = CompactHashIndex.loadAuto("extra_hashes.txt.gz", ByteArrayInputStream(gzBytes))
        assertEquals(2, index.size)
        assertTrue(index.contains(h1))
        assertTrue(index.contains(h2))
    }

    @Test
    fun largeShuffleSortingAndBinarySearchConsistency() {
        val hashes = (0 until 500).map { i ->
            val hex = i.toString(16).padStart(4, '0')
            hex.repeat(16)
        }
        val shuffled = hashes.reversed().joinToString("\n", postfix = "\n")
        val index = CompactHashIndex.loadTxt(ByteArrayInputStream(shuffled.toByteArray(Charsets.UTF_8)), initialCapacity = 64)

        assertEquals(500, index.size)
        assertEquals(500 * 32, index.memoryBytes())
        for (h in hashes) {
            assertTrue("Missing $h", index.contains(h))
        }
        assertFalse(index.contains("ffff".repeat(16)))
    }

    @Test
    fun extractJsonlSha256HandlesEdgeCases() {
        val sample = "a1b2c3d4".repeat(8)
        assertEquals(sample, CompactHashIndex.extractJsonlSha256("""{"sha256":"$sample"}"""))
        assertEquals(sample, CompactHashIndex.extractJsonlSha256("""  {"tag":"test", "sha256" : "$sample" }"""))
        assertNull(CompactHashIndex.extractJsonlSha256("""{"sha256":123}"""))
        assertNull(CompactHashIndex.extractJsonlSha256("""not json"""))
    }

    @Test
    fun emptyIndexAlwaysReturnsFalse() {
        val empty = CompactHashIndex.EMPTY
        assertTrue(empty.isEmpty())
        assertEquals(0, empty.size)
        assertFalse(empty.contains("0".repeat(64)))
    }

    @Test
    fun loadsPlaintextJsonlAndGzipMagicSniffedRegardlessOfFilenameSuffix() {
        val h1 = "0004704d9c83f859a1460929d3a0684afb287982eadd3da32c9f02dc2ce24487"
        val h2 = "ff1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd"
        val jsonl = "{\"sha256\":\"$h1\"}\n{\"sha256\":\"$h2\"}\n"
        val plainBytes = jsonl.toByteArray(Charsets.UTF_8)
        val gzBytes = gzip(plainBytes)

        // Release AGP strips ".gz" and decompresses apk_hashes.jsonl.gz -> apk_hashes.jsonl
        val fromUnpacked = CompactHashIndex.loadAuto("apk_hashes.jsonl", ByteArrayInputStream(plainBytes))
        assertEquals(2, fromUnpacked.size)
        assertTrue(fromUnpacked.contains(h1))
        assertTrue(fromUnpacked.contains(h2))

        // Gzip bytes stored under an extension without .gz still decode via magic-byte sniffing.
        val fromSniffedGz = CompactHashIndex.loadAuto("apk_hashes.jsonl", ByteArrayInputStream(gzBytes))
        assertEquals(2, fromSniffedGz.size)
        assertTrue(fromSniffedGz.contains(h1))
        assertTrue(fromSniffedGz.contains(h2))

        // Plaintext bytes mistakenly passed with .gz suffix do not crash with ZipException.
        val fromPlainWithGzName = CompactHashIndex.loadAuto("apk_hashes.jsonl.gz", ByteArrayInputStream(plainBytes))
        assertEquals(2, fromPlainWithGzName.size)
        assertTrue(fromPlainWithGzName.contains(h1))
    }

    @Test
    fun countUniqueCombinedDeduplicatesOverlappingHashes() {
        val shared = "aaaa".repeat(16)
        val onlyA = "1111".repeat(16)
        val onlyB1 = "2222".repeat(16)
        val onlyB2 = "ffff".repeat(16)

        val a = CompactHashIndex.loadTxt(ByteArrayInputStream("$shared\n$onlyA\n".toByteArray(Charsets.UTF_8)))
        val b = CompactHashIndex.loadTxt(ByteArrayInputStream("$onlyB2\n$shared\n$onlyB1\n".toByteArray(Charsets.UTF_8)))

        assertEquals(2, a.size)
        assertEquals(3, b.size)
        assertEquals(4, a.countUniqueCombined(b))
        assertEquals(4, b.countUniqueCombined(a))
        assertEquals(2, a.countUniqueCombined(CompactHashIndex.EMPTY))
        assertEquals(3, CompactHashIndex.EMPTY.countUniqueCombined(b))
    }

    @Test(expected = IOException::class)
    fun streamSafetyLimitBlocksOversizedPayload() {
        // Test decodeHexInto directly and verify stream wrapper rejects > MAX_STREAM_BYTES
        val dummy = object : java.io.InputStream() {
            override fun read(): Int = 'a'.code
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill('a'.code.toByte(), off, off + len)
                return len
            }
        }
        CompactHashIndex.loadTxt(dummy)
    }
}
