package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class MarkovBinaryIndexParityTest {

    private class LegacyMarkovTable(
        val bigramLogp: HashMap<String, Float>,
        val trigramLogp: HashMap<String, Float>,
        val fourgramLogp: HashMap<String, Float>,
        val default2Gram: Double,
        val default3Gram: Double,
        val default4Gram: Double
    ) {
        fun scoreTextFull(s: String): DomainFeatureExtractor.MarkovStats {
            if (s.isEmpty()) {
                return DomainFeatureExtractor.MarkovStats(default2Gram, default3Gram, 1.0, default4Gram, 1.0)
            }
            val p = "^$s$"
            val n = p.length
            var biSum = 0.0
            val biN = maxOf(n - 1, 1)
            for (i in 0 until (n - 1)) {
                biSum += bigramLogp[p.substring(i, i + 2)]?.toDouble() ?: default2Gram
            }
            val triN = n - 2
            if (triN <= 0) {
                return DomainFeatureExtractor.MarkovStats(biSum / biN.toDouble(), default3Gram, 1.0, default4Gram, 1.0)
            }
            var triSum = 0.0
            var oov3 = 0
            for (i in 0 until triN) {
                val v = trigramLogp[p.substring(i, i + 3)]
                if (v != null) {
                    triSum += v.toDouble()
                } else {
                    oov3++
                    triSum += default3Gram
                }
            }
            val quadN = n - 3
            if (quadN <= 0) {
                return DomainFeatureExtractor.MarkovStats(
                    biSum / biN.toDouble(),
                    triSum / triN.toDouble(),
                    oov3.toDouble() / triN.toDouble(),
                    default4Gram,
                    1.0
                )
            }
            var quadSum = 0.0
            var oov4 = 0
            for (i in 0 until quadN) {
                val v = fourgramLogp[p.substring(i, i + 4)]
                if (v != null) {
                    quadSum += v.toDouble()
                } else {
                    oov4++
                    quadSum += default4Gram
                }
            }
            return DomainFeatureExtractor.MarkovStats(
                biSum / biN.toDouble(),
                triSum / triN.toDouble(),
                oov3.toDouble() / triN.toDouble(),
                quadSum / quadN.toDouble(),
                oov4.toDouble() / quadN.toDouble()
            )
        }

        companion object {
            fun load(file: File): LegacyMarkovTable {
                val bi = HashMap<String, Float>(2048)
                val tri = HashMap<String, Float>(32_768)
                val quad = HashMap<String, Float>(32_768)
                var def2 = -6.0
                var def3 = -7.5
                var def4 = -8.5
                FileInputStream(file).use { raw ->
                    ModelJsonReader.openAutoDecompress(raw).use { stream ->
                        val reader = ModelJsonReader(stream)
                        reader.readObject { key ->
                            when (key) {
                                "bigram_logp" -> reader.readObject { k -> bi[k] = reader.readDouble().toFloat() }
                                "trigram_logp" -> reader.readObject { k -> tri[k] = reader.readDouble().toFloat() }
                                "fourgram_logp" -> reader.readObject { k -> quad[k] = reader.readDouble().toFloat() }
                                "default_2gram" -> def2 = reader.readDouble()
                                "default_3gram" -> def3 = reader.readDouble()
                                "default_4gram" -> def4 = reader.readDouble()
                                else -> reader.skipValue()
                            }
                        }
                    }
                }
                return LegacyMarkovTable(bi, tri, quad, def2, def3, def4)
            }
        }
    }

    companion object {
        private lateinit var assetDir: File
        private lateinit var fixtureDir: File
        private lateinit var mappedBuffer: ByteBuffer
        private lateinit var binaryIndex: MarkovBinaryIndex
        private lateinit var legacyTables: List<LegacyMarkovTable>

        private val TABLE_SPECS = listOf(
            MarkovBinaryIndex.TABLE_BENIGN to "benign_markov.json.gz",
            MarkovBinaryIndex.TABLE_PHISH to "phish_markov.json.gz",
            MarkovBinaryIndex.TABLE_MAINSTREAM_BENIGN to "mainstream_benign_markov.json.gz",
            MarkovBinaryIndex.TABLE_MAINSTREAM_PHISH to "mainstream_phish_markov.json.gz"
        )

        private fun locateDir(vararg candidates: String): File =
            candidates.map(::File).firstOrNull { it.isDirectory }
                ?: error("Could not locate directory from ${File("").absolutePath}: ${candidates.toList()}")

        @JvmStatic
        @BeforeClass
        fun setUp() {
            assetDir = locateDir("src/main/assets/ai_model", "app/src/main/assets/ai_model")
            fixtureDir = locateDir("../tests/fixtures/markov_source", "tests/fixtures/markov_source")

            val binFile = File(assetDir, MarkovBinaryIndex.ASSET_FILE_NAME)
            assertTrue("Missing ${binFile.absolutePath}", binFile.isFile)
            mappedBuffer = FileInputStream(binFile).use { fis ->
                fis.channel.map(FileChannel.MapMode.READ_ONLY, 0L, binFile.length())
            }
            binaryIndex = MarkovBinaryIndex.open(mappedBuffer)
            legacyTables = TABLE_SPECS.map { (_, fileName) ->
                LegacyMarkovTable.load(File(fixtureDir, fileName))
            }
        }
    }

    @Test
    fun all204286KeysAndDefaultsMatchOriginalJsonsBitExact() {
        var totalKeys = 0
        for (tableId in TABLE_SPECS.indices) {
            val legacy = legacyTables[tableId]
            val mapped = binaryIndex.table(tableId)

            assertEquals(
                "default2Gram mismatch for table $tableId",
                java.lang.Double.doubleToRawLongBits(legacy.default2Gram),
                java.lang.Double.doubleToRawLongBits(mapped.default2Gram)
            )
            assertEquals(
                "default3Gram mismatch for table $tableId",
                java.lang.Double.doubleToRawLongBits(legacy.default3Gram),
                java.lang.Double.doubleToRawLongBits(mapped.default3Gram)
            )
            assertEquals(
                "default4Gram mismatch for table $tableId",
                java.lang.Double.doubleToRawLongBits(legacy.default4Gram),
                java.lang.Double.doubleToRawLongBits(mapped.default4Gram)
            )

            val sections = listOf(
                2 to legacy.bigramLogp,
                3 to legacy.trigramLogp,
                4 to legacy.fourgramLogp
            )
            for ((order, map) in sections) {
                assertEquals("Entry count mismatch table=$tableId order=$order", map.size, mapped.entryCount(order))
                for ((k, expectedVal) in map) {
                    val gotVal = mapped.lookup(k)
                    assertFalse("Missing key '$k' in table=$tableId order=$order", gotVal.isNaN())
                    assertEquals(
                        "Float bit mismatch for key '$k' in table=$tableId order=$order",
                        java.lang.Float.floatToRawIntBits(expectedVal),
                        java.lang.Float.floatToRawIntBits(gotVal)
                    )
                    totalKeys++
                }
            }
        }
        assertEquals(204_286, totalKeys)
    }

    @Test
    fun boundaryMissingWrongLengthAndNonAsciiKeysReturnNaN() {
        for (tableId in TABLE_SPECS.indices) {
            val legacy = legacyTables[tableId]
            val mapped = binaryIndex.table(tableId)

            for (map in listOf(legacy.bigramLogp, legacy.trigramLogp, legacy.fourgramLogp)) {
                val minKey = map.keys.minOrNull()!!
                val maxKey = map.keys.maxOrNull()!!
                assertEquals(
                    java.lang.Float.floatToRawIntBits(map.getValue(minKey)),
                    java.lang.Float.floatToRawIntBits(mapped.lookup(minKey))
                )
                assertEquals(
                    java.lang.Float.floatToRawIntBits(map.getValue(maxKey)),
                    java.lang.Float.floatToRawIntBits(mapped.lookup(maxKey))
                )
            }

            val missingKeys = listOf(
                "", "a", "abcde",
                "!!", "\u0000\u0000", "~~", "\u007F\u007F", "^$", "\$a",
                "!!!", "\u0000\u0000\u0000", "~~~", "\u007F\u007F\u007F", "q^q",
                "!!!!", "\u0000\u0000\u0000\u0000", "~~~~", "\u007F\u007F\u007F\u007F", "qxqz",
                "üa", "ябв", "büch", "\u0080a"
            )
            for (key in missingKeys) {
                assertFalse("Test fixture unexpectedly contains '$key'",
                    key in legacy.bigramLogp || key in legacy.trigramLogp || key in legacy.fourgramLogp)
                assertTrue("Expected NaN for '$key' in table=$tableId", mapped.lookup(key).isNaN())
            }
        }
    }

    @Test
    fun scoreTextFullMatchesLegacyHashMapBitExact() {
        val probes = listOf(
            "", "a", "ab", "abc", "abcd",
            "wikipedia", "my", "gov", "payme", "click",
            "payme-uz-verify", "click-uz-login-secure", "a1b2c3d4e5f6g7h8",
            "xn--80ak6aa92e", "bücher", "---", "zzz",
            "very-long-subdomain-part-one.verify-payme-account"
        )
        for (tableId in TABLE_SPECS.indices) {
            val legacy = legacyTables[tableId]
            val mapped = binaryIndex.table(tableId)
            for (probe in probes) {
                val exp = legacy.scoreTextFull(probe)
                val got = mapped.scoreTextFull(probe)
                assertEquals(
                    "mean2 mismatch table=$tableId probe='$probe'",
                    java.lang.Double.doubleToRawLongBits(exp.mean2),
                    java.lang.Double.doubleToRawLongBits(got.mean2)
                )
                assertEquals(
                    "mean3 mismatch table=$tableId probe='$probe'",
                    java.lang.Double.doubleToRawLongBits(exp.mean3),
                    java.lang.Double.doubleToRawLongBits(got.mean3)
                )
                assertEquals(
                    "oov3 mismatch table=$tableId probe='$probe'",
                    java.lang.Double.doubleToRawLongBits(exp.oov3),
                    java.lang.Double.doubleToRawLongBits(got.oov3)
                )
                assertEquals(
                    "mean4 mismatch table=$tableId probe='$probe'",
                    java.lang.Double.doubleToRawLongBits(exp.mean4),
                    java.lang.Double.doubleToRawLongBits(got.mean4)
                )
                assertEquals(
                    "oov4 mismatch table=$tableId probe='$probe'",
                    java.lang.Double.doubleToRawLongBits(exp.oov4),
                    java.lang.Double.doubleToRawLongBits(got.oov4)
                )
            }
        }
    }

    @Test
    fun rejectsMalformedBinaryHeaders() {
        val validHeader = ByteArray(MarkovBinaryIndex.HEADER_BYTES)
        val dup = mappedBuffer.duplicate()
        dup.position(0)
        dup.get(validHeader)

        fun expectIllegalArg(mutator: (ByteBuffer) -> Unit) {
            val copy = ByteBuffer.wrap(validHeader.copyOf()).order(ByteOrder.LITTLE_ENDIAN)
            mutator(copy)
            val err = runCatching { MarkovBinaryIndex.open(copy) }.exceptionOrNull()
            assertTrue("Expected IllegalArgumentException, got $err", err is IllegalArgumentException)
        }

        // Truncated header
        val truncated = ByteBuffer.wrap(validHeader.copyOf(128))
        assertTrue(runCatching { MarkovBinaryIndex.open(truncated) }.exceptionOrNull() is IllegalArgumentException)

        // Bad magic
        expectIllegalArg { it.put(0, 'X'.code.toByte()) }
        // Unsupported version
        expectIllegalArg { it.putInt(4, 2) }
        // NaN fallback default
        expectIllegalArg { it.putDouble(MarkovBinaryIndex.DEFAULTS_OFFSET, Double.NaN) }
        // Section end beyond buffer limit (validHeader is only 256 bytes, section 0 has count 1513)
        expectIllegalArg { }
        // Overlapping section offset (< 256)
        expectIllegalArg { it.putInt(MarkovBinaryIndex.DESCRIPTORS_OFFSET, 128) }
    }

    @Test
    fun concurrentLookupsAndOffloadReloadPreservePositionAndParity() {
        val probes = listOf("wikipedia", "payme-uz-verify", "a1b2c3d4e5f6g7h8", "uzum-pul", "mygov24")
        val expected = probes.map { binaryIndex.table(MarkovBinaryIndex.TABLE_BENIGN).scoreTextFull(it) }

        val threads = 8
        val startGate = CountDownLatch(1)
        val done = CountDownLatch(threads)
        val failure = AtomicReference<Throwable?>(null)

        repeat(threads) {
            Thread {
                try {
                    assertTrue(startGate.await(5, TimeUnit.SECONDS))
                    val table = binaryIndex.table(MarkovBinaryIndex.TABLE_BENIGN)
                    repeat(500) { iter ->
                        val idx = iter % probes.size
                        val actual = table.scoreTextFull(probes[idx])
                        assertEquals(expected[idx], actual)
                    }
                } catch (t: Throwable) {
                    failure.compareAndSet(null, t)
                } finally {
                    done.countDown()
                }
            }.start()
        }
        startGate.countDown()
        assertTrue(done.await(20, TimeUnit.SECONDS))
        failure.get()?.let { throw it }

        assertEquals(0, mappedBuffer.position())
        assertEquals(mappedBuffer.capacity(), mappedBuffer.limit())

        // Verify offload/reload cycle releases weights and preserves golden parity across reloads
        val classifier = PhishingDomainClassifier.load(lazyLoad = true) { name ->
            FileInputStream(File(assetDir, name))
        }
        try {
            assertFalse(classifier.isWeightsLoaded)
            val a1 = classifier.assess("payme-uz-verify.top")
            assertNotNull(a1)
            assertEquals(0.999994, a1!!.probability, 1e-4)
            assertTrue(classifier.isWeightsLoaded)

            classifier.offload()
            assertFalse(classifier.isWeightsLoaded)

            val a2 = classifier.assess("wikipedia.org")
            assertNotNull(a2)
            assertEquals(0.002314, a2!!.probability, 1e-4)
            assertTrue(classifier.isWeightsLoaded)
        } finally {
            classifier.offload()
        }
    }
}
