package uz.qalqon.app.ai

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Read-only, memory-mappable binary index ("QMK1") replacing the 4 JSON Markov tables.
 *
 * All lookups operate directly over a read-only [ByteBuffer] via absolute offsets (never
 * mutating `position()`, `limit()`, or `mark()`) with zero per-lookup heap allocations.
 *
 * Pure JVM (no Android dependencies).
 */
internal class MarkovBinaryIndex private constructor(
    private val buf: ByteBuffer,
    private val defaults: DoubleArray,
    private val sectionOffsets: IntArray,
    private val sectionCounts: IntArray
) {
    class MarkovTable internal constructor(
        private val buf: ByteBuffer,
        private val biOffset: Int,
        private val biCount: Int,
        private val triOffset: Int,
        private val triCount: Int,
        private val quadOffset: Int,
        private val quadCount: Int,
        val default2Gram: Double,
        val default3Gram: Double,
        val default4Gram: Double
    ) {
        fun entryCount(order: Int): Int = when (order) {
            2 -> biCount
            3 -> triCount
            4 -> quadCount
            else -> throw IllegalArgumentException("Unsupported n-gram order: $order")
        }

        fun lookup(key: String): Float = when (key.length) {
            2 -> lookup2(key[0], key[1])
            3 -> lookup3(key[0], key[1], key[2])
            4 -> lookup4(key[0], key[1], key[2], key[3])
            else -> Float.NaN
        }

        fun lookup2(c0: Char, c1: Char): Float {
            if (((c0.code or c1.code) ushr 7) != 0 || biCount <= 0) return Float.NaN
            val b0 = c0.code
            val b1 = c1.code
            var lo = 0
            var hi = biCount - 1
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val off = biOffset + mid * 6
                var cmp = (buf.get(off).toInt() and 0xFF) - b0
                if (cmp == 0) cmp = (buf.get(off + 1).toInt() and 0xFF) - b1
                if (cmp == 0) return buf.getFloat(off + 2)
                if (cmp < 0) lo = mid + 1 else hi = mid - 1
            }
            return Float.NaN
        }

        fun lookup3(c0: Char, c1: Char, c2: Char): Float {
            if (((c0.code or c1.code or c2.code) ushr 7) != 0 || triCount <= 0) return Float.NaN
            val b0 = c0.code
            val b1 = c1.code
            val b2 = c2.code
            var lo = 0
            var hi = triCount - 1
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val off = triOffset + mid * 7
                var cmp = (buf.get(off).toInt() and 0xFF) - b0
                if (cmp == 0) cmp = (buf.get(off + 1).toInt() and 0xFF) - b1
                if (cmp == 0) cmp = (buf.get(off + 2).toInt() and 0xFF) - b2
                if (cmp == 0) return buf.getFloat(off + 3)
                if (cmp < 0) lo = mid + 1 else hi = mid - 1
            }
            return Float.NaN
        }

        fun lookup4(c0: Char, c1: Char, c2: Char, c3: Char): Float {
            if (((c0.code or c1.code or c2.code or c3.code) ushr 7) != 0 || quadCount <= 0) return Float.NaN
            val b0 = c0.code
            val b1 = c1.code
            val b2 = c2.code
            val b3 = c3.code
            var lo = 0
            var hi = quadCount - 1
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val off = quadOffset + mid * 8
                var cmp = (buf.get(off).toInt() and 0xFF) - b0
                if (cmp == 0) cmp = (buf.get(off + 1).toInt() and 0xFF) - b1
                if (cmp == 0) cmp = (buf.get(off + 2).toInt() and 0xFF) - b2
                if (cmp == 0) cmp = (buf.get(off + 3).toInt() and 0xFF) - b3
                if (cmp == 0) return buf.getFloat(off + 4)
                if (cmp < 0) lo = mid + 1 else hi = mid - 1
            }
            return Float.NaN
        }

        fun scoreTextFull(s: String): DomainFeatureExtractor.MarkovStats {
            if (s.isEmpty()) {
                return DomainFeatureExtractor.MarkovStats(default2Gram, default3Gram, 1.0, default4Gram, 1.0)
            }
            val n = s.length + 2
            var biSum = 0.0
            val biN = maxOf(n - 1, 1)
            for (i in 0 until (n - 1)) {
                val v = lookup2(paddedChar(s, i), paddedChar(s, i + 1))
                biSum += if (!v.isNaN()) v.toDouble() else default2Gram
            }
            val triN = n - 2
            if (triN <= 0) {
                return DomainFeatureExtractor.MarkovStats(
                    biSum / biN.toDouble(),
                    default3Gram,
                    1.0,
                    default4Gram,
                    1.0
                )
            }
            var triSum = 0.0
            var oov3 = 0
            for (i in 0 until triN) {
                val v = lookup3(paddedChar(s, i), paddedChar(s, i + 1), paddedChar(s, i + 2))
                if (!v.isNaN()) {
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
                val v = lookup4(
                    paddedChar(s, i),
                    paddedChar(s, i + 1),
                    paddedChar(s, i + 2),
                    paddedChar(s, i + 3)
                )
                if (!v.isNaN()) {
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

        private fun paddedChar(s: String, idx: Int): Char = when (idx) {
            0 -> '^'
            s.length + 1 -> '$'
            else -> s[idx - 1]
        }
    }

    fun table(tableId: Int): MarkovTable {
        require(tableId in 0 until TABLE_COUNT) { "Invalid Markov tableId: $tableId" }
        val base = tableId * ORDERS_PER_TABLE
        return MarkovTable(
            buf = buf,
            biOffset = sectionOffsets[base],
            biCount = sectionCounts[base],
            triOffset = sectionOffsets[base + 1],
            triCount = sectionCounts[base + 1],
            quadOffset = sectionOffsets[base + 2],
            quadCount = sectionCounts[base + 2],
            default2Gram = defaults[base],
            default3Gram = defaults[base + 1],
            default4Gram = defaults[base + 2]
        )
    }

    companion object {
        const val ASSET_FILE_NAME = "markov_tables.bin"
        const val TABLE_BENIGN = 0
        const val TABLE_PHISH = 1
        const val TABLE_MAINSTREAM_BENIGN = 2
        const val TABLE_MAINSTREAM_PHISH = 3

        const val HEADER_BYTES = 256
        const val FORMAT_VERSION = 1
        const val TABLE_COUNT = 4
        const val ORDERS_PER_TABLE = 3
        const val SECTION_COUNT = TABLE_COUNT * ORDERS_PER_TABLE
        const val DEFAULTS_OFFSET = 16
        const val DESCRIPTORS_OFFSET = 112
        const val DESCRIPTOR_BYTES = 12
        const val MAX_INDEX_BYTES = 8 * 1024 * 1024

        private val MAGIC_BYTES = byteArrayOf(
            'Q'.code.toByte(),
            'M'.code.toByte(),
            'K'.code.toByte(),
            '1'.code.toByte()
        )

        fun open(rawBuffer: ByteBuffer): MarkovBinaryIndex {
            val buf = rawBuffer.duplicate().asReadOnlyBuffer().order(ByteOrder.LITTLE_ENDIAN)
            val limit = buf.limit()
            require(limit in HEADER_BYTES..MAX_INDEX_BYTES) {
                "Invalid Markov binary index size: $limit"
            }
            for (i in MAGIC_BYTES.indices) {
                require(buf.get(i) == MAGIC_BYTES[i]) { "Invalid Markov binary index magic" }
            }
            val version = buf.getInt(4)
            require(version == FORMAT_VERSION) { "Unsupported Markov index version: $version" }
            val tableCount = buf.getInt(8)
            require(tableCount == TABLE_COUNT) { "Unexpected Markov table count: $tableCount" }
            val sectionCount = buf.getInt(12)
            require(sectionCount == SECTION_COUNT) { "Unexpected Markov section count: $sectionCount" }

            val defaults = DoubleArray(SECTION_COUNT) { idx ->
                val d = buf.getDouble(DEFAULTS_OFFSET + idx * 8)
                require(d.isFinite()) { "Non-finite Markov default at index $idx: $d" }
                d
            }

            val offsets = IntArray(SECTION_COUNT)
            val counts = IntArray(SECTION_COUNT)
            var prevEnd = HEADER_BYTES.toLong()
            for (s in 0 until SECTION_COUNT) {
                val descOff = DESCRIPTORS_OFFSET + s * DESCRIPTOR_BYTES
                val secOffset = buf.getInt(descOff)
                val secCount = buf.getInt(descOff + 4)
                val keyLen = buf.getShort(descOff + 8).toInt() and 0xFFFF
                val stride = buf.getShort(descOff + 10).toInt() and 0xFFFF

                val expectedKeyLen = (s % ORDERS_PER_TABLE) + 2
                val expectedStride = expectedKeyLen + 4
                require(keyLen == expectedKeyLen && stride == expectedStride) {
                    "Invalid Markov section[$s] layout: keyLen=$keyLen, stride=$stride"
                }
                require(secOffset >= HEADER_BYTES && (secOffset and 3) == 0 && secOffset.toLong() >= prevEnd) {
                    "Invalid Markov section[$s] offset=$secOffset (prevEnd=$prevEnd)"
                }
                require(secCount >= 0) { "Negative Markov section[$s] count=$secCount" }
                val secEnd = secOffset.toLong() + secCount.toLong() * stride.toLong()
                require(secEnd <= limit.toLong()) {
                    "Markov section[$s] end=$secEnd exceeds buffer limit=$limit"
                }
                offsets[s] = secOffset
                counts[s] = secCount
                prevEnd = secEnd
            }

            return MarkovBinaryIndex(buf, defaults, offsets, counts)
        }
    }
}
