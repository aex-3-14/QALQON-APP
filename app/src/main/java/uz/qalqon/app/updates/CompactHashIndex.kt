package uz.qalqon.app.updates

import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.util.zip.GZIPInputStream

/**
 * Compact, sorted, in-memory SHA-256 hash index storing each hash in 32 raw bytes.
 *
 * 50,000 hashes occupy 1,600,000 bytes (1.53 MiB) of RAM.
 * Lookups use O(log N) binary search directly over the packed byte array
 * with zero per-hash object allocations.
 *
 * Pure JVM (no Android imports) so it can be unit-tested directly.
 */
class CompactHashIndex private constructor(
    private val data: ByteArray
) {
    val size: Int get() = data.size / HASH_BYTES

    fun isEmpty(): Boolean = data.isEmpty()

    fun memoryBytes(): Int = data.size

    fun contains(sha256Hex: String): Boolean {
        if (sha256Hex.length != HASH_HEX_LENGTH || data.isEmpty()) return false
        val target = ByteArray(HASH_BYTES)
        if (!decodeHexInto(sha256Hex, target, 0)) return false
        return containsBytes(target, 0)
    }

    fun containsBytes(target: ByteArray, offset: Int = 0): Boolean {
        if (offset < 0 || offset + HASH_BYTES > target.size || data.isEmpty()) return false
        var lo = 0
        var hi = size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val cmp = compareRecordToTarget(data, mid * HASH_BYTES, target, offset)
            if (cmp == 0) return true
            if (cmp < 0) lo = mid + 1 else hi = mid - 1
        }
        return false
    }

    /** Exact unique hash count across two sorted indexes in O(N + M) with zero allocations. */
    fun countUniqueCombined(other: CompactHashIndex): Int {
        val n = size
        val m = other.size
        if (n == 0) return m
        if (m == 0) return n
        var i = 0
        var j = 0
        var unique = 0
        while (i < n && j < m) {
            val cmp = compareRecordToTarget(data, i * HASH_BYTES, other.data, j * HASH_BYTES)
            when {
                cmp < 0 -> { i++; unique++ }
                cmp > 0 -> { j++; unique++ }
                else -> { i++; j++; unique++ }
            }
        }
        return unique + (n - i) + (m - j)
    }

    companion object {
        const val HASH_BYTES = 32
        const val HASH_HEX_LENGTH = 64
        const val MAX_STREAM_BYTES = 64L * 1024L * 1024L
        const val MAX_HASH_COUNT = 2_000_000
        private const val CHUNK_BUFFER_BYTES = 8192

        val EMPTY = CompactHashIndex(ByteArray(0))

        fun loadTxt(input: InputStream, initialCapacity: Int = 131_072): CompactHashIndex {
            val builder = FlatHashBuilder(initialCapacity.coerceIn(64, MAX_HASH_COUNT))
            val reader = BufferedReader(InputStreamReader(BoundedInputStream(input, MAX_STREAM_BYTES), Charsets.UTF_8), CHUNK_BUFFER_BYTES)
            reader.use { br ->
                while (true) {
                    val line = br.readLine() ?: break
                    // Fast path avoids trim()/lowercase()/parseLine() allocations on clean 64-char hex lines.
                    if (line.length == HASH_HEX_LENGTH && builder.addHex(line)) continue
                    val trimmed = line.trim()
                    if (trimmed.isEmpty() || trimmed[0] == '#') continue
                    val normalized = HashFileCodec.parseLine(trimmed) ?: continue
                    builder.addHex(normalized)
                }
            }
            return builder.build()
        }

        fun loadJsonl(input: InputStream, initialCapacity: Int = 16_384): CompactHashIndex {
            val builder = FlatHashBuilder(initialCapacity.coerceIn(64, MAX_HASH_COUNT))
            val reader = BufferedReader(InputStreamReader(BoundedInputStream(input, MAX_STREAM_BYTES), Charsets.UTF_8), CHUNK_BUFFER_BYTES)
            reader.use { br ->
                while (true) {
                    val line = br.readLine() ?: break
                    val rawHash = extractJsonlSha256(line) ?: continue
                    val normalized = HashFileCodec.parseLine(rawHash) ?: continue
                    builder.addHex(normalized)
                }
            }
            return builder.build()
        }

        fun loadGzipTxt(input: InputStream, initialCapacity: Int = 16_384): CompactHashIndex {
            return GZIPInputStream(input, CHUNK_BUFFER_BYTES).use { gz ->
                loadTxt(gz, initialCapacity)
            }
        }

        fun loadGzipJsonl(input: InputStream, initialCapacity: Int = 16_384): CompactHashIndex {
            return GZIPInputStream(input, CHUNK_BUFFER_BYTES).use { gz ->
                loadJsonl(gz, initialCapacity)
            }
        }

        fun loadAuto(assetName: String, input: InputStream, initialCapacity: Int = 16_384): CompactHashIndex {
            val lower = assetName.lowercase(java.util.Locale.ROOT)
            val baseName = if (lower.endsWith(".gz")) lower.removeSuffix(".gz") else lower
            val isJsonl = baseName.endsWith(".jsonl")
            // Detect actual GZIP magic bytes (0x1F 0x8B) rather than trusting the filename alone:
            // Android's mergeAssets task strips ".gz" and may decompress or preserve raw gzip bytes.
            val buffered = if (input is BufferedInputStream) input else BufferedInputStream(input, CHUNK_BUFFER_BYTES)
            buffered.mark(2)
            val b0 = buffered.read()
            val b1 = if (b0 >= 0) buffered.read() else -1
            buffered.reset()
            val isGzip = (b0 == 0x1F && b1 == 0x8B)
            return if (isGzip) {
                if (isJsonl) loadGzipJsonl(buffered, initialCapacity)
                else loadGzipTxt(buffered, initialCapacity)
            } else {
                if (isJsonl) loadJsonl(buffered, initialCapacity)
                else loadTxt(buffered, initialCapacity)
            }
        }

        /**
         * Allocation-free top-level JSON object scanner that extracts the string value of "sha256".
         * Respects JSON string escapes and nested objects/arrays regardless of key ordering.
         */
        internal fun extractJsonlSha256(line: String): String? {
            val n = line.length
            var i = 0
            while (i < n && line[i].isWhitespace()) i++
            if (i >= n || line[i] != '{') return null
            i++
            while (i < n) {
                while (i < n && (line[i].isWhitespace() || line[i] == ',')) i++
                if (i >= n || line[i] == '}') return null
                if (line[i] != '"') return null
                val keyStart = i + 1
                val keyEnd = scanJsonStringEnd(line, i)
                if (keyEnd < 0) return null
                val isShaKey = (keyEnd - keyStart == 6) &&
                    line.regionMatches(keyStart, "sha256", 0, 6, ignoreCase = false)
                i = keyEnd + 1
                while (i < n && line[i].isWhitespace()) i++
                if (i >= n || line[i] != ':') return null
                i++
                while (i < n && line[i].isWhitespace()) i++
                if (i >= n) return null
                if (line[i] == '"') {
                    val valStart = i + 1
                    val valEnd = scanJsonStringEnd(line, i)
                    if (valEnd < 0) return null
                    if (isShaKey) {
                        val rawLen = valEnd - valStart
                        return if (rawLen == HASH_HEX_LENGTH && line.indexOf('\\', valStart).let { it < 0 || it >= valEnd }) {
                            line.substring(valStart, valEnd)
                        } else {
                            unescapeJsonString(line, valStart, valEnd)
                        }
                    }
                    i = valEnd + 1
                } else {
                    if (isShaKey) return null
                    i = skipJsonValue(line, i)
                    if (i < 0) return null
                }
            }
            return null
        }

        private fun scanJsonStringEnd(s: String, openQuoteIdx: Int): Int {
            val n = s.length
            var i = openQuoteIdx + 1
            while (i < n) {
                val c = s[i]
                if (c == '"') return i
                if (c == '\\') {
                    i += 2
                    continue
                }
                i++
            }
            return -1
        }

        private fun unescapeJsonString(s: String, start: Int, end: Int): String? {
            val sb = StringBuilder(end - start)
            var i = start
            while (i < end) {
                val c = s[i]
                if (c == '\\') {
                    if (i + 1 >= end) return null
                    when (val esc = s[i + 1]) {
                        '"', '\\', '/' -> { sb.append(esc); i += 2 }
                        'b' -> { sb.append('\b'); i += 2 }
                        'f' -> { sb.append('\u000C'); i += 2 }
                        'n' -> { sb.append('\n'); i += 2 }
                        'r' -> { sb.append('\r'); i += 2 }
                        't' -> { sb.append('\t'); i += 2 }
                        'u' -> {
                            if (i + 6 > end) return null
                            val code = s.substring(i + 2, i + 6).toIntOrNull(16) ?: return null
                            sb.append(code.toChar())
                            i += 6
                        }
                        else -> return null
                    }
                } else {
                    sb.append(c)
                    i++
                }
            }
            return sb.toString()
        }

        private fun skipJsonValue(s: String, start: Int): Int {
            val n = s.length
            var i = start
            if (i >= n) return -1
            return when (s[i]) {
                '{' , '[' -> {
                    var depth = 0
                    while (i < n) {
                        val c = s[i]
                        if (c == '"') {
                            val end = scanJsonStringEnd(s, i)
                            if (end < 0) return -1
                            i = end + 1
                            continue
                        }
                        if (c == '{' || c == '[') depth++
                        else if (c == '}' || c == ']') {
                            depth--
                            if (depth == 0) return i + 1
                        }
                        i++
                    }
                    -1
                }
                else -> {
                    while (i < n && s[i] != ',' && s[i] != '}' && !s[i].isWhitespace()) i++
                    i
                }
            }
        }

        private fun hexNibble(c: Char): Int = when (c) {
            in '0'..'9' -> c.code - '0'.code
            in 'a'..'f' -> c.code - 'a'.code + 10
            in 'A'..'F' -> c.code - 'A'.code + 10
            else -> -1
        }

        internal fun decodeHexInto(hex: String, dst: ByteArray, dstOffset: Int): Boolean {
            if (hex.length != HASH_HEX_LENGTH) return false
            for (i in 0 until HASH_BYTES) {
                val hi = hexNibble(hex[i * 2])
                val lo = hexNibble(hex[i * 2 + 1])
                if (hi < 0 || lo < 0) return false
                dst[dstOffset + i] = ((hi shl 4) or lo).toByte()
            }
            return true
        }

        private fun compareRecordToTarget(
            a: ByteArray, aOffset: Int,
            b: ByteArray, bOffset: Int
        ): Int {
            for (k in 0 until HASH_BYTES) {
                val av = a[aOffset + k].toInt() and 0xFF
                val bv = b[bOffset + k].toInt() and 0xFF
                if (av != bv) return av - bv
            }
            return 0
        }
    }

    private class BoundedInputStream(
        private val delegate: InputStream,
        private val maxBytes: Long
    ) : InputStream() {
        private var readSoFar = 0L

        override fun read(): Int {
            val b = delegate.read()
            if (b >= 0) {
                readSoFar++
                if (readSoFar > maxBytes) throw IOException("Stream exceeds $maxBytes byte safety limit")
            }
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            val remaining = maxBytes - readSoFar
            if (remaining <= 0L) {
                val probe = delegate.read()
                if (probe < 0) return -1
                throw IOException("Stream exceeds $maxBytes byte safety limit")
            }
            val cappedLen = minOf(len.toLong(), remaining).toInt()
            val n = delegate.read(b, off, cappedLen)
            if (n > 0) readSoFar += n.toLong()
            return n
        }

        override fun close() = delegate.close()
    }

    private class FlatHashBuilder(initialCapacity: Int) {
        private var buf = ByteArray(initialCapacity * HASH_BYTES)
        private var count = 0
        private var strictlySorted = true

        fun addHex(hex64: String): Boolean {
            if (count >= MAX_HASH_COUNT) return false
            val neededBytes = (count + 1) * HASH_BYTES
            if (neededBytes > buf.size) {
                val currentCap = buf.size / HASH_BYTES
                val nextCap = minOf(MAX_HASH_COUNT, maxOf(currentCap + (currentCap ushr 1), count + 1024))
                buf = buf.copyOf(nextCap * HASH_BYTES)
            }
            val off = count * HASH_BYTES
            if (!decodeHexInto(hex64, buf, off)) return false
            if (strictlySorted && count > 0) {
                if (compareRecordToTarget(buf, (count - 1) * HASH_BYTES, buf, off) >= 0) {
                    strictlySorted = false
                }
            }
            count++
            return true
        }

        fun build(): CompactHashIndex {
            if (count == 0) return EMPTY
            if (!strictlySorted && count > 1) {
                sortInPlace(count)
                val unique = deduplicateInPlace(count)
                val exactBytes = unique * HASH_BYTES
                return CompactHashIndex(if (buf.size == exactBytes) buf else buf.copyOf(exactBytes))
            }
            val exactBytes = count * HASH_BYTES
            return CompactHashIndex(if (buf.size == exactBytes) buf else buf.copyOf(exactBytes))
        }

        private fun deduplicateInPlace(n: Int): Int {
            var write = 1
            for (read in 1 until n) {
                if (compareRecordToTarget(buf, (write - 1) * HASH_BYTES, buf, read * HASH_BYTES) != 0) {
                    if (write != read) {
                        System.arraycopy(buf, read * HASH_BYTES, buf, write * HASH_BYTES, HASH_BYTES)
                    }
                    write++
                }
            }
            return write
        }

        private fun sortInPlace(n: Int) {
            val pivot = ByteArray(HASH_BYTES)
            val tmp = ByteArray(HASH_BYTES)
            val stackLo = IntArray(128)
            val stackHi = IntArray(128)
            val stackDepth = IntArray(128)
            var sp = 0
            val maxDepth = 2 * (31 - Integer.numberOfLeadingZeros(n.coerceAtLeast(2)))

            stackLo[0] = 0
            stackHi[0] = n - 1
            stackDepth[0] = maxDepth
            sp = 1

            fun swap(i: Int, j: Int) {
                if (i == j) return
                val iOff = i * HASH_BYTES
                val jOff = j * HASH_BYTES
                System.arraycopy(buf, iOff, tmp, 0, HASH_BYTES)
                System.arraycopy(buf, jOff, buf, iOff, HASH_BYTES)
                System.arraycopy(tmp, 0, buf, jOff, HASH_BYTES)
            }

            fun insertionSort(lo: Int, hi: Int) {
                for (i in lo + 1..hi) {
                    System.arraycopy(buf, i * HASH_BYTES, tmp, 0, HASH_BYTES)
                    var j = i - 1
                    while (j >= lo && compareRecordToTarget(buf, j * HASH_BYTES, tmp, 0) > 0) {
                        System.arraycopy(buf, j * HASH_BYTES, buf, (j + 1) * HASH_BYTES, HASH_BYTES)
                        j--
                    }
                    System.arraycopy(tmp, 0, buf, (j + 1) * HASH_BYTES, HASH_BYTES)
                }
            }

            fun heapSort(lo: Int, hi: Int) {
                val len = hi - lo + 1
                fun siftDown(rootRel: Int, size: Int) {
                    var root = rootRel
                    while (true) {
                        val left = root * 2 + 1
                        if (left >= size) break
                        var largest = root
                        if (compareRecordToTarget(buf, (lo + largest) * HASH_BYTES, buf, (lo + left) * HASH_BYTES) < 0) {
                            largest = left
                        }
                        val right = left + 1
                        if (right < size && compareRecordToTarget(buf, (lo + largest) * HASH_BYTES, buf, (lo + right) * HASH_BYTES) < 0) {
                            largest = right
                        }
                        if (largest == root) break
                        swap(lo + root, lo + largest)
                        root = largest
                    }
                }
                for (start in (len ushr 1) - 1 downTo 0) siftDown(start, len)
                for (end in len - 1 downTo 1) {
                    swap(lo, lo + end)
                    siftDown(0, end)
                }
            }

            while (sp > 0) {
                sp--
                val lo = stackLo[sp]
                val hi = stackHi[sp]
                val depth = stackDepth[sp]
                val len = hi - lo + 1
                if (len <= 16) {
                    if (len > 1) insertionSort(lo, hi)
                    continue
                }
                if (depth <= 0) {
                    heapSort(lo, hi)
                    continue
                }
                val mid = (lo + hi) ushr 1
                if (compareRecordToTarget(buf, mid * HASH_BYTES, buf, lo * HASH_BYTES) < 0) swap(lo, mid)
                if (compareRecordToTarget(buf, hi * HASH_BYTES, buf, lo * HASH_BYTES) < 0) swap(lo, hi)
                if (compareRecordToTarget(buf, hi * HASH_BYTES, buf, mid * HASH_BYTES) < 0) swap(mid, hi)
                System.arraycopy(buf, mid * HASH_BYTES, pivot, 0, HASH_BYTES)

                var lt = lo
                var i = lo
                var gt = hi
                while (i <= gt) {
                    val cmp = compareRecordToTarget(buf, i * HASH_BYTES, pivot, 0)
                    when {
                        cmp < 0 -> { swap(lt, i); lt++; i++ }
                        cmp > 0 -> { swap(i, gt); gt-- }
                        else -> i++
                    }
                }
                val nextDepth = depth - 1
                val leftSize = lt - lo
                val rightSize = hi - gt
                if (leftSize > rightSize) {
                    if (lt - 1 > lo) { stackLo[sp] = lo; stackHi[sp] = lt - 1; stackDepth[sp] = nextDepth; sp++ }
                    if (hi > gt + 1) { stackLo[sp] = gt + 1; stackHi[sp] = hi; stackDepth[sp] = nextDepth; sp++ }
                } else {
                    if (hi > gt + 1) { stackLo[sp] = gt + 1; stackHi[sp] = hi; stackDepth[sp] = nextDepth; sp++ }
                    if (lt - 1 > lo) { stackLo[sp] = lo; stackHi[sp] = lt - 1; stackDepth[sp] = nextDepth; sp++ }
                }
            }
        }
    }
}
