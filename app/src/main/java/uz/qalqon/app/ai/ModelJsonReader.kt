package uz.qalqon.app.ai

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.util.zip.GZIPInputStream

/**
 * Pure-JVM streaming JSON pull parser with gzip magic-byte sniffing and
 * bounded decompression (mirroring CompactHashIndex without org.json or Android deps).
 */
internal class ModelJsonReader(input: InputStream) {
    private val reader = InputStreamReader(input, Charsets.UTF_8)
    private val buf = CharArray(16_384)
    private var pos = 0
    private var len = 0
    private var eof = false
    private val sb = StringBuilder(64)

    private fun ensureChars(): Boolean {
        if (pos < len) return true
        if (eof) return false
        pos = 0
        while (true) {
            val n = reader.read(buf, 0, buf.size)
            if (n < 0) {
                len = 0
                eof = true
                return false
            }
            if (n > 0) {
                len = n
                return true
            }
        }
    }

    private fun nextChar(): Int {
        if (pos >= len && !ensureChars()) return -1
        return buf[pos++].code
    }

    private fun skipWs(): Int {
        while (true) {
            if (pos >= len && !ensureChars()) return -1
            val c = buf[pos]
            if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
                return c.code
            }
            pos++
        }
    }

    fun peek(): Char {
        val c = skipWs()
        if (c < 0) throw IOException("Unexpected EOF in JSON")
        return c.toChar()
    }

    private fun expect(expected: Char) {
        val c = skipWs()
        if (c != expected.code) {
            throw IOException("Expected '$expected' but got '${if (c < 0) "EOF" else c.toChar().toString()}'")
        }
        pos++
    }

    fun readObject(onField: (String) -> Unit) {
        expect('{')
        if (peek() == '}') {
            pos++
            return
        }
        while (true) {
            val key = readString()
            expect(':')
            onField(key)
            when (val sep = peek()) {
                ',' -> pos++
                '}' -> {
                    pos++
                    return
                }
                else -> throw IOException("Expected ',' or '}' in object, got '$sep'")
            }
        }
    }

    fun readArray(onItem: () -> Unit) {
        expect('[')
        if (peek() == ']') {
            pos++
            return
        }
        while (true) {
            onItem()
            when (val sep = peek()) {
                ',' -> pos++
                ']' -> {
                    pos++
                    return
                }
                else -> throw IOException("Expected ',' or ']' in array, got '$sep'")
            }
        }
    }

    fun readString(): String {
        expect('"')
        if (pos >= len && !ensureChars()) throw IOException("Unterminated JSON string")
        val b = buf
        val limit = len
        var p = pos
        while (p < limit) {
            val ch = b[p]
            if (ch == '"') {
                val str = String(b, pos, p - pos)
                pos = p + 1
                return str
            }
            if (ch == '\\') break
            p++
        }
        sb.setLength(0)
        if (p > pos) {
            sb.append(b, pos, p - pos)
            pos = p
        }
        while (true) {
            if (pos >= len && !ensureChars()) throw IOException("Unterminated JSON string")
            var q = pos
            val lim = len
            while (q < lim) {
                val ch = b[q]
                if (ch == '"' || ch == '\\') break
                q++
            }
            if (q > pos) {
                sb.append(b, pos, q - pos)
                pos = q
            }
            if (pos >= len) continue
            val c = b[pos++]
            if (c == '"') return sb.toString()
            val esc = nextChar()
            if (esc < 0) throw IOException("Unterminated JSON escape")
            when (esc.toChar()) {
                '"', '\\', '/' -> sb.append(esc.toChar())
                'b' -> sb.append('\b')
                'f' -> sb.append('\u000C')
                'n' -> sb.append('\n')
                'r' -> sb.append('\r')
                't' -> sb.append('\t')
                'u' -> {
                    var code = 0
                    repeat(4) {
                        val h = nextChar()
                        if (h < 0) throw IOException("Incomplete unicode escape")
                        val nibble = when (h.toChar()) {
                            in '0'..'9' -> h - '0'.code
                            in 'a'..'f' -> h - 'a'.code + 10
                            in 'A'..'F' -> h - 'A'.code + 10
                            else -> throw IOException("Invalid hex in unicode escape")
                        }
                        code = (code shl 4) or nibble
                    }
                    sb.append(code.toChar())
                }
                else -> throw IOException("Invalid JSON escape '\\${esc.toChar()}'")
            }
        }
    }

    private fun readNumberToken(): String {
        val c0 = skipWs()
        if (c0 < 0) throw IOException("Unexpected EOF reading number")
        val b = buf
        var p = pos
        val limit = len
        while (p < limit) {
            val ch = b[p]
            if (ch in '0'..'9' || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                p++
            } else {
                if (p == pos) throw IOException("Expected number token")
                val str = String(b, pos, p - pos)
                pos = p
                return str
            }
        }
        sb.setLength(0)
        if (p > pos) {
            sb.append(b, pos, p - pos)
            pos = p
        }
        while (true) {
            if (pos >= len && !ensureChars()) break
            var q = pos
            val lim = len
            while (q < lim) {
                val ch = b[q]
                if (ch in '0'..'9' || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                    q++
                } else {
                    if (q > pos) sb.append(b, pos, q - pos)
                    pos = q
                    if (sb.isEmpty()) throw IOException("Expected number token")
                    return sb.toString()
                }
            }
            if (q > pos) {
                sb.append(b, pos, q - pos)
                pos = q
            }
        }
        if (sb.isEmpty()) throw IOException("Expected number token")
        return sb.toString()
    }

    fun readDouble(): Double = readNumberToken().toDouble()

    fun readLong(): Long {
        val tok = readNumberToken()
        return tok.toLongOrNull() ?: tok.toDouble().toLong()
    }

    fun readBoolean(): Boolean {
        val c = skipWs()
        if (c < 0) throw IOException("Unexpected EOF reading boolean")
        val target = if (c == 't'.code) "true" else if (c == 'f'.code) "false"
        else throw IOException("Expected boolean")
        for (expected in target) {
            val got = nextChar()
            if (got != expected.code) throw IOException("Invalid boolean token")
        }
        return target == "true"
    }

    fun readNull() {
        val c = skipWs()
        if (c != 'n'.code) throw IOException("Expected null")
        for (expected in "null") {
            if (nextChar() != expected.code) throw IOException("Invalid null token")
        }
    }

    fun skipValue() {
        when (peek()) {
            '{' -> readObject { skipValue() }
            '[' -> readArray { skipValue() }
            '"' -> readString()
            't', 'f' -> readBoolean()
            'n' -> readNull()
            else -> readNumberToken()
        }
    }

    fun readStringList(): List<String> {
        val list = ArrayList<String>()
        readArray { list.add(readString()) }
        return list
    }

    companion object {
        private const val CHUNK_BYTES = 32_768

        fun openAutoDecompress(raw: InputStream, maxBytes: Long = 16L * 1024L * 1024L): InputStream {
            val buffered = if (raw is BufferedInputStream) raw else BufferedInputStream(raw, CHUNK_BYTES)
            buffered.mark(2)
            val b0 = buffered.read()
            val b1 = if (b0 >= 0) buffered.read() else -1
            buffered.reset()
            val stream = if (b0 == 0x1F && b1 == 0x8B) {
                GZIPInputStream(buffered, CHUNK_BYTES)
            } else {
                buffered
            }
            return BoundedStream(stream, maxBytes)
        }
    }

    private class BoundedStream(
        private val delegate: InputStream,
        private val maxBytes: Long
    ) : InputStream() {
        private var readSoFar = 0L

        override fun read(): Int {
            val b = delegate.read()
            if (b >= 0) {
                readSoFar++
                if (readSoFar > maxBytes) throw IOException("Model asset exceeds $maxBytes byte limit")
            }
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            val remaining = maxBytes - readSoFar
            if (remaining <= 0L) {
                if (delegate.read() < 0) return -1
                throw IOException("Model asset exceeds $maxBytes byte limit")
            }
            val n = delegate.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n > 0) readSoFar += n.toLong()
            return n
        }

        override fun close() = delegate.close()
    }
}
