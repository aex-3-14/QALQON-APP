package uz.qalqon.app.ai

import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.util.zip.GZIPInputStream

/**
 * Pure-JVM streaming JSON pull parser with gzip magic-byte sniffing and
 * bounded decompression (mirroring CompactHashIndex without org.json or Android deps).
 */
internal class ModelJsonReader(input: InputStream) {
    private val reader = BufferedReader(InputStreamReader(input, Charsets.UTF_8), 8192)
    private var pushed = -2

    private fun nextChar(): Int {
        if (pushed != -2) {
            val c = pushed
            pushed = -2
            return c
        }
        return reader.read()
    }

    private fun unreadChar(c: Int) {
        if (c >= 0) pushed = c
    }

    private fun skipWs(): Int {
        while (true) {
            val c = nextChar()
            if (c < 0) return -1
            if (c != ' '.code && c != '\n'.code && c != '\r'.code && c != '\t'.code) {
                unreadChar(c)
                return c
            }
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
        nextChar()
    }

    fun readObject(onField: (String) -> Unit) {
        expect('{')
        if (peek() == '}') {
            nextChar()
            return
        }
        while (true) {
            val key = readString()
            expect(':')
            onField(key)
            when (val sep = peek()) {
                ',' -> nextChar()
                '}' -> {
                    nextChar()
                    return
                }
                else -> throw IOException("Expected ',' or '}' in object, got '$sep'")
            }
        }
    }

    fun readArray(onItem: () -> Unit) {
        expect('[')
        if (peek() == ']') {
            nextChar()
            return
        }
        while (true) {
            onItem()
            when (val sep = peek()) {
                ',' -> nextChar()
                ']' -> {
                    nextChar()
                    return
                }
                else -> throw IOException("Expected ',' or ']' in array, got '$sep'")
            }
        }
    }

    fun readString(): String {
        expect('"')
        val sb = StringBuilder(24)
        while (true) {
            val c = nextChar()
            if (c < 0) throw IOException("Unterminated JSON string")
            if (c == '"'.code) return sb.toString()
            if (c == '\\'.code) {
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
            } else {
                sb.append(c.toChar())
            }
        }
    }

    private fun readNumberToken(): String {
        val c0 = skipWs()
        if (c0 < 0) throw IOException("Unexpected EOF reading number")
        val sb = StringBuilder(16)
        while (true) {
            val c = nextChar()
            if (c < 0) break
            val ch = c.toChar()
            if (ch in '0'..'9' || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                sb.append(ch)
            } else {
                unreadChar(c)
                break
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
        private const val CHUNK_BYTES = 8192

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
