package uz.qalqon.app.security

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream
import java.util.zip.ZipException

/**
 * Read-only manual ZIP parser for APKs that inspects EOCD, Central Directory, and Local File
 * Headers directly via positional `FileChannel` reads and decodes Stored / Deflate entries while
 * ignoring general-purpose bit 0 (`0x0001`, encryption flag).
 */
internal class RawApkZipReader(apkFile: File) : Closeable {

    data class RawZipEntry(
        val name: String,
        val cdFlags: Int,
        val cdMethod: Int,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val localHeaderOffset: Long
    ) {
        val hasCdEncryptionFlag: Boolean get() = (cdFlags and FLAG_ENCRYPTED) != 0
    }

    private data class LocalFileHeader(
        val lfhFlags: Int,
        val lfhMethod: Int,
        val dataOffset: Long
    )

    private val raf: RandomAccessFile
    private val channel: FileChannel
    val fileLength: Long
    val entries: List<RawZipEntry>

    @Volatile
    private var closed = false

    init {
        if (!apkFile.isFile || !apkFile.canRead()) {
            throw IOException("APK file is unavailable or unreadable: ${apkFile.name}")
        }
        val openedRaf = RandomAccessFile(apkFile, "r")
        val openedChannel = openedRaf.channel
        try {
            raf = openedRaf
            channel = openedChannel
            fileLength = openedChannel.size()
            entries = parseCentralDirectory()
        } catch (t: Throwable) {
            runCatching { openedChannel.close() }
            runCatching { openedRaf.close() }
            throw t
        }
    }

    private fun ensureOpen() {
        if (closed) throw IOException("RawApkZipReader is closed")
    }

    private fun readFully(position: Long, dest: ByteBuffer) {
        ensureOpen()
        var currentPos = position
        while (dest.hasRemaining()) {
            val n = channel.read(dest, currentPos)
            if (n <= 0) {
                throw ZipException("Unexpected EOF while reading ZIP structure at offset $currentPos")
            }
            currentPos += n
        }
    }

    private fun parseCentralDirectory(): List<RawZipEntry> {
        if (fileLength < EOCD_MIN_SIZE) {
            throw ZipException("File too small to be a ZIP archive ($fileLength bytes)")
        }
        val tailSize = minOf(fileLength, (EOCD_MIN_SIZE + MAX_COMMENT_SIZE).toLong()).toInt()
        val tailStart = fileLength - tailSize
        val tail = ByteArray(tailSize)
        readFully(tailStart, ByteBuffer.wrap(tail))
        val tailBuf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)

        var selectedCdOffset = -1L
        var selectedCdSize = -1L
        var fallbackCdOffset = -1L
        var fallbackCdSize = -1L

        for (i in (tailSize - EOCD_MIN_SIZE) downTo 0) {
            if (tailBuf.getInt(i) != SIG_EOCD) continue
            val eocdPos = tailStart + i
            val cdSize = tailBuf.getInt(i + 12).toLong() and 0xFFFFFFFFL
            val cdOffset = tailBuf.getInt(i + 16).toLong() and 0xFFFFFFFFL
            val commentLen = tailBuf.getShort(i + 20).toInt() and 0xFFFF
            if (cdOffset > eocdPos || cdSize > eocdPos - cdOffset) continue

            if (eocdPos + EOCD_MIN_SIZE.toLong() + commentLen.toLong() == fileLength) {
                selectedCdOffset = cdOffset
                selectedCdSize = cdSize
                break
            }
            if (fallbackCdOffset < 0L && cdSize >= 4L && cdOffset + 4L <= eocdPos) {
                val sigBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                readFully(cdOffset, sigBuf)
                sigBuf.flip()
                if (sigBuf.getInt(0) == SIG_CD) {
                    fallbackCdOffset = cdOffset
                    fallbackCdSize = cdSize
                }
            }
        }

        val cdOffset = if (selectedCdOffset >= 0L) selectedCdOffset else fallbackCdOffset
        val cdSize = if (selectedCdOffset >= 0L) selectedCdSize else fallbackCdSize
        if (cdOffset < 0L || cdSize < 0L) {
            throw ZipException("ZIP End of Central Directory record not found")
        }
        if (cdSize > MAX_CD_BYTES) {
            throw ZipException("ZIP Central Directory exceeds safe size limit ($cdSize bytes)")
        }
        if (cdOffset > fileLength || cdSize > fileLength - cdOffset) {
            throw ZipException("ZIP Central Directory extends past end of file")
        }

        val cdBytes = ByteArray(cdSize.toInt())
        if (cdBytes.isNotEmpty()) {
            readFully(cdOffset, ByteBuffer.wrap(cdBytes))
        }
        val cdBuf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
        val parsed = ArrayList<RawZipEntry>(minOf((cdBytes.size / CD_FIXED_HEADER_SIZE).coerceAtLeast(1), 256))

        var pos = 0
        while (pos + CD_FIXED_HEADER_SIZE <= cdBytes.size) {
            val sig = cdBuf.getInt(pos)
            if (sig != SIG_CD) {
                if (pos == 0) {
                    throw ZipException("Invalid ZIP Central Directory header signature")
                }
                break
            }
            if (parsed.size >= MAX_ENTRIES) {
                throw ZipException("ZIP entry count exceeds safe inspection limit ($MAX_ENTRIES)")
            }
            val cdFlags = cdBuf.getShort(pos + 8).toInt() and 0xFFFF
            val cdMethod = cdBuf.getShort(pos + 10).toInt() and 0xFFFF
            val compressedSize = cdBuf.getInt(pos + 20).toLong() and 0xFFFFFFFFL
            val uncompressedSize = cdBuf.getInt(pos + 24).toLong() and 0xFFFFFFFFL
            val nameLen = cdBuf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = cdBuf.getShort(pos + 30).toInt() and 0xFFFF
            val commentLen = cdBuf.getShort(pos + 32).toInt() and 0xFFFF
            val localHeaderOffset = cdBuf.getInt(pos + 42).toLong() and 0xFFFFFFFFL

            val nextPos = pos.toLong() + CD_FIXED_HEADER_SIZE.toLong() +
                nameLen.toLong() + extraLen.toLong() + commentLen.toLong()
            if (nextPos > cdBytes.size.toLong()) {
                throw ZipException("Truncated ZIP Central Directory entry")
            }
            val name = String(cdBytes, pos + CD_FIXED_HEADER_SIZE, nameLen, Charsets.UTF_8)
            parsed.add(
                RawZipEntry(
                    name = name,
                    cdFlags = cdFlags,
                    cdMethod = cdMethod,
                    compressedSize = compressedSize,
                    uncompressedSize = uncompressedSize,
                    localHeaderOffset = localHeaderOffset
                )
            )
            pos = nextPos.toInt()
        }
        return parsed
    }

    private fun readLocalHeader(entry: RawZipEntry): LocalFileHeader {
        ensureOpen()
        if (entry.localHeaderOffset < 0L || entry.localHeaderOffset + LFH_FIXED_HEADER_SIZE > fileLength) {
            throw ZipException("Local File Header offset out of bounds for '${entry.name}'")
        }
        val raw = ByteArray(LFH_FIXED_HEADER_SIZE)
        readFully(entry.localHeaderOffset, ByteBuffer.wrap(raw))
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.getInt(0) != SIG_LFH) {
            throw ZipException("Invalid Local File Header signature for '${entry.name}'")
        }
        val lfhFlags = buf.getShort(6).toInt() and 0xFFFF
        val lfhMethod = buf.getShort(8).toInt() and 0xFFFF
        val lfhNameLen = buf.getShort(26).toInt() and 0xFFFF
        val lfhExtraLen = buf.getShort(28).toInt() and 0xFFFF
        val dataOffset = entry.localHeaderOffset + LFH_FIXED_HEADER_SIZE.toLong() +
            lfhNameLen.toLong() + lfhExtraLen.toLong()
        if (dataOffset < 0L || entry.compressedSize < 0L ||
            dataOffset > fileLength || entry.compressedSize > fileLength - dataOffset
        ) {
            throw ZipException("ZIP entry data range out of bounds for '${entry.name}'")
        }
        return LocalFileHeader(
            lfhFlags = lfhFlags,
            lfhMethod = lfhMethod,
            dataOffset = dataOffset
        )
    }

    /**
     * Returns `true` if any Central Directory entry sets encryption bit 0 (`0x0001`),
     * or if a critical APK entry (`AndroidManifest.xml`, `resources.arsc`, `classes*.dex`)
     * sets bit 0 (`0x0001`) in its Local File Header.
     */
    fun hasAnyEncryptionFlag(): Boolean {
        ensureOpen()
        if (entries.any { it.hasCdEncryptionFlag }) return true
        for (entry in entries) {
            if (!isCriticalApkEntry(entry.name)) continue
            val lfh = runCatching { readLocalHeader(entry) }.getOrNull() ?: continue
            if ((lfh.lfhFlags and FLAG_ENCRYPTED) != 0) return true
        }
        return false
    }

    /**
     * Returns `true` if any ZIP encryption bit/method indicator is present
     * (bit 0 `0x0001`, strong encryption `0x0040`, CD encryption `0x2000`, or WinZip AES method 99).
     */
    fun hasAnyEncryptionIndicator(): Boolean {
        if (hasAnyEncryptionFlag()) return true
        return entries.any {
            (it.cdFlags and FLAG_STRONG_ENCRYPTED) != 0 ||
                (it.cdFlags and FLAG_CD_ENCRYPTED) != 0 ||
                it.cdMethod == METHOD_WINZIP_AES
        }
    }

    fun findEntry(name: String): RawZipEntry? = entries.firstOrNull { it.name == name }

    fun findDexEntries(): List<RawZipEntry> = entries.filter { DEX_ENTRY_REGEX.matches(it.name) }

    fun openEntryStream(entry: RawZipEntry): InputStream {
        val lfh = readLocalHeader(entry)
        val method = when {
            entry.cdMethod == METHOD_STORED || entry.cdMethod == METHOD_DEFLATED -> entry.cdMethod
            lfh.lfhMethod == METHOD_STORED || lfh.lfhMethod == METHOD_DEFLATED -> lfh.lfhMethod
            else -> throw ZipException(
                "Unsupported ZIP compression method for '${entry.name}': cd=${entry.cdMethod}, lfh=${lfh.lfhMethod}"
            )
        }
        val slice = ChannelSliceInputStream(lfh.dataOffset, entry.compressedSize)
        return when (method) {
            METHOD_STORED -> slice
            METHOD_DEFLATED -> {
                val inflater = Inflater(/* nowrap = */ true)
                try {
                    SafeInflaterInputStream(PaddedDeflateSourceStream(slice), inflater)
                } catch (t: Throwable) {
                    runCatching { inflater.end() }
                    throw t
                }
            }
            else -> throw ZipException("Unsupported compression method: $method")
        }
    }

    fun readEntryBytes(entry: RawZipEntry, maxBytes: Long = DEFAULT_MAX_ENTRY_BYTES): ByteArray {
        require(maxBytes >= 0L) { "maxBytes must be non-negative" }
        val maxInt = maxBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val acc = ExactByteAccumulator(
            maxBytes = maxInt,
            expectedSize = entry.uncompressedSize,
            compressedSize = entry.compressedSize
        )
        openEntryStream(entry).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (!acc.append(buffer, 0, n)) {
                    throw ZipException("ZIP entry '${entry.name}' exceeds maximum safe size ($maxBytes bytes)")
                }
            }
        }
        return acc.takeExact()
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { channel.close() }
        runCatching { raf.close() }
    }

    private inner class ChannelSliceInputStream(
        private var position: Long,
        private var remaining: Long
    ) : InputStream() {
        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n <= 0) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (off < 0 || len < 0 || len > b.size - off) {
                throw IndexOutOfBoundsException()
            }
            if (len == 0) return 0
            if (remaining <= 0L) return -1
            ensureOpen()
            val toRead = minOf(len.toLong(), remaining).toInt()
            val buf = ByteBuffer.wrap(b, off, toRead)
            val n = channel.read(buf, position)
            if (n <= 0) return -1
            position += n
            remaining -= n
            return n
        }

        // Underlying channel is owned by RawApkZipReader and reused across entries.
        override fun close() = Unit
    }

    /**
     * Appends one dummy 0x00 byte after deflated payload bytes when `Inflater(nowrap = true)`
     * is used, avoiding JDK/zlib spurious EOFException on certain valid deflate streams.
     */
    private class PaddedDeflateSourceStream(
        private val delegate: InputStream
    ) : InputStream() {
        private var dummySent = false

        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n <= 0) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (off < 0 || len < 0 || len > b.size - off) {
                throw IndexOutOfBoundsException()
            }
            if (len == 0) return 0
            val n = delegate.read(b, off, len)
            if (n >= 0) return n
            if (!dummySent) {
                dummySent = true
                b[off] = 0
                return 1
            }
            return -1
        }

        override fun close() {
            delegate.close()
        }
    }

    private class SafeInflaterInputStream(
        source: InputStream,
        private val inflater: Inflater
    ) : InflaterInputStream(source, inflater, 8192) {
        private var streamClosed = false

        override fun close() {
            if (streamClosed) return
            streamClosed = true
            try {
                super.close()
            } finally {
                inflater.end()
            }
        }
    }

    companion object {
        const val FLAG_ENCRYPTED = 0x0001
        private const val FLAG_STRONG_ENCRYPTED = 0x0040
        private const val FLAG_CD_ENCRYPTED = 0x2000
        const val METHOD_STORED = 0
        const val METHOD_DEFLATED = 8
        private const val METHOD_WINZIP_AES = 99

        private const val SIG_EOCD = 0x06054B50
        private const val SIG_CD = 0x02014B50
        private const val SIG_LFH = 0x04034B50

        private const val EOCD_MIN_SIZE = 22
        private const val MAX_COMMENT_SIZE = 65_535
        private const val CD_FIXED_HEADER_SIZE = 46
        private const val LFH_FIXED_HEADER_SIZE = 30

        const val MAX_CD_BYTES = 32L * 1024 * 1024
        const val DEFAULT_MAX_ENTRY_BYTES = 32L * 1024 * 1024
        const val MAX_ENTRIES = 250_000

        val DEX_ENTRY_REGEX = Regex("^classes\\d*\\.dex$")

        fun isCriticalApkEntry(name: String): Boolean =
            name == "AndroidManifest.xml" || name == "resources.arsc" || DEX_ENTRY_REGEX.matches(name)

        fun isDexPayload(bytes: ByteArray): Boolean =
            bytes.size >= 4 &&
                bytes[0] == 0x64.toByte() &&
                bytes[1] == 0x65.toByte() &&
                bytes[2] == 0x78.toByte() &&
                bytes[3] == 0x0A.toByte()

        fun openOrNull(apkFile: File): RawApkZipReader? =
            runCatching { RawApkZipReader(apkFile) }.getOrNull()
    }
}

/**
 * Single-buffer accumulator that avoids ByteArrayOutputStream's 2x growth + toByteArray()
 * peak double-allocation when reading DEX/manifest payloads up to [maxBytes].
 */
internal class ExactByteAccumulator(
    private val maxBytes: Int,
    expectedSize: Long = -1L,
    compressedSize: Long = -1L
) {
    private var buf: ByteArray
    private var size = 0

    init {
        require(maxBytes >= 0) { "maxBytes must be non-negative" }
        val initCap = computeInitialCapacity(maxBytes, expectedSize, compressedSize)
        buf = if (initCap == 0) EMPTY else ByteArray(initCap)
    }

    val bytesRead: Int get() = size

    fun append(src: ByteArray, off: Int, len: Int): Boolean {
        if (len <= 0) return true
        if (len > maxBytes - size) return false
        val needed = size + len
        if (needed > buf.size) {
            val grown = (buf.size.toLong() + (buf.size.toLong() ushr 1)).coerceAtLeast(maxOf(needed.toLong(), 4096L))
            val nextCap = minOf(maxBytes.toLong(), grown).toInt()
            buf = buf.copyOf(nextCap)
        }
        System.arraycopy(src, off, buf, size, len)
        size = needed
        return true
    }

    /** Returns the backing array directly when exactly full and releases internal retention. */
    fun takeExact(): ByteArray {
        val current = buf
        val currentSize = size
        buf = EMPTY
        size = 0
        return if (currentSize == current.size) current else current.copyOf(currentSize)
    }

    companion object {
        private val EMPTY = ByteArray(0)
        private const val MIN_INIT_CAP = 4096
        private const val DEFAULT_INIT_CAP = 256 * 1024

        internal fun computeInitialCapacity(maxBytes: Int, expectedSize: Long, compressedSize: Long): Int {
            if (maxBytes == 0) return 0
            if (expectedSize <= 0L) return minOf(maxBytes, DEFAULT_INIT_CAP)
            val safeCap = if (compressedSize > 0L) {
                val boundedByRatio = if (compressedSize > Long.MAX_VALUE / 16L) maxBytes.toLong()
                else maxOf(compressedSize * 16L, DEFAULT_INIT_CAP.toLong())
                minOf(expectedSize, maxBytes.toLong(), boundedByRatio)
            } else {
                minOf(expectedSize, DEFAULT_INIT_CAP.toLong())
            }
            return safeCap.toInt().coerceIn(minOf(maxBytes, MIN_INIT_CAP), maxBytes)
        }
    }
}
