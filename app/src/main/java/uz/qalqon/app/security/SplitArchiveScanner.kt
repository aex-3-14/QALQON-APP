package uz.qalqon.app.security

import uz.qalqon.app.updates.ThreatStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Read-only, zero-copy inspection for split-APK archives (.apks, .xapk, .apkm) and
 * SAF APK/archive streams. Never extracts archives to disk or cacheDir.
 */
internal object SplitArchiveScanner {
    const val DEFAULT_MAX_ARCHIVE_BYTES = 150L * 1024 * 1024
    const val HARD_MAX_ARCHIVE_BYTES = 2L * 1024 * 1024 * 1024
    const val MAX_OUTER_ENTRIES = 2_000
    const val MAX_EMBEDDED_APKS = 64
    const val MAX_INNER_ENTRIES = 10_000
    const val MAX_NESTING_DEPTH = 3
    const val MAX_COMPRESSION_RATIO = 100L
    const val RATIO_CHECK_THRESHOLD_BYTES = 1024L * 1024
    const val DEFAULT_MAX_TOTAL_INFLATED = 512L * 1024 * 1024
    const val LARGE_MAX_TOTAL_INFLATED = 2L * 1024 * 1024 * 1024
    const val DEFAULT_MAX_EMBEDDED_APK_BYTES = 256L * 1024 * 1024
    const val LARGE_MAX_EMBEDDED_APK_BYTES = 1024L * 1024 * 1024
    private const val MAX_DEX = 30L * 1024 * 1024
    private const val MAX_TOTAL_DEX = 84L * 1024 * 1024
    private const val ZIP_STREAM_BUFFER_SLACK_BYTES = 4096L
    private const val MAX_STREAM_CD_CAPTURE_BYTES = 2 * 1024 * 1024
    private const val MAX_ARCHIVE_SCAN_NS = 15_000_000_000L
    private const val LOW_RAM_ARCHIVE_SCAN_NS = 8_000_000_000L
    const val REASON_CLEAN_NON_APK_ZIP = "ZIP archive checked; no APK files or zip-bomb threats found"

    enum class ArchiveKind { APK, SPLIT_ARCHIVE, UNSUPPORTED_ARCHIVE }

    private class EncryptedArchiveException(message: String) : IOException(message)
    private class ZipBombException(message: String) : IOException(message)
    private class ArchiveSizeLimitException(message: String) : IOException(message)
    private class ScanCancelledException : IOException("Scan cancelled")
    private class ArchiveLimitException(message: String) : IOException(message)

    internal data class ZipPrecheckResult(
        val encrypted: Boolean,
        val zipBomb: Boolean,
        val entryLimitExceeded: Boolean,
        val sizeLimitExceeded: Boolean = false,
        val detail: String = ""
    )

    private data class LocalSpan(val start: Long, val minEnd: Long)

    private fun saturatingAdd(a: Long, b: Long): Long {
        if (a <= 0L) return b.coerceAtLeast(0L)
        if (b <= 0L) return a
        return if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
    }

    internal fun exceedsCompressionRatio(
        inflatedBytes: Long,
        compressedBytes: Long,
        maxRatio: Long = MAX_COMPRESSION_RATIO,
        thresholdBytes: Long = RATIO_CHECK_THRESHOLD_BYTES
    ): Boolean {
        if (inflatedBytes <= thresholdBytes) return false
        if (compressedBytes <= 0L || maxRatio <= 0L) return true
        return compressedBytes <= Long.MAX_VALUE / maxRatio && inflatedBytes > compressedBytes * maxRatio
    }

    internal fun effectiveCompressedBytes(declaredCompressed: Long, measuredOrArchiveCap: Long): Long = when {
        declaredCompressed > 0L && measuredOrArchiveCap > 0L -> minOf(declaredCompressed, measuredOrArchiveCap)
        measuredOrArchiveCap > 0L -> measuredOrArchiveCap
        declaredCompressed > 0L -> declaredCompressed
        else -> 0L
    }

    fun classifyFileName(fileName: String): ArchiveKind? {
        val lower = HeuristicPolicy.normalizeFileName(fileName).lowercase(Locale.ROOT)
        return when {
            lower.endsWith(".apk") -> ArchiveKind.APK
            lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm") -> ArchiveKind.SPLIT_ARCHIVE
            lower.endsWith(".rar") || lower.endsWith(".7z") -> ArchiveKind.UNSUPPORTED_ARCHIVE
            else -> null
        }
    }

    fun isApkScanLabel(label: String): Boolean {
        val lower = HeuristicPolicy.normalizeFileName(label).lowercase(Locale.ROOT)
        return when {
            lower.endsWith(".apk") -> true
            lower.endsWith(".zip") || lower.endsWith(".apks") || lower.endsWith(".xapk") ||
                lower.endsWith(".apkm") || lower.endsWith(".rar") || lower.endsWith(".7z") -> false
            else -> true
        }
    }

    fun isNotScannedReason(reason: String): Boolean =
        reason.startsWith("Not scanned:", ignoreCase = true)

    fun notScannedResult(label: String, detail: String): ScanResult =
        ScanResult(
            label = label,
            sha256 = null,
            verdict = Verdict.UNKNOWN,
            reasons = listOf("Not scanned: $detail"),
            score = 0,
            coverage = ScanCoverage.NOT_ANALYZED
        )

    const val REASON_HIGH_RISK_ZIP_BOMB = "High-risk: archive exceeds safe zip-bomb limits"

    fun zipBombResult(label: String, sha256: String? = null): ScanResult =
        ScanResult(
            label = label,
            sha256 = sha256,
            verdict = Verdict.SUSPICIOUS,
            reasons = listOf(REASON_HIGH_RISK_ZIP_BOMB),
            score = HeuristicPolicy.SCORE_APK_FAKE_ENCRYPTION,
            coverage = ScanCoverage.NOT_ANALYZED
        )

    private fun readLongLE(buf: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(buf, offset, 8).order(ByteOrder.LITTLE_ENDIAN).getLong(offset)

    private fun parseZip64Extra(
        extra: ByteArray,
        needUncomp: Boolean,
        needComp: Boolean,
        needOffset: Boolean
    ): Triple<Long?, Long?, Long?> {
        var pos = 0
        while (pos + 4 <= extra.size) {
            val headerId = ((extra[pos + 1].toInt() and 0xFF) shl 8) or (extra[pos].toInt() and 0xFF)
            val dataSize = ((extra[pos + 3].toInt() and 0xFF) shl 8) or (extra[pos + 2].toInt() and 0xFF)
            val dataStart = pos + 4
            val dataEnd = dataStart + dataSize
            if (dataEnd > extra.size) break
            if (headerId == 0x0001) {
                var p = dataStart
                val uncomp = if (needUncomp && p + 8 <= dataEnd) readLongLE(extra, p).also { p += 8 } else null
                val comp = if (needComp && p + 8 <= dataEnd) readLongLE(extra, p).also { p += 8 } else null
                val off = if (needOffset && p + 8 <= dataEnd) readLongLE(extra, p) else null
                return Triple(uncomp, comp, off)
            }
            pos = dataEnd
        }
        return Triple(null, null, null)
    }

    private fun inspectCentralDirectoryEntries(
        readFully: (ByteArray, Int, Int) -> Boolean,
        skip: (Long) -> Boolean,
        cdRemainingBytes: () -> Long,
        fileLen: Long,
        totalEntries64: Long,
        maxEntries: Int,
        maxTotalUncompressed: Long,
        maxCompressionRatio: Long
    ): ZipPrecheckResult {
        val limit = minOf(totalEntries64.coerceAtLeast(0L), maxEntries.toLong()).toInt()
        val header = ByteArray(46)
        var declaredTotalUncompressed = 0L
        var encrypted = false
        var zipBomb = false
        var bombDetail = ""
        val spans = ArrayList<LocalSpan>(minOf(limit, 256))
        for (idx in 0 until limit) {
            if (cdRemainingBytes() < 46L) break
            if (!readFully(header, 0, 46)) break
            val hb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            if (hb.getInt(0) != 0x02014B50) break
            val flags = hb.getShort(8).toInt() and 0xFFFF
            val method = hb.getShort(10).toInt() and 0xFFFF
            if ((flags and 0x0001) != 0 || (flags and 0x0040) != 0 ||
                (flags and 0x2000) != 0 || method == 99
            ) {
                encrypted = true
            }
            val compSize = hb.getInt(20).toLong() and 0xFFFFFFFFL
            val uncompSize = hb.getInt(24).toLong() and 0xFFFFFFFFL
            val nameLen = hb.getShort(28).toInt() and 0xFFFF
            val extraLen = hb.getShort(30).toInt() and 0xFFFF
            val commentLen = hb.getShort(32).toInt() and 0xFFFF
            val localOffset = hb.getInt(42).toLong() and 0xFFFFFFFFL

            val needUncomp64 = uncompSize == 0xFFFFFFFFL
            val needComp64 = compSize == 0xFFFFFFFFL
            val needOff64 = localOffset == 0xFFFFFFFFL

            var z64Uncomp: Long? = null
            var z64Comp: Long? = null
            var z64Off: Long? = null
            if ((needUncomp64 || needComp64 || needOff64) && extraLen in 1..65535) {
                val tailNeeded = nameLen.toLong() + extraLen.toLong() + commentLen.toLong()
                if (cdRemainingBytes() < tailNeeded) break
                if (!skip(nameLen.toLong())) break
                val extra = ByteArray(extraLen)
                if (!readFully(extra, 0, extraLen)) break
                val parsed64 = parseZip64Extra(extra, needUncomp64, needComp64, needOff64)
                z64Uncomp = parsed64.first
                z64Comp = parsed64.second
                z64Off = parsed64.third
                if (!skip(commentLen.toLong())) break
            } else {
                val skipTotal = nameLen.toLong() + extraLen.toLong() + commentLen.toLong()
                if (cdRemainingBytes() < skipTotal || !skip(skipTotal)) break
            }

            if (needUncomp64 && z64Uncomp != null && z64Uncomp < 0L) {
                zipBomb = true
                bombDetail = "invalid zip64 uncompressed size"
            }
            val resolvedUncomp = when {
                !needUncomp64 -> uncompSize
                z64Uncomp != null && z64Uncomp >= 0L -> z64Uncomp
                else -> 0xFFFFFFFFL
            }
            val resolvedComp = when {
                !needComp64 -> compSize
                z64Comp != null && z64Comp >= 0L -> z64Comp
                else -> -1L
            }
            val resolvedLocalOffset = when {
                !needOff64 -> localOffset
                z64Off != null && z64Off >= 0L -> z64Off
                else -> -1L
            }

            if (resolvedLocalOffset in 0L until fileLen && resolvedComp >= 0L) {
                spans.add(LocalSpan(resolvedLocalOffset, saturatingAdd(resolvedLocalOffset, 30L + resolvedComp)))
            }
            if (resolvedUncomp > 0L) {
                declaredTotalUncompressed = saturatingAdd(declaredTotalUncompressed, resolvedUncomp)
                if (!zipBomb && resolvedUncomp > RATIO_CHECK_THRESHOLD_BYTES) {
                    val capComp = when {
                        resolvedComp < 0L -> fileLen
                        resolvedComp == 0L && method != 0 -> 0L
                        resolvedComp > 0L -> minOf(resolvedComp, fileLen)
                        else -> fileLen
                    }
                    if (exceedsCompressionRatio(resolvedUncomp, capComp, maxCompressionRatio)) {
                        zipBomb = true
                        bombDetail = "declared entry ratio exceeds limit"
                    }
                }
            }
        }
        if (!zipBomb && exceedsCompressionRatio(declaredTotalUncompressed, fileLen, maxCompressionRatio)) {
            zipBomb = true
            bombDetail = "declared cumulative ratio exceeds limit"
        }
        if (!zipBomb && spans.size > 1) {
            spans.sortWith(compareBy<LocalSpan> { it.start }.thenBy { it.minEnd })
            for (i in 1 until spans.size) {
                if (spans[i].start < spans[i - 1].minEnd) {
                    zipBomb = true
                    bombDetail = "overlapping zip entry offsets"
                    break
                }
            }
        }
        val sizeLimitExceeded = !zipBomb && declaredTotalUncompressed > maxTotalUncompressed
        val entryLimitExceeded = totalEntries64 > maxEntries.toLong()
        return ZipPrecheckResult(
            encrypted = encrypted,
            zipBomb = zipBomb,
            entryLimitExceeded = entryLimitExceeded,
            sizeLimitExceeded = sizeLimitExceeded,
            detail = when {
                zipBomb -> bombDetail
                encrypted -> "encrypted zip entry"
                sizeLimitExceeded -> "declared uncompressed size exceeds inspection limit"
                else -> ""
            }
        )
    }

    /**
     * Inspects ZIP/ZIP64 Central Directory metadata without extracting any bytes to detect
     * encryption, overlapping local file payloads (Fifield-style zip bombs),
     * extreme declared compression ratios, oversized totals, and entry floods.
     */
    internal fun inspectZipCentralDirectory(
        file: File,
        maxEntries: Int = MAX_OUTER_ENTRIES,
        maxTotalUncompressed: Long = LARGE_MAX_TOTAL_INFLATED,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO
    ): ZipPrecheckResult = runCatching {
        if (!file.isFile || !file.canRead() || file.length() < 22L) {
            return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false)
        }
        RandomAccessFile(file, "r").use { raf ->
            val len = raf.length()
            val tailSize = minOf(len, 65_557L).toInt()
            val tailStart = len - tailSize
            val tail = ByteArray(tailSize)
            raf.seek(tailStart)
            raf.readFully(tail)
            var eocdOffsetInTail = -1
            for (i in tailSize - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                    tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                ) {
                    val commentLen = ((tail[i + 21].toInt() and 0xFF) shl 8) or (tail[i + 20].toInt() and 0xFF)
                    if (i + 22 + commentLen == tailSize) {
                        eocdOffsetInTail = i
                        break
                    }
                }
            }
            if (eocdOffsetInTail < 0) {
                return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false)
            }
            val eocdBuf = ByteBuffer.wrap(tail, eocdOffsetInTail, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
            val totalEntries32 = eocdBuf.getShort(10).toInt() and 0xFFFF
            val cdSize32 = eocdBuf.getInt(12).toLong() and 0xFFFFFFFFL
            val cdOffset32 = eocdBuf.getInt(16).toLong() and 0xFFFFFFFFL

            var totalEntries64 = totalEntries32.toLong()
            var cdSize64 = cdSize32
            var cdOffset64 = cdOffset32

            if (totalEntries32 == 0xFFFF || cdSize32 == 0xFFFFFFFFL || cdOffset32 == 0xFFFFFFFFL) {
                val eocdFileOffset = tailStart + eocdOffsetInTail
                val locFileOffset = eocdFileOffset - 20L
                if (locFileOffset < 0L) {
                    return@runCatching ZipPrecheckResult(
                        encrypted = false, zipBomb = false,
                        entryLimitExceeded = totalEntries32 == 0xFFFF,
                        detail = if (totalEntries32 == 0xFFFF) "zip64 entry count exceeds limit" else ""
                    )
                }
                val locBytes = ByteArray(20)
                raf.seek(locFileOffset)
                raf.readFully(locBytes)
                val locBuf = ByteBuffer.wrap(locBytes).order(ByteOrder.LITTLE_ENDIAN)
                if (locBuf.getInt(0) != 0x07064B50) {
                    return@runCatching ZipPrecheckResult(
                        encrypted = false, zipBomb = false,
                        entryLimitExceeded = totalEntries32 == 0xFFFF,
                        detail = if (totalEntries32 == 0xFFFF) "zip64 entry count exceeds limit" else ""
                    )
                }
                val z64EocdOffset = locBuf.getLong(8)
                if (z64EocdOffset < 0L || z64EocdOffset + 56L > locFileOffset) {
                    return@runCatching ZipPrecheckResult(
                        encrypted = false, zipBomb = false,
                        entryLimitExceeded = totalEntries32 == 0xFFFF,
                        detail = if (totalEntries32 == 0xFFFF) "zip64 entry count exceeds limit" else ""
                    )
                }
                val z64Bytes = ByteArray(56)
                raf.seek(z64EocdOffset)
                raf.readFully(z64Bytes)
                val z64Buf = ByteBuffer.wrap(z64Bytes).order(ByteOrder.LITTLE_ENDIAN)
                if (z64Buf.getInt(0) != 0x06064B50) {
                    return@runCatching ZipPrecheckResult(
                        encrypted = false, zipBomb = false,
                        entryLimitExceeded = totalEntries32 == 0xFFFF,
                        detail = if (totalEntries32 == 0xFFFF) "zip64 entry count exceeds limit" else ""
                    )
                }
                totalEntries64 = z64Buf.getLong(32)
                cdSize64 = z64Buf.getLong(40)
                cdOffset64 = z64Buf.getLong(48)
            }

            if (totalEntries64 < 0L || cdOffset64 < 0L || cdSize64 < 0L ||
                cdOffset64 > len || cdSize64 > len - cdOffset64
            ) {
                return@runCatching ZipPrecheckResult(
                    encrypted = false, zipBomb = false,
                    entryLimitExceeded = totalEntries64 < 0L || totalEntries32 == 0xFFFF
                )
            }

            val cdReader = BufferedCdReader(raf, cdOffset64, cdOffset64 + cdSize64)
            inspectCentralDirectoryEntries(
                readFully = cdReader::readFully,
                skip = cdReader::skip,
                cdRemainingBytes = cdReader::remaining,
                fileLen = len,
                totalEntries64 = totalEntries64,
                maxEntries = maxEntries,
                maxTotalUncompressed = maxTotalUncompressed,
                maxCompressionRatio = maxCompressionRatio
            )
        }
    }.getOrDefault(ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false))

    /** 32 KiB buffered reader over a RandomAccessFile Central Directory slice to cut syscalls. */
    private class BufferedCdReader(
        private val raf: RandomAccessFile,
        startOffset: Long,
        private val endOffset: Long
    ) {
        private var pos = startOffset
        private val buf = ByteArray(minOf((endOffset - startOffset).coerceAtLeast(0L), 32L * 1024L).toInt())
        private var bufPos = 0
        private var bufLen = 0

        init {
            raf.seek(startOffset)
        }

        fun remaining(): Long = (bufLen - bufPos).toLong() + (endOffset - pos).coerceAtLeast(0L)

        private fun refill(): Boolean {
            val avail = endOffset - pos
            if (avail <= 0L || buf.isEmpty()) return false
            val toRead = minOf(avail, buf.size.toLong()).toInt()
            raf.readFully(buf, 0, toRead)
            pos += toRead.toLong()
            bufPos = 0
            bufLen = toRead
            return true
        }

        fun readFully(dst: ByteArray, off: Int, len: Int): Boolean {
            var written = 0
            while (written < len) {
                val buffered = bufLen - bufPos
                if (buffered <= 0) {
                    if (!refill()) return false
                    continue
                }
                val copy = minOf(len - written, buffered)
                System.arraycopy(buf, bufPos, dst, off + written, copy)
                bufPos += copy
                written += copy
            }
            return true
        }

        fun skip(n: Long): Boolean {
            if (n < 0L) return false
            val buffered = bufLen - bufPos
            if (n <= buffered.toLong()) {
                bufPos += n.toInt()
                return true
            }
            val fileSkip = n - buffered.toLong()
            val target = pos + fileSkip
            if (target < pos || target > endOffset) return false
            bufPos = 0
            bufLen = 0
            pos = target
            raf.seek(target)
            return true
        }
    }

    /**
     * Inspects Central Directory metadata from a captured trailing stream buffer without temp files.
     */
    internal fun inspectZipCentralDirectoryFromTail(
        tail: ByteArray,
        totalFileLen: Long,
        maxEntries: Int = MAX_OUTER_ENTRIES,
        maxTotalUncompressed: Long = LARGE_MAX_TOTAL_INFLATED,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO
    ): ZipPrecheckResult = runCatching {
        if (tail.size < 22 || totalFileLen < tail.size.toLong()) {
            return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false)
        }
        val tailStart = totalFileLen - tail.size.toLong()
        val scanMin = maxOf(0, tail.size - 65_557)
        var eocdOffsetInTail = -1
        for (i in tail.size - 22 downTo scanMin) {
            if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
            ) {
                val commentLen = ((tail[i + 21].toInt() and 0xFF) shl 8) or (tail[i + 20].toInt() and 0xFF)
                if (i + 22 + commentLen == tail.size) {
                    eocdOffsetInTail = i
                    break
                }
            }
        }
        if (eocdOffsetInTail < 0) {
            return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false)
        }
        val eocdBuf = ByteBuffer.wrap(tail, eocdOffsetInTail, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
        val totalEntries32 = eocdBuf.getShort(10).toInt() and 0xFFFF
        val cdSize32 = eocdBuf.getInt(12).toLong() and 0xFFFFFFFFL
        val cdOffset32 = eocdBuf.getInt(16).toLong() and 0xFFFFFFFFL

        var totalEntries64 = totalEntries32.toLong()
        var cdSize64 = cdSize32
        var cdOffset64 = cdOffset32

        if (totalEntries32 == 0xFFFF || cdSize32 == 0xFFFFFFFFL || cdOffset32 == 0xFFFFFFFFL) {
            val locOffsetInTail = eocdOffsetInTail - 20
            if (locOffsetInTail < 0) {
                return@runCatching ZipPrecheckResult(
                    encrypted = false, zipBomb = false,
                    entryLimitExceeded = totalEntries32 == 0xFFFF
                )
            }
            val locBuf = ByteBuffer.wrap(tail, locOffsetInTail, 20).slice().order(ByteOrder.LITTLE_ENDIAN)
            if (locBuf.getInt(0) != 0x07064B50) {
                return@runCatching ZipPrecheckResult(
                    encrypted = false, zipBomb = false,
                    entryLimitExceeded = totalEntries32 == 0xFFFF
                )
            }
            val z64EocdOffset = locBuf.getLong(8)
            val z64OffsetInTail = z64EocdOffset - tailStart
            if (z64OffsetInTail < 0L || z64OffsetInTail + 56L > locOffsetInTail.toLong()) {
                return@runCatching ZipPrecheckResult(
                    encrypted = false, zipBomb = false,
                    entryLimitExceeded = totalEntries32 == 0xFFFF
                )
            }
            val z64Buf = ByteBuffer.wrap(tail, z64OffsetInTail.toInt(), 56).slice().order(ByteOrder.LITTLE_ENDIAN)
            if (z64Buf.getInt(0) != 0x06064B50) {
                return@runCatching ZipPrecheckResult(
                    encrypted = false, zipBomb = false,
                    entryLimitExceeded = totalEntries32 == 0xFFFF
                )
            }
            totalEntries64 = z64Buf.getLong(32)
            cdSize64 = z64Buf.getLong(40)
            cdOffset64 = z64Buf.getLong(48)
        }

        if (totalEntries64 < 0L) {
            return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = true)
        }
        if (cdOffset64 < tailStart || cdSize64 < 0L || cdOffset64 > totalFileLen || cdSize64 > totalFileLen - cdOffset64) {
            return@runCatching ZipPrecheckResult(
                encrypted = false,
                zipBomb = false,
                entryLimitExceeded = totalEntries64 > maxEntries.toLong()
            )
        }
        var cursor = (cdOffset64 - tailStart).toInt()
        val cdEndInTail = minOf(tail.size, cursor + cdSize64.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        inspectCentralDirectoryEntries(
            readFully = { buf, off, n ->
                if (cursor + n > cdEndInTail) false
                else {
                    System.arraycopy(tail, cursor, buf, off, n)
                    cursor += n
                    true
                }
            },
            skip = { n ->
                if (n < 0L || n > (cdEndInTail - cursor).toLong()) false
                else {
                    cursor += n.toInt()
                    true
                }
            },
            cdRemainingBytes = { (cdEndInTail - cursor).coerceAtLeast(0).toLong() },
            fileLen = totalFileLen,
            totalEntries64 = totalEntries64,
            maxEntries = maxEntries,
            maxTotalUncompressed = maxTotalUncompressed,
            maxCompressionRatio = maxCompressionRatio
        )
    }.getOrDefault(ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false))

    /**
     * Inspects ZIP Central Directory flags without extracting any bytes to detect
     * standard ZIP encryption (bit 0 / bit 6 / bit 13) or WinZip AES (method 99).
     */
    fun hasEncryptedZipEntry(file: File, maxEntries: Int = MAX_OUTER_ENTRIES): Boolean =
        inspectZipCentralDirectory(file, maxEntries = maxEntries).encrypted

    private class NonClosingInputStream(delegate: InputStream) : FilterInputStream(delegate) {
        override fun close() = Unit
    }

    internal class TailByteCapture(private val maxBytes: Int = MAX_STREAM_CD_CAPTURE_BYTES) {
        private var buf = ByteArray(minOf(maxBytes.coerceAtLeast(1), 64 * 1024))
        private var size = 0
        private var writePos = 0
        private var wrapped = false

        fun append(src: ByteArray, off: Int, len: Int) {
            if (len <= 0 || maxBytes <= 0) return
            if (len >= maxBytes) {
                if (buf.size != maxBytes) buf = ByteArray(maxBytes)
                System.arraycopy(src, off + len - maxBytes, buf, 0, maxBytes)
                size = maxBytes
                writePos = 0
                wrapped = true
                return
            }
            if (!wrapped && size + len > buf.size && buf.size < maxBytes) {
                val nextCap = minOf(maxBytes, maxOf(buf.size * 2, size + len))
                buf = buf.copyOf(nextCap)
            }
            if (!wrapped && size + len <= buf.size) {
                System.arraycopy(src, off, buf, size, len)
                size += len
                writePos = size
                if (size == maxBytes) {
                    writePos = 0
                    wrapped = true
                }
                return
            }
            if (buf.size < maxBytes) {
                buf = buf.copyOf(maxBytes)
            }
            val first = minOf(len, maxBytes - writePos)
            System.arraycopy(src, off, buf, writePos, first)
            val rem = len - first
            if (rem > 0) {
                System.arraycopy(src, off + first, buf, 0, rem)
            }
            writePos = (writePos + len) % maxBytes
            size = maxBytes
            wrapped = true
        }

        fun toOrderedBytes(): ByteArray {
            if (!wrapped) return buf.copyOf(size)
            val out = ByteArray(maxBytes)
            val tailLen = maxBytes - writePos
            System.arraycopy(buf, writePos, out, 0, tailLen)
            if (writePos > 0) {
                System.arraycopy(buf, 0, out, tailLen, writePos)
            }
            return out
        }
    }

    /**
     * Streaming byte counter + SHA-256 digester with per-entry and cumulative zip-bomb enforcement.
     */
    internal class BoundedDigestInputStream(
        private val delegate: InputStream,
        private val maxEntryBytes: Long,
        private val compressedSize: Long = -1L,
        private val maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        private val cancel: () -> Boolean = { false },
        private val onBytesRead: (Long) -> Unit = {},
        private val compressedBytesProvider: (() -> Long)? = null,
        private val sizeLimitAsArchiveLimit: Boolean = false,
        private val deadlineNs: Long = Long.MAX_VALUE,
        private val tailCapture: TailByteCapture? = null
    ) : InputStream() {
        private val digest = MessageDigest.getInstance("SHA-256")
        var bytesRead: Long = 0L
            private set

        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n <= 0) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (cancel()) throw ScanCancelledException()
            if (System.nanoTime() > deadlineNs) {
                throw ArchiveLimitException("Archive scan time limit exceeded")
            }
            val n = delegate.read(b, off, len)
            if (n <= 0) return n
            bytesRead += n
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(bytesRead, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Archive compression ratio exceeds safe limit")
                }
            }
            if (bytesRead > maxEntryBytes) {
                if (sizeLimitAsArchiveLimit) {
                    throw ArchiveSizeLimitException("Archive exceeds safe size limit")
                } else {
                    throw ArchiveLimitException("Archive entry exceeds safe size limit")
                }
            }
            onBytesRead(n.toLong())
            digest.update(b, off, n)
            tailCapture?.append(b, off, n)
            return n
        }

        fun drainRemaining() {
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = read(buf, 0, buf.size)
                if (n < 0) break
            }
        }

        fun sha256Hex(): String =
            digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xFF) }

        override fun close() {
            delegate.close()
        }
    }

    private fun readBoundedBytes(
        input: InputStream,
        maxBytes: Long,
        compressedSize: Long = -1L,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        cancel: () -> Boolean = { false },
        onBytesRead: (Long) -> Unit = {},
        compressedBytesProvider: (() -> Long)? = null,
        deadlineNs: Long = Long.MAX_VALUE,
        expectedSize: Long = -1L
    ): ByteArray? {
        val maxInt = maxBytes.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
        val acc = ExactByteAccumulator(
            maxBytes = maxInt,
            expectedSize = expectedSize,
            compressedSize = compressedSize
        )
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            if (cancel()) throw ScanCancelledException()
            if (System.nanoTime() > deadlineNs) {
                throw ArchiveLimitException("Archive scan time limit exceeded")
            }
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            onBytesRead(n.toLong())
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(total, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Inner entry compression ratio exceeds safe limit")
                }
            }
            if (total > maxBytes || !acc.append(buffer, 0, n)) return null
        }
        return acc.takeExact()
    }

    private fun drainEntryBounded(
        input: InputStream,
        alreadyRead: Long = 0L,
        maxEntryBytes: Long,
        compressedSize: Long = -1L,
        compressedBytesProvider: (() -> Long)? = null,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        cancel: () -> Boolean = { false },
        onBytesRead: (Long) -> Unit = {},
        deadlineNs: Long = Long.MAX_VALUE,
        buffer: ByteArray = ByteArray(16 * 1024)
    ) {
        var total = alreadyRead
        while (true) {
            if (cancel()) throw ScanCancelledException()
            if (System.nanoTime() > deadlineNs) {
                throw ArchiveLimitException("Archive scan time limit exceeded")
            }
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            onBytesRead(n.toLong())
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(total, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Archive compression ratio exceeds safe limit")
                }
            }
            if (total > maxEntryBytes) {
                throw ArchiveLimitException("Archive entry exceeds safe size limit")
            }
        }
    }

    private fun apkPriority(entryName: String): Int {
        val base = entryName.substringAfterLast('/').lowercase(Locale.ROOT)
        return when {
            base == "base.apk" || base == "base-master.apk" -> 0
            base.contains("base") && !base.contains("config.") -> 1
            !base.startsWith("split_") && !base.contains("config.") -> 2
            else -> 3
        }
    }

    private data class EmbeddedInspectionState(
        var primarySha: String? = null,
        val apkHashes: LinkedHashMap<String, String> = LinkedHashMap(),
        var mergedPackageName: String? = null,
        val mergedPermissions: LinkedHashSet<String> = LinkedHashSet(),
        var hasAccessibilityService: Boolean = false,
        var manifestParsed: Boolean = false,
        var missingBaseManifest: Boolean = false,
        var hasDex: Boolean = false,
        var dexCount: Int = 0,
        var inspectedDex: Int = 0,
        var failedDex: Int = 0,
        var limitedDex: Int = 0,
        var codeComplete: Boolean = true,
        var totalDexInflated: Long = 0L,
        var outerBytesRead: Long = 0L,
        val dexAccumulator: DexLite.ReportAccumulator = DexLite.ReportAccumulator(),
        val reasons: MutableList<String> = mutableListOf()
    )

    private data class EntryInspectStatus(
        val handled: Boolean,
        val fullyConsumed: Boolean,
        val sawManifest: Boolean = false
    )

    private fun inspectManifestOrDexEntry(
        entryName: String,
        entrySize: Long,
        innerDeclaredComp: Long,
        zipInput: InputStream,
        isPrimary: Boolean,
        maxCompressionRatio: Long,
        dexBudget: Long,
        aggregateDexBudget: Long,
        analysisDeadline: Long,
        scanDeadlineNs: Long,
        state: EmbeddedInspectionState,
        cancel: () -> Boolean,
        onInnerRead: (Long) -> Unit,
        entryCompProvider: () -> Long
    ): EntryInspectStatus {
        if (entryName == "AndroidManifest.xml") {
            val manifestBytes = readBoundedBytes(
                input = zipInput,
                maxBytes = BinaryManifestParser.MAX_MANIFEST_BYTES.toLong(),
                compressedSize = innerDeclaredComp,
                maxCompressionRatio = maxCompressionRatio,
                cancel = cancel,
                onBytesRead = onInnerRead,
                compressedBytesProvider = entryCompProvider,
                deadlineNs = scanDeadlineNs
            )
            if (manifestBytes != null) {
                BinaryManifestParser.parse(manifestBytes)?.let { parsed ->
                    state.manifestParsed = true
                    if (isPrimary || state.mergedPackageName == null) {
                        parsed.packageName?.let { state.mergedPackageName = it }
                    }
                    state.mergedPermissions.addAll(parsed.requestedPermissions)
                    if (parsed.hasAccessibilityService) state.hasAccessibilityService = true
                }
                return EntryInspectStatus(handled = true, fullyConsumed = true, sawManifest = true)
            }
            return EntryInspectStatus(handled = true, fullyConsumed = false, sawManifest = true)
        }
        if (RawApkZipReader.DEX_ENTRY_REGEX.matches(entryName)) {
            state.hasDex = true
            state.dexCount++
            if (System.nanoTime() > analysisDeadline) {
                state.codeComplete = false
                state.limitedDex++
                state.reasons += "APK DEX time budget reached; remaining DEX metadata only"
                return EntryInspectStatus(handled = true, fullyConsumed = false)
            }
            if (entrySize in 0L until 112L) {
                state.codeComplete = false
                state.failedDex++
                state.reasons += "DEX $entryName: invalid or truncated DEX header"
                return EntryInspectStatus(handled = true, fullyConsumed = false)
            }
            if (entrySize > dexBudget ||
                (entrySize > 0L && entrySize > aggregateDexBudget - state.totalDexInflated)
            ) {
                state.codeComplete = false
                state.limitedDex++
                state.reasons += "DEX $entryName metadata enumerated; size/budget prevents code analysis"
                return EntryInspectStatus(handled = true, fullyConsumed = false)
            }
            val remainingAggregate = (aggregateDexBudget - state.totalDexInflated).coerceAtLeast(0L)
            val allowedDex = minOf(dexBudget, remainingAggregate)
            val dexBytes = try {
                readBoundedBytes(
                    input = zipInput,
                    maxBytes = allowedDex,
                    compressedSize = innerDeclaredComp,
                    maxCompressionRatio = maxCompressionRatio,
                    cancel = cancel,
                    onBytesRead = onInnerRead,
                    compressedBytesProvider = entryCompProvider,
                    deadlineNs = scanDeadlineNs,
                    expectedSize = entrySize
                )
            } catch (_: OutOfMemoryError) {
                state.codeComplete = false
                state.failedDex++
                state.reasons += "DEX $entryName: OutOfMemoryError (not analyzed)"
                return EntryInspectStatus(handled = true, fullyConsumed = false)
            }
            if (dexBytes == null) {
                state.codeComplete = false
                state.limitedDex++
                state.reasons += "DEX $entryName metadata enumerated; size/budget prevents code analysis"
                return EntryInspectStatus(handled = true, fullyConsumed = false)
            }
            if (!RawApkZipReader.isDexPayload(dexBytes) || dexBytes.size < 112) {
                state.codeComplete = false
                state.failedDex++
                state.reasons += "DEX $entryName: invalid or truncated DEX header"
            } else {
                state.totalDexInflated += dexBytes.size
                val report = try {
                    DexLite.analyze(dexBytes)
                } catch (_: OutOfMemoryError) {
                    state.codeComplete = false
                    state.failedDex++
                    state.reasons += "DEX $entryName: OutOfMemoryError (not analyzed)"
                    return EntryInspectStatus(handled = true, fullyConsumed = true)
                }
                when (report.status) {
                    DexLite.Status.COMPLETE -> {
                        state.dexAccumulator.add(report)
                        state.inspectedDex++
                    }
                    DexLite.Status.LIMITED -> {
                        state.dexAccumulator.add(report)
                        state.inspectedDex++
                        state.limitedDex++
                        state.codeComplete = false
                        state.reasons += "DEX $entryName: ${report.note.ifBlank { "analysis limit reached" }}"
                    }
                    DexLite.Status.FAILED -> {
                        state.failedDex++
                        state.codeComplete = false
                        state.reasons += "DEX $entryName: ${report.note.ifBlank { "DEX analysis failed" }}"
                    }
                }
            }
            return EntryInspectStatus(handled = true, fullyConsumed = true)
        }
        return EntryInspectStatus(handled = false, fullyConsumed = false)
    }

    private fun inspectInnerApkStream(
        entryName: String,
        isPrimary: Boolean,
        rawEntryStream: InputStream,
        compressedSize: Long,
        maxEmbeddedApkBytes: Long,
        maxCompressionRatio: Long,
        dexBudget: Long,
        aggregateDexBudget: Long,
        analysisDeadline: Long,
        state: EmbeddedInspectionState,
        cancel: () -> Boolean,
        trackOuterInflated: (Long) -> Unit,
        matchHash: (String) -> ThreatStore.MatchSource,
        sizeLimitAsArchiveLimit: Boolean = false,
        outerCompressedBytesProvider: (() -> Long)? = null,
        maxInnerTotalInflated: Long = LARGE_MAX_TOTAL_INFLATED,
        trackCumulativeInnerInflated: (Long) -> Unit = {},
        computeHashOnEncryption: Boolean = false,
        deadlineNs: Long = Long.MAX_VALUE,
        tailCapture: TailByteCapture? = null
    ): ScanResult? {
        val digestStream = BoundedDigestInputStream(
            delegate = rawEntryStream,
            maxEntryBytes = maxEmbeddedApkBytes,
            compressedSize = compressedSize,
            maxCompressionRatio = maxCompressionRatio,
            cancel = cancel,
            onBytesRead = trackOuterInflated,
            compressedBytesProvider = outerCompressedBytesProvider,
            sizeLimitAsArchiveLimit = sizeLimitAsArchiveLimit,
            deadlineNs = deadlineNs,
            tailCapture = tailCapture
        )
        var apkInnerInflated = 0L
        fun trackInner(delta: Long) {
            apkInnerInflated = saturatingAdd(apkInnerInflated, delta)
            if (exceedsCompressionRatio(
                    apkInnerInflated,
                    digestStream.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                    maxCompressionRatio
                )
            ) {
                throw ZipBombException("Embedded APK compression ratio exceeds safe limit")
            }
            if (apkInnerInflated > maxInnerTotalInflated) {
                throw ArchiveLimitException("Embedded APK uncompressed size exceeds safe limit")
            }
            trackCumulativeInnerInflated(delta)
        }
        var sawInnerManifest = false
        val sharedDrainBuf = ByteArray(16 * 1024)
        try {
            ZipInputStream(NonClosingInputStream(digestStream)).use { innerZip ->
                var innerEntries = 0
                while (true) {
                    if (cancel()) throw ScanCancelledException()
                    if (System.nanoTime() > deadlineNs) {
                        throw ArchiveLimitException("Archive scan time limit exceeded")
                    }
                    val inner = try {
                        innerZip.nextEntry
                    } catch (e: ZipException) {
                        if (HeuristicPolicy.isEncryptionZipException(e)) {
                            throw EncryptedArchiveException("Embedded APK contains encrypted entries")
                        }
                        throw e
                    } ?: break
                    if (++innerEntries > MAX_INNER_ENTRIES) {
                        throw ArchiveLimitException("Embedded APK exceeds entry count limit")
                    }
                    if (inner.isDirectory) {
                        innerZip.closeEntry()
                        continue
                    }
                    val entryStartCompressed = digestStream.bytesRead
                    val entryCompProvider: () -> Long = {
                        (digestStream.bytesRead - entryStartCompressed).coerceAtLeast(0L) + ZIP_STREAM_BUFFER_SLACK_BYTES
                    }
                    val innerDeclaredComp = if (inner.method != ZipEntry.STORED && inner.compressedSize == 0L) 0L else inner.compressedSize
                    if (inner.size > RATIO_CHECK_THRESHOLD_BYTES &&
                        (innerDeclaredComp == 0L || (innerDeclaredComp > 0L &&
                            exceedsCompressionRatio(inner.size, innerDeclaredComp, maxCompressionRatio)))
                    ) {
                        throw ZipBombException("Inner entry compression ratio exceeds safe limit")
                    }
                    if (inner.size > maxInnerTotalInflated ||
                        (inner.size > 0L && inner.size > maxInnerTotalInflated - apkInnerInflated)
                    ) {
                        throw ArchiveLimitException("Embedded APK entry exceeds safe uncompressed limit")
                    }
                    var entryBytesRead = 0L
                    val onInnerRead: (Long) -> Unit = { delta ->
                        entryBytesRead += delta
                        trackInner(delta)
                    }
                    val status = inspectManifestOrDexEntry(
                        entryName = inner.name,
                        entrySize = inner.size,
                        innerDeclaredComp = innerDeclaredComp,
                        zipInput = innerZip,
                        isPrimary = isPrimary,
                        maxCompressionRatio = maxCompressionRatio,
                        dexBudget = dexBudget,
                        aggregateDexBudget = aggregateDexBudget,
                        analysisDeadline = analysisDeadline,
                        scanDeadlineNs = deadlineNs,
                        state = state,
                        cancel = cancel,
                        onInnerRead = onInnerRead,
                        entryCompProvider = entryCompProvider
                    )
                    if (status.sawManifest) sawInnerManifest = true
                    if (!status.fullyConsumed) {
                        drainEntryBounded(
                            input = innerZip,
                            alreadyRead = entryBytesRead,
                            maxEntryBytes = maxInnerTotalInflated,
                            compressedSize = innerDeclaredComp,
                            compressedBytesProvider = entryCompProvider,
                            maxCompressionRatio = maxCompressionRatio,
                            cancel = cancel,
                            onBytesRead = onInnerRead,
                            deadlineNs = deadlineNs,
                            buffer = sharedDrainBuf
                        )
                    }
                    innerZip.closeEntry()
                }
            }
        } catch (e: EncryptedArchiveException) {
            if (computeHashOnEncryption) {
                runCatching {
                    digestStream.drainRemaining()
                    state.outerBytesRead = digestStream.bytesRead
                    val sha = digestStream.sha256Hex()
                    state.apkHashes[entryName] = sha
                    if (state.primarySha == null) state.primarySha = sha
                }
            }
            throw e
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                if (computeHashOnEncryption) {
                    runCatching {
                        digestStream.drainRemaining()
                        state.outerBytesRead = digestStream.bytesRead
                        val sha = digestStream.sha256Hex()
                        state.apkHashes[entryName] = sha
                        if (state.primarySha == null) state.primarySha = sha
                    }
                }
                throw EncryptedArchiveException("Embedded APK contains encrypted entries")
            }
            if (tailCapture != null) {
                digestStream.drainRemaining()
                state.outerBytesRead = digestStream.bytesRead
            }
            throw e
        }
        // Drain trailing Central Directory / EOCD bytes so SHA-256 matches the exact embedded APK bytes.
        digestStream.drainRemaining()
        state.outerBytesRead = digestStream.bytesRead
        val sha = digestStream.sha256Hex()
        state.apkHashes[entryName] = sha
        if (state.primarySha == null) state.primarySha = sha
        if (isPrimary && !sawInnerManifest) {
            state.missingBaseManifest = true
        }
        ScanEngine.maliciousMatchResult(state.mergedPackageName ?: entryName, sha, matchHash(sha))?.let {
            return it
        }
        return null
    }

    fun scanSplitArchiveFile(
        file: File,
        label: String = file.name,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        detectImpostorStore: Boolean = true,
        cancel: () -> Boolean = { false },
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        defaultMaxBytes: Long = DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = HARD_MAX_ARCHIVE_BYTES,
        maxTotalInflatedOverride: Long? = null,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO
    ): ScanResult {
        if (!file.isFile || !file.canRead()) {
            return notScannedResult(label, "file unavailable or unreadable")
        }
        val fileLen = file.length()
        if (fileLen <= 0L) {
            return notScannedResult(label, "file is empty or unreadable")
        }
        if (!allowLargeFiles && fileLen > defaultMaxBytes) {
            return notScannedResult(label, "file exceeds the 150 MB size limit")
        }
        if (fileLen > hardMaxBytes) {
            return notScannedResult(label, "file exceeds the maximum safe scan size")
        }
        val maxTotalInflated = maxTotalInflatedOverride
            ?: if (allowLargeFiles) LARGE_MAX_TOTAL_INFLATED else DEFAULT_MAX_TOTAL_INFLATED
        val precheck = inspectZipCentralDirectory(
            file = file,
            maxEntries = MAX_OUTER_ENTRIES,
            maxTotalUncompressed = maxTotalInflated,
            maxCompressionRatio = maxCompressionRatio
        )
        if (precheck.encrypted) {
            return notScannedResult(label, "archive is encrypted or password-protected")
        }
        if (precheck.zipBomb) {
            return zipBombResult(label, ScanEngine.sha256(file))
        }
        if (precheck.entryLimitExceeded || precheck.sizeLimitExceeded) {
            return notScannedResult(label, "archive exceeds safe inspection limits")
        }

        val maxEmbeddedApkBytes =
            if (allowLargeFiles) LARGE_MAX_EMBEDDED_APK_BYTES else DEFAULT_MAX_EMBEDDED_APK_BYTES
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateDexBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L
        val scanDeadlineNs = System.nanoTime() + if (lowRam) LOW_RAM_ARCHIVE_SCAN_NS else MAX_ARCHIVE_SCAN_NS

        return try {
            ZipFile(file).use { outerZip ->
                val apkEntries = ArrayList<ZipEntry>()
                var outerCount = 0
                var declaredOuterUncompressed = 0L
                val entries = outerZip.entries()
                while (entries.hasMoreElements()) {
                    if (cancel()) return notScannedResult(label, "scan cancelled")
                    if (System.nanoTime() > scanDeadlineNs) {
                        return notScannedResult(label, "archive exceeds safe inspection limits")
                    }
                    val entry = entries.nextElement()
                    if (++outerCount > MAX_OUTER_ENTRIES) {
                        return notScannedResult(label, "archive exceeds safe inspection limits")
                    }
                    if (!entry.isDirectory) {
                        if (entry.size > 0L) {
                            val entryComp = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L
                            else effectiveCompressedBytes(entry.compressedSize, fileLen)
                            if (exceedsCompressionRatio(entry.size, entryComp, maxCompressionRatio)) {
                                return zipBombResult(label, ScanEngine.sha256(file))
                            }
                            declaredOuterUncompressed = saturatingAdd(declaredOuterUncompressed, entry.size)
                            if (exceedsCompressionRatio(declaredOuterUncompressed, fileLen, maxCompressionRatio)) {
                                return zipBombResult(label, ScanEngine.sha256(file))
                            }
                            if (declaredOuterUncompressed > maxTotalInflated) {
                                return notScannedResult(label, "archive exceeds safe inspection limits")
                            }
                        }
                        if (entry.name.lowercase(Locale.ROOT).endsWith(".apk")) {
                            if (apkEntries.size >= MAX_EMBEDDED_APKS) {
                                return notScannedResult(label, "archive exceeds safe inspection limits")
                            }
                            apkEntries.add(entry)
                        }
                    }
                }
                if (apkEntries.isEmpty()) {
                    return notScannedResult(label, "archive contains no APK files")
                }
                apkEntries.sortWith(compareBy<ZipEntry> { apkPriority(it.name) }.thenBy { it.name })

                val state = EmbeddedInspectionState()
                var totalOuterInflated = 0L
                var totalInnerInflated = 0L
                fun trackOuter(delta: Long) {
                    totalOuterInflated = saturatingAdd(totalOuterInflated, delta)
                    if (exceedsCompressionRatio(totalOuterInflated, fileLen, maxCompressionRatio)) {
                        throw ZipBombException("Archive compression ratio exceeds safe limit")
                    }
                    if (totalOuterInflated > maxTotalInflated) {
                        throw ArchiveLimitException("Archive uncompressed size exceeds safe limit")
                    }
                }
                fun trackSharedInner(delta: Long) {
                    totalInnerInflated = saturatingAdd(totalInnerInflated, delta)
                    if (exceedsCompressionRatio(totalInnerInflated, fileLen, maxCompressionRatio)) {
                        throw ZipBombException("Archive inner compression ratio exceeds safe limit")
                    }
                    if (totalInnerInflated > maxTotalInflated) {
                        throw ArchiveLimitException("Archive inner uncompressed size exceeds safe limit")
                    }
                }

                for ((index, entry) in apkEntries.withIndex()) {
                    if (cancel()) return notScannedResult(label, "scan cancelled")
                    val declaredSize = entry.size
                    val compressedSize = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L
                    else effectiveCompressedBytes(entry.compressedSize, fileLen)
                    if (exceedsCompressionRatio(declaredSize, compressedSize, maxCompressionRatio)) {
                        throw ZipBombException("Archive compression ratio exceeds safe limit")
                    }
                    if (declaredSize > maxEmbeddedApkBytes) {
                        throw ArchiveLimitException("Embedded APK exceeds safe size limit")
                    }
                    outerZip.getInputStream(entry).use { entryStream ->
                        val malicious = inspectInnerApkStream(
                            entryName = entry.name,
                            isPrimary = index == 0,
                            rawEntryStream = entryStream,
                            compressedSize = compressedSize,
                            maxEmbeddedApkBytes = maxEmbeddedApkBytes,
                            maxCompressionRatio = maxCompressionRatio,
                            dexBudget = dexBudget,
                            aggregateDexBudget = aggregateDexBudget,
                            analysisDeadline = analysisDeadline,
                            state = state,
                            cancel = cancel,
                            trackOuterInflated = ::trackOuter,
                            matchHash = matchHash,
                            maxInnerTotalInflated = maxTotalInflated,
                            trackCumulativeInnerInflated = ::trackSharedInner,
                            deadlineNs = scanDeadlineNs
                        )
                        if (malicious != null) return malicious.copy(label = label)
                    }
                }
                finalizeSplitState(label, state, detectImpostorStore)
            }
        } catch (_: ScanCancelledException) {
            notScannedResult(label, "scan cancelled")
        } catch (_: EncryptedArchiveException) {
            notScannedResult(label, "archive is encrypted or password-protected")
        } catch (_: ZipBombException) {
            zipBombResult(label, ScanEngine.sha256(file))
        } catch (_: ArchiveSizeLimitException) {
            notScannedResult(label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size")
        } catch (_: ArchiveLimitException) {
            notScannedResult(label, "archive exceeds safe inspection limits")
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                notScannedResult(label, "archive is encrypted or password-protected")
            } else {
                notScannedResult(label, "archive is corrupted or unreadable")
            }
        } catch (_: Exception) {
            notScannedResult(label, "archive is corrupted or unreadable")
        }
    }

    internal data class ApkStreamOutcome(
        val result: ScanResult,
        val hitEncryption: Boolean = false
    )

    /**
     * Streaming read-only scan for a single APK SAF stream without copying to cacheDir.
     */
    fun scanApkStream(
        input: InputStream,
        label: String,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        detectImpostorStore: Boolean = true,
        cancel: () -> Boolean = { false },
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        defaultMaxBytes: Long = DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = HARD_MAX_ARCHIVE_BYTES,
        maxTotalInflatedOverride: Long? = null,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO
    ): ScanResult = scanApkStreamWithStatus(
        input = input,
        label = label,
        allowLargeFiles = allowLargeFiles,
        lowRam = lowRam,
        detectImpostorStore = detectImpostorStore,
        cancel = cancel,
        matchHash = matchHash,
        defaultMaxBytes = defaultMaxBytes,
        hardMaxBytes = hardMaxBytes,
        maxTotalInflatedOverride = maxTotalInflatedOverride,
        maxCompressionRatio = maxCompressionRatio
    ).result

    internal fun scanApkStreamWithStatus(
        input: InputStream,
        label: String,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        detectImpostorStore: Boolean = true,
        cancel: () -> Boolean = { false },
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        defaultMaxBytes: Long = DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = HARD_MAX_ARCHIVE_BYTES,
        maxTotalInflatedOverride: Long? = null,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO
    ): ApkStreamOutcome {
        val maxStreamBytes = if (allowLargeFiles) hardMaxBytes else defaultMaxBytes
        val maxInnerTotalInflated = maxTotalInflatedOverride
            ?: if (allowLargeFiles) LARGE_MAX_TOTAL_INFLATED else DEFAULT_MAX_TOTAL_INFLATED
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateDexBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L
        val scanDeadlineNs = System.nanoTime() + if (lowRam) LOW_RAM_ARCHIVE_SCAN_NS else MAX_ARCHIVE_SCAN_NS
        val state = EmbeddedInspectionState()
        val tailCapture = TailByteCapture()
        val isApk = isApkScanLabel(label)
        val deceptiveDoubleExt = isApk && HeuristicPolicy.hasDeceptiveDoubleExtension(label)
        fun encryptedStreamOutcome(): ApkStreamOutcome {
            state.primarySha?.let { sha ->
                ScanEngine.maliciousMatchResult(label, sha, matchHash(sha))?.let { hit ->
                    return ApkStreamOutcome(hit.copy(label = label), hitEncryption = true)
                }
            }
            if (!isApk) {
                return ApkStreamOutcome(
                    notScannedResult(label, "archive is encrypted or password-protected"),
                    hitEncryption = true
                )
            }
            val anti = HeuristicPolicy.assessAntiAnalysis(
                encryptionFlagDetected = true,
                deceptiveDoubleExtension = deceptiveDoubleExt
            )
            return ApkStreamOutcome(
                ScanResult(
                    label = label,
                    sha256 = state.primarySha,
                    verdict = Verdict.SUSPICIOUS,
                    reasons = anti.reasons,
                    score = anti.scoreBonus,
                    coverage = ScanCoverage.PARTIAL
                ),
                hitEncryption = true
            )
        }
        return try {
            val hit = inspectInnerApkStream(
                entryName = label,
                isPrimary = true,
                rawEntryStream = input,
                compressedSize = -1L,
                maxEmbeddedApkBytes = maxStreamBytes,
                maxCompressionRatio = maxCompressionRatio,
                dexBudget = dexBudget,
                aggregateDexBudget = aggregateDexBudget,
                analysisDeadline = analysisDeadline,
                state = state,
                cancel = cancel,
                trackOuterInflated = {},
                matchHash = matchHash,
                sizeLimitAsArchiveLimit = true,
                maxInnerTotalInflated = maxInnerTotalInflated,
                computeHashOnEncryption = isApk,
                deadlineNs = scanDeadlineNs,
                tailCapture = tailCapture
            )
            if (hit != null) return ApkStreamOutcome(hit.copy(label = label))
            val tailPrecheck = inspectZipCentralDirectoryFromTail(
                tail = tailCapture.toOrderedBytes(),
                totalFileLen = state.outerBytesRead,
                maxEntries = MAX_INNER_ENTRIES,
                maxTotalUncompressed = maxInnerTotalInflated,
                maxCompressionRatio = maxCompressionRatio
            )
            if (tailPrecheck.zipBomb) {
                return ApkStreamOutcome(zipBombResult(label, state.primarySha))
            }
            if (tailPrecheck.entryLimitExceeded || tailPrecheck.sizeLimitExceeded) {
                return ApkStreamOutcome(notScannedResult(label, "archive exceeds safe inspection limits"))
            }
            ApkStreamOutcome(
                finalizeSplitState(
                    label = label,
                    state = state,
                    detectImpostorStore = detectImpostorStore,
                    deceptiveDoubleExtension = deceptiveDoubleExt
                )
            )
        } catch (_: ScanCancelledException) {
            ApkStreamOutcome(notScannedResult(label, "scan cancelled"))
        } catch (_: EncryptedArchiveException) {
            encryptedStreamOutcome()
        } catch (_: ArchiveSizeLimitException) {
            ApkStreamOutcome(notScannedResult(label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size"))
        } catch (_: ZipBombException) {
            ApkStreamOutcome(zipBombResult(label, state.primarySha))
        } catch (_: ArchiveLimitException) {
            ApkStreamOutcome(notScannedResult(label, "archive exceeds safe inspection limits"))
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                encryptedStreamOutcome()
            } else {
                val tailPrecheck = inspectZipCentralDirectoryFromTail(
                    tail = tailCapture.toOrderedBytes(),
                    totalFileLen = state.outerBytesRead,
                    maxEntries = MAX_INNER_ENTRIES,
                    maxTotalUncompressed = maxInnerTotalInflated,
                    maxCompressionRatio = maxCompressionRatio
                )
                when {
                    tailPrecheck.zipBomb -> ApkStreamOutcome(zipBombResult(label, state.primarySha))
                    tailPrecheck.entryLimitExceeded || tailPrecheck.sizeLimitExceeded ->
                        ApkStreamOutcome(notScannedResult(label, "archive exceeds safe inspection limits"))
                    else -> ApkStreamOutcome(notScannedResult(label, "archive is corrupted or unreadable"))
                }
            }
        } catch (_: Exception) {
            ApkStreamOutcome(notScannedResult(label, "archive is corrupted or unreadable"))
        }
    }

    /**
     * Streaming read-only scan for a split archive (.apks/.xapk/.apkm) SAF stream without cacheDir copies.
     */
    fun scanSplitArchiveStream(
        input: InputStream,
        label: String,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        detectImpostorStore: Boolean = true,
        cancel: () -> Boolean = { false },
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        defaultMaxBytes: Long = DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = HARD_MAX_ARCHIVE_BYTES,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        maxTotalInflatedOverride: Long? = null
    ): ScanResult {
        val maxOuterBytes = if (allowLargeFiles) hardMaxBytes else defaultMaxBytes
        val maxTotalInflated = maxTotalInflatedOverride
            ?: if (allowLargeFiles) LARGE_MAX_TOTAL_INFLATED else DEFAULT_MAX_TOTAL_INFLATED
        val maxEmbeddedApkBytes =
            if (allowLargeFiles) LARGE_MAX_EMBEDDED_APK_BYTES else DEFAULT_MAX_EMBEDDED_APK_BYTES
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateDexBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L
        val scanDeadlineNs = System.nanoTime() + if (lowRam) LOW_RAM_ARCHIVE_SCAN_NS else MAX_ARCHIVE_SCAN_NS
        val state = EmbeddedInspectionState()
        val tailCapture = TailByteCapture()
        var totalOuterInflated = 0L
        var totalInnerInflated = 0L
        var outerEntries = 0
        var embeddedCount = 0

        val boundedOuter = BoundedDigestInputStream(
            delegate = input,
            maxEntryBytes = maxOuterBytes,
            compressedSize = -1L,
            maxCompressionRatio = maxCompressionRatio,
            cancel = cancel,
            sizeLimitAsArchiveLimit = true,
            deadlineNs = scanDeadlineNs,
            tailCapture = tailCapture
        )
        return try {
            boundedOuter.use {
                fun trackOuter(delta: Long) {
                    totalOuterInflated = saturatingAdd(totalOuterInflated, delta)
                    if (exceedsCompressionRatio(
                            totalOuterInflated,
                            boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                            maxCompressionRatio
                        )
                    ) {
                        throw ZipBombException("Archive compression ratio exceeds safe limit")
                    }
                    if (totalOuterInflated > maxTotalInflated) {
                        throw ArchiveLimitException("Archive uncompressed size exceeds safe limit")
                    }
                }
                fun trackSharedInner(delta: Long) {
                    totalInnerInflated = saturatingAdd(totalInnerInflated, delta)
                    if (exceedsCompressionRatio(
                            totalInnerInflated,
                            boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                            maxCompressionRatio
                        )
                    ) {
                        throw ZipBombException("Archive inner compression ratio exceeds safe limit")
                    }
                    if (totalInnerInflated > maxTotalInflated) {
                        throw ArchiveLimitException("Archive inner uncompressed size exceeds safe limit")
                    }
                }
                ZipInputStream(NonClosingInputStream(boundedOuter)).use { outerZip ->
                    while (true) {
                        if (cancel()) return notScannedResult(label, "scan cancelled")
                        if (System.nanoTime() > scanDeadlineNs) {
                            throw ArchiveLimitException("Archive scan time limit exceeded")
                        }
                        val entry = try {
                            outerZip.nextEntry
                        } catch (e: ZipException) {
                            if (HeuristicPolicy.isEncryptionZipException(e)) {
                                throw EncryptedArchiveException("Archive is encrypted")
                            }
                            throw e
                        } ?: break
                        if (++outerEntries > MAX_OUTER_ENTRIES) {
                            return notScannedResult(label, "archive exceeds safe inspection limits")
                        }
                        if (!entry.isDirectory) {
                            val entryStartOuterComp = boundedOuter.bytesRead
                            val outerEntryCompProvider: () -> Long = {
                                (boundedOuter.bytesRead - entryStartOuterComp).coerceAtLeast(0L) + ZIP_STREAM_BUFFER_SLACK_BYTES
                            }
                            val declaredOuterComp = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L else entry.compressedSize
                            if (entry.size > RATIO_CHECK_THRESHOLD_BYTES &&
                                (declaredOuterComp == 0L || (declaredOuterComp > 0L &&
                                    exceedsCompressionRatio(entry.size, declaredOuterComp, maxCompressionRatio)))
                            ) {
                                throw ZipBombException("Archive entry exceeds safe zip-bomb limits")
                            }
                            if (entry.size > maxTotalInflated ||
                                (entry.size > 0L && entry.size > maxTotalInflated - totalOuterInflated)
                            ) {
                                throw ArchiveLimitException("Archive entry exceeds safe inspection limits")
                            }
                            if (entry.name.lowercase(Locale.ROOT).endsWith(".apk")) {
                                if (++embeddedCount > MAX_EMBEDDED_APKS) {
                                    return notScannedResult(label, "archive exceeds safe inspection limits")
                                }
                                if (entry.size > maxEmbeddedApkBytes) {
                                    throw ArchiveLimitException("Embedded APK exceeds safe size limit")
                                }
                                val isPrimary = apkPriority(entry.name) <= 2 && state.primarySha == null
                                val hit = inspectInnerApkStream(
                                    entryName = entry.name,
                                    isPrimary = isPrimary,
                                    rawEntryStream = NonClosingInputStream(outerZip),
                                    compressedSize = declaredOuterComp,
                                    maxEmbeddedApkBytes = maxEmbeddedApkBytes,
                                    maxCompressionRatio = maxCompressionRatio,
                                    dexBudget = dexBudget,
                                    aggregateDexBudget = aggregateDexBudget,
                                    analysisDeadline = analysisDeadline,
                                    state = state,
                                    cancel = cancel,
                                    trackOuterInflated = ::trackOuter,
                                    matchHash = matchHash,
                                    outerCompressedBytesProvider = outerEntryCompProvider,
                                    maxInnerTotalInflated = maxTotalInflated,
                                    trackCumulativeInnerInflated = ::trackSharedInner,
                                    deadlineNs = scanDeadlineNs
                                )
                                if (hit != null) return hit.copy(label = label)
                            } else {
                                drainEntryBounded(
                                    input = outerZip,
                                    maxEntryBytes = maxTotalInflated,
                                    compressedSize = declaredOuterComp,
                                    compressedBytesProvider = outerEntryCompProvider,
                                    maxCompressionRatio = maxCompressionRatio,
                                    cancel = cancel,
                                    onBytesRead = ::trackOuter,
                                    deadlineNs = scanDeadlineNs
                                )
                            }
                        }
                        outerZip.closeEntry()
                    }
                }
                boundedOuter.drainRemaining()
                val tailPrecheck = inspectZipCentralDirectoryFromTail(
                    tail = tailCapture.toOrderedBytes(),
                    totalFileLen = boundedOuter.bytesRead,
                    maxEntries = MAX_OUTER_ENTRIES,
                    maxTotalUncompressed = maxTotalInflated,
                    maxCompressionRatio = maxCompressionRatio
                )
                if (tailPrecheck.zipBomb) {
                    return zipBombResult(label)
                }
                if (tailPrecheck.entryLimitExceeded || tailPrecheck.sizeLimitExceeded) {
                    return notScannedResult(label, "archive exceeds safe inspection limits")
                }
                if (embeddedCount == 0) {
                    return notScannedResult(label, "archive contains no APK files")
                }
                finalizeSplitState(label, state, detectImpostorStore)
            }
        } catch (_: ScanCancelledException) {
            notScannedResult(label, "scan cancelled")
        } catch (_: EncryptedArchiveException) {
            notScannedResult(label, "archive is encrypted or password-protected")
        } catch (_: ArchiveSizeLimitException) {
            notScannedResult(label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size")
        } catch (_: ZipBombException) {
            zipBombResult(label)
        } catch (_: ArchiveLimitException) {
            notScannedResult(label, "archive exceeds safe inspection limits")
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                notScannedResult(label, "archive is encrypted or password-protected")
            } else {
                val tailCheck = runCatching {
                    boundedOuter.drainRemaining()
                    inspectZipCentralDirectoryFromTail(
                        tail = tailCapture.toOrderedBytes(),
                        totalFileLen = boundedOuter.bytesRead,
                        maxEntries = MAX_OUTER_ENTRIES,
                        maxTotalUncompressed = maxTotalInflated,
                        maxCompressionRatio = maxCompressionRatio
                    )
                }.getOrElse { err ->
                    when (err) {
                        is ZipBombException -> return zipBombResult(label)
                        is ArchiveSizeLimitException -> return notScannedResult(
                            label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size"
                        )
                        is ArchiveLimitException -> return notScannedResult(label, "archive exceeds safe inspection limits")
                        else -> null
                    }
                }
                when {
                    tailCheck?.zipBomb == true -> zipBombResult(label)
                    tailCheck?.entryLimitExceeded == true || tailCheck?.sizeLimitExceeded == true ->
                        notScannedResult(label, "archive exceeds safe inspection limits")
                    else -> notScannedResult(label, "archive is corrupted or unreadable")
                }
            }
        } catch (_: Exception) {
            notScannedResult(label, "archive is corrupted or unreadable")
        }
    }

    /**
     * Streaming read-only scan for a generic ZIP archive SAF stream: detects zip-bombs
     * (ratio, ZIP64, overlapping offsets, recursive nesting) and inspects any embedded APKs
     * or renamed-APK structure inside the archive without extracting to disk.
     */
    fun scanZipArchiveStream(
        input: InputStream,
        label: String,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        detectImpostorStore: Boolean = true,
        cancel: () -> Boolean = { false },
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        defaultMaxBytes: Long = DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = HARD_MAX_ARCHIVE_BYTES,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        maxTotalInflatedOverride: Long? = null
    ): ScanResult {
        val maxOuterBytes = if (allowLargeFiles) hardMaxBytes else defaultMaxBytes
        val maxTotalInflated = maxTotalInflatedOverride
            ?: if (allowLargeFiles) LARGE_MAX_TOTAL_INFLATED else DEFAULT_MAX_TOTAL_INFLATED
        val maxEmbeddedApkBytes =
            if (allowLargeFiles) LARGE_MAX_EMBEDDED_APK_BYTES else DEFAULT_MAX_EMBEDDED_APK_BYTES
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateDexBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L
        val scanDeadlineNs = System.nanoTime() + if (lowRam) LOW_RAM_ARCHIVE_SCAN_NS else MAX_ARCHIVE_SCAN_NS
        val state = EmbeddedInspectionState()
        val tailCapture = TailByteCapture()
        var totalOuterInflated = 0L
        var totalInnerInflated = 0L
        var nestedArchiveCount = 0
        var embeddedApkCount = 0
        var rootHasApkStructure = false

        val boundedOuter = BoundedDigestInputStream(
            delegate = input,
            maxEntryBytes = maxOuterBytes,
            compressedSize = -1L,
            maxCompressionRatio = maxCompressionRatio,
            cancel = cancel,
            sizeLimitAsArchiveLimit = true,
            deadlineNs = scanDeadlineNs,
            tailCapture = tailCapture
        )

        fun trackOuter(delta: Long) {
            totalOuterInflated = saturatingAdd(totalOuterInflated, delta)
            if (exceedsCompressionRatio(
                    totalOuterInflated,
                    boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                    maxCompressionRatio
                )
            ) {
                throw ZipBombException("Archive compression ratio exceeds safe limit")
            }
            if (totalOuterInflated > maxTotalInflated) {
                throw ArchiveLimitException("Archive uncompressed size exceeds safe limit")
            }
        }

        fun trackSharedInner(delta: Long) {
            totalInnerInflated = saturatingAdd(totalInnerInflated, delta)
            if (exceedsCompressionRatio(
                    totalInnerInflated,
                    boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                    maxCompressionRatio
                )
            ) {
                throw ZipBombException("Archive inner compression ratio exceeds safe limit")
            }
            if (totalInnerInflated > maxTotalInflated) {
                throw ArchiveLimitException("Archive inner uncompressed size exceeds safe limit")
            }
        }

        fun inspectZipContainer(
            zipStream: ZipInputStream,
            depth: Int,
            containerEntryBytesRead: () -> Long
        ): ScanResult? {
            var containerEntries = 0
            val entryCap = if (depth == 0) MAX_INNER_ENTRIES else MAX_OUTER_ENTRIES
            while (true) {
                if (cancel()) throw ScanCancelledException()
                if (System.nanoTime() > scanDeadlineNs) {
                    throw ArchiveLimitException("Archive scan time limit exceeded")
                }
                val entry = try {
                    zipStream.nextEntry
                } catch (e: ZipException) {
                    if (HeuristicPolicy.isEncryptionZipException(e)) {
                        throw EncryptedArchiveException("Archive is encrypted")
                    }
                    throw e
                } ?: break
                if (++containerEntries > entryCap) {
                    throw ArchiveLimitException("Archive exceeds safe inspection limits")
                }
                if (!entry.isDirectory) {
                    val entryStartContainerBytes = containerEntryBytesRead()
                    val entryCompProvider: () -> Long = {
                        (containerEntryBytesRead() - entryStartContainerBytes).coerceAtLeast(0L) +
                            ZIP_STREAM_BUFFER_SLACK_BYTES
                    }
                    val declaredComp = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L else entry.compressedSize
                    if (entry.size > RATIO_CHECK_THRESHOLD_BYTES &&
                        (declaredComp == 0L || (declaredComp > 0L &&
                            exceedsCompressionRatio(entry.size, declaredComp, maxCompressionRatio)))
                    ) {
                        throw ZipBombException("Archive entry exceeds safe zip-bomb limits")
                    }
                    if (entry.size > maxTotalInflated ||
                        (entry.size > 0L && entry.size > maxTotalInflated - totalOuterInflated)
                    ) {
                        throw ArchiveLimitException("Archive entry exceeds safe inspection limits")
                    }
                    val lowerName = HeuristicPolicy.normalizeFileName(entry.name).lowercase(Locale.ROOT)
                    if (lowerName.endsWith(".apk")) {
                        embeddedApkCount++
                        nestedArchiveCount++
                        if (embeddedApkCount > MAX_EMBEDDED_APKS || nestedArchiveCount > MAX_EMBEDDED_APKS) {
                            if (depth >= 1) throw ZipBombException("Nested archive fan-out exceeds safe zip-bomb limit")
                            throw ArchiveLimitException("Archive exceeds safe inspection limits")
                        }
                        if (entry.size > maxEmbeddedApkBytes) {
                            throw ArchiveLimitException("Embedded APK exceeds safe size limit")
                        }
                        val isPrimary = apkPriority(entry.name) <= 2 && state.primarySha == null
                        val hit = inspectInnerApkStream(
                            entryName = entry.name,
                            isPrimary = isPrimary,
                            rawEntryStream = NonClosingInputStream(zipStream),
                            compressedSize = declaredComp,
                            maxEmbeddedApkBytes = maxEmbeddedApkBytes,
                            maxCompressionRatio = maxCompressionRatio,
                            dexBudget = dexBudget,
                            aggregateDexBudget = aggregateDexBudget,
                            analysisDeadline = analysisDeadline,
                            state = state,
                            cancel = cancel,
                            trackOuterInflated = ::trackOuter,
                            matchHash = matchHash,
                            outerCompressedBytesProvider = entryCompProvider,
                            maxInnerTotalInflated = maxTotalInflated,
                            trackCumulativeInnerInflated = ::trackSharedInner,
                            deadlineNs = scanDeadlineNs
                        )
                        if (hit != null) return hit.copy(label = label)
                    } else if (lowerName.endsWith(".zip") || lowerName.endsWith(".apks") ||
                        lowerName.endsWith(".xapk") || lowerName.endsWith(".apkm")
                    ) {
                        nestedArchiveCount++
                        if (depth >= MAX_NESTING_DEPTH) {
                            if (nestedArchiveCount >= 4 ||
                                exceedsCompressionRatio(
                                    saturatingAdd(totalOuterInflated, totalInnerInflated),
                                    boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                                    maxRatio = 10L,
                                    thresholdBytes = 256L * 1024
                                )
                            ) {
                                throw ZipBombException("Recursive nested zip-bomb depth exceeded")
                            }
                            throw ArchiveLimitException("Archive nesting depth exceeds safe inspection limit")
                        }
                        if (nestedArchiveCount > MAX_EMBEDDED_APKS) {
                            if (depth >= 1) throw ZipBombException("Nested archive fan-out exceeds safe zip-bomb limit")
                            throw ArchiveLimitException("Archive exceeds safe inspection limits")
                        }
                        val nestedStream = BoundedDigestInputStream(
                            delegate = NonClosingInputStream(zipStream),
                            maxEntryBytes = maxTotalInflated,
                            compressedSize = declaredComp,
                            maxCompressionRatio = maxCompressionRatio,
                            cancel = cancel,
                            onBytesRead = ::trackOuter,
                            compressedBytesProvider = entryCompProvider,
                            deadlineNs = scanDeadlineNs
                        )
                        ZipInputStream(NonClosingInputStream(nestedStream)).use { childZip ->
                            val hit = inspectZipContainer(childZip, depth + 1) { nestedStream.bytesRead }
                            if (hit != null) return hit
                        }
                        nestedStream.drainRemaining()
                    } else if (depth == 0 && embeddedApkCount == 0 &&
                        (entry.name == "AndroidManifest.xml" || RawApkZipReader.DEX_ENTRY_REGEX.matches(entry.name))
                    ) {
                        var rootEntryBytes = 0L
                        val onRootRead: (Long) -> Unit = { delta ->
                            rootEntryBytes += delta
                            trackOuter(delta)
                        }
                        val status = inspectManifestOrDexEntry(
                            entryName = entry.name,
                            entrySize = entry.size,
                            innerDeclaredComp = declaredComp,
                            zipInput = zipStream,
                            isPrimary = true,
                            maxCompressionRatio = maxCompressionRatio,
                            dexBudget = dexBudget,
                            aggregateDexBudget = aggregateDexBudget,
                            analysisDeadline = analysisDeadline,
                            scanDeadlineNs = scanDeadlineNs,
                            state = state,
                            cancel = cancel,
                            onInnerRead = onRootRead,
                            entryCompProvider = entryCompProvider
                        )
                        if (status.handled) rootHasApkStructure = true
                        if (!status.fullyConsumed) {
                            drainEntryBounded(
                                input = zipStream,
                                alreadyRead = rootEntryBytes,
                                maxEntryBytes = maxTotalInflated,
                                compressedSize = declaredComp,
                                compressedBytesProvider = entryCompProvider,
                                maxCompressionRatio = maxCompressionRatio,
                                cancel = cancel,
                                onBytesRead = onRootRead,
                                deadlineNs = scanDeadlineNs
                            )
                        }
                    } else {
                        drainEntryBounded(
                            input = zipStream,
                            maxEntryBytes = maxTotalInflated,
                            compressedSize = declaredComp,
                            compressedBytesProvider = entryCompProvider,
                            maxCompressionRatio = maxCompressionRatio,
                            cancel = cancel,
                            onBytesRead = ::trackOuter,
                            deadlineNs = scanDeadlineNs
                        )
                    }
                }
                zipStream.closeEntry()
            }
            return null
        }

        return try {
            boundedOuter.use {
                ZipInputStream(NonClosingInputStream(boundedOuter)).use { outerZip ->
                    val hit = inspectZipContainer(outerZip, 0) { boundedOuter.bytesRead }
                    if (hit != null) return hit
                }
                boundedOuter.drainRemaining()
                val outerSha = boundedOuter.sha256Hex()
                ScanEngine.maliciousMatchResult(label, outerSha, matchHash(outerSha))?.let {
                    return it.copy(label = label)
                }
                val tailPrecheck = inspectZipCentralDirectoryFromTail(
                    tail = tailCapture.toOrderedBytes(),
                    totalFileLen = boundedOuter.bytesRead,
                    maxEntries = MAX_INNER_ENTRIES,
                    maxTotalUncompressed = maxTotalInflated,
                    maxCompressionRatio = maxCompressionRatio
                )
                if (tailPrecheck.zipBomb) {
                    return zipBombResult(label, outerSha)
                }
                if (tailPrecheck.entryLimitExceeded || tailPrecheck.sizeLimitExceeded) {
                    return notScannedResult(label, "archive exceeds safe inspection limits")
                }
                if (tailPrecheck.encrypted) {
                    return notScannedResult(label, "archive is encrypted or password-protected")
                }
                if (embeddedApkCount > 0 || rootHasApkStructure) {
                    if (state.primarySha == null) state.primarySha = outerSha
                    finalizeSplitState(label, state, detectImpostorStore)
                } else {
                    ScanResult(
                        label = label,
                        sha256 = outerSha,
                        verdict = Verdict.UNKNOWN,
                        reasons = listOf(REASON_CLEAN_NON_APK_ZIP),
                        score = 0,
                        coverage = ScanCoverage.FULL
                    )
                }
            }
        } catch (_: ScanCancelledException) {
            notScannedResult(label, "scan cancelled")
        } catch (_: EncryptedArchiveException) {
            notScannedResult(label, "archive is encrypted or password-protected")
        } catch (_: ArchiveSizeLimitException) {
            notScannedResult(label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size")
        } catch (_: ZipBombException) {
            zipBombResult(label)
        } catch (_: ArchiveLimitException) {
            notScannedResult(label, "archive exceeds safe inspection limits")
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                notScannedResult(label, "archive is encrypted or password-protected")
            } else {
                val tailCheck = runCatching {
                    boundedOuter.drainRemaining()
                    inspectZipCentralDirectoryFromTail(
                        tail = tailCapture.toOrderedBytes(),
                        totalFileLen = boundedOuter.bytesRead,
                        maxEntries = MAX_INNER_ENTRIES,
                        maxTotalUncompressed = maxTotalInflated,
                        maxCompressionRatio = maxCompressionRatio
                    )
                }.getOrElse { err ->
                    when (err) {
                        is ZipBombException -> return zipBombResult(label)
                        is ArchiveSizeLimitException -> return notScannedResult(
                            label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size"
                        )
                        is ArchiveLimitException -> return notScannedResult(label, "archive exceeds safe inspection limits")
                        else -> null
                    }
                }
                when {
                    tailCheck?.zipBomb == true -> zipBombResult(label)
                    tailCheck?.entryLimitExceeded == true || tailCheck?.sizeLimitExceeded == true ->
                        notScannedResult(label, "archive exceeds safe inspection limits")
                    else -> notScannedResult(label, "archive is corrupted or unreadable")
                }
            }
        } catch (_: Exception) {
            notScannedResult(label, "archive is corrupted or unreadable")
        }
    }

    private fun finalizeSplitState(
        label: String,
        state: EmbeddedInspectionState,
        detectImpostorStore: Boolean,
        deceptiveDoubleExtension: Boolean = false
    ): ScanResult {
        if (state.missingBaseManifest && !state.manifestParsed) {
            return notScannedResult(label, "archive is corrupted or missing AndroidManifest.xml")
        }
        val manifest = if (state.manifestParsed) {
            ScanEngine.ApkManifestInfo(
                packageName = state.mergedPackageName,
                requestedPermissions = state.mergedPermissions,
                hasAccessibilityService = state.hasAccessibilityService
            )
        } else null
        val effectiveUnverifiedStore = detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName)
        return ScanEngine.evaluateMergedFindings(
            label = label,
            primarySha = state.primarySha,
            hashes = state.apkHashes,
            skippedFiles = 0,
            manifest = manifest,
            effectiveUnverifiedStore = effectiveUnverifiedStore,
            applyRiskHeuristics = true,
            analyzeCode = true,
            codeComplete = state.codeComplete,
            hasDex = state.hasDex,
            dexCount = state.dexCount,
            inspectedDex = state.inspectedDex,
            failedDex = state.failedDex,
            unreadableSplitCount = 0,
            preMergedDex = state.dexAccumulator.build(),
            isSideload = true,
            initialReasons = state.reasons,
            deceptiveDoubleExtension = deceptiveDoubleExtension,
            unverifiedStoreFallback = { pkgName, sha, cov ->
                ScanEngine.unverifiedStoreFallbackForManifest(pkgName, sha, cov, manifest)
            }
        ).result
    }
}
