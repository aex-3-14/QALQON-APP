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
    const val MAX_COMPRESSION_RATIO = 100L
    const val RATIO_CHECK_THRESHOLD_BYTES = 1024L * 1024
    const val DEFAULT_MAX_TOTAL_INFLATED = 512L * 1024 * 1024
    const val LARGE_MAX_TOTAL_INFLATED = 2L * 1024 * 1024 * 1024
    const val DEFAULT_MAX_EMBEDDED_APK_BYTES = 256L * 1024 * 1024
    const val LARGE_MAX_EMBEDDED_APK_BYTES = 1024L * 1024 * 1024
    private const val MAX_DEX = 30L * 1024 * 1024
    private const val MAX_TOTAL_DEX = 84L * 1024 * 1024
    private const val ZIP_STREAM_BUFFER_SLACK_BYTES = 4096L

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

    /**
     * Inspects ZIP Central Directory metadata without extracting any bytes to detect
     * encryption, overlapping local file payloads (Fifield-style zip bombs),
     * oversized declared totals, extreme declared compression ratios, and entry floods.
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
            val totalEntries = eocdBuf.getShort(10).toInt() and 0xFFFF
            val cdSize = eocdBuf.getInt(12).toLong() and 0xFFFFFFFFL
            val cdOffset = eocdBuf.getInt(16).toLong() and 0xFFFFFFFFL
            if (totalEntries == 0xFFFF || cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL || cdOffset + cdSize > len) {
                return@runCatching ZipPrecheckResult(encrypted = false, zipBomb = false, entryLimitExceeded = false)
            }
            val limit = minOf(totalEntries, maxEntries)
            raf.seek(cdOffset)
            val header = ByteArray(46)
            var declaredTotalUncompressed = 0L
            var encrypted = false
            var zipBomb = false
            var bombDetail = ""
            val spans = ArrayList<LocalSpan>(minOf(limit, 256))
            for (idx in 0 until limit) {
                if (raf.filePointer + 46 > cdOffset + cdSize) break
                raf.readFully(header)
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
                if (localOffset != 0xFFFFFFFFL && compSize != 0xFFFFFFFFL) {
                    spans.add(LocalSpan(localOffset, saturatingAdd(localOffset, 30L + compSize)))
                }
                if (uncompSize != 0xFFFFFFFFL) {
                    declaredTotalUncompressed = saturatingAdd(declaredTotalUncompressed, uncompSize)
                    if (!zipBomb && uncompSize > RATIO_CHECK_THRESHOLD_BYTES) {
                        val capComp = when {
                            compSize == 0xFFFFFFFFL -> len
                            compSize == 0L && method != 0 -> 0L
                            compSize > 0L -> minOf(compSize, len)
                            else -> len
                        }
                        if (exceedsCompressionRatio(uncompSize, capComp, maxCompressionRatio)) {
                            zipBomb = true
                            bombDetail = "declared entry ratio exceeds limit"
                        }
                    }
                }
                val skip = nameLen.toLong() + extraLen.toLong() + commentLen.toLong()
                if (raf.filePointer + skip > cdOffset + cdSize) break
                raf.seek(raf.filePointer + skip)
            }
            if (!zipBomb && (declaredTotalUncompressed > maxTotalUncompressed ||
                    exceedsCompressionRatio(declaredTotalUncompressed, len, maxCompressionRatio))
            ) {
                zipBomb = true
                bombDetail = "declared cumulative uncompressed size exceeds safe limit"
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
            ZipPrecheckResult(
                encrypted = encrypted,
                zipBomb = zipBomb,
                entryLimitExceeded = totalEntries > maxEntries,
                detail = when {
                    zipBomb -> bombDetail
                    encrypted -> "encrypted zip entry"
                    else -> ""
                }
            )
        }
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
        private val sizeLimitAsArchiveLimit: Boolean = false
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
            val n = delegate.read(b, off, len)
            if (n <= 0) return n
            bytesRead += n
            if (bytesRead > maxEntryBytes) {
                if (sizeLimitAsArchiveLimit) {
                    throw ArchiveSizeLimitException("Archive exceeds safe size limit")
                } else {
                    throw ZipBombException("Archive entry exceeds safe size limit")
                }
            }
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(bytesRead, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Archive compression ratio exceeds safe limit")
                }
            }
            onBytesRead(n.toLong())
            digest.update(b, off, n)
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
        compressedBytesProvider: (() -> Long)? = null
    ): ByteArray? {
        val out = ByteArrayOutputStream(minOf(maxBytes, 256L * 1024).toInt())
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            if (cancel()) throw ScanCancelledException()
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            onBytesRead(n.toLong())
            if (total > maxBytes) return null
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(total, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Inner entry compression ratio exceeds safe limit")
                }
            }
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private fun drainEntryBounded(
        input: InputStream,
        alreadyRead: Long = 0L,
        maxEntryBytes: Long,
        compressedSize: Long = -1L,
        compressedBytesProvider: (() -> Long)? = null,
        maxCompressionRatio: Long = MAX_COMPRESSION_RATIO,
        cancel: () -> Boolean = { false },
        onBytesRead: (Long) -> Unit = {}
    ) {
        val buffer = ByteArray(16 * 1024)
        var total = alreadyRead
        while (true) {
            if (cancel()) throw ScanCancelledException()
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            onBytesRead(n.toLong())
            if (total > maxEntryBytes) {
                throw ZipBombException("Archive entry exceeds safe size limit")
            }
            val measured = compressedBytesProvider?.invoke()
            if (compressedSize > 0L || measured != null) {
                val effComp = effectiveCompressedBytes(compressedSize, measured ?: -1L)
                if (exceedsCompressionRatio(total, effComp, maxCompressionRatio)) {
                    throw ZipBombException("Archive compression ratio exceeds safe limit")
                }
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
        val dexReports: ArrayList<DexLite.Report> = ArrayList(),
        val reasons: MutableList<String> = mutableListOf()
    )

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
        computeHashOnEncryption: Boolean = false
    ): ScanResult? {
        val digestStream = BoundedDigestInputStream(
            delegate = rawEntryStream,
            maxEntryBytes = maxEmbeddedApkBytes,
            compressedSize = compressedSize,
            maxCompressionRatio = maxCompressionRatio,
            cancel = cancel,
            onBytesRead = trackOuterInflated,
            compressedBytesProvider = outerCompressedBytesProvider,
            sizeLimitAsArchiveLimit = sizeLimitAsArchiveLimit
        )
        var apkInnerInflated = 0L
        fun trackInner(delta: Long) {
            apkInnerInflated = saturatingAdd(apkInnerInflated, delta)
            if (apkInnerInflated > maxInnerTotalInflated ||
                exceedsCompressionRatio(
                    apkInnerInflated,
                    digestStream.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                    maxCompressionRatio
                )
            ) {
                throw ZipBombException("Embedded APK uncompressed size exceeds safe limit")
            }
            trackCumulativeInnerInflated(delta)
        }
        var sawInnerManifest = false
        try {
            ZipInputStream(NonClosingInputStream(digestStream)).use { innerZip ->
                var innerEntries = 0
                while (true) {
                    if (cancel()) throw ScanCancelledException()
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
                    if (inner.size > maxInnerTotalInflated ||
                        (inner.size > 0L && inner.size > maxInnerTotalInflated - apkInnerInflated)
                    ) {
                        throw ZipBombException("Embedded APK entry exceeds safe uncompressed limit")
                    }
                    if (inner.size > RATIO_CHECK_THRESHOLD_BYTES &&
                        (innerDeclaredComp == 0L || (innerDeclaredComp > 0L &&
                            exceedsCompressionRatio(inner.size, innerDeclaredComp, maxCompressionRatio)))
                    ) {
                        throw ZipBombException("Inner entry compression ratio exceeds safe limit")
                    }
                    var entryBytesRead = 0L
                    var entryFullyConsumed = false
                    val onInnerRead: (Long) -> Unit = { delta ->
                        entryBytesRead += delta
                        trackInner(delta)
                    }
                    val name = inner.name
                    if (name == "AndroidManifest.xml") {
                        sawInnerManifest = true
                        val manifestBytes = readBoundedBytes(
                            input = innerZip,
                            maxBytes = BinaryManifestParser.MAX_MANIFEST_BYTES.toLong(),
                            compressedSize = innerDeclaredComp,
                            maxCompressionRatio = maxCompressionRatio,
                            cancel = cancel,
                            onBytesRead = onInnerRead,
                            compressedBytesProvider = entryCompProvider
                        )
                        if (manifestBytes != null) {
                            entryFullyConsumed = true
                            BinaryManifestParser.parse(manifestBytes)?.let { parsed ->
                                state.manifestParsed = true
                                if (isPrimary || state.mergedPackageName == null) {
                                    parsed.packageName?.let { state.mergedPackageName = it }
                                }
                                state.mergedPermissions.addAll(parsed.requestedPermissions)
                                if (parsed.hasAccessibilityService) state.hasAccessibilityService = true
                            }
                        }
                    } else if (RawApkZipReader.DEX_ENTRY_REGEX.matches(name)) {
                        state.hasDex = true
                        state.dexCount++
                        if (System.nanoTime() > analysisDeadline) {
                            state.codeComplete = false
                            state.limitedDex++
                            state.reasons += "APK DEX time budget reached; remaining DEX metadata only"
                        } else if (inner.size in 0L until 112L) {
                            state.codeComplete = false
                            state.failedDex++
                            state.reasons += "DEX $name: invalid or truncated DEX header"
                        } else if (inner.size > dexBudget ||
                            (inner.size > 0L && inner.size > aggregateDexBudget - state.totalDexInflated)
                        ) {
                            state.codeComplete = false
                            state.limitedDex++
                            state.reasons += "DEX $name metadata enumerated; size/budget prevents code analysis"
                        } else {
                            val remainingAggregate = (aggregateDexBudget - state.totalDexInflated).coerceAtLeast(0L)
                            val allowedDex = minOf(dexBudget, remainingAggregate)
                            val dexBytes = readBoundedBytes(
                                input = innerZip,
                                maxBytes = allowedDex,
                                compressedSize = innerDeclaredComp,
                                maxCompressionRatio = maxCompressionRatio,
                                cancel = cancel,
                                onBytesRead = onInnerRead,
                                compressedBytesProvider = entryCompProvider
                            )
                            if (dexBytes == null) {
                                state.codeComplete = false
                                state.limitedDex++
                                state.reasons += "DEX $name metadata enumerated; size/budget prevents code analysis"
                            } else {
                                entryFullyConsumed = true
                                if (!RawApkZipReader.isDexPayload(dexBytes) || dexBytes.size < 112) {
                                    state.codeComplete = false
                                    state.failedDex++
                                    state.reasons += "DEX $name: invalid or truncated DEX header"
                                } else {
                                    state.totalDexInflated += dexBytes.size
                                    val report = DexLite.analyze(dexBytes)
                                    when (report.status) {
                                        DexLite.Status.COMPLETE -> {
                                            state.dexReports.add(report)
                                            state.inspectedDex++
                                        }
                                        DexLite.Status.LIMITED -> {
                                            state.dexReports.add(report)
                                            state.inspectedDex++
                                            state.limitedDex++
                                            state.codeComplete = false
                                            state.reasons += "DEX $name: ${report.note.ifBlank { "analysis limit reached" }}"
                                        }
                                        DexLite.Status.FAILED -> {
                                            state.failedDex++
                                            state.codeComplete = false
                                            state.reasons += "DEX $name: ${report.note.ifBlank { "DEX analysis failed" }}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (!entryFullyConsumed) {
                        drainEntryBounded(
                            input = innerZip,
                            alreadyRead = entryBytesRead,
                            maxEntryBytes = maxInnerTotalInflated,
                            compressedSize = innerDeclaredComp,
                            compressedBytesProvider = entryCompProvider,
                            maxCompressionRatio = maxCompressionRatio,
                            cancel = cancel,
                            onBytesRead = onInnerRead
                        )
                    }
                    innerZip.closeEntry()
                }
            }
        } catch (e: EncryptedArchiveException) {
            if (computeHashOnEncryption) {
                runCatching {
                    digestStream.drainRemaining()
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
                        val sha = digestStream.sha256Hex()
                        state.apkHashes[entryName] = sha
                        if (state.primarySha == null) state.primarySha = sha
                    }
                }
                throw EncryptedArchiveException("Embedded APK contains encrypted entries")
            }
            throw e
        }
        // Drain trailing Central Directory / EOCD bytes so SHA-256 matches the exact embedded APK bytes.
        digestStream.drainRemaining()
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
            return notScannedResult(label, "archive exceeds safe zip-bomb limits")
        }
        if (precheck.entryLimitExceeded) {
            return notScannedResult(label, "archive exceeds safe inspection limits")
        }

        val maxEmbeddedApkBytes =
            if (allowLargeFiles) LARGE_MAX_EMBEDDED_APK_BYTES else DEFAULT_MAX_EMBEDDED_APK_BYTES
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateDexBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L

        return try {
            ZipFile(file).use { outerZip ->
                val apkEntries = ArrayList<ZipEntry>()
                var outerCount = 0
                var declaredOuterUncompressed = 0L
                val entries = outerZip.entries()
                while (entries.hasMoreElements()) {
                    if (cancel()) return notScannedResult(label, "scan cancelled")
                    val entry = entries.nextElement()
                    if (++outerCount > MAX_OUTER_ENTRIES) {
                        return notScannedResult(label, "archive exceeds safe inspection limits")
                    }
                    if (!entry.isDirectory) {
                        if (entry.size > 0L) {
                            val entryComp = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L
                            else effectiveCompressedBytes(entry.compressedSize, fileLen)
                            if (exceedsCompressionRatio(entry.size, entryComp, maxCompressionRatio)) {
                                return notScannedResult(label, "archive exceeds safe zip-bomb limits")
                            }
                            declaredOuterUncompressed = saturatingAdd(declaredOuterUncompressed, entry.size)
                            if (declaredOuterUncompressed > maxTotalInflated ||
                                exceedsCompressionRatio(declaredOuterUncompressed, fileLen, maxCompressionRatio)
                            ) {
                                return notScannedResult(label, "archive exceeds safe zip-bomb limits")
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
                    if (totalOuterInflated > maxTotalInflated ||
                        exceedsCompressionRatio(totalOuterInflated, fileLen, maxCompressionRatio)
                    ) {
                        throw ZipBombException("Archive uncompressed size exceeds safe limit")
                    }
                }
                fun trackSharedInner(delta: Long) {
                    totalInnerInflated = saturatingAdd(totalInnerInflated, delta)
                    if (totalInnerInflated > maxTotalInflated ||
                        exceedsCompressionRatio(totalInnerInflated, fileLen, maxCompressionRatio)
                    ) {
                        throw ZipBombException("Archive inner uncompressed size exceeds safe limit")
                    }
                }

                for ((index, entry) in apkEntries.withIndex()) {
                    if (cancel()) return notScannedResult(label, "scan cancelled")
                    val declaredSize = entry.size
                    val compressedSize = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L
                    else effectiveCompressedBytes(entry.compressedSize, fileLen)
                    if (declaredSize > maxEmbeddedApkBytes ||
                        exceedsCompressionRatio(declaredSize, compressedSize, maxCompressionRatio)
                    ) {
                        throw ZipBombException("Archive compression ratio or entry size exceeds safe limit")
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
                            trackCumulativeInnerInflated = ::trackSharedInner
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
            notScannedResult(label, "archive exceeds safe zip-bomb limits")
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
        val state = EmbeddedInspectionState()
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
                computeHashOnEncryption = isApk
            )
            if (hit != null) return ApkStreamOutcome(hit.copy(label = label))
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
            ApkStreamOutcome(notScannedResult(label, "archive exceeds safe zip-bomb limits"))
        } catch (_: ArchiveLimitException) {
            ApkStreamOutcome(notScannedResult(label, "archive exceeds safe inspection limits"))
        } catch (e: ZipException) {
            if (HeuristicPolicy.isEncryptionZipException(e)) {
                encryptedStreamOutcome()
            } else {
                ApkStreamOutcome(notScannedResult(label, "archive is corrupted or unreadable"))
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
        val state = EmbeddedInspectionState()
        var totalOuterInflated = 0L
        var totalInnerInflated = 0L
        var outerEntries = 0
        var embeddedCount = 0

        return try {
            val boundedOuter = BoundedDigestInputStream(
                delegate = input,
                maxEntryBytes = maxOuterBytes,
                compressedSize = -1L,
                maxCompressionRatio = maxCompressionRatio,
                cancel = cancel,
                sizeLimitAsArchiveLimit = true
            )
            fun trackOuter(delta: Long) {
                totalOuterInflated = saturatingAdd(totalOuterInflated, delta)
                if (totalOuterInflated > maxTotalInflated ||
                    exceedsCompressionRatio(
                        totalOuterInflated,
                        boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                        maxCompressionRatio
                    )
                ) {
                    throw ZipBombException("Archive uncompressed size exceeds safe limit")
                }
            }
            fun trackSharedInner(delta: Long) {
                totalInnerInflated = saturatingAdd(totalInnerInflated, delta)
                if (totalInnerInflated > maxTotalInflated ||
                    exceedsCompressionRatio(
                        totalInnerInflated,
                        boundedOuter.bytesRead + ZIP_STREAM_BUFFER_SLACK_BYTES,
                        maxCompressionRatio
                    )
                ) {
                    throw ZipBombException("Archive inner uncompressed size exceeds safe limit")
                }
            }
            ZipInputStream(boundedOuter).use { outerZip ->
                while (true) {
                    if (cancel()) return notScannedResult(label, "scan cancelled")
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
                        if (entry.size > maxTotalInflated ||
                            (entry.size > 0L && entry.size > maxTotalInflated - totalOuterInflated) ||
                            (declaredOuterComp >= 0L && exceedsCompressionRatio(entry.size, declaredOuterComp, maxCompressionRatio))
                        ) {
                            throw ZipBombException("Archive entry exceeds safe zip-bomb limits")
                        }
                        if (entry.name.lowercase(Locale.ROOT).endsWith(".apk")) {
                            if (++embeddedCount > MAX_EMBEDDED_APKS) {
                                return notScannedResult(label, "archive exceeds safe inspection limits")
                            }
                            if (entry.size > maxEmbeddedApkBytes) {
                                throw ZipBombException("Embedded APK exceeds safe size limit")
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
                                trackCumulativeInnerInflated = ::trackSharedInner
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
                                onBytesRead = ::trackOuter
                            )
                        }
                    }
                    outerZip.closeEntry()
                }
            }
            if (embeddedCount == 0) {
                return notScannedResult(label, "archive contains no APK files")
            }
            finalizeSplitState(label, state, detectImpostorStore)
        } catch (_: ScanCancelledException) {
            notScannedResult(label, "scan cancelled")
        } catch (_: EncryptedArchiveException) {
            notScannedResult(label, "archive is encrypted or password-protected")
        } catch (_: ArchiveSizeLimitException) {
            notScannedResult(label, if (!allowLargeFiles) "file exceeds the 150 MB size limit" else "file exceeds the maximum safe scan size")
        } catch (_: ZipBombException) {
            notScannedResult(label, "archive exceeds safe zip-bomb limits")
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
            dexReports = state.dexReports,
            isSideload = true,
            initialReasons = state.reasons,
            deceptiveDoubleExtension = deceptiveDoubleExtension,
            unverifiedStoreFallback = { pkgName, sha, cov ->
                ScanEngine.unverifiedStoreFallbackForManifest(pkgName, sha, cov, manifest)
            }
        ).result
    }
}
