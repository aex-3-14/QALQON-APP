package uz.qalqon.app.ai

import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.InputStream
import java.nio.ByteBuffer
import java.util.Locale

/**
 * Dedicated reload/offload profiler and benchmark runner for FUSION-3.
 * Pure JVM so it works identically in local unit tests and on Android
 * (where [SystemClock.elapsedRealtimeNanos] is injected via [clockNs]).
 *
 * When no [Sink] is attached, production hooks perform a single volatile null
 * check with zero allocations and zero clock calls.
 */
internal object AiReloadProfiler {

    data class MemorySnapshot(
        val heapUsedBytes: Long,
        val rssKb: Long
    )

    data class ReloadTimingSample(
        val pslNs: Long,
        val brandsNs: Long,
        val benignMarkovNs: Long,
        val phishMarkovNs: Long,
        val mainstreamBenignMarkovNs: Long,
        val mainstreamPhishMarkovNs: Long,
        val suffixPriorsNs: Long,
        val tokenPriorsNs: Long,
        val extractorInitNs: Long,
        val modelReadNs: Long,
        val sha256CheckNs: Long,
        val ortSessionCreateNs: Long,
        val warmupNs: Long,
        val totalReloadNs: Long,
        val heapBeforeBytes: Long,
        val heapAfterBytes: Long,
        val rssBeforeKb: Long,
        val rssAfterKb: Long
    ) {
        val markovTotalNs: Long
            get() = benignMarkovNs + phishMarkovNs + mainstreamBenignMarkovNs + mainstreamPhishMarkovNs

        val remainingFeatureAssetsNs: Long
            get() = pslNs + brandsNs + suffixPriorsNs + tokenPriorsNs + extractorInitNs

        val heapDeltaBytes: Long?
            get() = if (heapBeforeBytes >= 0L && heapAfterBytes >= 0L) heapAfterBytes - heapBeforeBytes else null

        val rssDeltaKb: Long?
            get() = if (rssBeforeKb >= 0L && rssAfterKb >= 0L) rssAfterKb - rssBeforeKb else null
    }

    data class OffloadTimingSample(
        val offloadNs: Long,
        val heapBeforeBytes: Long,
        val heapAfterBytes: Long,
        val rssBeforeKb: Long,
        val rssAfterKb: Long
    ) {
        val heapDeltaBytes: Long?
            get() = if (heapBeforeBytes >= 0L && heapAfterBytes >= 0L) heapAfterBytes - heapBeforeBytes else null

        val rssDeltaKb: Long?
            get() = if (rssBeforeKb >= 0L && rssAfterKb >= 0L) rssAfterKb - rssBeforeKb else null
    }

    data class CycleSample(
        val cycleIndex: Int,
        val reload: ReloadTimingSample,
        val offload: OffloadTimingSample,
        val timeToFirstVerdictNs: Long,
        val warmScoreNs: Long
    )

    data class PhaseStats(
        val label: String,
        val minMs: Double,
        val p50Ms: Double,
        val p95Ms: Double,
        val maxMs: Double,
        val sharePct: Double?
    )

    data class BenchmarkSummary(
        val cycles: Int,
        val reloadPhases: List<PhaseStats>,
        val totalReload: PhaseStats,
        val timeToFirstVerdict: PhaseStats,
        val warmScore: PhaseStats,
        val offload: PhaseStats,
        val medianReloadHeapDeltaMb: Double?,
        val medianOffloadHeapDeltaMb: Double?,
        val medianReloadRssDeltaMb: Double?,
        val medianOffloadRssDeltaMb: Double?,
        val sha256MeasuredCycles: Int = 0,
        val baselineHeapMb: Double? = null,
        val finalHeapMb: Double? = null,
        val netHeapDeltaMb: Double? = null,
        val baselineRssMb: Double? = null,
        val finalRssMb: Double? = null,
        val netRssDeltaMb: Double? = null
    )

    class Sink(
        val targetClassifier: PhishingDomainClassifier? = null,
        private val clockNs: () -> Long = System::nanoTime,
        private val captureMemory: Boolean = true
    ) {
        private val lock = Any()
        private var lastReload: ReloadTimingSample? = null
        private var lastOffload: OffloadTimingSample? = null

        fun nowNs(): Long = clockNs()

        fun sampleMemory(): MemorySnapshot? = if (captureMemory) AiReloadProfiler.sampleMemory() else null

        fun onReloadComplete(sample: ReloadTimingSample) {
            synchronized(lock) {
                lastReload = sample
            }
        }

        fun onOffloadComplete(sample: OffloadTimingSample) {
            synchronized(lock) {
                lastOffload = sample
            }
        }

        fun takeLastReload(): ReloadTimingSample? = synchronized(lock) {
            lastReload.also { lastReload = null }
        }

        fun takeLastOffload(): OffloadTimingSample? = synchronized(lock) {
            lastOffload.also { lastOffload = null }
        }
    }

    private val attachLock = Any()
    @Volatile private var activeSink: Sink? = null

    fun currentSinkFor(classifier: PhishingDomainClassifier): Sink? {
        val sink = activeSink ?: return null
        val target = sink.targetClassifier
        return if (target == null || target === classifier) sink else null
    }

    fun attach(sink: Sink) {
        synchronized(attachLock) {
            activeSink = sink
        }
    }

    fun detach(sink: Sink) {
        synchronized(attachLock) {
            if (activeSink === sink) {
                activeSink = null
            }
        }
    }

    fun hasActiveSink(): Boolean = activeSink != null

    fun sampleMemory(): MemorySnapshot {
        val rt = Runtime.getRuntime()
        val heapUsed = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)
        val rssKb = readProcSelfRssKb()
        return MemorySnapshot(heapUsedBytes = heapUsed, rssKb = rssKb)
    }

    private fun settleGcAndSampleMemory(): MemorySnapshot {
        runCatching { Runtime.getRuntime().gc() }
        runCatching { Thread.sleep(50L) }
        runCatching { Runtime.getRuntime().gc() }
        return sampleMemory()
    }

    private fun readProcSelfRssKb(): Long {
        val statusFile = File("/proc/self/status")
        if (!statusFile.isFile) return -1L
        return runCatching {
            BufferedReader(FileReader(statusFile), 2048).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.startsWith("VmRSS:")) {
                        val digits = line.substringAfter("VmRSS:").trim().takeWhile { it in '0'..'9' }
                        return@use digits.toLongOrNull() ?: -1L
                    }
                }
                -1L
            }
        }.getOrDefault(-1L)
    }

    fun computeStats(
        label: String,
        samplesNs: List<Long>,
        shareDenominatorSumNs: Long? = null
    ): PhaseStats {
        require(samplesNs.isNotEmpty()) { "Cannot compute stats for empty samples ($label)" }
        val sorted = samplesNs.sorted()
        val minMs = sorted.first().toDouble() / 1_000_000.0
        val maxMs = sorted.last().toDouble() / 1_000_000.0
        val p50Ms = percentileMs(sorted, 0.50)
        val p95Ms = percentileMs(sorted, 0.95)
        val sharePct = if (shareDenominatorSumNs != null && shareDenominatorSumNs > 0L) {
            (samplesNs.sum().toDouble() / shareDenominatorSumNs.toDouble()) * 100.0
        } else {
            null
        }
        return PhaseStats(
            label = label,
            minMs = minMs,
            p50Ms = p50Ms,
            p95Ms = p95Ms,
            maxMs = maxMs,
            sharePct = sharePct
        )
    }

    private fun percentileMs(sortedNs: List<Long>, p: Double): Double {
        if (sortedNs.size == 1) return sortedNs[0].toDouble() / 1_000_000.0
        val pos = p * (sortedNs.size - 1)
        val lo = pos.toInt()
        val hi = minOf(lo + 1, sortedNs.size - 1)
        val frac = pos - lo
        val interpolatedNs = sortedNs[lo] + frac * (sortedNs[hi] - sortedNs[lo])
        return interpolatedNs / 1_000_000.0
    }

    private fun medianDouble(values: List<Double>): Double? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) sorted[mid] else (sorted[mid - 1] + sorted[mid]) / 2.0
    }

    /**
     * Runs [cycles] isolated `offload -> cold-wake` cycles on a dedicated [PhishingDomainClassifier]
     * using a unique uncached hostname per cycle so production LRU cache and live VPN DNS state
     * remain untouched.
     */
    fun runBenchmark(
        cycles: Int = 30,
        clockNs: () -> Long = System::nanoTime,
        openAsset: (String) -> InputStream,
        openMappedAsset: ((String) -> ByteBuffer)? = null,
        onProgress: ((completedCycles: Int, totalCycles: Int) -> Unit)? = null
    ): BenchmarkSummary {
        require(cycles > 0) { "cycles must be > 0" }
        // Start from lazy shell so cycle 1 measures real SHA-256 verification and warmup.
        val benchClassifier = PhishingDomainClassifier.load(
            lazyLoad = true,
            openMappedAsset = openMappedAsset,
            openAsset = openAsset
        )
        val sink = Sink(targetClassifier = benchClassifier, clockNs = clockNs, captureMemory = true)
        val samples = ArrayList<CycleSample>(cycles)
        val runId = clockNs() and 0xFFFFFFL
        val baselineMem = settleGcAndSampleMemory()

        attach(sink)
        try {
            for (cycle in 1..cycles) {
                val coldHost = "qalqon-bench-c$runId-$cycle.com"
                val coldStart = clockNs()
                val coldResult = benchClassifier.assess(coldHost, SensitivityProfile.BALANCED)
                val coldEnd = clockNs()
                check(coldResult != null && benchClassifier.isWeightsLoaded) {
                    "Cold-wake assess failed on cycle $cycle"
                }
                val reloadSample = sink.takeLastReload()
                    ?: error("Missing reload timing sample on cycle $cycle")
                val timeToFirstVerdictNs = (coldEnd - coldStart).coerceAtLeast(0L)

                val warmHost = "qalqon-bench-w$runId-$cycle.com"
                val warmStart = clockNs()
                val warmResult = benchClassifier.assess(warmHost, SensitivityProfile.BALANCED)
                val warmEnd = clockNs()
                check(warmResult != null) { "Warm assess failed on cycle $cycle" }
                val warmScoreNs = (warmEnd - warmStart).coerceAtLeast(0L)

                benchClassifier.offload()
                val offloadSample = sink.takeLastOffload()
                    ?: error("Missing offload timing sample on cycle $cycle")

                samples.add(
                    CycleSample(
                        cycleIndex = cycle,
                        reload = reloadSample,
                        offload = offloadSample,
                        timeToFirstVerdictNs = timeToFirstVerdictNs,
                        warmScoreNs = warmScoreNs
                    )
                )
                onProgress?.invoke(cycle, cycles)
            }
        } finally {
            detach(sink)
            runCatching { benchClassifier.offload() }
            runCatching { benchClassifier.clearCache() }
        }
        val finalMem = settleGcAndSampleMemory()

        val totalReloadSum = samples.sumOf { it.reload.totalReloadNs }.coerceAtLeast(1L)
        val reloadPhases = listOf(
            computeStats("Markov: benign", samples.map { it.reload.benignMarkovNs }, totalReloadSum),
            computeStats("Markov: phish", samples.map { it.reload.phishMarkovNs }, totalReloadSum),
            computeStats("Markov: mainstream_benign", samples.map { it.reload.mainstreamBenignMarkovNs }, totalReloadSum),
            computeStats("Markov: mainstream_phish", samples.map { it.reload.mainstreamPhishMarkovNs }, totalReloadSum),
            computeStats("Markov 4 tables (total)", samples.map { it.reload.markovTotalNs }, totalReloadSum),
            computeStats("Feature: psl_rules", samples.map { it.reload.pslNs }, totalReloadSum),
            computeStats("Feature: brands", samples.map { it.reload.brandsNs }, totalReloadSum),
            computeStats("Feature: suffix_priors", samples.map { it.reload.suffixPriorsNs }, totalReloadSum),
            computeStats("Feature: token_priors", samples.map { it.reload.tokenPriorsNs }, totalReloadSum),
            computeStats("Feature: extractor_init", samples.map { it.reload.extractorInitNs }, totalReloadSum),
            computeStats("Remaining feature assets", samples.map { it.reload.remainingFeatureAssetsNs }, totalReloadSum),
            computeStats("Model read", samples.map { it.reload.modelReadNs }, totalReloadSum),
            computeStats("SHA-256 check", samples.map { it.reload.sha256CheckNs }, totalReloadSum),
            computeStats("ORT session create", samples.map { it.reload.ortSessionCreateNs }, totalReloadSum),
            computeStats("Warmup", samples.map { it.reload.warmupNs }, totalReloadSum)
        )

        val totalReload = computeStats("Total reload", samples.map { it.reload.totalReloadNs }, totalReloadSum)
        val timeToFirstVerdict = computeStats("Time to first verdict", samples.map { it.timeToFirstVerdictNs })
        val warmScore = computeStats("Warm score (uncached)", samples.map { it.warmScoreNs })
        val offload = computeStats("Offload", samples.map { it.offload.offloadNs })

        val mib = 1024.0 * 1024.0
        val medianReloadHeapMb = medianDouble(samples.mapNotNull { it.reload.heapDeltaBytes?.div(mib) })
        val medianOffloadHeapMb = medianDouble(samples.mapNotNull { it.offload.heapDeltaBytes?.div(mib) })
        val medianReloadRssMb = medianDouble(samples.mapNotNull { it.reload.rssDeltaKb?.div(1024.0) })
        val medianOffloadRssMb = medianDouble(samples.mapNotNull { it.offload.rssDeltaKb?.div(1024.0) })

        val sha256MeasuredCycles = samples.count { it.reload.sha256CheckNs > 0L }
        val baseHeapMb = if (baselineMem.heapUsedBytes >= 0L) baselineMem.heapUsedBytes / mib else null
        val endHeapMb = if (finalMem.heapUsedBytes >= 0L) finalMem.heapUsedBytes / mib else null
        val netHeapDeltaMb = if (baseHeapMb != null && endHeapMb != null) endHeapMb - baseHeapMb else null
        val baseRssMb = if (baselineMem.rssKb >= 0L) baselineMem.rssKb / 1024.0 else null
        val endRssMb = if (finalMem.rssKb >= 0L) finalMem.rssKb / 1024.0 else null
        val netRssDeltaMb = if (baseRssMb != null && endRssMb != null) endRssMb - baseRssMb else null

        return BenchmarkSummary(
            cycles = cycles,
            reloadPhases = reloadPhases,
            totalReload = totalReload,
            timeToFirstVerdict = timeToFirstVerdict,
            warmScore = warmScore,
            offload = offload,
            medianReloadHeapDeltaMb = medianReloadHeapMb,
            medianOffloadHeapDeltaMb = medianOffloadHeapMb,
            medianReloadRssDeltaMb = medianReloadRssMb,
            medianOffloadRssDeltaMb = medianOffloadRssMb,
            sha256MeasuredCycles = sha256MeasuredCycles,
            baselineHeapMb = baseHeapMb,
            finalHeapMb = endHeapMb,
            netHeapDeltaMb = netHeapDeltaMb,
            baselineRssMb = baseRssMb,
            finalRssMb = endRssMb,
            netRssDeltaMb = netRssDeltaMb
        )
    }

    fun formatBenchmarkReport(summary: BenchmarkSummary): String {
        val sb = StringBuilder(2048)
        sb.appendLine("=== AI Reload / Offload Benchmark (${summary.cycles} cycles) ===")
        sb.appendLine(
            String.format(
                Locale.US,
                "%-26s %8s %8s %8s %8s %7s",
                "Phase", "min(ms)", "p50(ms)", "p95(ms)", "max(ms)", "share%"
            )
        )
        sb.appendLine("-".repeat(70))
        for (phase in summary.reloadPhases) {
            sb.appendLine(formatStatLine(phase))
        }
        sb.appendLine("-".repeat(70))
        sb.appendLine(formatStatLine(summary.totalReload))
        sb.appendLine(formatStatLine(summary.timeToFirstVerdict))
        sb.appendLine(formatStatLine(summary.warmScore))
        sb.appendLine(formatStatLine(summary.offload))
        sb.appendLine()
        sb.appendLine("Memory Delta (median across ${summary.cycles} cycles):")
        sb.appendLine(
            String.format(
                Locale.US,
                "  Reload  heap=%s  RSS=%s",
                formatMbDelta(summary.medianReloadHeapDeltaMb),
                formatMbDelta(summary.medianReloadRssDeltaMb)
            )
        )
        sb.appendLine(
            String.format(
                Locale.US,
                "  Offload heap=%s  RSS=%s",
                formatMbDelta(summary.medianOffloadHeapDeltaMb),
                formatMbDelta(summary.medianOffloadRssDeltaMb)
            )
        )
        sb.appendLine("SHA-256 measured cycles: ${summary.sha256MeasuredCycles}/${summary.cycles}" +
            if (summary.sha256MeasuredCycles in 1 until summary.cycles) {
                " (mapped APK buffer cached after initial verification)"
            } else "")
        sb.appendLine()
        sb.appendLine("Post-GC Retention (${summary.cycles} cycles, offloaded + cache cleared):")
        sb.appendLine(
            String.format(
                Locale.US,
                "  Heap: %s -> %s (%s)",
                formatMbValue(summary.baselineHeapMb),
                formatMbValue(summary.finalHeapMb),
                formatMbDelta(summary.netHeapDeltaMb)
            )
        )
        sb.appendLine(
            String.format(
                Locale.US,
                "  RSS:  %s -> %s (%s)",
                formatMbValue(summary.baselineRssMb),
                formatMbValue(summary.finalRssMb),
                formatMbDelta(summary.netRssDeltaMb)
            )
        )
        return sb.toString().trimEnd()
    }

    private fun formatStatLine(s: PhaseStats): String {
        val share = s.sharePct?.let { String.format(Locale.US, "%6.1f%%", it) } ?: "      -"
        return String.format(
            Locale.US,
            "%-26s %8.2f %8.2f %8.2f %8.2f %s",
            s.label, s.minMs, s.p50Ms, s.p95Ms, s.maxMs, share
        )
    }

    private fun formatMbValue(mb: Double?): String =
        if (mb == null) "n/a" else String.format(Locale.US, "%.2f MiB", mb)

    private fun formatMbDelta(mb: Double?): String =
        if (mb == null) "n/a" else String.format(Locale.US, "%+.2f MiB", mb)
}
