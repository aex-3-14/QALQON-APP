package uz.qalqon.app.ai

/** Debug-build profiler hooks connecting [PhishingDomainClassifier] to [AiReloadProfiler]. */
internal object AiReloadProfilerHooks {

    internal class ModelReadTrace(private val sink: AiReloadProfiler.Sink) {
        var readNs: Long = 0L
            private set
        var shaNs: Long = 0L
            private set

        fun nowNs(): Long = sink.nowNs()

        fun addShaNs(startNs: Long) {
            shaNs += (sink.nowNs() - startNs).coerceAtLeast(0L)
        }

        fun addReadNs(startNs: Long) {
            readNs += (sink.nowNs() - startNs).coerceAtLeast(0L)
        }
    }

    internal class ReloadTrace(private val sink: AiReloadProfiler.Sink) {
        private val memBefore = sink.sampleMemory()
        private val t0 = sink.nowNs()
        private var t1 = t0
        private var t2 = t0
        private var t3 = t0
        private var t4 = t0
        private var t5 = t0
        private var t6 = t0
        private var t7 = t0
        private var t8 = t0
        private var t9 = t0
        private var t10 = t0
        private var t11 = t0
        private var t12 = t0

        fun markPsl() { t1 = sink.nowNs() }
        fun markBrands() { t2 = sink.nowNs() }
        fun markBenignMarkov() { t3 = sink.nowNs() }
        fun markPhishMarkov() { t4 = sink.nowNs() }
        fun markMainstreamBenignMarkov() { t5 = sink.nowNs() }
        fun markMainstreamPhishMarkov() { t6 = sink.nowNs() }
        fun markSuffixPriors() { t7 = sink.nowNs() }
        fun markTokenPriors() { t8 = sink.nowNs() }
        fun markExtractorInit() { t9 = sink.nowNs() }
        fun markModelBytesRead() { t10 = sink.nowNs() }
        fun markOrtSessionCreated() { t11 = sink.nowNs() }
        fun markWarmupDone() { t12 = sink.nowNs() }

        fun newModelReadTrace(): ModelReadTrace = ModelReadTrace(sink)

        fun finish(modelTrace: ModelReadTrace?) {
            val profReloadEnd = sink.nowNs()
            val memAfter = sink.sampleMemory()
            val modelRead = modelTrace?.readNs ?: 0L
            val shaCheck = modelTrace?.shaNs ?: 0L
            val openAndReadOverhead = ((t10 - t9) - modelRead - shaCheck).coerceAtLeast(0L)
            sink.onReloadComplete(
                AiReloadProfiler.ReloadTimingSample(
                    pslNs = (t1 - t0).coerceAtLeast(0L),
                    brandsNs = (t2 - t1).coerceAtLeast(0L),
                    benignMarkovNs = (t3 - t2).coerceAtLeast(0L),
                    phishMarkovNs = (t4 - t3).coerceAtLeast(0L),
                    mainstreamBenignMarkovNs = (t5 - t4).coerceAtLeast(0L),
                    mainstreamPhishMarkovNs = (t6 - t5).coerceAtLeast(0L),
                    suffixPriorsNs = (t7 - t6).coerceAtLeast(0L),
                    tokenPriorsNs = (t8 - t7).coerceAtLeast(0L),
                    extractorInitNs = (t9 - t8).coerceAtLeast(0L),
                    modelReadNs = modelRead + openAndReadOverhead,
                    sha256CheckNs = shaCheck,
                    ortSessionCreateNs = (t11 - t10).coerceAtLeast(0L),
                    warmupNs = (t12 - t11).coerceAtLeast(0L),
                    totalReloadNs = (profReloadEnd - t0).coerceAtLeast(0L),
                    heapBeforeBytes = memBefore?.heapUsedBytes ?: -1L,
                    heapAfterBytes = memAfter?.heapUsedBytes ?: -1L,
                    rssBeforeKb = memBefore?.rssKb ?: -1L,
                    rssAfterKb = memAfter?.rssKb ?: -1L
                )
            )
        }
    }

    internal class OffloadTrace(private val sink: AiReloadProfiler.Sink) {
        private val memBefore = sink.sampleMemory()
        private val profOffloadStart = sink.nowNs()

        fun finish() {
            val profOffloadEnd = sink.nowNs()
            val memAfter = sink.sampleMemory()
            sink.onOffloadComplete(
                AiReloadProfiler.OffloadTimingSample(
                    offloadNs = (profOffloadEnd - profOffloadStart).coerceAtLeast(0L),
                    heapBeforeBytes = memBefore?.heapUsedBytes ?: -1L,
                    heapAfterBytes = memAfter?.heapUsedBytes ?: -1L,
                    rssBeforeKb = memBefore?.rssKb ?: -1L,
                    rssAfterKb = memAfter?.rssKb ?: -1L
                )
            )
        }
    }

    fun beginReload(classifier: PhishingDomainClassifier): ReloadTrace? =
        AiReloadProfiler.currentSinkFor(classifier)?.let { ReloadTrace(it) }

    fun beginOffload(classifier: PhishingDomainClassifier): OffloadTrace? =
        AiReloadProfiler.currentSinkFor(classifier)?.let { OffloadTrace(it) }
}
