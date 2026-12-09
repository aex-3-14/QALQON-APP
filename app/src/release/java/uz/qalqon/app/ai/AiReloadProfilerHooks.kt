package uz.qalqon.app.ai

/** Release no-op profiler hooks: excludes all profiler and benchmark code from release builds. */
internal object AiReloadProfilerHooks {

    internal class ModelReadTrace private constructor() {
        fun nowNs(): Long = 0L
        fun addShaNs(@Suppress("UNUSED_PARAMETER") startNs: Long) {}
        fun addReadNs(@Suppress("UNUSED_PARAMETER") startNs: Long) {}
    }

    internal class ReloadTrace private constructor() {
        fun markPsl() {}
        fun markBrands() {}
        fun markBenignMarkov() {}
        fun markPhishMarkov() {}
        fun markMainstreamBenignMarkov() {}
        fun markMainstreamPhishMarkov() {}
        fun markSuffixPriors() {}
        fun markTokenPriors() {}
        fun markExtractorInit() {}
        fun markModelBytesRead() {}
        fun markOrtSessionCreated() {}
        fun markWarmupDone() {}
        fun newModelReadTrace(): ModelReadTrace? = null
        fun finish(@Suppress("UNUSED_PARAMETER") modelTrace: ModelReadTrace?) {}
    }

    internal class OffloadTrace private constructor() {
        fun finish() {}
    }

    fun beginReload(@Suppress("UNUSED_PARAMETER") classifier: PhishingDomainClassifier): ReloadTrace? = null

    fun beginOffload(@Suppress("UNUSED_PARAMETER") classifier: PhishingDomainClassifier): OffloadTrace? = null
}
