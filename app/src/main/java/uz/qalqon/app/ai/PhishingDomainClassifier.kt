package uz.qalqon.app.ai

import ai.onnxruntime.OnnxJavaType
import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtException
import ai.onnxruntime.OrtSession
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.FloatBuffer
import java.nio.LongBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.LinkedHashMap
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import kotlin.math.ln

/**
 * Complete offline **FUSION-5.3** (`fusion5_3_compact_int8`) phishing domain classifier
 * backed by ONNX Runtime (`fusion5_3_compact_int8.ort`) with swift on-demand load / RAM offload lifecycle:
 *
 * - Lightweight resident shell (~250 KB, always available even when offloaded):
 *   metadata, thresholds, O(1) exact-host local blocklist, PSL + FUSION-5.3 policy tables
 *   (`infra_taxonomy_v5_3.json`, `onelink_allowlist_v5_3.json`, `uzbekistan_brands_v5_3.yaml`),
 *   and 4,096-entry LRU prediction cache.
 * - Heavy ML weights (0 MB when offloaded):
 *   4 Markov models (benign, phish, mainstream benign, mainstream phish),
 *   suffix & token priors, feature-extraction brand/lure analyzer, infrastructure extractor,
 *   and the compiled FUSION-5.3 `.ort` session.
 *
 * Pure JVM and thread-safe.
 */
class PhishingDomainClassifier private constructor(
    val bundleVersion: String,
    val ortVersion: String,
    private val modelFile: String,
    private val expectedModelSha256: String,
    private val expectedModelSizeBytes: Long?,
    val thresholds: ThresholdConfig,
    private val localBlocklist: Set<String>,
    private val psl: PslParser,
    internal val policy: Fusion53Policy,
    private val openMappedAsset: ((String) -> ByteBuffer)?,
    private val clockMs: () -> Long = ::defaultNowMs,
    private val openAsset: (String) -> InputStream
) {
    private class LoadedWeights(
        val extractor: DomainFeatureExtractor,
        val session: OrtSession,
        val mappedModelBuffer: ByteBuffer? = null,
        val workspacePool: ArrayDeque<DomainFeatureExtractor.FeatureWorkspace> = ArrayDeque(2)
    )

    private class LoadedModelSession(
        val session: OrtSession,
        val mappedModelBuffer: ByteBuffer?
    )

    private val loadLock = Any()
    private val sessionLock = ReentrantReadWriteLock()

    @Volatile private var weights: LoadedWeights? = null
    @Volatile var isModelVerified: Boolean = false
        private set
    @Volatile private var mappedModelVerified: Boolean = false
    @Volatile var lastLoadMs: Long = 0L
        private set
    @Volatile var loadCount: Int = 0
        private set
    @Volatile var offloadCount: Int = 0
        private set
    @Volatile var lastAccessMs: Long = clockMs()
        private set

    val isWeightsLoaded: Boolean get() = weights != null
    val featureCount: Int = FEATURE_COUNT
    val localBlocklistSize: Int get() = localBlocklist.size
    val cacheSize: Int get() = synchronized(cacheLock) { cache.size }

    internal data class LoadResult(
        val loadedNow: Boolean,
        val elapsedMs: Long,
        val loadNumber: Int
    )

    private data class CachedScore(
        val asciiHost: String,
        val probability: Double,
        val rawLogit: Double,
        val isOfficialBrand: Boolean,
        val matchedBrand: String?,
        val signals: List<String>,
        val hasStrongRandomToken: Boolean,
        val explicitBrandOrGovFlag: Boolean
    )

    // Unicode input can produce different structural features from the same DNS A-label.
    private data class ScoreKey(val asciiHost: String, val unicodeInput: String?)

    private fun scoreKey(norm: BrandAndLureAnalyzer.NormalizedDomain): ScoreKey =
        ScoreKey(norm.asciiFqdn, norm.unicodeFqdn.takeIf { norm.hasNonAscii })

    private val cacheLock = Any()
    private val cache = object : LinkedHashMap<ScoreKey, CachedScore>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<ScoreKey, CachedScore>?): Boolean =
            size > MAX_CACHE_ENTRIES
    }

    /** Loads heavy ML weights and the FUSION-3 ORT session on demand. Returns elapsed ms (0 if already loaded). */
    fun loadWeights(): Long = loadWeightsDetailed().let { if (it.loadedNow) it.elapsedMs else 0L }

    internal fun loadWeightsDetailed(): LoadResult {
        if (weights != null) {
            lastAccessMs = clockMs()
            return LoadResult(loadedNow = false, elapsedMs = 0L, loadNumber = loadCount)
        }
        synchronized(loadLock) {
            if (weights != null) {
                lastAccessMs = clockMs()
                return LoadResult(loadedNow = false, elapsedMs = 0L, loadNumber = loadCount)
            }
            val startNs = System.nanoTime()
            val reloadTrace = AiReloadProfilerHooks.beginReload(this)
            val needsWarmup = !isModelVerified

            if (reloadTrace != null) {
                val psl = this.psl
                reloadTrace.markPsl()
                val brands = BrandAndLureAnalyzer.load(openAsset("brands.json"))
                reloadTrace.markBrands()
                val markovIndex = MarkovBinaryIndex.open(openMarkovBuffer())
                val benignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_BENIGN)
                reloadTrace.markBenignMarkov()
                val phishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_PHISH)
                reloadTrace.markPhishMarkov()
                val mainstreamBenignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_BENIGN)
                reloadTrace.markMainstreamBenignMarkov()
                val mainstreamPhishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_PHISH)
                reloadTrace.markMainstreamPhishMarkov()
                val suffixPriors = DomainFeatureExtractor.SuffixPriorTable.load(openAsset("suffix_priors.json.gz"))
                reloadTrace.markSuffixPriors()
                val tokenPriors = DomainFeatureExtractor.TokenPriorTable.load(openAsset("token_priors.json.gz"))
                reloadTrace.markTokenPriors()
                val infraExtractor = InfraFeatureExtractor.load(openAsset(InfraFeatureExtractor.ASSET_FILE_NAME))

                val extractor = DomainFeatureExtractor(
                    psl = psl,
                    benignMarkov = benignMarkov,
                    phishMarkov = phishMarkov,
                    mainstreamBenignMarkov = mainstreamBenignMarkov,
                    mainstreamPhishMarkov = mainstreamPhishMarkov,
                    suffixPriors = suffixPriors,
                    tokenPriors = tokenPriors,
                    brandAndLure = brands,
                    infraExtractor = infraExtractor
                )
                reloadTrace.markExtractorInit()

                val modelTrace = reloadTrace.newModelReadTrace()
                val loadedModel = loadModelAndCreateSession(modelTrace, reloadTrace)
                var handedOff = false
                try {
                    if (needsWarmup) {
                        val warmupNorm = BrandAndLureAnalyzer.normalizeDomain(WARMUP_PROBE_DOMAIN)
                        check(warmupNorm.isValid) { "Invalid warmup probe domain: $WARMUP_PROBE_DOMAIN" }
                        val (warmupProb, _) = runOrtInference(extractor, loadedModel.session, warmupNorm)
                        check(warmupProb.isFinite() && warmupProb in 0.0..1.0) {
                            "Invalid warmup prediction: $warmupProb"
                        }
                    }
                    if (Thread.currentThread().isInterrupted) {
                        throw InterruptedException("Model load interrupted before commit")
                    }
                    reloadTrace.markWarmupDone()
                    sessionLock.write {
                        isModelVerified = true
                        weights = LoadedWeights(extractor, loadedModel.session, loadedModel.mappedModelBuffer)
                        handedOff = true
                    }
                } finally {
                    if (!handedOff) {
                        closeLoadedModel(loadedModel)
                    }
                }
                val elapsedMs = ((System.nanoTime() - startNs).coerceAtLeast(0L)) / 1_000_000L
                lastLoadMs = elapsedMs
                val currentLoad = ++loadCount
                lastAccessMs = clockMs()
                reloadTrace.finish(modelTrace)
                return LoadResult(loadedNow = true, elapsedMs = elapsedMs, loadNumber = currentLoad)
            }

            // Production 3-lane parallel initialization:
            // Lane 1: ORT model verification + OrtSession creation
            // Lane 2: Large token_priors.json.gz parsing (~25k entries)
            // Lane 3 (caller): PSL, brands, mapped Markov tables, suffix priors, infra taxonomy
            loadParallelWithCleanup(
                executor = loadExecutor,
                loadModel = { loadModelAndCreateSession(modelTrace = null, reloadTrace = null) },
                loadTokens = { DomainFeatureExtractor.TokenPriorTable.load(openAsset("token_priors.json.gz")) },
                closeModel = Companion::closeLoadedModel,
                runCaller = { awaitModel, awaitTokens ->
                    val psl = this.psl
                    val brands = BrandAndLureAnalyzer.load(openAsset("brands.json"))
                    val markovIndex = MarkovBinaryIndex.open(openMarkovBuffer())
                    val benignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_BENIGN)
                    val phishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_PHISH)
                    val mainstreamBenignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_BENIGN)
                    val mainstreamPhishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_PHISH)
                    val suffixPriors = DomainFeatureExtractor.SuffixPriorTable.load(openAsset("suffix_priors.json.gz"))
                    val infraExtractor = InfraFeatureExtractor.load(openAsset(InfraFeatureExtractor.ASSET_FILE_NAME))

                    val tokenPriors = awaitTokens()
                    val extractor = DomainFeatureExtractor(
                        psl = psl,
                        benignMarkov = benignMarkov,
                        phishMarkov = phishMarkov,
                        mainstreamBenignMarkov = mainstreamBenignMarkov,
                        mainstreamPhishMarkov = mainstreamPhishMarkov,
                        suffixPriors = suffixPriors,
                        tokenPriors = tokenPriors,
                        brandAndLure = brands,
                        infraExtractor = infraExtractor
                    )
                    val loadedModel = awaitModel()
                    if (needsWarmup) {
                        val warmupNorm = BrandAndLureAnalyzer.normalizeDomain(WARMUP_PROBE_DOMAIN)
                        check(warmupNorm.isValid) { "Invalid warmup probe domain: $WARMUP_PROBE_DOMAIN" }
                        val (warmupProb, _) = runOrtInference(extractor, loadedModel.session, warmupNorm)
                        check(warmupProb.isFinite() && warmupProb in 0.0..1.0) {
                            "Invalid warmup prediction: $warmupProb"
                        }
                    }
                    if (Thread.currentThread().isInterrupted) {
                        throw InterruptedException("Model load interrupted before commit")
                    }
                    sessionLock.write {
                        isModelVerified = true
                        weights = LoadedWeights(extractor, loadedModel.session, loadedModel.mappedModelBuffer)
                    }
                }
            )
            val elapsedMs = ((System.nanoTime() - startNs).coerceAtLeast(0L)) / 1_000_000L
            lastLoadMs = elapsedMs
            val currentLoad = ++loadCount
            lastAccessMs = clockMs()
            return LoadResult(loadedNow = true, elapsedMs = elapsedMs, loadNumber = currentLoad)
        }
    }

    private fun openMappedOrStreamModel(): Pair<ByteBuffer?, InputStream?> {
        if (openMappedAsset != null) {
            val mapped = try {
                openMappedAsset.invoke(modelFile)
            } catch (_: IOException) {
                null
            } catch (_: UnsupportedOperationException) {
                null
            }
            if (mapped != null) return mapped to null
            return null to openAsset(modelFile)
        }
        val raw = openAsset(modelFile)
        if (raw is FileInputStream) {
            val mapped = raw.use { fis ->
                val ch = fis.channel
                val size = ch.size()
                check(size in 1L..MAX_MODEL_BYTES.toLong()) {
                    if (size <= 0L) "Model asset is empty"
                    else "Model asset exceeds size limit ($MAX_MODEL_BYTES bytes)"
                }
                ch.map(FileChannel.MapMode.READ_ONLY, 0L, size)
            }
            return mapped to null
        }
        return null to raw
    }

    private fun verifyMappedModelBuffer(
        buf: ByteBuffer,
        verifySha256: Boolean,
        modelTrace: AiReloadProfilerHooks.ModelReadTrace?
    ) {
        val dup = buf.duplicate()
        val size = dup.remaining()
        if (size <= 0) throw IllegalStateException("Model asset is empty")
        if (size > MAX_MODEL_BYTES) {
            throw IllegalStateException("Model asset exceeds size limit ($MAX_MODEL_BYTES bytes)")
        }
        if (expectedModelSizeBytes != null && size.toLong() != expectedModelSizeBytes) {
            throw IllegalStateException("Model asset size mismatch: expected $expectedModelSizeBytes, got $size")
        }
        if (verifySha256) {
            val normalizedSha = expectedModelSha256.trim().lowercase(Locale.ROOT)
            check(SHA256_HEX_RE.matches(normalizedSha)) {
                "Invalid expected model SHA-256"
            }
            val d0 = modelTrace?.nowNs() ?: 0L
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(dup)
            val expectedDigest = ByteArray(32) { i ->
                normalizedSha.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            if (!MessageDigest.isEqual(digest.digest(), expectedDigest)) {
                throw SecurityException("Model asset SHA-256 mismatch")
            }
            mappedModelVerified = true
            if (modelTrace != null) modelTrace.addShaNs(d0)
        }
    }

    private fun createOrtSessionFromMapped(env: OrtEnvironment, mappedBuf: ByteBuffer): OrtSession {
        if (mappedBuf.isDirect) {
            try {
                return OrtSession.SessionOptions().use { opts ->
                    opts.setIntraOpNumThreads(2)
                    opts.setInterOpNumThreads(1)
                    opts.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT)
                    opts.addConfigEntry("session.use_ort_model_bytes_directly", "1")
                    opts.addConfigEntry("session.use_ort_model_bytes_for_initializers", "1")
                    env.createSession(mappedBuf.duplicate(), opts)
                }
            } catch (_: OrtException) {
                // Fall back to standard direct ByteBuffer session creation without zero-copy config entries.
            }
            return OrtSession.SessionOptions().use { opts ->
                opts.setIntraOpNumThreads(2)
                opts.setInterOpNumThreads(1)
                opts.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT)
                env.createSession(mappedBuf.duplicate(), opts)
            }
        }
        val dup = mappedBuf.duplicate()
        val bytes = ByteArray(dup.remaining())
        dup.get(bytes)
        return createOrtSessionFromBytes(env, bytes)
    }

    private fun createOrtSessionFromBytes(env: OrtEnvironment, modelBytes: ByteArray): OrtSession =
        OrtSession.SessionOptions().use { opts ->
            opts.setIntraOpNumThreads(2)
            opts.setInterOpNumThreads(1)
            opts.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.NO_OPT)
            env.createSession(modelBytes, opts)
        }

    private fun loadModelAndCreateSession(
        modelTrace: AiReloadProfilerHooks.ModelReadTrace?,
        reloadTrace: AiReloadProfilerHooks.ReloadTrace?
    ): LoadedModelSession {
        val r0 = modelTrace?.nowNs() ?: 0L
        val (mappedBuf, stream) = openMappedOrStreamModel()
        if (mappedBuf != null) {
            if (modelTrace != null) modelTrace.addReadNs(r0)
            verifyMappedModelBuffer(
                buf = mappedBuf,
                verifySha256 = !mappedModelVerified || openMappedAsset == null,
                modelTrace = modelTrace
            )
            reloadTrace?.markModelBytesRead()
            val session = try {
                createOrtSessionFromMapped(OrtEnvironment.getEnvironment(), mappedBuf)
            } catch (t: Throwable) {
                mappedBuf.limit()
                throw t
            }
            try {
                reloadTrace?.markOrtSessionCreated()
            } catch (t: Throwable) {
                runCatching { session.close() }
                mappedBuf.limit()
                throw t
            }
            return LoadedModelSession(session, mappedBuf)
        }
        val modelBytes = stream!!.use {
            readVerifiedModelBytes(
                it,
                expectedModelSha256,
                expectedModelSizeBytes,
                MAX_MODEL_BYTES,
                modelTrace
            )
        }
        reloadTrace?.markModelBytesRead()
        val session = createOrtSessionFromBytes(OrtEnvironment.getEnvironment(), modelBytes)
        try {
            reloadTrace?.markOrtSessionCreated()
        } catch (t: Throwable) {
            runCatching { session.close() }
            throw t
        }
        return LoadedModelSession(session, null)
    }

    /**
     * Releases the FUSION-3 ORT session and feature tables from RAM while retaining
     * metadata, thresholds, local blocklist, and the LRU prediction cache.
     * Uses [sessionLock] write lock so concurrent inference calls finish cleanly before closing.
     */
    fun offload(): Long {
        if (weights == null) return 0L
        synchronized(loadLock) {
            if (weights == null) return 0L
            val startNs = System.nanoTime()
            val offloadTrace = AiReloadProfilerHooks.beginOffload(this)
            val prev: LoadedWeights?
            sessionLock.write {
                prev = weights
                weights = null
            }
            if (prev != null) {
                runCatching { prev.session.close() }
                // Keep mappedModelBuffer strongly reachable until after OrtSession.close() finishes.
                prev.mappedModelBuffer?.limit()
            }
            val elapsedMs = ((System.nanoTime() - startNs).coerceAtLeast(0L)) / 1_000_000L
            offloadCount++
            offloadTrace?.finish()
            return elapsedMs
        }
    }

    /** Refreshes the idle access timestamp when heavy weights are resident in RAM. */
    internal fun touchAccess() {
        if (weights != null) {
            lastAccessMs = clockMs()
        }
    }

    /** Returns remaining milliseconds before [idleTimeoutMs] expires, or 0 if already expired/offloaded. */
    internal fun remainingIdleMs(idleTimeoutMs: Long, currentMs: Long = clockMs()): Long {
        if (idleTimeoutMs <= 0L || weights == null) return 0L
        return (idleTimeoutMs - (currentMs - lastAccessMs).coerceAtLeast(0L)).coerceAtLeast(0L)
    }

    /** Offloads heavy ML weights if [idleTimeoutMs] has elapsed since the last ML access. */
    fun maybeOffloadIfIdle(idleTimeoutMs: Long, currentMs: Long = clockMs()): Boolean =
        maybeOffloadIfIdleMs(idleTimeoutMs, currentMs) != null

    /** Offloads heavy ML weights if idle and returns offload duration in ms, or null if skipped. */
    internal fun maybeOffloadIfIdleMs(idleTimeoutMs: Long, currentMs: Long = clockMs()): Long? {
        if (idleTimeoutMs <= 0L || weights == null) return null
        if ((currentMs - lastAccessMs) < idleTimeoutMs) return null
        synchronized(loadLock) {
            if (weights == null || (currentMs - lastAccessMs) < idleTimeoutMs) return null
            return offload()
        }
    }

    fun clearCache() {
        synchronized(cacheLock) { cache.clear() }
    }

    fun isLocalBlocklisted(domain: String): Boolean {
        val trimmed = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (trimmed.isEmpty() || '.' !in trimmed) return false
        val norm = BrandAndLureAnalyzer.normalizeDomain(trimmed)
        var candidate = if (norm.isValid) norm.asciiFqdn else trimmed
        if (candidate in localBlocklist) return true
        while (candidate.contains('.')) {
            candidate = candidate.substringAfter('.')
            if (candidate in localBlocklist) return true
        }
        return false
    }

    private fun shouldBlockDnsScore(
        cached: CachedScore,
        profile: SensitivityProfile,
        minThreshold: Double = 0.0
    ): Boolean {
        if (cached.isOfficialBrand) return false
        val decision = policy.evaluate(
            domain = cached.asciiHost,
            score = cached.probability,
            mode = profile.jsonKey,
            explicitBrandOrGovFlag = cached.explicitBrandOrGovFlag
        )
        if (decision.action != Fusion53Policy.Action.BLOCK) return false
        if (decision.reason in Fusion53Policy.POLICY_RULE_BLOCK_REASONS) return true
        return shouldBlockDnsGate(
            probability = cached.probability,
            effectiveThreshold = maxOf(decision.blockThreshold, minThreshold),
            isOfficialBrand = cached.isOfficialBrand,
            signals = cached.signals,
            hasStrongRandomToken = cached.hasStrongRandomToken
        )
    }

    private fun shouldBlockCnameScore(cached: CachedScore): Boolean {
        if (cached.isOfficialBrand) return false
        if (policy.resolveTier(cached.asciiHost).first == "verified_onelink") return false
        if (cached.probability < thresholds.thresholdFor(SensitivityProfile.STRICT)) return false
        return cached.signals.any { it in CNAME_PHISHING_SIGNALS }
    }

    /**
     * Non-waking fast check for the DNS TUN reader hot path.
     * - Returns `true` or `false` immediately on ignored suffixes, local blocklist hits,
     *   LRU cache hits, or when ML weights are already hot in RAM.
     * - Returns `null` ONLY when ML weights are currently offloaded and the domain is a
     *   cache miss, signaling the caller to wake weights on a worker thread.
     */
    fun quickCheckDns(
        domain: String,
        profile: SensitivityProfile = SensitivityProfile.BALANCED,
        minThreshold: Double = 0.0,
        inferOnMiss: Boolean = true
    ): Boolean? {
        val trimmed = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (trimmed.isEmpty() || '.' !in trimmed) return false
        for (ignored in IGNORED_LOCAL_SUFFIXES) {
            if (trimmed == ignored.removePrefix(".") || trimmed.endsWith(ignored)) return false
        }
        val norm = BrandAndLureAnalyzer.normalizeDomain(trimmed)
        if (!norm.isValid) return false
        if (isLocalBlocklisted(norm.asciiFqdn)) return true
        val key = scoreKey(norm)
        synchronized(cacheLock) {
            cache[key]?.let { cached ->
                if (weights != null) lastAccessMs = clockMs()
                return shouldBlockDnsScore(cached, profile, minThreshold)
            }
        }
        if (!inferOnMiss) return null
        val score = sessionLock.read {
            val w = weights ?: return null
            evaluateWithWeights(norm, w, key)
        }
        return shouldBlockDnsScore(score, profile, minThreshold)
    }

    /** Full DNS-path decision; automatically wakes ML weights on demand if offloaded. */
    fun shouldBlockDns(
        domain: String,
        profile: SensitivityProfile = SensitivityProfile.BALANCED,
        minThreshold: Double = 0.0
    ): Boolean {
        quickCheckDns(domain, profile, minThreshold)?.let { return it }
        val trimmed = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        val norm = BrandAndLureAnalyzer.normalizeDomain(trimmed)
        if (!norm.isValid) return false
        val score = evaluateNormalized(norm)
        return shouldBlockDnsScore(score, profile, minThreshold)
    }

    /** Non-waking fast check for cross-domain CNAME targets using STRICT semantic phishing rules. */
    fun quickCheckCnameDns(domain: String): Boolean? {
        val trimmed = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (trimmed.isEmpty() || '.' !in trimmed) return false
        for (ignored in IGNORED_LOCAL_SUFFIXES) {
            if (trimmed == ignored.removePrefix(".") || trimmed.endsWith(ignored)) return false
        }
        val norm = BrandAndLureAnalyzer.normalizeDomain(trimmed)
        if (!norm.isValid) return false
        if (norm.asciiFqdn in localBlocklist || isLocalBlocklisted(norm.asciiFqdn)) return true
        val key = scoreKey(norm)
        synchronized(cacheLock) {
            cache[key]?.let { cached ->
                if (weights != null) lastAccessMs = clockMs()
                return shouldBlockCnameScore(cached)
            }
        }
        val score = sessionLock.read {
            val w = weights ?: return null
            evaluateWithWeights(norm, w, key)
        }
        return shouldBlockCnameScore(score)
    }

    /** Full CNAME-target decision; wakes ML weights on demand if offloaded. */
    fun shouldBlockCnameDns(domain: String): Boolean {
        quickCheckCnameDns(domain)?.let { return it }
        val trimmed = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        val norm = BrandAndLureAnalyzer.normalizeDomain(trimmed)
        if (!norm.isValid) return false
        val score = evaluateNormalized(norm)
        return shouldBlockCnameScore(score)
    }

    /** Full user-facing assessment for a pasted URL or domain name; checks blocklist & cache before waking ML. */
    fun assess(
        rawInput: String,
        profile: SensitivityProfile = SensitivityProfile.BALANCED
    ): Assessment? {
        val startNs = System.nanoTime()
        val norm = BrandAndLureAnalyzer.normalizeDomain(rawInput)
        if (!norm.isValid) return null
        val threshold = thresholds.thresholdFor(profile)

        if (norm.asciiFqdn in localBlocklist) {
            val micros = ((System.nanoTime() - startNs).coerceAtLeast(0L)) / 1_000L
            return Assessment(
                input = rawInput.trim(),
                normalizedDomain = norm.asciiFqdn,
                probability = 1.0,
                rawLogit = 30.0,
                verdict = RiskVerdict.PHISHING,
                blockThreshold = threshold,
                tLow = thresholds.tLow,
                isOfficialBrand = false,
                matchedBrand = null,
                signals = listOf(SignalCode.LOCAL_BLOCKLIST),
                inferenceMicros = micros
            )
        }

        val cached = evaluateNormalized(norm)
        val decision = policy.evaluate(
            domain = cached.asciiHost,
            score = cached.probability,
            mode = profile.jsonKey,
            explicitBrandOrGovFlag = cached.explicitBrandOrGovFlag
        )
        val verdict = if (cached.isOfficialBrand) {
            RiskVerdict.SAFE
        } else {
            when (decision.action) {
                Fusion53Policy.Action.BLOCK -> RiskVerdict.PHISHING
                Fusion53Policy.Action.WARN -> RiskVerdict.SUSPICIOUS
                Fusion53Policy.Action.ALLOW -> RiskVerdict.SAFE
            }
        }
        val micros = ((System.nanoTime() - startNs).coerceAtLeast(0L)) / 1_000L
        return Assessment(
            input = rawInput.trim(),
            normalizedDomain = norm.asciiFqdn,
            probability = cached.probability,
            rawLogit = cached.rawLogit,
            verdict = verdict,
            blockThreshold = decision.blockThreshold,
            tLow = thresholds.tLow,
            isOfficialBrand = cached.isOfficialBrand,
            matchedBrand = cached.matchedBrand,
            signals = cached.signals,
            inferenceMicros = micros
        )
    }

    internal fun evaluatePolicy(
        domain: String,
        profile: SensitivityProfile = SensitivityProfile.BALANCED,
        reputationState: String = "UNKNOWN"
    ): Fusion53Policy.Decision? {
        val norm = BrandAndLureAnalyzer.normalizeDomain(domain)
        if (!norm.isValid) return null
        val cached = evaluateNormalized(norm)
        return policy.evaluate(
            domain = cached.asciiHost,
            score = cached.probability,
            mode = profile.jsonKey,
            reputationState = reputationState,
            explicitBrandOrGovFlag = cached.explicitBrandOrGovFlag
        )
    }

    private fun openMarkovBuffer(): ByteBuffer {
        openMappedAsset?.let { mapper ->
            return mapper(MarkovBinaryIndex.ASSET_FILE_NAME)
        }
        openAsset(MarkovBinaryIndex.ASSET_FILE_NAME).use { stream ->
            if (stream is FileInputStream) {
                val channel = stream.channel
                val size = channel.size()
                check(size in MarkovBinaryIndex.HEADER_BYTES.toLong()..MarkovBinaryIndex.MAX_INDEX_BYTES.toLong()) {
                    "Markov binary index size out of bounds: $size"
                }
                return channel.map(FileChannel.MapMode.READ_ONLY, 0L, size)
            }
            val out = ByteArrayOutputStream(65_536)
            val buf = ByteArray(MODEL_READ_CHUNK_BYTES)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                if (n == 0) continue
                if (n > MarkovBinaryIndex.MAX_INDEX_BYTES - total) {
                    throw IllegalStateException("Markov binary index exceeds ${MarkovBinaryIndex.MAX_INDEX_BYTES} byte limit")
                }
                out.write(buf, 0, n)
                total += n
            }
            return ByteBuffer.wrap(out.toByteArray())
        }
    }

    private fun evaluateNormalized(norm: BrandAndLureAnalyzer.NormalizedDomain): CachedScore {
        val key = scoreKey(norm)
        synchronized(cacheLock) {
            cache[key]?.let { return it }
        }
        while (true) {
            sessionLock.read {
                val w = weights
                if (w != null) {
                    return evaluateWithWeights(norm, w, key)
                }
            }
            loadWeights()
        }
    }

    private fun borrowWorkspace(
        pool: ArrayDeque<DomainFeatureExtractor.FeatureWorkspace>?
    ): DomainFeatureExtractor.FeatureWorkspace {
        if (pool != null) {
            synchronized(pool) {
                if (pool.isNotEmpty()) return pool.removeLast()
            }
        }
        return DomainFeatureExtractor.FeatureWorkspace()
    }

    private fun returnWorkspace(
        pool: ArrayDeque<DomainFeatureExtractor.FeatureWorkspace>?,
        ws: DomainFeatureExtractor.FeatureWorkspace
    ) {
        if (pool == null) return
        ws.reset()
        synchronized(pool) {
            if (pool.size < MAX_WORKSPACE_POOL_SIZE) pool.addLast(ws)
        }
    }

    private fun runOrtInference(
        extractor: DomainFeatureExtractor,
        session: OrtSession,
        norm: BrandAndLureAnalyzer.NormalizedDomain,
        pool: ArrayDeque<DomainFeatureExtractor.FeatureWorkspace>? = null
    ): Pair<Double, DomainFeatureExtractor.ExtractedMeta> {
        val ws = borrowWorkspace(pool)
        var tText: OnnxTensor? = null
        var tStruct: OnnxTensor? = null
        var tBody: OnnxTensor? = null
        var tChar: OnnxTensor? = null
        var tInfra: OnnxTensor? = null
        try {
            val meta = extractor.extractInto(norm, ws)
            // Enforce FUSION-5.3 PaaS gate contract from infra_taxonomy_v5_3.json (`sync_v5_paas_gate=True`).
            val (tier, _) = policy.resolveTier(norm.asciiFqdn)
            ws.infraBuf.put(1, if (policy.isPaasGateActive(tier)) 1.0f else 0.0f)
            ws.infraBuf.position(0).limit(InfraFeatureExtractor.INFRA_FEATURE_COUNT)
            val env = OrtEnvironment.getEnvironment()

            tText = OnnxTensor.createTensor(
                env,
                ws.textBuf,
                longArrayOf(1L, Fusion2Encoders.TEXT_BINS.toLong())
            )
            tStruct = OnnxTensor.createTensor(
                env,
                ws.structBuf,
                longArrayOf(1L, FEATURE_COUNT.toLong())
            )
            tBody = OnnxTensor.createTensor(
                env,
                ws.bodyBuf,
                longArrayOf(1L, Fusion2Encoders.BODY_BINS.toLong())
            )
            tChar = OnnxTensor.createTensor(
                env,
                ws.charBuf,
                longArrayOf(1L, Fusion2Encoders.CHAR_MAX_LEN.toLong())
            )
            tInfra = OnnxTensor.createTensor(
                env,
                ws.infraBuf,
                longArrayOf(1L, InfraFeatureExtractor.INFRA_FEATURE_COUNT.toLong())
            )
            val inputs = mapOf(
                "text" to tText,
                "structure" to tStruct,
                "body_text" to tBody,
                "char_ids" to tChar,
                "infra_features" to tInfra
            )
            val rawProb = session.run(inputs).use { result ->
                val tensor = result.get("phishing_score").orElse(null) as? OnnxTensor
                    ?: error("FUSION-5.3 ORT output phishing_score is missing or is not a tensor")
                val shape = tensor.info.shape
                check(tensor.info.type == OnnxJavaType.FLOAT &&
                    shape.size == 2 && shape[0] == 1L && shape[1] == 1L) {
                    "Unexpected FUSION-5.3 ORT phishing_score tensor: ${tensor.info}"
                }
                tensor.floatBuffer.get(0).toDouble()
            }
            check(rawProb in 0.0..1.0) { "Invalid FUSION-5.3 ORT probability: $rawProb" }
            return rawProb to meta
        } finally {
            runCatching { tText?.close() }
            runCatching { tStruct?.close() }
            runCatching { tBody?.close() }
            runCatching { tChar?.close() }
            runCatching { tInfra?.close() }
            returnWorkspace(pool, ws)
        }
    }

    private fun evaluateWithWeights(
        norm: BrandAndLureAnalyzer.NormalizedDomain,
        w: LoadedWeights,
        key: ScoreKey
    ): CachedScore {
        lastAccessMs = clockMs()
        val ws = borrowWorkspace(w.workspacePool)
        var tText: OnnxTensor? = null
        var tStruct: OnnxTensor? = null
        var tBody: OnnxTensor? = null
        var tChar: OnnxTensor? = null
        var tInfra: OnnxTensor? = null
        val prob: Double
        val meta: DomainFeatureExtractor.ExtractedMeta
        val signals: List<String>
        val isOfficial: Boolean
        val hasStrongRandomToken: Boolean
        val explicitBrandOrGovFlag: Boolean
        try {
            meta = w.extractor.extractInto(norm, ws)
            val (tier, _) = policy.resolveTier(norm.asciiFqdn)
            ws.infraBuf.put(1, if (policy.isPaasGateActive(tier)) 1.0f else 0.0f)
            ws.infraBuf.position(0).limit(InfraFeatureExtractor.INFRA_FEATURE_COUNT)
            val env = OrtEnvironment.getEnvironment()
            tText = OnnxTensor.createTensor(env, ws.textBuf, longArrayOf(1L, Fusion2Encoders.TEXT_BINS.toLong()))
            tStruct = OnnxTensor.createTensor(env, ws.structBuf, longArrayOf(1L, FEATURE_COUNT.toLong()))
            tBody = OnnxTensor.createTensor(env, ws.bodyBuf, longArrayOf(1L, Fusion2Encoders.BODY_BINS.toLong()))
            tChar = OnnxTensor.createTensor(env, ws.charBuf, longArrayOf(1L, Fusion2Encoders.CHAR_MAX_LEN.toLong()))
            tInfra = OnnxTensor.createTensor(env, ws.infraBuf, longArrayOf(1L, InfraFeatureExtractor.INFRA_FEATURE_COUNT.toLong()))
            val inputs = mapOf(
                "text" to tText,
                "structure" to tStruct,
                "body_text" to tBody,
                "char_ids" to tChar,
                "infra_features" to tInfra
            )
            prob = w.session.run(inputs).use { result ->
                val tensor = result.get("phishing_score").orElse(null) as? OnnxTensor
                    ?: error("FUSION-5.3 ORT output phishing_score is missing or is not a tensor")
                val shape = tensor.info.shape
                check(tensor.info.type == OnnxJavaType.FLOAT &&
                    shape.size == 2 && shape[0] == 1L && shape[1] == 1L) {
                    "Unexpected FUSION-5.3 ORT phishing_score tensor: ${tensor.info}"
                }
                tensor.floatBuffer.get(0).toDouble()
            }
            check(prob in 0.0..1.0) { "Invalid FUSION-5.3 ORT probability: $prob" }
            val bl = meta.brandLure
            isOfficial = bl.isOfficialBrandDomain &&
                !BrandAndLureAnalyzer.isSharedHostingHost(norm.asciiFqdn, meta.parsed)
            signals = buildSignals(ws.structArray, meta.parsed, bl, isOfficial)
            val sld = meta.parsed.sld
            val sldDigits = sld.count { it in '0'..'9' }
            hasStrongRandomToken = ws.structArray[21] > 0.0f ||
                (sld.length >= 12 && sldDigits >= 4 && ws.structArray[82] >= 0.88f)
            explicitBrandOrGovFlag = EXPLICIT_CUE_IDX.any { ws.structArray[it] > 0.0f }
        } finally {
            runCatching { tText?.close() }
            runCatching { tStruct?.close() }
            runCatching { tBody?.close() }
            runCatching { tChar?.close() }
            runCatching { tInfra?.close() }
            returnWorkspace(w.workspacePool, ws)
        }

        val pClamped = prob.coerceIn(1e-7, 1.0 - 1e-7)
        val rawLogit = ln(pClamped / (1.0 - pClamped))
        val cached = CachedScore(
            asciiHost = norm.asciiFqdn,
            probability = prob,
            rawLogit = rawLogit,
            isOfficialBrand = isOfficial,
            matchedBrand = meta.brandLure.matchedBrand,
            signals = signals,
            hasStrongRandomToken = hasStrongRandomToken,
            explicitBrandOrGovFlag = explicitBrandOrGovFlag
        )
        synchronized(cacheLock) {
            cache[key] = cached
        }
        return cached
    }

    companion object {
        private const val MAX_WORKSPACE_POOL_SIZE = 2
        const val FEATURE_COUNT = 141
        const val INFRA_FEATURE_COUNT = InfraFeatureExtractor.INFRA_FEATURE_COUNT
        const val MAX_MODEL_BYTES = 16 * 1024 * 1024
        const val VPN_EXTREME_THRESHOLD = 0.76
        private const val MODEL_READ_CHUNK_BYTES = 65_536
        private const val WARMUP_PROBE_DOMAIN = "wikipedia.org"
        private const val MAX_CACHE_ENTRIES = 4096
        private const val DGA_AUTO_BLOCK_THRESHOLD = 0.99
        private val EXPLICIT_CUE_IDX = intArrayOf(105, 106, 113, 117, 140)
        private val SHA256_HEX_RE = Regex("^[0-9a-f]{64}$")

        private fun closeLoadedModel(model: LoadedModelSession) {
            runCatching { model.session.close() }
            // Keep mappedModelBuffer strongly reachable until after OrtSession.close() finishes.
            model.mappedModelBuffer?.limit()
        }

        private fun <T> awaitFuture(future: Future<T>): T = try {
            future.get()
        } catch (e: ExecutionException) {
            throw (e.cause ?: e)
        }

        /**
         * Runs model session creation and token loading in parallel with deterministic ownership
         * handoff so any created native session is closed immediately (never leaked and never
         * blocking an interrupted caller) if initialization is cancelled, interrupted, or fails.
         */
        internal fun <M : Any, T> loadParallelWithCleanup(
            executor: ExecutorService,
            loadModel: () -> M,
            loadTokens: () -> T,
            closeModel: (M) -> Unit,
            runCaller: (awaitModel: () -> M, awaitTokens: () -> T) -> Unit
        ) {
            val cleanupLock = Any()
            var abandoned = false
            var completedModel: M? = null
            var callerAcquiredModel: M? = null
            var modelFuture: Future<M>? = null
            var tokenFuture: Future<T>? = null
            try {
                modelFuture = executor.submit(Callable {
                    val model = loadModel()
                    val closeImmediately = synchronized(cleanupLock) {
                        if (abandoned) {
                            true
                        } else {
                            completedModel = model
                            false
                        }
                    }
                    if (closeImmediately) {
                        closeModel(model)
                        throw CancellationException("Model load abandoned before handoff")
                    }
                    model
                })
                tokenFuture = executor.submit(Callable { loadTokens() })
                val submittedModel = modelFuture
                val submittedTokens = tokenFuture
                runCaller(
                    {
                        val model = awaitFuture(submittedModel)
                        callerAcquiredModel = model
                        model
                    },
                    { awaitFuture(submittedTokens) }
                )
            } catch (t: Throwable) {
                val toClose = synchronized(cleanupLock) {
                    abandoned = true
                    val held = callerAcquiredModel ?: completedModel
                    callerAcquiredModel = null
                    completedModel = null
                    held
                }
                if (toClose != null) {
                    closeModel(toClose)
                }
                modelFuture?.cancel(true)
                tokenFuture?.cancel(true)
                throw t
            }
        }

        private val loadExecutor = ThreadPoolExecutor(
            2,
            2,
            10L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(),
            ThreadFactory { runnable ->
                Thread(runnable, "QALQON-AiLoadWorker").apply {
                    isDaemon = true
                    priority = Thread.NORM_PRIORITY
                }
            }
        ).apply { allowCoreThreadTimeOut(true) }

        private val SEMANTIC_PHISHING_SIGNALS = setOf(
            SignalCode.BRAND_IMPERSONATION,
            SignalCode.TYPOSQUAT,
            SignalCode.HOMOGLYPH_OR_PUNYCODE,
            SignalCode.PHISHING_LURE_KEYWORDS,
            SignalCode.PRIVATE_HOSTING_SUFFIX,
            SignalCode.SUSPICIOUS_STRUCTURE
        )

        private val CNAME_PHISHING_SIGNALS = setOf(
            SignalCode.BRAND_IMPERSONATION,
            SignalCode.TYPOSQUAT,
            SignalCode.HOMOGLYPH_OR_PUNYCODE,
            SignalCode.PHISHING_LURE_KEYWORDS
        )

        private val IGNORED_LOCAL_SUFFIXES = arrayOf(
            ".local", ".lan", ".home", ".arpa", ".internal", ".localhost", ".localdomain", ".corp", ".intranet"
        )

        internal fun buildSignals(
            f: FloatArray,
            parsed: PslParser.ParsedDomain,
            bl: BrandAndLureAnalyzer.BrandLureResult,
            isOfficial: Boolean
        ): List<String> {
            if (isOfficial) return listOf(SignalCode.OFFICIAL_BRAND)
            val list = ArrayList<String>(5)
            if (bl.totalUnofficialMatches > 0 || bl.impersonationInSubOtherSld || bl.skeletonMatchUnofficial > 0) {
                list.add(SignalCode.BRAND_IMPERSONATION)
            }
            if (bl.typosquatFlag || bl.uzTyposquatFlag) {
                list.add(SignalCode.TYPOSQUAT)
            }
            if (bl.hasPunycode || bl.confusableCharCount > 0 || bl.mixedScriptLabelCount > 0) {
                list.add(SignalCode.HOMOGLYPH_OR_PUNYCODE)
            }
            if (bl.totalLureCount > 0 || bl.hasBotOrFormLure) {
                list.add(SignalCode.PHISHING_LURE_KEYWORDS)
            }
            if (parsed.isPrivateSuffix) {
                list.add(SignalCode.PRIVATE_HOSTING_SUFFIX)
            }
            // Base 141-feature indices: f[82]=str_sld_norm_entropy, f[24]=lex_markov_3gram_oov_rate_sld, f[21]=lex_has_long_hex_token
            if (f[82] >= 0.88f || f[24] >= 0.35f || f[21] > 0.0f) {
                list.add(SignalCode.HIGH_ENTROPY_OR_RANDOM)
            }
            // Base 141-feature indices: f[69]=str_hyphen_count_sld, f[79]=str_has_tld_token_in_non_suffix, f[128]=uz_lure_non_uz_tld
            if (f[69] >= 2.0f || f[79] > 0.0f || f[128] > 0.0f || bl.brandWithDigitsFlag || bl.brandPlusHyphenFlag || bl.xLeetspeakNearBrandOrLure) {
                list.add(SignalCode.SUSPICIOUS_STRUCTURE)
            }
            return list
        }

        internal fun shouldBlockDnsGate(
            probability: Double,
            effectiveThreshold: Double,
            isOfficialBrand: Boolean,
            signals: List<String>,
            hasStrongRandomToken: Boolean
        ): Boolean {
            if (isOfficialBrand) return false
            if (probability < effectiveThreshold) return false
            if (signals.any { it in SEMANTIC_PHISHING_SIGNALS }) return true
            return probability >= DGA_AUTO_BLOCK_THRESHOLD && hasStrongRandomToken
        }

        private fun defaultNowMs(): Long = System.nanoTime() / 1_000_000L

        internal fun readVerifiedModelBytes(
            input: InputStream,
            expectedSha256: String,
            expectedSizeBytes: Long?,
            maxBytes: Int = MAX_MODEL_BYTES,
            modelTrace: AiReloadProfilerHooks.ModelReadTrace? = null
        ): ByteArray {
            val normalizedSha = expectedSha256.trim().lowercase(Locale.ROOT)
            check(SHA256_HEX_RE.matches(normalizedSha)) {
                "Invalid expected model SHA-256"
            }
            check(maxBytes > 0) { "Invalid maxBytes: $maxBytes" }
            if (expectedSizeBytes != null) {
                check(expectedSizeBytes in 1L..maxBytes.toLong()) {
                    "Expected model size $expectedSizeBytes exceeds cap $maxBytes"
                }
            }
            val cap = if (expectedSizeBytes != null) {
                minOf(expectedSizeBytes, maxBytes.toLong()).toInt()
            } else {
                maxBytes
            }
            if (expectedSizeBytes != null) {
                val bytes = ByteArray(cap)
                var total = 0
                while (total < cap) {
                    val r0 = modelTrace?.nowNs() ?: 0L
                    val n = input.read(bytes, total, cap - total)
                    if (modelTrace != null) modelTrace.addReadNs(r0)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                }
                if (total < cap) {
                    if (total <= 0) throw IllegalStateException("Model asset is empty")
                    throw IllegalStateException("Model asset size mismatch: expected $expectedSizeBytes, got $total")
                }
                val probe = ByteArray(1)
                while (true) {
                    val r0 = modelTrace?.nowNs() ?: 0L
                    val extra = input.read(probe)
                    if (modelTrace != null) modelTrace.addReadNs(r0)
                    if (extra < 0) break
                    if (extra > 0) {
                        throw IllegalStateException("Model asset exceeds size limit ($cap bytes)")
                    }
                }
                val d0 = modelTrace?.nowNs() ?: 0L
                val digest = MessageDigest.getInstance("SHA-256")
                digest.update(bytes, 0, total)
                val expectedDigest = ByteArray(32) { i ->
                    normalizedSha.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                if (!MessageDigest.isEqual(digest.digest(), expectedDigest)) {
                    throw SecurityException("Model asset SHA-256 mismatch")
                }
                if (modelTrace != null) modelTrace.addShaNs(d0)
                return bytes
            }
            val out = ByteArrayOutputStream(65_536)
            val dInit0 = modelTrace?.nowNs() ?: 0L
            val digest = MessageDigest.getInstance("SHA-256")
            if (modelTrace != null) modelTrace.addShaNs(dInit0)
            val buffer = ByteArray(MODEL_READ_CHUNK_BYTES)
            var total = 0
            while (true) {
                val r0 = modelTrace?.nowNs() ?: 0L
                val n = input.read(buffer)
                if (modelTrace != null) modelTrace.addReadNs(r0)
                if (n < 0) break
                if (n == 0) continue
                if (n > cap - total) {
                    throw IllegalStateException("Model asset exceeds size limit ($cap bytes)")
                }
                val d0 = modelTrace?.nowNs() ?: 0L
                digest.update(buffer, 0, n)
                if (modelTrace != null) modelTrace.addShaNs(d0)
                val w0 = modelTrace?.nowNs() ?: 0L
                out.write(buffer, 0, n)
                if (modelTrace != null) modelTrace.addReadNs(w0)
                total += n
            }
            if (total <= 0) {
                throw IllegalStateException("Model asset is empty")
            }
            val f0 = modelTrace?.nowNs() ?: 0L
            val expectedDigest = ByteArray(32) { i ->
                normalizedSha.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            if (!MessageDigest.isEqual(digest.digest(), expectedDigest)) {
                throw SecurityException("Model asset SHA-256 mismatch")
            }
            if (modelTrace != null) modelTrace.addShaNs(f0)
            val b0 = modelTrace?.nowNs() ?: 0L
            val bytes = out.toByteArray()
            if (modelTrace != null) modelTrace.addReadNs(b0)
            return bytes
        }

        /**
         * Creates a classifier instance. When [lazyLoad] is true, only the tiny lightweight
         * shell (metadata, thresholds, local blocklist) is loaded (~200 KB) and
         * heavy ML weights load swiftly on first cache-miss inference.
         */
        fun load(
            lazyLoad: Boolean = false,
            openMappedAsset: ((String) -> ByteBuffer)? = null,
            clockMs: () -> Long = ::defaultNowMs,
            openAsset: (String) -> InputStream
        ): PhishingDomainClassifier {
            val meta = readMetadata(openAsset("metadata.json"))
            val thresholds = readThresholds(openAsset("thresholds.json"), meta.modelSha256)
            val localBlocklist = readLocalBlocklist(openAsset("local_blocklist.json.gz"))
            val psl = PslParser.load(openAsset("psl_rules.json.gz"))
            val policy = Fusion53Policy.load(
                thresholds = thresholds,
                psl = psl,
                taxonomyInput = openAsset("infra_taxonomy_v5_3.json"),
                onelinkAllowlistInput = openAsset("onelink_allowlist_v5_3.json"),
                brandsYamlInput = openAsset("uzbekistan_brands_v5_3.yaml")
            )
            val classifier = PhishingDomainClassifier(
                bundleVersion = meta.bundleVersion,
                ortVersion = meta.ortVersion,
                modelFile = meta.modelFile,
                expectedModelSha256 = meta.modelSha256,
                expectedModelSizeBytes = meta.modelSizeBytes,
                thresholds = thresholds,
                localBlocklist = localBlocklist,
                psl = psl,
                policy = policy,
                openMappedAsset = openMappedAsset,
                clockMs = clockMs,
                openAsset = openAsset
            )
            if (!lazyLoad) {
                classifier.loadWeights()
            }
            return classifier
        }

        private data class BundleMeta(
            val bundleVersion: String,
            val ortVersion: String,
            val modelFile: String,
            val modelSha256: String,
            val modelSizeBytes: Long?
        )

        internal fun readBundleVersion(input: InputStream): String {
            var version = ""
            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    if (key == "bundle_version") {
                        version = reader.readString().trim()
                    } else {
                        reader.skipValue()
                    }
                }
            }
            return version
        }

        private fun readMetadata(input: InputStream): BundleMeta {
            var version = "FUSION-5.3"
            var ortVersion = "1.20.0"
            var modelFile = "fusion5_3_compact_int8.ort"
            var modelSha256 = ""
            val fileSizes = HashMap<String, Long>(16)
            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    when (key) {
                        "bundle_version" -> version = reader.readString()
                        "ort_version" -> ortVersion = reader.readString()
                        "model_file" -> modelFile = reader.readString().trim()
                        "model_sha256" -> modelSha256 = reader.readString().trim().lowercase(Locale.ROOT)
                        "file_sizes_bytes" -> reader.readObject { fileKey ->
                            fileSizes[fileKey] = reader.readLong()
                        }
                        else -> reader.skipValue()
                    }
                }
            }
            check(modelFile.isNotBlank() && '/' !in modelFile && '\\' !in modelFile && ".." !in modelFile) {
                "Invalid model_file in metadata.json: $modelFile"
            }
            check(SHA256_HEX_RE.matches(modelSha256)) {
                "Missing or invalid model_sha256 in metadata.json"
            }
            val expectedSize = fileSizes[modelFile]
            if (expectedSize != null) {
                check(expectedSize in 1L..MAX_MODEL_BYTES.toLong()) {
                    "Invalid model size in metadata.json: $expectedSize"
                }
            }
            return BundleMeta(version, ortVersion, modelFile, modelSha256, expectedSize)
        }

        private fun readLocalBlocklist(input: InputStream): Set<String> {
            val hosts = HashSet<String>(16)
            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    if (key == "hosts") {
                        reader.readArray {
                            val h = reader.readString().trim().lowercase(Locale.ROOT)
                            if (h.isNotEmpty()) hosts.add(h)
                        }
                    } else {
                        reader.skipValue()
                    }
                }
            }
            return hosts
        }

        private fun readThresholds(input: InputStream, modelSha256: String): ThresholdConfig {
            var tLow = 0.6815175414085388
            var tHigh = 0.82
            val map = HashMap<SensitivityProfile, Double>(4)
            val paasAllowFloors = HashMap<String, Map<String, Double>>(4)
            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    when (key) {
                        "t_low" -> tLow = reader.readDouble()
                        "t_high" -> tHigh = reader.readDouble()
                        "model_sha256" -> check(reader.readString().trim().equals(modelSha256, ignoreCase = true)) {
                            "Thresholds were exported for a different FUSION-5.3 ORT model"
                        }
                        "comparison" -> check(reader.readString() == ">=") { "Unexpected threshold comparison" }
                        "modes" -> reader.readObject { modeKey ->
                            val thr = reader.readDouble()
                            SensitivityProfile.values().firstOrNull { it.jsonKey == modeKey }?.let { profile ->
                                map.putIfAbsent(profile, thr)
                            }
                        }
                        "paas_allow_floors" -> reader.readObject { modeKey ->
                            val tierMap = HashMap<String, Double>(4)
                            reader.readObject { tierKey ->
                                tierMap[tierKey] = reader.readDouble()
                            }
                            paasAllowFloors[modeKey] = tierMap
                        }
                        "profiles" -> reader.readObject { profileKey ->
                            val profile = SensitivityProfile.values().firstOrNull { it.jsonKey == profileKey }
                                ?: if (profileKey == "balanced_0.4pct_fpr" || profileKey == "balanced_0.5pct_fpr") {
                                    SensitivityProfile.BALANCED
                                } else null
                            var threshold: Double? = null
                            reader.readObject { field ->
                                if (field == "threshold") threshold = reader.readDouble() else reader.skipValue()
                            }
                            if (profile != null && threshold != null) {
                                map.putIfAbsent(profile, threshold!!)
                            }
                        }
                        else -> reader.skipValue()
                    }
                }
            }
            check(tLow in 0.0..1.0 && tHigh in tLow..1.0 && map.values.all { it in 0.0..1.0 }) {
                "Invalid FUSION-5.3 probability thresholds"
            }
            return ThresholdConfig(tLow, tHigh, map, paasAllowFloors)
        }
    }
}
