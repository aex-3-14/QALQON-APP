package uz.qalqon.app.ai

import android.app.AlarmManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import uz.qalqon.app.core.DebugLog
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Android asset loader and swift offload/reload singleton manager for the offline FUSION-3 AI phishing model.
 *
 * Lifecycle design:
 * - [preloadAsync] / [ensureReady] initialize ONLY the lightweight resident shell (~200 KB:
 *   metadata, thresholds, exact-host local blocklist, and 4,096-entry LRU cache).
 * - Heavy ML weights and the ONNX Runtime `.ort` session load swiftly on demand
 *   via [ensureLoaded] / [assess] only when an uncached, non-blocklisted domain needs scoring.
 * - Heavy ML weights automatically offload after [DEFAULT_IDLE_OFFLOAD_MS] of inactivity,
 *   30 seconds after screen-off ([SCREEN_OFF_OFFLOAD_MS], cancelled if the screen wakes up),
 *   or immediately on VPN stop, AI toggle off, app background (when VPN is off),
 *   or Android memory trim events—while keeping the LRU cache and local blocklist active.
 */
internal class ScreenOffOffloadController(
    private val scheduleTask: (delayMs: Long, task: () -> Unit) -> (() -> Unit)?,
    private val isScreenInteractive: () -> Boolean,
    private val performOffload: () -> Unit
) {
    private val lock = Any()
    private var cancelPending: (() -> Unit)? = null
    private var generation = 0L

    fun onScreenOff(delayMs: Long) {
        val boundedDelayMs = delayMs.coerceAtLeast(1_000L)
        synchronized(lock) {
            cancelPending?.invoke()
            cancelPending = null
            val ticket = ++generation
            cancelPending = scheduleTask(boundedDelayMs) {
                val shouldOffload = synchronized(lock) {
                    if (generation != ticket) false
                    else {
                        cancelPending = null
                        !isScreenInteractive()
                    }
                }
                if (shouldOffload) {
                    performOffload()
                }
            }
        }
    }

    fun onScreenOn() = cancel()

    fun cancel() {
        synchronized(lock) {
            generation++
            cancelPending?.invoke()
            cancelPending = null
        }
    }
}

internal class IdleOffloadController(
    private val scheduleTimer: (delayMs: Long, task: () -> Unit) -> (() -> Unit)?,
    private val scheduleAlarm: (delayMs: Long, task: () -> Unit) -> (() -> Unit)?,
    private val tryOffloadIfIdle: () -> Boolean,
    private val isWeightsLoaded: () -> Boolean,
    private val remainingIdleMs: () -> Long
) {
    private val lock = Any()
    private var cancelTimer: (() -> Unit)? = null
    private var cancelAlarm: (() -> Unit)? = null
    private var generation = 0L
    private var armed = false

    fun isArmed(): Boolean = synchronized(lock) { armed }

    fun schedule(delayMs: Long) {
        val boundedDelayMs = delayMs.coerceAtLeast(1_000L)
        val prevTimer: (() -> Unit)?
        val prevAlarm: (() -> Unit)?
        val ticket: Long
        synchronized(lock) {
            prevTimer = cancelTimer
            prevAlarm = cancelAlarm
            cancelTimer = null
            cancelAlarm = null
            ticket = ++generation
            armed = true
        }
        prevTimer?.invoke()
        prevAlarm?.invoke()
        val newTimer = scheduleTimer(boundedDelayMs) { handleFire(ticket) }
        val newAlarm = scheduleAlarm(boundedDelayMs) { handleFire(ticket) }
        var staleTimer: (() -> Unit)? = null
        var staleAlarm: (() -> Unit)? = null
        synchronized(lock) {
            if (generation == ticket && armed) {
                cancelTimer = newTimer
                cancelAlarm = newAlarm
                if (newTimer == null && newAlarm == null) {
                    armed = false
                }
            } else {
                staleTimer = newTimer
                staleAlarm = newAlarm
            }
        }
        staleTimer?.invoke()
        staleAlarm?.invoke()
    }

    fun cancel() {
        val prevTimer: (() -> Unit)?
        val prevAlarm: (() -> Unit)?
        synchronized(lock) {
            generation++
            armed = false
            prevTimer = cancelTimer
            prevAlarm = cancelAlarm
            cancelTimer = null
            cancelAlarm = null
        }
        prevTimer?.invoke()
        prevAlarm?.invoke()
    }

    private fun handleFire(ticket: Long) {
        val otherTimer: (() -> Unit)?
        val otherAlarm: (() -> Unit)?
        synchronized(lock) {
            if (generation != ticket || !armed) return
            armed = false
            otherTimer = cancelTimer
            otherAlarm = cancelAlarm
            cancelTimer = null
            cancelAlarm = null
        }
        otherTimer?.invoke()
        otherAlarm?.invoke()
        if (tryOffloadIfIdle() || !isWeightsLoaded()) return
        val stillCurrent = synchronized(lock) { generation == ticket }
        if (stillCurrent) {
            schedule(remainingIdleMs().coerceAtLeast(1_000L))
        }
    }
}

object AiPhishingStore {
    enum class Status { LOADING, READY, UNAVAILABLE }

    const val ASSET_DIR = "ai_model"
    const val DEFAULT_IDLE_OFFLOAD_MS = 360_000L
    const val SCREEN_OFF_OFFLOAD_MS = 30_000L

    private val gate = Any()
    private val preloadStarted = AtomicBoolean(false)
    private val lastLoggedLoadCount = AtomicInteger(0)
    private val offloadEpoch = AtomicLong(0L)

    @Volatile private var loaded: PhishingDomainClassifier? = null
    @Volatile private var currentStatus: Status = Status.LOADING
    @Volatile private var failureReason: String? = null
    @Volatile private var cachedBundledVersion: String? = null
    @Volatile private var appContextRef: Context? = null

    private val idleScheduler = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "QALQON-AiIdle").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY
        }
    }

    private val idleOffloadController = IdleOffloadController(
        scheduleTimer = { delayMs, task ->
            val future = runCatching {
                idleScheduler.schedule(task, delayMs, TimeUnit.MILLISECONDS)
            }.getOrNull()
            future?.let { f -> { f.cancel(false) } }
        },
        scheduleAlarm = { delayMs, task ->
            val am = appContextRef?.getSystemService(AlarmManager::class.java)
            if (am == null) {
                null
            } else {
                val listener = AlarmManager.OnAlarmListener {
                    runCatching { idleScheduler.execute(task) }
                }
                val scheduled = runCatching {
                    am.set(
                        AlarmManager.ELAPSED_REALTIME,
                        SystemClock.elapsedRealtime() + delayMs,
                        "QALQON-AiIdle",
                        listener,
                        null
                    )
                }.isSuccess
                if (scheduled) {
                    { runCatching { am.cancel(listener) } }
                } else null
            }
        },
        tryOffloadIfIdle = {
            val classifier = loaded
            val elapsedMs = classifier?.maybeOffloadIfIdleMs(DEFAULT_IDLE_OFFLOAD_MS)
            if (classifier != null && elapsedMs != null) {
                cancelScreenOffOffload()
                appContextRef?.let { appCtx ->
                    DebugLog.info(
                        appCtx,
                        "AiModel",
                        "Auto-offloaded idle offline phishing ML weights after ${DEFAULT_IDLE_OFFLOAD_MS / 1000}s (offload#${classifier.offloadCount}, cache=${classifier.cacheSize}) in ${elapsedMs}ms"
                    )
                }
                true
            } else false
        },
        isWeightsLoaded = { loaded?.isWeightsLoaded == true },
        remainingIdleMs = { loaded?.remainingIdleMs(DEFAULT_IDLE_OFFLOAD_MS) ?: 0L }
    )

    private val screenOffController = ScreenOffOffloadController(
        scheduleTask = { delayMs, task ->
            val future = runCatching {
                idleScheduler.schedule(task, delayMs, TimeUnit.MILLISECONDS)
            }.getOrNull()
            future?.let { f -> { f.cancel(false) } }
        },
        isScreenInteractive = {
            val ctx = appContextRef
            (ctx?.getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isInteractive == true
        },
        performOffload = {
            offload(appContextRef, "screen_off")
        }
    )

    /** Current lifecycle verification state of the offline phishing model. */
    fun status(): Status = currentStatus

    /** True when model verification, loading, or inference failed. */
    fun isUnavailable(): Boolean = currentStatus == Status.UNAVAILABLE

    fun failureReason(): String? = failureReason

    /** True only while heavy ML weights are currently resident in RAM (false when offloaded). */
    fun isWeightsLoaded(): Boolean = loaded?.isWeightsLoaded == true

    /** Lock-free read for the DNS VPN packet hot path. Never blocks packet processing. */
    fun getIfLoaded(): PhishingDomainClassifier? =
        if (currentStatus == Status.READY) loaded else null

    fun bundleVersion(): String = loaded?.bundleVersion.orEmpty()

    /**
     * Reads `bundle_version` from `assets/ai_model/metadata.json` without waking heavy ML weights.
     * Returns an empty string when AI model assets are not bundled.
     */
    fun bundledVersion(c: Context): String {
        loaded?.bundleVersion?.takeIf { it.isNotBlank() }?.let { return it }
        cachedBundledVersion?.let { return it }
        val detected = runCatching {
            openBundledAsset(c.applicationContext, "metadata.json").use { input ->
                PhishingDomainClassifier.readBundleVersion(input)
            }
        }.getOrDefault("")
        cachedBundledVersion = detected
        return detected
    }

    /**
     * Initializes and verifies the offline phishing model asynchronously, including
     * SHA-256 verification and a real warmup inference before reporting READY.
     */
    private const val MAX_PRELOAD_WAITERS = 32
    private val preloadWaiters = ArrayList<() -> Unit>()

    fun preloadAsync(c: Context, onLoaded: (() -> Unit)? = null) {
        if (currentStatus == Status.READY || currentStatus == Status.UNAVAILABLE) {
            onLoaded?.invoke()
            return
        }
        val appCtx = c.applicationContext
        appContextRef = appCtx
        val shouldStartLoader = synchronized(preloadWaiters) {
            if (currentStatus == Status.READY || currentStatus == Status.UNAVAILABLE) {
                null
            } else {
                if (onLoaded != null && preloadWaiters.size < MAX_PRELOAD_WAITERS) {
                    preloadWaiters.add(onLoaded)
                }
                preloadStarted.compareAndSet(false, true)
            }
        }
        if (shouldStartLoader == null) {
            onLoaded?.invoke()
            return
        }
        if (!shouldStartLoader) return
        Thread({
            try {
                ensureReady(appCtx)
            } finally {
                val callbacks = synchronized(preloadWaiters) {
                    if (currentStatus == Status.LOADING) preloadStarted.set(false)
                    preloadWaiters.toList().also { preloadWaiters.clear() }
                }
                for (cb in callbacks) {
                    runCatching { cb() }
                }
            }
        }, "QALQON-AiModelInit").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY
        }.start()
    }

    /**
     * Ensures the offline phishing classifier is initialized, integrity-verified,
     * and warmed up with a real test prediction before returning it.
     */
    fun ensureReady(c: Context): PhishingDomainClassifier? {
        if (currentStatus == Status.READY) {
            loaded?.let { return it }
        }
        if (currentStatus == Status.UNAVAILABLE) return null
        val appCtx = c.applicationContext
        appContextRef = appCtx
        return synchronized(gate) {
            if (currentStatus == Status.READY) {
                loaded?.let { return@synchronized it }
            }
            if (currentStatus == Status.UNAVAILABLE) return@synchronized null
            val startMs = System.currentTimeMillis()
            val classifier = runCatching {
                PhishingDomainClassifier.load(
                    lazyLoad = true,
                    openMappedAsset = { fileName -> openMappedBundledAsset(appCtx, fileName) },
                    clockMs = SystemClock::elapsedRealtime
                ) { fileName ->
                    openBundledAsset(appCtx, fileName)
                }
            }.onFailure { err ->
                markUnavailableLocked(appCtx, "Failed initializing offline phishing AI model", err)
            }.getOrNull()
            if (classifier != null) {
                loaded = classifier
                lastLoggedLoadCount.set(classifier.loadCount)
                currentStatus = Status.READY
                failureReason = null
                val elapsed = System.currentTimeMillis() - startMs
                DebugLog.info(
                    appCtx,
                    "AiModel",
                    "Initialized lightweight offline phishing shell ${classifier.bundleVersion} (ORT ${classifier.ortVersion}, blocklist=${classifier.localBlocklistSize}, lazy weights) in ${elapsed}ms"
                )
            }
            classifier
        }
    }

    private fun tryMarkLoadLogged(loadNumber: Int): Boolean {
        while (true) {
            val prev = lastLoggedLoadCount.get()
            if (loadNumber <= prev) return false
            if (lastLoggedLoadCount.compareAndSet(prev, loadNumber)) return true
        }
    }

    /**
     * Ensures both the shell AND heavy ML weights are loaded in RAM, and arms the
     * automatic idle offload timer.
     */
    fun ensureLoaded(c: Context): PhishingDomainClassifier? {
        if (currentStatus == Status.UNAVAILABLE) return null
        val appCtx = c.applicationContext
        val classifier = ensureReady(appCtx) ?: return null
        if (!classifier.isWeightsLoaded) {
            val startEpoch = offloadEpoch.get()
            val loadResult = runCatching { classifier.loadWeightsDetailed() }
                .onFailure { err ->
                    markUnavailable(appCtx, "Failed loading offline phishing ML weights", err)
                }.getOrNull() ?: return null
            if (!classifier.isModelVerified) {
                markUnavailable(appCtx, "Offline phishing AI model failed integrity verification", null)
                return null
            }
            if (offloadEpoch.get() != startEpoch) {
                // An explicit offload (user_disabled / vpn_stopped) raced with this load.
                offload(appCtx, reason = "user_disabled_pending")
                return null
            }
            if (loadResult.loadedNow && classifier.isWeightsLoaded && tryMarkLoadLogged(loadResult.loadNumber)) {
                DebugLog.info(
                    appCtx,
                    "AiModel",
                    "Loaded offline phishing ML weights ${classifier.bundleVersion} (ORT ${classifier.ortVersion}, ${classifier.featureCount} features, load#${loadResult.loadNumber}) in ${loadResult.elapsedMs}ms"
                )
                scheduleIdleOffload(appCtx)
                return classifier
            }
        }
        touchActivity(appCtx)
        return classifier
    }

    /**
     * Evaluates a user-entered URL or domain (e.g. Link Check), checking local blocklist
     * and LRU cache before waking heavy ML weights, and arming idle offload if woken.
     */
    fun assess(c: Context, rawInput: String, profile: SensitivityProfile): Assessment? {
        if (currentStatus == Status.UNAVAILABLE) return null
        val appCtx = c.applicationContext
        val classifier = ensureReady(appCtx) ?: return null
        val prevLoadCount = classifier.loadCount
        val result = runCatching { classifier.assess(rawInput, profile) }
            .onFailure { err ->
                markUnavailable(appCtx, "Failed assessing domain with offline model", err)
            }.getOrNull()
        if (currentStatus == Status.UNAVAILABLE) return null
        if (classifier.isWeightsLoaded) {
            val newLoadCount = classifier.loadCount
            if (newLoadCount > prevLoadCount && tryMarkLoadLogged(newLoadCount)) {
                DebugLog.info(
                    appCtx,
                    "AiModel",
                    "Woke offline phishing ML weights ${classifier.bundleVersion} (load#$newLoadCount) in ${classifier.lastLoadMs}ms"
                )
                scheduleIdleOffload(appCtx)
            } else {
                touchActivity(appCtx)
            }
        }
        return result
    }

    private fun markUnavailable(appCtx: Context, message: String, err: Throwable?) {
        synchronized(gate) {
            markUnavailableLocked(appCtx, message, err)
        }
    }

    private fun markUnavailableLocked(appCtx: Context, message: String, err: Throwable?) {
        cancelIdleOffload()
        cancelScreenOffOffload()
        lastLoggedLoadCount.set(0)
        val prev = loaded
        loaded = null
        currentStatus = Status.UNAVAILABLE
        failureReason = err?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty()}" } ?: message
        runCatching { prev?.offload() }
        DebugLog.error(appCtx, "AiModel", message, err)
    }

    /** Refreshes the idle auto-offload countdown after a warm ML inference. */
    fun touchActivity(c: Context) {
        val classifier = loaded ?: return
        if (classifier.isWeightsLoaded) {
            classifier.touchAccess()
            if (!idleOffloadController.isArmed()) {
                scheduleIdleOffload(c.applicationContext)
            }
        }
    }

    /**
     * Schedules heavy ML weights to offload after [delayMs] of screen-off time.
     * Cancelled immediately if the screen turns back on before [delayMs] elapses.
     */
    fun scheduleScreenOffOffload(c: Context, delayMs: Long = SCREEN_OFF_OFFLOAD_MS) {
        val appCtx = c.applicationContext
        appContextRef = appCtx
        if (loaded?.isWeightsLoaded != true) {
            cancelScreenOffOffload()
            return
        }
        screenOffController.onScreenOff(delayMs)
    }

    /** Cancels any pending screen-off offload timer (e.g. when the screen wakes up). */
    fun cancelScreenOffOffload() {
        screenOffController.cancel()
    }

    /**
     * Immediately releases heavy ML weights from RAM while keeping metadata,
     * thresholds, local blocklist, and LRU prediction cache intact.
     */
    fun offload(c: Context?, reason: String = "manual"): Boolean {
        if (reason == "user_disabled" || reason == "vpn_stopped") {
            offloadEpoch.incrementAndGet()
        }
        cancelIdleOffload()
        cancelScreenOffOffload()
        val classifier = loaded ?: return false
        if (!classifier.isWeightsLoaded) return false
        val elapsed = classifier.offload()
        val appCtx = c?.applicationContext
        if (appCtx != null) {
            DebugLog.info(
                appCtx,
                "AiModel",
                "Offloaded offline phishing ML weights ($reason, offload#${classifier.offloadCount}, cache=${classifier.cacheSize}) in ${elapsed}ms"
            )
        }
        return true
    }

    /** Responds to Android ComponentCallbacks2 memory pressure notifications. */
    @Suppress("DEPRECATION")
    fun onTrimMemory(c: Context, level: Int, vpnActive: Boolean) {
        val shouldOffload = when {
            level in ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW..ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL -> true
            level >= ComponentCallbacks2.TRIM_MEMORY_MODERATE -> true
            level >= ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN && !vpnActive -> true
            else -> false
        }
        if (shouldOffload) {
            offload(c, reason = "trim_memory_$level")
        }
    }

    private fun scheduleIdleOffload(appCtx: Context, delayMs: Long = DEFAULT_IDLE_OFFLOAD_MS) {
        appContextRef = appCtx.applicationContext
        idleOffloadController.schedule(delayMs)
    }

    private fun cancelIdleOffload() {
        idleOffloadController.cancel()
    }

    /**
     * AGP mergeAssets may strip ".gz" when packaging assets. Try the compressed name first,
     * then fall back to the stripped filename (ModelJsonReader inspects GZIP magic bytes).
     */
    internal fun openBundledAsset(context: Context, fileName: String): InputStream {
        val primary = "$ASSET_DIR/$fileName"
        return try {
            context.assets.open(primary)
        } catch (e: FileNotFoundException) {
            if (fileName.endsWith(".gz")) {
                context.assets.open("$ASSET_DIR/${fileName.removeSuffix(".gz")}")
            } else {
                throw e
            }
        }
    }

    /**
     * Maps an uncompressed bundled AI asset read-only directly out of the APK via
     * [AssetManager.openFd] + [FileChannel.map], closing the file descriptor immediately
     * after creating the mapping.
     */
    // Cache a single read-only mmap per immutable asset so offload/reload cycles
    // never exhaust 32-bit virtual address space with duplicate mappings.
    private val mappedAssetCache = ConcurrentHashMap<String, ByteBuffer>()

    internal fun openMappedBundledAsset(context: Context, fileName: String): ByteBuffer {
        val path = "$ASSET_DIR/$fileName"
        mappedAssetCache[path]?.let { return it.duplicate() }
        val afd = context.assets.openFd(path)
        var stream: FileInputStream? = null
        val mapped = try {
            val startOffset = afd.startOffset
            val length = afd.declaredLength
            check(startOffset >= 0L && length > 0L) {
                "Invalid AssetFileDescriptor range ($startOffset, $length) for $path"
            }
            stream = afd.createInputStream()
            stream.channel.map(FileChannel.MapMode.READ_ONLY, startOffset, length)
        } finally {
            if (stream != null) {
                runCatching { stream.close() }
            } else {
                runCatching { afd.close() }
            }
        }
        val existing = mappedAssetCache.putIfAbsent(path, mapped)
        return (existing ?: mapped).duplicate()
    }
}
