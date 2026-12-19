package uz.qalqon.app.updates

import android.content.ComponentCallbacks2
import android.content.Context
import uz.qalqon.app.core.DebugLog
import java.io.File
import java.io.FileNotFoundException
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Dual offline threat database backed by sorted 32-byte-per-hash in-memory indexes:
 *   - `assets/builtin_hashes.txt` (Droidware Android malware SHA-256 dataset)
 *   - `assets/apk_hashes.jsonl.gz` (MalwareBazaar compressed JSONL dataset, decompressed
 *     in small 8 KiB chunks in memory via GZIPInputStream; never extracted to disk)
 *
 * Preloaded once in the background before the first scan and queried via O(log N)
 * binary search (~4.1 MiB RAM total for both datasets).
 */
object ThreatStore {
    const val DROIDWARE_ASSET = "builtin_hashes.txt"
    const val MALWAREBAZAAR_ASSET = "apk_hashes.jsonl.gz"
    const val MALWAREBAZAAR_ASSET_UNPACKED = "apk_hashes.jsonl"
    const val BUNDLED_DB_REVISION = 101_20261127L
    const val MALWAREBAZAAR_ATTRIBUTION =
        "Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission."

    private const val META_PREFS = "qalqon_bundled_db_meta"
    private const val LEGACY_SYNC_PREFS = "qalqon_db_sync"
    private const val LEGACY_UPDATES_PREFS = "updates"

    enum class MatchSource { NONE, DROIDWARE, MALWAREBAZAAR, BOTH }

    data class LoadedDatabases(
        val droidware: CompactHashIndex,
        val malwareBazaar: CompactHashIndex,
        val uniqueTotal: Int = droidware.countUniqueCombined(malwareBazaar)
    )

    private const val MAX_PRELOAD_WAITERS = 32
    private val gate = Any()
    private val preloadStarted = AtomicBoolean(false)
    private val isLoading = AtomicBoolean(false)
    private val preloadWaiters = ArrayList<() -> Unit>()

    @Suppress("DEPRECATION")
    fun onTrimMemory(level: Int): Boolean {
        // TRIM_MEMORY_UI_HIDDEN (20) is numerically higher than TRIM_MEMORY_RUNNING_CRITICAL (15),
        // so check running-critical explicitly to avoid unloading ThreatDB when merely backgrounding.
        val shouldUnload = level == ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL ||
            level >= ComponentCallbacks2.TRIM_MEMORY_MODERATE
        return if (shouldUnload) unload() else false
    }

    /** Releases the ~4 MiB in-memory hash index when idle so low-RAM phones can reclaim memory. */
    fun unload(): Boolean {
        if (isLoading.get() || loaded == null) return false
        loaded = null
        synchronized(preloadWaiters) {
            if (loaded == null && !isLoading.get()) preloadStarted.set(false)
        }
        return true
    }

    @Volatile private var loaded: LoadedDatabases? = null
    @Volatile private var legacyCleaned = false

    private fun metaPrefs(c: Context) =
        c.applicationContext.getSharedPreferences(META_PREFS, Context.MODE_PRIVATE)

    fun validHash(value: String): Boolean = HashFileCodec.isHash(value)

    fun isLoaded(): Boolean = loaded != null

    /**
     * Cleans up obsolete online-database SQLite files, staging artifacts, and legacy API key preferences
     * left behind by earlier app versions.
     */
    fun ensure(c: Context) {
        if (legacyCleaned) return
        synchronized(gate) {
            if (legacyCleaned) return
            val context = c.applicationContext

            val dbFile = context.getDatabasePath("malware_hashes.db")
            for (candidate in listOf(
                dbFile,
                File(dbFile.path + "-wal"),
                File(dbFile.path + "-shm"),
                File(dbFile.path + "-journal"),
                File(dbFile.parentFile, "malware_hashes.db.gz.tmp"),
                File(dbFile.parentFile, "malware_hashes.db.tmp")
            )) {
                runCatching { if (candidate.exists()) candidate.delete() }
            }

            val oldDir = File(context.filesDir, "database")
            if (oldDir.isDirectory) {
                val obsoleteNames = listOf(
                    "downloaded_apk_hashes.txt",
                    "downloaded_apk_hashes.txt.new",
                    "downloaded_apk_hashes.txt.bak",
                    "apk_hashes.txt",
                    "lookup.sqlite",
                    "lookup-building.sqlite",
                    "delta-staging.sqlite",
                    "delta-staging.txt",
                    "full-staging.txt"
                )
                for (name in obsoleteNames) {
                    val f = File(oldDir, name)
                    runCatching {
                        f.delete()
                        File(f.path + "-journal").delete()
                        File(f.path + "-wal").delete()
                        File(f.path + "-shm").delete()
                    }
                }
                if (oldDir.listFiles()?.isEmpty() == true) {
                    runCatching { oldDir.delete() }
                }
            }

            runCatching {
                context.getSharedPreferences(LEGACY_SYNC_PREFS, Context.MODE_PRIVATE)
                    .edit().clear().apply()
            }
            runCatching {
                context.getSharedPreferences(LEGACY_UPDATES_PREFS, Context.MODE_PRIVATE)
                    .edit().remove("mb_auth_key").apply()
            }
            legacyCleaned = true
        }
    }

    /**
     * Preloads both offline hash indexes once on a low-priority background thread
     * before the first scan starts. Safe to call repeatedly.
     */
    fun preloadAsync(c: Context, onLoaded: (() -> Unit)? = null) {
        if (loaded != null) {
            onLoaded?.invoke()
            return
        }
        val appCtx = c.applicationContext
        val shouldStartLoader = synchronized(preloadWaiters) {
            if (loaded != null) {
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
                ensureLoaded(appCtx)
            } finally {
                val callbacks = synchronized(preloadWaiters) {
                    if (loaded == null) preloadStarted.set(false)
                    preloadWaiters.toList().also { preloadWaiters.clear() }
                }
                for (cb in callbacks) {
                    runCatching { cb() }
                }
            }
        }, "QALQON-HashIndexLoad").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY
        }.start()
    }

    /** Loads both bundled offline threat indexes once and caches them in memory. */
    fun ensureLoaded(c: Context): LoadedDatabases {
        loaded?.let { return it }
        val context = c.applicationContext
        ensure(context)
        return synchronized(gate) {
            loaded?.let { return@synchronized it }
            isLoading.set(true)
            try {
                val droidware = loadAssetIndex(context, DROIDWARE_ASSET, initialCapacity = 124_685, required = true)
                val malwareBazaar = loadMalwareBazaarAsset(context)
                if (droidware == null || malwareBazaar == null) {
                    // Transient I/O error: do not permanently cache an empty database or overwrite counts.
                    return@synchronized LoadedDatabases(
                        droidware ?: CompactHashIndex.EMPTY,
                        malwareBazaar ?: CompactHashIndex.EMPTY
                    )
                }
                val uniqueTotal = droidware.countUniqueCombined(malwareBazaar)
                val result = LoadedDatabases(droidware, malwareBazaar, uniqueTotal)
                loaded = result

                metaPrefs(context).edit()
                    .putLong("revision", BUNDLED_DB_REVISION)
                    .putInt("droidware_count", droidware.size)
                    .putInt("malwarebazaar_count", malwareBazaar.size)
                    .putInt("unique_total_count", uniqueTotal)
                    .apply()

                val totalBytes = droidware.memoryBytes() + malwareBazaar.memoryBytes()
                val totalMiB = String.format(Locale.US, "%.2f", totalBytes / (1024.0 * 1024.0))
                DebugLog.info(
                    context,
                    "ThreatDB",
                    "Loaded offline indexes: droidware=${droidware.size}, malwarebazaar=${malwareBazaar.size}, unique=$uniqueTotal ($totalMiB MiB RAM)"
                )
                result
            } finally {
                isLoading.set(false)
            }
        }
    }

    /**
     * Android Gradle Plugin's mergeAssets strips ".gz" and may decompress apk_hashes.jsonl.gz
     * into assets/apk_hashes.jsonl during release packaging. Check the compressed filename first
     * and fall back to the stripped filename (loadAuto inspects actual GZIP magic bytes).
     */
    private fun loadMalwareBazaarAsset(context: Context): CompactHashIndex? {
        for (candidate in listOf(MALWAREBAZAAR_ASSET, MALWAREBAZAAR_ASSET_UNPACKED)) {
            try {
                context.assets.open(candidate).use { stream ->
                    return CompactHashIndex.loadAuto(candidate, stream, initialCapacity = 16_384)
                }
            } catch (_: FileNotFoundException) {
                // Try the next candidate filename.
            } catch (e: Exception) {
                DebugLog.error(context, "ThreatDB", "Failed loading asset $candidate", e)
                return null
            }
        }
        // Public open-source builds exclude MalwareBazaar assets per abuse.ch terms.
        DebugLog.info(context, "ThreatDB", "Optional MalwareBazaar asset not bundled in this build")
        return CompactHashIndex.EMPTY
    }

    private fun loadAssetIndex(
        context: Context,
        assetName: String,
        initialCapacity: Int,
        required: Boolean
    ): CompactHashIndex? {
        return try {
            context.assets.open(assetName).use { stream ->
                CompactHashIndex.loadAuto(assetName, stream, initialCapacity)
            }
        } catch (_: FileNotFoundException) {
            if (!required) {
                // Public open-source builds exclude apk_hashes.jsonl.gz per MalwareBazaar terms.
                DebugLog.info(context, "ThreatDB", "Optional asset $assetName not bundled in this build")
                CompactHashIndex.EMPTY
            } else {
                DebugLog.error(context, "ThreatDB", "Required asset $assetName not found")
                null
            }
        } catch (e: Exception) {
            DebugLog.error(context, "ThreatDB", "Failed loading asset $assetName", e)
            null
        }
    }

    fun match(c: Context, sha: String): MatchSource {
        val h = sha.lowercase(Locale.ROOT)
        if (!validHash(h)) return MatchSource.NONE
        val dbs = ensureLoaded(c)
        val inDroidware = dbs.droidware.contains(h)
        val inMalwareBazaar = dbs.malwareBazaar.contains(h)
        return when {
            inDroidware && inMalwareBazaar -> MatchSource.BOTH
            inDroidware -> MatchSource.DROIDWARE
            inMalwareBazaar -> MatchSource.MALWAREBAZAAR
            else -> MatchSource.NONE
        }
    }

    /** Non-blocking count suitable for UI rendering. */
    fun droidwareCount(c: Context): Int {
        loaded?.let { return it.droidware.size }
        val prefs = metaPrefs(c)
        return if (prefs.getLong("revision", 0L) == BUNDLED_DB_REVISION) {
            prefs.getInt("droidware_count", 0)
        } else 0
    }

    /** Non-blocking count suitable for UI rendering. */
    fun malwareBazaarCount(c: Context): Int {
        loaded?.let { return it.malwareBazaar.size }
        val prefs = metaPrefs(c)
        return if (prefs.getLong("revision", 0L) == BUNDLED_DB_REVISION) {
            prefs.getInt("malwarebazaar_count", 0)
        } else 0
    }

    fun totalBundledCount(c: Context): Int {
        loaded?.let { return it.uniqueTotal }
        val prefs = metaPrefs(c)
        if (prefs.getLong("revision", 0L) == BUNDLED_DB_REVISION) {
            val unique = prefs.getInt("unique_total_count", -1)
            if (unique >= 0) return unique
        }
        return droidwareCount(c) + malwareBazaarCount(c)
    }

    fun revision(c: Context): Long = BUNDLED_DB_REVISION
}
