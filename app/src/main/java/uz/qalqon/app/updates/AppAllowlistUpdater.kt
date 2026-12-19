package uz.qalqon.app.updates

import android.content.Context
import android.content.Intent
import android.util.AtomicFile
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AppAllowlistUpdater.Status
import uz.qalqon.app.vpn.ProtectedPackages
import java.io.File
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

/** Each source has its own snapshot, validator, retry budget and freshness clock. */
internal object AppAllowlistUpdater {
    const val ACTION_CHANGED = "uz.qalqon.security.APP_LISTS_CHANGED"
    private const val BASE = "https://raw.githubusercontent.com/aex-3-14/QALQON-Allowlist/main/"
    private val browser = PackageFeed("browser", BASE + "browser-allowlist.txt")
    private val messenger = PackageFeed("messenger", BASE + "messenger-allowlist.txt")
    private val feeds = listOf(browser, messenger)
    private val preloadStarted = AtomicBoolean(false)
    private val catalogLock = Any()
    @Volatile private var cache: ProtectedPackages? = null

    fun active(c: Context): ProtectedPackages = cache ?: synchronized(catalogLock) {
        cache ?: ProtectedPackages(browser.active(c), messenger.active(c)).also { cache = it }
    }

    fun count(c: Context) = active(c).additionalCount
    fun hasValidSnapshot(c: Context) = feeds.all { it.hasValidSnapshot(c) }
    fun lastCheck(c: Context) = feeds.maxOf { it.lastCheck(c) }
    fun lastError(c: Context) = feeds.firstNotNullOfOrNull { it.lastError(c).ifBlank { null } }.orEmpty()
    fun nextRetryDelayMillis(c: Context, now: Long): Long = feeds
        .filterNot { it.hasValidSnapshot(c) }
        .minOfOrNull { (ThreatUpdater.nextAllowedAt(c, it.key) - now).coerceAtLeast(0L) } ?: Long.MAX_VALUE

    enum class Status { UPDATED, UNCHANGED, FAILED, DEFERRED, OFFLINE }

    @Synchronized
    fun checkNow(c: Context, manual: Boolean = false): Set<Status> {
        // Readers keep the previous catalog until both independent checks finish.
        active(c)
        val results = mutableSetOf<Status>()
        for (feed in feeds) {
            val status = feed.checkNow(c, manual)
            results.add(status)
            if (!manual && status == Status.OFFLINE) break
        }
        if (Status.UPDATED in results) {
            synchronized(catalogLock) {
                cache = ProtectedPackages(browser.active(c), messenger.active(c))
            }
            c.sendBroadcast(Intent(ACTION_CHANGED).setPackage(c.packageName))
        }
        return results
    }

    fun preloadAsync(c: Context) {
        if (cache != null || !preloadStarted.compareAndSet(false, true)) return
        val appCtx = c.applicationContext
        Thread({
            try {
                runCatching { active(appCtx) }
            } finally {
                if (cache == null) preloadStarted.set(false)
            }
        }, "QALQON-AppAllowlistPreload").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY
        }.start()
    }
}

private class PackageFeed(val key: String, private val source: String) {
    private companion object { const val MAX_BYTES = 500_000 }
    private val lock = Any()
    @Volatile private var cache: Set<String>? = null
    @Volatile private var cacheValid = false

    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("qalqon_${key}_allowlist", Context.MODE_PRIVATE)
    private fun file(c: Context) = File(c.applicationContext.filesDir, "vpn-$key-allowlist.txt")
    fun hasValidSnapshot(c: Context): Boolean {
        active(c)
        return cacheValid && file(c).isFile && prefs(c).getString("sha256", "").orEmpty().isNotEmpty()
    }
    fun lastCheck(c: Context) = prefs(c).getLong("last_check", 0L)
    fun lastError(c: Context) = prefs(c).getString("last_error", "").orEmpty()

    private fun readLimited(input: java.io.InputStream): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) return output.toByteArray()
            require(output.size() + n <= MAX_BYTES) { "App allowlist too large" }
            output.write(buffer, 0, n)
        }
    }

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun active(c: Context): Set<String> {
        cache?.let { return it }
        return synchronized(lock) {
            cache ?: run {
                var valid = false
                val parsed = runCatching {
                    val bytes = AtomicFile(file(c)).openRead().use(::readLimited)
                    val checksum = prefs(c).getString("sha256", "").orEmpty()
                    if (checksum.isEmpty() || checksum != sha(bytes)) {
                        emptySet()
                    } else {
                        val set = AppAllowlistCodec.parse(String(bytes, Charsets.UTF_8))
                        valid = true
                        set
                    }
                }.getOrDefault(emptySet())
                cacheValid = valid
                cache = parsed
                parsed
            }
        }
    }

    fun checkNow(c: Context, manual: Boolean): Status {
        if (!manual && (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c))) return Status.DEFERRED
        if (ThreatUpdater.isFeedBlockedForCheck(c, key, manual)) return Status.DEFERRED
        val hadValidSnapshot = hasValidSnapshot(c)
        val freshFor = if (manual) ThreatUpdater.MANUAL_INTERVAL_MS else ThreatUpdater.PERIODIC_FRESH_MS
        if (hadValidSnapshot && System.currentTimeMillis() - lastCheck(c) in 0L until freshFor) return Status.UNCHANGED
        if (!manual) {
            if (!ThreatUpdater.hasActiveInternet(c)) return Status.OFFLINE
            if (!ThreatUpdater.tryReserveAutoAttempt(c, key)) return Status.DEFERRED
        }
        var conn: HttpsURLConnection? = null
        var retryAfterSec = 0L
        return try {
            val current = if (hadValidSnapshot) prefs(c).getString("etag", "").orEmpty() else ""
            val endpoint = URL(source)
            require(endpoint.protocol == "https") { "HTTPS required" }
            conn = (endpoint.openConnection(Proxy.NO_PROXY) as HttpsURLConnection).apply {
                connectTimeout = 9000
                readTimeout = 16000
                instanceFollowRedirects = false
                setRequestProperty("Accept", "text/plain")
                setRequestProperty("Accept-Encoding", "identity")
                setRequestProperty("Connection", "close")
                setRequestProperty("User-Agent", "QALQON/${BuildConfig.VERSION_NAME}")
                if (current.isNotBlank() && file(c).isFile) setRequestProperty("If-None-Match", current)
            }
            val code = conn.responseCode
            if (code == 304 && hadValidSnapshot) {
                prefs(c).edit().putLong("last_check", System.currentTimeMillis()).remove("last_error").apply()
                ThreatUpdater.recordFeedResult(c, key, failed = false, missingRemote = false)
                return Status.UNCHANGED
            }
            if (code == 429 || code == 503) {
                retryAfterSec = ThreatUpdater.retryAfterSeconds(conn.getHeaderField("Retry-After"), System.currentTimeMillis())
            }
            require(code == 200) { "GitHub HTTP $code" }
            require(conn.contentLengthLong <= MAX_BYTES || conn.contentLengthLong == -1L) { "App allowlist too large" }
            val body = conn.inputStream.use(::readLimited)
            val raw = String(body, Charsets.UTF_8)
            val packages = AppAllowlistCodec.parse(raw)
            val nonEmpty = raw.removePrefix("\uFEFF").lineSequence().map { it.substringBefore('#').trim() }.count { it.isNotEmpty() }
            val duplicates = nonEmpty - packages.size
            val sha = sha(body)
            val newEtag = conn.getHeaderField("ETag").orEmpty().take(200)
            val changed = sha != prefs(c).getString("sha256", "") || !hadValidSnapshot || !file(c).isFile
            if (changed) {
                synchronized(lock) {
                    val target = file(c)
                    val atomic = AtomicFile(target)
                    var out: java.io.FileOutputStream? = null
                    try {
                        out = atomic.startWrite()
                        out.write(body)
                        atomic.finishWrite(out)
                        out = null
                        cache = packages
                        cacheValid = true
                        prefs(c).edit().putLong("last_check", System.currentTimeMillis())
                            .putString("etag", newEtag).putString("sha256", sha)
                            .putInt("count", packages.size).remove("last_error").commit()
                    } catch (e: Exception) {
                        out?.let { atomic.failWrite(it) }
                        throw e
                    }
                }
                History.append(c, "QALQON VPN $key allowlist", "UPDATED",
                    "Updated ${packages.size} online protected apps")
            } else {
                prefs(c).edit().putLong("last_check", System.currentTimeMillis())
                    .putString("etag", newEtag).putString("sha256", sha)
                    .putInt("count", packages.size).remove("last_error").commit()
            }
            DebugLog.info(c, "AppAllowlist/$key",
                "${if (changed) "Updated" else "Unchanged"} ${packages.size} online apps; $duplicates duplicate lines ignored")
            ThreatUpdater.recordFeedResult(c, key, failed = false, missingRemote = false)
            if (changed) Status.UPDATED else Status.UNCHANGED
        } catch (e: Exception) {
            val offline = e is java.io.IOException && !ThreatUpdater.hasActiveInternet(c)
            if (offline || e is java.net.UnknownHostException) {
                val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
                if (!manual) {
                    val reason = if (offline) "No active internet" else "DNS resolution failed ($error)"
                    DebugLog.info(c, "AppAllowlist/$key", "$reason during check; deferring until connection returns")
                    return Status.OFFLINE
                }
                prefs(c).edit().putString("last_error", error).apply()
                val reason = if (offline) "while offline" else "($error)"
                DebugLog.error(c, "AppAllowlist/$key", "Manual GitHub check failed $reason; last known-good app list retained", e)
                return Status.FAILED
            }
            ThreatUpdater.recordFeedResult(c, key, failed = true,
                missingRemote = e.message in setOf("GitHub HTTP 404", "GitHub HTTP 410"), retryAfterSec = retryAfterSec)
            val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
            prefs(c).edit().putString("last_error", error).apply()
            DebugLog.error(c, "AppAllowlist/$key", "GitHub check failed; last known-good app list retained", e)
            Status.FAILED
        } finally { conn?.disconnect() }
    }
}
