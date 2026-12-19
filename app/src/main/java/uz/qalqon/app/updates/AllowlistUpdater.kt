package uz.qalqon.app.updates

import android.content.Context
import android.util.AtomicFile
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.core.History
import java.io.File
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

/** Original QALQON implementation; does not embed code from the public AGPL example repo.
 * A conditional GET is a network request; 304 avoids transferring the body.
 */
object AllowlistUpdater {
    private const val SOURCE = "https://raw.githubusercontent.com/aex-3-14/QALQON-Allowlist/main/allowlist.txt"
    private const val MAX_BYTES = 1_500_000
    private val lock = Any()
    private val preloadStarted = AtomicBoolean(false)
    @Volatile private var cache: Set<String>? = null
    fun preloadAsync(c: Context) {
        if (cache != null || !preloadStarted.compareAndSet(false, true)) return
        val appCtx = c.applicationContext
        Thread({
            try {
                runCatching { active(appCtx) }
            } finally {
                if (cache == null) preloadStarted.set(false)
            }
        }, "QALQON-AllowlistPreload").apply {
            isDaemon = true
            priority = Thread.MIN_PRIORITY
        }.start()
    }
    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("qalqon_allowlist", Context.MODE_PRIVATE)
    private fun file(c: Context) = File(c.applicationContext.filesDir, "dns-allowlist.txt")
    fun count(c: Context) = active(c).size
    fun hasValidSnapshot(c: Context): Boolean = file(c).isFile && active(c).isNotEmpty()
    fun lastCheck(c: Context) = prefs(c).getLong("last_check", 0L)
    fun lastError(c: Context) = prefs(c).getString("last_error", "").orEmpty()

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun active(c: Context): Set<String> {
        cache?.let { return it }
        return synchronized(lock) {
            cache ?: runCatching {
                // AtomicFile.openRead also recovers a previously interrupted atomic update.
                val bytes = AtomicFile(file(c)).openRead().use { input ->
                    val output = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        require(output.size() + n <= MAX_BYTES) { "Cached allowlist too large" }
                        output.write(buffer, 0, n)
                    }
                    output.toByteArray()
                }
                val checksum = prefs(c).getString("sha256", "").orEmpty()
                if (checksum.isEmpty() || checksum != sha(bytes)) emptySet()
                else AllowlistCodec.parse(String(bytes, Charsets.UTF_8))
            }.getOrDefault(emptySet()).also { cache = it }
        }
    }
    /** Strictly exact domain/subdomain match; never a substring match. */
    fun contains(c: Context, domain: String): Boolean {
        val list = active(c)
        if (list.isEmpty()) return true // no known-good list: fail open and indicate unavailable in UI
        return AllowlistCodec.matches(list, domain)
    }

    @Synchronized fun checkNow(c: Context, manual: Boolean = false): String {
        if (!manual && (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c))) return ThreatUpdater.DEFERRED
        if (ThreatUpdater.isFeedBlockedForCheck(c, "dns", manual)) return ThreatUpdater.DEFERRED
        val hadValidSnapshot = hasValidSnapshot(c)
        val freshFor = if (manual) ThreatUpdater.MANUAL_INTERVAL_MS else ThreatUpdater.PERIODIC_FRESH_MS
        if (hadValidSnapshot && System.currentTimeMillis() - lastCheck(c) in 0L until freshFor) return "Recently checked"
        if (!manual) {
            if (!ThreatUpdater.hasActiveInternet(c)) return ThreatUpdater.OFFLINE
            if (!ThreatUpdater.tryReserveAutoAttempt(c, "dns")) return ThreatUpdater.DEFERRED
        }
        var conn: HttpsURLConnection? = null
        var retryAfterSec = 0L
        return try {
            val current = if (hadValidSnapshot) prefs(c).getString("etag", "").orEmpty() else ""
            val endpoint = URL(SOURCE)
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
                ThreatUpdater.recordFeedResult(c, "dns", failed = false, missingRemote = false)
                return "Not modified (ETag)"
            }
            if (code == 429 || code == 503) {
                retryAfterSec = ThreatUpdater.retryAfterSeconds(conn.getHeaderField("Retry-After"), System.currentTimeMillis())
            }
            require(code == 200) { "GitHub HTTP $code" }
            require(conn.contentLengthLong <= MAX_BYTES || conn.contentLengthLong == -1L) { "Allowlist too large" }
            val body = conn.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    require(output.size() + n <= MAX_BYTES) { "Allowlist too large" }
                    output.write(buffer, 0, n)
                }
                output.toByteArray()
            }
            val raw = String(body, Charsets.UTF_8)
            val domains = AllowlistCodec.parse(raw)
            val duplicates = raw.removePrefix("\uFEFF").lineSequence().map { it.trim() }
                .count { it.isNotEmpty() && !it.startsWith('#') } - domains.size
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
                        cache = domains
                        prefs(c).edit().putLong("last_check", System.currentTimeMillis())
                            .putString("etag", newEtag).putString("sha256", sha)
                            .putInt("count", domains.size).remove("last_error").commit()
                    } catch (e: Exception) {
                        out?.let { atomic.failWrite(it) }
                        throw e
                    }
                }
                History.append(c, "QALQON DNS allowlist", "UPDATED", "Updated ${domains.size} approved domains")
            } else {
                prefs(c).edit().putLong("last_check", System.currentTimeMillis())
                    .putString("etag", newEtag).putString("sha256", sha)
                    .putInt("count", domains.size).remove("last_error").commit()
            }
            DebugLog.info(c, "Allowlist", "${if (changed) "Updated" else "Unchanged"} ${domains.size} domains; $duplicates duplicate lines ignored")
            ThreatUpdater.recordFeedResult(c, "dns", failed = false, missingRemote = false)
            if (changed) "Updated ${domains.size} domains" else "Same SHA-256; no rewrite"
        } catch (e: Exception) {
            // Stale or invalid data cannot replace last known-good file.
            val offline = e is java.io.IOException && !ThreatUpdater.hasActiveInternet(c)
            if (offline || e is java.net.UnknownHostException) {
                val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
                if (!manual) {
                    val reason = if (offline) "No active internet" else "DNS resolution failed ($error)"
                    DebugLog.info(c, "Allowlist", "$reason during check; deferring until connection returns")
                    return ThreatUpdater.OFFLINE
                }
                prefs(c).edit().putString("last_error", error).apply()
                val reason = if (offline) "while offline" else "($error)"
                DebugLog.error(c, "Allowlist", "Manual GitHub check failed $reason; last known-good list retained", e)
                return "Allowlist check failed: $error"
            }
            ThreatUpdater.recordFeedResult(c, "dns", failed = true,
                missingRemote = e.message in setOf("GitHub HTTP 404", "GitHub HTTP 410"), retryAfterSec = retryAfterSec)
            val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
            prefs(c).edit().putString("last_error", error).apply()
            DebugLog.error(c, "Allowlist", "GitHub check failed; last known-good list retained", e)
            "Allowlist check failed: $error"
        } finally { conn?.disconnect() }
    }
}
