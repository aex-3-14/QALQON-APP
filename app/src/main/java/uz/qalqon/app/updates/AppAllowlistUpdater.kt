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

/** Updatable list of additional browser/messenger package names for local DNS-only VPN routing.
 * Retained alongside the built-in BrowserPackages and MessengerPackages catalogs.
 */
object AppAllowlistUpdater {
    private const val SOURCE = "https://raw.githubusercontent.com/aex-3-14/QALQON-Allowlist/main/app-allowlist.txt"
    private const val MAX_BYTES = 500_000
    private val lock = Any()
    private val preloadStarted = AtomicBoolean(false)
    @Volatile private var cache: Set<String>? = null
    @Volatile private var cacheValid: Boolean = false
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
    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("qalqon_app_allowlist", Context.MODE_PRIVATE)
    private fun file(c: Context) = File(c.applicationContext.filesDir, "vpn-app-allowlist.txt")
    fun count(c: Context) = active(c).size
    fun hasValidSnapshot(c: Context): Boolean {
        active(c)
        return cacheValid && file(c).isFile && prefs(c).getString("sha256", "").orEmpty().isNotEmpty()
    }
    fun lastCheck(c: Context) = prefs(c).getLong("last_check", 0L)
    fun lastError(c: Context) = prefs(c).getString("last_error", "").orEmpty()

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun active(c: Context): Set<String> {
        cache?.let { return it }
        return synchronized(lock) {
            cache ?: run {
                var valid = false
                val parsed = runCatching {
                    val bytes = AtomicFile(file(c)).openRead().use { input ->
                        val output = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            require(output.size() + n <= MAX_BYTES) { "Cached app allowlist too large" }
                            output.write(buffer, 0, n)
                        }
                        output.toByteArray()
                    }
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

    @Synchronized fun checkNow(c: Context, manual: Boolean = false): String {
        if (!manual && (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c))) return ThreatUpdater.DEFERRED
        if (ThreatUpdater.isAppInCooldown(c)) return ThreatUpdater.DEFERRED
        val hadValidSnapshot = hasValidSnapshot(c)
        val freshFor = if (manual) ThreatUpdater.MANUAL_INTERVAL_MS else ThreatUpdater.PERIODIC_FRESH_MS
        if (hadValidSnapshot && System.currentTimeMillis() - lastCheck(c) in 0L until freshFor) return "Recently checked"
        if (!manual) {
            if (!ThreatUpdater.hasActiveInternet(c)) return ThreatUpdater.OFFLINE
            if (!ThreatUpdater.tryReserveAutoAttempt(c, "app")) return ThreatUpdater.DEFERRED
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
                ThreatUpdater.recordFeedResult(c, "app", failed = false, missingRemote = false)
                return "Not modified (ETag)"
            }
            if (code == 429 || code == 503) {
                retryAfterSec = ThreatUpdater.retryAfterSeconds(conn.getHeaderField("Retry-After"), System.currentTimeMillis())
            }
            require(code == 200) { "GitHub HTTP $code" }
            require(conn.contentLengthLong <= MAX_BYTES || conn.contentLengthLong == -1L) { "App allowlist too large" }
            val body = conn.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    require(output.size() + n <= MAX_BYTES) { "App allowlist too large" }
                    output.write(buffer, 0, n)
                }
                output.toByteArray()
            }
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
                History.append(c, "QALQON VPN app allowlist", "UPDATED",
                    "Updated ${packages.size} online protected apps")
            } else {
                prefs(c).edit().putLong("last_check", System.currentTimeMillis())
                    .putString("etag", newEtag).putString("sha256", sha)
                    .putInt("count", packages.size).remove("last_error").commit()
            }
            DebugLog.info(c, "AppAllowlist",
                "${if (changed) "Updated" else "Unchanged"} ${packages.size} online apps; $duplicates duplicate lines ignored")
            ThreatUpdater.recordFeedResult(c, "app", failed = false, missingRemote = false)
            if (changed) "Updated ${packages.size} apps" else "Same SHA-256; no rewrite"
        } catch (e: Exception) {
            if (e is java.io.IOException && !ThreatUpdater.hasActiveInternet(c)) {
                if (!manual) {
                    DebugLog.info(c, "AppAllowlist", "No active internet during check; deferring until connection returns")
                    return ThreatUpdater.OFFLINE
                }
                val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
                prefs(c).edit().putString("last_error", error).apply()
                DebugLog.error(c, "AppAllowlist", "Manual GitHub check failed while offline; last known-good app list retained", e)
                return "App allowlist check failed: $error"
            }
            ThreatUpdater.recordFeedResult(c, "app", failed = true,
                missingRemote = e.message in setOf("GitHub HTTP 404", "GitHub HTTP 410"), retryAfterSec = retryAfterSec)
            val error = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(80)}"
            prefs(c).edit().putString("last_error", error).apply()
            DebugLog.error(c, "AppAllowlist", "GitHub check failed; last known-good app list retained", e)
            "App allowlist check failed: $error"
        } finally { conn?.disconnect() }
    }
}
