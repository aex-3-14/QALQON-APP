package uz.qalqon.app.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import uz.qalqon.app.updates.ThreatStore
import org.json.JSONObject

/** On-device results from an ACTUAL installed-APK scan; never guesses from an app's name. */
object AppVerdictStore {
    private const val PREFS = "installed_app_report"
    private const val KEY = "apps_v2"
    internal const val MAX_ENTRIES = 2000
    @Volatile private var cachedRaw: String? = null
    @Volatile private var cachedList: List<Entry> = emptyList()
    data class InstallSourceSnapshot(
        val installing: String?,
        val initiating: String?,
        val originating: String?
    )
    data class Entry(val pkg: String, val name: String, val verdict: Verdict,
                     val playSource: Boolean, val reason: String, val updateTime: Long,
                     val checkedAt: Long, val inspected: Boolean, val dbRevision: Long,
                     val systemApp: Boolean = false,
                     val coverage: ScanCoverage = ScanCoverage.PARTIAL,
                     val sourceStore: String = "",
                     val versionCode: Long = -1L,
                     val versionName: String = "") {
        /** Official store attribution is provenance, not a malware certificate. */
        val group: String get() = when {
            verdict == Verdict.MALICIOUS -> "malicious"
            systemApp -> "system"
            // Old stored heuristic findings must not put official-store apps in
            // Risky/Dangerous before the first new hash-only scan completes.
            playSource -> "play"
            verdict == Verdict.SUSPICIOUS && reason.startsWith("High-risk:") -> "malicious"
            reason.startsWith("Overlay permission requested") -> "review"
            verdict == Verdict.SUSPICIOUS -> "suspicious"
            verdict == Verdict.CLEAN -> "trusted"
            !inspected -> "unknown"
            else -> "risky"
        }
    }

    private fun prefs(c: Context) = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private fun json(e: Entry) = JSONObject().put("pkg", e.pkg).put("name", e.name)
        .put("verdict", e.verdict.name).put("play", e.playSource)
        .put("reason", e.reason).put("modified", e.updateTime).put("time", e.checkedAt)
        .put("inspected", e.inspected).put("revision", e.dbRevision)
        .put("system", e.systemApp).put("coverage", e.coverage.name)
        .put("store", e.sourceStore)
        .put("version_code", e.versionCode)
        .put("version_name", e.versionName)

    @Suppress("DEPRECATION")
    fun packageVersionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    fun installSourceSnapshot(c: Context, pkg: String): InstallSourceSnapshot = runCatching {
        val pm = c.packageManager
        if (Build.VERSION.SDK_INT >= 30) {
            val source = pm.getInstallSourceInfo(pkg)
            InstallSourceSnapshot(
                installing = source.installingPackageName,
                initiating = source.initiatingPackageName,
                originating = source.originatingPackageName
            )
        } else {
            @Suppress("DEPRECATION")
            InstallSourceSnapshot(pm.getInstallerPackageName(pkg), null, null)
        }
    }.getOrDefault(InstallSourceSnapshot(null, null, null))

    fun isSystemApp(flags: Int): Boolean =
        (flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0

    fun isVerifiedSystemStore(
        c: Context,
        installerPkg: String?,
        cache: MutableMap<String, Boolean>? = null
    ): Boolean {
        val pkg = installerPkg?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (OfficialAppStores.exactStoreName(pkg) == null) return false
        cache?.get(pkg)?.let { return it }
        val pm = c.packageManager
        val verified = runCatching {
            val info = if (Build.VERSION.SDK_INT >= 33) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            isSystemApp(info.flags)
        }.getOrDefault(false)
        cache?.put(pkg, verified)
        return verified
    }

    fun officialStoreName(
        c: Context,
        pkg: String,
        verifiedStoreCache: MutableMap<String, Boolean>? = null
    ): String? {
        val pm = c.packageManager
        val verifier: (String) -> Boolean = { installer ->
            isVerifiedSystemStore(c, installer, verifiedStoreCache)
        }
        return runCatching {
            if (Build.VERSION.SDK_INT >= 30) {
                val source = pm.getInstallSourceInfo(pkg)
                OfficialAppStores.resolveVerified(
                    source.installingPackageName,
                    source.initiatingPackageName,
                    verifier
                )
            } else {
                @Suppress("DEPRECATION")
                OfficialAppStores.resolveVerified(pm.getInstallerPackageName(pkg), null, verifier)
            }
        }.getOrNull()
    }

    fun isFromOfficialStore(c: Context, pkg: String): Boolean = officialStoreName(c, pkg) != null

    fun newEntry(c: Context, pkg: String, verdict: Verdict, reason: String,
                 inspected: Boolean, systemApp: Boolean = false,
                 coverage: ScanCoverage = ScanCoverage.PARTIAL,
                 playSourceOverride: Boolean? = null,
                 sourceStoreOverride: String? = null): Entry {
        val pm = c.packageManager
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
            else @Suppress("DEPRECATION") pm.getPackageInfo(pkg, 0)
        }.getOrNull()
        val name = runCatching {
            val appInfo = info?.applicationInfo
            if (appInfo != null) pm.getApplicationLabel(appInfo).toString().take(90) else pkg
        }.getOrDefault(pkg)
        val store = when (playSourceOverride) {
            false -> ""
            else -> sourceStoreOverride ?: officialStoreName(c, pkg).orEmpty()
        }
        val officialSource = playSourceOverride ?: store.isNotEmpty()
        val versionCode = info?.let(::packageVersionCode) ?: -1L
        val versionName = info?.versionName.orEmpty().take(60)
        return Entry(pkg, name, verdict, officialSource, reason.take(200),
            info?.lastUpdateTime ?: 0L, System.currentTimeMillis(), inspected, ThreatStore.revision(c),
            systemApp, coverage, if (officialSource) store else "", versionCode, versionName)
    }
    internal fun mergeEntries(
        existing: List<Entry>,
        updates: Collection<Entry>,
        maxEntries: Int = MAX_ENTRIES
    ): List<Entry> {
        if (updates.isEmpty()) return if (existing.size > maxEntries) existing.takeLast(maxEntries) else existing
        val map = LinkedHashMap<String, Entry>(existing.size + updates.size)
        for (entry in existing) map[entry.pkg] = entry
        for (entry in updates) {
            // Re-insert so updated packages stay at the tail if capped at maxEntries.
            map.remove(entry.pkg)
            map[entry.pkg] = entry
        }
        val merged = map.values.toList()
        return if (merged.size > maxEntries) merged.subList(merged.size - maxEntries, merged.size) else merged
    }

    private fun serialize(entries: List<Entry>): String {
        val data = JSONArray()
        entries.forEach { data.put(json(it)) }
        return data.toString()
    }

    @Synchronized fun replace(c: Context, entries: List<Entry>, startedAt: Long = Long.MAX_VALUE) {
        // Preserve reports from packages installed while the full scan was running.
        // Background checks do not rescan system APKs. Keep prior user-requested
        // system reports until an actual version/revision change invalidates them.
        val fresh = load(c).filter { it.checkedAt > startedAt || it.systemApp }
        val newerPackages = fresh.map { it.pkg }.toSet()
        val combined = entries.filter { it.pkg !in newerPackages } + fresh
        val saved = if (combined.size > MAX_ENTRIES) combined.takeLast(MAX_ENTRIES) else combined
        val raw = serialize(saved)
        if (prefs(c).edit().putString(KEY, raw).putLong("completed", System.currentTimeMillis()).commit()) {
            cachedRaw = raw
            cachedList = saved
        }
    }
    @Synchronized fun remove(c: Context, pkg: String) {
        val current = load(c)
        val remaining = current.filter { it.pkg != pkg }
        if (remaining.size == current.size) return
        val raw = serialize(remaining)
        if (prefs(c).edit().putString(KEY, raw).commit()) {
            cachedRaw = raw
            cachedList = remaining
        }
    }

    @Synchronized fun removeAll(c: Context, pkgs: Collection<String>) {
        if (pkgs.isEmpty()) return
        val drop = if (pkgs is Set<String>) pkgs else pkgs.toHashSet()
        val current = load(c)
        val remaining = current.filter { it.pkg !in drop }
        if (remaining.size == current.size) return
        val raw = serialize(remaining)
        if (prefs(c).edit().putString(KEY, raw).commit()) {
            cachedRaw = raw
            cachedList = remaining
        }
    }

    @Synchronized fun putAll(c: Context, entries: Collection<Entry>): Boolean {
        if (entries.isEmpty()) return true
        val merged = mergeEntries(load(c), entries)
        val raw = serialize(merged)
        // A partial or post-install scan must not pretend a complete-device scan finished.
        val ok = prefs(c).edit().putString(KEY, raw).commit()
        if (ok) {
            cachedRaw = raw
            cachedList = merged
        }
        return ok
    }

    @Synchronized fun put(c: Context, entry: Entry): Boolean = putAll(c, listOf(entry))
    @Synchronized fun load(c: Context): List<Entry> {
        val raw = prefs(c).getString(KEY, null) ?: run {
            cachedRaw = null
            cachedList = emptyList()
            return emptyList()
        }
        val prevRaw = cachedRaw
        if (raw === prevRaw || raw == prevRaw) {
            return cachedList
        }
        val parsed = runCatching {
            val array = JSONArray(raw)
            (0 until minOf(array.length(), MAX_ENTRIES)).mapNotNull { i ->
                runCatching {
                    val obj = array.getJSONObject(i)
                    Entry(obj.getString("pkg"), obj.optString("name"), Verdict.valueOf(obj.getString("verdict")),
                        obj.optBoolean("play"), obj.optString("reason"), obj.optLong("modified"), obj.optLong("time"),
                        obj.optBoolean("inspected"), obj.optLong("revision"), obj.optBoolean("system"),
                        runCatching { ScanCoverage.valueOf(obj.optString("coverage", "PARTIAL")) }
                            .getOrDefault(ScanCoverage.PARTIAL),
                        obj.optString("store", ""),
                        obj.optLong("version_code", -1L),
                        obj.optString("version_name", ""))
                }.getOrNull()
            }
        }.getOrDefault(emptyList())
        cachedRaw = raw
        cachedList = parsed
        return parsed
    }
    /** Single PackageManager fetch reused across reconciliation and list loading. */
    fun fetchInstalledSnapshot(c: Context): Map<String, Triple<Long, Boolean, Long>>? {
        val pm = c.packageManager
        return runCatching {
            @Suppress("DEPRECATION")
            val all = if (Build.VERSION.SDK_INT >= 33)
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
            else pm.getInstalledPackages(0)
            all.associate { info ->
                val flags = info.applicationInfo?.flags ?: 0
                val system = isSystemApp(flags)
                info.packageName to Triple(info.lastUpdateTime, system, packageVersionCode(info))
            }
        }.getOrNull()
    }

    /** Single PackageManager fetch instead of an IPC call per result on the UI thread. */
    fun loadFresh(
        c: Context,
        preloadedInstalled: Map<String, Triple<Long, Boolean, Long>>? = null
    ): List<Entry> {
        val installed = preloadedInstalled ?: fetchInstalledSnapshot(c) ?: return emptyList()
        val revision = ThreatStore.revision(c)
        return load(c).filter { entry ->
            val state = installed[entry.pkg] ?: return@filter false
            entry.dbRevision == revision && state.first == entry.updateTime &&
                state.second == entry.systemApp &&
                (entry.versionCode < 0L || state.third == entry.versionCode)
        }
    }
    fun completedAt(c: Context) = prefs(c).getLong("completed", 0L)
}
