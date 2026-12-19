package uz.qalqon.app.security

import android.app.ActivityManager
import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import uz.qalqon.app.updates.ThreatStore
import java.io.File
import java.security.MessageDigest

/** APK fingerprints and code-analysis results have INDEPENDENT caches.
 * Database revisions never invalidate a SHA-256 fingerprint for an unchanged
 * PackageManager-managed base/split APK. Analysis policies and DB decisions can change.
 * Mutable APKs in shared storage do not use this cache.
 */
object ScanCache {
    private const val ANALYSIS_TTL = 24L * 60 * 60 * 1000
    private const val HASH_TTL = 7L * 24 * 60 * 60 * 1000
    internal const val HASH_MAX_ENTRIES = 600
    private const val HASH_PRUNE_SLACK = 60
    internal const val ANALYSIS_MAX_ENTRIES = 350
    private const val ANALYSIS_PRUNE_SLACK = 50
    private const val POLICY_PREFIX = "heuristics14-verified-stores:v8:api30-splits-dexlite"
    private val SHA256_REGEX = Regex("[0-9a-f]{64}")
    private class CacheState(var knownSize: Int = -1)
    private val hashState = CacheState()
    private val analysisState = CacheState()
    private fun analysis(c: Context) = c.getSharedPreferences("installed_apk_analysis", Context.MODE_PRIVATE)
    private fun fingerprints(c: Context) = c.getSharedPreferences("installed_apk_sha256", Context.MODE_PRIVATE)
    private fun id(f: File): String = idForText(f.absolutePath)
    private fun idForText(text: String): String = MessageDigest.getInstance("SHA-256")
        .digest(text.toByteArray()).take(12)
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun fileSignature(f: File) = "${f.length()}:${f.lastModified()}"
    private fun validTime(time: Long, ttl: Long, nowMs: Long = System.currentTimeMillis()) = nowMs - time in 0..ttl
    private fun parseEntryTime(raw: String?): Long? {
        if (raw.isNullOrEmpty()) return null
        return runCatching { JSONObject(raw).getLong("time") }.getOrNull()
    }

    /**
     * Removes malformed/expired entries and, if live entries still exceed [maxEntries],
     * evicts the oldest entries by timestamp so SharedPreferences stays bounded within TTL.
     */
    internal fun selectKeysToEvict(
        entries: List<Pair<String, Long?>>,
        nowMs: Long,
        ttlMs: Long,
        maxEntries: Int,
        keepKey: String? = null
    ): List<String> {
        val toEvict = ArrayList<String>()
        val live = ArrayList<Pair<String, Long>>(entries.size)
        for ((key, time) in entries) {
            if (key == keepKey) continue
            if (time == null || nowMs - time !in 0L..ttlMs) {
                toEvict.add(key)
            } else {
                live.add(key to time)
            }
        }
        val maxOthers = if (keepKey != null) (maxEntries - 1).coerceAtLeast(0) else maxEntries.coerceAtLeast(0)
        if (live.size > maxOthers) {
            live.sortBy { it.second }
            val excess = live.size - maxOthers
            for (i in 0 until excess) {
                toEvict.add(live[i].first)
            }
        }
        return toEvict
    }

    private fun putWithBoundedPrune(
        pref: android.content.SharedPreferences,
        state: CacheState,
        key: String,
        value: String,
        ttlMs: Long,
        maxEntries: Int,
        pruneSlack: Int,
        nowMs: Long
    ) {
        synchronized(state) {
            val initialCheck = state.knownSize < 0
            val shouldCheckAll = initialCheck || state.knownSize >= maxEntries + pruneSlack
            if (shouldCheckAll) {
                val all = pref.all
                val existed = all.containsKey(key)
                if (all.size > maxEntries || state.knownSize >= maxEntries + pruneSlack) {
                    val parsed = all.entries.map { (k, v) -> k to parseEntryTime(v as? String) }
                    val evict = selectKeysToEvict(parsed, nowMs, ttlMs, maxEntries, keepKey = key)
                    val editor = pref.edit()
                    for (k in evict) editor.remove(k)
                    editor.putString(key, value).apply()
                    state.knownSize = (all.size - evict.size) + (if (existed) 0 else 1)
                    return
                }
                state.knownSize = all.size + (if (existed) 0 else 1)
                pref.edit().putString(key, value).apply()
                return
            }
            val existed = pref.contains(key)
            pref.edit().putString(key, value).apply()
            if (!existed) state.knownSize++
        }
    }

    private fun storedHash(c: Context, f: File, key: String, signature: String): String? {
        val pref = fingerprints(c)
        val now = System.currentTimeMillis()
        runCatching {
            val o = JSONObject(pref.getString(key, "") ?: "")
            val sha = o.getString("sha")
            if (o.getString("sig") == signature && validTime(o.getLong("time"), HASH_TTL, now) &&
                SHA256_REGEX.matches(sha)) return sha
        }
        val sha = ScanEngine.sha256(f) ?: return null
        val writeNow = System.currentTimeMillis()
        val encoded = JSONObject().put("sig", signature)
            .put("time", writeNow).put("sha", sha).toString()
        putWithBoundedPrune(pref, hashState, key, encoded, HASH_TTL, HASH_MAX_ENTRIES, HASH_PRUNE_SLACK, writeNow)
        return sha
    }
    /** Reuse the existing fingerprint cache for a user-requested external lookup.
     * Must be called on a background thread: cache miss reads the entire APK.
     * Never sends APK bytes or the hash anywhere by itself.
     */
    fun fingerprintForLookup(c: Context, f: File): String? {
        if (!f.isFile || !f.canRead()) return null
        return storedHash(c, f, id(f), fileSignature(f))
    }

    internal fun scanInstalled(
        c: Context,
        apkFiles: List<File>,
        label: String,
        deep: Boolean,
        analyzeSideload: Boolean = false,
        systemApp: Boolean = false,
        hashOnly: Boolean = false,
        unverifiedStoreApp: Boolean = false,
        cancel: () -> Boolean = { false }
    ): ScanEngine.PackageApkScanDetail {
        if (apkFiles.isEmpty()) {
            val fallback = if (unverifiedStoreApp) {
                ScanEngine.unverifiedStoreFallbackResult(c, label, null, ScanCoverage.NOT_ANALYZED)
            } else {
                ScanResult(label, null, Verdict.UNKNOWN, listOf("Installed APK not readable"),
                    coverage = ScanCoverage.NOT_ANALYZED)
            }
            return ScanEngine.PackageApkScanDetail(fallback, inspected = false, skippedFiles = 1)
        }
        val hashes = LinkedHashMap<String, String>(apkFiles.size)
        var skippedFiles = 0
        for (file in apkFiles) {
            if (cancel()) {
                skippedFiles++
                continue
            }
            if (!file.isFile || !file.canRead()) {
                skippedFiles++
                continue
            }
            val sha = storedHash(c, file, id(file), fileSignature(file))
            if (sha == null) {
                skippedFiles++
                continue
            }
            hashes[file.absolutePath] = sha
            val currentHash = ScanEngine.scanHashOnly(c, file, label, precomputedSha = sha)
            // A newly updated malicious hash on base or any split is authoritative;
            // do not reuse a stale non-malicious code verdict.
            if (currentHash.verdict == Verdict.MALICIOUS) {
                return ScanEngine.PackageApkScanDetail(currentHash, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
            }
        }
        if (hashes.isEmpty()) {
            val fallback = if (unverifiedStoreApp) {
                ScanEngine.unverifiedStoreFallbackResult(c, label, null, ScanCoverage.NOT_ANALYZED)
            } else {
                ScanResult(label, null, Verdict.UNKNOWN, listOf("Could not calculate APK SHA-256"),
                    coverage = ScanCoverage.NOT_ANALYZED)
            }
            return ScanEngine.PackageApkScanDetail(fallback, inspected = false, skippedFiles = skippedFiles)
        }
        val baseFile = apkFiles.first()
        val primarySha = hashes[baseFile.absolutePath] ?: hashes.values.first()
        // Official-store installs and system apps must NOT parse manifest permissions
        // or run DEX/heuristic checks, even in detailed scan mode.
        if (systemApp || (hashOnly && !unverifiedStoreApp)) {
            val cov = if (skippedFiles == 0 && !cancel()) ScanCoverage.FULL else ScanCoverage.PARTIAL
            return ScanEngine.PackageApkScanDetail(
                ScanResult(label, primarySha, Verdict.UNKNOWN, listOf("No exact hash match; not proof of safety"), coverage = cov),
                inspected = true,
                skippedFiles = skippedFiles,
                apkHashes = hashes
            )
        }
        val combinedPaths = apkFiles.joinToString("|") { it.absolutePath }
        val combinedSig = apkFiles.joinToString("|") { "${it.name}:${fileSignature(it)}" }
        val key = idForText(combinedPaths)
        val policyFingerprint = "$POLICY_PREFIX:$combinedSig:$deep:$analyzeSideload:$systemApp:$unverifiedStoreApp"
        if (skippedFiles == 0 && !cancel()) {
            val raw = analysis(c).getString(key, null)
            if (raw != null) runCatching {
                val o = JSONObject(raw)
                if (o.getString("fp") == policyFingerprint && validTime(o.getLong("time"), ANALYSIS_TTL)
                    && o.getString("verdict") != Verdict.MALICIOUS.name &&
                    !o.getJSONArray("reasons").toString().contains("Hash appears in", ignoreCase = true)) {
                    val reasons = o.getJSONArray("reasons")
                    val cached = ScanResult(label, primarySha, Verdict.valueOf(o.getString("verdict")),
                        (0 until reasons.length()).map { reasons.getString(it) }, o.optInt("score"),
                        ScanCoverage.valueOf(o.optString("coverage", "PARTIAL")))
                    return ScanEngine.PackageApkScanDetail(cached, inspected = true, skippedFiles = 0, apkHashes = hashes)
                }
            }
        }
        val lowRam = c.getSystemService(ActivityManager::class.java)?.isLowRamDevice == true
        val detail = ScanEngine.scanPackageApks(
            label = label,
            apkFiles = apkFiles,
            inspectCodePatterns = deep || analyzeSideload || unverifiedStoreApp,
            applyRiskHeuristics = true,
            isSideload = analyzeSideload,
            precomputedHashes = hashes,
            forceDexInspection = deep,
            unverifiedStoreApp = unverifiedStoreApp,
            lowRam = lowRam,
            cancel = cancel,
            hashFile = { f -> hashes[f.absolutePath] ?: storedHash(c, f, id(f), fileSignature(f)) },
            matchHash = { sha -> ThreatStore.match(c, sha) },
            manifestProvider = { f -> ScanEngine.archiveManifestInfo(c, f) },
            fallbackManifestProvider = { ScanEngine.installedManifestInfo(c, label) },
            encryptedManifestProvider = { f -> ApkManifestFallback.extract(c.packageManager, f) },
            unverifiedStoreFallback = { pkgName, sha, cov -> ScanEngine.unverifiedStoreFallbackResult(c, pkgName, sha, cov) }
        )
        if (!cancel() && detail.result.coverage != ScanCoverage.NOT_ANALYZED) {
            val writeNow = System.currentTimeMillis()
            val data = JSONObject().put("fp", policyFingerprint).put("time", writeNow)
                .put("verdict", detail.result.verdict.name).put("score", detail.result.score)
                .put("coverage", detail.result.coverage.name).put("reasons", JSONArray(detail.result.reasons))
            putWithBoundedPrune(
                pref = analysis(c),
                state = analysisState,
                key = key,
                value = data.toString(),
                ttlMs = ANALYSIS_TTL,
                maxEntries = ANALYSIS_MAX_ENTRIES,
                pruneSlack = ANALYSIS_PRUNE_SLACK,
                nowMs = writeNow
            )
        }
        return detail
    }
}
