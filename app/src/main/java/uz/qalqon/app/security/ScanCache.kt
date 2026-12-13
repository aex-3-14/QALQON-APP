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
    private const val POLICY_PREFIX = "heuristics14-verified-stores:v7:api30-splits-dexlite"
    private fun analysis(c: Context) = c.getSharedPreferences("installed_apk_analysis", Context.MODE_PRIVATE)
    private fun fingerprints(c: Context) = c.getSharedPreferences("installed_apk_sha256", Context.MODE_PRIVATE)
    private fun id(f: File): String = idForText(f.absolutePath)
    private fun idForText(text: String): String = MessageDigest.getInstance("SHA-256")
        .digest(text.toByteArray()).take(12)
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun fileSignature(f: File) = "${f.length()}:${f.lastModified()}"
    private fun validTime(time: Long, ttl: Long) = System.currentTimeMillis() - time in 0..ttl
    private fun pruneExpired(pref: android.content.SharedPreferences, ttl: Long) {
        val all = pref.all
        if (all.size <= 600) return
        val editor = pref.edit()
        var removed = 0
        for ((k, v) in all) {
            val expired = runCatching {
                val o = JSONObject(v as? String ?: "")
                !validTime(o.getLong("time"), ttl)
            }.getOrDefault(true)
            if (expired) {
                editor.remove(k)
                removed++
            }
        }
        if (removed > 0) editor.apply()
    }
    private fun storedHash(c: Context, f: File, key: String, signature: String): String? {
        val pref = fingerprints(c)
        runCatching {
            val o = JSONObject(pref.getString(key, "") ?: "")
            val sha = o.getString("sha")
            if (o.getString("sig") == signature && validTime(o.getLong("time"), HASH_TTL) &&
                sha.matches(Regex("[0-9a-f]{64}"))) return sha
        }
        val sha = ScanEngine.sha256(f) ?: return null
        pruneExpired(pref, HASH_TTL)
        pref.edit().putString(key, JSONObject().put("sig", signature)
            .put("time", System.currentTimeMillis()).put("sha", sha).toString()).apply()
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
            val data = JSONObject().put("fp", policyFingerprint).put("time", System.currentTimeMillis())
                .put("verdict", detail.result.verdict.name).put("score", detail.result.score)
                .put("coverage", detail.result.coverage.name).put("reasons", JSONArray(detail.result.reasons))
            val analysisPrefs = analysis(c)
            pruneExpired(analysisPrefs, ANALYSIS_TTL)
            analysisPrefs.edit().putString(key, data.toString()).apply()
        }
        return detail
    }
}
