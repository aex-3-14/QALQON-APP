package uz.qalqon.app.security

import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipFile

/** Offline static inspection only. No file bytes or hashes are uploaded by this engine. */
enum class Verdict { CLEAN, UNKNOWN, SUSPICIOUS, MALICIOUS }
enum class ScanCoverage { FULL, PARTIAL, NOT_ANALYZED }
data class ScanResult(val label: String, val sha256: String?, val verdict: Verdict,
                      val reasons: List<String>, val score: Int = 0,
                      val coverage: ScanCoverage = ScanCoverage.PARTIAL) {
    /** Selects the highest-priority human-actionable finding instead of trailing metadata notes. */
    fun primaryReason(): String {
        if (reasons.isEmpty()) return ""
        reasons.firstOrNull {
            it.startsWith("Exact APK fingerprint") || it.startsWith("High-risk:")
        }?.let { return it }
        reasons.firstOrNull {
            it.startsWith("Unverified app store:") || it.startsWith("Correlated invoked APIs") ||
                it.startsWith("Invoked loader") || it.startsWith("Invoked SMS-sending") ||
                it.startsWith("Inherited ") || it.startsWith("Dynamic DEX") ||
                it.startsWith("Reflective ") || it.startsWith("Indirect ") ||
                it.startsWith("Anti-analysis:") || it.startsWith("Deceptive double") ||
                it.startsWith("Unreadable")
        }?.let { return it }
        reasons.firstOrNull {
            !it.startsWith("Code analysis limited") && !it.startsWith("DEX invoked API categories") &&
                !it.startsWith("DEX method references only") && !it.startsWith("Analyzed ")
        }?.let { return it }
        return reasons.first()
    }
}

object ScanEngine {
    private const val MAX_APK = 180L * 1024 * 1024
    private const val MAX_DEX = 30L * 1024 * 1024
    private const val MAX_TOTAL_DEX = 84L * 1024 * 1024
    // Installed APK hashing is streamed; a 180 MB ZIP-analysis limit must not
    // silently exclude larger installed packages from exact SHA-256 checks.
    private const val MAX_HASH_APK = 2L * 1024 * 1024 * 1024
    private fun hash(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }

    /** Storage Access Framework (SAF) gives only the file the user explicitly selected.
     *  Stream by default. Android needs a path for signer checks and encrypted APK fallback. */
    fun scanUri(c: Context, uri: Uri): ScanResult {
        var displayName = "Selected APK"
        var reportedSize = -1L
        runCatching {
            c.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0) cursor.getString(nameIdx)?.takeIf { it.isNotBlank() }?.let { displayName = it }
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) reportedSize = cursor.getLong(sizeIdx)
                }
            }
        }
        val kind = SplitArchiveScanner.classifyFileName(displayName)
        if (kind == SplitArchiveScanner.ArchiveKind.UNSUPPORTED_ARCHIVE) {
            val ext = displayName.substringAfterLast('.', "").lowercase()
            return SplitArchiveScanner.notScannedResult(displayName, "unsupported archive format (.$ext)")
        }
        val allowLarge = Prefs.scanLargeFiles(c)
        if (!allowLarge && reportedSize > SplitArchiveScanner.DEFAULT_MAX_ARCHIVE_BYTES) {
            return SplitArchiveScanner.notScannedResult(displayName, "file exceeds the 150 MB size limit")
        }
        if (reportedSize > SplitArchiveScanner.HARD_MAX_ARCHIVE_BYTES) {
            return SplitArchiveScanner.notScannedResult(displayName, "file exceeds the maximum safe scan size")
        }
        val lowRam = c.getSystemService(ActivityManager::class.java)?.isLowRamDevice == true
        val maxStreamBytes = if (allowLarge) SplitArchiveScanner.HARD_MAX_ARCHIVE_BYTES else SplitArchiveScanner.DEFAULT_MAX_ARCHIVE_BYTES
        val mime = runCatching { c.contentResolver.getType(uri)?.lowercase(Locale.ROOT) }.getOrNull()
        val normalizedName = HeuristicPolicy.normalizeFileName(displayName).lowercase(Locale.ROOT)
        val isExplicitZip = normalizedName.endsWith(".zip") ||
            (kind != SplitArchiveScanner.ArchiveKind.APK &&
                mime in setOf("application/zip", "application/x-zip-compressed", "application/x-zip"))
        return try {
            val input = c.contentResolver.openInputStream(uri)
                ?: return SplitArchiveScanner.notScannedResult(displayName, "file could not be opened")
            if (kind == SplitArchiveScanner.ArchiveKind.SPLIT_ARCHIVE) {
                return input.use { stream ->
                    SplitArchiveScanner.scanSplitArchiveStream(
                        input = stream,
                        label = displayName,
                        allowLargeFiles = allowLarge,
                        lowRam = lowRam,
                        detectImpostorStore = true,
                        matchHash = { sha -> ThreatStore.match(c, sha) }
                    )
                }
            }
            if (isExplicitZip) {
                return input.use { stream ->
                    SplitArchiveScanner.scanZipArchiveStream(
                        input = stream,
                        label = displayName,
                        allowLargeFiles = allowLarge,
                        lowRam = lowRam,
                        detectImpostorStore = true,
                        matchHash = { sha -> ThreatStore.match(c, sha) }
                    )
                }
            }
            val streamOutcome = input.use { stream ->
                SplitArchiveScanner.scanApkStreamWithStatus(
                    input = stream,
                    label = displayName,
                    allowLargeFiles = allowLarge,
                    lowRam = lowRam,
                    detectImpostorStore = true,
                    matchHash = { sha -> ThreatStore.match(c, sha) }
                )
            }
            if (streamOutcome.hitEncryption && streamOutcome.result.verdict != Verdict.MALICIOUS) {
                val cachedApk = copyUriToTempApkBounded(c, uri, maxStreamBytes)
                if (cachedApk != null) {
                    return try {
                        scanDownloadedFile(
                            c = c,
                            file = cachedApk,
                            label = displayName,
                            allowLargeFiles = allowLarge
                        )
                    } finally {
                        runCatching { cachedApk.delete() }
                    }
                }
            }
            val result = streamOutcome.result
            if (!streamOutcome.hitEncryption && result.label == OFFICIAL_PACKAGE_NAME &&
                result.sha256 != null && result.verdict != Verdict.MALICIOUS) {
                val copy = copyUriToTempApkBounded(c, uri, maxStreamBytes) ?: return result
                try {
                    // A provider can return different bytes when reopened.
                    if (sha256(copy) == result.sha256 && isOwnApk(c, copy)) {
                        return ownApkResult(OFFICIAL_PACKAGE_NAME, result.sha256)
                    }
                } finally {
                    runCatching { copy.delete() }
                }
            }
            result
        } catch (_: Exception) {
            SplitArchiveScanner.notScannedResult(displayName, "file could not be read")
        }
    }

    private fun copyUriToTempApkBounded(c: Context, uri: Uri, maxBytes: Long): File? {
        val tempFile = runCatching { File.createTempFile("qalqon_uri_", ".apk", c.cacheDir) }.getOrNull()
            ?: return null
        return try {
            val stream = c.contentResolver.openInputStream(uri) ?: run {
                tempFile.delete()
                return null
            }
            stream.use { input ->
                tempFile.outputStream().use { out ->
                    val buffer = ByteArray(16 * 1024)
                    var total = 0L
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        total += n
                        if (total > maxBytes) {
                            tempFile.delete()
                            return null
                        }
                        out.write(buffer, 0, n)
                    }
                }
            }
            if (tempFile.length() > 0L) tempFile else {
                tempFile.delete()
                null
            }
        } catch (_: Exception) {
            runCatching { tempFile.delete() }
            null
        }
    }

    /** Exact SHA-256 lookup for system and split APKs; no dynamic-analysis claims. */
    fun scanHashOnly(c: Context, file: File, label: String = file.name, precomputedSha: String? = null): ScanResult {
        val sha = precomputedSha ?: sha256(file) ?: return ScanResult(label, null, Verdict.UNKNOWN,
            listOf("Installed APK inaccessible, empty or larger than 2 GB"))
        // Both offline threat databases are authoritative exact matches.
        // Heuristic/source risk never overrides a malicious match.
        when (ThreatStore.match(c, sha)) {
            ThreatStore.MatchSource.BOTH ->
                return ScanResult(label, sha, Verdict.MALICIOUS,
                    listOf("Exact APK fingerprint matches bundled Droidware and MalwareBazaar malicious databases"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.DROIDWARE ->
                return ScanResult(label, sha, Verdict.MALICIOUS,
                    listOf("Exact APK fingerprint matches bundled Droidware malicious database"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.MALWAREBAZAAR ->
                return ScanResult(label, sha, Verdict.MALICIOUS,
                    listOf("Exact APK fingerprint matches bundled MalwareBazaar malicious database"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.NONE -> Unit
        }
        return ScanResult(label, sha, Verdict.UNKNOWN, listOf("No exact hash match; not proof of safety"), coverage = ScanCoverage.FULL)
    }
    internal fun sha256(file: File): String? {
        if (!file.isFile || file.length() <= 0L || file.length() > MAX_HASH_APK) return null
        return runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            file.inputStream().buffered().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count == -1) break
                    md.update(buffer, 0, count)
                }
            }
            hash(md.digest())
        }.getOrNull()
    }

    @Suppress("DEPRECATION")
    private fun installedPackageInfo(c: Context, pkgName: String) = runCatching {
        if (Build.VERSION.SDK_INT >= 33)
            c.packageManager.getPackageInfo(pkgName, PackageManager.PackageInfoFlags.of(
                (PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES).toLong()))
        else c.packageManager.getPackageInfo(pkgName,
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES)
    }.getOrNull()

    private fun unverifiedStoreReason(pkgName: String): String {
        val storeLabel = OfficialAppStores.storeName(pkgName)
        return if (storeLabel != null)
            "Unverified app store: uses $storeLabel package ID without system-app status; excluded from trusted installation sources."
        else
            "Unverified app store: uses an official store package ID without system-app status; excluded from trusted installation sources."
    }

    private fun dangerousUnverifiedStoreReason(hasSms: Boolean, accessibilityService: Boolean): String = when {
        hasSms && accessibilityService ->
            "High-risk: unverified app store (not a preinstalled system app) requests SMS access and Accessibility control. Recommend uninstalling; malware not proven."
        accessibilityService ->
            "High-risk: unverified app store (not a preinstalled system app) declares an Accessibility service. Recommend uninstalling; malware not proven."
        else ->
            "High-risk: unverified app store (not a preinstalled system app) requests SMS access. Recommend uninstalling; malware not proven."
    }

    internal fun unverifiedStoreFallbackResult(
        c: Context,
        label: String,
        sha: String?,
        coverage: ScanCoverage
    ): ScanResult {
        val pkg = installedPackageInfo(c, label)
        val perms = pkg?.requestedPermissions?.toSet() ?: emptySet()
        val accessibilityService = pkg?.services.orEmpty().any { service ->
            service.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }
        if (HeuristicPolicy.dangerousUnverifiedStore(true, accessibilityService, perms)) {
            val hasSms = HeuristicPolicy.hasSmsPermission(perms)
            return ScanResult(pkg?.packageName ?: label, sha, Verdict.SUSPICIOUS,
                listOf(dangerousUnverifiedStoreReason(hasSms, accessibilityService)), 95, coverage)
        }
        return ScanResult(pkg?.packageName ?: label, sha, Verdict.SUSPICIOUS,
            listOf(unverifiedStoreReason(pkg?.packageName ?: label)), 75, coverage)
    }

    internal data class ApkManifestInfo(
        val packageName: String?,
        val requestedPermissions: Set<String>,
        val hasAccessibilityService: Boolean
    )

    internal data class PackageApkScanDetail(
        val result: ScanResult,
        val inspected: Boolean,
        val skippedFiles: Int,
        val apkHashes: Map<String, String> = emptyMap()
    )

    data class InstalledScanOutcome(
        val result: ScanResult,
        val inspected: Boolean,
        val skippedFiles: Int,
        val systemApp: Boolean,
        val playSource: Boolean,
        val officialStore: String,
        val unverifiedStoreApp: Boolean,
        val apkHashes: Map<String, String> = emptyMap()
    )

    fun collectApkFiles(sourceDir: String?, splitSourceDirs: Array<String>?): List<File> {
        val seen = LinkedHashSet<String>()
        val files = ArrayList<File>()
        val base = sourceDir?.trim()?.takeIf { it.isNotEmpty() }
        if (base != null && seen.add(base)) files.add(File(base))
        splitSourceDirs?.forEach { split ->
            val path = split.trim()
            if (path.isNotEmpty() && seen.add(path)) files.add(File(path))
        }
        return files
    }

    internal const val OFFICIAL_PACKAGE_NAME = "uz.qalqon.security"
    internal val OFFICIAL_SIGNING_CERT_SHA256 = listOf(
        "60700213be07130d5e2f11ec24ec5b6412d042724fbfef1266b85888fe4fba30"
    )

    internal fun matchesOwnSigningIdentity(
        expectedPackage: String,
        expectedCertSha256: List<String>,
        archivePackage: String?,
        archiveCerts: List<ByteArray>
    ): Boolean {
        if (archivePackage != expectedPackage || expectedCertSha256.isEmpty() ||
            archiveCerts.size != expectedCertSha256.size || archiveCerts.any { it.isEmpty() }) return false
        val expected = expectedCertSha256.map { it.trim().lowercase(Locale.ROOT) }
        if (expected.any { it.isEmpty() }) return false
        val digest = MessageDigest.getInstance("SHA-256")
        val actual = archiveCerts.map { hash(digest.digest(it)) }.sorted()
        return actual == expected.sorted()
    }

    @Suppress("DEPRECATION")
    private fun isOwnApk(c: Context, file: File): Boolean = runCatching {
        val pm = c.packageManager
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
        val archive = pm.getPackageArchiveInfo(file.absolutePath, flags) ?: return false
        if (archive.packageName != OFFICIAL_PACKAGE_NAME) return false
        val signers = if (Build.VERSION.SDK_INT >= 28) archive.signingInfo?.apkContentsSigners
            else archive.signatures
        val archiveCerts = signers.orEmpty().map { it.toByteArray() }
        matchesOwnSigningIdentity(OFFICIAL_PACKAGE_NAME, OFFICIAL_SIGNING_CERT_SHA256, archive.packageName, archiveCerts)
    }.getOrDefault(false)

    private fun ownApkResult(pkg: String, sha: String) = ScanResult(
        pkg, sha, Verdict.CLEAN, listOf("QALQON package and signing certificate verified"),
        coverage = ScanCoverage.FULL
    )

    @Suppress("DEPRECATION")
    internal fun archiveManifestInfo(c: Context, file: File): ApkManifestInfo? {
        val pkg = runCatching {
            if (Build.VERSION.SDK_INT >= 33)
                c.packageManager.getPackageArchiveInfo(file.absolutePath, PackageManager.PackageInfoFlags.of(
                    (PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES).toLong()))
            else c.packageManager.getPackageArchiveInfo(file.absolutePath,
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES)
        }.getOrNull() ?: return null
        return ApkManifestInfo(
            packageName = pkg.packageName,
            requestedPermissions = pkg.requestedPermissions?.toSet() ?: emptySet(),
            hasAccessibilityService = pkg.services.orEmpty().any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            }
        )
    }

    internal fun installedManifestInfo(c: Context, pkgName: String): ApkManifestInfo? {
        val pkg = installedPackageInfo(c, pkgName) ?: return null
        return ApkManifestInfo(
            packageName = pkg.packageName,
            requestedPermissions = pkg.requestedPermissions?.toSet() ?: emptySet(),
            hasAccessibilityService = pkg.services.orEmpty().any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            }
        )
    }

    internal fun maliciousMatchResult(label: String, sha: String, match: ThreatStore.MatchSource): ScanResult? =
        when (match) {
            ThreatStore.MatchSource.BOTH -> ScanResult(label, sha, Verdict.MALICIOUS,
                listOf("Exact APK fingerprint matches bundled Droidware and MalwareBazaar malicious databases"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.DROIDWARE -> ScanResult(label, sha, Verdict.MALICIOUS,
                listOf("Exact APK fingerprint matches bundled Droidware malicious database"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.MALWAREBAZAAR -> ScanResult(label, sha, Verdict.MALICIOUS,
                listOf("Exact APK fingerprint matches bundled MalwareBazaar malicious database"), 100, ScanCoverage.FULL)
            ThreatStore.MatchSource.NONE -> null
        }

    internal fun unverifiedStoreFallbackForManifest(
        label: String,
        sha: String?,
        coverage: ScanCoverage,
        manifest: ApkManifestInfo?
    ): ScanResult {
        val perms = manifest?.requestedPermissions ?: emptySet()
        val accessibilityService = manifest?.hasAccessibilityService == true
        val resolvedPkg = manifest?.packageName ?: label
        if (HeuristicPolicy.dangerousUnverifiedStore(true, accessibilityService, perms)) {
            val hasSms = HeuristicPolicy.hasSmsPermission(perms)
            return ScanResult(resolvedPkg, sha, Verdict.SUSPICIOUS,
                listOf(dangerousUnverifiedStoreReason(hasSms, accessibilityService)), 95, coverage)
        }
        return ScanResult(resolvedPkg, sha, Verdict.SUSPICIOUS,
            listOf(unverifiedStoreReason(resolvedPkg)), 75, coverage)
    }

    /**
     * Unified installed-package scan used by both manual/background DeviceScanner
     * and PostInstallScanWorker. Hashes the base APK and every installed split APK,
     * merges DEX findings across all splits, and enforces system/official-store policy.
     */
    fun scanInstalledPackage(
        c: Context,
        app: ApplicationInfo,
        deep: Boolean = false,
        cancel: () -> Boolean = { false },
        verifiedStoreCache: MutableMap<String, Boolean>? = null,
        isPostInstall: Boolean = false,
        forceFullInspection: Boolean = false,
        sdkInt: Int = Build.VERSION.SDK_INT
    ): InstalledScanOutcome {
        val pkgName = app.packageName
        val systemApp = AppVerdictStore.isSystemApp(app.flags)
        val unverifiedStoreApp = OfficialAppStores.isUnverifiedStoreApp(pkgName, systemApp)
        val claimedOfficialStore = if (systemApp || unverifiedStoreApp) ""
        else AppVerdictStore.officialStoreName(c, pkgName, verifiedStoreCache).orEmpty()
        // On Android 8-10 (API < 30), do NOT skip post-install scanning when
        // getInstallerPackageName() claims a trusted store.
        val canSkipHeuristics = !systemApp && !unverifiedStoreApp && !forceFullInspection &&
            claimedOfficialStore.isNotEmpty() && (!isPostInstall || sdkInt >= 30)
        val apkFiles = collectApkFiles(app.sourceDir, app.splitSourceDirs)
        val detail = ScanCache.scanInstalled(
            c = c,
            apkFiles = apkFiles,
            label = pkgName,
            deep = deep,
            analyzeSideload = !systemApp && !canSkipHeuristics,
            systemApp = systemApp,
            hashOnly = canSkipHeuristics,
            unverifiedStoreApp = unverifiedStoreApp,
            cancel = cancel
        )
        val raw = detail.result
        val effectiveVerdict = if (systemApp) SystemAppPolicy.verdict(raw.verdict) else raw.verdict
        val effectiveReasons = if (systemApp && effectiveVerdict != Verdict.MALICIOUS && detail.inspected) {
            listOf("System app; no confirmed malicious hash match")
        } else {
            raw.reasons
        }
        val flaggedOnLegacyStore = !systemApp && sdkInt < 30 && claimedOfficialStore.isNotEmpty() &&
            (effectiveVerdict == Verdict.MALICIOUS || effectiveVerdict == Verdict.SUSPICIOUS ||
                raw.primaryReason().startsWith("Overlay permission requested"))
        val effectivePlaySource = claimedOfficialStore.isNotEmpty() && !flaggedOnLegacyStore
        val effectiveOfficialStore = if (effectivePlaySource) claimedOfficialStore else ""
        return InstalledScanOutcome(
            result = raw.copy(verdict = effectiveVerdict, reasons = effectiveReasons),
            inspected = detail.inspected,
            skippedFiles = detail.skippedFiles,
            systemApp = systemApp,
            playSource = effectivePlaySource,
            officialStore = effectiveOfficialStore,
            unverifiedStoreApp = unverifiedStoreApp,
            apkHashes = detail.apkHashes
        )
    }

    internal fun scanPackageApks(
        label: String,
        apkFiles: List<File>,
        inspectCodePatterns: Boolean = true,
        applyRiskHeuristics: Boolean = true,
        isSideload: Boolean = true,
        precomputedHashes: Map<String, String> = emptyMap(),
        forceDexInspection: Boolean = false,
        unverifiedStoreApp: Boolean = false,
        detectImpostorStore: Boolean = false,
        lowRam: Boolean = false,
        maxApkBytes: Long = MAX_APK,
        corruptAsNotScanned: Boolean = false,
        cancel: () -> Boolean = { false },
        hashFile: (File) -> String? = ::sha256,
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        manifestProvider: (File) -> ApkManifestInfo? = { null },
        fallbackManifestProvider: () -> ApkManifestInfo? = { null },
        encryptedManifestProvider: (File) -> ApkManifestInfo? = { null },
        verifyOwnApk: (File, String) -> Boolean = { _, _ -> false },
        unverifiedStoreFallback: (String, String?, ScanCoverage) -> ScanResult = { pkgName, sha, cov ->
            unverifiedStoreFallbackForManifest(pkgName, sha, cov, fallbackManifestProvider())
        },
        precomputedBasePrecheck: SplitArchiveScanner.ZipPrecheckResult? = null
    ): PackageApkScanDetail {
        if (apkFiles.isEmpty()) {
            val res = if (unverifiedStoreApp) unverifiedStoreFallback(label, null, ScanCoverage.NOT_ANALYZED)
            else ScanResult(label, null, Verdict.UNKNOWN, listOf("File unavailable or exceeds hash limit"),
                coverage = ScanCoverage.NOT_ANALYZED)
            return PackageApkScanDetail(res, inspected = false, skippedFiles = 1)
        }

        val hashes = LinkedHashMap<String, String>(apkFiles.size)
        var skippedFiles = 0
        var baseSha: String? = null
        for ((index, file) in apkFiles.withIndex()) {
            if (cancel()) {
                skippedFiles++
                continue
            }
            val pre = precomputedHashes[file.absolutePath]
            val sha = when {
                pre != null -> pre
                !file.isFile || !file.canRead() || file.length() <= 0L || file.length() > MAX_HASH_APK -> null
                else -> hashFile(file)
            }
            if (sha == null) {
                skippedFiles++
                continue
            }
            hashes[file.absolutePath] = sha
            if (index == 0) baseSha = sha
            // Authoritative exact SHA-256 check for base APK and every split APK.
            maliciousMatchResult(label, sha, matchHash(sha))?.let { malicious ->
                return PackageApkScanDetail(malicious, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
            }
        }

        val primarySha = baseSha ?: hashes.values.firstOrNull()
        val inspected = hashes.isNotEmpty()
        if (!inspected) {
            val res = if (unverifiedStoreApp) unverifiedStoreFallback(label, null, ScanCoverage.NOT_ANALYZED)
            else ScanResult(label, null, Verdict.UNKNOWN,
                listOf("Hash computation failed or APK exceeds scan limit"), coverage = ScanCoverage.NOT_ANALYZED)
            return PackageApkScanDetail(res, inspected = false, skippedFiles = skippedFiles, apkHashes = hashes)
        }

        if (!applyRiskHeuristics && !inspectCodePatterns) {
            val cov = if (skippedFiles == 0 && !cancel()) ScanCoverage.FULL else ScanCoverage.PARTIAL
            return PackageApkScanDetail(
                ScanResult(label, primarySha, Verdict.UNKNOWN, listOf("No exact hash match; not proof of safety"), coverage = cov),
                inspected = true,
                skippedFiles = skippedFiles,
                apkHashes = hashes
            )
        }

        val baseFile = apkFiles.first()
        if (!baseFile.isFile || baseFile.length() <= 0L || baseFile.length() > MAX_HASH_APK) {
            val res = if (unverifiedStoreApp) unverifiedStoreFallback(label, primarySha, ScanCoverage.PARTIAL)
            else ScanResult(label, primarySha, Verdict.UNKNOWN, listOf("File unavailable or exceeds hash limit"),
                coverage = ScanCoverage.PARTIAL)
            return PackageApkScanDetail(res, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
        }
        if (baseFile.length() > maxApkBytes) {
            val res = if (unverifiedStoreApp) unverifiedStoreFallback(label, primarySha, ScanCoverage.PARTIAL)
            else ScanResult(label, primarySha, Verdict.UNKNOWN,
                listOf("Hash checked; archive exceeds the 180 MB pattern-inspection limit"), coverage = ScanCoverage.PARTIAL)
            return PackageApkScanDetail(res, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
        }

        val deceptiveDoubleExtension = HeuristicPolicy.hasDeceptiveDoubleExtension(label) ||
            HeuristicPolicy.hasDeceptiveDoubleExtension(baseFile.name)
        val maxBaseArchiveUncompressed = maxArchiveUncompressedBytes(maxApkBytes)
        val basePrecheck = precomputedBasePrecheck ?: SplitArchiveScanner.inspectZipCentralDirectory(
            file = baseFile,
            maxEntries = SplitArchiveScanner.MAX_INNER_ENTRIES,
            maxTotalUncompressed = maxBaseArchiveUncompressed
        )
        val basePrecheckFailed = basePrecheck.zipBomb || basePrecheck.entryLimitExceeded || basePrecheck.sizeLimitExceeded
        val baseRawEncrypted = !basePrecheck.encrypted && !basePrecheckFailed &&
            (RawApkZipReader.openOrNull(baseFile)?.use { it.hasAnyEncryptionIndicator() } == true)
        var encryptionFlagDetected = basePrecheck.encrypted || baseRawEncrypted
        var manifest: ApkManifestInfo? = try {
            manifestProvider(baseFile)
        } catch (t: Throwable) {
            if (HeuristicPolicy.isEncryptionZipException(t)) encryptionFlagDetected = true
            null
        }
        val packageName = manifest?.packageName
        if (apkFiles.size == 1 && !encryptionFlagDetected && packageName != null &&
            primarySha != null && verifyOwnApk(baseFile, packageName)) {
            return PackageApkScanDetail(ownApkResult(packageName, primarySha),
                inspected = true, skippedFiles = 0, apkHashes = hashes)
        }
        fun resolveEncryptedManifestIfNeeded() {
            if (manifest == null && encryptionFlagDetected) {
                manifest = runCatching { encryptedManifestProvider(baseFile) }.getOrNull()
            }
            if (manifest == null && unverifiedStoreApp) {
                manifest = fallbackManifestProvider()
            }
            if (encryptionFlagDetected && !basePrecheck.zipBomb &&
                (manifest == null || manifest?.hasAccessibilityService == false)
            ) {
                val parsedFromRaw = RawApkZipReader.openOrNull(baseFile)?.use { raw ->
                    readManifestViaRawReader(raw, baseFile.length())
                }
                if (parsedFromRaw != null) {
                    val current = manifest
                    manifest = if (current == null) {
                        parsedFromRaw
                    } else if (!current.hasAccessibilityService && parsedFromRaw.hasAccessibilityService) {
                        current.copy(hasAccessibilityService = true)
                    } else {
                        current
                    }
                }
            }
        }
        if (manifest == null || encryptionFlagDetected) {
            resolveEncryptedManifestIfNeeded()
        }
        var effectiveUnverifiedStore = unverifiedStoreApp ||
            (detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName))
        val preliminaryPermissions = manifest?.requestedPermissions ?: emptySet()
        val preliminaryAccessibility = manifest?.hasAccessibilityService == true
        val analyzeCode = inspectCodePatterns && (forceDexInspection || effectiveUnverifiedStore ||
            HeuristicPolicy.needsAdaptiveDex(isSideload, preliminaryAccessibility, preliminaryPermissions) ||
            manifest == null || encryptionFlagDetected)
        val reasons = mutableListOf<String>()
        var codeComplete = analyzeCode
        var hasDex = false
        var dexCount = 0
        var inspectedDex = 0
        var failedDex = 0
        var limitedDex = 0
        var unreadableSplitCount = 0
        var totalInflated = 0L
        val dexBudget = if (lowRam) 14L * 1024 * 1024 else MAX_DEX
        val aggregateBudget = if (lowRam) 30L * 1024 * 1024 else MAX_TOTAL_DEX
        val analysisDeadline = System.nanoTime() + if (lowRam) 1_800_000_000L else 3_500_000_000L
        val dexAccumulator = DexLite.ReportAccumulator()

        fun processAnalyzedDex(entryName: String, dex: ByteArray) {
            totalInflated += dex.size
            val report = try {
                DexLite.analyze(dex)
            } catch (_: OutOfMemoryError) {
                failedDex++
                codeComplete = false
                reasons += "DEX $entryName: OutOfMemoryError (not analyzed)"
                return
            }
            when (report.status) {
                DexLite.Status.COMPLETE -> {
                    dexAccumulator.add(report)
                    inspectedDex++
                }
                DexLite.Status.LIMITED -> {
                    dexAccumulator.add(report)
                    inspectedDex++
                    limitedDex++
                    codeComplete = false
                    reasons += "DEX $entryName: ${report.note.ifBlank { "analysis limit reached" }}"
                }
                DexLite.Status.FAILED -> {
                    failedDex++
                    codeComplete = false
                    reasons += "DEX $entryName: ${report.note.ifBlank { "DEX analysis failed" }}"
                }
            }
        }

        fun scanFileWithRawReader(
            targetFile: File,
            isSplitFile: Boolean,
            alreadyEnumeratedDexCount: Int = 0
        ): Boolean {
            val fileLen = targetFile.length()
            val maxArchiveUncompressed = maxArchiveUncompressedBytes(maxApkBytes)
            RawApkZipReader(targetFile).use { raw ->
                var hasManifestEntry = manifest != null
                var declaredArchiveUncompressed = 0L
                val dexEntries = ArrayList<RawApkZipReader.RawZipEntry>()
                for (entry in raw.entries) {
                    if (entry.name.endsWith("/")) continue
                    if (entry.uncompressedSize > 0L) {
                        val entryComp = if (entry.cdMethod != RawApkZipReader.METHOD_STORED && entry.compressedSize == 0L) 0L
                        else SplitArchiveScanner.effectiveCompressedBytes(entry.compressedSize, fileLen)
                        if (SplitArchiveScanner.exceedsCompressionRatio(entry.uncompressedSize, entryComp)) {
                            codeComplete = false
                            reasons += "Archive exceeds safe zip-bomb limits"
                            return true
                        }
                        declaredArchiveUncompressed =
                            if (declaredArchiveUncompressed > Long.MAX_VALUE - entry.uncompressedSize) Long.MAX_VALUE
                            else declaredArchiveUncompressed + entry.uncompressedSize
                        if (SplitArchiveScanner.exceedsCompressionRatio(declaredArchiveUncompressed, fileLen)) {
                            codeComplete = false
                            reasons += "Archive exceeds safe zip-bomb limits"
                            return true
                        }
                        if (declaredArchiveUncompressed > maxArchiveUncompressed) {
                            codeComplete = false
                            reasons += "Archive exceeds safe inspection limits"
                            return true
                        }
                    }
                    if (entry.name == "AndroidManifest.xml") hasManifestEntry = true
                    if (RawApkZipReader.DEX_ENTRY_REGEX.matches(entry.name)) {
                        dexEntries.add(entry)
                    }
                }
                if (alreadyEnumeratedDexCount == 0 && dexEntries.isNotEmpty()) {
                    hasDex = true
                    dexCount += dexEntries.size
                }
                if (!isSplitFile && !hasManifestEntry && manifest == null && !encryptionFlagDetected) {
                    return false
                }
                if (analyzeCode && dexEntries.isNotEmpty()) {
                    for ((dexIdx, entry) in dexEntries.withIndex()) {
                        if (dexIdx < alreadyEnumeratedDexCount) continue
                        if (cancel()) {
                            codeComplete = false
                            break
                        }
                        if (System.nanoTime() > analysisDeadline) {
                            codeComplete = false
                            limitedDex++
                            reasons += "APK DEX time budget reached; remaining DEX metadata only"
                            break
                        }
                        if (entry.uncompressedSize in 1L until 112L) {
                            codeComplete = false
                            failedDex++
                            reasons += "DEX ${entry.name}: invalid or truncated DEX header"
                            continue
                        }
                        val effectiveComp = if (entry.cdMethod != RawApkZipReader.METHOD_STORED && entry.compressedSize == 0L) 0L
                        else SplitArchiveScanner.effectiveCompressedBytes(entry.compressedSize, fileLen)
                        if (entry.uncompressedSize > 0L && SplitArchiveScanner.exceedsCompressionRatio(entry.uncompressedSize, effectiveComp)) {
                            codeComplete = false
                            limitedDex++
                            reasons += "DEX ${entry.name} metadata enumerated; size/budget prevents code analysis"
                            continue
                        }
                        val remainingAggregate = (aggregateBudget - totalInflated).coerceAtLeast(0L)
                        val allowedDex = minOf(dexBudget, remainingAggregate)
                        if (entry.uncompressedSize > allowedDex || allowedDex < 112L) {
                            codeComplete = false
                            limitedDex++
                            reasons += "DEX ${entry.name} metadata enumerated; size/budget prevents code analysis"
                            continue
                        }
                        try {
                            val dex = raw.readEntryBytes(entry, maxBytes = allowedDex)
                            if (SplitArchiveScanner.exceedsCompressionRatio(dex.size.toLong(), effectiveComp)) {
                                codeComplete = false
                                limitedDex++
                                reasons += "DEX ${entry.name} metadata enumerated; size/budget prevents code analysis"
                                continue
                            }
                            if (!RawApkZipReader.isDexPayload(dex) || dex.size < 112) {
                                codeComplete = false
                                failedDex++
                                reasons += "DEX ${entry.name}: invalid or encrypted DEX payload"
                                continue
                            }
                            processAnalyzedDex(entry.name, dex)
                        } catch (error: OutOfMemoryError) {
                            codeComplete = false
                            failedDex++
                            reasons += "DEX ${entry.name}: ${error.javaClass.simpleName} (not analyzed)"
                        } catch (error: Exception) {
                            codeComplete = false
                            failedDex++
                            reasons += "DEX ${entry.name}: ${error.javaClass.simpleName} (not analyzed)"
                        }
                    }
                }
            }
            return true
        }

        for ((index, file) in apkFiles.withIndex()) {
            val isSplit = index > 0
            if (cancel()) {
                codeComplete = false
                break
            }
            if (isSplit && (!file.isFile || !file.canRead() || file.length() <= 0L || file.length() > maxApkBytes)) {
                codeComplete = false
                if (file.length() > maxApkBytes) {
                    reasons += "Split ${file.name} exceeds the 180 MB pattern-inspection limit"
                }
                continue
            }
            val fileLen = file.length()
            val maxArchiveUncompressed = maxArchiveUncompressedBytes(maxApkBytes)
            val precheck = if (index == 0) basePrecheck else SplitArchiveScanner.inspectZipCentralDirectory(
                file = file,
                maxEntries = SplitArchiveScanner.MAX_INNER_ENTRIES,
                maxTotalUncompressed = maxArchiveUncompressed
            )
            val precheckFailed = precheck.zipBomb || precheck.entryLimitExceeded || precheck.sizeLimitExceeded
            val fileRawEncrypted = if (index == 0) {
                baseRawEncrypted
            } else {
                !precheck.encrypted && !precheckFailed &&
                    (RawApkZipReader.openOrNull(file)?.use { it.hasAnyEncryptionIndicator() } == true)
            }
            val fileEncrypted = precheck.encrypted || fileRawEncrypted
            if (fileEncrypted) {
                encryptionFlagDetected = true
                if (!isSplit && manifest == null) {
                    resolveEncryptedManifestIfNeeded()
                    effectiveUnverifiedStore = unverifiedStoreApp ||
                        (detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName))
                }
            }
            if (precheck.zipBomb) {
                if (!isSplit && corruptAsNotScanned && !encryptionFlagDetected) {
                    return PackageApkScanDetail(
                        SplitArchiveScanner.zipBombResult(label, hashes.values.firstOrNull()),
                        inspected = true,
                        skippedFiles = skippedFiles,
                        apkHashes = hashes
                    )
                }
                codeComplete = false
                reasons += "Archive exceeds safe zip-bomb limits"
                continue
            }
            if (precheck.entryLimitExceeded || precheck.sizeLimitExceeded) {
                if (!isSplit && corruptAsNotScanned && !encryptionFlagDetected) {
                    return PackageApkScanDetail(
                        SplitArchiveScanner.notScannedResult(label, "archive exceeds safe inspection limits"),
                        inspected = true,
                        skippedFiles = skippedFiles,
                        apkHashes = hashes
                    )
                }
                codeComplete = false
                reasons += "Archive exceeds safe inspection limits"
                continue
            }
            if (fileEncrypted) {
                try {
                    scanFileWithRawReader(file, isSplit)
                } catch (e: Exception) {
                    codeComplete = false
                    if (!isSplit) {
                        reasons += "Unreadable encrypted APK structure: ${e.javaClass.simpleName}"
                    } else {
                        unreadableSplitCount++
                        reasons += "Split ${file.name}: unreadable (${e.javaClass.simpleName})"
                    }
                }
                continue
            }
            var handledDexCount = 0
            var fallbackToRawOnEncryption = false
            try {
                var fileArchiveZipBomb = false
                var fileArchiveSizeLimit = false
                ZipFile(file).use { zip ->
                    var entryCount = 0
                    var hasManifest = false
                    var zipEntryLimitReached = false
                    var declaredArchiveUncompressed = 0L
                    val dexEntries = ArrayList<ZipEntry>()
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val e = entries.nextElement()
                        if (++entryCount > 10_000) {
                            zipEntryLimitReached = true
                            reasons += "ZIP entry limit reached"
                            codeComplete = false
                            break
                        }
                        if (!e.isDirectory && e.size > 0L) {
                            val entryComp = if (e.method != ZipEntry.STORED && e.compressedSize == 0L) 0L
                            else SplitArchiveScanner.effectiveCompressedBytes(e.compressedSize, fileLen)
                            if (SplitArchiveScanner.exceedsCompressionRatio(e.size, entryComp)) {
                                fileArchiveZipBomb = true
                                break
                            }
                            declaredArchiveUncompressed =
                                if (declaredArchiveUncompressed > Long.MAX_VALUE - e.size) Long.MAX_VALUE
                                else declaredArchiveUncompressed + e.size
                            if (SplitArchiveScanner.exceedsCompressionRatio(declaredArchiveUncompressed, fileLen)) {
                                fileArchiveZipBomb = true
                                break
                            }
                            if (declaredArchiveUncompressed > maxArchiveUncompressed) {
                                fileArchiveSizeLimit = true
                                break
                            }
                        }
                        if (e.name == "AndroidManifest.xml") hasManifest = true
                        if (RawApkZipReader.DEX_ENTRY_REGEX.matches(e.name)) {
                            hasDex = true
                            dexCount++
                            dexEntries.add(e)
                        }
                    }
                    if (fileArchiveZipBomb || fileArchiveSizeLimit) return@use
                    if (zipEntryLimitReached) {
                        if (!hasManifest && zip.getEntry("AndroidManifest.xml") != null) hasManifest = true
                        val seenDexNames = dexEntries.mapTo(HashSet()) { it.name }
                        val probes = sequenceOf("classes.dex") + (2..32).asSequence().map { "classes$it.dex" }
                        for (dexName in probes) {
                            if (dexName in seenDexNames) continue
                            val probed = zip.getEntry(dexName)
                            if (probed != null) {
                                hasDex = true
                                dexCount++
                                dexEntries.add(probed)
                                seenDexNames.add(dexName)
                            } else if (dexName != "classes.dex") {
                                break
                            }
                        }
                    }
                    if (!isSplit && !hasManifest && manifest == null && !encryptionFlagDetected) {
                        val res = when {
                            effectiveUnverifiedStore ->
                                unverifiedStoreFallback(manifest?.packageName ?: label, primarySha, ScanCoverage.PARTIAL)
                            corruptAsNotScanned ->
                                SplitArchiveScanner.notScannedResult(label, "archive is corrupted or missing AndroidManifest.xml")
                            else ->
                                ScanResult(label, primarySha, Verdict.UNKNOWN, listOf("Not a valid APK: AndroidManifest.xml missing"))
                        }
                        return PackageApkScanDetail(res, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
                    }
                    if (analyzeCode && dexEntries.isNotEmpty()) {
                        for ((dexIdx, e) in dexEntries.withIndex()) {
                            if (cancel()) {
                                codeComplete = false
                                break
                            }
                            if (System.nanoTime() > analysisDeadline) {
                                codeComplete = false
                                limitedDex++
                                reasons += "APK DEX time budget reached; remaining DEX metadata only"
                                break
                            }
                            if (e.size in 0L until 112L) {
                                codeComplete = false
                                failedDex++
                                reasons += "DEX ${e.name}: invalid or truncated DEX header"
                                handledDexCount = dexIdx + 1
                                continue
                            }
                            val effectiveComp = if (e.method != ZipEntry.STORED && e.compressedSize == 0L) 0L
                            else SplitArchiveScanner.effectiveCompressedBytes(e.compressedSize, fileLen)
                            if (SplitArchiveScanner.exceedsCompressionRatio(e.size, effectiveComp)) {
                                if (corruptAsNotScanned && !encryptionFlagDetected) {
                                    return PackageApkScanDetail(
                                        SplitArchiveScanner.zipBombResult(label, hashes.values.firstOrNull()),
                                        inspected = true,
                                        skippedFiles = skippedFiles,
                                        apkHashes = hashes
                                    )
                                }
                                codeComplete = false
                                limitedDex++
                                reasons += "DEX ${e.name} metadata enumerated; size/budget prevents code analysis"
                                handledDexCount = dexIdx + 1
                                continue
                            }
                            if (e.size > dexBudget || (e.size > 0L && e.size > aggregateBudget - totalInflated)) {
                                codeComplete = false
                                limitedDex++
                                reasons += "DEX ${e.name} metadata enumerated; size/budget prevents code analysis"
                                handledDexCount = dexIdx + 1
                                continue
                            }
                            try {
                                val remainingBudget = (aggregateBudget - totalInflated).coerceAtLeast(0L)
                                val allowedBytes = minOf(dexBudget, remainingBudget).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                                val acc = ExactByteAccumulator(
                                    maxBytes = allowedBytes,
                                    expectedSize = e.size,
                                    compressedSize = effectiveComp
                                )
                                var budgetExceeded = false
                                var ratioExceeded = false
                                zip.getInputStream(e).use { input ->
                                    val buffer = ByteArray(8192)
                                    while (true) {
                                        val n = input.read(buffer)
                                        if (n < 0) break
                                        val nextSize = acc.bytesRead.toLong() + n
                                        if (SplitArchiveScanner.exceedsCompressionRatio(nextSize, effectiveComp)) {
                                            ratioExceeded = true
                                            break
                                        }
                                        if (nextSize > allowedBytes.toLong() || !acc.append(buffer, 0, n)) {
                                            budgetExceeded = true
                                            break
                                        }
                                    }
                                }
                                if (ratioExceeded && corruptAsNotScanned && !encryptionFlagDetected) {
                                    return PackageApkScanDetail(
                                        SplitArchiveScanner.zipBombResult(label, hashes.values.firstOrNull()),
                                        inspected = true,
                                        skippedFiles = skippedFiles,
                                        apkHashes = hashes
                                    )
                                }
                                if (budgetExceeded || ratioExceeded) {
                                    codeComplete = false
                                    limitedDex++
                                    reasons += "DEX ${e.name} metadata enumerated; size/budget prevents code analysis"
                                    handledDexCount = dexIdx + 1
                                    continue
                                }
                                val dex = acc.takeExact()
                                processAnalyzedDex(e.name, dex)
                                handledDexCount = dexIdx + 1
                            } catch (error: OutOfMemoryError) {
                                codeComplete = false
                                failedDex++
                                reasons += "DEX ${e.name}: ${error.javaClass.simpleName} (not analyzed)"
                                handledDexCount = dexIdx + 1
                            } catch (error: Exception) {
                                if (HeuristicPolicy.isEncryptionZipException(error)) {
                                    encryptionFlagDetected = true
                                    fallbackToRawOnEncryption = true
                                    break
                                }
                                codeComplete = false
                                failedDex++
                                reasons += "DEX ${e.name}: ${error.javaClass.simpleName} (not analyzed)"
                                handledDexCount = dexIdx + 1
                            }
                        }
                    }
                }
                if (fallbackToRawOnEncryption) {
                    if (!isSplit && manifest == null) {
                        resolveEncryptedManifestIfNeeded()
                        effectiveUnverifiedStore = unverifiedStoreApp ||
                            (detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName))
                    }
                    runCatching { scanFileWithRawReader(file, isSplit, alreadyEnumeratedDexCount = handledDexCount) }
                        .onFailure { codeComplete = false }
                    continue
                }
                if (fileArchiveZipBomb) {
                    if (!isSplit && corruptAsNotScanned && !encryptionFlagDetected) {
                        return PackageApkScanDetail(
                            SplitArchiveScanner.zipBombResult(label, hashes.values.firstOrNull()),
                            inspected = true,
                            skippedFiles = skippedFiles,
                            apkHashes = hashes
                        )
                    }
                    codeComplete = false
                    reasons += "Archive exceeds safe zip-bomb limits"
                    continue
                }
                if (fileArchiveSizeLimit) {
                    if (!isSplit && corruptAsNotScanned && !encryptionFlagDetected) {
                        return PackageApkScanDetail(
                            SplitArchiveScanner.notScannedResult(label, "archive exceeds safe inspection limits"),
                            inspected = true,
                            skippedFiles = skippedFiles,
                            apkHashes = hashes
                        )
                    }
                    codeComplete = false
                    reasons += "Archive exceeds safe inspection limits"
                    continue
                }
            } catch (e: ZipException) {
                if (HeuristicPolicy.isEncryptionZipException(e) || fileRawEncrypted || precheck.encrypted) {
                    encryptionFlagDetected = true
                    if (!isSplit && manifest == null) {
                        resolveEncryptedManifestIfNeeded()
                        effectiveUnverifiedStore = unverifiedStoreApp ||
                            (detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName))
                    }
                    runCatching { scanFileWithRawReader(file, isSplit) }
                        .onFailure { err ->
                            codeComplete = false
                            if (!isSplit) {
                                reasons += "Unreadable encrypted APK structure: ${err.javaClass.simpleName}"
                            } else {
                                unreadableSplitCount++
                                reasons += "Split ${file.name}: unreadable APK archive"
                            }
                        }
                    continue
                }
                if (!isSplit) {
                    val res = when {
                        effectiveUnverifiedStore ->
                            unverifiedStoreFallback(manifest?.packageName ?: label, primarySha, ScanCoverage.PARTIAL)
                        corruptAsNotScanned ->
                            SplitArchiveScanner.notScannedResult(label, "archive is corrupted or unreadable")
                        else -> ScanResult(label, primarySha, Verdict.SUSPICIOUS,
                            listOf("Unreadable APK archive: invalid or damaged file. Review before installing; malware not proven."),
                            70, ScanCoverage.PARTIAL)
                    }
                    return PackageApkScanDetail(res, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
                }
                unreadableSplitCount++
                codeComplete = false
                reasons += "Split ${file.name}: unreadable APK archive"
            } catch (e: Exception) {
                if (HeuristicPolicy.isEncryptionZipException(e)) {
                    encryptionFlagDetected = true
                    if (!isSplit && manifest == null) {
                        resolveEncryptedManifestIfNeeded()
                        effectiveUnverifiedStore = unverifiedStoreApp ||
                            (detectImpostorStore && OfficialAppStores.isOfficial(manifest?.packageName))
                    }
                    runCatching { scanFileWithRawReader(file, isSplit) }
                        .onFailure { codeComplete = false }
                    continue
                }
                if (!isSplit) {
                    val res = when {
                        effectiveUnverifiedStore ->
                            unverifiedStoreFallback(manifest?.packageName ?: label, primarySha, ScanCoverage.PARTIAL)
                        corruptAsNotScanned ->
                            SplitArchiveScanner.notScannedResult(label, "archive is corrupted or unreadable")
                        else -> ScanResult(label, primarySha, Verdict.SUSPICIOUS,
                            listOf("Unreadable APK archive: ${e.javaClass.simpleName}. Further review needed; malware not proven."),
                            70, ScanCoverage.PARTIAL)
                    }
                    return PackageApkScanDetail(res, inspected = true, skippedFiles = skippedFiles, apkHashes = hashes)
                }
                unreadableSplitCount++
                codeComplete = false
                reasons += "Split ${file.name}: unreadable (${e.javaClass.simpleName})"
            }
        }

        return evaluateMergedFindings(
            label = label,
            primarySha = primarySha,
            hashes = hashes,
            skippedFiles = skippedFiles,
            manifest = manifest,
            effectiveUnverifiedStore = effectiveUnverifiedStore,
            applyRiskHeuristics = applyRiskHeuristics,
            analyzeCode = analyzeCode,
            codeComplete = codeComplete,
            hasDex = hasDex,
            dexCount = dexCount,
            inspectedDex = inspectedDex,
            failedDex = failedDex,
            unreadableSplitCount = unreadableSplitCount,
            preMergedDex = dexAccumulator.build(),
            isSideload = isSideload,
            initialReasons = reasons,
            encryptionFlagDetected = encryptionFlagDetected,
            deceptiveDoubleExtension = deceptiveDoubleExtension,
            unverifiedStoreFallback = unverifiedStoreFallback
        )
    }

    private fun maxArchiveUncompressedBytes(maxApkBytes: Long): Long = maxOf(
        SplitArchiveScanner.DEFAULT_MAX_TOTAL_INFLATED,
        minOf(SplitArchiveScanner.LARGE_MAX_TOTAL_INFLATED, maxApkBytes * 6L)
    )

    private fun readManifestViaRawReader(raw: RawApkZipReader, fileLen: Long): ApkManifestInfo? = runCatching {
        val entry = raw.findEntry("AndroidManifest.xml") ?: return@runCatching null
        if (entry.uncompressedSize > BinaryManifestParser.MAX_MANIFEST_BYTES) return@runCatching null
        val effectiveComp = if (entry.cdMethod != RawApkZipReader.METHOD_STORED && entry.compressedSize == 0L) 0L
        else SplitArchiveScanner.effectiveCompressedBytes(entry.compressedSize, fileLen)
        if (entry.uncompressedSize > 0L && SplitArchiveScanner.exceedsCompressionRatio(entry.uncompressedSize, effectiveComp)) {
            return@runCatching null
        }
        val bytes = raw.readEntryBytes(entry, BinaryManifestParser.MAX_MANIFEST_BYTES.toLong())
        if (SplitArchiveScanner.exceedsCompressionRatio(bytes.size.toLong(), effectiveComp)) return@runCatching null
        BinaryManifestParser.parse(bytes)
    }.getOrNull()

    internal fun evaluateMergedFindings(
        label: String,
        primarySha: String?,
        hashes: Map<String, String>,
        skippedFiles: Int,
        manifest: ApkManifestInfo?,
        effectiveUnverifiedStore: Boolean,
        applyRiskHeuristics: Boolean,
        analyzeCode: Boolean,
        codeComplete: Boolean,
        hasDex: Boolean,
        dexCount: Int,
        inspectedDex: Int,
        failedDex: Int,
        unreadableSplitCount: Int,
        dexReports: List<DexLite.Report> = emptyList(),
        isSideload: Boolean,
        initialReasons: List<String>,
        encryptionFlagDetected: Boolean = false,
        deceptiveDoubleExtension: Boolean = false,
        unverifiedStoreFallback: (String, String?, ScanCoverage) -> ScanResult,
        preMergedDex: DexLite.Report? = null
    ): PackageApkScanDetail {
        val reasons = initialReasons.toMutableList()
        var effectiveCodeComplete = codeComplete
        if (!hasDex) {
            reasons += "No standard DEX found; code inspection unavailable"
            effectiveCodeComplete = false
        }
        if (analyzeCode && inspectedDex < dexCount) {
            reasons += "Analyzed $inspectedDex of $dexCount DEX files; remaining code not assessed"
        } else if (!analyzeCode) {
            effectiveCodeComplete = false
        }

        val mergedDex = preMergedDex ?: DexLite.mergeReports(dexReports)
        val codeRefs = mergedDex.references
        val codeCalls = mergedDex.invoked

        var coverage = if ((!analyzeCode || (effectiveCodeComplete && hasDex && dexCount == inspectedDex && failedDex == 0 && unreadableSplitCount == 0)) &&
            manifest != null && skippedFiles == 0)
            ScanCoverage.FULL else ScanCoverage.PARTIAL
        if (manifest == null) {
            reasons += "Package manifest parser could not verify metadata"
            coverage = ScanCoverage.PARTIAL
        }
        if (!applyRiskHeuristics) {
            if (reasons.isEmpty()) reasons += "System APK inspected; no exact threat hash match (not proof of safety)"
            return PackageApkScanDetail(
                ScanResult(manifest?.packageName ?: label, primarySha, Verdict.UNKNOWN, reasons, coverage = coverage),
                inspected = true,
                skippedFiles = skippedFiles,
                apkHashes = hashes
            )
        }

        val antiAnalysis = HeuristicPolicy.assessAntiAnalysis(
            encryptionFlagDetected = encryptionFlagDetected,
            deceptiveDoubleExtension = deceptiveDoubleExtension
        )
        val perms = manifest?.requestedPermissions ?: emptySet()
        val accessibilityService = manifest?.hasAccessibilityService == true
        val isDangerousUnverifiedStore = HeuristicPolicy.dangerousUnverifiedStore(effectiveUnverifiedStore, accessibilityService, perms)
        val isDangerousSideload = HeuristicPolicy.dangerousSideload(isSideload, perms)

        if (isDangerousUnverifiedStore && antiAnalysis.markers.isEmpty()) {
            val hasSms = HeuristicPolicy.hasSmsPermission(perms)
            return PackageApkScanDetail(
                ScanResult(manifest?.packageName ?: label, primarySha, Verdict.SUSPICIOUS,
                    listOf(dangerousUnverifiedStoreReason(hasSms, accessibilityService)), 95, coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (isDangerousSideload && antiAnalysis.markers.isEmpty()) {
            val explanation = if (accessibilityService)
                "High-risk: not installed through an official app store; requests SMS access and Accessibility control. Recommend uninstalling; malware not proven."
            else "High-risk: not installed through an official app store and requests SMS access. Recommend uninstalling; malware not proven."
            return PackageApkScanDetail(
                ScanResult(manifest?.packageName ?: label, primarySha, Verdict.SUSPICIOUS,
                    listOf(explanation), 95, coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (manifest == null && antiAnalysis.markers.isEmpty()) {
            val pkgReasons = mutableListOf("Unreadable APK metadata: cannot verify requested permissions or code. Review before installing.")
            if (effectiveUnverifiedStore) pkgReasons += unverifiedStoreReason(label)
            return PackageApkScanDetail(
                ScanResult(label, primarySha, Verdict.SUSPICIOUS, pkgReasons, 75, ScanCoverage.PARTIAL),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        val dexFailedCompletely = !hasDex || (analyzeCode && failedDex > 0 && inspectedDex == 0)
        if (manifest != null && dexFailedCompletely && antiAnalysis.markers.isEmpty()) {
            val dexReasons = reasons.filterNot { it.startsWith("Code inspection not needed") }.toMutableList()
            dexReasons += "Unreadable DEX code; DEX analysis failed completely. Review this APK before installing."
            if (effectiveUnverifiedStore) dexReasons += unverifiedStoreReason(manifest.packageName ?: label)
            return PackageApkScanDetail(
                ScanResult(manifest.packageName ?: label, primarySha, Verdict.SUSPICIOUS, dexReasons, 75, ScanCoverage.PARTIAL),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }

        val resolvedPkgName = manifest?.packageName ?: label
        var score = 0
        if (antiAnalysis.scoreBonus > 0) {
            score += antiAnalysis.scoreBonus
            // Place any High-risk anti-analysis headline first; keep detailed markers right after.
            val nonHighRiskAntiReasons = antiAnalysis.reasons.filterNot { it.startsWith("High-risk:") }
            reasons.addAll(0, nonHighRiskAntiReasons)
            antiAnalysis.reasons.firstOrNull { it.startsWith("High-risk:") }?.let { reasons.add(0, it) }
        }
        if (manifest == null) {
            reasons += "Unreadable APK metadata: cannot verify requested permissions or code. Review before installing."
        } else if (dexFailedCompletely) {
            reasons += "Unreadable DEX code; DEX analysis failed completely. Review this APK before installing."
        }

        val scoredPermissions = mapOf(
            "android.permission.SEND_SMS" to 20,
            "android.permission.READ_SMS" to 15,
            "android.permission.RECEIVE_SMS" to 10,
            "android.permission.READ_CALL_LOG" to 10,
            "android.permission.SYSTEM_ALERT_WINDOW" to 10,
            "android.permission.REQUEST_INSTALL_PACKAGES" to 10,
            "android.permission.READ_CONTACTS" to 5,
            "android.permission.QUERY_ALL_PACKAGES" to 3
        )
        for ((permission, weight) in scoredPermissions) if (permission in perms) {
            reasons += "Requests ${permission.substringAfterLast('.')} (+$weight heuristic)"
            score += weight
        }
        if (accessibilityService && isSideload) {
            reasons += "Declares an Accessibility service (+35 heuristic)"
            score += 35
        }
        if ("android.permission.SEND_SMS" in perms && "android.permission.READ_SMS" in perms &&
            "android.permission.SYSTEM_ALERT_WINDOW" in perms) {
            reasons += "SMS sending, SMS reading and screen overlays requested together"
            score += 20
        }

        // Gate inherited and indirect DEX signals on dangerous manifest permissions.
        val dexAssessment = HeuristicPolicy.evaluateDexSignals(
            permissions = perms,
            hasAccessibilityService = accessibilityService,
            inheritedInvoked = mergedDex.inheritedInvoked,
            indirectInvoked = mergedDex.indirectInvoked
        )
        val effectiveCalls = codeCalls + dexAssessment.gatedInheritedCalls

        val smsNetwork = "sms-send" in effectiveCalls && "network" in effectiveCalls
        val loaderExec = "dynamic-code" in effectiveCalls && "process-exec" in effectiveCalls
        val accessibilityOverlay = accessibilityService &&
            ("accessibility-control" in effectiveCalls || "android.permission.SYSTEM_ALERT_WINDOW" in perms)
        val highRiskAccessibility = isSideload && accessibilityService &&
            ("android.permission.SYSTEM_ALERT_WINDOW" in perms ||
                "accessibility-control" in effectiveCalls ||
                "dynamic-code" in effectiveCalls ||
                "android.permission.REQUEST_INSTALL_PACKAGES" in perms ||
                "screen-capture" in effectiveCalls ||
                "device-admin" in effectiveCalls)
        val correlatedCode = (smsNetwork && (loaderExec || accessibilityOverlay)) ||
            (loaderExec && accessibilityOverlay)
        val loaderInstall = loaderExec && ("android.permission.REQUEST_INSTALL_PACKAGES" in perms ||
            "android.permission.SEND_SMS" in perms)
        if (highRiskAccessibility) {
            reasons.add(0, "High-risk: not installed through an official app store; declares Accessibility control with high-risk capabilities. Recommend uninstalling; malware not proven.")
            score += 75
        } else if (correlatedCode) {
            reasons += "Correlated invoked APIs and permissions: SMS/network, code loading or accessibility control"
            score += 75
        } else if (loaderInstall) {
            reasons += "Invoked loader and execution APIs with installation or SMS permission"
            score += 65
        } else if ("sms-send" in effectiveCalls && "android.permission.SEND_SMS" in perms) {
            reasons += "Invoked SMS-sending API with SMS permission"
            score += 35
        }
        if (dexAssessment.scoreBonus > 0) {
            score += dexAssessment.scoreBonus
            reasons.addAll(dexAssessment.reasons)
        }
        if (effectiveCalls.isNotEmpty()) reasons += "DEX invoked API categories: ${effectiveCalls.sorted().joinToString(", ")}"
        else if (codeRefs.isNotEmpty()) reasons += "DEX method references only (not proven called): ${codeRefs.sorted().joinToString(", ")}"
        if (analyzeCode && !effectiveCodeComplete) reasons += "Code analysis limited by device safety limits"

        if (isDangerousUnverifiedStore) {
            val hasSms = HeuristicPolicy.hasSmsPermission(perms)
            reasons.add(0, dangerousUnverifiedStoreReason(hasSms, accessibilityService))
            score = maxOf(score, 95)
            return PackageApkScanDetail(
                ScanResult(resolvedPkgName, primarySha, Verdict.SUSPICIOUS, reasons, score, coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (isDangerousSideload) {
            val explanation = if (accessibilityService)
                "High-risk: not installed through an official app store; requests SMS access and Accessibility control. Recommend uninstalling; malware not proven."
            else "High-risk: not installed through an official app store and requests SMS access. Recommend uninstalling; malware not proven."
            reasons.add(0, explanation)
            score = maxOf(score, 95)
            return PackageApkScanDetail(
                ScanResult(resolvedPkgName, primarySha, Verdict.SUSPICIOUS, reasons, score, coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (effectiveUnverifiedStore) {
            reasons += unverifiedStoreReason(resolvedPkgName)
            return PackageApkScanDetail(
                ScanResult(resolvedPkgName, primarySha, Verdict.SUSPICIOUS, reasons, maxOf(score, 75), coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (manifest == null || dexFailedCompletely) {
            score = maxOf(score, 75)
        }
        val suspiciousTrigger = "android.permission.SEND_SMS" in perms || correlatedCode || loaderInstall ||
            highRiskAccessibility || dexAssessment.escalate || antiAnalysis.markers.isNotEmpty() ||
            manifest == null || dexFailedCompletely
        val verdict = if (HeuristicPolicy.suspicious(score, suspiciousTrigger)) Verdict.SUSPICIOUS else Verdict.UNKNOWN

        if (!effectiveUnverifiedStore && HeuristicPolicy.overlayRisk(isSideload, perms) &&
            verdict != Verdict.SUSPICIOUS && !accessibilityService && antiAnalysis.markers.isEmpty() && !dexFailedCompletely) {
            return PackageApkScanDetail(
                ScanResult(resolvedPkgName, primarySha, Verdict.UNKNOWN,
                    listOf("Overlay permission requested: this app can ask to appear over other apps. Review before granting."),
                    0, coverage),
                inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
            )
        }
        if (reasons.isEmpty()) reasons += "No matching threat indicators; this is NOT proof of safety"
        return PackageApkScanDetail(
            ScanResult(resolvedPkgName, primarySha, verdict, reasons, score, coverage),
            inspected = true, skippedFiles = skippedFiles, apkHashes = hashes
        )
    }

    internal fun readManifestFromApkFile(file: File): ApkManifestInfo? = runCatching {
        if (RawApkZipReader.openOrNull(file)?.use { it.hasAnyEncryptionIndicator() } == true) {
            return@runCatching null
        }
        val fileLen = file.length()
        ZipFile(file).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml") ?: return@use null
            if (entry.size > BinaryManifestParser.MAX_MANIFEST_BYTES) return@use null
            val effectiveComp = if (entry.method != ZipEntry.STORED && entry.compressedSize == 0L) 0L
            else SplitArchiveScanner.effectiveCompressedBytes(entry.compressedSize, fileLen)
            if (SplitArchiveScanner.exceedsCompressionRatio(entry.size, effectiveComp)) return@use null
            zip.getInputStream(entry).use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > BinaryManifestParser.MAX_MANIFEST_BYTES ||
                        SplitArchiveScanner.exceedsCompressionRatio(total.toLong(), effectiveComp)
                    ) return@use null
                    out.write(buf, 0, n)
                }
                BinaryManifestParser.parse(out.toByteArray())
            }
        }
    }.getOrNull()

    /**
     * Read-only scanner for downloaded APKs, split-APK archives (.apks, .xapk, .apkm),
     * and unsupported archive labels (.rar, .7z). Never extracts or copies to cacheDir.
     */
    fun scanDownloadedFile(
        c: Context,
        file: File,
        label: String = file.name,
        allowLargeFiles: Boolean = false,
        cancel: () -> Boolean = { false }
    ): ScanResult {
        val lowRam = c.getSystemService(ActivityManager::class.java)?.isLowRamDevice == true
        return scanDownloadedFileInternal(
            file = file,
            label = label,
            allowLargeFiles = allowLargeFiles,
            lowRam = lowRam,
            cancel = cancel,
            matchHash = { sha -> ThreatStore.match(c, sha) },
            manifestProvider = { f -> archiveManifestInfo(c, f) ?: readManifestFromApkFile(f) },
            verifyOwnApk = { f, pkg -> pkg == OFFICIAL_PACKAGE_NAME && isOwnApk(c, f) },
            encryptedManifestProvider = { f -> ApkManifestFallback.extract(c.packageManager, f) }
        )
    }

    internal fun scanDownloadedFileInternal(
        file: File,
        label: String = file.name,
        allowLargeFiles: Boolean = false,
        lowRam: Boolean = false,
        cancel: () -> Boolean = { false },
        defaultMaxBytes: Long = SplitArchiveScanner.DEFAULT_MAX_ARCHIVE_BYTES,
        hardMaxBytes: Long = SplitArchiveScanner.HARD_MAX_ARCHIVE_BYTES,
        hashFile: (File) -> String? = ::sha256,
        matchHash: (String) -> ThreatStore.MatchSource = { ThreatStore.MatchSource.NONE },
        manifestProvider: (File) -> ApkManifestInfo? = ::readManifestFromApkFile,
        verifyOwnApk: (File, String) -> Boolean = { _, _ -> false },
        encryptedManifestProvider: (File) -> ApkManifestInfo? = { null }
    ): ScanResult {
        val kind = SplitArchiveScanner.classifyFileName(file.name)
        if (kind == SplitArchiveScanner.ArchiveKind.UNSUPPORTED_ARCHIVE) {
            val ext = file.name.substringAfterLast('.', "").lowercase()
            return SplitArchiveScanner.notScannedResult(label, "unsupported archive format (.$ext)")
        }
        if (!file.isFile || !file.canRead()) {
            return SplitArchiveScanner.notScannedResult(label, "file unavailable or unreadable")
        }
        val len = file.length()
        if (len <= 0L) {
            return SplitArchiveScanner.notScannedResult(label, "file is empty or unreadable")
        }
        if (!allowLargeFiles && len > defaultMaxBytes) {
            return SplitArchiveScanner.notScannedResult(label, "file exceeds the 150 MB size limit")
        }
        if (len > hardMaxBytes) {
            return SplitArchiveScanner.notScannedResult(label, "file exceeds the maximum safe scan size")
        }
        if (kind == SplitArchiveScanner.ArchiveKind.SPLIT_ARCHIVE) {
            return SplitArchiveScanner.scanSplitArchiveFile(
                file = file,
                label = label,
                allowLargeFiles = allowLargeFiles,
                lowRam = lowRam,
                detectImpostorStore = true,
                cancel = cancel,
                matchHash = matchHash,
                defaultMaxBytes = defaultMaxBytes,
                hardMaxBytes = hardMaxBytes
            )
        }
        val maxTotalUncompressed = if (allowLargeFiles) {
            SplitArchiveScanner.LARGE_MAX_TOTAL_INFLATED
        } else {
            maxOf(
                SplitArchiveScanner.DEFAULT_MAX_TOTAL_INFLATED,
                minOf(SplitArchiveScanner.LARGE_MAX_TOTAL_INFLATED, defaultMaxBytes * 6L)
            )
        }
        val precheck = SplitArchiveScanner.inspectZipCentralDirectory(
            file = file,
            maxEntries = SplitArchiveScanner.MAX_INNER_ENTRIES,
            maxTotalUncompressed = maxTotalUncompressed
        )
        if (!precheck.encrypted && (precheck.zipBomb || precheck.entryLimitExceeded || precheck.sizeLimitExceeded)) {
            val sha = hashFile(file)
            if (sha != null) {
                maliciousMatchResult(label, sha, matchHash(sha))?.let { return it }
            }
            return when {
                precheck.zipBomb -> SplitArchiveScanner.zipBombResult(label, sha)
                else -> SplitArchiveScanner.notScannedResult(label, "archive exceeds safe inspection limits")
            }
        }
        return scanPackageApks(
            label = label,
            apkFiles = listOf(file),
            inspectCodePatterns = true,
            applyRiskHeuristics = true,
            isSideload = true,
            forceDexInspection = true,
            detectImpostorStore = true,
            lowRam = lowRam,
            maxApkBytes = if (allowLargeFiles) hardMaxBytes else defaultMaxBytes,
            corruptAsNotScanned = true,
            cancel = cancel,
            hashFile = hashFile,
            matchHash = matchHash,
            manifestProvider = manifestProvider,
            verifyOwnApk = verifyOwnApk,
            encryptedManifestProvider = encryptedManifestProvider,
            precomputedBasePrecheck = precheck
        ).result
    }
}
