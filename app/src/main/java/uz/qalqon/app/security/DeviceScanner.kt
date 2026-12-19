package uz.qalqon.app.security

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs

/**
 * File-based local inspection of installed package archives, all readable splits, and optional
 * shared APKs. No root, no chat history, no unsupported assertion of scanning every private file.
 * Installed APK fingerprints and analysis use independent caches; DB revisions do not rehash unchanged APKs.
 */
object DeviceScanner {
    private val scannerGate = Any()
    data class Issue(val label: String, val verdict: Verdict, val reason: String)
    data class Progress(val checked: Int, val total: Int, val current: String, val phase: String = "apps")
    data class Summary(
        val installedChecked: Int,
        val fileApksChecked: Int,
        val warnings: Int,
        val unknown: Int,
        val skipped: Int,
        val sharedStorageIncluded: Boolean,
        val cancelled: Boolean,
        val issues: List<Issue>,
        val maliciousCount: Int = issues.count { it.verdict == Verdict.MALICIOUS },
        val suspiciousCount: Int = issues.count { it.verdict == Verdict.SUSPICIOUS },
        val partiallyAnalyzed: Int = 0,
        val notAnalyzed: Int = 0,
        val moreStorageApks: Boolean = false,
        val coverage: ScanCoverage = ScanCoverage.PARTIAL,
        val unverifiedSourceCount: Int = 0,
        val mode: String = "normal",
        val highRiskCount: Int = 0
    ) { val checked get() = installedChecked + fileApksChecked }
    internal fun hasFilePermission(c: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else c.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    /** Serializes APK scanning across manual, periodic, and post-install workers. */
    internal inline fun <T> withScannerGate(block: () -> T): T = synchronized(scannerGate) { block() }

    /** Run on WorkManager/worker thread, not main. Progress callback is called on that thread. */
    fun run(context: Context, cancel: AtomicBoolean,
            includeSharedFiles: Boolean = false, deepScan: Boolean = false,
            includeSystemApps: Boolean = false, scanInstalled: Boolean = true,
            systemOnly: Boolean = false,
            progress: (Progress) -> Unit): Summary = synchronized(scannerGate) {
        // Serialize manual and background scans so they cannot compete for CPU or
        // replace each other's stored verdicts while a scan is still running.
        scanInternal(context, cancel, includeSharedFiles, deepScan, includeSystemApps, scanInstalled, systemOnly, progress)
    }

    /** Atomically checks [shouldSkip] after acquiring [scannerGate] so a queued background scan
     *  does not run back-to-back right after a manual scan completes. */
    fun runIfNeeded(context: Context, cancel: AtomicBoolean,
                    includeSharedFiles: Boolean = false, deepScan: Boolean = false,
                    includeSystemApps: Boolean = false, scanInstalled: Boolean = true,
                    systemOnly: Boolean = false,
                    shouldSkip: () -> Boolean,
                    progress: (Progress) -> Unit): Summary? = synchronized(scannerGate) {
        if (cancel.get() || shouldSkip()) return@synchronized null
        scanInternal(context, cancel, includeSharedFiles, deepScan, includeSystemApps, scanInstalled, systemOnly, progress)
    }

    private fun scanInternal(context: Context, cancel: AtomicBoolean,
            includeSharedFiles: Boolean, deepScan: Boolean,
            includeSystemApps: Boolean, scanInstalled: Boolean, systemOnly: Boolean,
            progress: (Progress) -> Unit): Summary {
        val c = context.applicationContext
        if (deepScan) {
            val memory = ScanMemoryGuard.checkForDetailedScan(c)
            if (memory.criticalMemory) {
                DebugLog.info(c, "DeviceScanner", "Detailed scan aborted before start: ${memory.reason}")
                return Summary(
                    installedChecked = 0,
                    fileApksChecked = 0,
                    warnings = 0,
                    unknown = 0,
                    skipped = 0,
                    sharedStorageIncluded = false,
                    cancelled = false,
                    issues = emptyList(),
                    coverage = ScanCoverage.NOT_ANALYZED,
                    mode = ManualScanWorker.MODE_DETAILED
                )
            }
        }
        uz.qalqon.app.updates.ThreatStore.ensureLoaded(c)
        val startedEpoch = ProtectionStatus.epoch(c)
        val startedAt = System.currentTimeMillis()
        val pm = c.packageManager
        @Suppress("DEPRECATION")
        val apps = (if (scanInstalled) pm.getInstalledApplications(0) else emptyList())
            .filter { app ->
                app.packageName != c.packageName &&
                    (if (systemOnly) (app.flags and (ApplicationInfo.FLAG_SYSTEM or
                        ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0 else
                        includeSystemApps || (app.flags and (ApplicationInfo.FLAG_SYSTEM or
                            ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) == 0)
            }
            .sortedBy { it.packageName }
        val includeFiles = includeSharedFiles && hasFilePermission(c)
        // Shared storage is enumerated in resumable batches. It is not capped at a
        // single 200-APK batch, and Android-private files remain out of scope.
        var total = apps.size
        var processed = 0
        var appsChecked = 0
        var filesChecked = 0
        var warnings = 0
        var maliciousCount = 0
        var suspiciousCount = 0
        var highRiskCount = 0
        var unverifiedSourceCount = 0
        var unknown = 0
        var fileThreatSeverity = 0
        var skipped = 0
        var partiallyAnalyzed = 0
        var notAnalyzed = 0
        val issues = ArrayList<Issue>(40)
        fun addIssue(issue: Issue) {
            if (issues.size < 40) { issues.add(issue); return }
            // Warnings from unverified sources must not crowd a later confirmed
            // malware finding out of the bounded scan-results dashboard.
            val sourceIndex = issues.indexOfLast { it.reason.startsWith("Unverified installation source") }
            val lowerPriorityIndex = if (issue.verdict == Verdict.MALICIOUS)
                issues.indexOfLast { it.verdict != Verdict.MALICIOUS } else sourceIndex
            if (lowerPriorityIndex >= 0) issues[lowerPriorityIndex] = issue
        }
        val appReports = ArrayList<AppVerdictStore.Entry>(apps.size)
        fun record(label: String, result: ScanResult, storedFile: Boolean = false) {
            if (result.reasons.any { it.startsWith("High-risk:") }) highRiskCount++
            if (result.coverage == ScanCoverage.PARTIAL) partiallyAnalyzed++
            if (result.coverage == ScanCoverage.NOT_ANALYZED &&
                !(storedFile && SplitArchiveScanner.isNotScannedReason(result.primaryReason()))) {
                notAnalyzed++
            }
            if (storedFile) fileThreatSeverity = maxOf(fileThreatSeverity, when {
                result.verdict == Verdict.MALICIOUS -> 2
                result.verdict == Verdict.SUSPICIOUS && result.reasons.any { it.startsWith("High-risk:") } -> 2
                result.verdict == Verdict.SUSPICIOUS -> 1
                result.reasons.any { it.startsWith("Overlay permission requested") } -> 1
                else -> 0
            })
            when (result.verdict) {
                Verdict.MALICIOUS, Verdict.SUSPICIOUS -> {
                    warnings++
                    if (result.verdict == Verdict.MALICIOUS) maliciousCount++ else suspiciousCount++
                    addIssue(Issue(label, result.verdict, result.reasons.firstOrNull().orEmpty()))
                }
                Verdict.UNKNOWN -> {
                    if (storedFile && result.reasons.any { it.startsWith("Overlay permission requested") }) {
                        warnings++
                        addIssue(Issue(label, Verdict.UNKNOWN, result.reasons.firstOrNull().orEmpty()))
                    } else {
                        unknown++
                    }
                }
                Verdict.CLEAN -> Unit
            }
        }
        // Publish an immediate, indeterminate/provisional progress event before any
        // expensive APK read, so the first scan never appears frozen.
        progress(Progress(0, total, "", if (scanInstalled) "apps" else "files"))
        val verifiedStoreCache = HashMap<String, Boolean>()
        val priorVerdicts = if (scanInstalled && Build.VERSION.SDK_INT < 30) {
            AppVerdictStore.load(c).associateBy { it.pkg }
        } else {
            emptyMap()
        }
        for (app in apps) {
            if (cancel.get()) break
            var verdict = Verdict.UNKNOWN
            var inspected = false
            var coverage = ScanCoverage.NOT_ANALYZED
            var reason = "APK could not be inspected"
            var knownPlaySource: Boolean? = null
            var knownOfficialStore: String? = null
            val systemApp = AppVerdictStore.isSystemApp(app.flags)
            try {
                val prev = priorVerdicts[app.packageName]
                val forceLegacyInspection = Build.VERSION.SDK_INT < 30 && prev != null &&
                    !prev.playSource &&
                    (prev.verdict == Verdict.SUSPICIOUS || prev.reason.startsWith("Overlay permission requested"))
                val outcome = ScanEngine.scanInstalledPackage(
                    c = c,
                    app = app,
                    deep = deepScan,
                    cancel = { cancel.get() },
                    verifiedStoreCache = verifiedStoreCache,
                    forceFullInspection = forceLegacyInspection
                )
                val result = outcome.result
                knownPlaySource = outcome.playSource
                knownOfficialStore = outcome.officialStore
                if (outcome.inspected) {
                    appsChecked++
                    skipped += outcome.skippedFiles
                } else {
                    skipped++
                }
                verdict = result.verdict
                inspected = outcome.inspected
                coverage = result.coverage
                reason = result.primaryReason()
                if (!outcome.inspected && outcome.unverifiedStoreApp) {
                    knownPlaySource = false
                    knownOfficialStore = ""
                    reason = result.reasons.lastOrNull().orEmpty()
                    record(app.packageName, ScanResult(app.packageName, null, verdict, listOf(reason),
                        coverage = coverage))
                    unverifiedSourceCount++
                } else if (outcome.inspected) {
                    record(app.packageName, ScanResult(app.packageName, result.sha256, verdict, listOf(reason),
                        coverage = coverage))
                    // An unknown installation source is a warning even when a hash
                    // is not listed. Do not double-count a separately detected threat.
                    if (!systemApp && !outcome.playSource) {
                        unverifiedSourceCount++
                        if (reason.startsWith("Overlay permission requested") &&
                            verdict != Verdict.MALICIOUS && verdict != Verdict.SUSPICIOUS) {
                            warnings++
                            addIssue(Issue(app.packageName, Verdict.UNKNOWN, reason))
                        } else if (verdict != Verdict.MALICIOUS && verdict != Verdict.SUSPICIOUS) {
                            warnings++
                            addIssue(Issue(app.packageName, Verdict.SUSPICIOUS,
                                "Unverified installation source; no known malicious hash match"))
                        }
                    }
                }
            } catch (e: Exception) {
                skipped++
                DebugLog.error(c, "DeviceScanner", "Could not inspect ${app.packageName}", e)
            }
            appReports.add(AppVerdictStore.newEntry(c, app.packageName, verdict, reason, inspected,
                systemApp = systemApp, coverage = coverage,
                playSourceOverride = knownPlaySource, sourceStoreOverride = knownOfficialStore))
            processed++
            val displayName = runCatching { pm.getApplicationLabel(app).toString() }
                .getOrDefault(app.packageName)
            progress(Progress(processed, total, displayName))
        }
        val storedFindings = ArrayList<StoredApkStore.Entry>(20)
        fun flushStoredFindings() {
            if (storedFindings.isNotEmpty()) {
                StoredApkStore.add(c, storedFindings)
                storedFindings.clear()
            }
        }
        var pending = false
        if (includeFiles) {
            val deadline = android.os.SystemClock.elapsedRealtime() + 12L * 60 * 1000L
            var previousInaccessible = 0
            var emptyBatches = 0
            var completed = false
            while (!cancel.get()) {
                // A long-running scan has a time budget, not a permanent file cap.
                // Remaining files retain their checkpoint for the next run.
                if (android.os.SystemClock.elapsedRealtime() >= deadline) {
                    pending = true
                    break
                }
                val batch = StorageApkCursor.next(c, cancel)
                skipped += (batch.inaccessible - previousInaccessible).coerceAtLeast(0)
                previousInaccessible = batch.inaccessible
                if (batch.error.isNotEmpty()) {
                    DebugLog.info(c, "Scan", "Storage traversal deferred: ${batch.error}")
                    pending = true
                    break
                }
                total += batch.files.size
                if (batch.files.isEmpty()) {
                    if (!batch.unfinished) { completed = true; break }
                    // An empty batch can still have directories to explore.
                    // Never spin forever on an unreadable or pathological tree.
                    if (++emptyBatches >= 1000) { pending = true; break }
                    progress(Progress(processed, maxOf(total, processed + 1), "APK files", "files"))
                    continue
                }
                emptyBatches = 0
                val acknowledged = ArrayList<File>(100)
                for (f in batch.files) {
                    if (cancel.get()) break
                    try {
                        if (!f.isFile || !f.canRead()) skipped++
                        else {
                            val result = ScanEngine.scanDownloadedFile(
                                c = c,
                                file = f,
                                label = f.name,
                                allowLargeFiles = Prefs.scanLargeFiles(c),
                                cancel = { cancel.get() }
                            )
                            val primary = result.primaryReason()
                            if (result.sha256 != null) filesChecked++
                            else if (!SplitArchiveScanner.isNotScannedReason(primary)) skipped++
                            record(f.absolutePath, result.copy(reasons = if (primary.isNotEmpty()) listOf(primary) else result.reasons), storedFile = true)
                            storedFindings.add(StoredApkStore.Entry(f.absolutePath, result.label,
                                result.verdict, primary, f.length(), f.lastModified()))
                        }
                    } catch (error: Exception) {
                        skipped++
                        DebugLog.error(c, "Scan", "Stored APK inspection failed", error)
                    }
                    // Even a permanently unreadable file is acknowledged, otherwise
                    // it would block the queue forever. The skipped count exposes it.
                    acknowledged.add(f)
                    if (acknowledged.size >= 100) {
                        flushStoredFindings()
                        StorageApkCursor.acknowledge(c, acknowledged)
                        acknowledged.clear()
                    }
                    processed++
                    progress(Progress(processed, total, f.name, "files"))
                }
                flushStoredFindings()
                StorageApkCursor.acknowledge(c, acknowledged)
                if (cancel.get()) { pending = true; break }
                if (!batch.unfinished) { completed = true; break }
            }
            if (!completed) pending = true
        }
        // Deliberate fast/hash-only checks are not interrupted scans: coverage
        // describes completion of the chosen scan, while item-level metadata
        // still accurately says that full code analysis was not performed.
        val overallCoverage = computeOverallCoverage(
            scanInstalled = scanInstalled,
            systemOnly = systemOnly,
            appsEmpty = apps.isEmpty(),
            includeSharedFiles = includeSharedFiles,
            includeFiles = includeFiles,
            cancelled = cancel.get(),
            skipped = skipped,
            pending = pending,
            notAnalyzed = notAnalyzed,
            appsChecked = appsChecked,
            filesChecked = filesChecked
        )
        if (!cancel.get()) {
            // A storage-only scan must never clear installed-app findings.
            if (scanInstalled) {
                if (systemOnly) AppVerdictStore.putAll(c, appReports)
                else AppVerdictStore.replace(c, appReports, startedAt)
                val reports = AppVerdictStore.loadFresh(c)
                val storedSeverity = StoredApkStore.load(c).filter { entry ->
                    val f = File(entry.path)
                    f.isFile && f.length() == entry.size && f.lastModified() == entry.modified
                }.maxOfOrNull { ProtectionStatus.rankStoredApk(it) } ?: 0
                val effectiveFileSeverity = maxOf(fileThreatSeverity, storedSeverity)
                if (systemOnly) {
                    // System-app checks may escalate on confirmed malware, never clobber a completed user scan.
                    ProtectionStatus.noteSystemScan(c, reports)
                } else if (apps.isEmpty() || appsChecked > 0) {
                    // Uncancelled installed-app scan finished (missing optional storage permission
                    // or an isolated unreadable split must not trap the shield permanently ORANGE).
                    ProtectionStatus.completeScan(c, reports, effectiveFileSeverity, startedEpoch)
                } else {
                    ProtectionStatus.partialScan(c, reports, effectiveFileSeverity)
                }
            } else if (fileThreatSeverity > 0) ProtectionStatus.recordFileThreat(c, fileThreatSeverity)
        }
        val prioritizedIssues = issues.sortedWith(compareBy<Issue> {
            when {
                it.verdict == Verdict.MALICIOUS -> 0
                it.reason.startsWith("Unverified installation source") -> 2
                else -> 1
            }
        }.thenBy { it.label })
        return Summary(appsChecked, filesChecked, warnings, unknown, skipped,
            includeFiles, cancel.get(), prioritizedIssues, maliciousCount, suspiciousCount,
            partiallyAnalyzed, notAnalyzed, pending, overallCoverage, unverifiedSourceCount,
            highRiskCount = highRiskCount)
    }

    internal fun computeOverallCoverage(
        scanInstalled: Boolean,
        systemOnly: Boolean,
        appsEmpty: Boolean,
        includeSharedFiles: Boolean,
        includeFiles: Boolean,
        cancelled: Boolean,
        skipped: Int,
        pending: Boolean,
        notAnalyzed: Int,
        appsChecked: Int,
        filesChecked: Int
    ): ScanCoverage {
        val zeroUserAppsClean = scanInstalled && !systemOnly && appsEmpty && !cancelled
        val missingRequiredStorage = !scanInstalled && includeSharedFiles && !includeFiles
        val incomplete = cancelled || skipped > 0 || pending || notAnalyzed > 0 || missingRequiredStorage
        return when {
            zeroUserAppsClean && !incomplete -> ScanCoverage.FULL
            appsChecked + filesChecked == 0 -> ScanCoverage.NOT_ANALYZED
            incomplete -> ScanCoverage.PARTIAL
            else -> ScanCoverage.FULL
        }
    }
}
