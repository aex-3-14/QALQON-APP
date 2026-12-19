package uz.qalqon.app.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.WorkManager
import androidx.work.workDataOf
import org.json.JSONArray
import org.json.JSONObject
import uz.qalqon.app.R
import uz.qalqon.app.core.DebugDiagnosticsHooks
import uz.qalqon.app.core.History
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.ui.MainActivity
import java.util.concurrent.atomic.AtomicBoolean

/** Foreground WorkManager manual scan: outlives MainActivity and has a one-tap stop action. */
class ManualScanWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    companion object {
        const val UNIQUE = "qalqon_manual_device_scan"
        const val CHECKED = "checked"
        const val TOTAL = "total"
        const val CURRENT = "current"
        const val PERCENT = "percent"
        const val PHASE = "phase"
        const val FILE_ONLY = "file_only"
        const val SCAN_MODE = "scan_mode"
        const val MODE_NORMAL = "normal"
        const val MODE_DETAILED = "detailed"
        const val MODE_FILES = "files"
        const val MODE_SYSTEM = "system"
        private const val CHANNEL = "qalqon_manual_scan"
        private const val NOTIFICATION_ID = 746
        // Invalidate previous manual results that could contain older heuristic alerts.
        private const val REPORT_POLICY = "official-stores-verified-v2"
        @Volatile private var cachedResultId: String? = null
        @Volatile private var cachedResultRaw: String? = null
        @Volatile private var cachedResultSummary: DeviceScanner.Summary? = null
        private fun prefs(c: Context) = c.getSharedPreferences("manual_scan", Context.MODE_PRIVATE)
        @Synchronized fun start(c: Context, fileOnly: Boolean = false,
                                detailed: Boolean = false, systemOnly: Boolean = false): String {
            val wm = WorkManager.getInstance(c.applicationContext)
            // A previous scan can outlive its Activity. Never replace it, clear its
            // results or change the observed work ID because the button was tapped twice.
            val existing = runCatching {
                wm.getWorkInfosForUniqueWork(UNIQUE).get(2, java.util.concurrent.TimeUnit.SECONDS)
                    .firstOrNull { !it.state.isFinished }
            }.getOrNull()
            if (existing != null) {
                prefs(c).edit().putString("work_id", existing.id.toString()).commit()
                return existing.id.toString()
            }
            val mode = when {
                fileOnly -> MODE_FILES
                systemOnly -> MODE_SYSTEM
                detailed -> MODE_DETAILED
                else -> MODE_NORMAL
            }
            val request = OneTimeWorkRequestBuilder<ManualScanWorker>()
                .setInputData(workDataOf(FILE_ONLY to fileOnly, SCAN_MODE to mode)).build()
            prefs(c).edit().putString("work_id", request.id.toString()).remove("result").commit()
            wm.enqueueUniqueWork(UNIQUE, ExistingWorkPolicy.KEEP, request)
            return request.id.toString()
        }
        /** Enqueues a manual scan off the main thread so WorkManager Future lookup never stalls UI frames. */
        fun startAsync(
            c: Context,
            fileOnly: Boolean = false,
            detailed: Boolean = false,
            systemOnly: Boolean = false,
            onDone: (kotlin.Result<String>) -> Unit
        ) {
            val appCtx = c.applicationContext
            Thread({
                val outcome = runCatching { start(appCtx, fileOnly, detailed, systemOnly) }
                onDone(outcome)
            }, "QALQON-StartScan").apply { isDaemon = true }.start()
        }
        fun activeId(c: Context) = prefs(c).getString("work_id", "").orEmpty()
        fun lastCompletedAt(c: Context) = prefs(c).getLong("completed_at", 0L)
        fun cancel(c: Context) { WorkManager.getInstance(c.applicationContext).cancelUniqueWork(UNIQUE) }
        internal fun historyVerdict(mode: String, summary: DeviceScanner.Summary): String = when {
            summary.cancelled -> "SCAN_PARTIAL"
            summary.maliciousCount + summary.highRiskCount > 0 -> "SCAN_THREATS"
            summary.warnings > 0 -> "SCAN_WARNINGS"
            summary.coverage == ScanCoverage.FULL -> "SCAN_DONE"
            mode == MODE_DETAILED && summary.coverage != ScanCoverage.NOT_ANALYZED -> "SCAN_DONE"
            else -> "SCAN_PARTIAL"
        }
        fun loadResult(c: Context, id: String): DeviceScanner.Summary? {
            if (id.isBlank()) return null
            val raw = prefs(c).getString("result", null) ?: return null
            val prevRaw = cachedResultRaw
            if (id == cachedResultId && (raw === prevRaw || raw == prevRaw)) {
                return cachedResultSummary
            }
            val parsed = try {
                val o = JSONObject(raw)
                if (o.optString("id") != id || o.optString("policy") != REPORT_POLICY) null
                else {
                    val array = o.optJSONArray("issues") ?: JSONArray()
                    val issues = (0 until array.length()).mapNotNull { array.optJSONObject(it) }.map {
                        DeviceScanner.Issue(it.getString("label"), Verdict.valueOf(it.getString("verdict")), it.getString("reason"))
                    }
                    DeviceScanner.Summary(o.getInt("installed"), o.getInt("files"), o.getInt("warnings"),
                        o.getInt("unknown"), o.getInt("skipped"), o.getBoolean("shared"),
                        o.getBoolean("cancelled"), issues,
                        o.optInt("malicious", issues.count { it.verdict == Verdict.MALICIOUS }),
                        o.optInt("suspicious", issues.count { it.verdict == Verdict.SUSPICIOUS }),
                        o.optInt("partial"), o.optInt("not_analyzed"), o.optBoolean("remaining"),
                        runCatching { ScanCoverage.valueOf(o.optString("coverage", "PARTIAL")) }
                            .getOrDefault(ScanCoverage.PARTIAL), o.optInt("unverified_sources"),
                        o.optString("mode", MODE_NORMAL), o.optInt("high_risk"))
                }
            } catch (_: Exception) { null }
            cachedResultId = id
            cachedResultRaw = raw
            cachedResultSummary = parsed
            return parsed
        }
        @Synchronized fun removeIssue(c: Context, label: String): DeviceScanner.Summary? {
            val id = activeId(c)
            if (id.isBlank()) return null
            val current = loadResult(c, id) ?: return null
            val removed = current.issues.filter { it.label == label }
            if (removed.isEmpty()) return current
            val remaining = current.issues.filterNot { it.label == label }
            val removedMalicious = removed.count { it.verdict == Verdict.MALICIOUS }
            val removedHighRisk = removed.count { it.verdict != Verdict.MALICIOUS && it.reason.startsWith("High-risk:") }
            val removedSuspicious = removed.count { it.verdict == Verdict.SUSPICIOUS && !it.reason.startsWith("Unverified installation source") }
            val removedUnverified = removed.count {
                it.reason.startsWith("Unverified installation source") ||
                    it.reason.startsWith("Unverified app store:") ||
                    it.reason.contains("not installed through an official app store") ||
                    it.reason.startsWith("Overlay permission requested")
            }
            val removedWarnings = removed.count {
                it.verdict == Verdict.MALICIOUS || it.verdict == Verdict.SUSPICIOUS ||
                    it.reason.startsWith("Overlay permission requested")
            }
            val updated = current.copy(
                warnings = (current.warnings - removedWarnings).coerceAtLeast(0),
                issues = remaining,
                maliciousCount = (current.maliciousCount - removedMalicious).coerceAtLeast(0),
                suspiciousCount = (current.suspiciousCount - removedSuspicious).coerceAtLeast(0),
                unverifiedSourceCount = (current.unverifiedSourceCount - removedUnverified).coerceAtLeast(0),
                highRiskCount = (current.highRiskCount - removedHighRisk).coerceAtLeast(0)
            )
            save(c, id, updated, preserveTimestamp = true)
            return updated
        }
        private fun save(c: Context, id: String, s: DeviceScanner.Summary, preserveTimestamp: Boolean = false) {
            val issues = JSONArray()
            // Preserve enough of the full saved-APK path for the results screen
            // to resolve the exact StoredApkStore entry and display its folder.
            for (issue in s.issues.take(40)) issues.put(JSONObject()
                .put("label", issue.label.take(2048)).put("verdict", issue.verdict.name)
                .put("reason", issue.reason.take(300)))
            val data = JSONObject().put("id", id).put("policy", REPORT_POLICY)
                .put("installed", s.installedChecked)
                .put("files", s.fileApksChecked).put("warnings", s.warnings)
                .put("unknown", s.unknown).put("skipped", s.skipped)
                .put("shared", s.sharedStorageIncluded).put("cancelled", s.cancelled)
                .put("malicious", s.maliciousCount).put("suspicious", s.suspiciousCount)
                .put("partial", s.partiallyAnalyzed).put("not_analyzed", s.notAnalyzed)
                .put("remaining", s.moreStorageApks).put("coverage", s.coverage.name)
                .put("unverified_sources", s.unverifiedSourceCount)
                .put("mode", s.mode).put("high_risk", s.highRiskCount)
                .put("issues", issues)
            val edit = prefs(c).edit().putString("result", data.toString())
            if (!preserveTimestamp) edit.putLong("completed_at", System.currentTimeMillis())
            edit.commit()
        }
    }
    private val cancel = AtomicBoolean(false)
    private var lastNotify = 0L
    private fun notification(checked: Int, total: Int, current: String, uiPercent: Int? = null): Notification {
        val manager = applicationContext.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "QALQON manual scanning",
            NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(applicationContext, 746,
            Intent(applicationContext, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val stop = WorkManager.getInstance(applicationContext).createCancelPendingIntent(id)
        return Notification.Builder(applicationContext, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(LocalText.of(applicationContext, "QALQON • Ilovalar tekshirilmoqda",
                "QALQON • Иловалар текширилмоқда", "QALQON • Проверка приложений",
                "QALQON • Checking installed apps and APKs"))
            .setContentText(if (total > 0) "$checked / $total • ${current.take(36)}" else
                LocalText.of(applicationContext, "Tekshiruv tayyorlanmoqda…", "Текширув тайёрланмоқда…",
                    "Подготовка к проверке…", "Preparing scan…"))
            .setProgress(if (uiPercent == null) total.coerceAtLeast(1) else 100,
                uiPercent ?: checked, uiPercent == null && total <= 0)
            .setOngoing(true).setOnlyAlertOnce(true).setContentIntent(open)
            .addAction(Notification.Action.Builder(null, LocalText.of(applicationContext,
                "Tekshiruvni to‘xtatish", "Текширувни тўхтатиш", "Остановить проверку", "Stop scan"), stop).build())
            .build()
    }
    private fun foreground(checked: Int, total: Int, current: String): ForegroundInfo {
        val note = notification(checked, total, current)
        return if (Build.VERSION.SDK_INT >= 29) ForegroundInfo(NOTIFICATION_ID, note,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            else ForegroundInfo(NOTIFICATION_ID, note)
    }
    override fun doWork(): Result {
        if (uz.qalqon.app.core.Prefs.isPaused(applicationContext)) return Result.failure()
        val scanStartMs = android.os.SystemClock.elapsedRealtime()
        DebugLog.info(applicationContext, "Scan", "Manual device scan started")
        try {
            // Foreground is preferred for continuing outside the Activity, but a
            // device-specific notification/FGS rejection must not break the very
            // first user-initiated scan before one APK has been inspected.
            runCatching { setForegroundAsync(foreground(0, 0, "")).get() }
                .onFailure { DebugLog.error(applicationContext, "Scan",
                    "Foreground promotion failed; scanning in scheduled worker mode", it) }
            val context = applicationContext
            var latest = DeviceScanner.Progress(0, 0, "")
            setProgressAsync(workDataOf(CHECKED to 0, TOTAL to 0, CURRENT to "",
                PERCENT to 0, PHASE to "apps"))
            val mode = inputData.getString(SCAN_MODE) ?: MODE_NORMAL
            val fileOnly = mode == MODE_FILES || inputData.getBoolean(FILE_ONLY, false)
            val deep = mode == MODE_DETAILED
            val systemOnly = mode == MODE_SYSTEM
            if (deep) {
                val memory = ScanMemoryGuard.checkForDetailedScan(context)
                if (memory.criticalMemory) {
                    DebugLog.info(context, "Scan", "Detailed scan skipped due to critical memory: ${memory.reason}")
                    History.append(context, "Detailed scan", "SCAN_PARTIAL", "Skipped: critical low memory (${memory.reason})")
                    save(
                        context,
                        id.toString(),
                        DeviceScanner.Summary(
                            installedChecked = 0,
                            fileApksChecked = 0,
                            warnings = 0,
                            unknown = 0,
                            skipped = 0,
                            sharedStorageIncluded = false,
                            cancelled = false,
                            issues = emptyList(),
                            coverage = ScanCoverage.NOT_ANALYZED,
                            mode = mode
                        ),
                        preserveTimestamp = true
                    )
                    return Result.failure()
                }
            }
            // The storage inventory is discovered incrementally, so the number
            // of APK files is not known when the installed-app phase finishes.
            // Reserve space in the progress bar; never display 100% until the
            // entire scan completes and never move the bar backwards.
            val displayedProgress = ScanProgressTracker(deep, fileOnly)
            val summary = DeviceScanner.run(context, cancel,
                includeSharedFiles = deep || fileOnly, deepScan = deep,
                includeSystemApps = systemOnly, systemOnly = systemOnly,
                scanInstalled = !fileOnly) { progress ->
                if (isStopped || Thread.currentThread().isInterrupted ||
                    uz.qalqon.app.core.Prefs.isPaused(context)) cancel.set(true)
                latest = progress
                val displayedPercent = displayedProgress.update(
                    progress.checked, progress.total, progress.phase)
                val now = System.currentTimeMillis()
                if (now - lastNotify >= 850L || progress.checked == progress.total || progress.checked == 0) {
                    lastNotify = now
                    setProgressAsync(workDataOf(CHECKED to progress.checked,
                        TOTAL to progress.total, CURRENT to progress.current.take(90),
                        PERCENT to displayedPercent, PHASE to progress.phase))
                    runCatching {
                        context.getSystemService(NotificationManager::class.java)
                            .notify(NOTIFICATION_ID, notification(progress.checked, progress.total, progress.current, displayedPercent))
                    } // Android may hide/reject updates when notification permission was denied.
                }
            }
            val savedSummary = summary.copy(mode = mode)
            save(context, id.toString(), savedSummary)
            // A finished user-initiated installed-app scan replaces the initial
            // background scan: do not enqueue an identical first-run pass on reopen.
            if (!fileOnly && !systemOnly && !summary.cancelled &&
                (summary.installedChecked > 0 || summary.coverage == ScanCoverage.FULL)) {
                context.getSharedPreferences("background_scan", Context.MODE_PRIVATE).edit()
                    .putLong("last_success", System.currentTimeMillis())
                    .putLong("last_db_revision", uz.qalqon.app.updates.ThreatStore.revision(context))
                    .putInt("checked", summary.installedChecked)
                    .putInt("warnings", summary.warnings)
                    .putInt("skipped", summary.skipped)
                    .commit()
            }
            val elapsedMs = (android.os.SystemClock.elapsedRealtime() - scanStartMs).coerceAtLeast(0L)
            val storagePerm = DeviceScanner.hasFilePermission(context)
            DebugLog.info(
                context,
                "Scan",
                "Manual scan completed: ${summary.checked} APKs (mode=$mode, installed=${summary.installedChecked}, files=${summary.fileApksChecked}, shared=${summary.sharedStorageIncluded}, storagePerm=$storagePerm, elapsed=${elapsedMs}ms), ${summary.warnings} warnings (${summary.unverifiedSourceCount} unverified-source apps), ${summary.skipped} skipped"
            )
            DebugDiagnosticsHooks.logScanFindings(context, summary.issues)
            History.append(context, when (mode) {
                MODE_FILES -> "Stored APK scan"
                MODE_SYSTEM -> "System app check"
                MODE_DETAILED -> "Detailed scan"
                else -> "Phone scan"
            }, historyVerdict(mode, summary),
                "Installed ${summary.installedChecked}; saved APK files ${summary.fileApksChecked}; " +
                "known malware ${summary.maliciousCount}; warnings ${summary.warnings}; coverage ${summary.coverage}; " +
                "skipped ${summary.skipped}; remaining storage APKs ${summary.moreStorageApks}; cancelled ${summary.cancelled}")
            if (!summary.cancelled && summary.warnings > 0) Notifier.show(context,
                LocalText.of(context, "QALQON: Ogohlantirishlar", "QALQON: Огоҳлантиришлар",
                    "QALQON: Найдены предупреждения", "QALQON: Scan found warnings"),
                LocalText.of(context, "${summary.warnings} ta topilma. Tafsilotlarni QALQONda ko‘ring.",
                    "${summary.warnings} та топилма. QALQONни очинг.",
                    "Найдено: ${summary.warnings}. Откройте QALQON для деталей.",
                    "${summary.warnings} findings. Open QALQON for details."), Notifier.THREAT_ID,
                destination = if (fileOnly) "scan" else "apps")
            return Result.success(workDataOf(CHECKED to latest.checked, TOTAL to latest.total))
        } catch (e: Exception) {
            DebugLog.error(applicationContext, "Scan", "Manual scan failed", e)
            if (isStopped || cancel.get()) return Result.failure()
            History.append(applicationContext, "Device scan", "ERROR", "Scan: ${e.javaClass.simpleName}")
            return Result.failure()
        }
    }
    override fun onStopped() {
        cancel.set(true)
        super.onStopped()
    }
}
