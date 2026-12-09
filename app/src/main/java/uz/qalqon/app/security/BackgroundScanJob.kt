package uz.qalqon.app.security

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.WorkManager
import androidx.work.workDataOf
import uz.qalqon.app.core.History
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatStore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Incremental on-device scan, scheduled by Android rather than a constantly running loop. */
object BackgroundScanJob {
    private const val PERIODIC = "qalqon_app_scan_12h"
    const val FIRST = "qalqon_app_scan_once"
    private const val KEY_FORCE = "force"
    internal val active = AtomicBoolean(false)
    fun cancelInitial(c: Context) {
        WorkManager.getInstance(c.applicationContext).cancelUniqueWork(FIRST)
    }
    fun schedule(c: Context) {
        val manager = WorkManager.getInstance(c.applicationContext)
        manager.cancelUniqueWork("qalqon_app_scan_first")
        manager.cancelUniqueWork("qalqon_scan_after_threat_update")
        if (!Prefs.accepted(c) || !Prefs.isOnboarded(c) || Prefs.isPaused(c) || !Prefs.backgroundScan(c)) {
            manager.cancelUniqueWork(PERIODIC)
            manager.cancelUniqueWork(FIRST)
            return
        }
        val battery = Constraints.Builder().setRequiresBatteryNotLow(true).build()
        val initial = Constraints.Builder().build()
        val bgPrefs = c.getSharedPreferences("background_scan", Context.MODE_PRIVATE)
        val firstRun = bgPrefs.getLong("last_success", 0L) == 0L
        val dbChanged = bgPrefs.getLong("last_db_revision", -1L) != ThreatStore.revision(c)
        // QALQON 0.8.1: a newly enqueued periodic job runs immediately. On first launch
        // it raced the first-run job (which the UI observes for progress), took the scan
        // lock and left the visible job retrying, so no progress/results appeared.
        // Delay the periodic job when the first-run scan is about to do the work.
        manager.enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<AppScanWorker>(12, TimeUnit.HOURS, 2, TimeUnit.HOURS)
                .setConstraints(battery)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
                .apply { if (firstRun) setInitialDelay(12, TimeUnit.HOURS) }
                .build())
        if (firstRun || dbChanged) {
            manager.enqueueUniqueWork(FIRST, ExistingWorkPolicy.KEEP,
                OneTimeWorkRequestBuilder<AppScanWorker>()
                    .setConstraints(if (firstRun) initial else battery)
                    .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
                    .build())
        }
    }
    internal fun isForced(worker: Worker): Boolean = worker.inputData.getBoolean(KEY_FORCE, false)
}

class AppScanWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    private val stop = AtomicBoolean(false)

    override fun onStopped() {
        stop.set(true)
        super.onStopped()
    }

    override fun doWork(): Result {
        val context = applicationContext
        if (!Prefs.accepted(context) || !Prefs.isOnboarded(context) || Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
            return Result.success()
        }
        if (!BackgroundScanJob.active.compareAndSet(false, true)) {
            DebugLog.info(context, "BackgroundScan", "Another background scan is running; retrying instead of scanning concurrently")
            return Result.retry()
        }
        return try {
            runCatching { PackageMonitor.reconcileChangedPackages(context) }
            val preferences = context.getSharedPreferences("background_scan", Context.MODE_PRIVATE)
            val revision = ThreatStore.revision(context)
            val force = BackgroundScanJob.isForced(this)
            var lastProgressAt = 0L
            val summary = DeviceScanner.runIfNeeded(
                context,
                stop,
                includeSharedFiles = false,
                deepScan = false,
                shouldSkip = {
                    !Prefs.accepted(context) || !Prefs.isOnboarded(context) ||
                        Prefs.isPaused(context) || !Prefs.backgroundScan(context) ||
                        (!force &&
                            System.currentTimeMillis() - preferences.getLong("last_success", 0L) in 0..(10 * 60 * 1000L) &&
                            preferences.getLong("last_db_revision", -1L) == revision)
                }
            ) { progress ->
                if (isStopped || Thread.currentThread().isInterrupted ||
                    Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
                    stop.set(true)
                }
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - lastProgressAt >= 180L || progress.checked == progress.total || progress.checked == 1) {
                    lastProgressAt = now
                    setProgressAsync(workDataOf("checked" to progress.checked,
                        "total" to progress.total, "current" to progress.current.take(100)))
                }
            }
            if (summary == null) {
                if (isStopped || stop.get()) {
                    return if (Prefs.isPaused(context) || !Prefs.backgroundScan(context)) Result.success()
                    else Result.retry()
                }
                DebugLog.info(context, "BackgroundScan", "Recent scan already covers this database revision; skipped")
                return Result.success()
            }
            if (isStopped || summary.cancelled) {
                if (Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
                    DebugLog.info(context, "BackgroundScan", "Scan cancelled due to pause or setting change")
                    return Result.success()
                }
                DebugLog.info(context, "BackgroundScan", "Scan interrupted; scheduling retry")
                return Result.retry()
            }
            val warningSignature = if (summary.warnings > 0) {
                summary.issues.map { "${it.verdict.name}:${it.label}:${it.reason.take(40)}" }
                    .sorted().joinToString("|")
            } else ""
            val previousSignature = preferences.getString("last_notified_sig", "").orEmpty()
            val shouldNotify = summary.warnings > 0 && warningSignature != previousSignature
            preferences.edit()
                .putLong("last_db_revision", revision)
                .putLong("last_success", System.currentTimeMillis())
                .putInt("checked", summary.installedChecked)
                .putInt("warnings", summary.warnings)
                .putInt("skipped", summary.skipped)
                .putString("last_notified_sig", if (summary.warnings > 0) warningSignature else "")
                .commit()
            History.append(context, "Background app scan", when {
                summary.maliciousCount + summary.highRiskCount > 0 -> "SCAN_THREATS"
                summary.warnings > 0 -> "SCAN_WARNINGS"
                summary.coverage == ScanCoverage.FULL -> "SCAN_DONE"
                else -> "SCAN_PARTIAL"
            }, "Checked ${summary.installedChecked} apps; dangerous ${summary.maliciousCount + summary.highRiskCount}; " +
                "warnings ${summary.warnings}; coverage ${summary.coverage}")
            if (shouldNotify) {
                Notifier.show(context,
                    LocalText.of(context, "QALQON: Ilovalarni ko‘rib chiqing", "QALQON: Иловаларни текширинг",
                        "QALQON: Проверьте приложения", "QALQON: Review app warnings"),
                    LocalText.of(context,
                        "${summary.warnings} ta ogohlantirish. Natijalarni QALQONda ko‘ring.",
                        "${summary.warnings} та огоҳлантириш. Натижаларни кўринг.",
                        "Предупреждений: ${summary.warnings}. Откройте QALQON.",
                        "${summary.warnings} warnings. Open QALQON for details."), Notifier.THREAT_ID,
                    destination = "apps")
            }
            Notifier.updateStatus(context)
            DebugLog.info(context, "BackgroundScan", "Background scan completed: ${summary.installedChecked} apps, ${summary.warnings} warnings")
            Result.success()
        } catch (e: Exception) {
            DebugLog.error(context, "BackgroundScan", "Background scan failed", e)
            History.append(context, "Background app scan", "ERROR", e.javaClass.simpleName)
            Result.retry()
        } finally {
            BackgroundScanJob.active.set(false)
        }
    }
}
