package uz.qalqon.app.security

import android.app.job.JobScheduler
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatStore
import java.io.File

/**
 * Persistent shield severity and state reconciliation.
 *
 * A partial/new-app scan may escalate severity, while removal of flagged apps/APKs or a
 * completed device scan recomputes severity from live remaining findings so deleted items
 * never keep the shield stuck RED or ORANGE.
 */
object ProtectionStatus {
    const val ACTION_UPDATED = "uz.qalqon.security.STATUS_UPDATED"

    const val ACTION_GUARD_CHANGED = "uz.qalqon.security.GUARD_CHANGED"

    enum class Reason {
        RED_THREAT,
        PAUSED,
        GUARD_OFF,
        PERMISSION_NEEDED,
        SERVICE_CONNECTING,
        ORANGE_FINDINGS,
        ORANGE_PENDING_INSTALL,
        ORANGE_SCAN_NEEDED,
        ORANGE_DB_UPDATED,
        BLUE_PROTECTED
    }

    data class State(
        val level: ShieldPolicy.Level,
        val reason: Reason,
        val severity: Int,
        val completed: Boolean,
        val currentDatabase: Boolean,
        val pendingInstalls: Int
    )

    private fun prefs(c: Context) = c.getSharedPreferences("qalqon_shield_031", Context.MODE_PRIVATE)

    internal fun rankApp(entry: AppVerdictStore.Entry): Int = when {
        entry.verdict == Verdict.MALICIOUS -> 2
        entry.systemApp -> SystemAppPolicy.severity(entry.verdict)
        entry.group == "malicious" -> 2
        entry.group == "play" || entry.group == "trusted" -> 0
        entry.group == "suspicious" || entry.group == "risky" || entry.group == "review" -> 1
        else -> ShieldPolicy.risk(entry.verdict, entry.playSource)
    }

    internal fun rankStoredApk(entry: StoredApkStore.Entry): Int = when {
        entry.verdict == Verdict.MALICIOUS -> 2
        entry.verdict == Verdict.SUSPICIOUS && entry.reason.startsWith("High-risk:") -> 2
        entry.verdict == Verdict.SUSPICIOUS -> 1
        entry.reason.startsWith("Overlay permission requested") -> 1
        else -> 0
    }

    private fun broadcast(c: Context, action: String = ACTION_UPDATED) {
        c.sendBroadcast(Intent(action).setPackage(c.packageName))
        Notifier.updateStatus(c)
    }

    fun epoch(c: Context) = prefs(c).getLong("epoch", 0L)

    /** Called immediately when Android announces an install, before asynchronous scanning. */
    @Synchronized fun markNewInstall(c: Context) {
        val p = prefs(c)
        val pending = p.getInt("pending_installs", 0).coerceAtLeast(0) + 1
        p.edit().putInt("severity", maxOf(1, p.getInt("severity", 0)))
            .putInt("pending_installs", pending)
            .putLong("epoch", p.getLong("epoch", 0L) + 1L).commit()
        broadcast(c)
    }

    /** A threat database revision or toggle state change notifies UI & notification bar. */
    fun stateChanged(c: Context) = broadcast(c, ACTION_GUARD_CHANGED)

    private fun installedPackageSet(c: Context): Set<String>? = runCatching {
        val pm = c.packageManager
        @Suppress("DEPRECATION")
        val list = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
        } else {
            pm.getInstalledPackages(0)
        }
        list.mapTo(HashSet()) { it.packageName }
    }.getOrNull()

    private fun hasActivePackageScanJob(c: Context): Boolean =
        PostInstallQueue.isNotEmpty(c) || runCatching {
            val scheduler = c.getSystemService(JobScheduler::class.java)
            val targetClass = PackageScanJob::class.java.name
            scheduler.allPendingJobs.any { it.service.className == targetClass }
        }.getOrDefault(false)

    private fun remainingFindingRisks(c: Context, installed: Set<String>? = installedPackageSet(c)): List<Int> {
        val appRisks = AppVerdictStore.load(c)
            .filter { installed == null || it.pkg in installed }
            .map(::rankApp)
        val fileRisks = StoredApkStore.load(c).filter { entry ->
            val f = File(entry.path)
            f.isFile && f.length() == entry.size && f.lastModified() == entry.modified
        }.map(::rankStoredApk)
        return appRisks + fileRisks
    }

    /** Decrements pending_installs when a post-install job exits early or cannot inspect a removed package. */
    @Synchronized fun clearPendingInstall(c: Context) {
        val p = prefs(c)
        val prevPending = p.getInt("pending_installs", 0)
        if (prevPending <= 0) return
        val pending = (prevPending - 1).coerceAtLeast(0)
        val current = p.getInt("severity", 0)
        val nextSeverity = if (pending == 0) {
            ShieldPolicy.afterRemoval(current, remainingFindingRisks(c))
        } else {
            current
        }
        p.edit().putInt("pending_installs", pending).putInt("severity", nextSeverity).commit()
        broadcast(c)
    }

    @Synchronized fun noteApp(c: Context, entry: AppVerdictStore.Entry) {
        val p = prefs(c)
        val pending = PostInstallQueue.size(c)
        val current = p.getInt("severity", 0)
        val entryRisk = rankApp(entry)
        // Never let an incoming clean app overwrite a previously found threat or risky app.
        // Clear transient pending-install elevation once all pending scans finish clean.
        val nextSeverity = if (entryRisk > 0) {
            maxOf(current, entryRisk)
        } else if (pending == 0) {
            ShieldPolicy.afterRemoval(current, remainingFindingRisks(c))
        } else {
            current
        }
        p.edit().putInt("pending_installs", pending).putInt("severity", nextSeverity).commit()
        broadcast(c)
    }

    @Synchronized fun completeScan(c: Context, entries: List<AppVerdictStore.Entry>,
                                   fileThreatSeverity: Int = 0, startedEpoch: Long) {
        val p = prefs(c)
        val scanSeverity = maxOf(entries.maxOfOrNull(::rankApp) ?: 0, fileThreatSeverity)
        // If a package was installed mid-scan, keep pending elevation only while its job is still queued.
        val sameEpoch = p.getLong("epoch", 0L) == startedEpoch
        val stillPending = !sameEpoch && p.getInt("pending_installs", 0) > 0 && hasActivePackageScanJob(c)
        val severity = if (stillPending) maxOf(1, scanSeverity) else scanSeverity
        val edit = p.edit()
            .putInt("severity", severity)
            .putBoolean("completed", true)
            .putLong("db_revision", ThreatStore.revision(c))
            .putLong("completed_at", System.currentTimeMillis())
        if (!stillPending) edit.putInt("pending_installs", 0)
        edit.commit()
        broadcast(c)
    }

    /** System-app-only check may escalate on a confirmed malicious hash, but never clears a completed user-app scan. */
    @Synchronized fun noteSystemScan(c: Context, entries: List<AppVerdictStore.Entry>) {
        val p = prefs(c)
        val observed = entries.maxOfOrNull(::rankApp) ?: 0
        if (observed > p.getInt("severity", 0)) {
            p.edit().putInt("severity", observed).commit()
            broadcast(c)
        }
    }

    /** A genuinely failed/interrupted scan can raise an alert but MUST NOT clear an older threat. */
    @Synchronized fun partialScan(c: Context, entries: List<AppVerdictStore.Entry>, fileThreatSeverity: Int) {
        val p = prefs(c)
        val observed = maxOf(entries.maxOfOrNull(::rankApp) ?: 0, fileThreatSeverity)
        val edit = p.edit().putInt("severity", maxOf(observed, p.getInt("severity", 0)))
        if (!p.getBoolean("completed", false)) {
            edit.putBoolean("completed", false)
        }
        edit.commit()
        broadcast(c)
    }

    /** Storage-only results may escalate alerts but cannot clear installed app findings. */
    @Synchronized fun recordFileThreat(c: Context, severity: Int) {
        if (severity <= 0) return
        val p = prefs(c)
        val raised = maxOf(p.getInt("severity", 0), severity)
        p.edit().putInt("severity", raised).commit()
        broadcast(c)
    }

    /**
     * Reconciles stored verdict records and shield severity with the apps/APK files actually
     * present on the device right now. Fixes stale RED/ORANGE shields after uninstalls performed
     * either inside QALQON or from Android Settings/launcher, and heals orphaned pending_installs.
     */
    @Synchronized fun reconcileWithDevice(c: Context, broadcastIfChanged: Boolean = true): Boolean {
        val appCtx = c.applicationContext
        val installed = installedPackageSet(appCtx)
        if (installed != null) {
            val stalePkgs = AppVerdictStore.load(appCtx).map { it.pkg }.filter { it !in installed }
            if (stalePkgs.isNotEmpty()) {
                runCatching { AppVerdictStore.removeAll(appCtx, stalePkgs) }
                for (pkg in stalePkgs) {
                    runCatching { ManualScanWorker.removeIssue(appCtx, pkg) }
                }
            }
        }
        val p = prefs(appCtx)
        val currentSeverity = p.getInt("severity", 0)
        val currentPending = p.getInt("pending_installs", 0).coerceAtLeast(0)
        val effectivePending = if (currentPending > 0 && !hasActivePackageScanJob(appCtx)) 0 else currentPending
        val liveRisk = remainingFindingRisks(appCtx, installed).maxOrNull() ?: 0
        val nextSeverity = if (effectivePending > 0) maxOf(1, liveRisk) else liveRisk

        // Self-heal completed/db_revision if a completed background/manual scan already ran for
        // the current database revision (e.g., upgrading from an older version where partialScan
        // mistakenly cleared completed=false during a detailed scan without storage access).
        val revision = ThreatStore.revision(appCtx)
        var completed = p.getBoolean("completed", false)
        var savedRev = p.getLong("db_revision", -1L)
        if (!completed || savedRev != revision) {
            val bgPrefs = appCtx.getSharedPreferences("background_scan", Context.MODE_PRIVATE)
            if (bgPrefs.getLong("last_success", 0L) > 0L &&
                bgPrefs.getLong("last_db_revision", -1L) == revision &&
                AppVerdictStore.completedAt(appCtx) > 0L) {
                completed = true
                savedRev = revision
            }
        }

        val changed = nextSeverity != currentSeverity ||
            effectivePending != currentPending ||
            completed != p.getBoolean("completed", false) ||
            savedRev != p.getLong("db_revision", -1L)
        if (changed) {
            p.edit()
                .putInt("severity", nextSeverity)
                .putInt("pending_installs", effectivePending)
                .putBoolean("completed", completed)
                .putLong("db_revision", savedRev)
                .commit()
            if (broadcastIfChanged) broadcast(appCtx)
        }
        return changed
    }

    /** Called after Android confirms an app removal or a saved APK file is deleted. */
    @Synchronized fun recomputeAfterRemoval(c: Context) {
        val changed = reconcileWithDevice(c, broadcastIfChanged = false)
        if (!changed) {
            // Still ensure severity cannot stay above remaining findings even if PM lookup returned null.
            val p = prefs(c)
            val current = p.getInt("severity", 0)
            val updated = ShieldPolicy.afterRemoval(current, remainingFindingRisks(c))
            if (updated != current) p.edit().putInt("severity", updated).commit()
        }
        broadcast(c)
    }

    /** Full shield evaluation with the exact human-readable reason for the current state. */
    fun inspect(c: Context, guardActive: Boolean, accessibilityGranted: Boolean = guardActive): State {
        val p = prefs(c)
        val severity = p.getInt("severity", 0)
        val completed = p.getBoolean("completed", false)
        val currentDb = p.getLong("db_revision", -1L) == ThreatStore.revision(c)
        val pending = p.getInt("pending_installs", 0).coerceAtLeast(0)
        val paused = Prefs.isPaused(c)
        val enabled = Prefs.accepted(c) && Prefs.enabled(c)
        val effectiveGuard = guardActive && enabled && !paused
        val level = ShieldPolicy.level(effectiveGuard, severity, completed, currentDb)
        val reason = when {
            level == ShieldPolicy.Level.RED -> Reason.RED_THREAT
            level == ShieldPolicy.Level.GRAY -> when {
                paused -> Reason.PAUSED
                !Prefs.enabled(c) -> Reason.GUARD_OFF
                !accessibilityGranted -> Reason.PERMISSION_NEEDED
                else -> Reason.SERVICE_CONNECTING
            }
            level == ShieldPolicy.Level.ORANGE -> when {
                severity > 0 && pending > 0 -> Reason.ORANGE_PENDING_INSTALL
                severity > 0 -> Reason.ORANGE_FINDINGS
                !completed -> Reason.ORANGE_SCAN_NEEDED
                else -> Reason.ORANGE_DB_UPDATED
            }
            else -> Reason.BLUE_PROTECTED
        }
        return State(level, reason, severity, completed, currentDb, pending)
    }
}
