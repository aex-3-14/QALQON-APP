package uz.qalqon.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.ContextCompat
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.vpn.Quad9VpnService
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * Android 8+ (API 26+) compliant package lifecycle monitor.
 *
 * Manifest receivers for ACTION_PACKAGE_ADDED / ACTION_PACKAGE_REPLACED / ACTION_PACKAGE_REMOVED
 * are blocked by Android 8+ implicit broadcast limits (only ACTION_PACKAGE_FULLY_REMOVED is exempt).
 * This monitor combines:
 *  1. Dynamic context-registered BroadcastReceivers attached to live services (InstallGuardService, Quad9VpnService).
 *  2. PackageManager.getChangedPackages(sequenceNumber) reconciliation on resume/background runs for events
 *     that occurred while QALQON's process was not alive.
 */
object PackageMonitor {
    private const val PREFS = "qalqon_pkg_monitor"
    private const val KEY_SEQ = "changed_packages_seq"
    private const val KEY_BOOT = "boot_count"
    private const val DEDUPE_MS = 2_500L
    private val pkgRegex = Regex("[A-Za-z0-9_.]{3,150}")
    private val recentAdds = ConcurrentHashMap<String, Long>()
    private val recentRemovals = ConcurrentHashMap<String, Long>()
    private val reconcileLock = Any()
    private val removalExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-PkgRemoval").apply { isDaemon = true }
    }

    fun isValidPackage(context: Context, pkg: String?): Boolean =
        pkg != null && pkg != context.packageName && pkgRegex.matches(pkg)

    fun appLabelOrPackage(context: Context, pkg: String): String = runCatching {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= 33) {
            pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(pkg, 0)
        }
        pm.getApplicationLabel(info).toString().take(90).ifBlank { pkg }
    }.getOrDefault(pkg)

    fun registerDynamic(
        context: Context,
        observeOnly: Boolean = false,
        onPackageChanged: ((String) -> Unit)? = null
    ): BroadcastReceiver? {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent?) {
                val action = intent?.action ?: return
                val pkg = intent.data?.schemeSpecificPart
                if (!isValidPackage(ctx, pkg)) return
                val name = pkg!!
                if (observeOnly) {
                    if (!intent.getBooleanExtra(Intent.EXTRA_REPLACING, false) || action == Intent.ACTION_PACKAGE_REPLACED) {
                        onPackageChanged?.invoke(name)
                    }
                    return
                }
                when (action) {
                    Intent.ACTION_PACKAGE_ADDED -> {
                        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                        handlePackageAddedOrReplaced(ctx, name, isUpdate = false)
                        onPackageChanged?.invoke(name)
                    }
                    Intent.ACTION_PACKAGE_REPLACED -> {
                        handlePackageAddedOrReplaced(ctx, name, isUpdate = true)
                        onPackageChanged?.invoke(name)
                    }
                    Intent.ACTION_PACKAGE_REMOVED -> {
                        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                        val appCtx = ctx.applicationContext
                        val pending = goAsync()
                        removalExecutor.execute {
                            try {
                                handlePackageRemoved(appCtx, name)
                            } finally {
                                runCatching { pending.finish() }
                            }
                        }
                        onPackageChanged?.invoke(name)
                    }
                    Intent.ACTION_PACKAGE_FULLY_REMOVED -> {
                        val appCtx = ctx.applicationContext
                        val pending = goAsync()
                        removalExecutor.execute {
                            try {
                                handlePackageRemoved(appCtx, name)
                            } finally {
                                runCatching { pending.finish() }
                            }
                        }
                        onPackageChanged?.invoke(name)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
            addDataScheme("package")
        }
        return runCatching {
            ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            receiver
        }.onFailure {
            DebugLog.error(context, "PackageMonitor", "Failed registering dynamic package receiver", it)
        }.getOrNull()
    }

    fun unregisterDynamic(context: Context, receiver: BroadcastReceiver?) {
        if (receiver == null) return
        runCatching { context.unregisterReceiver(receiver) }
    }

    private fun shouldProcess(map: ConcurrentHashMap<String, Long>, pkg: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        val prev = map[pkg]
        if (prev != null && now - prev < DEDUPE_MS) return false
        map[pkg] = now
        if (map.size > 256) {
            val cutoff = now - DEDUPE_MS * 2
            map.entries.removeIf { it.value < cutoff }
        }
        return true
    }

    // Rebuild the UID maps on removal as well, without deleting the user's choices.
    private fun refreshVpnForPackage(appCtx: Context, pkg: String) {
        if (!Prefs.isPaused(appCtx) && (Quad9VpnService.isRunning || Quad9VpnService.isStarting) && Prefs.vpnAllowed(appCtx) &&
            AppAllowlistUpdater.active(appCtx).category(pkg)?.isExcludedByPolicy(
                pkg,
                Prefs.vpnExcludedApps(appCtx),
                Prefs.vpnIncludedMessengers(appCtx),
                quad9ForAllMessengers = Prefs.quad9ForMessengers(appCtx),
                canAttributePerUid = Build.VERSION.SDK_INT >= 29
            ) == false) {
            runCatching {
                appCtx.startService(
                    Intent(appCtx, Quad9VpnService::class.java)
                        .setAction(Quad9VpnService.ACTION_RECONFIGURE)
                        .putExtra(Quad9VpnService.EXTRA_REASON, "package_change:$pkg")
                )
            }
        }
    }

    fun handlePackageAddedOrReplaced(context: Context, pkg: String, isUpdate: Boolean = false) {
        val appCtx = context.applicationContext
        if (!Prefs.accepted(appCtx) || !isValidPackage(appCtx, pkg)) return
        if (!shouldProcess(recentAdds, pkg)) return

        refreshVpnForPackage(appCtx, pkg)
        if (!Prefs.isOnboarded(appCtx) || Prefs.isPaused(appCtx) || !Prefs.backgroundScan(appCtx)) return
        val queued = PostInstallQueue.enqueue(appCtx, pkg, isUpdate)
        if (queued) {
            runCatching { PostInstallScanWorker.enqueue(appCtx) }
                .onSuccess {
                    ProtectionStatus.markNewInstall(appCtx)
                }
                .onFailure {
                    DebugLog.error(appCtx, "PackageMonitor", "Unable to enqueue post-install worker", it)
                    History.append(appCtx, appLabelOrPackage(appCtx, pkg), "APP_SCAN_FAILED", "Unable to schedule post-install scan")
                }
        } else {
            History.append(appCtx, appLabelOrPackage(appCtx, pkg), "APP_SCAN_FAILED", "Unable to schedule post-install scan")
        }
    }

    fun handlePackageRemoved(context: Context, pkg: String) {
        val appCtx = context.applicationContext
        if (!isValidPackage(appCtx, pkg)) return
        if (!shouldProcess(recentRemovals, pkg)) return
        refreshVpnForPackage(appCtx, pkg)
        runCatching { PostInstallQueue.remove(appCtx, pkg) }
            .onFailure { DebugLog.error(appCtx, "Uninstall", "Failed to remove queued scan item", it) }
        runCatching { PostInstallVersionStore.remove(appCtx, pkg) }
            .onFailure { DebugLog.error(appCtx, "Uninstall", "Failed to remove post-install version cache", it) }
        runCatching { AppVerdictStore.remove(appCtx, pkg) }
            .onFailure { DebugLog.error(appCtx, "Uninstall", "Failed to remove stale app report", it) }
        runCatching { ManualScanWorker.removeIssue(appCtx, pkg) }
            .onFailure { DebugLog.error(appCtx, "Uninstall", "Failed to remove issue from scan summary", it) }
        runCatching { ProtectionStatus.recomputeAfterRemoval(appCtx) }
            .onFailure { DebugLog.error(appCtx, "Uninstall", "Failed to refresh shield after removal", it) }
    }

    fun baselineBootState(context: Context) {
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val pm = appCtx.packageManager
        val bootCount = runCatching {
            Settings.Global.getInt(appCtx.contentResolver, Settings.Global.BOOT_COUNT, -1)
        }.getOrDefault(-1)
        val currentSeq = runCatching { pm.getChangedPackages(0)?.sequenceNumber ?: 0 }.getOrDefault(0)
        prefs.edit().putInt(KEY_SEQ, currentSeq).putInt(KEY_BOOT, bootCount).apply()
    }

    /**
     * Reconciles package installs/updates/removals missed while QALQON's process was stopped,
     * using API 26+ PackageManager.getChangedPackages(). Safe to invoke off the main thread.
     */
    fun reconcileChangedPackages(context: Context) = synchronized(reconcileLock) {
        val appCtx = context.applicationContext
        if (!Prefs.accepted(appCtx)) return@synchronized
        val prefs = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val pm = appCtx.packageManager
        val bootCount = runCatching {
            Settings.Global.getInt(appCtx.contentResolver, Settings.Global.BOOT_COUNT, -1)
        }.getOrDefault(-1)
        val savedBoot = prefs.getInt(KEY_BOOT, -1)
        val savedSeq = prefs.getInt(KEY_SEQ, -1)

        // First launch or post-reboot sequence reset: baseline current sequence, reconcile
        // stale stored verdicts, and enqueue version-diff scan reconciliation.
        if (savedSeq < 0 || (bootCount >= 0 && savedBoot != bootCount)) {
            val currentSeq = runCatching { pm.getChangedPackages(0)?.sequenceNumber ?: 0 }.getOrDefault(0)
            prefs.edit().putInt(KEY_SEQ, currentSeq).putInt(KEY_BOOT, bootCount).apply()
            runCatching { ProtectionStatus.reconcileWithDevice(appCtx) }
            if (savedSeq >= 0 &&
                RebootVersionReconciler.shouldReconcile(AppVerdictStore.completedAt(appCtx)) &&
                Prefs.isOnboarded(appCtx) && !Prefs.isPaused(appCtx) && Prefs.backgroundScan(appCtx)
            ) {
                runCatching { PostInstallScanWorker.enqueue(appCtx, bootReconcile = true) }
            }
            return@synchronized
        }

        val changed = runCatching { pm.getChangedPackages(savedSeq) }.getOrNull()
        if (changed == null) {
            runCatching { ProtectionStatus.reconcileWithDevice(appCtx) }
            if (PostInstallQueue.isNotEmpty(appCtx) && Prefs.isOnboarded(appCtx) &&
                !Prefs.isPaused(appCtx) && Prefs.backgroundScan(appCtx)) {
                runCatching { PostInstallScanWorker.enqueue(appCtx) }
            }
            return@synchronized
        }
        prefs.edit().putInt(KEY_SEQ, changed.sequenceNumber).putInt(KEY_BOOT, bootCount).apply()
        val existingByPkg = AppVerdictStore.load(appCtx).associateBy { it.pkg }
        for (pkg in changed.packageNames) {
            if (!isValidPackage(appCtx, pkg)) continue
            val installedInfo = runCatching {
                if (Build.VERSION.SDK_INT >= 33) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
            }.getOrNull()
            if (installedInfo == null) {
                handlePackageRemoved(appCtx, pkg)
            } else {
                val cached = existingByPkg[pkg]
                val installedVer = AppVerdictStore.packageVersionCode(installedInfo)
                val versionChanged = cached == null ||
                    cached.updateTime != installedInfo.lastUpdateTime ||
                    (cached.versionCode >= 0L && cached.versionCode != installedVer)
                if (versionChanged) {
                    val isUpdate = cached != null ||
                        (installedInfo.firstInstallTime > 0L &&
                            installedInfo.lastUpdateTime > installedInfo.firstInstallTime)
                    handlePackageAddedOrReplaced(appCtx, pkg, isUpdate = isUpdate)
                }
            }
        }
        if (PostInstallQueue.isNotEmpty(appCtx) && Prefs.isOnboarded(appCtx) &&
            !Prefs.isPaused(appCtx) && Prefs.backgroundScan(appCtx)) {
            runCatching { PostInstallScanWorker.enqueue(appCtx) }
        }
    }
}
