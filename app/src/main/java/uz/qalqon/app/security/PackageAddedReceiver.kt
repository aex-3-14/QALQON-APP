package uz.qalqon.app.security

import android.app.job.JobParameters
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import androidx.work.BackoffPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.HistoryEventPolicy
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatStore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Broadcast receiver only enqueues durable-ish background work; never scans in onReceive. */
class PackageAddedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action
        if (action !in setOf(Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REPLACED)
            || !Prefs.accepted(context)) return
        // Android sends ACTION_PACKAGE_ADDED (EXTRA_REPLACING=true) followed by ACTION_PACKAGE_REPLACED
        // on every app update. Ignore the replacing ADDED event to avoid double-triggering scans.
        if (action == Intent.ACTION_PACKAGE_ADDED &&
            intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        val pkg = intent?.data?.schemeSpecificPart ?: return
        PackageMonitor.handlePackageAddedOrReplaced(
            context, pkg, isUpdate = (action == Intent.ACTION_PACKAGE_REPLACED)
        )
    }
}

/**
 * Single unique WorkManager worker draining the persistent [PostInstallQueue] keyed by full packageName.
 * Never removes a queue entry until its verdict (including version info) is durably saved or the app
 * is confirmed uninstalled.
 */
class PostInstallScanWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    companion object {
        const val UNIQUE = "qalqon_post_install_scan_queue"
        private const val KEY_BOOT_RECONCILE = "boot_reconcile"
        private val workerLooping = AtomicBoolean(false)

        fun enqueue(c: Context, bootReconcile: Boolean = false) {
            val appCtx = c.applicationContext
            val policy = if (!bootReconcile && workerLooping.get()) {
                ExistingWorkPolicy.KEEP
            } else {
                ExistingWorkPolicy.APPEND_OR_REPLACE
            }
            val request = OneTimeWorkRequestBuilder<PostInstallScanWorker>()
                .setInputData(workDataOf(KEY_BOOT_RECONCILE to bootReconcile))
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(appCtx).enqueueUniqueWork(UNIQUE, policy, request)
        }
    }

    @Suppress("DEPRECATION")
    private fun reconcileBootVersions(context: Context) {
        if (!RebootVersionReconciler.shouldReconcile(AppVerdictStore.completedAt(context))) {
            PackageMonitor.baselineBootState(context)
            return
        }
        val pm = context.packageManager
        val savedEntries = AppVerdictStore.load(context)
        val installedList = runCatching {
            val all = if (Build.VERSION.SDK_INT >= 33) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
            } else {
                pm.getInstalledPackages(0)
            }
            all.mapNotNull { info ->
                val appInfo = info.applicationInfo ?: return@mapNotNull null
                RebootVersionReconciler.InstalledVersion(
                    packageName = info.packageName,
                    versionCode = AppVerdictStore.packageVersionCode(info),
                    lastUpdateTime = info.lastUpdateTime,
                    systemApp = AppVerdictStore.isSystemApp(appInfo.flags)
                )
            }
        }.getOrElse {
            val candidatePkgs = (savedEntries.map { it.pkg } +
                PostInstallQueue.peekAll(context).map { it.packageName }).distinct()
            candidatePkgs.mapNotNull { pkg ->
                runCatching {
                    val info = if (Build.VERSION.SDK_INT >= 33) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        pm.getPackageInfo(pkg, 0)
                    }
                    val appInfo = info.applicationInfo ?: return@runCatching null
                    RebootVersionReconciler.InstalledVersion(
                        packageName = info.packageName,
                        versionCode = AppVerdictStore.packageVersionCode(info),
                        lastUpdateTime = info.lastUpdateTime,
                        systemApp = AppVerdictStore.isSystemApp(appInfo.flags)
                    )
                }.getOrNull()
            }
        }
        val savedVersions = savedEntries.map {
            RebootVersionReconciler.SavedVersion(
                packageName = it.pkg,
                versionCode = it.versionCode,
                lastUpdateTime = it.updateTime,
                systemApp = it.systemApp,
                inspected = it.inspected
            )
        }
        val diff = RebootVersionReconciler.computeDiff(installedList, savedVersions, context.packageName)
        for (uninstalledPkg in diff.uninstalled) {
            runCatching { PackageMonitor.handlePackageRemoved(context, uninstalledPkg) }
        }
        if (diff.toEnqueue.isNotEmpty()) {
            PostInstallQueue.enqueueAll(context, diff.toEnqueue)
            ProtectionStatus.reconcileWithDevice(context, broadcastIfChanged = true)
        }
        PackageMonitor.baselineBootState(context)
    }

    @Suppress("DEPRECATION")
    override fun doWork(): Result {
        val context = applicationContext
        if (!Prefs.accepted(context) || !Prefs.isOnboarded(context) ||
            Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
            return Result.success()
        }
        workerLooping.set(true)
        var shouldRetry = false
        val prevThreadPriority = Thread.currentThread().priority
        val prevProcessPriority = runCatching { Process.getThreadPriority(Process.myTid()) }.getOrNull()
        runCatching { Thread.currentThread().priority = Thread.MIN_PRIORITY }
        runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND) }
        try {
            ThreatStore.ensureLoaded(context)
            if (inputData.getBoolean(KEY_BOOT_RECONCILE, false)) {
                runCatching { reconcileBootVersions(context) }
                    .onFailure { DebugLog.error(context, "PostInstall", "Boot version reconciliation failed", it) }
            }
            val verifiedStoreCache = HashMap<String, Boolean>()
            while (true) {
                if (isStopped || Thread.currentThread().isInterrupted ||
                    Prefs.isPaused(context) || !Prefs.backgroundScan(context) ||
                    !Prefs.accepted(context) || !Prefs.isOnboarded(context)) {
                    shouldRetry = !Prefs.isPaused(context) && Prefs.backgroundScan(context)
                    break
                }
                val item = PostInstallQueue.peekNext(context) ?: break
                val name = item.packageName
                if (!PackageMonitor.isValidPackage(context, name)) {
                    PostInstallQueue.remove(context, name)
                    continue
                }
                val pkgInfo = try {
                    if (Build.VERSION.SDK_INT >= 33) {
                        context.packageManager.getPackageInfo(name, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        context.packageManager.getPackageInfo(name, 0)
                    }
                } catch (_: PackageManager.NameNotFoundException) {
                    PackageMonitor.handlePackageRemoved(context, name)
                    PostInstallQueue.remove(context, name)
                    continue
                }
                val appInfo = pkgInfo.applicationInfo
                if (appInfo == null || appInfo.sourceDir.isNullOrBlank()) {
                    PackageMonitor.handlePackageRemoved(context, name)
                    PostInstallQueue.remove(context, name)
                    continue
                }
                val systemApp = AppVerdictStore.isSystemApp(appInfo.flags)
                val currentVersion = AppVerdictStore.packageVersionCode(pkgInfo)
                val dbRevision = ThreatStore.revision(context)
                val alreadyScanned = PostInstallVersionStore.hasScanned(context, name, currentVersion, dbRevision)
                val srcSnapshot = AppVerdictStore.installSourceSnapshot(context, name)
                val policyDecision = PostInstallScanPolicy.evaluate(
                    sdkInt = Build.VERSION.SDK_INT,
                    isSystemApp = systemApp,
                    alreadyScannedSameVersion = alreadyScanned,
                    installingPackageName = srcSnapshot.installing,
                    initiatingPackageName = srcSnapshot.initiating,
                    isVerifiedSystemPackage = { installer ->
                        AppVerdictStore.isVerifiedSystemStore(context, installer, verifiedStoreCache)
                    }
                )
                if (!policyDecision.shouldScan) {
                    PostInstallQueue.remove(context, name)
                    ProtectionStatus.clearPendingInstall(context)
                    continue
                }
                val prevEntry = AppVerdictStore.load(context).firstOrNull { it.pkg == name }
                val outcome = DeviceScanner.withScannerGate {
                    if (isStopped || Thread.currentThread().isInterrupted ||
                        Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
                        null
                    } else {
                        ScanEngine.scanInstalledPackage(
                            c = context,
                            app = appInfo,
                            deep = false,
                            cancel = {
                                isStopped || Thread.currentThread().isInterrupted ||
                                    Prefs.isPaused(context) || !Prefs.backgroundScan(context)
                            },
                            verifiedStoreCache = verifiedStoreCache,
                            isPostInstall = true
                        )
                    }
                }
                if (outcome == null) {
                    shouldRetry = !Prefs.isPaused(context) && Prefs.backgroundScan(context)
                    break
                }
                if (isStopped || Thread.currentThread().isInterrupted ||
                    Prefs.isPaused(context) || !Prefs.backgroundScan(context)) {
                    shouldRetry = !Prefs.isPaused(context) && Prefs.backgroundScan(context)
                    break
                }
                val result = outcome.result
                val reason = result.primaryReason()
                val entry = AppVerdictStore.newEntry(
                    c = context,
                    pkg = name,
                    verdict = result.verdict,
                    reason = reason,
                    inspected = outcome.inspected,
                    systemApp = outcome.systemApp,
                    coverage = result.coverage,
                    playSourceOverride = outcome.playSource,
                    sourceStoreOverride = outcome.officialStore
                )
                // Remove queue item ONLY after the verdict + version info are durably saved.
                if (!AppVerdictStore.put(context, entry)) {
                    shouldRetry = true
                    break
                }
                PostInstallVersionStore.markScanned(context, name, currentVersion, dbRevision)
                PostInstallQueue.remove(context, name)
                HistoryEventPolicy.forPostInstall(
                    appName = entry.name,
                    pkg = name,
                    verdict = result.verdict,
                    reason = reason,
                    inspected = outcome.inspected,
                    coverage = result.coverage,
                    systemApp = outcome.systemApp,
                    playSource = outcome.playSource,
                    sourceStore = entry.sourceStore,
                    group = entry.group,
                    isUpdate = item.isUpdate
                )?.let { record ->
                    History.append(context, record.title, record.verdict, record.detail)
                }
                ProtectionStatus.noteApp(context, entry)

                if (result.verdict == Verdict.MALICIOUS || result.verdict == Verdict.SUSPICIOUS) {
                    val dangerous = result.verdict == Verdict.MALICIOUS || entry.group == "malicious"
                    val noteTitle = if (dangerous) LocalText.of(context,
                        "Xavf aniqlandi!", "Хавф аниқланди!", "Обнаружена угроза!", "Threat detected!")
                    else LocalText.of(context,
                        "Shubhali ilova o‘rnatildi", "Шубҳали илова ўрнатилди",
                        "Установлено подозрительное приложение", "Suspicious app installed")
                    val noteText = if (dangerous) LocalText.of(context,
                        "$name xavfli deb topildi. Ko‘rib chiqish yoki o‘chirish uchun QALQONni oching.",
                        "$name хавфли деб топилди. Кўриш ёки ўчириш учун QALQONни очинг.",
                        "$name определено как опасное. Откройте QALQON для проверки или удаления.",
                        "$name flagged as dangerous. Open QALQON to review or remove it.")
                    else LocalText.of(context,
                        "$name tekshiruvni talab qiladi. Tafsilotlar uchun QALQONni oching.",
                        "$name текширувни талаб қилади. Тафсилотлар учун QALQONни очинг.",
                        "$name требует проверки. Откройте QALQON для подробностей.",
                        "$name needs attention. Open QALQON to review or remove it.")
                    Notifier.show(context, noteTitle, noteText, Notifier.THREAT_ID, destination = "apps")
                } else if (item.isUpdate) {
                    val src = AppVerdictStore.installSourceSnapshot(context, name)
                    val unofficialUpdate = OfficialAppStores.isUnofficialStoreUpdate(
                        isUpdate = true,
                        isSystemApp = outcome.systemApp,
                        installingPackageName = src.installing,
                        initiatingPackageName = src.initiating,
                        originatingPackageName = src.originating,
                        wasPreviouslyOfficialStore = prevEntry?.playSource == true,
                        isVerifiedSystemPackage = { installer ->
                            AppVerdictStore.isVerifiedSystemStore(context, installer, verifiedStoreCache)
                        }
                    )
                    if (unofficialUpdate) {
                        val title = LocalText.of(context,
                            "Norasmiy do‘kondan yangilandi",
                            "Норасмий дўкондан янгиланди",
                            "Обновление из неофициального магазина",
                            "Updated from unofficial store")
                        val body = LocalText.of(context,
                            "${entry.name} rasmiy ilova do‘konidan tashqarida yangilandi. QALQONda tekshiring.",
                            "${entry.name} расмий илова дўконидан ташқарида янгиланди. QALQONда текширинг.",
                            "${entry.name} обновлено вне официального магазина приложений. Проверьте в QALQON.",
                            "${entry.name} was updated outside an official app store. Review in QALQON.")
                        Notifier.show(context, title, body, Notifier.UNOFFICIAL_UPDATE_ID, destination = "apps")
                    }
                }
            }
            return if (shouldRetry) Result.retry() else Result.success()
        } catch (e: Exception) {
            DebugLog.error(context, "PostInstall", "Post-install queue worker failed", e)
            return Result.retry()
        } finally {
            runCatching { Thread.currentThread().priority = prevThreadPriority }
            if (prevProcessPriority != null) {
                runCatching { Process.setThreadPriority(prevProcessPriority) }
            }
            workerLooping.set(false)
            if (!shouldRetry && !isStopped && PostInstallQueue.isNotEmpty(context) &&
                Prefs.accepted(context) && Prefs.isOnboarded(context) &&
                !Prefs.isPaused(context) && Prefs.backgroundScan(context)) {
                enqueue(context)
            }
        }
    }
}

/** Legacy JobService entry point retained for manifest compatibility; delegates to [PostInstallQueue]. */
class PackageScanJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val name = params.extras.getString("package")
        val isUpdate = params.extras.getBoolean("is_update", false)
        if (name != null && PackageMonitor.isValidPackage(this, name) &&
            Prefs.accepted(this) && Prefs.isOnboarded(this) &&
            !Prefs.isPaused(this) && Prefs.backgroundScan(this)) {
            PostInstallQueue.enqueue(this, name, isUpdate)
            PostInstallScanWorker.enqueue(this)
        }
        jobFinished(params, false)
        return false
    }

    override fun onStopJob(params: JobParameters): Boolean = false
}
