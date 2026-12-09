package uz.qalqon.app.security

import android.accessibilityservice.AccessibilityService
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.RiskVerdict
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.vpn.DomainSessionPolicy
import uz.qalqon.app.vpn.Quad9VpnService
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * Installer-screen guard, NOT an OS policy engine. It can lose the race to an install.
 * Restricted to verified system package-installer UIs; NEVER reads messaging windows
 * and NEVER dismisses or obscures Google Play Protect warnings.
 */
class InstallGuardService : AccessibilityService() {
    companion object {
        @Volatile var connected: Boolean = false
            private set
        private const val INSTALLER_CACHE_TTL_MS = 5 * 60 * 1000L
        internal const val DISMISS_IN_FLIGHT_MS = 350L
        private const val RECHECK_DELAY_MS = 400L
        internal const val MAX_RECHECK_ATTEMPTS = 3
        internal const val UNDEFINED_WINDOW_ID = -1
    }

    internal class DismissTracker(
        private val inFlightMs: Long = DISMISS_IN_FLIGHT_MS,
        private val maxRecheckAttempts: Int = MAX_RECHECK_ATTEMPTS
    ) {
        private var lastDismissElapsedMs: Long = 0L
        private var lastDismissUptimeMs: Long = 0L
        private var lastDismissedWindowId: Int = UNDEFINED_WINDOW_ID
        private var recheckAttempts: Int = 0

        fun reset() {
            lastDismissElapsedMs = 0L
            lastDismissUptimeMs = 0L
            lastDismissedWindowId = UNDEFINED_WINDOW_ID
            recheckAttempts = 0
        }

        fun onNonInstallerActive() = reset()

        fun onNoticeDismissed() = reset()

        fun hasInFlightDismiss(nowElapsedMs: Long): Boolean =
            lastDismissElapsedMs != 0L &&
                nowElapsedMs >= lastDismissElapsedMs &&
                nowElapsedMs - lastDismissElapsedMs < inFlightMs

        fun remainingInFlightMs(nowElapsedMs: Long): Long {
            if (!hasInFlightDismiss(nowElapsedMs)) return 0L
            return (inFlightMs - (nowElapsedMs - lastDismissElapsedMs)).coerceAtLeast(0L)
        }

        fun shouldSuppress(
            eventTimeMs: Long,
            nowElapsedMs: Long,
            fromActiveWindow: Boolean,
            windowId: Int,
            isRecheck: Boolean
        ): Boolean {
            val sameWindow = windowId != UNDEFINED_WINDOW_ID && windowId == lastDismissedWindowId
            val distinctActiveWindow = fromActiveWindow &&
                windowId != UNDEFINED_WINDOW_ID &&
                lastDismissedWindowId != UNDEFINED_WINDOW_ID &&
                windowId != lastDismissedWindowId
            if (distinctActiveWindow) return false
            if (isRecheck) {
                return if (recheckAttempts >= maxRecheckAttempts) true else hasInFlightDismiss(nowElapsedMs)
            }
            if (lastDismissUptimeMs != 0L && eventTimeMs in 1L..lastDismissUptimeMs) return true
            if (hasInFlightDismiss(nowElapsedMs)) return true
            if (!fromActiveWindow && sameWindow) return true
            return false
        }

        fun recordDismiss(
            nowElapsedMs: Long,
            nowUptimeMs: Long,
            windowId: Int,
            fromRecheck: Boolean
        ) {
            lastDismissElapsedMs = nowElapsedMs
            lastDismissUptimeMs = nowUptimeMs
            lastDismissedWindowId = windowId
            if (fromRecheck) recheckAttempts++ else recheckAttempts = 0
        }

        fun canScheduleRecheck(): Boolean = recheckAttempts < maxRecheckAttempts
    }

    private data class ResolvedInstallerSnapshot(
        val timestampMs: Long,
        val packages: Set<String>,
        val certDigests: Set<String>
    )

    private var packageReceiver: BroadcastReceiver? = null
    @Volatile private var resolvedSnapshot: ResolvedInstallerSnapshot? = null
    private val verifiedInstallerCache = ConcurrentHashMap<String, Boolean>()
    private val dismissTracker = DismissTracker()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var suppressNoticeDismissCallback = false
    private val recheckRunnable = Runnable { inspectActiveWindow(isRecheck = true) }
    private val bgExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-GuardLog").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }
    }
    private val browserEvalExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-BrowserGuard").apply { isDaemon = true; priority = Thread.NORM_PRIORITY }
    }
    private val browserDecisionCache = BrowserUrlPolicy.DecisionCache()
    private val browserEvalSeq = AtomicLong(0L)
    @Volatile private var lastBrowserPkg: String = ""
    @Volatile private var lastBrowserHost: String = ""
    private val leaveSuppressor = BrowserUrlPolicy.LeaveSuppressor()
    private var pendingBrowserHideRunnable: Runnable? = null
    private var leaveFallbackRunnable: Runnable? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        connected = true
        resolvedSnapshot = null
        verifiedInstallerCache.clear()
        cancelPendingRecheck()
        dismissTracker.reset()
        resetBrowserGuardState(clearDismissedHosts = true)
        if (packageReceiver == null) packageReceiver = PackageMonitor.registerDynamic(this)
        runAsync { DebugLog.info(this, "InstallerGuard", "Accessibility installer guard connected") }
        ProtectionStatus.stateChanged(this)
    }

    private val notice by lazy { BlockNotice(this) { onNoticeDismissed() } }
    private val browserNotice by lazy {
        BrowserWarningNotice(
            service = this,
            onLeaveSite = ::onBrowserLeaveSite
        )
    }

    private fun cancelPendingBrowserHide() {
        pendingBrowserHideRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingBrowserHideRunnable = null
    }

    private fun scheduleDebouncedBrowserHide(sourcePkg: String) {
        if (pendingBrowserHideRunnable != null) return
        val runnable = Runnable {
            pendingBrowserHideRunnable = null
            if (!connected || !browserNotice.isShowing()) return@Runnable
            val activeRoot = rootInActiveWindow ?: return@Runnable
            val observation = try {
                val rootPkg = activeRoot.packageName?.toString().orEmpty()
                if (rootPkg != sourcePkg) return@Runnable
                observeUrlBar(activeRoot, sourcePkg)
            } finally {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) activeRoot.recycle()
            }
            if (observation is BrowserUrlPolicy.UrlBarObservation.NonWebPage) {
                leaveSuppressor.onBrowserObservation(sourcePkg, observation)
                browserNotice.hide()
                lastBrowserPkg = sourcePkg
                lastBrowserHost = ""
            }
        }
        pendingBrowserHideRunnable = runnable
        mainHandler.postDelayed(runnable, 250L)
    }

    private fun cancelLeaveFallback() {
        leaveFallbackRunnable?.let { mainHandler.removeCallbacks(it) }
        leaveFallbackRunnable = null
    }

    private fun resetBrowserGuardState(clearDismissedHosts: Boolean = false) {
        browserEvalSeq.incrementAndGet()
        lastBrowserPkg = ""
        lastBrowserHost = ""
        cancelPendingBrowserHide()
        cancelLeaveFallback()
        if (clearDismissedHosts) {
            leaveSuppressor.clear()
        }
        browserNotice.hide()
    }

    private fun cancelPendingRecheck() {
        mainHandler.removeCallbacks(recheckRunnable)
    }

    private fun scheduleRecheck(delayMs: Long) {
        cancelPendingRecheck()
        if (connected && dismissTracker.canScheduleRecheck()) {
            mainHandler.postDelayed(recheckRunnable, delayMs.coerceAtLeast(50L))
        }
    }

    private fun hideNoticeSilently() {
        if (!notice.isShowing()) return
        suppressNoticeDismissCallback = true
        try {
            notice.hide()
        } finally {
            suppressNoticeDismissCallback = false
        }
    }

    private fun onNoticeDismissed() {
        if (!connected || suppressNoticeDismissCallback) return
        dismissTracker.onNoticeDismissed()
        cancelPendingRecheck()
        mainHandler.post {
            if (connected) inspectActiveWindow(isRecheck = false)
        }
    }

    private fun inspectActiveWindow(isRecheck: Boolean) {
        if (!connected || !Prefs.accepted(this) || !Prefs.enabled(this) || Prefs.isPaused(this)) return
        val activeRoot = rootInActiveWindow ?: return
        try {
            val rootPkg = activeRoot.packageName?.toString().orEmpty()
            if (InstallerScreenPolicy.isPlayProtectPackage(rootPkg)) {
                hideNoticeSilently()
                cancelPendingRecheck()
                return
            }
            if (!isVerifiedSystemInstaller(rootPkg)) {
                if (rootPkg.isNotEmpty() && rootPkg != packageName) {
                    dismissTracker.onNonInstallerActive()
                    cancelPendingRecheck()
                }
                return
            }
            assessAndHandleWindow(
                window = activeRoot,
                fromActiveWindow = true,
                sourcePkg = rootPkg,
                className = "",
                eventTimeMs = 0L,
                isRecheck = isRecheck
            )
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) activeRoot.recycle()
        }
    }

    private fun querySystemActivities(pm: PackageManager, intent: Intent): List<ResolveInfo> =
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.queryIntentActivities(
                    intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_SYSTEM_ONLY.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(intent, PackageManager.MATCH_SYSTEM_ONLY)
            }
        }.getOrDefault(emptyList())

    private fun signingCertSha256(pm: PackageManager, pkg: String): Set<String> = runCatching {
        val signatures: Array<Signature> = if (Build.VERSION.SDK_INT >= 28) {
            val info = if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(
                    pkg,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            val signingInfo = info.signingInfo ?: return@runCatching emptySet()
            if (signingInfo.hasMultipleSigners()) {
                signingInfo.apkContentsSigners ?: emptyArray()
            } else {
                signingInfo.signingCertificateHistory?.lastOrNull()?.let { arrayOf(it) } ?: emptyArray()
            }
        } else {
            @Suppress("DEPRECATION")
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            info.signatures ?: emptyArray()
        }
        if (signatures.isEmpty()) return@runCatching emptySet()
        val digest = MessageDigest.getInstance("SHA-256")
        signatures.mapTo(LinkedHashSet()) { sig ->
            digest.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }
    }.getOrDefault(emptySet())

    private fun currentInstallerSnapshot(): ResolvedInstallerSnapshot {
        val now = SystemClock.elapsedRealtime()
        val existing = resolvedSnapshot
        if (existing != null && now - existing.timestampMs < INSTALLER_CACHE_TTL_MS) {
            return existing
        }
        return synchronized(this) {
            val rechecked = resolvedSnapshot
            if (rechecked != null && now - rechecked.timestampMs < INSTALLER_CACHE_TTL_MS) {
                return@synchronized rechecked
            }
            val pm = packageManager
            @Suppress("DEPRECATION")
            val intents = listOf(
                Intent("android.content.pm.action.CONFIRM_INSTALL"),
                Intent(Intent.ACTION_INSTALL_PACKAGE)
                    .setDataAndType(Uri.parse("content://"), "application/vnd.android.package-archive"),
                Intent(Intent.ACTION_INSTALL_PACKAGE).setType("application/vnd.android.package-archive")
            )
            val packages = LinkedHashSet<String>()
            val certDigests = LinkedHashSet<String>()
            for (intent in intents) {
                for (ri in querySystemActivities(pm, intent)) {
                    val pkg = ri.activityInfo?.packageName ?: continue
                    if (pkg.isEmpty() || SystemInstallerPolicy.isExcludedPackage(pkg)) continue
                    val appFlags = runCatching {
                        if (Build.VERSION.SDK_INT >= 33) {
                            pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0)).flags
                        } else {
                            @Suppress("DEPRECATION")
                            pm.getApplicationInfo(pkg, 0).flags
                        }
                    }.getOrDefault(0)
                    if (!AppVerdictStore.isSystemApp(appFlags)) continue
                    packages.add(pkg)
                    certDigests.addAll(signingCertSha256(pm, pkg))
                }
            }
            val fresh = ResolvedInstallerSnapshot(now, packages, certDigests)
            resolvedSnapshot = fresh
            verifiedInstallerCache.clear()
            fresh
        }
    }

    private fun isVerifiedSystemInstaller(raw: CharSequence?): Boolean {
        if (raw.isNullOrEmpty()) return false
        val pkg = raw.toString()
        if (SystemInstallerPolicy.isExcludedPackage(pkg)) return false
        val snapshot = currentInstallerSnapshot()
        if (pkg !in snapshot.packages && pkg !in SystemInstallerPolicy.knownSystemInstallerPackages) {
            return false
        }
        verifiedInstallerCache[pkg]?.let { return it }
        val pm = packageManager
        val verified = runCatching {
            val appInfo = if (Build.VERSION.SDK_INT >= 33) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            val isSystemApp = AppVerdictStore.isSystemApp(appInfo.flags)
            val hasInstallPerm = pm.checkPermission(
                "android.permission.INSTALL_PACKAGES",
                pkg
            ) == PackageManager.PERMISSION_GRANTED
            @Suppress("DEPRECATION")
            val platformSigned = pm.checkSignatures("android", pkg) == PackageManager.SIGNATURE_MATCH
            val certs = signingCertSha256(pm, pkg)
            val identity = SystemInstallerPolicy.PackageIdentity(
                packageName = pkg,
                isSystemApp = isSystemApp,
                hasInstallPackagesPermission = hasInstallPerm,
                signedWithPlatformKey = platformSigned,
                signingCertSha256 = certs,
                handlesSystemInstallIntent = pkg in snapshot.packages
            )
            SystemInstallerPolicy.isVerifiedSystemInstaller(identity, snapshot.certDigests)
        }.getOrDefault(false)
        verifiedInstallerCache[pkg] = verified
        return verified
    }

    private fun runAsync(task: () -> Unit) {
        runCatching { bgExecutor.execute { runCatching(task) } }
    }

    private fun findRootFromEvent(event: AccessibilityEvent): AccessibilityNodeInfo? {
        var current = event.source ?: return null
        var hops = 0
        while (hops++ < 24) {
            val parent = current.parent ?: return current
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) current.recycle()
            current = parent
        }
        return current
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val source = event ?: return
        val sourcePkg = source.packageName?.toString().orEmpty()
        val className = source.className?.toString().orEmpty()

        // Ensure Google Play Protect dialogs/overlays are never blocked or obscured.
        if (InstallerScreenPolicy.isPlayProtectPackage(sourcePkg) ||
            InstallerScreenPolicy.isPlayProtectClass(className)
        ) {
            hideNoticeSilently()
            cancelPendingRecheck()
            resetBrowserGuardState()
            return
        }
        if (sourcePkg.isEmpty()) {
            if (notice.isShowing() || dismissTracker.hasInFlightDismiss(SystemClock.elapsedRealtime())) {
                val activeRoot = rootInActiveWindow
                try {
                    val rootPkg = activeRoot?.packageName?.toString().orEmpty()
                    if (InstallerScreenPolicy.isPlayProtectPackage(rootPkg)) {
                        hideNoticeSilently()
                        cancelPendingRecheck()
                        return
                    }
                    if (activeRoot != null && source.eventType == AccessibilityEvent.TYPE_WINDOWS_CHANGED) {
                        if (isVerifiedSystemInstaller(rootPkg) &&
                            Prefs.accepted(this) && Prefs.enabled(this) && !Prefs.isPaused(this)
                        ) {
                            assessAndHandleWindow(
                                window = activeRoot,
                                fromActiveWindow = true,
                                sourcePkg = rootPkg,
                                className = "",
                                eventTimeMs = source.eventTime,
                                isRecheck = false
                            )
                            return
                        } else if (rootPkg.isNotEmpty() && rootPkg != packageName) {
                            dismissTracker.onNonInstallerActive()
                            cancelPendingRecheck()
                        }
                    }
                } finally {
                    @Suppress("DEPRECATION")
                    if (Build.VERSION.SDK_INT < 34) activeRoot?.recycle()
                }
            }
            return
        }

        // Supported browser FUSION-3 operating zone (main domain only; no disk writes or network calls).
        if (BrowserUrlPolicy.isSupportedBrowser(sourcePkg)) {
            dismissTracker.onNonInstallerActive()
            cancelPendingRecheck()
            if (!BrowserUrlPolicy.isBrowserGuardActive(
                    accepted = Prefs.accepted(this),
                    guardEnabled = Prefs.enabled(this),
                    paused = Prefs.isPaused(this),
                    webProtectionEnabled = Prefs.vpnAllowed(this),
                    vpnRunning = Quad9VpnService.isRunning,
                    excludedApp = sourcePkg in Prefs.vpnExcludedApps(this)
                )
            ) {
                resetBrowserGuardState()
                return
            }
            handleBrowserWindow(sourcePkg, source.eventType, className)
            return
        }

        // Fast-path reject non-installer packages before touching preferences or Binder IPC.
        if (!isVerifiedSystemInstaller(sourcePkg)) {
            if (sourcePkg != packageName &&
                (browserNotice.isShowing() || lastBrowserHost.isNotEmpty() || leaveFallbackRunnable != null)
            ) {
                val activePkg = currentActivePackageName()
                if (BrowserUrlPolicy.shouldResetOnOtherPackage(sourcePkg, activePkg, packageName)) {
                    resetBrowserGuardState()
                }
            }
            val nowElapsed = SystemClock.elapsedRealtime()
            if (dismissTracker.hasInFlightDismiss(nowElapsed)) {
                val activeRoot = rootInActiveWindow
                try {
                    val activePkg = activeRoot?.packageName?.toString().orEmpty()
                    if (activePkg.isNotEmpty() && activePkg != packageName && !isVerifiedSystemInstaller(activePkg)) {
                        dismissTracker.onNonInstallerActive()
                        cancelPendingRecheck()
                    }
                } finally {
                    @Suppress("DEPRECATION")
                    if (Build.VERSION.SDK_INT < 34) activeRoot?.recycle()
                }
            }
            return
        }
        // Pause must disable the installer screen guard as well. This is an
        // Accessibility best-effort guard, not an OS-level installation veto.
        if (!Prefs.accepted(this) || !Prefs.enabled(this) || Prefs.isPaused(this)) return
        if (InstallerScreenPolicy.isUninstallScreen(className) ||
            InstallerScreenPolicy.isPermissionDialog(className)
        ) return

        val activeRoot = rootInActiveWindow
        val fromActiveWindow = activeRoot != null
        val window = activeRoot ?: findRootFromEvent(source) ?: return
        try {
            assessAndHandleWindow(
                window = window,
                fromActiveWindow = fromActiveWindow,
                sourcePkg = sourcePkg,
                className = className,
                eventTimeMs = source.eventTime,
                isRecheck = false
            )
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) window.recycle()
        }
    }

    private fun assessAndHandleWindow(
        window: AccessibilityNodeInfo,
        fromActiveWindow: Boolean,
        sourcePkg: String,
        className: String,
        eventTimeMs: Long,
        isRecheck: Boolean
    ) {
        val buffer = StringBuilder(512)
        val systemBuffer = StringBuilder(512)
        val buttonTexts = ArrayList<String>(12)
        val viewIds = ArrayList<String>(32)
        val buttonViewIds = ArrayList<String>(12)
        val winPkg = window.packageName?.toString().orEmpty()
        val windowId = window.windowId
        if (InstallerScreenPolicy.isPlayProtectPackage(winPkg)) {
            hideNoticeSilently()
            cancelPendingRecheck()
            return
        }
        // Confirm the active window is still a verified installer so a stale event cannot
        // press Back in the app behind the installer once dismissal has already succeeded.
        if (winPkg.isNotEmpty() && !isVerifiedSystemInstaller(winPkg)) {
            if (fromActiveWindow && winPkg != packageName) {
                dismissTracker.onNonInstallerActive()
                cancelPendingRecheck()
            }
            return
        }
        collect(
            node = window,
            out = buffer,
            systemOut = systemBuffer,
            buttons = buttonTexts,
            viewIds = viewIds,
            buttonViewIds = buttonViewIds,
            state = intArrayOf(0, 0),
            insideButton = false,
            insideUntrustedLabel = false
        )
        if (buffer.isEmpty() && buttonTexts.isEmpty() && viewIds.isEmpty() && buttonViewIds.isEmpty()) return
        val assessed = InstallerScreenPolicy.assessScreen(
            allVisibleText = buffer.toString(),
            buttonTexts = buttonTexts,
            strict = Prefs.strict(this),
            activityClass = className,
            viewIds = viewIds,
            buttonViewIds = buttonViewIds,
            windowPackage = winPkg.ifEmpty { sourcePkg },
            systemText = systemBuffer.toString()
        )
        if (assessed.playProtectWarning) {
            hideNoticeSilently()
            cancelPendingRecheck()
            return
        }
        if (!assessed.shouldBlock) return
        val nowElapsed = SystemClock.elapsedRealtime()
        if (dismissTracker.shouldSuppress(eventTimeMs, nowElapsed, fromActiveWindow, windowId, isRecheck)) {
            if (!isRecheck && dismissTracker.canScheduleRecheck()) {
                scheduleRecheck(dismissTracker.remainingInFlightMs(nowElapsed) + 50L)
            }
            return
        }
        val definiteWarning = assessed.systemWarning
        // Always dismiss immediately with zero cooldown so rapid install taps cannot bypass the guard.
        val dismissed = performGlobalAction(GLOBAL_ACTION_BACK)
        val alreadyNotified = notice.isShowing()
        if (!dismissed) {
            if (!alreadyNotified) {
                runAsync {
                    DebugLog.info(this, "InstallerGuard", "Installer warning detected; dismiss action returned false")
                    History.append(this, "Installer", "UNKNOWN", "Could not dismiss the installer window")
                }
            }
            return
        }
        val dismissedElapsed = SystemClock.elapsedRealtime()
        dismissTracker.recordDismiss(
            nowElapsedMs = dismissedElapsed,
            nowUptimeMs = SystemClock.uptimeMillis(),
            windowId = windowId,
            fromRecheck = isRecheck
        )
        scheduleRecheck(RECHECK_DELAY_MS)
        if (!alreadyNotified) {
            val reason = if (definiteWarning) "The system installer displayed a danger warning." else
                "Unknown-source APK installer screen dismissed. Prefer official app stores. Turn off Installation guard on the home screen if needed."
            runAsync {
                DebugLog.info(this, "InstallerGuard", "Installer warning detected; dismiss action returned true")
                History.append(this, "Installer", if (definiteWarning) "SUSPICIOUS" else "UNVERIFIED",
                    "Back action requested; installer exit is not guaranteed. " + reason)
            }
            if (!notice.show(definiteWarning)) {
                val noteBody = if (definiteWarning) LocalText.of(this,
                    "Tizim o‘rnatuvchisi xavf haqida ogohlantirdi.",
                    "Тизим ўрнатувчиси хавф ҳақида огоҳлантирди.",
                    "Системный установщик показал предупреждение об опасности.",
                    "The system installer displayed a danger warning.")
                else LocalText.of(this,
                    "Noma’lum manbadan o‘rnatish oynasi yopildi. Kerak bo‘lsa, asosiy ekrandan O‘rnatish himoyasini o‘chiring.",
                    "Номаълум манбадан ўрнатиш ойнаси ёпилди. Керак бўлса, асосий экрандан Ўрнатиш ҳимоясини ўчиринг.",
                    "Окно установки из неизвестного источника закрыто. При необходимости отключите защиту установки на главном экране.",
                    "Unknown-source APK installer screen dismissed. Prefer official app stores. Turn off Installation guard on the home screen if needed.")
                Notifier.show(this,
                    LocalText.of(this, "QALQON o‘rnatish ogohlantirishi", "QALQON ўрнатиш огоҳлантириши",
                        "Предупреждение установки QALQON", "QALQON installer warning"),
                    noteBody, Notifier.THREAT_ID, destination = "history")
            }
        }
    }

    private fun isActionButtonNode(node: AccessibilityNodeInfo, viewId: String): Boolean {
        val cls = node.className?.toString().orEmpty()
        if (cls.endsWith("Button") || cls.endsWith("ImageButton")) return true
        if (InstallerScreenPolicy.isActionButtonViewId(viewId)) return true
        return node.isClickable && node.childCount <= 2
    }

    /** Collects visible installer text, view IDs, and separates clickable action button controls from untrusted app labels. */
    private fun collect(
        node: AccessibilityNodeInfo,
        out: StringBuilder,
        systemOut: StringBuilder,
        buttons: MutableList<String>,
        viewIds: MutableList<String>,
        buttonViewIds: MutableList<String>,
        state: IntArray,
        insideButton: Boolean,
        insideUntrustedLabel: Boolean
    ) {
        if (state[0] > 10 || state[1] > 120) return
        val childCount = minOf(node.childCount, 20)
        if (childCount == 0 && !node.isVisibleToUser) return
        val viewId = node.viewIdResourceName?.trim().orEmpty()
        if (viewId.isNotEmpty() && viewIds.size < 64) {
            viewIds.add(viewId)
        }
        val isButton = insideButton || isActionButtonNode(node, viewId)
        if (isButton && viewId.isNotEmpty() && buttonViewIds.size < 24 && !buttonViewIds.contains(viewId)) {
            buttonViewIds.add(viewId)
        }
        val isUntrustedLabel = insideUntrustedLabel || InstallerScreenPolicy.isUntrustedAppLabelViewId(viewId)
        val text = node.text
        if (!text.isNullOrEmpty()) {
            val chunk = text.toString().take(150).lowercase(Locale.ROOT)
            if (out.isNotEmpty()) out.append(' ')
            out.append(chunk)
            if (!isUntrustedLabel) {
                if (systemOut.isNotEmpty()) systemOut.append(' ')
                systemOut.append(chunk)
            }
            if (isButton && buttons.size < 24) buttons.add(chunk)
            state[1]++
        }
        val desc = node.contentDescription
        if (!desc.isNullOrEmpty()) {
            val chunk = desc.toString().take(150).lowercase(Locale.ROOT)
            if (out.isNotEmpty()) out.append(' ')
            out.append(chunk)
            if (!isUntrustedLabel) {
                if (systemOut.isNotEmpty()) systemOut.append(' ')
                systemOut.append(chunk)
            }
            if (isButton && buttons.size < 24) buttons.add(chunk)
            state[1]++
        }
        if (childCount == 0) return
        state[0]++
        for (i in 0 until childCount) {
            val child = node.getChild(i) ?: continue
            try {
                collect(child, out, systemOut, buttons, viewIds, buttonViewIds, state, isButton, isUntrustedLabel)
            } finally {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) child.recycle()
            }
        }
        state[0]--
    }

    private fun handleBrowserWindow(sourcePkg: String, eventType: Int, className: String) {
        val activeRoot = rootInActiveWindow ?: return
        val observation = try {
            val rootPkg = activeRoot.packageName?.toString().orEmpty()
            if (rootPkg != sourcePkg) {
                if (rootPkg.isNotEmpty() && rootPkg != packageName && !BrowserUrlPolicy.isSupportedBrowser(rootPkg)) {
                    resetBrowserGuardState()
                }
                return
            }
            observeUrlBar(activeRoot, sourcePkg)
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) activeRoot.recycle()
        }
        when (observation) {
            BrowserUrlPolicy.UrlBarObservation.Unavailable -> {
                if (eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
                    BrowserUrlPolicy.isNonPageBrowserScreen(className)
                ) {
                    leaveSuppressor.clearPackage(sourcePkg)
                }
                return
            }
            BrowserUrlPolicy.UrlBarObservation.NonWebPage -> {
                leaveSuppressor.onBrowserObservation(sourcePkg, observation)
                if (browserNotice.isShowing()) {
                    val activeShowing = browserNotice.showingDomain()
                    if (activeShowing != null && DomainSessionPolicy.isSessionBlocked(activeShowing)) {
                        return
                    }
                    scheduleDebouncedBrowserHide(sourcePkg)
                } else {
                    lastBrowserPkg = sourcePkg
                    lastBrowserHost = ""
                }
                return
            }
            is BrowserUrlPolicy.UrlBarObservation.Host -> Unit
        }
        val extracted = observation.extracted
        cancelPendingBrowserHide()
        val host = extracted.asciiHost
        if (leaveSuppressor.onBrowserObservation(sourcePkg, observation)) {
            return
        }
        if (sourcePkg == lastBrowserPkg && host == lastBrowserHost && browserNotice.isShowing()) {
            return
        }
        lastBrowserPkg = sourcePkg
        lastBrowserHost = host

        val profile = SensitivityProfile.fromKey(Prefs.aiSensitivityProfile(this))
        val quad9Enabled = Quad9VpnService.isRunning && Prefs.vpnAllowed(this)
        val aiEnabled = Prefs.aiPhishingProtection(this)

        // Fast path on cache hit without thread hop.
        browserDecisionCache.get(host, profile.key, quad9Enabled, aiEnabled)?.let { cached ->
            if (cached.shouldWarn) {
                browserNotice.show(sourcePkg, host, cached.reason)
            } else if (browserNotice.isShowing()) {
                browserNotice.hide()
            }
            return
        }

        val ticket = browserEvalSeq.incrementAndGet()
        val appCtx = applicationContext
        runCatching {
            browserEvalExecutor.execute {
                if (!Prefs.vpnAllowed(appCtx) || !Quad9VpnService.isRunning || Prefs.isPaused(appCtx)) {
                    return@execute
                }
                val result = runCatching {
                    val hasAllowlist = AllowlistUpdater.count(appCtx) > 0
                    val localClassifier = if (!AiPhishingStore.isUnavailable()) {
                        AiPhishingStore.ensureReady(appCtx)
                    } else null
                    BrowserUrlPolicy.evaluateDomain(
                        extracted = extracted,
                        profileKey = profile.key,
                        quad9Enabled = quad9Enabled,
                        aiEnabled = aiEnabled,
                        cache = browserDecisionCache,
                        isTemporarilyBypassed = { false },
                        isAllowlisted = { hasAllowlist && AllowlistUpdater.contains(appCtx, it) },
                        isLocalBlocklisted = { localClassifier?.isLocalBlocklisted(it) == true },
                        isSessionBlocked = { DomainSessionPolicy.isSessionBlocked(it) },
                        isQuad9Blocked = { DomainSessionPolicy.isQuad9Blocked(it) },
                        isFusion2Phishing = { scoringHost ->
                            if (!aiEnabled || AiPhishingStore.isUnavailable()) false
                            else AiPhishingStore.assess(appCtx, scoringHost, profile)?.verdict == RiskVerdict.PHISHING
                        }
                    )
                }.getOrNull() ?: return@execute

                mainHandler.post {
                    if (!connected || ticket != browserEvalSeq.get()) return@post
                    if (!Prefs.accepted(appCtx) || !Prefs.enabled(appCtx) || Prefs.isPaused(appCtx) ||
                        !Prefs.vpnAllowed(appCtx) || !Quad9VpnService.isRunning
                    ) {
                        resetBrowserGuardState()
                        return@post
                    }
                    if (!result.shouldWarn) {
                        if (browserNotice.isShowing() && lastBrowserHost == result.host) {
                            browserNotice.hide()
                        }
                        return@post
                    }
                    if (leaveSuppressor.isSuppressed(sourcePkg, result.host)) return@post
                    val currentPkg = currentActivePackageName()
                    if (currentPkg == sourcePkg) {
                        browserNotice.show(sourcePkg, result.host, result.reason)
                    }
                }
            }
        }
    }

    private fun observeUrlBar(root: AccessibilityNodeInfo, browserPkg: String): BrowserUrlPolicy.UrlBarObservation {
        var sawNonWebPage = false
        for (viewId in BrowserUrlPolicy.urlBarViewIds(browserPkg)) {
            val nodes = runCatching { root.findAccessibilityNodeInfosByViewId(viewId) }.getOrNull() ?: continue
            var matched: BrowserUrlPolicy.UrlBarObservation.Host? = null
            for (node in nodes) {
                try {
                    if (matched == null) {
                        when (val obs = BrowserUrlPolicy.classifyUrlBarText(
                            node.text?.toString(),
                            nodeVisible = node.isVisibleToUser,
                            nodeFocused = node.isFocused,
                            showingHintText = node.isShowingHintText
                        )) {
                            is BrowserUrlPolicy.UrlBarObservation.Host -> matched = obs
                            BrowserUrlPolicy.UrlBarObservation.NonWebPage -> sawNonWebPage = true
                            BrowserUrlPolicy.UrlBarObservation.Unavailable -> Unit
                        }
                    }
                } finally {
                    @Suppress("DEPRECATION")
                    if (Build.VERSION.SDK_INT < 34) node.recycle()
                }
            }
            if (matched != null) return matched
        }
        return if (sawNonWebPage) BrowserUrlPolicy.UrlBarObservation.NonWebPage
        else BrowserUrlPolicy.UrlBarObservation.Unavailable
    }

    private fun extractUrlBarHost(root: AccessibilityNodeInfo, browserPkg: String): BrowserUrlPolicy.ExtractedHost? =
        (observeUrlBar(root, browserPkg) as? BrowserUrlPolicy.UrlBarObservation.Host)?.extracted

    private fun currentActivePackageName(): String {
        val root = rootInActiveWindow ?: return ""
        return try {
            root.packageName?.toString().orEmpty()
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) root.recycle()
        }
    }

    private fun onBrowserLeaveSite(browserPkg: String, domain: String) {
        val targetPkg = browserPkg.ifBlank { lastBrowserPkg.ifBlank { currentActivePackageName() } }
        cancelPendingBrowserHide()
        leaveSuppressor.recordLeave(targetPkg, domain)
        browserNotice.hide()
        DomainSessionPolicy.blockDomain(domain)
        browserDecisionCache.evict(domain)
        lastBrowserHost = ""
        browserEvalSeq.incrementAndGet()
        cancelLeaveFallback()

        val backed = performGlobalAction(GLOBAL_ACTION_BACK)
        if (!backed) {
            performGlobalAction(GLOBAL_ACTION_HOME)
            return
        }
        val fallback = Runnable {
            leaveFallbackRunnable = null
            if (!connected) return@Runnable
            val root = rootInActiveWindow ?: return@Runnable
            val stillOnSameSite = try {
                val pkg = root.packageName?.toString().orEmpty()
                BrowserUrlPolicy.isSupportedBrowser(pkg) &&
                    extractUrlBarHost(root, pkg)?.asciiHost == domain
            } finally {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) root.recycle()
            }
            if (stillOnSameSite) {
                performGlobalAction(GLOBAL_ACTION_HOME)
            }
        }
        leaveFallbackRunnable = fallback
        mainHandler.postDelayed(fallback, 350L)
    }

    override fun onInterrupt() {
        cancelPendingRecheck()
        dismissTracker.reset()
        hideNoticeSilently()
        resetBrowserGuardState(clearDismissedHosts = true)
    }

    override fun onDestroy() {
        PackageMonitor.unregisterDynamic(this, packageReceiver)
        packageReceiver = null
        resolvedSnapshot = null
        verifiedInstallerCache.clear()
        mainHandler.removeCallbacksAndMessages(null)
        dismissTracker.reset()
        resetBrowserGuardState(clearDismissedHosts = true)
        browserDecisionCache.clear()
        runAsync { DebugLog.info(this, "InstallerGuard", "Accessibility installer guard disconnected") }
        runCatching { bgExecutor.shutdown() }
        runCatching { browserEvalExecutor.shutdown() }
        connected = false
        hideNoticeSilently()
        ProtectionStatus.stateChanged(this)
        super.onDestroy()
    }
}
