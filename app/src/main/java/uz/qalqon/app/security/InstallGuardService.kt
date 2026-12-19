package uz.qalqon.app.security

import android.accessibilityservice.AccessibilityService
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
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
import androidx.core.content.ContextCompat
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.RiskVerdict
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.vpn.AppCategory
import uz.qalqon.app.vpn.DomainSessionPolicy
import uz.qalqon.app.vpn.Quad9VpnService
import uz.qalqon.app.vpn.packageKey
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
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

        internal enum class WindowSourceDecision {
            USE_ACTIVE_WINDOW,
            FALLBACK_TO_EVENT_SOURCE,
            ABORT_PLAY_PROTECT,
            IGNORE
        }

        /**
         * Chooses which window root to inspect when an Accessibility event arrives.
         * If [activeWindowPkg] belongs to a non-installer package (for example a 1x1 overlay
         * or the unfocused pane in split-screen), falls back to [eventSourcePkg]'s window
         * when the event originates from a verified installer.
         */
        internal fun resolveWindowSource(
            eventSourcePkg: String,
            activeWindowPkg: String?,
            isVerifiedInstaller: (String) -> Boolean
        ): WindowSourceDecision {
            if (activeWindowPkg != null) {
                if (InstallerScreenPolicy.isPlayProtectPackage(activeWindowPkg)) {
                    return WindowSourceDecision.ABORT_PLAY_PROTECT
                }
                if (activeWindowPkg.isNotEmpty() && isVerifiedInstaller(activeWindowPkg)) {
                    return WindowSourceDecision.USE_ACTIVE_WINDOW
                }
            }
            return if (eventSourcePkg.isNotEmpty() && isVerifiedInstaller(eventSourcePkg)) {
                WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE
            } else {
                WindowSourceDecision.IGNORE
            }
        }

        /** Pure, testable recursive collector for installer UI trees. */
        internal fun <T> collectNodeTree(
            node: T,
            out: StringBuilder,
            systemOut: StringBuilder,
            buttons: MutableList<String>,
            viewIds: MutableList<String>,
            buttonViewIds: MutableList<String>,
            state: IntArray,
            insideButton: Boolean,
            insideUntrustedLabel: Boolean,
            isPasswordOf: (T) -> Boolean,
            childCountOf: (T) -> Int,
            isVisibleToUserOf: (T) -> Boolean,
            viewIdOf: (T) -> String?,
            classNameOf: (T) -> String?,
            isClickableOf: (T) -> Boolean,
            textOf: (T) -> CharSequence?,
            contentDescriptionOf: (T) -> CharSequence?,
            childAt: (T, Int) -> T?,
            recycle: (T) -> Unit
        ) {
            if (state[0] > 10 || state[1] > 120) return
            if (isPasswordOf(node)) return
            val rawChildCount = childCountOf(node)
            val childCount = minOf(rawChildCount, 20)
            if (childCount == 0 && !isVisibleToUserOf(node)) return
            val viewId = viewIdOf(node)?.trim().orEmpty()
            if (viewId.isNotEmpty() && viewIds.size < 64) {
                viewIds.add(viewId)
            }
            val isUntrustedLabel = insideUntrustedLabel || InstallerScreenPolicy.isUntrustedAppLabelViewId(viewId)
            val isButton = insideButton || (!isUntrustedLabel && run {
                val cls = classNameOf(node).orEmpty()
                cls.endsWith("Button") ||
                    cls.endsWith("ImageButton") ||
                    InstallerScreenPolicy.isActionButtonViewId(viewId) ||
                    (isClickableOf(node) && rawChildCount <= 2)
            })
            if (isButton && !isUntrustedLabel && viewId.isNotEmpty() && buttonViewIds.size < 24 && !buttonViewIds.contains(viewId)) {
                buttonViewIds.add(viewId)
            }
            val text = textOf(node)
            if (!text.isNullOrEmpty()) {
                val chunk = text.toString().take(150).lowercase(Locale.ROOT)
                if (out.isNotEmpty()) out.append(' ')
                out.append(chunk)
                if (!isUntrustedLabel) {
                    if (systemOut.isNotEmpty()) systemOut.append(' ')
                    systemOut.append(chunk)
                }
                if (isButton && !isUntrustedLabel && buttons.size < 24) buttons.add(chunk)
                state[1]++
            }
            val desc = contentDescriptionOf(node)
            if (!desc.isNullOrEmpty()) {
                val chunk = desc.toString().take(150).lowercase(Locale.ROOT)
                if (out.isNotEmpty()) out.append(' ')
                out.append(chunk)
                if (!isUntrustedLabel) {
                    if (systemOut.isNotEmpty()) systemOut.append(' ')
                    systemOut.append(chunk)
                }
                if (isButton && !isUntrustedLabel && buttons.size < 24) buttons.add(chunk)
                state[1]++
            }
            if (childCount == 0) return
            state[0]++
            for (i in 0 until childCount) {
                val child = childAt(node, i) ?: continue
                try {
                    collectNodeTree(
                        node = child,
                        out = out,
                        systemOut = systemOut,
                        buttons = buttons,
                        viewIds = viewIds,
                        buttonViewIds = buttonViewIds,
                        state = state,
                        insideButton = isButton,
                        insideUntrustedLabel = isUntrustedLabel,
                        isPasswordOf = isPasswordOf,
                        childCountOf = childCountOf,
                        isVisibleToUserOf = isVisibleToUserOf,
                        viewIdOf = viewIdOf,
                        classNameOf = classNameOf,
                        isClickableOf = isClickableOf,
                        textOf = textOf,
                        contentDescriptionOf = contentDescriptionOf,
                        childAt = childAt,
                        recycle = recycle
                    )
                } finally {
                    recycle(child)
                }
            }
            state[0]--
        }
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

    private data class PrefsSnapshot(
        val accepted: Boolean = false,
        val enabled: Boolean = true,
        val strict: Boolean = true,
        val pauseUntil: Long = 0L,
        val vpnAllowed: Boolean = false,
        val vpnExcludedApps: Set<String> = emptySet(),
        val aiEnabled: Boolean = true,
        val aiProfile: String = "balanced"
    )

    private var packageReceiver: BroadcastReceiver? = null
    private var stateReceiver: BroadcastReceiver? = null
    private var prefsListener: SharedPreferences.OnSharedPreferenceChangeListener? = null
    @Volatile private var prefsSnapshot = PrefsSnapshot()
    @Volatile private var resolvedSnapshot: ResolvedInstallerSnapshot? = null
    private val verifiedInstallerCache = ConcurrentHashMap<String, Boolean>()
    private val installerRefreshInFlight = AtomicBoolean(false)
    private val learnedUrlBarIds = ConcurrentHashMap<String, String>()
    private val fallbackProbeBackoff = BrowserUrlPolicy.FallbackProbeBackoff()
    @Volatile private var cachedVerifiedInstallers: Set<String> = emptySet()
    @Volatile private var cachedInstalledBrowsers: Set<String> = emptySet()
    @Volatile private var scopeTargetsResolved: Boolean = false
    private var lastAppliedScope: AccessibilityScopePolicy.Scope? = null
    private val dismissTracker = DismissTracker()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var suppressNoticeDismissCallback = false
    private val recheckRunnable = Runnable { inspectActiveWindow(isRecheck = true) }
    private val inFlightScopeRestoreRunnable = Runnable { applyAccessibilityScope() }
    private val pauseExpiryRunnable = Runnable {
        refreshPrefsSnapshot()
        applyAccessibilityScope()
    }
    private val bgExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-GuardLog").apply {
            isDaemon = true
            priority = (Thread.NORM_PRIORITY - 1).coerceAtLeast(Thread.MIN_PRIORITY)
        }
    }
    private val browserEvalExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-BrowserGuard").apply { isDaemon = true; priority = Thread.NORM_PRIORITY }
    }
    private val browserDecisionCache = BrowserUrlPolicy.DecisionCache()
    private val browserEvalSeq = AtomicLong(0L)
    private val browserContentThrottle = AccessibilityScopePolicy.BrowserContentThrottle()
    private var pendingBrowserEvalRunnable: Runnable? = null
    @Volatile private var lastBrowserPkg: String = ""
    @Volatile private var lastBrowserHost: String = ""
    private val leaveSuppressor = BrowserUrlPolicy.LeaveSuppressor()
    // DNS may finish after the browser has painted its last frame. Invalidate in
    // evaluation order, then re-read the active toolbar, never warn from DNS alone.
    private val onQuad9Block: (String) -> Unit = { blocked ->
        browserEvalExecutor.execute {
            browserDecisionCache.evict(blocked)
            mainHandler.post {
                if (!connected || browserNotice.isShowing()) return@post
                if (lastBrowserHost == blocked || lastBrowserHost.endsWith(".$blocked")) {
                    scheduleTrailingBrowserEval(lastBrowserPkg, AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED, "", 1L)
                }
            }
        }
    }
    private var pendingBrowserHideRunnable: Runnable? = null
    private var leaveFallbackRunnable: Runnable? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        connected = true
        DomainSessionPolicy.registerQuad9Listener(onQuad9Block)
        lastAppliedScope = null
        scopeTargetsResolved = false
        resolvedSnapshot = null
        verifiedInstallerCache.clear()
        learnedUrlBarIds.clear()
        fallbackProbeBackoff.reset()
        cachedVerifiedInstallers = emptySet()
        cachedInstalledBrowsers = emptySet()
        cancelPendingRecheck()
        cancelInFlightScopeRestore()
        cancelPauseExpiryCheck()
        dismissTracker.reset()
        resetBrowserGuardState(clearDismissedHosts = true)
        refreshPrefsSnapshot()
        registerPrefsListener()
        registerStateReceiver()
        if (packageReceiver == null) {
            packageReceiver = PackageMonitor.registerDynamic(this) { changedPkg ->
                resolvedSnapshot = null
                verifiedInstallerCache.clear()
                learnedUrlBarIds.remove(changedPkg)
                fallbackProbeBackoff.reset()
                syncAccessibilityScopeAsync(forceRefreshPackages = true)
            }
        }
        schedulePauseExpiryCheckIfNeeded()
        val snap = prefsSnapshot
        if (!snap.accepted || !snap.enabled || System.currentTimeMillis() < snap.pauseUntil) {
            applyAccessibilityScope()
        }
        syncAccessibilityScopeAsync(forceRefreshPackages = true)
        runAsync { DebugLog.info(this, "InstallerGuard", "Accessibility installer guard connected") }
        ProtectionStatus.stateChanged(this)
    }

    private fun readPrefsSnapshot(prefs: SharedPreferences): PrefsSnapshot = PrefsSnapshot(
        accepted = prefs.getBoolean("accepted", false) && prefs.getInt("legal_version", 0) >= 5,
        enabled = prefs.getBoolean("enabled", true),
        strict = prefs.getBoolean("strict", true),
        pauseUntil = prefs.getLong("pause_until", 0L),
        vpnAllowed = prefs.getBoolean("vpn_allowed", false),
        vpnExcludedApps = Prefs.readVpnExcludedApps(prefs),
        aiEnabled = Prefs.readAiPhishingProtection(prefs),
        aiProfile = prefs.getString("ai_sensitivity_profile", "balanced") ?: "balanced"
    )

    private fun refreshPrefsSnapshot() {
        val prefs = getSharedPreferences("qalqon_preferences", Context.MODE_PRIVATE)
        prefsSnapshot = readPrefsSnapshot(prefs)
    }

    private fun registerPrefsListener() {
        val prefs = getSharedPreferences("qalqon_preferences", Context.MODE_PRIVATE)
        prefsListener?.let { prefs.unregisterOnSharedPreferenceChangeListener(it) }
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { shared, _ ->
            prefsSnapshot = readPrefsSnapshot(shared)
            schedulePauseExpiryCheckIfNeeded()
            val snap = prefsSnapshot
            val paused = System.currentTimeMillis() < snap.pauseUntil
            if (!snap.accepted || !snap.enabled || paused) {
                hideNoticeSilently()
                cancelPendingRecheck()
                resetBrowserGuardState()
            } else if (!snap.vpnAllowed) {
                resetBrowserGuardState()
            }
            syncAccessibilityScopeAsync(forceRefreshPackages = false)
        }
        prefsListener = listener
        prefs.registerOnSharedPreferenceChangeListener(listener)
    }

    private fun registerStateReceiver() {
        unregisterStateReceiver()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                refreshPrefsSnapshot()
                schedulePauseExpiryCheckIfNeeded()
                val snap = prefsSnapshot
                val paused = System.currentTimeMillis() < snap.pauseUntil
                if (!snap.accepted || !snap.enabled || paused) {
                    hideNoticeSilently()
                    cancelPendingRecheck()
                    resetBrowserGuardState()
                } else if (!snap.vpnAllowed || !Quad9VpnService.isRunning) {
                    resetBrowserGuardState()
                }
                syncAccessibilityScopeAsync(forceRefreshPackages = intent?.action == AppAllowlistUpdater.ACTION_CHANGED)
            }
        }
        val filter = IntentFilter().apply {
            addAction(AppAllowlistUpdater.ACTION_CHANGED)
            addAction(Quad9VpnService.ACTION_STATE_CHANGED)
            addAction(ProtectionStatus.ACTION_GUARD_CHANGED)
        }
        runCatching {
            ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            stateReceiver = receiver
        }
    }

    private fun unregisterStateReceiver() {
        stateReceiver?.let { receiver ->
            runCatching { unregisterReceiver(receiver) }
        }
        stateReceiver = null
    }

    private fun cancelPauseExpiryCheck() {
        mainHandler.removeCallbacks(pauseExpiryRunnable)
    }

    private fun schedulePauseExpiryCheckIfNeeded() {
        cancelPauseExpiryCheck()
        val remaining = prefsSnapshot.pauseUntil - System.currentTimeMillis()
        if (remaining > 0L) {
            mainHandler.postDelayed(pauseExpiryRunnable, remaining + 250L)
        }
    }

    private fun cancelInFlightScopeRestore() {
        mainHandler.removeCallbacks(inFlightScopeRestoreRunnable)
    }

    private fun isOverlayOrDismissActive(): Boolean =
        notice.isShowing() ||
            browserNotice.isShowing() ||
            dismissTracker.hasInFlightDismiss(SystemClock.elapsedRealtime())

    private fun refreshScopeTargetsOffMainThread() {
        val snapshot = currentInstallerSnapshot()
        val installerCandidates = LinkedHashSet<String>(
            snapshot.packages.size + SystemInstallerPolicy.knownSystemInstallerPackages.size
        )
        installerCandidates.addAll(snapshot.packages)
        installerCandidates.addAll(SystemInstallerPolicy.knownSystemInstallerPackages)
        val verified = LinkedHashSet<String>()
        for (pkg in installerCandidates) {
            if (isVerifiedSystemInstaller(pkg)) verified.add(pkg)
        }
        val pm = packageManager
        val catalog = AppAllowlistUpdater.active(this)
        @Suppress("DEPRECATION")
        val installed = pm.getInstalledApplications(0).map { it.packageName }
        // An online package name alone is not permission to inspect another app.
        // Require an Android handler for arbitrary http/https web links for new browsers.
        val handlers = HashSet<String>()
        val flags = (PackageManager.MATCH_ALL or PackageManager.GET_RESOLVED_FILTER).toLong()
        for (probeUrl in listOf("https://example.invalid/", "http://example.invalid/")) {
            val webIntent = Intent(Intent.ACTION_VIEW, Uri.parse(probeUrl))
                .addCategory(Intent.CATEGORY_BROWSABLE)
            val resolved = runCatching {
                if (Build.VERSION.SDK_INT >= 33) {
                    pm.queryIntentActivities(webIntent, PackageManager.ResolveInfoFlags.of(flags))
                } else {
                    @Suppress("DEPRECATION")
                    pm.queryIntentActivities(webIntent, flags.toInt())
                }
            }.getOrNull().orEmpty()
            for (info in resolved) {
                val filter = info.filter ?: continue
                val accepted = BrowserUrlPolicy.shouldAcceptBrowserIntent(
                    hasBrowsableCategory = filter.hasCategory(Intent.CATEGORY_BROWSABLE),
                    authorityCount = filter.countDataAuthorities(),
                    pathCount = filter.countDataPaths(),
                    handlesHttpOrHttps = filter.hasDataScheme("https") || filter.hasDataScheme("http")
                )
                if (accepted) handlers.add(info.activityInfo.packageName)
            }
        }
        val browsers = catalog.installed(installed, packageName).filter { (pkg, category) ->
            category == AppCategory.BROWSER && (BrowserUrlPolicy.isSupportedBrowser(pkg) || pkg in handlers)
        }.keys
        cachedVerifiedInstallers = verified
        cachedInstalledBrowsers = browsers
        scopeTargetsResolved = true
    }

    private fun syncAccessibilityScopeAsync(forceRefreshPackages: Boolean) {
        if (!connected) return
        if (!forceRefreshPackages && scopeTargetsResolved) {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                applyAccessibilityScope()
            } else {
                mainHandler.post { applyAccessibilityScope() }
            }
            return
        }
        runAsync {
            if (!connected) return@runAsync
            refreshScopeTargetsOffMainThread()
            mainHandler.post { applyAccessibilityScope() }
        }
    }

    private fun applyAccessibilityScope() {
        if (!connected) return
        val snap = prefsSnapshot
        val paused = System.currentTimeMillis() < snap.pauseUntil
        if (!scopeTargetsResolved && snap.accepted && snap.enabled && !paused) {
            return
        }
        val webActive = snap.vpnAllowed && Quad9VpnService.isRunning
        val activeBrowsers = if (snap.vpnExcludedApps.isEmpty()) {
            cachedInstalledBrowsers
        } else {
            cachedInstalledBrowsers.filterNotTo(LinkedHashSet()) { packageKey(it) in snap.vpnExcludedApps }
        }
        if (lastBrowserPkg.isNotEmpty() && lastBrowserPkg !in activeBrowsers) resetBrowserGuardState()
        val nextScope = AccessibilityScopePolicy.resolveScope(
            accepted = snap.accepted,
            guardEnabled = snap.enabled,
            paused = paused,
            webProtectionActive = webActive,
            verifiedInstallers = cachedVerifiedInstallers,
            installedActiveBrowsers = activeBrowsers,
            selfPackage = packageName,
            overlayOrDismissActive = isOverlayOrDismissActive()
        )
        if (nextScope == lastAppliedScope) return
        val info = serviceInfo ?: return
        info.eventTypes = nextScope.eventTypes
        info.packageNames = nextScope.packageNames?.toTypedArray()
        runCatching {
            setServiceInfo(info)
            lastAppliedScope = nextScope
        }.onFailure { err ->
            DebugLog.error(this, "InstallerGuard", "Failed updating accessibility scope", err)
        }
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
                applyAccessibilityScope()
                lastBrowserPkg = sourcePkg
                lastBrowserHost = ""
            }
        }
        pendingBrowserHideRunnable = runnable
        mainHandler.postDelayed(runnable, 250L)
    }

    private fun cancelPendingBrowserEval() {
        pendingBrowserEvalRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingBrowserEvalRunnable = null
    }

    private fun scheduleTrailingBrowserEval(
        sourcePkg: String,
        eventType: Int,
        className: String,
        delayMs: Long
    ) {
        cancelPendingBrowserEval()
        val runnable = Runnable {
            pendingBrowserEvalRunnable = null
            if (!connected) return@Runnable
            val snap = prefsSnapshot
            val paused = System.currentTimeMillis() < snap.pauseUntil
            if (!BrowserUrlPolicy.isBrowserGuardActive(
                    accepted = snap.accepted,
                    guardEnabled = snap.enabled,
                    paused = paused,
                    webProtectionEnabled = snap.vpnAllowed,
                    vpnRunning = Quad9VpnService.isRunning,
                    excludedApp = sourcePkg !in cachedInstalledBrowsers || packageKey(sourcePkg) in snap.vpnExcludedApps
                )
            ) {
                resetBrowserGuardState()
                return@Runnable
            }
            browserContentThrottle.onTrailingFired(SystemClock.elapsedRealtime())
            handleBrowserWindow(sourcePkg, eventType, className)
        }
        pendingBrowserEvalRunnable = runnable
        mainHandler.postDelayed(runnable, delayMs.coerceAtLeast(1L))
    }

    private fun cancelLeaveFallback() {
        leaveFallbackRunnable?.let { mainHandler.removeCallbacks(it) }
        leaveFallbackRunnable = null
    }

    private fun resetBrowserGuardState(clearDismissedHosts: Boolean = true) {
        browserEvalSeq.incrementAndGet()
        browserContentThrottle.reset()
        cancelPendingBrowserEval()
        lastBrowserPkg = ""
        lastBrowserHost = ""
        cancelPendingBrowserHide()
        cancelLeaveFallback()
        if (clearDismissedHosts) {
            leaveSuppressor.clear()
        }
        val wasShowing = browserNotice.isShowing()
        browserNotice.hide()
        if (wasShowing) applyAccessibilityScope()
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
            applyAccessibilityScope()
        }
    }

    private fun onNoticeDismissed() {
        if (!connected || suppressNoticeDismissCallback) return
        dismissTracker.onNoticeDismissed()
        cancelInFlightScopeRestore()
        cancelPendingRecheck()
        applyAccessibilityScope()
        mainHandler.post {
            if (connected) inspectActiveWindow(isRecheck = false)
        }
    }

    private fun inspectActiveWindow(isRecheck: Boolean) {
        val snap = prefsSnapshot
        if (!connected || !snap.accepted || !snap.enabled || System.currentTimeMillis() < snap.pauseUntil) return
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
                    cancelInFlightScopeRestore()
                    cancelPendingRecheck()
                    applyAccessibilityScope()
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

    private fun scheduleInstallerRefreshIfNeeded(now: Long) {
        val existing = resolvedSnapshot
        if (existing != null && now - existing.timestampMs < INSTALLER_CACHE_TTL_MS) return
        if (!installerRefreshInFlight.compareAndSet(false, true)) return
        runAsync {
            try {
                if (connected) refreshScopeTargetsOffMainThread()
            } finally {
                installerRefreshInFlight.set(false)
            }
        }
    }

    private fun isVerifiedSystemInstaller(raw: CharSequence?): Boolean {
        if (raw.isNullOrEmpty()) return false
        val pkg = raw.toString()
        if (SystemInstallerPolicy.isExcludedPackage(pkg)) return false
        if (Looper.myLooper() == Looper.getMainLooper()) {
            // Never block the main Accessibility thread behind PackageManager IPCs or bgExecutor.
            scheduleInstallerRefreshIfNeeded(SystemClock.elapsedRealtime())
            if (pkg in cachedVerifiedInstallers) return true
            return verifiedInstallerCache[pkg] ?: false
        }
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
        val windowRoot = runCatching {
            val win = current.window ?: return@runCatching null
            try {
                win.root
            } finally {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) win.recycle()
            }
        }.getOrNull()
        if (windowRoot != null) {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) current.recycle()
            return windowRoot
        }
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
                        val snap = prefsSnapshot
                        if (isVerifiedSystemInstaller(rootPkg) &&
                            snap.accepted && snap.enabled && System.currentTimeMillis() >= snap.pauseUntil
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
                            cancelInFlightScopeRestore()
                            cancelPendingRecheck()
                            applyAccessibilityScope()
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
        if (sourcePkg in cachedInstalledBrowsers) {
            val hadDismissState = dismissTracker.hasInFlightDismiss(SystemClock.elapsedRealtime())
            dismissTracker.onNonInstallerActive()
            cancelInFlightScopeRestore()
            cancelPendingRecheck()
            if (hadDismissState) applyAccessibilityScope()
            val snap = prefsSnapshot
            val paused = System.currentTimeMillis() < snap.pauseUntil
            if (!BrowserUrlPolicy.isBrowserGuardActive(
                    accepted = snap.accepted,
                    guardEnabled = snap.enabled,
                    paused = paused,
                    webProtectionEnabled = snap.vpnAllowed,
                    vpnRunning = Quad9VpnService.isRunning,
                    excludedApp = sourcePkg !in cachedInstalledBrowsers || packageKey(sourcePkg) in snap.vpnExcludedApps
                )
            ) {
                resetBrowserGuardState()
                return
            }
            val isStateChange = source.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
            val decision = browserContentThrottle.onEvent(isStateChange, SystemClock.elapsedRealtime())
            when (decision.action) {
                AccessibilityScopePolicy.BrowserContentThrottle.Action.RUN_NOW -> {
                    cancelPendingBrowserEval()
                    handleBrowserWindow(sourcePkg, source.eventType, className)
                }
                AccessibilityScopePolicy.BrowserContentThrottle.Action.SCHEDULE_TRAILING -> {
                    scheduleTrailingBrowserEval(sourcePkg, source.eventType, className, decision.delayMs)
                }
                AccessibilityScopePolicy.BrowserContentThrottle.Action.ALREADY_SCHEDULED -> Unit
            }
            return
        }

        // Fast-path reject non-installer packages before touching preferences or Binder IPC.
        if (!isVerifiedSystemInstaller(sourcePkg)) {
            if (sourcePkg != packageName &&
                (browserNotice.isShowing() || lastBrowserHost.isNotEmpty() || leaveFallbackRunnable != null || leaveSuppressor.hasAny())
            ) {
                val activePkg = currentActivePackageName()
                if (BrowserUrlPolicy.shouldResetOnOtherPackage(sourcePkg, activePkg, packageName, cachedInstalledBrowsers)) {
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
                        cancelInFlightScopeRestore()
                        cancelPendingRecheck()
                        applyAccessibilityScope()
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
        val snap = prefsSnapshot
        if (!snap.accepted || !snap.enabled || System.currentTimeMillis() < snap.pauseUntil) return
        if (InstallerScreenPolicy.isUninstallScreen(className) ||
            InstallerScreenPolicy.isPermissionDialog(className)
        ) return

        val activeRoot = rootInActiveWindow
        val activePkg = activeRoot?.packageName?.toString()
        val windowDecision = resolveWindowSource(sourcePkg, activePkg) { isVerifiedSystemInstaller(it) }
        val fromActiveWindow = windowDecision == WindowSourceDecision.USE_ACTIVE_WINDOW
        val window: AccessibilityNodeInfo = when (windowDecision) {
            WindowSourceDecision.USE_ACTIVE_WINDOW -> activeRoot ?: return
            WindowSourceDecision.ABORT_PLAY_PROTECT -> {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) activeRoot?.recycle()
                hideNoticeSilently()
                cancelPendingRecheck()
                return
            }
            WindowSourceDecision.IGNORE -> {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) activeRoot?.recycle()
                return
            }
            WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE -> {
                val fallback = findRootFromEvent(source)
                if (fallback == null && !activePkg.isNullOrEmpty() && activePkg != packageName) {
                    dismissTracker.onNonInstallerActive()
                    cancelInFlightScopeRestore()
                    cancelPendingRecheck()
                    applyAccessibilityScope()
                }
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) activeRoot?.recycle()
                fallback ?: return
            }
        }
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
                cancelInFlightScopeRestore()
                cancelPendingRecheck()
                applyAccessibilityScope()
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
            strict = prefsSnapshot.strict,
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
        cancelInFlightScopeRestore()
        mainHandler.postDelayed(inFlightScopeRestoreRunnable, DISMISS_IN_FLIGHT_MS + 50L)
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
        applyAccessibilityScope()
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
        collectNodeTree(
            node = node,
            out = out,
            systemOut = systemOut,
            buttons = buttons,
            viewIds = viewIds,
            buttonViewIds = buttonViewIds,
            state = state,
            insideButton = insideButton,
            insideUntrustedLabel = insideUntrustedLabel,
            isPasswordOf = { it.isPassword },
            childCountOf = { it.childCount },
            isVisibleToUserOf = { it.isVisibleToUser },
            viewIdOf = { it.viewIdResourceName },
            classNameOf = { it.className?.toString() },
            isClickableOf = { it.isClickable },
            textOf = { it.text },
            contentDescriptionOf = { it.contentDescription },
            childAt = { parent, index -> parent.getChild(index) },
            recycle = {
                @Suppress("DEPRECATION")
                if (Build.VERSION.SDK_INT < 34) it.recycle()
            }
        )
    }

    private fun handleBrowserWindow(sourcePkg: String, eventType: Int, className: String) {
        val activeRoot = rootInActiveWindow ?: return
        val isStateChange = eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        val nowElapsed = SystemClock.elapsedRealtime()
        val allowFallback = fallbackProbeBackoff.shouldRunFallback(sourcePkg, isStateChange, nowElapsed)
        val observation = try {
            val rootPkg = activeRoot.packageName?.toString().orEmpty()
            if (rootPkg != sourcePkg) {
                if (rootPkg.isNotEmpty() && rootPkg != packageName && rootPkg !in cachedInstalledBrowsers) {
                    resetBrowserGuardState()
                }
                return
            }
            observeUrlBar(activeRoot, sourcePkg, allowExpensiveFallback = allowFallback)
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) activeRoot.recycle()
        }
        if (allowFallback) {
            fallbackProbeBackoff.recordOutcome(
                sourcePkg,
                foundUrlBar = observation !is BrowserUrlPolicy.UrlBarObservation.Unavailable,
                nowMs = nowElapsed
            )
        }
        when (observation) {
            BrowserUrlPolicy.UrlBarObservation.Unavailable -> {
                if (eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                    if (BrowserUrlPolicy.isNonPageBrowserScreen(className)) {
                        leaveSuppressor.clearPackage(sourcePkg)
                    } else {
                        // Compose may publish the toolbar after the window transition.
                        // Use a content event so this one retry cannot schedule itself.
                        scheduleTrailingBrowserEval(sourcePkg, AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED, className, 180L)
                    }
                }
                return
            }
            BrowserUrlPolicy.UrlBarObservation.NonWebPage -> {
                browserEvalSeq.incrementAndGet()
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
        if (sourcePkg == lastBrowserPkg && browserNotice.showingDomain() == host) {
            return
        }
        lastBrowserPkg = sourcePkg
        lastBrowserHost = host

        val snap = prefsSnapshot
        val profile = SensitivityProfile.fromKey(snap.aiProfile)
        val quad9Enabled = Quad9VpnService.isRunning && snap.vpnAllowed
        val aiEnabled = snap.aiEnabled

        // A navigation (even a cache hit) invalidates pending work for the old page.
        val ticket = browserEvalSeq.incrementAndGet()
        // Fast path on cache hit without thread hop.
        browserDecisionCache.get(host, profile.key, quad9Enabled, aiEnabled)?.let { cached ->
            if (cached.shouldWarn) {
                if (browserNotice.show(sourcePkg, host, cached.reason)) {
                    applyAccessibilityScope()
                }
            } else if (browserNotice.isShowing()) {
                browserNotice.hide()
                applyAccessibilityScope()
            }
            return
        }

        val appCtx = applicationContext
        runCatching {
            browserEvalExecutor.execute {
                val workerSnap = prefsSnapshot
                if (!workerSnap.vpnAllowed || !Quad9VpnService.isRunning || System.currentTimeMillis() < workerSnap.pauseUntil) {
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
                    val postSnap = prefsSnapshot
                    if (!postSnap.accepted || !postSnap.enabled || System.currentTimeMillis() < postSnap.pauseUntil ||
                        sourcePkg !in cachedInstalledBrowsers || packageKey(sourcePkg) in postSnap.vpnExcludedApps ||
                        !postSnap.vpnAllowed || !Quad9VpnService.isRunning
                    ) {
                        resetBrowserGuardState()
                        return@post
                    }
                    if (!result.shouldWarn) {
                        if (browserNotice.isShowing() && lastBrowserHost == result.host) {
                            browserNotice.hide()
                            applyAccessibilityScope()
                        }
                        return@post
                    }
                    if (leaveSuppressor.isSuppressed(sourcePkg, result.host)) return@post
                    val currentPkg = currentActivePackageName()
                    if (currentPkg == sourcePkg) {
                        if (browserNotice.show(sourcePkg, result.host, result.reason)) {
                            applyAccessibilityScope()
                        }
                    }
                }
            }
        }
    }

    private fun observeUrlBar(
        root: AccessibilityNodeInfo,
        browserPkg: String,
        allowExpensiveFallback: Boolean = true
    ): BrowserUrlPolicy.UrlBarObservation {
        if (browserPkg !in cachedInstalledBrowsers || packageKey(browserPkg) in prefsSnapshot.vpnExcludedApps) {
            return BrowserUrlPolicy.UrlBarObservation.Unavailable
        }
        var result: BrowserUrlPolicy.UrlBarObservation = BrowserUrlPolicy.UrlBarObservation.Unavailable
        fun inspect(node: AccessibilityNodeInfo, id: String) {
            if (result is BrowserUrlPolicy.UrlBarObservation.Host || node.packageName?.toString() != browserPkg ||
                !node.isVisibleToUser || node.isPassword
            ) return
            // A focused, read-only toolbar button is still displaying the current URL.
            if (node.isFocused && (node.isEditable || node.className == "android.widget.EditText" || node.isShowingHintText)) return
            val observation = BrowserUrlPolicy.classifyAddressBar(
                id, node.text?.toString(), node.contentDescription?.toString(),
                visible = true, editing = false, hint = node.isShowingHintText
            )
            if (observation !is BrowserUrlPolicy.UrlBarObservation.Unavailable) result = observation
        }

        fun probeId(id: String) {
            val nodes = runCatching { root.findAccessibilityNodeInfosByViewId(id) }.getOrNull() ?: return
            for (node in nodes) {
                try {
                    if (result is BrowserUrlPolicy.UrlBarObservation.Host ||
                        node.packageName?.toString() != browserPkg ||
                        !node.isVisibleToUser ||
                        BrowserUrlPolicy.isInsideWebOrPasswordHierarchy(
                            node = node,
                            classNameOf = { it.className?.toString() },
                            isPasswordOf = { it.isPassword },
                            parentOf = { it.parent },
                            recycle = {
                                @Suppress("DEPRECATION")
                                if (Build.VERSION.SDK_INT < 34) it.recycle()
                            }
                        )
                    ) continue
                    inspect(node, id)
                } finally {
                    @Suppress("DEPRECATION")
                    if (Build.VERSION.SDK_INT < 34) node.recycle()
                }
            }
            if (result !is BrowserUrlPolicy.UrlBarObservation.Unavailable) {
                learnedUrlBarIds[browserPkg] = id
            }
        }

        val allIds = BrowserUrlPolicy.urlBarViewIds(browserPkg, verifiedBrowser = true)
        val learnedId = learnedUrlBarIds[browserPkg]
        if (learnedId != null) {
            probeId(learnedId)
            if (result is BrowserUrlPolicy.UrlBarObservation.Host) return result
        }
        // During rapid scroll/content events, avoid hammering 23 fallback IDs or the 96-node tree walk.
        if (allowExpensiveFallback || allIds.size <= 4) {
            for (id in allIds) {
                if (id == learnedId) continue
                probeId(id)
                if (result is BrowserUrlPolicy.UrlBarObservation.Host) return result
            }
        }
        if (!allowExpensiveFallback || !BrowserUrlPolicy.usesComposeToolbar(browserPkg, verifiedBrowser = true)) {
            return result
        }

        // Android's resource lookup cannot resolve Compose virtual test tags. Walk
        // metadata only, pruning page containers before ever reading any text.
        var remaining = 96
        fun visit(node: AccessibilityNodeInfo, depth: Int) {
            if (depth > 18 || node.packageName?.toString() != browserPkg) return
            val type = node.className?.toString().orEmpty()
            if (BrowserUrlPolicy.isWebContentClass(type) || node.isEditable || node.isPassword) return
            val id = node.viewIdResourceName
            if (id != null && BrowserUrlPolicy.isComposeUrlTag(id)) inspect(node, id)
            for (i in 0 until node.childCount) {
                if (remaining-- <= 0 || result is BrowserUrlPolicy.UrlBarObservation.Host) return
                val child = node.getChild(i) ?: continue
                try {
                    visit(child, depth + 1)
                } finally {
                    @Suppress("DEPRECATION")
                    if (Build.VERSION.SDK_INT < 34) child.recycle()
                }
            }
        }
        visit(root, 0)
        return result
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
        cancelPendingBrowserEval()
        browserContentThrottle.reset()
        leaveSuppressor.recordLeave(targetPkg, domain)
        val wasShowing = browserNotice.isShowing()
        browserNotice.hide()
        if (wasShowing) applyAccessibilityScope()
        DomainSessionPolicy.blockDomain(domain)
        browserDecisionCache.evict(domain)
        lastBrowserHost = ""
        browserEvalSeq.incrementAndGet()
        cancelLeaveFallback()

        performLeaveBackAttempt(targetPkg, domain, attemptNumber = 1)
    }

    private fun performLeaveBackAttempt(targetPkg: String, domain: String, attemptNumber: Int) {
        if (!connected) return
        val backed = performGlobalAction(GLOBAL_ACTION_BACK)
        when (BrowserUrlPolicy.LeaveNavigationPolicy.afterBackAction(backed, attemptNumber)) {
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.WAIT_RECHECK -> {
                val recheck = Runnable {
                    leaveFallbackRunnable = null
                    recheckAfterLeaveBack(targetPkg, domain, attemptNumber)
                }
                leaveFallbackRunnable = recheck
                mainHandler.postDelayed(recheck, BrowserUrlPolicy.LeaveNavigationPolicy.RECHECK_DELAY_MS)
            }
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.RETRY_BACK -> {
                val retry = Runnable {
                    leaveFallbackRunnable = null
                    performLeaveBackAttempt(targetPkg, domain, attemptNumber + 1)
                }
                leaveFallbackRunnable = retry
                mainHandler.postDelayed(retry, BrowserUrlPolicy.LeaveNavigationPolicy.BACK_FAILED_RETRY_DELAY_MS)
            }
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.FALLBACK_HOME -> {
                performGlobalAction(GLOBAL_ACTION_HOME)
            }
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.DONE -> Unit
        }
    }

    private fun recheckAfterLeaveBack(targetPkg: String, domain: String, attemptNumber: Int) {
        if (!connected) return
        val root = rootInActiveWindow ?: return
        val stillOnSameSite = try {
            val pkg = root.packageName?.toString().orEmpty()
            if (BrowserUrlPolicy.shouldResetOnOtherPackage(pkg, pkg, packageName, cachedInstalledBrowsers)) {
                leaveSuppressor.clearPackage(targetPkg)
                false
            } else if (pkg != targetPkg || pkg !in cachedInstalledBrowsers ||
                packageKey(pkg) in prefsSnapshot.vpnExcludedApps
            ) {
                false
            } else {
                when (val obs = observeUrlBar(root, pkg)) {
                    is BrowserUrlPolicy.UrlBarObservation.Host ->
                        BrowserUrlPolicy.LeaveNavigationPolicy.isSameHost(obs.extracted.asciiHost, domain)
                    BrowserUrlPolicy.UrlBarObservation.NonWebPage,
                    BrowserUrlPolicy.UrlBarObservation.Unavailable -> false
                }
            }
        } finally {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < 34) root.recycle()
        }
        when (BrowserUrlPolicy.LeaveNavigationPolicy.afterRecheck(stillOnSameSite, attemptNumber)) {
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.RETRY_BACK ->
                performLeaveBackAttempt(targetPkg, domain, attemptNumber + 1)
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.FALLBACK_HOME ->
                performGlobalAction(GLOBAL_ACTION_HOME)
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.WAIT_RECHECK,
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.DONE -> Unit
        }
    }

    override fun onInterrupt() {
        cancelPendingRecheck()
        cancelInFlightScopeRestore()
        cancelPauseExpiryCheck()
        dismissTracker.reset()
        hideNoticeSilently()
        resetBrowserGuardState(clearDismissedHosts = true)
    }

    override fun onDestroy() {
        prefsListener?.let { listener ->
            runCatching {
                getSharedPreferences("qalqon_preferences", Context.MODE_PRIVATE)
                    .unregisterOnSharedPreferenceChangeListener(listener)
            }
        }
        prefsListener = null
        DomainSessionPolicy.unregisterQuad9Listener(onQuad9Block)
        unregisterStateReceiver()
        PackageMonitor.unregisterDynamic(this, packageReceiver)
        packageReceiver = null
        resolvedSnapshot = null
        verifiedInstallerCache.clear()
        learnedUrlBarIds.clear()
        fallbackProbeBackoff.reset()
        cachedVerifiedInstallers = emptySet()
        cachedInstalledBrowsers = emptySet()
        scopeTargetsResolved = false
        lastAppliedScope = null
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
