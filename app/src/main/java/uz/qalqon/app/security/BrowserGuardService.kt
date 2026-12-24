package uz.qalqon.app.security

import android.accessibilityservice.AccessibilityService
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.PackageManager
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
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.vpn.AppCategory
import uz.qalqon.app.vpn.DomainSessionPolicy
import uz.qalqon.app.vpn.Quad9VpnService
import uz.qalqon.app.vpn.packageKey
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * Browser URL-bar phishing warning service.
 * Restricted to installed supported web browsers while web protection is active;
 * never inspects webpage content, edit fields, or messaging apps.
 */
class BrowserGuardService : AccessibilityService() {
    companion object {
        @Volatile var connected: Boolean = false
            private set
    }

    private data class PrefsSnapshot(
        val accepted: Boolean = false,
        val browserGuardEnabled: Boolean = true,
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
    private val learnedUrlBarIds = ConcurrentHashMap<String, String>()
    private val fallbackProbeBackoff = BrowserUrlPolicy.FallbackProbeBackoff()
    @Volatile private var cachedInstalledBrowsers: Set<String> = emptySet()
    @Volatile private var scopeTargetsResolved: Boolean = false
    private var lastAppliedScope: AccessibilityScopePolicy.Scope? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val pauseExpiryRunnable = Runnable {
        refreshPrefsSnapshot()
        applyAccessibilityScope()
    }
    private val bgExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "QALQON-GuardBg").apply {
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

    private val browserNotice by lazy {
        BrowserWarningNotice(
            service = this,
            onLeaveSite = ::onBrowserLeaveSite
        )
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        connected = true
        DomainSessionPolicy.registerQuad9Listener(onQuad9Block)
        lastAppliedScope = null
        scopeTargetsResolved = false
        learnedUrlBarIds.clear()
        fallbackProbeBackoff.reset()
        cachedInstalledBrowsers = emptySet()
        cancelPauseExpiryCheck()
        resetBrowserGuardState(clearDismissedHosts = true)
        refreshPrefsSnapshot()
        registerPrefsListener()
        registerStateReceiver()
        if (packageReceiver == null) {
            packageReceiver = PackageMonitor.registerDynamic(this, observeOnly = true) { changedPkg ->
                learnedUrlBarIds.remove(changedPkg)
                fallbackProbeBackoff.reset()
                syncAccessibilityScopeAsync(forceRefreshPackages = true)
            }
        }
        schedulePauseExpiryCheckIfNeeded()
        val snap = prefsSnapshot
        if (!snap.accepted || !snap.browserGuardEnabled || System.currentTimeMillis() < snap.pauseUntil ||
            !snap.vpnAllowed || !Quad9VpnService.isRunning
        ) {
            applyAccessibilityScope()
        }
        syncAccessibilityScopeAsync(forceRefreshPackages = true)
        runAsync { DebugLog.info(this, "BrowserGuard", "Accessibility browser guard connected") }
        ProtectionStatus.stateChanged(this)
    }

    private fun readPrefsSnapshot(prefs: SharedPreferences): PrefsSnapshot = PrefsSnapshot(
        accepted = prefs.getBoolean("accepted", false) && prefs.getInt("legal_version", 0) >= 5,
        browserGuardEnabled = Prefs.readBrowserGuard(prefs),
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
            if (!snap.accepted || !snap.browserGuardEnabled || paused || !snap.vpnAllowed) {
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
                if (!snap.accepted || !snap.browserGuardEnabled || paused ||
                    !snap.vpnAllowed || !Quad9VpnService.isRunning
                ) {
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

    private fun refreshScopeTargetsOffMainThread() {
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
        val webActive = snap.vpnAllowed && Quad9VpnService.isRunning
        if (!scopeTargetsResolved && snap.accepted && snap.browserGuardEnabled && !paused && webActive) {
            return
        }
        val activeBrowsers = if (snap.vpnExcludedApps.isEmpty()) {
            cachedInstalledBrowsers
        } else {
            cachedInstalledBrowsers.filterNotTo(LinkedHashSet()) { packageKey(it) in snap.vpnExcludedApps }
        }
        if (lastBrowserPkg.isNotEmpty() && lastBrowserPkg !in activeBrowsers) resetBrowserGuardState()
        val nextScope = AccessibilityScopePolicy.resolveScope(
            accepted = snap.accepted,
            guardEnabled = snap.browserGuardEnabled,
            paused = paused,
            webProtectionActive = webActive,
            installedActiveBrowsers = activeBrowsers,
            selfPackage = packageName,
            overlayActive = browserNotice.isShowing()
        )
        if (nextScope == lastAppliedScope) return
        val info = serviceInfo ?: return
        info.eventTypes = nextScope.eventTypes
        info.packageNames = nextScope.packageNames?.toTypedArray()
        runCatching {
            setServiceInfo(info)
            lastAppliedScope = nextScope
        }.onFailure { err ->
            DebugLog.error(this, "BrowserGuard", "Failed updating accessibility scope", err)
        }
    }

    private fun runAsync(task: () -> Unit) {
        runCatching { bgExecutor.execute { runCatching(task) } }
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
                    guardEnabled = snap.browserGuardEnabled,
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

    private fun resetBrowserGuardState(clearDismissedHosts: Boolean = false) {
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

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val source = event ?: return
        val sourcePkg = source.packageName?.toString().orEmpty()
        val className = source.className?.toString().orEmpty()

        if (sourcePkg.isEmpty()) {
            if (browserNotice.isShowing() && source.eventType == AccessibilityEvent.TYPE_WINDOWS_CHANGED) {
                val activePkg = currentActivePackageName()
                if (BrowserUrlPolicy.shouldResetOnOtherPackage("", activePkg, packageName, cachedInstalledBrowsers)) {
                    resetBrowserGuardState()
                }
            }
            return
        }

        // Supported browser FUSION-5.3 operating zone (main domain only; no disk writes or network calls).
        if (sourcePkg in cachedInstalledBrowsers) {
            val snap = prefsSnapshot
            val paused = System.currentTimeMillis() < snap.pauseUntil
            if (!BrowserUrlPolicy.isBrowserGuardActive(
                    accepted = snap.accepted,
                    guardEnabled = snap.browserGuardEnabled,
                    paused = paused,
                    webProtectionEnabled = snap.vpnAllowed,
                    vpnRunning = Quad9VpnService.isRunning,
                    excludedApp = packageKey(sourcePkg) in snap.vpnExcludedApps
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

        if (sourcePkg != packageName &&
            (browserNotice.isShowing() || lastBrowserHost.isNotEmpty() || leaveFallbackRunnable != null)
        ) {
            val activePkg = currentActivePackageName()
            if (BrowserUrlPolicy.shouldResetOnOtherPackage(sourcePkg, activePkg, packageName, cachedInstalledBrowsers)) {
                resetBrowserGuardState()
            }
        }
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
                    if (!postSnap.accepted || !postSnap.browserGuardEnabled ||
                        System.currentTimeMillis() < postSnap.pauseUntil ||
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
            if (type.contains("WebView") || type.contains("GeckoView") || node.isEditable || node.isPassword) return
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
            if (pkg != targetPkg || pkg !in cachedInstalledBrowsers ||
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
        cancelPauseExpiryCheck()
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
        learnedUrlBarIds.clear()
        fallbackProbeBackoff.reset()
        cachedInstalledBrowsers = emptySet()
        scopeTargetsResolved = false
        lastAppliedScope = null
        mainHandler.removeCallbacksAndMessages(null)
        resetBrowserGuardState(clearDismissedHosts = true)
        browserDecisionCache.clear()
        runAsync { DebugLog.info(this, "BrowserGuard", "Accessibility browser guard disconnected") }
        runCatching { bgExecutor.shutdown() }
        runCatching { browserEvalExecutor.shutdown() }
        connected = false
        ProtectionStatus.stateChanged(this)
        super.onDestroy()
    }
}
