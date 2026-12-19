package uz.qalqon.app.ui

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.animation.ValueAnimator
import android.app.AlertDialog
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewTreeObserver
import android.view.accessibility.AccessibilityManager
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.core.content.ContextCompat
import androidx.work.WorkInfo
import androidx.work.WorkManager
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.R
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.HistoryEventPolicy
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.BackgroundScanJob
import uz.qalqon.app.security.DeviceScanner
import uz.qalqon.app.security.InstallGuardService
import uz.qalqon.app.security.ManualScanWorker
import uz.qalqon.app.security.Notifier
import uz.qalqon.app.security.PackageMonitor
import uz.qalqon.app.security.PauseControl
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.security.ScanEngine
import uz.qalqon.app.security.ScanResult
import uz.qalqon.app.security.StoredApkStore
import uz.qalqon.app.security.Verdict
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.updates.ThreatStore
import uz.qalqon.app.updates.ThreatUpdater
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.Quad9VpnService
import java.lang.ref.WeakReference

/**
 * Native, accessible 3-tab QALQON UI shell.
 *
 * Responsibilities are split across focused files in uz.qalqon.app.ui:
 * - MainActivity.kt (state, lifecycle, WorkManager observers, navigation chrome, activity results)
 * - MainUiComponents.kt (reusable rows, expandable cards, segmented choices, dialog styling)
 * - MainActions.kt (permission disclosures, VPN lifecycle, manual/storage scans, list updates)
 * - OnboardingUi.kt (welcome consent, legal notices, initial permission setup)
 * - HomeUi.kt (shield dashboard, scan actions, protection toggles, confirmation dialogs)
 * - HistoryUi.kt (protection event history)
 * - AppsUi.kt (installed apps inventory, details, SHA-256 guide, uninstall verification)
 * - ScanUi.kt (manual scan progress, results dashboard, stored APKs, single-APK result)
 * - SettingsUi.kt (More tab, detailed settings, privacy, scan/update settings, DNS/web protection)
 * - DebugMenuUi.kt in src/debug (Debug-only diagnostic log viewer and .log export)
 */
class MainActivity : ComponentActivity() {
    /** Process-scoped single-file scan state so SAF scans survive Activity recreation. */
    object ScanUiState {
        @Volatile var lastFileResult: ScanResult? = null
        @Volatile var fileScanInFlight: Boolean = false
        @Volatile var activeActivity: WeakReference<MainActivity>? = null
    }

    internal var page = "home"
    internal var consentChecked = false
    internal var navigationDirection = 0
    internal var scanProgressBar: ProgressBar? = null
    internal var scanProgressRing: UiKit.ProgressRing? = null
    internal var scanProgressText: TextView? = null
    internal var scanCurrentText: TextView? = null
    internal var lastResult: ScanResult? = null
    internal var scanSummary: DeviceScanner.Summary? = null
    internal var scanInProgress = false
    internal var scanCount = 0
    internal var scanTotal = 0
    internal var scanName = ""
    internal var scanPercent = 0
    internal var scanPhase = "apps"
    internal var scanPercentAvailable = false
    internal var scanStopping = false
    internal var initialScanRunning = false
    internal var initialScanChecked = 0
    internal var initialScanTotal = 0
    internal var initialScanCurrent = ""
    internal var initialScanProgress: ProgressBar? = null
    internal var initialScanCaption: TextView? = null
    internal var initialScanCurrentView: TextView? = null
    internal var lastResultRingAnimationId = ""
    internal var handledScanId = ""
    internal var appsFilter = "all"
    internal var appsLimit = 30
    internal var storedFilter = "all"
    // The package-manager inventory, its freshness checks, and icon decoding are
    // expensive Binder/file operations. Do not do them during a UI frame.
    internal var appsSnapshot: List<AppVerdictStore.Entry>? = null
    internal var appsSnapshotAt = 0L
    internal var appsLoading = false
    internal var appsLoadSerial = 0
    internal var historyMetaCache: Map<String, HistoryEventPolicy.AppMetadata> = emptyMap()
    internal var historyMetaLoadedPkgs: Set<String> = emptySet()
    internal var historyMetaLoading = false
    internal var pendingAppHash = false
    internal var pendingApkHash = false
    internal var pendingDownloadsAfterPermission = false
    internal var storedSnapshot: List<StoredApkStore.Entry> = emptyList()
    internal var storedLoaded = false
    internal var preConsentSubpage: String? = null
    internal var dnsOrigin = "advanced_details"
    internal var messengerQuad9Origin = "dns"
    internal var appsOrigin = "home"
    internal var storedApksOrigin = "home"
    internal var exclusionApps: List<VpnAppRow>? = null
    internal var refreshExclusions: (() -> Unit)? = null
    internal var messengerQuad9Apps: List<VpnAppRow>? = null
    internal var refreshMessengerQuad9: (() -> Unit)? = null
    @Volatile internal var protectionUpdateRunning = false
    internal var storedLimit = 60
    internal var storedQuery = ""
    internal var storedSearchRunnable: Runnable? = null
    internal val debugBridge = DebugMenuBridge(this)
    internal var lastDisplayedVpnState: Boolean? = null
    internal var lastDisplayedVpnWaiting: Boolean? = null
    internal var hasResumedOnce = false
    private var activityStopped = false
    private var pendingRenderWhenStarted = false
    private val activeDialogs = mutableSetOf<AlertDialog>()
    @Volatile internal var threatWaiterPending = false
    @Volatile internal var aiWaiterPending = false
    private var lastReconcileAt = 0L
    internal var homeScanSubtitle: TextView? = null
    internal var homeScanProgressBar: ProgressBar? = null
    internal var homeScanCurrentLabel: TextView? = null
    private var cachedPalette: UiKit.Palette? = null
    private var cachedLang: String? = null
    private var cachedDensity: Float = 0f
    private var lastAppliedThemeBg: Int = 0
    private var cachedAccessGranted: Boolean = false
    private var cachedAccessAt: Long = -1L

    internal fun refreshUiCache() {
        cachedPalette = UiKit.palette(this)
        cachedLang = Prefs.language(this)
        cachedDensity = resources.displayMetrics.density
    }

    internal val handler = Handler(Looper.getMainLooper())
    private var vpnPackagesReceiver: BroadcastReceiver? = null

    private fun invalidateVpnApps() {
        exclusionApps = null
        messengerQuad9Apps = null
        if (page == "vpn_exclusions" || page == "messenger_quad9") {
            if (activityStopped) pendingRenderWhenStarted = true else render()
        }
    }

    private val vpnReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            if (!Prefs.accepted(this@MainActivity) || isFinishing) return
            if (uninstallUiPending) return
            if (intent?.action == AppAllowlistUpdater.ACTION_CHANGED) {
                invalidateVpnApps()
                if (page == "update_settings") {
                    if (activityStopped) pendingRenderWhenStarted = true else render()
                }
            } else if (intent?.action == ProtectionStatus.ACTION_GUARD_CHANGED) {
                cachedAccessAt = -1L
                refreshUiCache()
                if (activityStopped) pendingRenderWhenStarted = true else refreshProtection()
            } else if (intent?.action == ProtectionStatus.ACTION_UPDATED &&
                page in setOf("home", "apps") && !scanInProgress && !initialScanRunning) {
                if (activityStopped) pendingRenderWhenStarted = true else render()
            } else if (intent?.action == Quad9VpnService.ACTION_STATE_CHANGED &&
                (lastDisplayedVpnState != vpnLive() || lastDisplayedVpnWaiting != vpnWaiting() ||
                    page == "home" || page == "dns" || page == "web_home")) {
                when (page) {
                    "setup", "privacy" -> if (activityStopped) pendingRenderWhenStarted = true else render()
                    "home", "dns", "web_home", "messenger_quad9" ->
                        if (activityStopped) pendingRenderWhenStarted = true else refreshProtection()
                    else -> {
                        lastDisplayedVpnState = vpnLive()
                        lastDisplayedVpnWaiting = vpnWaiting()
                    }
                }
            }
        }
    }
    internal val selectApk = 701
    internal val vpnRequest = 702
    internal val uninstallRequest = 703
    internal var pendingUninstallPackage: String? = null
    // Prevent repeated full-screen redraws while Android is removing an app.
    internal var uninstallUiPending = false
    internal var skipResumeRenderAfterUninstall = false

    internal var lastRenderedPage = ""
    internal var activeScroll: ScrollView? = null
    internal val refreshProtectionViews = mutableListOf<() -> Unit>()
    internal fun refreshProtection() {
        refreshProtectionViews.forEach { it() }
        lastDisplayedVpnState = vpnLive()
        lastDisplayedVpnWaiting = vpnWaiting()
    }

    internal val p get() = cachedPalette ?: UiKit.palette(this).also { cachedPalette = it }
    internal fun dp(i: Int): Int {
        val d = if (cachedDensity > 0f) cachedDensity else resources.displayMetrics.density.also { cachedDensity = it }
        return (i * d + .5f).toInt()
    }
    internal fun l(uz: String, uzc: String, ru: String, en: String): String {
        val lang = cachedLang ?: Prefs.language(this).also { cachedLang = it }
        return when (lang) {
            "uzc" -> uzc; "ru" -> ru; "en" -> en; else -> uz
        }
    }
    internal fun text(s: String, size: Float = 16f, bold: Boolean = false, muted: Boolean = false) =
        UiKit.txt(this, s, size, bold, muted)
    internal fun gap(v: LinearLayout, n: Int = 12) { v.addView(UiKit.space(this, n)) }
    internal fun add(v: LinearLayout, s: String, size: Float = 16f, bold: Boolean = false, muted: Boolean = false) {
        v.addView(text(s, size, bold, muted))
    }
    internal fun button(v: LinearLayout, s: String, primary: Boolean = true, action: () -> Unit) =
        UiKit.button(this, v, s, primary, action)
    internal fun card(v: LinearLayout, block: (LinearLayout) -> Unit) = UiKit.card(this, v, block)

    internal fun show(view: String) {
        val target = view
        if (page == target) return
        val tabs = listOf("home", "history", "advanced")
        val oldIndex = tabs.indexOf(page)
        val newIndex = tabs.indexOf(target)
        navigationDirection = if (oldIndex >= 0 && newIndex >= 0) {
            if (newIndex > oldIndex) 1 else -1
        } else if (target == "home") -1 else 1
        if (page == "setup" && target == "home" && !Prefs.isOnboarded(this)) {
            // Permission setup is complete only when the person leaves this menu.
            Prefs.setOnboarded(this)
            BackgroundScanJob.schedule(this)
            // 0.8.1: show the first scan's progress on Home right away.
            initialScanRunning = !scanInProgress &&
                getSharedPreferences("background_scan", MODE_PRIVATE).getLong("last_success", 0L) == 0L &&
                Prefs.backgroundScan(this) && !Prefs.isPaused(this)
        }
        if (target == "dns") dnsOrigin = if (page == "web_home") "web_home" else "advanced_details"
        if (target == "messenger_quad9") {
            messengerQuad9Origin = if (page in setOf("web_home", "dns", "advanced_details")) page else "dns"
        }
        if (target == "apps") appsOrigin = if (page == "scan_more") "scan_more" else "home"
        if (target == "stored_apks") storedApksOrigin = if (page == "scan_more") "scan_more" else "home"
        debugBridge.onEnterPage(target)
        page = target
        render()
    }

    internal fun grantAccess(): Boolean {
        val now = SystemClock.elapsedRealtime()
        val prevAt = cachedAccessAt
        if (prevAt >= 0L && now - prevAt in 0L..500L) {
            return cachedAccessGranted
        }
        // Query Android, never infer permissions from the QALQON preference.
        val managerEnabled = runCatching {
            val manager = getSystemService(ACCESSIBILITY_SERVICE) as AccessibilityManager
            manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .any { it.resolveInfo.serviceInfo.packageName == packageName &&
                    it.resolveInfo.serviceInfo.name == InstallGuardService::class.java.name }
        }.getOrDefault(false)
        val settingsEnabled = runCatching {
            Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
                .orEmpty().split(':').mapNotNull { ComponentName.unflattenFromString(it) }
                .any { it.packageName == packageName &&
                    it.className == InstallGuardService::class.java.name }
        }.getOrDefault(false)
        val granted = managerEnabled || settingsEnabled
        cachedAccessGranted = granted
        cachedAccessAt = now
        return granted
    }

    internal fun guardLive() = Prefs.effective(this) && grantAccess() && InstallGuardService.connected

    internal fun notificationsGranted(): Boolean {
        val enabled = getSystemService(NotificationManager::class.java).areNotificationsEnabled()
        return enabled && (Build.VERSION.SDK_INT < 33 ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)
    }

    internal fun storageGranted() = if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    internal fun vpnLive() = Quad9VpnService.isRunning && Prefs.vpnAllowed(this) && !Prefs.isPaused(this)
    internal fun vpnWaiting() = Quad9VpnService.isWaitingForNetwork && Prefs.vpnAllowed(this) && !Prefs.isPaused(this)

    private fun ensureVpnRunningIfAllowed() {
        if (!Prefs.accepted(this) || !Prefs.isOnboarded(this) || !Prefs.vpnAllowed(this) || Prefs.isPaused(this)) return
        if (Quad9VpnService.isRunning || Quad9VpnService.isStarting || Quad9VpnService.isWaitingForNetwork) return
        if (PrivateDnsStatus.strictHostname(this) != null) return
        if (VpnService.prepare(this) != null) return
        startVpn()
    }

    /** Presentation only: an existing High-risk warning is shown in the red tab
     *  consistently with manual scan and installed-app result screens.
     *  The underlying StoredApkStore verdict and scan rules are never changed.
     */
    internal fun savedApkShownDangerous(entry: StoredApkStore.Entry) =
        entry.verdict == Verdict.MALICIOUS ||
            (entry.verdict == Verdict.SUSPICIOUS && entry.reason.startsWith("High-risk:"))

    internal fun scanProgressLabel(checked: Int, total: Int): String {
        val stringId = when (Prefs.language(this)) {
            "uzc" -> R.string.scan_progress_uzc
            "ru" -> R.string.scan_progress_ru
            "en" -> R.string.scan_progress_en
            else -> R.string.scan_progress_uz
        }
        return getString(stringId, checked, total)
    }

    internal fun enCount(n: Int, one: String, many: String) = "$n ${if (n == 1) one else many}"

    internal fun ruPlural(n: Int, one: String, few: String, many: String): String {
        val m100 = n % 100
        val m10 = n % 10
        return when {
            m100 in 11..14 -> many
            m10 == 1 -> one
            m10 in 2..4 -> few
            else -> many
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshUiCache()
        window.protectTouches()
        ScanUiState.activeActivity = WeakReference(this)
        debugBridge.onActivityCreated()
        val startupCtx = applicationContext
        val acceptedOnCreate = Prefs.accepted(this)
        Thread({
            runCatching { ThreatUpdater.purgeOldKey(startupCtx) }
            if (acceptedOnCreate) {
                runCatching { BackgroundScanJob.schedule(startupCtx) }
                runCatching { ThreatUpdater.schedule(startupCtx) }
            }
        }, "QALQON-StartupSchedule").apply {
            isDaemon = true
            priority = (Thread.NORM_PRIORITY - 1).coerceAtLeast(Thread.MIN_PRIORITY)
        }.start()
        if (ThreatStore.totalBundledCount(this) == 0) {
            ThreatStore.preloadAsync(this)
        }
        AllowlistUpdater.preloadAsync(this)
        AppAllowlistUpdater.preloadAsync(this)
        if (vpnLive() && Prefs.aiPhishingProtection(this)) {
            AiPhishingStore.preloadAsync(this)
        }
        // Retire the old local domain-history feature and any existing stored requests.
        getSharedPreferences("qalqon_dns_history", MODE_PRIVATE).edit().clear().apply()
        getSharedPreferences("qalqon_preferences", MODE_PRIVATE).edit().remove("dns_logging").apply()
        val filter = IntentFilter(Quad9VpnService.ACTION_STATE_CHANGED).apply {
            addAction(AppAllowlistUpdater.ACTION_CHANGED)
            addAction(ProtectionStatus.ACTION_UPDATED)
            addAction(ProtectionStatus.ACTION_GUARD_CHANGED)
        }
        // Non-exported: the VPN status broadcast is only intended for QALQON.
        // ContextCompat applies the proper implementation on every supported Android version.
        ContextCompat.registerReceiver(this, vpnReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        vpnPackagesReceiver = PackageMonitor.registerDynamic(this, observeOnly = true) {
            if (Prefs.accepted(this) && !isFinishing) invalidateVpnApps()
        }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (!Prefs.accepted(this@MainActivity)) {
                    when (preConsentSubpage) {
                        "third_party_services", "third_party_notices" -> showLegalBeforeConsent()
                        "legal" -> consent()
                        else -> {
                            isEnabled = false
                            try { onBackPressedDispatcher.onBackPressed() } finally { isEnabled = true }
                        }
                    }
                    return
                }
                if (page != "home") {
                    show(when {
                        debugBridge.isDebugPage(page) -> "advanced"
                        page == "scan_more" -> "scan"
                        page == "apps" -> appsOrigin
                        page == "stored_apks" -> storedApksOrigin
                        page == "advanced_details" -> "advanced"
                        page == "privacy_info" -> "privacy"
                        page == "web_home" -> "home"
                        page == "dns" -> dnsOrigin
                        page == "messenger_quad9" -> messengerQuad9Origin
                        page in setOf("vpn_exclusions", "scan_settings", "update_settings", "legal", "privacy", "third_party_services", "third_party_notices") -> "advanced_details"
                        else -> "home"
                    })
                } else {
                    // Delegate Home's back press to the system fallback.
                    isEnabled = false
                    try {
                        onBackPressedDispatcher.onBackPressed()
                    } finally {
                        isEnabled = true
                    }
                }
            }
        })
        if (savedInstanceState != null) {
            page = savedInstanceState.getString("page", "home")
            if (page == "link_check") page = "home"
            debugBridge.restoreInstanceState(savedInstanceState)
            pendingUninstallPackage = savedInstanceState.getString("pending_uninstall")
            uninstallUiPending = pendingUninstallPackage != null
            skipResumeRenderAfterUninstall = uninstallUiPending
            pendingDownloadsAfterPermission = savedInstanceState.getBoolean("pending_downloads")
            dnsOrigin = savedInstanceState.getString("dns_origin", "advanced_details")
            messengerQuad9Origin = savedInstanceState.getString("messenger_quad9_origin", "dns")
            appsOrigin = savedInstanceState.getString("apps_origin", "home")
            storedApksOrigin = savedInstanceState.getString("stored_apks_origin", "home")
            appsFilter = savedInstanceState.getString("apps_filter", "all")
            storedFilter = savedInstanceState.getString("stored_filter", "all")
            storedQuery = savedInstanceState.getString("stored_query", "")
            consentChecked = savedInstanceState.getBoolean("consent_checked", false)
        }
        if (lastResult == null && ScanUiState.lastFileResult != null) {
            lastResult = ScanUiState.lastFileResult
        }
        // Security notifications can take users directly to findings after reopening QALQON.
        if (savedInstanceState == null) openExternalPage(intent)
        DebugLog.info(this, "App", "QALQON activity created, version ${BuildConfig.VERSION_NAME}")
        if (Prefs.accepted(this)) {
            // Ensure an expired pause is cleanly resumed even on cold start (before hasResumedOnce).
            PauseControl.resumeIfExpired(this)
            if (!Prefs.isPaused(this)) Notifier.cancel(this, Notifier.PAUSED_ID)
            if (!Prefs.isOnboarded(this)) page = "setup"
            val lastId = ManualScanWorker.activeId(this)
            if (lastId.isNotBlank()) {
                scanSummary = ManualScanWorker.loadResult(this, lastId)
                scanInProgress = scanSummary == null
            }
            initialScanRunning = Prefs.isOnboarded(this) && !scanInProgress &&
                getSharedPreferences("background_scan", MODE_PRIVATE).getLong("last_success", 0L) == 0L &&
                Prefs.backgroundScan(this) && !Prefs.isPaused(this)
        }
        if (!Prefs.accepted(this)) consent() else {
            ensureVpnRunningIfAllowed()
            Notifier.updateStatus(this)
            render()
            resumeRequestedDownloadsScan()
        }
        handledScanId = getSharedPreferences("qalqon_scan_ui", MODE_PRIVATE)
            .getString("last_shown_scan_id", "").orEmpty()
        observeManualScan()
        observeInitialScan()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("page", page)
        outState.putString("pending_uninstall", pendingUninstallPackage)
        outState.putBoolean("pending_downloads", pendingDownloadsAfterPermission)
        outState.putString("dns_origin", dnsOrigin)
        outState.putString("messenger_quad9_origin", messengerQuad9Origin)
        outState.putString("apps_origin", appsOrigin)
        outState.putString("stored_apks_origin", storedApksOrigin)
        outState.putString("apps_filter", appsFilter)
        outState.putString("stored_filter", storedFilter)
        outState.putString("stored_query", storedQuery)
        outState.putBoolean("consent_checked", consentChecked)
        debugBridge.saveInstanceState(outState)
        super.onSaveInstanceState(outState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (openExternalPage(intent)) render()
    }

    private fun openExternalPage(intent: Intent?): Boolean {
        val requested = externalDestination(intent?.getStringExtra("qalqon_destination"),
            Prefs.accepted(this) && Prefs.isOnboarded(this)) ?: return false
        if (requested == page) return false
        page = requested
        if (page == "apps") appsOrigin = "home"
        if (page == "scan") {
            val id = ManualScanWorker.activeId(this)
            if (id.isNotBlank()) scanSummary = ManualScanWorker.loadResult(this, id)
        }
        return true
    }

    /** Resume a requested APK search only when permissions and scan state permit it. */
    private fun resumeRequestedDownloadsScan() {
        if (!pendingDownloadsAfterPermission || !storageGranted() ||
            scanInProgress || initialScanRunning || Prefs.isPaused(this)) return
        handler.post {
            if (isFinishing || isDestroyed) return@post
            if (scanInProgress || initialScanRunning) return@post
            if (pendingDownloadsAfterPermission && storageGranted()) {
                pendingDownloadsAfterPermission = false
                startStorageScan()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        activityStopped = false
    }

    override fun onResume() {
        super.onResume()
        activityStopped = false
        cachedAccessAt = -1L
        refreshUiCache()
        if (Prefs.accepted(this) && !isFinishing) {
            // Reconcile any package installs/removals that occurred while QALQON had no running receiver.
            val now = SystemClock.elapsedRealtime()
            if (now - lastReconcileAt > 15_000L) {
                lastReconcileAt = now
                val appCtx = applicationContext
                Thread({
                    runCatching { PackageMonitor.reconcileChangedPackages(appCtx) }
                }, "QALQON-PkgReconcile").apply { isDaemon = true }.start()
            }
        }
        val needDeferredRender = pendingRenderWhenStarted
        pendingRenderWhenStarted = false
        if (Prefs.accepted(this) && !isFinishing && hasResumedOnce) {
            // An uninstall or permissions change may have occurred while Android settings were open.
            val skipUninstallRedraw = skipResumeRenderAfterUninstall
            skipResumeRenderAfterUninstall = false
            if (!uninstallUiPending && !skipUninstallRedraw) appsSnapshotAt = 0L
            PauseControl.resumeIfExpired(this)
            ensureVpnRunningIfAllowed()
            if (!Prefs.isPaused(this)) Notifier.cancel(this, Notifier.PAUSED_ID)
            Notifier.updateStatus(this)
            resumeRequestedDownloadsScan()
            // Settings permissions and dialogs can return without Activity recreation.
            // Always redraw status labels on resume, including when a scan is running.
            if (!uninstallUiPending && !skipUninstallRedraw) {
                when (page) {
                    "vpn_exclusions" -> refreshExclusions?.invoke()
                    "messenger_quad9" -> refreshMessengerQuad9?.invoke()
                    else -> render()
                }
            }
        } else if (needDeferredRender && Prefs.accepted(this) && !isFinishing && !uninstallUiPending) {
            render()
        }
        hasResumedOnce = true
    }

    private fun collapseStackedRoots() {
        val parent = findViewById<FrameLayout>(android.R.id.content) ?: return
        val top = parent.childCount - 1
        if (top >= 0) {
            parent.getChildAt(top)?.apply {
                animate().cancel()
                setLayerType(View.LAYER_TYPE_NONE, null)
                alpha = 1f
            }
            for (i in top - 1 downTo 0) {
                parent.removeViewAt(i)
            }
        }
    }

    private fun clearPageViewRefs() {
        scanProgressBar = null
        scanProgressRing = null
        scanProgressText = null
        scanCurrentText = null
        initialScanProgress = null
        initialScanCaption = null
        initialScanCurrentView = null
        homeScanSubtitle = null
        homeScanProgressBar = null
        homeScanCurrentLabel = null
        refreshProtectionViews.clear()
        refreshExclusions = null
        refreshMessengerQuad9 = null
    }

    internal fun trackDialog(dialog: AlertDialog): AlertDialog {
        if (isFinishing || isDestroyed) {
            runCatching { dialog.dismiss() }
            return dialog
        }
        activeDialogs.add(dialog)
        dialog.setOnDismissListener { activeDialogs.remove(dialog) }
        return dialog
    }

    private fun dismissActiveDialogs() {
        if (activeDialogs.isEmpty()) return
        val copy = activeDialogs.toList()
        activeDialogs.clear()
        for (dialog in copy) {
            runCatching { if (dialog.isShowing) dialog.dismiss() }
        }
    }

    override fun onStop() {
        activityStopped = true
        collapseStackedRoots()
        super.onStop()
        if (!isChangingConfigurations) {
            AppIcons.evictAll()
        }
        if (!Quad9VpnService.isRunning) {
            AiPhishingStore.offload(this, "app_background")
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        AppIcons.onTrimMemory(level)
        if (ThreatStore.onTrimMemory(level)) {
            DebugLog.info(this, "ThreatDB", "Unloaded offline indexes (trim_memory_$level)")
        }
        AiPhishingStore.onTrimMemory(this, level, vpnActive = Quad9VpnService.isRunning)
    }

    override fun onDestroy() {
        dismissActiveDialogs()
        clearPageViewRefs()
        activeScroll = null
        if (ScanUiState.activeActivity?.get() === this) {
            ScanUiState.activeActivity = null
        }
        debugBridge.onActivityDestroyed()
        storedSearchRunnable?.let { handler.removeCallbacks(it) }
        storedSearchRunnable = null
        PackageMonitor.unregisterDynamic(this, vpnPackagesReceiver)
        runCatching { unregisterReceiver(vpnReceiver) }
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    internal fun cancelScan() {
        if (!scanInProgress || scanStopping) return
        scanStopping = true
        ManualScanWorker.cancel(applicationContext)
        scanProgressText?.text = l("To‘xtatilmoqda…", "Тўхтатилмоқда…", "Останавливается…", "Stopping…")
    }

    /** LiveData callbacks are lifecycle-bound and survive Activity recreation. */
    private fun observeManualScan() {
        WorkManager.getInstance(applicationContext)
            .getWorkInfosForUniqueWorkLiveData(ManualScanWorker.UNIQUE).observe(this) { jobs ->
                val active = ManualScanWorker.activeId(this)
                if (active.isBlank()) return@observe
                val info = jobs?.firstOrNull { it.id.toString() == active } ?: return@observe
                val running = info.state == WorkInfo.State.RUNNING ||
                    info.state == WorkInfo.State.ENQUEUED || info.state == WorkInfo.State.BLOCKED
                if (running) {
                    if (!scanInProgress) {
                        scanInProgress = true
                        if (page == "scan" || page == "home") render()
                    }
                    scanCount = info.progress.getInt(ManualScanWorker.CHECKED, scanCount)
                    scanTotal = info.progress.getInt(ManualScanWorker.TOTAL, scanTotal)
                    scanName = info.progress.getString(ManualScanWorker.CURRENT).orEmpty()
                    val updatedPercent = info.progress.getInt(ManualScanWorker.PERCENT, -1)
                    if (updatedPercent >= 0) {
                        scanPercentAvailable = true
                        scanPercent = maxOf(scanPercent, updatedPercent.coerceIn(0, 99))
                    }
                    scanPhase = info.progress.getString(ManualScanWorker.PHASE) ?: "apps"
                    updateScanWidgets()
                } else if (info.state.isFinished && handledScanId != active) {
                    handledScanId = active
                    getSharedPreferences("qalqon_scan_ui", MODE_PRIVATE).edit()
                        .putString("last_shown_scan_id", active).apply()
                    scanInProgress = false
                    scanStopping = false
                    // A scan can change app verdicts and installed-app counts.
                    appsSnapshot = null
                    storedSnapshot = emptyList()
                    storedLoaded = false
                    appsSnapshotAt = 0L
                    scanSummary = ManualScanWorker.loadResult(this, active)
                        ?: DeviceScanner.Summary(0, 0, 0, 0, 0, false,
                            info.state != WorkInfo.State.SUCCEEDED, emptyList())
                    if (page == "scan" || page == "scan_more" || page == "home" || page == "apps") render()
                    resumeRequestedDownloadsScan()
                    val summary = scanSummary
                    if (summary != null && !summary.cancelled && summary.warnings > 0) {
                        showThreatWarning(l("Ogohlantirishlar topildi", "Огоҳлантиришлар топилди",
                            "Обнаружены подозрительные APK", "Suspicious APKs found"),
                            l("Noma’lum APKlarni ochmang. Natijalarni tekshiring.",
                                "Номаълум APKларни очманг. Натижаларни текширинг.",
                                "Не открывайте APK из неизвестных источников. Изучите результаты.",
                                "Avoid APKs from unknown sources. Review the results."), "scan")
                    }
                } else if (info.state.isFinished) {
                    // Recreated Activities can already have displayed this result.
                    val wasRunning = scanInProgress
                    scanInProgress = false
                    scanStopping = false
                    if (wasRunning && (page == "home" || page == "scan")) render()
                    resumeRequestedDownloadsScan()
                }
            }
    }

    /** WorkManager owns the scan even when QALQON is not the foreground app. */
    private fun observeInitialScan() {
        WorkManager.getInstance(applicationContext)
            .getWorkInfosForUniqueWorkLiveData(BackgroundScanJob.FIRST).observe(this) { jobs ->
                val current = jobs?.firstOrNull { it.state == WorkInfo.State.RUNNING }
                    ?: jobs?.firstOrNull { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.BLOCKED }
                val running = current != null && !scanInProgress &&
                    getSharedPreferences("background_scan", MODE_PRIVATE).getLong("last_success", 0L) == 0L
                val changed = running != initialScanRunning
                initialScanRunning = running
                if (running && current != null) {
                    initialScanChecked = current.progress.getInt("checked", 0)
                    initialScanTotal = current.progress.getInt("total", 0)
                    initialScanCurrent = current.progress.getString("current").orEmpty()
                }
                if (changed && !running) {
                    // 0.8.1: the first scan just finished. The Home/app snapshot was
                    // loaded before any results existed; force a fresh load so the
                    // results appear immediately instead of an empty "not scanned" view.
                    appsSnapshotAt = 0L
                    appsLoadSerial++; appsLoading = false // discard any pre-scan load in flight
                    initialScanChecked = 0; initialScanTotal = 0; initialScanCurrent = ""
                    if (page == "scan" && !scanInProgress && scanSummary == null &&
                        AppVerdictStore.completedAt(this) > 0L) {
                        page = "apps"
                    }
                }
                if (Prefs.accepted(this) && page in setOf("home", "scan", "apps")) {
                    if (changed) render() else updateInitialScanWidgets()
                }
                if (changed && !running) resumeRequestedDownloadsScan()
            }
    }

    internal fun updateInitialScanWidgets() {
        val label = if (initialScanTotal > 0) scanProgressLabel(initialScanChecked, initialScanTotal)
            else l("Tekshiruv boshlanmoqda…", "Текширув бошланмоқда…",
                "Проверка начинается…", "Preparing the first scan…")
        val indet = initialScanTotal <= 0
        val maxVal = initialScanTotal.coerceAtLeast(1)
        val progVal = initialScanChecked.coerceIn(0, maxVal)
        val trimmedCurrent = initialScanCurrent.take(90)
        initialScanProgress?.apply {
            if (isIndeterminate != indet) isIndeterminate = indet
            if (max != maxVal) max = maxVal
            if (progress != progVal) progress = progVal
        }
        initialScanCurrentView?.let { if (it.text != trimmedCurrent) it.text = trimmedCurrent }
        if (page == "home" && initialScanRunning && !scanInProgress) {
            homeScanProgressBar?.apply {
                if (isIndeterminate != indet) isIndeterminate = indet
                if (max != maxVal) max = maxVal
                if (progress != progVal) progress = progVal
            }
            homeScanCurrentLabel?.let { if (it.text != trimmedCurrent) it.text = trimmedCurrent }
            // Updating just the subtitle avoids redrawing the shield on each APK.
            homeScanSubtitle?.let { if (it.text != label) it.text = label }
        }
        initialScanCaption?.let { if (it.text != label) it.text = label }
    }

    internal fun manualScanLabel(): String = if (scanPhase == "files")
        l("APK fayllar qidirilmoqda va tekshirilmoqda…", "APK файллар қидирилмоқда ва текширилмоқда…",
            "Поиск и проверка APK-файлов…", "Finding and checking saved APK files…")
    else scanProgressLabel(scanCount, scanTotal)

    internal fun updateScanWidgets() {
        val indet = !scanPercentAvailable
        val statusLabel = if (scanStopping)
            l("To‘xtatilmoqda…", "Тўхтатилмоқда…", "Останавливается…", "Stopping…")
        else manualScanLabel()
        val trimmedName = scanName.take(90)
        if (page == "home") {
            homeScanProgressBar?.apply {
                if (isIndeterminate != indet) isIndeterminate = indet
                if (max != 100) max = 100
                if (progress != scanPercent) progress = scanPercent
            }
            homeScanSubtitle?.let { if (it.text != statusLabel) it.text = statusLabel }
            homeScanCurrentLabel?.let { if (it.text != trimmedName) it.text = trimmedName }
            return
        }
        if (page != "scan") return
        scanProgressBar?.apply {
            if (isIndeterminate != indet) isIndeterminate = indet
            if (max != 100) max = 100
            if (progress != scanPercent) progress = scanPercent
        }
        scanProgressRing?.progress = scanPercent / 100f
        scanProgressText?.let { if (it.text != statusLabel) it.text = statusLabel }
        scanCurrentText?.let { if (it.text != trimmedName) it.text = trimmedName }
    }

    internal fun settings(action: String) {
        runCatching { startActivity(Intent(action)) }
            .onFailure { startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }

    internal fun fileAccessSettings() {
        if (Build.VERSION.SDK_INT >= 30) {
            val appPage = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName"))
            runCatching { startActivity(appPage) }
                .onFailure { settings(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION) }
        }
    }

    internal fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && !notificationsGranted())
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 710)
    }

    internal fun selectFile() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/vnd.android.package-archive", "application/zip", "application/x-zip-compressed", "application/x-zip", "application/octet-stream"))
        }
        runCatching { startActivityForResult(intent, selectApk) }.onFailure {
            DebugLog.error(this, "File", "Could not open file chooser", it)
            Toast.makeText(this, l("Fayl tanlovchini ochib bo‘lmadi", "Файл танловчини очиб бўлмади",
                "Не удалось открыть выбор файла", "Could not open file picker"), Toast.LENGTH_LONG).show()
        }
    }

    @Deprecated("Platform callback for a no-dependencies project")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == uninstallRequest) {
            val pkg = pendingUninstallPackage
            pendingUninstallPackage = null
            if (pkg != null) verifyUninstall(pkg, attempt = if (resultCode == RESULT_CANCELED) 7 else 0)
            else uninstallUiPending = false
            return
        }
        if (requestCode == vpnRequest) {
            if (resultCode == RESULT_OK) {
                Prefs.setVpnAllowed(this, yes = true)
                startVpn()
            } else {
                Prefs.setVpnAllowed(this, yes = false)
                Toast.makeText(this, l("VPN rad etildi", "VPN рад этилди", "VPN не разрешён", "VPN not approved"), Toast.LENGTH_SHORT).show()
            }
        }
        if (requestCode == selectApk && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            page = "file_result"
            lastResult = null
            ScanUiState.lastFileResult = null
            ScanUiState.fileScanInFlight = true
            render()
            val appCtx = applicationContext
            Thread({
                val result = ScanEngine.scanUri(appCtx, uri)
                val record = HistoryEventPolicy.forManualApkScan(result.label, result.sha256, result.verdict, result.reasons)
                History.append(appCtx, record.title, record.verdict, record.detail)
                ScanUiState.lastFileResult = result
                ScanUiState.fileScanInFlight = false
                val target = ScanUiState.activeActivity?.get() ?: return@Thread
                if (target.isFinishing || target.isDestroyed) return@Thread
                target.runOnUiThread {
                    val live = ScanUiState.activeActivity?.get() ?: return@runOnUiThread
                    if (!live.isFinishing && !live.isDestroyed) {
                        live.lastResult = result
                        if (live.page == "file_result") live.render()
                        if (result.verdict == Verdict.MALICIOUS || result.verdict == Verdict.SUSPICIOUS) {
                            live.showThreatWarning(
                                result.label,
                                result.reasons.map { live.localizedReason(it, apkFile = true) }.distinct().joinToString("\n")
                            )
                        }
                    }
                }
            }, "QALQON-FileScan").start()
        }
    }

    internal fun render(themeTransition: Boolean = false) {
        if (isFinishing || isDestroyed) return
        if (activityStopped) {
            pendingRenderWhenStarted = true
            return
        }
        if (!Prefs.accepted(this)) { consent(); return }
        refreshUiCache()
        val parent = findViewById<FrameLayout>(android.R.id.content)
        val dir = navigationDirection
        navigationDirection = 0
        val restoreY = if (lastRenderedPage == page && dir == 0) activeScroll?.scrollY ?: 0 else 0
        clearPageViewRefs()
        lastRenderedPage = page
        // Opaque pages: no half-transparent former page bleeding behind the current page.
        val root = UiKit.stack(this)
        root.background = if (p.bg == 0xFF0A1024.toInt())
            GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(0xFF191A36.toInt(), 0xFF0A1024.toInt(), 0xFF091021.toInt()))
            else GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(0xFFEDF2FF.toInt(), p.bg))
        UiKit.applySystemBarInsets(root)
        if (lastAppliedThemeBg != p.bg) {
            window.setBackgroundDrawable(ColorDrawable(p.bg))
            parent.setBackgroundColor(p.bg)
            UiKit.updateBars(this)
            lastAppliedThemeBg = p.bg
        }
        header(root)
        val scroll = ScrollView(this).apply {
            clipToPadding = false
            isVerticalScrollBarEnabled = false
            isFillViewport = false
        }
        val c = UiKit.stack(this)
        c.setPadding(dp(13), dp(6), dp(13), dp(22))
        scroll.addView(c)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        if (!debugBridge.renderIfDebugPage(page, c)) {
            when (page) {
                "history" -> history(c)
                "advanced" -> advanced(c)
                "advanced_details" -> advancedDetails(c)
                "scan_settings" -> scanSettings(c)
                "update_settings" -> updateSettings(c)
                "dns" -> dns(c)
                "messenger_quad9" -> messengerQuad9(c)
                "vpn_exclusions" -> vpnExclusions(c)
                "web_home" -> webHome(c)
                "legal" -> legalPage(c)
                "privacy" -> privacy(c)
                "privacy_info" -> privacyInfo(c)
                "third_party_services" -> thirdPartyServicesPage(c, beforeConsent = false)
                "third_party_notices" -> thirdPartyNoticesPage(c, beforeConsent = false)
                "setup" -> setup(c)
                "scan" -> scanPage(c)
                "scan_more" -> scanMorePage(c)
                "apps" -> appsPage(c)
                "stored_apks" -> storedApksPage(c)
                "file_result" -> filePage(c)
                else -> home(c)
            }
        }
        if (page != "setup" && !(page == "scan" && (scanInProgress || initialScanRunning))) navigation(root)
        // Replacing the entire hierarchy and posting scrollTo() used to draw one frame
        // at scrollY=0 before jumping back. Keep the previous screen until a layout of
        // the replacement is ready; restore before its very first visible frame.
        // Never let rapid re-renders before onPreDraw pile up more than one outgoing tree.
        if (parent.childCount > 1) {
            for (i in parent.childCount - 2 downTo 0) {
                parent.removeViewAt(i)
            }
        }
        val previous = parent.getChildAt(parent.childCount - 1)
        val restored = restoreY
        val animateTheme = themeTransition && previous != null && ValueAnimator.areAnimatorsEnabled()
        if (previous != null) {
            // Restore scroll before the new view's FIRST frame, never jump to y=0.
            scroll.viewTreeObserver.addOnPreDrawListener(object : ViewTreeObserver.OnPreDrawListener {
                override fun onPreDraw(): Boolean {
                    scroll.viewTreeObserver.removeOnPreDrawListener(this)
                    if (restored > 0) scroll.scrollTo(0, restored)
                    if (!animateTheme && root.parent === parent &&
                        parent.getChildAt(parent.childCount - 1) === root) {
                        for (i in parent.childCount - 1 downTo 0) {
                            if (parent.getChildAt(i) !== root) parent.removeViewAt(i)
                        }
                    }
                    return true
                }
            })
        }
        if (animateTheme) {
            root.alpha = 0f
            root.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        }
        parent.addView(root, FrameLayout.LayoutParams(-1, -1))
        activeScroll = scroll
        if (animateTheme) {
            root.animate().alpha(1f).setDuration(260).withEndAction {
                root.setLayerType(View.LAYER_TYPE_NONE, null)
                if (root.parent === parent && parent.getChildAt(parent.childCount - 1) === root) {
                    for (i in parent.childCount - 1 downTo 0) {
                        if (parent.getChildAt(i) !== root) parent.removeViewAt(i)
                    }
                }
            }.start()
        }
        lastDisplayedVpnState = vpnLive()
        // Animate content only on an already opaque screen, not the screen itself.
        // Keeping one root also fixes the brief bright/white side strips and ghosting.
        if (dir != 0 && ValueAnimator.areAnimatorsEnabled()) {
            scroll.translationX = dp(14).toFloat() * dir
            scroll.animate().translationX(0f).setDuration(190)
                .setInterpolator(DecelerateInterpolator()).withLayer().start()
        }
        Notifier.updateStatus(this)
    }

    private fun header(parent: LinearLayout) {
        val line = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(14))
        }
        val logo = FrameLayout(this).apply {
            background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF449CFF.toInt(), 0xFF175DDF.toInt())).apply { cornerRadius = dp(14).toFloat() }
            elevation = dp(2).toFloat()
        }
        logo.addView(UiKit.Icon(this, "shield", Color.WHITE),
            FrameLayout.LayoutParams(dp(31), dp(31), Gravity.CENTER))
        line.addView(logo, LinearLayout.LayoutParams(dp(47), dp(47)))
        val names = UiKit.stack(this).apply { setPadding(dp(11), 0, 0, 0) }
        add(names, "QALQON", 20f, bold = true)
        val navPage = if (debugBridge.isDebugPage(page)) "advanced" else page
        val subtitle = when (navPage) {
            "history" -> l("Himoya tarixi", "Ҳимоя тарихи", "История защиты", "Protection history")
            "advanced", "advanced_details", "scan_settings", "update_settings", "dns", "vpn_exclusions", "legal", "privacy", "privacy_info", "third_party_services", "third_party_notices" ->
                l("Sozlamalar", "Созламалар", "Настройки", "Settings")
            "web_home" -> l("Veb-himoya", "Веб-ҳимоя", "Защита сайтов", "Web protection")
            "scan", "scan_more", "apps", "file_result", "stored_apks" ->
                l("Tekshiruv natijalari", "Текширув натижалари", "Результаты проверки", "Scan results")
            else -> l("Telefon himoyasi", "Телефон ҳимояси", "Защита телефона", "Phone protection")
        }
        add(names, subtitle, 12f, muted = true)
        line.addView(names, LinearLayout.LayoutParams(0, -2, 1f))
        val badge = text("v${BuildConfig.VERSION_NAME}", 12f, bold = true).apply {
            gravity = Gravity.CENTER
            setPadding(dp(11), dp(7), dp(11), dp(7))
            background = UiKit.shape(p.tint, dp(30).toFloat(), p.border)
        }
        line.addView(badge)
        parent.addView(line)
    }

    private fun navigation(root: LinearLayout) {
        val navPage = if (debugBridge.isDebugPage(page)) "advanced" else page
        val selected = when (navPage) {
            "history" -> 1
            "advanced", "advanced_details", "scan_settings", "update_settings", "dns", "vpn_exclusions", "legal", "privacy", "privacy_info", "third_party_services", "third_party_notices" -> 2
            else -> 0
        }
        val dark = p.bg == 0xFF0A1024.toInt()
        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(5), dp(5), dp(5), dp(5))
            background = UiKit.shape(if (dark) 0xFF1E2845.toInt() else Color.WHITE,
                dp(25).toFloat(), if (dark) 0xFF39476D.toInt() else p.border)
        }
        val tabs = listOf(
            Triple("home", "home", l("Asosiy", "Асосий", "Главная", "Home")),
            Triple("history", "clock", l("Tarix", "Тарих", "История", "History")),
            Triple("advanced", "settings", l("Qo‘shimcha", "Қўшимча", "Дополнительно", "More"))
        )
        for ((index, item) in tabs.withIndex()) {
            val chosen = selected == index
            val color = if (chosen) 0xFF15203B.toInt() else if (dark) 0xFFCBD7EF.toInt() else p.muted
            val tab = UiKit.stack(this).apply {
                gravity = Gravity.CENTER
                background = if (chosen) UiKit.shape(if (dark) Color.WHITE else 0xFFE8F0FF.toInt(),
                    dp(19).toFloat()) else UiKit.shape(Color.TRANSPARENT, dp(19).toFloat())
                isClickable = true; isFocusable = true
                contentDescription = item.third
                setOnClickListener { show(item.first) }
            }
            tab.addView(UiKit.Icon(this, item.second, color), LinearLayout.LayoutParams(dp(22), dp(22)))
            val label = text(item.third, 12f, bold = true).apply { gravity = Gravity.CENTER; setTextColor(color) }
            tab.addView(label)
            outer.addView(tab, LinearLayout.LayoutParams(0, dp(55), 1f))
        }
        root.addView(outer, LinearLayout.LayoutParams(-1, -2).apply {
            setMargins(dp(10), dp(4), dp(10), dp(11))
        })
    }
}
