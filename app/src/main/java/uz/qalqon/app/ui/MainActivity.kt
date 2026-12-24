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
import android.net.VpnService
import android.os.Build
import android.os.Bundle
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
import android.widget.ScrollView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.core.content.ContextCompat
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.BrowserGuardService
import uz.qalqon.app.security.Notifier
import uz.qalqon.app.security.PackageMonitor
import uz.qalqon.app.security.PauseControl
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.updates.ThreatUpdater
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.Quad9VpnService

/**
 * Native, accessible 3-tab QALQON phishing-protection UI shell.
 *
 * Responsibilities are split across focused files in uz.qalqon.app.ui:
 * - MainActivity.kt (state, lifecycle, navigation chrome, activity results)
 * - MainUiComponents.kt (reusable rows, expandable cards, segmented choices, dialog styling)
 * - MainActions.kt (permission disclosures, VPN lifecycle, allowlist updates)
 * - OnboardingUi.kt (welcome consent, legal notices, initial permission setup)
 * - HomeUi.kt (phishing shield dashboard, protection toggles, confirmation dialogs)
 * - HistoryUi.kt (phishing/web protection event history)
 * - SettingsUi.kt (More tab, detailed settings, privacy, update settings, DNS/web protection)
 * - DebugMenuUi.kt in src/debug (Debug-only diagnostic log viewer, tests, and .log export)
 */
class MainActivity : ComponentActivity() {
    internal var page = "home"
    internal var consentChecked = false
    internal var navigationDirection = 0
    internal var preConsentSubpage: String? = null
    internal var dnsOrigin = "advanced_details"
    internal var messengerQuad9Origin = "dns"
    internal var exclusionApps: List<VpnAppRow>? = null
    internal var refreshExclusions: (() -> Unit)? = null
    internal var messengerQuad9Apps: List<VpnAppRow>? = null
    internal var refreshMessengerQuad9: (() -> Unit)? = null
    @Volatile internal var protectionUpdateRunning = false
    internal val debugBridge = DebugMenuBridge(this)
    internal var lastDisplayedVpnState: Boolean? = null
    internal var lastDisplayedVpnWaiting: Boolean? = null
    internal var hasResumedOnce = false
    private var activityStopped = false
    private var pendingRenderWhenStarted = false
    private val activeDialogs = mutableSetOf<AlertDialog>()
    @Volatile internal var aiWaiterPending = false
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
            if (intent?.action == AppAllowlistUpdater.ACTION_CHANGED) {
                invalidateVpnApps()
                if (page == "update_settings") {
                    if (activityStopped) pendingRenderWhenStarted = true else render()
                }
            } else if (intent?.action == ProtectionStatus.ACTION_GUARD_CHANGED) {
                cachedAccessAt = -1L
                refreshUiCache()
                if (activityStopped) pendingRenderWhenStarted = true else refreshProtection()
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
    internal val vpnRequest = 702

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
        if (page == view) return
        val tabs = listOf("home", "history", "advanced")
        val oldIndex = tabs.indexOf(page)
        val newIndex = tabs.indexOf(view)
        navigationDirection = if (oldIndex >= 0 && newIndex >= 0) {
            if (newIndex > oldIndex) 1 else -1
        } else if (view == "home") -1 else 1
        if (page == "setup" && view == "home" && !Prefs.isOnboarded(this)) {
            Prefs.setOnboarded(this)
            ThreatUpdater.schedule(this)
        }
        if (view == "dns") dnsOrigin = if (page == "web_home") "web_home" else "advanced_details"
        if (view == "messenger_quad9") {
            messengerQuad9Origin = if (page in setOf("web_home", "dns", "advanced_details")) page else "dns"
        }
        debugBridge.onEnterPage(view)
        page = view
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
                    it.resolveInfo.serviceInfo.name == BrowserGuardService::class.java.name }
        }.getOrDefault(false)
        val settingsEnabled = runCatching {
            Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
                .orEmpty().split(':').mapNotNull { ComponentName.unflattenFromString(it) }
                .any { it.packageName == packageName &&
                    it.className == BrowserGuardService::class.java.name }
        }.getOrDefault(false)
        val granted = managerEnabled || settingsEnabled
        cachedAccessGranted = granted
        cachedAccessAt = now
        return granted
    }

    internal fun browserGuardLive() =
        Prefs.accepted(this) && Prefs.browserGuard(this) && !Prefs.isPaused(this) &&
            grantAccess() && BrowserGuardService.connected

    internal fun notificationsGranted(): Boolean {
        val enabled = getSystemService(NotificationManager::class.java).areNotificationsEnabled()
        return enabled && (Build.VERSION.SDK_INT < 33 ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)
    }

    internal fun vpnLive() = Quad9VpnService.isRunning && Prefs.vpnAllowed(this) && !Prefs.isPaused(this)
    internal fun vpnWaiting() = Quad9VpnService.isWaitingForNetwork && Prefs.vpnAllowed(this) && !Prefs.isPaused(this)

    private fun ensureVpnRunningIfAllowed() {
        if (!Prefs.accepted(this) || !Prefs.isOnboarded(this) || !Prefs.vpnAllowed(this) || Prefs.isPaused(this)) return
        if (Quad9VpnService.isRunning || Quad9VpnService.isStarting || Quad9VpnService.isWaitingForNetwork) return
        if (PrivateDnsStatus.strictHostname(this) != null) return
        if (VpnService.prepare(this) != null) return
        startVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshUiCache()
        window.protectTouches()
        debugBridge.onActivityCreated()
        val startupCtx = applicationContext
        val acceptedOnCreate = Prefs.accepted(this)
        Thread({
            if (acceptedOnCreate) {
                runCatching { ThreatUpdater.schedule(startupCtx) }
            }
        }, "QALQON-StartupSchedule").apply {
            isDaemon = true
            priority = (Thread.NORM_PRIORITY - 1).coerceAtLeast(Thread.MIN_PRIORITY)
        }.start()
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
            addAction(ProtectionStatus.ACTION_GUARD_CHANGED)
        }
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
                        page == "advanced_details" -> "advanced"
                        page == "privacy_info" -> "privacy"
                        page == "web_home" -> "home"
                        page == "dns" -> dnsOrigin
                        page == "messenger_quad9" -> messengerQuad9Origin
                        page in setOf("vpn_exclusions", "update_settings", "legal", "privacy", "third_party_services", "third_party_notices") -> "advanced_details"
                        else -> "home"
                    })
                } else {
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
            if (page !in setOf(
                    "home", "history", "advanced", "advanced_details", "update_settings",
                    "dns", "messenger_quad9", "vpn_exclusions", "web_home", "legal",
                    "privacy", "privacy_info", "third_party_services", "third_party_notices", "setup"
                ) && !debugBridge.isDebugPage(page)
            ) {
                page = "home"
            }
            debugBridge.restoreInstanceState(savedInstanceState)
            dnsOrigin = savedInstanceState.getString("dns_origin", "advanced_details")
            messengerQuad9Origin = savedInstanceState.getString("messenger_quad9_origin", "dns")
            consentChecked = savedInstanceState.getBoolean("consent_checked", false)
        }
        if (savedInstanceState == null) openExternalPage(intent)
        DebugLog.info(this, "App", "QALQON activity created, version ${BuildConfig.VERSION_NAME}")
        if (Prefs.accepted(this)) {
            PauseControl.resumeIfExpired(this)
            if (!Prefs.isPaused(this)) Notifier.cancel(this, Notifier.PAUSED_ID)
            if (!Prefs.isOnboarded(this)) page = "setup"
        }
        if (!Prefs.accepted(this)) consent() else {
            ensureVpnRunningIfAllowed()
            Notifier.updateStatus(this)
            render()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("page", page)
        outState.putString("dns_origin", dnsOrigin)
        outState.putString("messenger_quad9_origin", messengerQuad9Origin)
        outState.putBoolean("consent_checked", consentChecked)
        debugBridge.saveInstanceState(outState)
        super.onSaveInstanceState(outState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (openExternalPage(intent)) render()
    }

    private fun openExternalPage(intent: Intent?): Boolean {
        val requested = externalDestination(
            intent?.getStringExtra("qalqon_destination"),
            Prefs.accepted(this) && Prefs.isOnboarded(this)
        ) ?: return false
        if (requested == page) return false
        page = requested
        return true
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
        val needDeferredRender = pendingRenderWhenStarted
        pendingRenderWhenStarted = false
        if (Prefs.accepted(this) && !isFinishing && hasResumedOnce) {
            PauseControl.resumeIfExpired(this)
            ensureVpnRunningIfAllowed()
            if (!Prefs.isPaused(this)) Notifier.cancel(this, Notifier.PAUSED_ID)
            Notifier.updateStatus(this)
            when (page) {
                "vpn_exclusions" -> refreshExclusions?.invoke()
                "messenger_quad9" -> refreshMessengerQuad9?.invoke()
                else -> render()
            }
        } else if (needDeferredRender && Prefs.accepted(this) && !isFinishing) {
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
        AiPhishingStore.onTrimMemory(this, level, vpnActive = Quad9VpnService.isRunning)
    }

    override fun onDestroy() {
        dismissActiveDialogs()
        clearPageViewRefs()
        activeScroll = null
        debugBridge.onActivityDestroyed()
        PackageMonitor.unregisterDynamic(this, vpnPackagesReceiver)
        runCatching { unregisterReceiver(vpnReceiver) }
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    internal fun settings(action: String) {
        runCatching { startActivity(Intent(action)) }
            .onFailure { startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }

    internal fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && !notificationsGranted())
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 710)
    }

    @Deprecated("Platform callback for a no-dependencies project")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnRequest) {
            if (resultCode == RESULT_OK) {
                Prefs.setVpnAllowed(this, yes = true)
                startVpn()
            } else {
                Prefs.setVpnAllowed(this, yes = false)
                Toast.makeText(this, l("VPN rad etildi", "VPN рад этилди", "VPN не разрешён", "VPN not approved"), Toast.LENGTH_SHORT).show()
            }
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
                else -> home(c)
            }
        }
        if (page != "setup") navigation(root)
        if (parent.childCount > 1) {
            for (i in parent.childCount - 2 downTo 0) {
                parent.removeViewAt(i)
            }
        }
        val previous = parent.getChildAt(parent.childCount - 1)
        val restored = restoreY
        val animateTheme = themeTransition && previous != null && ValueAnimator.areAnimatorsEnabled()
        if (previous != null) {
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
            "advanced", "advanced_details", "update_settings", "dns", "messenger_quad9", "vpn_exclusions", "legal", "privacy", "privacy_info", "third_party_services", "third_party_notices" ->
                l("Sozlamalar", "Созламалар", "Настройки", "Settings")
            "web_home" -> l("Veb-himoya", "Веб-ҳимоя", "Защита сайтов", "Web protection")
            else -> l("Fishingdan himoya", "Фишингдан ҳимоя", "Защита от фишинга", "Phishing protection")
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
            "advanced", "advanced_details", "update_settings", "dns", "messenger_quad9", "vpn_exclusions", "legal", "privacy", "privacy_info", "third_party_services", "third_party_notices" -> 2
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
