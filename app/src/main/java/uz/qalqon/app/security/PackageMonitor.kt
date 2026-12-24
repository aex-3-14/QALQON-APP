package uz.qalqon.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.vpn.Quad9VpnService
import java.util.concurrent.ConcurrentHashMap

/**
 * Dynamic package-lifecycle observer keeping per-app VPN UID routing and browser
 * Accessibility targets in sync when browsers or messengers are installed, updated, or removed.
 */
object PackageMonitor {
    private const val DEDUPE_MS = 2_500L
    private val pkgRegex = Regex("[A-Za-z0-9_.]{3,150}")
    private val recentEvents = ConcurrentHashMap<String, Long>()

    fun isValidPackage(context: Context, pkg: String?): Boolean =
        pkg != null && pkg != context.packageName && pkgRegex.matches(pkg)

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
                val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
                val relevant = when (action) {
                    Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REMOVED -> !replacing
                    Intent.ACTION_PACKAGE_REPLACED, Intent.ACTION_PACKAGE_FULLY_REMOVED -> true
                    else -> false
                }
                if (!relevant) return
                if (!observeOnly && shouldProcess(name)) {
                    refreshVpnForPackage(ctx.applicationContext, name)
                }
                onPackageChanged?.invoke(name)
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

    private fun shouldProcess(pkg: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        val prev = recentEvents[pkg]
        if (prev != null && now - prev < DEDUPE_MS) return false
        recentEvents[pkg] = now
        if (recentEvents.size > 256) {
            val cutoff = now - DEDUPE_MS * 2
            recentEvents.entries.removeIf { it.value < cutoff }
        }
        return true
    }

    // Rebuild the UID maps on install/update/removal without deleting the user's choices.
    private fun refreshVpnForPackage(appCtx: Context, pkg: String) {
        if (!Prefs.isPaused(appCtx) && (Quad9VpnService.isRunning || Quad9VpnService.isStarting) &&
            Prefs.vpnAllowed(appCtx) &&
            AppAllowlistUpdater.active(appCtx).category(pkg)?.isExcludedByPolicy(
                pkg,
                Prefs.vpnExcludedApps(appCtx),
                Prefs.vpnIncludedMessengers(appCtx),
                quad9ForAllMessengers = Prefs.quad9ForMessengers(appCtx),
                canAttributePerUid = Build.VERSION.SDK_INT >= 29
            ) == false
        ) {
            runCatching {
                appCtx.startService(
                    Intent(appCtx, Quad9VpnService::class.java)
                        .setAction(Quad9VpnService.ACTION_RECONFIGURE)
                        .putExtra(Quad9VpnService.EXTRA_REASON, "package_change:$pkg")
                )
            }
        }
    }
}
