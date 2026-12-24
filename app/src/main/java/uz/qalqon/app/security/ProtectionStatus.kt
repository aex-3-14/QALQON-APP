package uz.qalqon.app.security

import android.content.Context
import android.content.Intent
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.Quad9VpnService

/** Lightweight phishing-protection state coordinator for UI, tile, and status notification. */
object ProtectionStatus {
    const val ACTION_GUARD_CHANGED = "uz.qalqon.security.GUARD_CHANGED"

    data class State(
        val level: ShieldPolicy.Level,
        val reason: ShieldPolicy.Reason,
        val privateDnsHost: String?,
        val browserGuardConnected: Boolean
    )

    fun stateChanged(c: Context) {
        c.sendBroadcast(Intent(ACTION_GUARD_CHANGED).setPackage(c.packageName))
        Notifier.updateStatus(c)
    }

    fun inspect(c: Context): State {
        val paused = Prefs.isPaused(c)
        val privateDnsHost = PrivateDnsStatus.strictHostname(c)
        val vpnAllowed = Prefs.vpnAllowed(c)
        val vpnRunning = Quad9VpnService.isRunning && vpnAllowed && !paused
        val vpnWaiting = (Quad9VpnService.isWaitingForNetwork || Quad9VpnService.isStarting) &&
            vpnAllowed && !paused
        val aiEnabled = Prefs.aiPhishingProtection(c)
        val aiUnavailable = AiPhishingStore.isUnavailable()
        val browserGuardConnected = BrowserGuardService.connected && Prefs.browserGuard(c) && !paused
        val (level, reason) = ShieldPolicy.evaluate(
            paused = paused,
            privateDnsConflict = privateDnsHost != null,
            vpnRunning = vpnRunning,
            vpnWaiting = vpnWaiting,
            aiEnabled = aiEnabled,
            aiUnavailable = aiUnavailable
        )
        return State(level, reason, privateDnsHost, browserGuardConnected)
    }
}
