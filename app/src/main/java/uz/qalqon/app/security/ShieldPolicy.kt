package uz.qalqon.app.security

/** Pure phishing-protection shield state policy, unit-testable without the Android runtime. */
object ShieldPolicy {
    enum class Level { BLUE, ORANGE, GRAY }

    enum class Reason {
        PAUSED,
        PRIVATE_DNS_CONFLICT,
        VPN_OFF,
        VPN_WAITING,
        AI_UNAVAILABLE,
        PROTECTED
    }

    /**
     * Deterministic 3-state phishing shield priority:
     * 1. GRAY   — protection is temporarily paused.
     * 2. ORANGE — Android Strict Private DNS conflicts with local DNS VPN.
     * 3. ORANGE — web protection is running with AI enabled, but the offline AI model is unavailable.
     * 4. BLUE   — web protection VPN is actively protecting browsers and messengers.
     * 5. ORANGE — web protection is enabled and starting / waiting for network connectivity.
     * 6. GRAY   — web protection is turned off.
     */
    fun evaluate(
        paused: Boolean,
        privateDnsConflict: Boolean,
        vpnRunning: Boolean,
        vpnWaiting: Boolean,
        aiEnabled: Boolean,
        aiUnavailable: Boolean
    ): Pair<Level, Reason> = when {
        paused -> Level.GRAY to Reason.PAUSED
        privateDnsConflict -> Level.ORANGE to Reason.PRIVATE_DNS_CONFLICT
        vpnRunning && aiEnabled && aiUnavailable -> Level.ORANGE to Reason.AI_UNAVAILABLE
        vpnRunning -> Level.BLUE to Reason.PROTECTED
        vpnWaiting -> Level.ORANGE to Reason.VPN_WAITING
        else -> Level.GRAY to Reason.VPN_OFF
    }
}
