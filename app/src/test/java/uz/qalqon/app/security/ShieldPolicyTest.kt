package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Test

class ShieldPolicyTest {

    @Test
    fun pausedOverridesAllOtherStates() {
        val result = ShieldPolicy.evaluate(
            paused = true,
            privateDnsConflict = true,
            vpnRunning = true,
            vpnWaiting = true,
            aiEnabled = true,
            aiUnavailable = true
        )
        assertEquals(ShieldPolicy.Level.GRAY to ShieldPolicy.Reason.PAUSED, result)
    }

    @Test
    fun privateDnsConflictOverridesVpnRunningWaitingAndAi() {
        assertEquals(
            ShieldPolicy.Level.ORANGE to ShieldPolicy.Reason.PRIVATE_DNS_CONFLICT,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = true,
                vpnRunning = true,
                vpnWaiting = true,
                aiEnabled = true,
                aiUnavailable = true
            )
        )
        assertEquals(
            ShieldPolicy.Level.ORANGE to ShieldPolicy.Reason.PRIVATE_DNS_CONFLICT,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = true,
                vpnRunning = false,
                vpnWaiting = false,
                aiEnabled = false,
                aiUnavailable = false
            )
        )
    }

    @Test
    fun aiUnavailableShowsOrangeOnlyWhenVpnRunningAndAiEnabled() {
        assertEquals(
            ShieldPolicy.Level.ORANGE to ShieldPolicy.Reason.AI_UNAVAILABLE,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = false,
                vpnRunning = true,
                vpnWaiting = false,
                aiEnabled = true,
                aiUnavailable = true
            )
        )
        assertEquals(
            ShieldPolicy.Level.BLUE to ShieldPolicy.Reason.PROTECTED,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = false,
                vpnRunning = true,
                vpnWaiting = false,
                aiEnabled = false,
                aiUnavailable = true
            )
        )
    }

    @Test
    fun protectedWaitingAndOffStatesFollowPriority() {
        assertEquals(
            ShieldPolicy.Level.BLUE to ShieldPolicy.Reason.PROTECTED,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = false,
                vpnRunning = true,
                vpnWaiting = false,
                aiEnabled = true,
                aiUnavailable = false
            )
        )
        assertEquals(
            ShieldPolicy.Level.ORANGE to ShieldPolicy.Reason.VPN_WAITING,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = false,
                vpnRunning = false,
                vpnWaiting = true,
                aiEnabled = true,
                aiUnavailable = false
            )
        )
        assertEquals(
            ShieldPolicy.Level.GRAY to ShieldPolicy.Reason.VPN_OFF,
            ShieldPolicy.evaluate(
                paused = false,
                privateDnsConflict = false,
                vpnRunning = false,
                vpnWaiting = false,
                aiEnabled = true,
                aiUnavailable = false
            )
        )
    }
}
