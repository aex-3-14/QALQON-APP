package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnResiliencePolicyTest {

    @Test
    fun vpnRetryPolicyIsBoundedAndNeverRetriesOfflineOrOnRepeatedLinkEvents() {
        val policy = VpnRetryPolicy(longArrayOf(3_000L, 8_000L, 20_000L))

        // Offline: no retry timer scheduled at all (zero CPU/battery drain).
        assertFalse(policy.onNetworkEvent(networkId = null, validated = false, hasUsableLinks = false))
        assertNull(policy.nextDelayMs(hasPhysicalNetwork = false))
        assertFalse(policy.isExhausted())
        assertEquals(0, policy.attemptsUsed())

        // Network appears (even before validation): resets and allows bounded retries.
        assertTrue(policy.onNetworkEvent(networkId = 100L, validated = false, hasUsableLinks = false))
        assertEquals(3_000L, policy.nextDelayMs(hasPhysicalNetwork = true))
        assertEquals(8_000L, policy.nextDelayMs(hasPhysicalNetwork = true))

        // Repeated identical network events (e.g. DHCP/RA churn) must NOT reset retry budget.
        assertFalse(policy.onNetworkEvent(networkId = 100L, validated = false, hasUsableLinks = false))
        assertEquals(20_000L, policy.nextDelayMs(hasPhysicalNetwork = true))
        assertNull(policy.nextDelayMs(hasPhysicalNetwork = true))
        assertTrue(policy.isExhausted())

        // Still exhausted on identical event.
        assertFalse(policy.onNetworkEvent(networkId = 100L, validated = false, hasUsableLinks = false))
        assertNull(policy.nextDelayMs(hasPhysicalNetwork = true))

        // Routes/DNS appearing (false -> true) wakes once and resets bounded budget.
        assertTrue(policy.onNetworkEvent(networkId = 100L, validated = false, hasUsableLinks = true))
        assertFalse(policy.isExhausted())
        assertEquals(3_000L, policy.nextDelayMs(hasPhysicalNetwork = true))
        assertFalse(policy.onNetworkEvent(networkId = 100L, validated = false, hasUsableLinks = true))

        // Captive portal validation (false -> true) wakes and resets bounded budget.
        assertTrue(policy.onNetworkEvent(networkId = 100L, validated = true, hasUsableLinks = true))
        assertEquals(3_000L, policy.nextDelayMs(hasPhysicalNetwork = true))

        // Switching to a different physical network resets budget cleanly.
        assertTrue(policy.onNetworkEvent(networkId = 200L, validated = false, hasUsableLinks = true))
        assertEquals(3_000L, policy.nextDelayMs(hasPhysicalNetwork = true))

        // Network loss resets cleanly to idle offline state.
        assertFalse(policy.onNetworkEvent(networkId = null, validated = false, hasUsableLinks = false))
        assertFalse(policy.isExhausted())
        assertEquals(0, policy.attemptsUsed())
    }

    @Test
    fun systemDnsFallbackGateTripsOnStormProbesOnceRecoversAndRespectsEpochs() {
        val gate = SystemDnsFallbackGate(
            failureThreshold = 3,
            backoffStepsMs = longArrayOf(30_000L, 60_000L, 120_000L)
        )

        // First two failures stay on SystemDNS.
        val a1 = gate.tryBegin(1_000L)
        assertEquals(SystemDnsFallbackGate.Mode.SYSTEM_DNS, a1.mode)
        val f1 = gate.recordFailure(requireNotNull(a1.permit), 1_000L)
        assertFalse(f1.enteredFallback)
        assertEquals(1, f1.consecutiveFailures)

        val a2 = gate.tryBegin(1_500L)
        val f2 = gate.recordFailure(requireNotNull(a2.permit), 1_500L)
        assertFalse(f2.enteredFallback)
        assertEquals(2, f2.consecutiveFailures)

        // Third consecutive failure enters temporary DoT fallback for 30s.
        val a3 = gate.tryBegin(2_000L)
        val f3 = gate.recordFailure(requireNotNull(a3.permit), 2_000L)
        assertTrue(f3.enteredFallback)
        assertEquals(30_000L, f3.durationMs)

        // Queries during cooldown route to DoT fallback.
        val during = gate.tryBegin(15_000L)
        assertEquals(SystemDnsFallbackGate.Mode.FALLBACK_DOT, during.mode)
        assertNull(during.permit)

        // At cooldown expiry, exactly one probe tests SystemDNS while peers stay on DoT.
        val probe1 = gate.tryBegin(32_000L)
        assertEquals(SystemDnsFallbackGate.Mode.PROBE_SYSTEM_DNS, probe1.mode)
        assertNotNull(probe1.permit)
        assertTrue(probe1.permit!!.isProbe)
        assertEquals(SystemDnsFallbackGate.Mode.FALLBACK_DOT, gate.tryBegin(32_000L).mode)

        // Aborting the probe releases the slot immediately.
        gate.abort(probe1.permit!!)
        val probeRetry = gate.tryBegin(32_000L)
        assertEquals(SystemDnsFallbackGate.Mode.PROBE_SYSTEM_DNS, probeRetry.mode)

        // Failed probe escalates backoff to 60s, then 120s (capped).
        val pf1 = gate.recordFailure(requireNotNull(probeRetry.permit), 33_000L)
        assertTrue(pf1.enteredFallback)
        assertEquals(60_000L, pf1.durationMs)

        val probe2 = gate.tryBegin(93_000L)
        assertEquals(SystemDnsFallbackGate.Mode.PROBE_SYSTEM_DNS, probe2.mode)
        val pf2 = gate.recordFailure(requireNotNull(probe2.permit), 94_000L)
        assertTrue(pf2.enteredFallback)
        assertEquals(120_000L, pf2.durationMs)

        val probe3 = gate.tryBegin(214_000L)
        val pf3 = gate.recordFailure(requireNotNull(probe3.permit), 215_000L)
        assertEquals(120_000L, pf3.durationMs)

        // Successful probe restores SystemDNS and resets backoff steps.
        val probeOk = gate.tryBegin(335_000L)
        assertEquals(SystemDnsFallbackGate.Mode.PROBE_SYSTEM_DNS, probeOk.mode)
        assertTrue(gate.recordSuccess(requireNotNull(probeOk.permit)))
        assertEquals(SystemDnsFallbackGate.Mode.SYSTEM_DNS, gate.tryBegin(335_001L).mode)

        // Network change bumps epoch so stale-epoch failures cannot re-trip fallback.
        val stale = requireNotNull(gate.tryBegin(336_000L).permit)
        gate.onNetworkChanged()
        val staleFail = gate.recordFailure(stale, 336_100L)
        assertFalse(staleFail.enteredFallback)
        assertEquals(0, staleFail.consecutiveFailures)
        assertEquals(SystemDnsFallbackGate.Mode.SYSTEM_DNS, gate.tryBegin(336_200L).mode)
    }
}
