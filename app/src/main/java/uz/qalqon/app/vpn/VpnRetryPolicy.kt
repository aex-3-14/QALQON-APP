package uz.qalqon.app.vpn

/**
 * Bounded retry and network-transition policy for [Quad9VpnService] preflight.
 *
 * Prevents infinite battery/CPU-draining retry loops when offline or when Quad9
 * is unreachable on the current network, while automatically waking up on
 * genuine connectivity changes (new network, link activation, or validation).
 */
internal class VpnRetryPolicy(
    private val backoffDelaysMs: LongArray = DEFAULT_BACKOFF_DELAYS_MS
) {
    private var lastNetworkId: Long? = null
    private var lastValidated: Boolean = false
    private var lastHasUsableLinks: Boolean = false
    private var attemptsUsed: Int = 0
    private var exhausted: Boolean = false

    @Synchronized
    fun onNetworkEvent(
        networkId: Long?,
        validated: Boolean,
        hasUsableLinks: Boolean
    ): Boolean {
        if (networkId == null) {
            lastNetworkId = null
            lastValidated = false
            lastHasUsableLinks = false
            attemptsUsed = 0
            exhausted = false
            return false
        }
        val prevId = lastNetworkId
        val prevValidated = lastValidated
        val prevLinks = lastHasUsableLinks
        lastNetworkId = networkId
        lastValidated = validated
        lastHasUsableLinks = hasUsableLinks
        val shouldRetry = prevId == null ||
            networkId != prevId ||
            (validated && !prevValidated) ||
            (hasUsableLinks && !prevLinks)
        if (shouldRetry) {
            attemptsUsed = 0
            exhausted = false
        }
        return shouldRetry
    }

    @Synchronized
    fun nextDelayMs(hasPhysicalNetwork: Boolean): Long? {
        if (!hasPhysicalNetwork) {
            exhausted = false
            return null
        }
        if (attemptsUsed >= backoffDelaysMs.size) {
            exhausted = true
            return null
        }
        val delay = backoffDelaysMs[attemptsUsed]
        attemptsUsed++
        return delay
    }

    @Synchronized
    fun reset() {
        attemptsUsed = 0
        exhausted = false
    }

    @Synchronized
    fun attemptsUsed(): Int = attemptsUsed

    @Synchronized
    fun maxAttempts(): Int = backoffDelaysMs.size

    @Synchronized
    fun isExhausted(): Boolean = exhausted

    companion object {
        val DEFAULT_BACKOFF_DELAYS_MS = longArrayOf(3_000L, 8_000L, 20_000L, 45_000L)
    }
}
