package uz.qalqon.app.vpn

import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException

/** Shared resolver-family health across DoT/DoH workers.
 * If the device has no IPv6 route, avoid retrying it for every DNS request.
 * Re-probe after a short cooldown so switching Wi-Fi/mobile can restore IPv6.
 */
internal object Quad9Endpoints {
    val ordered = listOf("2620:fe::fe", "2620:fe::9", "9.9.9.9", "149.112.112.112")
    @Volatile private var skipIpv6Until: Long = 0L
    @Volatile private var preferIpv4: Boolean = false
    @Volatile private var networkIpv6Available: Boolean = true

    fun setNetworkIpv6Available(available: Boolean) {
        networkIpv6Available = available
        if (!available) preferIpv4 = true
    }

    fun onNetworkChanged(hasIpv6: Boolean) {
        networkIpv6Available = hasIpv6
        if (hasIpv6) {
            skipIpv6Until = 0L
        } else {
            preferIpv4 = true
        }
    }

    internal fun resetForTest() {
        skipIpv6Until = 0L
        preferIpv4 = false
        networkIpv6Available = true
    }

    fun ipv6TemporarilyUnavailable() = !networkIpv6Available || skipIpv6Until > System.currentTimeMillis()

    fun isHardNetworkUnreachable(error: Throwable): Boolean {
        var current: Throwable? = error
        while (current != null) {
            if (current is NoRouteToHostException) return true
            val description = (current.message ?: "").lowercase()
            if ("enetunreach" in description || "network is unreachable" in description ||
                "ehostunreach" in description || "eaddrnotavail" in description ||
                "eafnosupport" in description || "enetdown" in description ||
                (current is ConnectException && "unreachable" in description)) return true
            current = current.cause
        }
        return false
    }

    fun isNetworkUnreachable(error: Throwable): Boolean {
        var current: Throwable? = error
        while (current != null) {
            if (current is SocketTimeoutException || isHardNetworkUnreachable(current)) return true
            val description = (current.message ?: "").lowercase()
            if ("timed out" in description) return true
            current = current.cause
        }
        return false
    }

    fun candidates(): List<String> {
        val now = System.currentTimeMillis()
        val ipv6 = ordered.take(2)
        val ipv4 = ordered.drop(2)
        return when {
            !networkIpv6Available || skipIpv6Until > now -> ipv4
            preferIpv4 -> ipv4 + ipv6
            else -> ipv6 + ipv4
        }
    }

    fun noteFailure(ip: String, error: Throwable) {
        if (ip.contains(':') && (isNetworkUnreachable(error) || error is ConnectException)) {
            skipIpv6Until = System.currentTimeMillis() + 60_000L
            preferIpv4 = true
        }
    }

    fun noteSuccess(ip: String) {
        preferIpv4 = !ip.contains(':')
        if (ip.contains(':')) {
            skipIpv6Until = 0L
            networkIpv6Available = true
        }
    }
}
