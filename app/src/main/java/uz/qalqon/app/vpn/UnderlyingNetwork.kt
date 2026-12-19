package uz.qalqon.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import uz.qalqon.app.core.DebugLog
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** Select a real non-VPN network. Never send upstream TLS into the DNS TUN. */
internal object UnderlyingNetwork {
    private fun selectPhysicalNetwork(cm: ConnectivityManager): Network? {
        @Suppress("DEPRECATION")
        return cm.allNetworks.mapNotNull { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            // While our VPN is active, cm.activeNetwork is the VPN itself, so prefer
            // unmetered Wi-Fi/Ethernet physical networks over metered cellular links.
            val preferredTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            Triple(network, validated, preferredTransport)
        }.sortedWith(compareByDescending<Triple<Network, Boolean, Boolean>> { it.second }
            .thenByDescending { it.third }).firstOrNull()?.first
    }

    fun selectedNetwork(cm: ConnectivityManager): Network? =
        runCatching { selectPhysicalNetwork(cm) }.getOrNull()

    fun hasRoutableIpv6(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return true
        return hasRoutableIpv6(cm, selectedNetwork(cm))
    }

    fun hasRoutableIpv6(lp: LinkProperties?): Boolean {
        if (lp == null) return true
        val hasGlobalIpv6 = lp.linkAddresses.any { linkAddr ->
            val addr = linkAddr.address
            addr is Inet6Address && !addr.isLinkLocalAddress && !addr.isLoopbackAddress &&
                !addr.isAnyLocalAddress && !addr.isMulticastAddress
        }
        val hasDefaultIpv6Route = lp.routes.any { route ->
            route.isDefaultRoute && route.destination.address is Inet6Address
        }
        if (hasGlobalIpv6 || hasDefaultIpv6Route) return true
        val hasIpv4 = lp.linkAddresses.any { it.address is Inet4Address } ||
            lp.routes.any { it.isDefaultRoute && it.destination.address is Inet4Address }
        return !hasIpv4
    }

    fun hasRoutableIpv6(cm: ConnectivityManager, physical: Network?): Boolean {
        if (physical == null) return true
        val lp = runCatching { cm.getLinkProperties(physical) }.getOrNull()
        return hasRoutableIpv6(lp)
    }

    fun dnsServers(cm: ConnectivityManager, physical: Network?): List<InetAddress> {
        if (physical == null) return emptyList()
        return runCatching { cm.getLinkProperties(physical)?.dnsServers.orEmpty() }.getOrDefault(emptyList())
    }

    fun isValidated(cm: ConnectivityManager, physical: Network?): Boolean {
        if (physical == null) return false
        return runCatching {
            val caps = cm.getNetworkCapabilities(physical) ?: return@runCatching false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }.getOrDefault(false)
    }

    fun hasUsableLinks(cm: ConnectivityManager, physical: Network?): Boolean {
        if (physical == null) return false
        return runCatching {
            val lp = cm.getLinkProperties(physical) ?: return@runCatching false
            val hasAddress = lp.linkAddresses.any { linkAddr ->
                val addr = linkAddr.address
                !addr.isLoopbackAddress && !addr.isAnyLocalAddress
            }
            val hasRouteOrDns = lp.routes.any { it.isDefaultRoute } || lp.dnsServers.isNotEmpty()
            hasAddress && hasRouteOrDns
        }.getOrDefault(false)
    }

    fun protectedDatagramSocket(vpn: VpnService, physical: Network? = null): DatagramSocket {
        val socket = DatagramSocket(null)
        try {
            socket.bind(InetSocketAddress(0))
            val targetNetwork = physical ?: runCatching {
                val cm = vpn.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                selectPhysicalNetwork(cm)
            }.onFailure {
                DebugLog.error(vpn, "UnderlyingNetwork", "Physical network lookup failed", it)
            }.getOrNull()
            val bound = targetNetwork?.let { network ->
                runCatching { network.bindSocket(socket); true }
                    .onFailure { DebugLog.error(vpn, "UnderlyingNetwork", "Physical network datagram binding failed", it) }
                    .getOrDefault(false)
            } ?: false
            val protected = runCatching { vpn.protect(socket) }
                .onFailure { DebugLog.error(vpn, "UnderlyingNetwork", "Android VPN datagram exemption threw", it) }
                .getOrDefault(false)
            check(protected || bound) {
                "Android refused VPN datagram exemption and no non-VPN network binding succeeded"
            }
            return socket
        } catch (e: Exception) {
            DebugLog.error(vpn, "UnderlyingNetwork", "Protected datagram socket setup failed", e)
            runCatching { socket.close() }
            throw e
        }
    }

    fun protectedSocket(vpn: VpnService): Socket {
        val socket = Socket()
        try {
            // A just-created Socket may have no kernel file descriptor on Android.
            // Local bind materializes it before protect()/Network.bindSocket().
            socket.bind(InetSocketAddress(0))
            val physical: Network? = runCatching {
                val cm = vpn.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                selectPhysicalNetwork(cm)
            }.onFailure {
                DebugLog.error(vpn, "UnderlyingNetwork", "Physical network lookup failed", it)
            }.getOrNull()
            val bound = physical?.let { network ->
                runCatching { network.bindSocket(socket); true }
                    .onFailure { DebugLog.error(vpn, "UnderlyingNetwork", "Physical network socket binding failed", it) }
                    .getOrDefault(false)
            } ?: false
            val protected = runCatching { vpn.protect(socket) }
                .onFailure { DebugLog.error(vpn, "UnderlyingNetwork", "Android VPN socket exemption threw", it) }
                .getOrDefault(false)
            // Explicit binding to a verified non-VPN Network is an independent
            // safe route. Never proceed with an unprotected, unbound socket.
            check(protected || bound) {
                "Android refused VPN socket exemption and no non-VPN network binding succeeded"
            }
            if (!protected) DebugLog.info(vpn, "UnderlyingNetwork", "Using explicit physical-network binding for upstream DNS")
            return socket
        } catch (e: Exception) {
            DebugLog.error(vpn, "UnderlyingNetwork", "Protected socket setup failed", e)
            runCatching { socket.close() }
            throw e
        }
    }
}
