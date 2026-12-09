package uz.qalqon.app.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import uz.qalqon.app.core.DebugLog
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Resolves allowed DNS queries over the underlying physical network's own DNS servers
 * when a messenger is protected by Offline AI only (Quad9 disabled).
 * Never sends queries into QALQON's TUN and never falls back to Quad9.
 */
internal class SystemDnsResolver(
    private val vpn: VpnService,
    private val connectivityManager: ConnectivityManager?
) {
    private val lock = Any()
    private val activeUdpSockets = LinkedHashSet<DatagramSocket>()
    private val activeTcpSockets = LinkedHashSet<Socket>()
    private var closed = false
    private val failureThrottle = Quad9Doh.FailureLogThrottle()

    fun request(query: ByteArray): ByteArray? {
        if (query.size !in 12..4096) return null
        if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) return null
        val cm = connectivityManager ?: runCatching {
            vpn.getSystemService(ConnectivityManager::class.java)
        }.getOrNull() ?: return null
        val physical = UnderlyingNetwork.selectedNetwork(cm) ?: return null
        val hasIpv6 = UnderlyingNetwork.hasRoutableIpv6(cm, physical)
        val servers = selectServers(UnderlyingNetwork.dnsServers(cm, physical), hasIpv6)
        if (servers.isEmpty()) return null

        var lastError: Exception? = null
        for (server in servers) {
            if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) return null
            var udpSocket: DatagramSocket? = null
            try {
                udpSocket = UnderlyingNetwork.protectedDatagramSocket(vpn, physical)
                val registered = synchronized(lock) {
                    if (closed || Thread.currentThread().isInterrupted) false
                    else {
                        activeUdpSockets.add(udpSocket)
                        true
                    }
                }
                if (!registered) return null
                udpSocket.soTimeout = UDP_TIMEOUT_MS
                udpSocket.connect(InetSocketAddress(server, 53))
                udpSocket.send(DatagramPacket(query, query.size))
                val rx = ByteArray(4096)
                val pkt = DatagramPacket(rx, rx.size)
                udpSocket.receive(pkt)
                val len = pkt.length
                if (!isValidDnsResponse(query, rx, len)) continue
                val udpResponse = rx.copyOf(len)
                failureThrottle.reset()
                if (isTruncated(udpResponse)) {
                    val tcpResponse = requestTcp(server, query)
                    if (tcpResponse != null) return tcpResponse
                }
                return udpResponse
            } catch (e: Exception) {
                lastError = e
            } finally {
                if (udpSocket != null) {
                    synchronized(lock) { activeUdpSockets.remove(udpSocket) }
                    runCatching { udpSocket.close() }
                }
            }
        }

        if (lastError != null && !synchronized(lock) { closed }) {
            val suppressed = failureThrottle.recordFailure(System.nanoTime())
            if (suppressed != null) {
                val suffix = if (suppressed > 0) " ($suppressed earlier failures suppressed)" else ""
                DebugLog.error(
                    vpn,
                    "SystemDNS",
                    "Underlying DNS query failed (${Quad9Doh.summarizeFailure(lastError)})$suffix"
                )
            }
        }
        return null
    }

    private fun requestTcp(server: InetAddress, query: ByteArray): ByteArray? {
        if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) return null
        var tcpSocket: Socket? = null
        try {
            tcpSocket = UnderlyingNetwork.protectedSocket(vpn)
            val registered = synchronized(lock) {
                if (closed || Thread.currentThread().isInterrupted) false
                else {
                    activeTcpSockets.add(tcpSocket)
                    true
                }
            }
            if (!registered) return null
            tcpSocket.tcpNoDelay = true
            tcpSocket.connect(InetSocketAddress(server, 53), TCP_CONNECT_TIMEOUT_MS)
            tcpSocket.soTimeout = TCP_READ_TIMEOUT_MS
            val output = DataOutputStream(tcpSocket.outputStream)
            output.writeShort(query.size)
            output.write(query)
            output.flush()
            val input = DataInputStream(tcpSocket.inputStream)
            val length = input.readUnsignedShort()
            if (length !in 12..8192) return null
            val response = ByteArray(length)
            input.readFully(response)
            return if (isValidDnsResponse(query, response, response.size)) response else null
        } catch (_: Exception) {
            return null
        } finally {
            if (tcpSocket != null) {
                synchronized(lock) { activeTcpSockets.remove(tcpSocket) }
                runCatching { tcpSocket.close() }
            }
        }
    }

    private fun invalidate(terminal: Boolean) {
        val udpToClose: List<DatagramSocket>
        val tcpToClose: List<Socket>
        synchronized(lock) {
            if (closed) return
            closed = terminal
            udpToClose = activeUdpSockets.toList()
            tcpToClose = activeTcpSockets.toList()
            activeUdpSockets.clear()
            activeTcpSockets.clear()
        }
        udpToClose.forEach { runCatching { it.close() } }
        tcpToClose.forEach { runCatching { it.close() } }
        failureThrottle.reset()
    }

    fun reset() = invalidate(terminal = false)

    fun close() = invalidate(terminal = true)

    companion object {
        private const val UDP_TIMEOUT_MS = 2_000
        private const val TCP_CONNECT_TIMEOUT_MS = 1_700
        private const val TCP_READ_TIMEOUT_MS = 2_500
        private const val MAX_SERVERS = 4

        private val TUN_ADDRESS_BYTES: List<ByteArray> = listOf(
            "10.88.0.1", "10.88.0.2", "fd88::1", "fd88::2"
        ).map { InetAddress.getByName(it).address }

        private fun isTunAddress(addr: InetAddress): Boolean {
            val raw = addr.address
            return TUN_ADDRESS_BYTES.any { it.contentEquals(raw) }
        }

        internal fun selectServers(rawServers: List<InetAddress>, hasIpv6: Boolean): List<InetAddress> {
            val filtered = LinkedHashMap<String, InetAddress>()
            for (addr in rawServers) {
                if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isMulticastAddress) continue
                if (isTunAddress(addr)) continue
                val key = addr.hostAddress?.substringBefore('%') ?: continue
                filtered.putIfAbsent(key, addr)
            }
            if (filtered.isEmpty()) return emptyList()
            val ordered = filtered.values.toList()
            val candidates = if (!hasIpv6) {
                val ipv4 = ordered.filterIsInstance<Inet4Address>()
                if (ipv4.isNotEmpty()) ipv4 else ordered
            } else {
                ordered
            }
            return candidates.take(MAX_SERVERS)
        }

        internal fun isValidDnsResponse(
            query: ByteArray,
            response: ByteArray,
            length: Int = response.size
        ): Boolean {
            if (length !in 12..8192 || length > response.size) return false
            if (!PacketCodec.idMatch(query, response)) return false
            return (response[2].toInt() and 0x80) != 0
        }

        internal fun isTruncated(response: ByteArray): Boolean =
            response.size >= 3 && (response[2].toInt() and 0x02) != 0
    }
}
