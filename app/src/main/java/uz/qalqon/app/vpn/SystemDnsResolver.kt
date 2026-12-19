package uz.qalqon.app.vpn

import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.SystemClock
import uz.qalqon.app.core.DebugLog
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Resolves allowed DNS queries over the underlying physical network's own DNS servers
 * when a messenger is protected by Offline AI only (Quad9 disabled).
 * Never sends queries into QALQON's TUN and never falls back to Quad9 directly;
 * [Quad9VpnService] coordinates any temporary DoT fallback during SystemDNS outages.
 */
internal class SystemDnsResolver(
    private val vpn: VpnService,
    private val connectivityManager: ConnectivityManager?
) {
    internal data class RequestResult(
        val response: ByteArray?,
        val networkUnreachable: Boolean = false,
        val canceled: Boolean = false,
        val timedOutOrFailed: Boolean = false
    )

    private data class CachedRoute(
        val physical: Network,
        val servers: List<InetAddress>,
        val expiresAtMs: Long
    )

    private val lock = Any()
    private val activeUdpSockets = LinkedHashSet<DatagramSocket>()
    private val activeTcpSockets = LinkedHashSet<Socket>()
    private var closed = false
    @Volatile private var cachedRoute: CachedRoute? = null
    private val failureThrottle = Quad9Doh.FailureLogThrottle()

    fun invalidateRouteCache() {
        cachedRoute = null
    }

    private fun resolveRoute(cm: ConnectivityManager): CachedRoute? {
        val now = SystemClock.elapsedRealtime()
        val cached = cachedRoute
        if (cached != null && now < cached.expiresAtMs) return cached
        val physical = UnderlyingNetwork.selectedNetwork(cm) ?: return null
        val lp = runCatching { cm.getLinkProperties(physical) }.getOrNull()
        val hasIpv6 = UnderlyingNetwork.hasRoutableIpv6(lp)
        val servers = selectServers(lp?.dnsServers.orEmpty(), hasIpv6)
        val fresh = CachedRoute(physical, servers, now + ROUTE_CACHE_TTL_MS)
        if (servers.isNotEmpty()) cachedRoute = fresh
        return fresh
    }

    private fun logThrottledFailure(detail: String) {
        if (synchronized(lock) { closed }) return
        val suppressed = failureThrottle.recordFailure(System.nanoTime())
        if (suppressed != null) {
            val suffix = if (suppressed > 0) " ($suppressed earlier failures suppressed)" else ""
            DebugLog.error(vpn, "SystemDNS", "Underlying DNS query failed ($detail)$suffix")
        }
    }

    fun request(query: ByteArray): ByteArray? = requestDetailed(query).response

    internal fun requestDetailed(query: ByteArray): RequestResult {
        if (query.size !in 12..4096) return RequestResult(null)
        if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) {
            return RequestResult(null, canceled = true)
        }
        val cm = connectivityManager ?: runCatching {
            vpn.getSystemService(ConnectivityManager::class.java)
        }.getOrNull() ?: return RequestResult(null, networkUnreachable = true)
        val route = resolveRoute(cm) ?: run {
            logThrottledFailure("no active underlying network")
            return RequestResult(null, networkUnreachable = true)
        }
        val physical = route.physical
        val servers = route.servers
        if (servers.isEmpty()) {
            logThrottledFailure("no underlying DNS servers available")
            return RequestResult(null, timedOutOrFailed = true)
        }

        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(MAX_REQUEST_BUDGET_MS)
        var lastError: Exception? = null
        var ipv4HardUnreachable = false
        var ipv6HardUnreachable = false
        var hadIpv4 = false
        var hadIpv6 = false
        for (server in servers) {
            if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) {
                return RequestResult(null, canceled = true)
            }
            val isIpv6 = server is Inet6Address
            if (isIpv6) {
                hadIpv6 = true
                if (ipv6HardUnreachable) continue
            } else {
                hadIpv4 = true
                if (ipv4HardUnreachable) continue
            }
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
            if (remainingMs < MIN_REMAINING_BUDGET_MS) break
            val udpTimeoutMs = minOf(UDP_TIMEOUT_MS.toLong(), remainingMs).toInt()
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
                if (!registered) return RequestResult(null, canceled = true)
                udpSocket.soTimeout = udpTimeoutMs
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
                    if (tcpResponse != null) return RequestResult(tcpResponse)
                }
                return RequestResult(udpResponse)
            } catch (e: Exception) {
                if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) {
                    return RequestResult(null, canceled = true)
                }
                if (Quad9Endpoints.isHardNetworkUnreachable(e)) {
                    if (isIpv6) ipv6HardUnreachable = true else ipv4HardUnreachable = true
                }
                lastError = e
            } finally {
                if (udpSocket != null) {
                    synchronized(lock) { activeUdpSockets.remove(udpSocket) }
                    runCatching { udpSocket.close() }
                }
            }
        }

        if (synchronized(lock) { closed } || Thread.currentThread().isInterrupted) {
            return RequestResult(null, canceled = true)
        }
        val allHardUnreachable = (hadIpv4 || hadIpv6) &&
            (!hadIpv4 || ipv4HardUnreachable) &&
            (!hadIpv6 || ipv6HardUnreachable)
        logThrottledFailure(lastError?.let(Quad9Doh::summarizeFailure) ?: "no valid DNS response received")
        return RequestResult(
            response = null,
            networkUnreachable = allHardUnreachable,
            timedOutOrFailed = !allHardUnreachable
        )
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
        cachedRoute = null
        failureThrottle.reset()
    }

    fun reset() = invalidate(terminal = false)

    fun close() = invalidate(terminal = true)

    companion object {
        private const val ROUTE_CACHE_TTL_MS = 5_000L
        private const val UDP_TIMEOUT_MS = 1_200
        private const val MAX_REQUEST_BUDGET_MS = 2_000L
        private const val MIN_REMAINING_BUDGET_MS = 300L
        private const val TCP_CONNECT_TIMEOUT_MS = 1_500
        private const val TCP_READ_TIMEOUT_MS = 2_000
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

/**
 * Coordinates temporary fallback from hanging/unreachable SystemDNS to Quad9 DoT
 * with epoch isolation and single-probe recovery back to SystemDNS.
 */
internal class SystemDnsFallbackGate(
    private val failureThreshold: Int = DEFAULT_FAILURE_THRESHOLD,
    private val backoffStepsMs: LongArray = DEFAULT_BACKOFF_STEPS_MS
) {
    enum class Mode { SYSTEM_DNS, PROBE_SYSTEM_DNS, FALLBACK_DOT }

    internal data class Permit(val epoch: Long, val isProbe: Boolean)
    internal data class AcquireResult(val mode: Mode, val permit: Permit?)
    internal data class FailureOutcome(
        val enteredFallback: Boolean,
        val durationMs: Long,
        val consecutiveFailures: Int
    )

    private val lock = Any()
    private var epoch = 0L
    private var consecutiveFailures = 0
    private var fallbackUntilMs = 0L
    private var fallbackStep = 0
    private var probeInFlight = false

    fun currentEpoch(): Long = synchronized(lock) { epoch }

    fun reset() {
        synchronized(lock) {
            consecutiveFailures = 0
            fallbackUntilMs = 0L
            fallbackStep = 0
            probeInFlight = false
        }
    }

    fun onNetworkChanged(): Long = synchronized(lock) {
        epoch++
        consecutiveFailures = 0
        fallbackUntilMs = 0L
        fallbackStep = 0
        probeInFlight = false
        epoch
    }

    fun tryBegin(nowMs: Long): AcquireResult = synchronized(lock) {
        if (fallbackUntilMs == 0L) {
            return@synchronized AcquireResult(Mode.SYSTEM_DNS, Permit(epoch, isProbe = false))
        }
        if (nowMs < fallbackUntilMs) {
            return@synchronized AcquireResult(Mode.FALLBACK_DOT, null)
        }
        if (probeInFlight) {
            return@synchronized AcquireResult(Mode.FALLBACK_DOT, null)
        }
        probeInFlight = true
        AcquireResult(Mode.PROBE_SYSTEM_DNS, Permit(epoch, isProbe = true))
    }

    /** Returns true when a recovery probe (or prior failure streak) restored SystemDNS from fallback. */
    fun recordSuccess(permit: Permit): Boolean = synchronized(lock) {
        if (permit.epoch != epoch) return@synchronized false
        val recovered = fallbackUntilMs > 0L || permit.isProbe
        consecutiveFailures = 0
        fallbackUntilMs = 0L
        fallbackStep = 0
        probeInFlight = false
        recovered
    }

    fun recordFailure(permit: Permit, nowMs: Long): FailureOutcome = synchronized(lock) {
        if (permit.epoch != epoch) {
            return@synchronized FailureOutcome(enteredFallback = false, durationMs = 0L, consecutiveFailures = 0)
        }
        if (permit.isProbe) {
            probeInFlight = false
            val step = fallbackStep.coerceIn(0, backoffStepsMs.lastIndex)
            val duration = backoffStepsMs[step]
            fallbackStep = (fallbackStep + 1).coerceAtMost(backoffStepsMs.lastIndex)
            fallbackUntilMs = nowMs + duration
            return@synchronized FailureOutcome(
                enteredFallback = true,
                durationMs = duration,
                consecutiveFailures = ++consecutiveFailures
            )
        }
        val count = ++consecutiveFailures
        if (count >= failureThreshold && fallbackUntilMs == 0L) {
            val duration = backoffStepsMs[0]
            fallbackStep = 1.coerceAtMost(backoffStepsMs.lastIndex)
            fallbackUntilMs = nowMs + duration
            return@synchronized FailureOutcome(
                enteredFallback = true,
                durationMs = duration,
                consecutiveFailures = count
            )
        }
        FailureOutcome(enteredFallback = false, durationMs = 0L, consecutiveFailures = count)
    }

    fun abort(permit: Permit) {
        synchronized(lock) {
            if (permit.epoch == epoch && permit.isProbe) {
                probeInFlight = false
            }
        }
    }

    companion object {
        const val DEFAULT_FAILURE_THRESHOLD = 3
        val DEFAULT_BACKOFF_STEPS_MS = longArrayOf(30_000L, 60_000L, 120_000L)
    }
}
