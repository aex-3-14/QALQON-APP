package uz.qalqon.app.vpn

import android.net.VpnService
import uz.qalqon.app.core.DebugLog
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.withLock

/** One authenticated DoT stream per pooled worker slot. No bootstrap DNS or plaintext fallback. */
internal class Quad9Tls(
    private val openSocket: () -> Socket,
    private val authenticate: (Socket) -> Socket,
    private val requestDoh: (ByteArray) -> ByteArray?,
    private val log: (String, String, Exception?) -> Unit,
    private val nanoTime: () -> Long = System::nanoTime,
    private val sharedIdleTtlNs: AtomicLong = AtomicLong(DEFAULT_IDLE_TTL_NS),
    private val sharedLastTtlAdjustNs: AtomicLong = AtomicLong(0L)
) {
    constructor(
        vpn: VpnService,
        doh: Quad9Doh,
        sharedIdleTtlNs: AtomicLong = AtomicLong(DEFAULT_IDLE_TTL_NS),
        sharedLastTtlAdjustNs: AtomicLong = AtomicLong(0L)
    ) : this(
        { UnderlyingNetwork.protectedSocket(vpn) }, ::authenticateQuad9, doh::request,
        { area, message, error ->
            if (error == null) DebugLog.info(vpn, area, message)
            else DebugLog.error(vpn, area, message, error)
        },
        System::nanoTime,
        sharedIdleTtlNs,
        sharedLastTtlAdjustNs
    )

    private class Connection(val ip: String, val raw: Socket) {
        var tls: Socket? = null
        var sent = 0
        var lastUsed = 0L

        fun isAlive(): Boolean {
            val s = tls ?: return false
            return !raw.isClosed && !s.isClosed && !s.isInputShutdown && !s.isOutputShutdown
        }

        fun close() {
            runCatching { raw.close() } // Interrupt a connect, handshake, or read before closing TLS.
            runCatching { tls?.close() }
        }
    }

    private val lock = Any()
    private var connection: Connection? = null
    private var generation = 0L
    private var closed = false
    private var preferHttps = false

    internal data class RequestResult(
        val response: ByteArray?,
        val networkUnreachable: Boolean = false,
        val canceled: Boolean = false
    )

    /** Called by the owning worker (or pooled sequentially). Only reset/close may run concurrently. */
    fun request(query: ByteArray): ByteArray? = requestDetailed(query).response

    internal fun requestDetailed(query: ByteArray): RequestResult {
        val ticket: Long
        val tryHttps: Boolean
        val pooled: Connection?
        val pooledIdleNs: Long
        val expired: Connection?
        synchronized(lock) {
            if (closed || Thread.currentThread().isInterrupted) return RequestResult(null, canceled = true)
            ticket = generation
            tryHttps = preferHttps
            val now = nanoTime()
            val maxIdle = sharedIdleTtlNs.get()
            val current = connection
            pooled = current?.takeIf {
                it.isAlive() && it.sent < 1000 && now - it.lastUsed <= maxIdle
            }
            pooledIdleNs = if (pooled != null) (now - pooled.lastUsed).coerceAtLeast(0L) else 0L
            expired = if (current != null && pooled == null) {
                connection = null
                current
            } else null
        }
        expired?.close()
        if (tryHttps) {
            val response = requestDoh(query)
            if (!isCurrent(ticket)) return RequestResult(null, canceled = true)
            if (response != null) return RequestResult(response)
            log("Quad9 DNS", "HTTPS fallback unavailable; retrying TLS port 853", null)
            synchronized(lock) { if (generation == ticket) preferHttps = false }
        }

        val candidates = Quad9Endpoints.candidates()
        // Keep the working endpoint first even when it is the secondary IP of its family.
        val activeIp = pooled?.ip
        val ordered = if (activeIp != null && activeIp in candidates) listOf(activeIp) + candidates.filter { it != activeIp }
            else candidates
        var ipv4HardUnreachable = false
        var ipv6HardUnreachable = false
        for ((attempt, ip) in ordered.withIndex()) {
            if (!isCurrent(ticket)) return RequestResult(null, canceled = true)
            val isIpv6 = ip.contains(':')
            if (isIpv6 && Quad9Endpoints.ipv6TemporarilyUnavailable()) continue
            if (!isIpv6 && ipv4HardUnreachable) continue
            for (retry in 0..1) {
                val reused = retry == 0 && pooled?.ip == ip
                try {
                    val current = if (reused) pooled!! else connect(ip, ticket) ?: return RequestResult(null, canceled = true)
                    val socket = current.tls ?: error("DoT unavailable")
                    val output = DataOutputStream(socket.outputStream)
                    output.writeShort(query.size)
                    output.write(query)
                    output.flush()
                    val input = DataInputStream(socket.inputStream)
                    val length = input.readUnsignedShort()
                    if (length !in 12..8192) error("Invalid DNS response size")
                    val response = ByteArray(length)
                    input.readFully(response)
                    if (!PacketCodec.idMatch(query, response)) error("DNS response transaction mismatch")
                    val completedAt = nanoTime()
                    synchronized(lock) {
                        if (!isCurrentLocked(ticket)) return RequestResult(null, canceled = true)
                        current.sent++
                        current.lastUsed = completedAt
                        Quad9Endpoints.noteSuccess(ip)
                    }
                    maybeRecoverIdleTtl(completedAt, reused, pooledIdleNs)
                    return RequestResult(response)
                } catch (e: Exception) {
                    releaseSocket()
                    if (!isCurrent(ticket)) return RequestResult(null, canceled = true)
                    if (reused && (e is EOFException || e is SocketException || e is SSLException)) {
                        if (pooledIdleNs >= MIN_IDLE_TTL_NS) {
                            val target = maxOf(MIN_IDLE_TTL_NS, pooledIdleNs - ADAPTIVE_MARGIN_NS)
                            val adjustAt = nanoTime()
                            while (true) {
                                val currentTtl = sharedIdleTtlNs.get()
                                if (target >= currentTtl) break
                                if (sharedIdleTtlNs.compareAndSet(currentTtl, target)) {
                                    sharedLastTtlAdjustNs.set(adjustAt)
                                    break
                                }
                            }
                        }
                        log("Quad9 DoT", "Stale TLS socket; reconnecting", null)
                        continue
                    }
                    synchronized(lock) {
                        if (!isCurrentLocked(ticket)) return RequestResult(null, canceled = true)
                        Quad9Endpoints.noteFailure(ip, e)
                    }
                    if (Quad9Endpoints.isHardNetworkUnreachable(e)) {
                        if (isIpv6) ipv6HardUnreachable = true else ipv4HardUnreachable = true
                    }
                    if (Quad9Endpoints.isNetworkUnreachable(e)) {
                        val hasRemainingIpv4 = !ipv4HardUnreachable &&
                            ordered.drop(attempt + 1).any { !it.contains(':') }
                        val message = if (isIpv6 && hasRemainingIpv4) {
                            "IPv6 upstream unavailable; using IPv4 fallback"
                        } else {
                            "Upstream $ip unreachable"
                        }
                        log("Quad9 DoT", message, null)
                    } else log("Quad9 DoT", "Resolver $ip:853 failed (attempt ${attempt + 1})", e)
                    break
                }
            }
        }
        val allHardUnreachable = ipv4HardUnreachable && (ipv6HardUnreachable || Quad9Endpoints.ipv6TemporarilyUnavailable())
        if (allHardUnreachable) return RequestResult(null, networkUnreachable = true)
        if (tryHttps) return RequestResult(null)
        synchronized(lock) {
            if (!isCurrentLocked(ticket)) return RequestResult(null, canceled = true)
            preferHttps = true
        }
        log("Quad9 DNS", "TLS port 853 failed; trying HTTPS port 443", null)
        val response = requestDoh(query)
        return if (isCurrent(ticket)) RequestResult(response) else RequestResult(null, canceled = true)
    }

    private fun connect(ip: String, ticket: Long): Connection? {
        releaseSocket()
        if (!isCurrent(ticket)) return null
        val pending = Connection(ip, openSocket())
        synchronized(lock) {
            if (!isCurrentLocked(ticket)) {
                pending.close()
                return null
            }
            connection = pending // Publish the raw socket before blocking I/O so shutdown can cancel it.
        }
        pending.raw.tcpNoDelay = true
        pending.raw.connect(InetSocketAddress(InetAddress.getByName(ip), 853), 1700)
        pending.raw.soTimeout = 3500
        val tls = authenticate(pending.raw)
        synchronized(lock) {
            if (!isCurrentLocked(ticket)) {
                runCatching { tls.close() }
                return null
            }
            pending.tls = tls
        }
        log("Quad9 DoT", "Authenticated TLS connected on port 853", null)
        return pending
    }

    private fun maybeRecoverIdleTtl(now: Long, reused: Boolean, survivedIdleNs: Long) {
        val currentTtl = sharedIdleTtlNs.get()
        if (currentTtl >= DEFAULT_IDLE_TTL_NS) return
        val lastAdjust = sharedLastTtlAdjustNs.get()
        val eligible = if (reused) {
            survivedIdleNs >= currentTtl / 2L &&
                (lastAdjust == 0L || now - lastAdjust >= RECOVERY_INTERVAL_NS)
        } else {
            lastAdjust != 0L && now - lastAdjust >= SPARSE_RECOVERY_INTERVAL_NS
        }
        if (!eligible) return
        if (!sharedLastTtlAdjustNs.compareAndSet(lastAdjust, now)) return
        val nextTtl = minOf(DEFAULT_IDLE_TTL_NS, currentTtl + RECOVERY_STEP_NS)
        sharedIdleTtlNs.compareAndSet(currentTtl, nextTtl)
    }

    private fun isCurrentLocked(ticket: Long): Boolean =
        !closed && generation == ticket && !Thread.currentThread().isInterrupted

    private fun isCurrent(ticket: Long): Boolean = synchronized(lock) { isCurrentLocked(ticket) }

    private fun releaseSocket() {
        val previous = synchronized(lock) { connection.also { connection = null } }
        previous?.close()
    }

    private fun invalidate(terminal: Boolean) {
        val previous = synchronized(lock) {
            if (closed) return
            closed = terminal
            generation++
            preferHttps = false
            connection.also { connection = null }
        }
        previous?.close()
    }

    fun reset() = invalidate(terminal = false)
    fun close() = invalidate(terminal = true)

    fun isIdleExpired(): Boolean = synchronized(lock) {
        val c = connection ?: return false
        !c.isAlive() || c.sent >= 1000 || nanoTime() - c.lastUsed > sharedIdleTtlNs.get()
    }

    fun hasLiveConnection(): Boolean = synchronized(lock) {
        val c = connection
        c != null && c.isAlive() && c.sent in 1 until 1000 && nanoTime() - c.lastUsed <= sharedIdleTtlNs.get()
    }

    fun idleForAtLeast(ms: Long): Boolean = synchronized(lock) {
        val c = connection ?: return false
        nanoTime() - c.lastUsed >= TimeUnit.MILLISECONDS.toNanos(ms)
    }

    fun isPreferringHttps(): Boolean = synchronized(lock) { preferHttps }

    fun isClosed(): Boolean = synchronized(lock) { closed }

    companion object {
        internal const val DEFAULT_IDLE_TTL_NS = 20_000_000_000L
        internal const val MIN_IDLE_TTL_NS = 5_000_000_000L
        internal const val ADAPTIVE_MARGIN_NS = 2_000_000_000L
        internal const val RECOVERY_STEP_NS = 2_000_000_000L
        internal const val RECOVERY_INTERVAL_NS = 60_000_000_000L
        internal const val SPARSE_RECOVERY_INTERVAL_NS = 180_000_000_000L

        private fun authenticateQuad9(underlying: Socket): SSLSocket {
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(underlying, "dns.quad9.net", 853, true) as SSLSocket
            try {
                tls.enabledProtocols = tls.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
                val params = tls.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.serverNames = listOf(SNIHostName("dns.quad9.net"))
                tls.sslParameters = params
                tls.soTimeout = 3500
                tls.startHandshake()
                return tls
            } catch (e: Exception) {
                runCatching { tls.close() }
                throw e
            }
        }
    }
}

/**
 * Coalesced, bounded pool of [Quad9Tls] streams.
 * After a pause, let one request establish or validate the stream before expanding
 * the pool. Sustained demand can still use up to [maxTotal] streams.
 */
internal class Quad9TlsPool(
    private val maxTotal: Int = 2,
    private val maxIdle: Int = 2,
    private val connectCoalesceWaitMs: Long = 1_200L,
    private val maxAcquireWaitMs: Long = 4_000L,
    private val warmIdleThresholdMs: Long = 350L,
    private val createClient: () -> Quad9Tls?
) {
    private val lock = ReentrantLock()
    private val available = lock.newCondition()
    private val idle = ArrayDeque<Quad9Tls>()
    private val all = LinkedHashSet<Quad9Tls>()
    private var inFlight = 0
    private var warmingUp = false
    private var closed = false
    private var completedLiveReleases = 0L

    fun adopt(client: Quad9Tls): Boolean {
        val adopted = lock.withLock {
            if (closed || client.isClosed() ||
                (!client.hasLiveConnection() && !client.isPreferringHttps()) ||
                idle.size >= maxIdle || (idle.size + inFlight) >= maxTotal
            ) {
                false
            } else {
                all.add(client)
                idle.addFirst(client)
                available.signal()
                true
            }
        }
        return adopted
    }

    fun acquire(): Quad9Tls? {
        val startMs = System.nanoTime() / 1_000_000L
        var coalesceDeadline = startMs + connectCoalesceWaitMs
        val hardDeadline = startMs + maxAcquireWaitMs
        val toClose = ArrayList<Quad9Tls>()
        var chosen: Quad9Tls? = null
        var shouldCreate = false
        var seenLiveReleases = -1L

        try {
            lock.withLock {
                seenLiveReleases = completedLiveReleases
                while (true) {
                    while (idle.isNotEmpty() && idle.last().isIdleExpired()) {
                        val stale = idle.removeLast()
                        all.remove(stale)
                        toClose.add(stale)
                    }
                    if (closed || Thread.currentThread().isInterrupted) {
                        break
                    }
                    if (!warmingUp && idle.isNotEmpty()) {
                        val client = idle.removeFirst()
                        warmingUp = inFlight == 0 && client.idleForAtLeast(warmIdleThresholdMs)
                        chosen = client
                        inFlight++
                        break
                    }
                    if (inFlight == 0) {
                        warmingUp = true
                        inFlight++
                        shouldCreate = true
                        break
                    }
                    val nowMs = System.nanoTime() / 1_000_000L
                    val remHard = hardDeadline - nowMs
                    if (remHard <= 0L) break
                    if (completedLiveReleases != seenLiveReleases) {
                        seenLiveReleases = completedLiveReleases
                        coalesceDeadline = nowMs + connectCoalesceWaitMs
                    }
                    if (warmingUp) {
                        // A handshake plus the first DNS round trip can exceed the normal
                        // coalesce window. Wait for release, including a stale-socket retry.
                        available.await(remHard, TimeUnit.MILLISECONDS)
                        coalesceDeadline = System.nanoTime() / 1_000_000L + connectCoalesceWaitMs
                        seenLiveReleases = completedLiveReleases
                    } else if (inFlight < maxTotal) {
                        val remCoalesce = coalesceDeadline - nowMs
                        if (remCoalesce <= 0L) {
                            if (all.none { it.hasLiveConnection() || it.isPreferringHttps() }) {
                                available.await(remHard, TimeUnit.MILLISECONDS)
                                continue
                            }
                            inFlight++
                            shouldCreate = true
                            break
                        }
                        available.await(minOf(remCoalesce, remHard), TimeUnit.MILLISECONDS)
                    } else {
                        available.await(remHard, TimeUnit.MILLISECONDS)
                    }
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            chosen = null
            shouldCreate = false
        } finally {
            toClose.forEach { runCatching { it.close() } }
        }

        if (chosen != null) return chosen
        if (!shouldCreate) return null

        val created = try {
            createClient()
        } catch (t: Throwable) {
            lock.withLock { releaseSlotLocked() }
            throw t
        }

        var discard = false
        lock.withLock {
            if (created == null || closed) {
                releaseSlotLocked()
                discard = true
            } else {
                all.add(created)
            }
        }
        if (discard) {
            if (created != null) runCatching { created.close() }
            return null
        }
        return created
    }

    private fun releaseSlotLocked() {
        inFlight = (inFlight - 1).coerceAtLeast(0)
        if (inFlight == 0) warmingUp = false
        available.signalAll()
    }

    fun release(client: Quad9Tls) {
        val toClose = ArrayList<Quad9Tls>()
        lock.withLock {
            while (idle.isNotEmpty() && idle.last().isIdleExpired()) {
                val stale = idle.removeLast()
                all.remove(stale)
                toClose.add(stale)
            }
            if (!closed && !client.isClosed() &&
                (client.hasLiveConnection() || client.isPreferringHttps()) &&
                idle.size < maxIdle
            ) {
                idle.addFirst(client)
                completedLiveReleases++
            } else {
                all.remove(client)
                toClose.add(client)
            }
            releaseSlotLocked()
        }
        toClose.forEach { runCatching { it.close() } }
    }

    fun evictIdle() {
        val toClose = ArrayList<Quad9Tls>()
        lock.withLock {
            while (idle.isNotEmpty()) {
                val client = idle.removeFirst()
                all.remove(client)
                toClose.add(client)
            }
            available.signalAll()
        }
        toClose.forEach { runCatching { it.close() } }
    }

    fun resetAll() {
        val toClose = ArrayList<Quad9Tls>()
        val toReset: List<Quad9Tls>
        lock.withLock {
            while (idle.isNotEmpty()) {
                val client = idle.removeFirst()
                all.remove(client)
                toClose.add(client)
            }
            toReset = all.toList()
            available.signalAll()
        }
        toClose.forEach { runCatching { it.close() } }
        toReset.forEach { runCatching { it.reset() } }
    }

    fun closeAll() {
        val toClose: List<Quad9Tls>
        lock.withLock {
            closed = true
            toClose = all.toList()
            all.clear()
            idle.clear()
            inFlight = 0
            warmingUp = false
            available.signalAll()
        }
        toClose.forEach { runCatching { it.close() } }
    }

    internal fun idleCount(): Int = lock.withLock { idle.size }
    internal fun totalCount(): Int = lock.withLock { all.size }
}

/** Coordinates upstream failure backoff and single-probe recovery across DNS workers. */
internal class UpstreamBackoffGate {
    internal data class Permit(val epoch: Long, val isProbe: Boolean)

    private val lock = Any()
    private var epoch = 0L
    private var consecutiveFailures = 0
    private var backoffUntilMs = 0L
    private var probeInFlight = false

    fun currentEpoch(): Long = synchronized(lock) { epoch }

    fun reset() {
        synchronized(lock) {
            consecutiveFailures = 0
            backoffUntilMs = 0L
            probeInFlight = false
        }
    }

    fun onNetworkChanged(): Long = synchronized(lock) {
        epoch++
        consecutiveFailures = 0
        backoffUntilMs = 0L
        probeInFlight = false
        epoch
    }

    fun enterBackoff(nowMs: Long, durationMs: Long) {
        synchronized(lock) {
            backoffUntilMs = maxOf(backoffUntilMs, nowMs + durationMs.coerceAtLeast(0L))
            probeInFlight = false
        }
    }

    fun tryBegin(nowMs: Long): Permit? = synchronized(lock) {
        if (nowMs < backoffUntilMs) return@synchronized null
        if (backoffUntilMs > 0L) {
            if (probeInFlight) return@synchronized null
            probeInFlight = true
            return@synchronized Permit(epoch, isProbe = true)
        }
        Permit(epoch, isProbe = false)
    }

    fun isStillPermitted(permit: Permit, nowMs: Long): Boolean = synchronized(lock) {
        if (permit.epoch == epoch && permit.isProbe) true else nowMs >= backoffUntilMs
    }

    fun recordSuccess(permit: Permit) {
        synchronized(lock) {
            if (permit.epoch != epoch) return
            consecutiveFailures = 0
            backoffUntilMs = 0L
            probeInFlight = false
        }
    }

    fun recordFailure(permit: Permit, nowMs: Long, immediateBackoff: Boolean): Int = synchronized(lock) {
        if (permit.epoch != epoch) return@synchronized 0
        if (permit.isProbe) probeInFlight = false
        val count = ++consecutiveFailures
        if (immediateBackoff || count >= 3) {
            val delay = minOf(30_000L, 4_000L * count.coerceAtMost(8))
            backoffUntilMs = nowMs + delay
        }
        count
    }

    fun abort(permit: Permit) {
        synchronized(lock) {
            if (permit.epoch == epoch && permit.isProbe) {
                probeInFlight = false
            }
        }
    }
}
