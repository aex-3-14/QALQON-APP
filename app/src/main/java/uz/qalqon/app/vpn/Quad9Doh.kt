package uz.qalqon.app.vpn

import android.net.VpnService
import okhttp3.Call
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import uz.qalqon.app.core.DebugLog
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.SSLPeerUnverifiedException

/** Authenticated HTTP/2 DoH to Quad9. Its hostname is validated by OkHttp/TLS.
 * The custom DNS returns only official, fixed Quad9 addresses to avoid the
 * bootstrap-DNS loop, and ALL created TCP sockets are protected from the TUN.
 * No plaintext DNS fallback and no APK data is ever transmitted here.
 */
internal class Quad9Doh(private val vpn: VpnService) {
    internal class FailureLogThrottle(private val cooldownNs: Long = FAILURE_LOG_COOLDOWN_NS) {
        private val lock = Any()
        private var hasLogged = false
        private var lastLoggedNs = 0L
        private var suppressed = 0

        fun recordFailure(nowNs: Long): Int? = synchronized(lock) {
            if (hasLogged && nowNs - lastLoggedNs < cooldownNs) {
                suppressed++
                return null
            }
            val priorSuppressed = suppressed
            suppressed = 0
            lastLoggedNs = nowNs
            hasLogged = true
            priorSuppressed
        }

        fun reset() = synchronized(lock) {
            hasLogged = false
            suppressed = 0
        }
    }

    @Volatile private var announced = false
    private val lock = Any()
    private val activeCalls = mutableSetOf<Call>()
    private var closed = false
    private val failureLogThrottle = FailureLogThrottle()

    private val physicalSockets = object : SocketFactory() {
        override fun createSocket(): Socket = UnderlyingNetwork.protectedSocket(vpn).apply { tcpNoDelay = true }
        override fun createSocket(host: String, port: Int): Socket =
            createSocket().apply {
                try {
                    connect(InetSocketAddress(host, port), 1700)
                    Quad9Endpoints.noteSuccess(host)
                } catch (error: Exception) {
                    Quad9Endpoints.noteFailure(host, error)
                    close()
                    throw error
                }
            }
        override fun createSocket(host: InetAddress, port: Int): Socket =
            createSocket().apply {
                val hostAddr = host.hostAddress.orEmpty()
                try {
                    connect(InetSocketAddress(host, port), 1700)
                    Quad9Endpoints.noteSuccess(hostAddr)
                } catch (error: Exception) {
                    Quad9Endpoints.noteFailure(hostAddr, error)
                    close()
                    throw error
                }
            }
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            createSocket(host, port)
        override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket =
            createSocket(host, port)
    }

    private val client = lazy {
        OkHttpClient.Builder()
            .socketFactory(physicalSockets)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    require(hostname == "dns.quad9.net") { "Unapproved upstream host" }
                    return Quad9Endpoints.candidates().map { InetAddress.getByName(it) }
                }
            })
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false)
            .followSslRedirects(false)
            .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
            .connectTimeout(1800, TimeUnit.MILLISECONDS)
            .readTimeout(4000, TimeUnit.MILLISECONDS)
            .writeTimeout(4000, TimeUnit.MILLISECONDS)
            .callTimeout(7000, TimeUnit.MILLISECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    fun request(query: ByteArray): ByteArray? {
        if (query.size !in 12..4096) return null
        val request = Request.Builder()
            .url("https://dns.quad9.net/dns-query")
            .header("Accept", "application/dns-message")
            .post(query.toRequestBody("application/dns-message".toMediaType()))
            .build()
        val call = synchronized(lock) {
            if (closed || Thread.currentThread().isInterrupted) return null
            client.value.newCall(request).also { activeCalls.add(it) }
        }
        return try {
            call.execute().use { response ->
                require(response.protocol == Protocol.HTTP_2) { "Quad9 requires HTTP/2" }
                require(response.isSuccessful) { "DoH HTTP status ${response.code}" }
                require(response.header("Content-Type", "").orEmpty()
                    .substringBefore(';').trim().equals("application/dns-message", true)) {
                    "Unexpected DoH content type"
                }
                val body = response.body ?: error("Missing DNS response")
                require(body.contentLength() in -1L..8192L) { "Oversized DNS response" }
                val output = ByteArrayOutputStream()
                body.byteStream().use { input ->
                    val buffer = ByteArray(2048)
                    while (true) {
                        val n = input.read(buffer)
                        if (n == -1) break
                        if (n == 0) continue
                        require(output.size() + n <= 8192) { "Oversized DNS response" }
                        output.write(buffer, 0, n)
                    }
                }
                val answer = output.toByteArray()
                require(answer.size in 12..8192 && PacketCodec.idMatch(query, answer)) {
                    "Mismatched DNS response"
                }
                if (!announced) {
                    DebugLog.info(vpn, "Quad9 DoH", "Authenticated HTTP/2 resolver connected")
                    announced = true
                }
                failureLogThrottle.reset()
                answer
            }
        } catch (e: Exception) {
            if (!call.isCanceled()) {
                client.value.connectionPool.evictAll()
                val suppressed = failureLogThrottle.recordFailure(System.nanoTime())
                if (suppressed != null) {
                    val suffix = if (suppressed > 0) " ($suppressed earlier failures suppressed)" else ""
                    if (isExpectedTransportFailure(e)) {
                        DebugLog.error(
                            vpn,
                            "Quad9 DoH",
                            "Encrypted HTTP/2 resolver unavailable (${summarizeFailure(e)})$suffix"
                        )
                    } else {
                        DebugLog.error(vpn, "Quad9 DoH", "Encrypted HTTP/2 resolver unavailable$suffix", e)
                    }
                }
            }
            null
        } finally {
            synchronized(lock) { activeCalls.remove(call) }
            if (call.isCanceled()) client.value.connectionPool.evictAll()
        }
    }

    private fun invalidate(terminal: Boolean) {
        val pending = synchronized(lock) {
            if (closed) return
            closed = terminal
            activeCalls.toList()
        }
        pending.forEach { it.cancel() }
        failureLogThrottle.reset()
        if (client.isInitialized()) client.value.connectionPool.evictAll()
    }

    fun reset() = invalidate(terminal = false)
    fun close() = invalidate(terminal = true)

    companion object {
        internal const val FAILURE_LOG_COOLDOWN_NS = 15_000_000_000L

        internal fun isExpectedTransportFailure(error: Throwable): Boolean =
            error !is SSLPeerUnverifiedException &&
                (Quad9Endpoints.isNetworkUnreachable(error) || error is IOException)

        internal fun summarizeFailure(error: Throwable): String {
            val root = generateSequence<Throwable>(error) { it.cause }.last()
            val detail = root.message?.trim()?.take(120)?.takeIf { it.isNotEmpty() }
            return if (detail != null) "${root.javaClass.simpleName}: $detail" else root.javaClass.simpleName
        }
    }
}
