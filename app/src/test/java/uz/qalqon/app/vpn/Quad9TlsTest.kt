package uz.qalqon.app.vpn

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class Quad9TlsTest {
    private val query = ByteArray(12).apply { this[0] = 12; this[1] = 34 }
    private val answer = query.copyOf().apply { this[2] = 0x81.toByte() }
    private val framed = byteArrayOf(0, answer.size.toByte()) + answer

    @Before
    fun useIpv4() {
        Quad9Endpoints.resetForTest()
        Quad9Endpoints.setNetworkIpv6Available(false)
    }

    @After
    fun resetEndpoints() = Quad9Endpoints.resetForTest()

    @Test
    fun reusesHealthySecondaryEndpoint() {
        val attempts = mutableListOf<String>()
        val client = Quad9Tls(
            openSocket = {
                object : TestSocket(framed + framed) {
                    override fun connect(endpoint: SocketAddress, timeout: Int) {
                        val ip = requireNotNull((endpoint as InetSocketAddress).address.hostAddress)
                        attempts.add(ip)
                        if (ip == "9.9.9.9") throw SocketException("primary unavailable")
                    }
                }
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, _, _ -> }
        )
        try {
            assertArrayEquals(answer, client.request(query))
            assertArrayEquals(answer, client.request(query))
            assertEquals(listOf("9.9.9.9", "149.112.112.112"), attempts)
        } finally {
            client.close()
        }
    }

    @Test
    fun retriesReusedStreamOnceAfterRemoteEof() {
        val opened = AtomicInteger()
        val client = Quad9Tls(
            openSocket = {
                opened.incrementAndGet()
                TestSocket(framed)
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, _, _ -> }
        )
        try {
            assertArrayEquals(answer, client.request(query))
            assertArrayEquals(answer, client.request(query))
            assertEquals(2, opened.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun closeCancelsUnpublishedHandshakeAndPreventsFallbackOrReuse() {
        val handshaking = CountDownLatch(1)
        val closeSignal = CountDownLatch(1)
        val socket = object : TestSocket(framed) {
            override fun close() {
                super.close()
                closeSignal.countDown()
            }
        }
        val client = Quad9Tls(
            openSocket = { socket },
            authenticate = {
                handshaking.countDown()
                check(closeSignal.await(5, TimeUnit.SECONDS))
                throw SocketException("closed")
            },
            requestDoh = { error("Canceled requests must not fall back") },
            log = { _, _, _ -> }
        )
        val request = FutureTask { client.request(query) }
        val worker = Thread(request).apply { isDaemon = true; start() }
        try {
            assertTrue(handshaking.await(5, TimeUnit.SECONDS))
            client.close()
            client.close()
            assertTrue(socket.isClosed)
            assertNull(request.get(5, TimeUnit.SECONDS))
            assertNull(client.request(query))
        } finally {
            client.close()
            worker.join(5_000)
        }
    }

    @Test
    fun networkResetCancelsOldSocketAndAllowsNextRequest() {
        val sockets = mutableListOf<TestSocket>()
        val client = Quad9Tls(
            openSocket = { TestSocket(framed + framed).also { sockets.add(it) } },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, _, _ -> }
        )
        try {
            assertArrayEquals(answer, client.request(query))
            client.reset()
            assertTrue(sockets[0].isClosed)
            assertArrayEquals(answer, client.request(query))
            assertEquals(2, sockets.size)
        } finally {
            client.close()
        }
    }

    @Test
    fun proactivelyReplacesIdleExpiredSocketWithoutStaleEof() {
        val now = AtomicLong(1_000_000_000L)
        val opened = AtomicInteger()
        val logs = mutableListOf<String>()
        val client = Quad9Tls(
            openSocket = {
                opened.incrementAndGet()
                TestSocket(framed + framed)
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, msg, _ -> logs.add(msg) },
            nanoTime = { now.get() }
        )
        try {
            assertArrayEquals(answer, client.request(query))
            now.addAndGet(Quad9Tls.DEFAULT_IDLE_TTL_NS + 1L)
            assertTrue(client.isIdleExpired())
            assertArrayEquals(answer, client.request(query))
            assertEquals(2, opened.get())
            assertTrue(logs.none { it.contains("Stale TLS socket") })
        } finally {
            client.close()
        }
    }

    @Test
    fun adaptsIdleTtlDownwardAfterServerEof() {
        val now = AtomicLong(1_000_000_000L)
        val sharedTtl = AtomicLong(Quad9Tls.DEFAULT_IDLE_TTL_NS)
        val opened = AtomicInteger()
        val logs = mutableListOf<String>()
        val client = Quad9Tls(
            openSocket = {
                val id = opened.incrementAndGet()
                if (id == 1) {
                    // First socket serves 1 response, then returns EOF on the second read.
                    TestSocket(framed)
                } else {
                    TestSocket(framed + framed)
                }
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, msg, _ -> logs.add(msg) },
            nanoTime = { now.get() },
            sharedIdleTtlNs = sharedTtl
        )
        try {
            assertArrayEquals(answer, client.request(query))
            now.addAndGet(12_000_000_000L)
            assertArrayEquals(answer, client.request(query))
            assertEquals(10_000_000_000L, sharedTtl.get())
            assertEquals(2, opened.get())
            assertEquals(1, logs.count { it == "Stale TLS socket; reconnecting" })

            // Next request after 11s idle (> adapted 10s TTL) proactively opens a fresh socket.
            now.addAndGet(11_000_000_000L)
            assertTrue(client.isIdleExpired())
            assertArrayEquals(answer, client.request(query))
            assertEquals(3, opened.get())
            assertEquals(1, logs.count { it == "Stale TLS socket; reconnecting" })
        } finally {
            client.close()
        }
    }

    @Test
    fun retriesStaleReusedSocketOnSocketExceptionWithoutFailover() {
        val attempts = mutableListOf<String>()
        val opened = AtomicInteger()
        val client = Quad9Tls(
            openSocket = {
                val id = opened.incrementAndGet()
                object : TestSocket(if (id == 1) framed else framed + framed) {
                    private var reads = 0
                    override fun connect(endpoint: SocketAddress, timeout: Int) {
                        attempts.add(requireNotNull((endpoint as InetSocketAddress).address.hostAddress))
                    }

                    override fun getInputStream(): ByteArrayInputStream {
                        val base = super.getInputStream()
                        return if (id == 1) {
                            object : ByteArrayInputStream(framed) {
                                override fun read(b: ByteArray, off: Int, len: Int): Int {
                                    reads++
                                    if (reads > 2) throw SocketException("Connection reset")
                                    return super.read(b, off, len)
                                }

                                override fun read(): Int {
                                    reads++
                                    if (reads > 2) throw SocketException("Connection reset")
                                    return super.read()
                                }
                            }
                        } else base
                    }
                }
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, _, _ -> }
        )
        try {
            assertArrayEquals(answer, client.request(query))
            assertArrayEquals(answer, client.request(query))
            assertEquals(listOf("9.9.9.9", "9.9.9.9"), attempts)
            assertEquals(2, opened.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun recoversIdleTtlUpwardAfterSustainedCleanReuseAndSparseUse() {
        val now = AtomicLong(1_000_000_000L)
        val sharedTtl = AtomicLong(Quad9Tls.DEFAULT_IDLE_TTL_NS)
        val lastAdjust = AtomicLong(0L)
        val opened = AtomicInteger()
        val client = Quad9Tls(
            openSocket = {
                val id = opened.incrementAndGet()
                if (id == 1) {
                    TestSocket(framed)
                } else {
                    val many = ByteArrayOutputStream()
                    repeat(12) { many.write(framed) }
                    TestSocket(many.toByteArray())
                }
            },
            authenticate = { it },
            requestDoh = { error("DoH should not be needed") },
            log = { _, _, _ -> },
            nanoTime = { now.get() },
            sharedIdleTtlNs = sharedTtl,
            sharedLastTtlAdjustNs = lastAdjust
        )
        try {
            assertArrayEquals(answer, client.request(query))
            now.addAndGet(12_000_000_000L)
            assertArrayEquals(answer, client.request(query))
            assertEquals(10_000_000_000L, sharedTtl.get())

            // Sustained clean reuses (each 8s <= 10s TTL, >= 5s half-TTL) over 64s (> 60s) recover +2s.
            repeat(8) {
                now.addAndGet(8_000_000_000L)
                assertArrayEquals(answer, client.request(query))
            }
            assertEquals(12_000_000_000L, sharedTtl.get())

            // After SPARSE_RECOVERY_INTERVAL_NS, even a fresh socket request steps TTL up by 2s.
            now.addAndGet(Quad9Tls.SPARSE_RECOVERY_INTERVAL_NS + 15_000_000_000L)
            assertArrayEquals(answer, client.request(query))
            assertEquals(14_000_000_000L, sharedTtl.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun concurrentQueryWaitsThroughSlowColdAndStaleHandshakes() {
        for (stale in listOf(false, true)) {
            val now = AtomicLong(1_000_000_000L)
            val opened = AtomicInteger()
            val pool = Quad9TlsPool(connectCoalesceWaitMs = 20, maxAcquireWaitMs = 2_000) {
                Quad9Tls(
                    openSocket = {
                        val first = opened.incrementAndGet() == 1
                        TestSocket(if (stale && first) framed else framed + framed)
                    },
                    authenticate = { it },
                    requestDoh = { error("Unexpected fallback") },
                    log = { _, _, _ -> },
                    nanoTime = now::get
                )
            }
            try {
                if (stale) {
                    val old = requireNotNull(pool.acquire())
                    assertArrayEquals(answer, old.request(query))
                    pool.release(old)
                    now.addAndGet(10_000_000_000L)
                }
                val first = requireNotNull(pool.acquire())
                val waiting = CountDownLatch(1)
                val second = FutureTask {
                    waiting.countDown()
                    pool.acquire()
                }
                Thread(second).apply { isDaemon = true; start() }
                assertTrue(waiting.await(1, TimeUnit.SECONDS))
                // Hold the first lease past the normal expansion deadline.
                Thread.sleep(100)
                assertTrue(!second.isDone)
                assertArrayEquals(answer, first.request(query))
                pool.release(first)
                val reused = requireNotNull(second.get(1, TimeUnit.SECONDS))
                assertTrue(reused === first)
                assertArrayEquals(answer, reused.request(query))
                pool.release(reused)
                assertEquals(if (stale) 2 else 1, opened.get())
            } finally {
                pool.closeAll()
            }
        }
    }

    @Test
    fun warmPoolCanStillExpandAndFailedCreationReleasesReservation() {
        val attempts = AtomicInteger()
        val pool = Quad9TlsPool(connectCoalesceWaitMs = 20, maxAcquireWaitMs = 500) {
            if (attempts.incrementAndGet() == 1) null else Quad9Tls(
                openSocket = { TestSocket(framed) },
                authenticate = { it },
                requestDoh = { error("Unexpected fallback") },
                log = { _, _, _ -> },
                nanoTime = { 1_000_000_000L }
            )
        }
        try {
            assertNull(pool.acquire())
            val first = requireNotNull(pool.acquire())
            assertArrayEquals(answer, first.request(query))
            pool.release(first)
            assertTrue(first === pool.acquire())
            val second = requireNotNull(pool.acquire())
            assertTrue(second !== first)
            assertEquals(2, pool.totalCount())
        } finally {
            pool.closeAll()
        }
    }

    @Test
    fun tlsPoolAdoptsPreflightCoalescesConcurrentBurstsAndUnblocksOnClose() {
        val opened = AtomicInteger()
        val created = mutableListOf<Quad9Tls>()
        val pool = Quad9TlsPool(
            maxTotal = 2,
            maxIdle = 2,
            connectCoalesceWaitMs = 500L,
            maxAcquireWaitMs = 2_000L
        ) {
            Quad9Tls(
                openSocket = {
                    opened.incrementAndGet()
                    Thread.sleep(50)
                    TestSocket(framed + framed + framed + framed)
                },
                authenticate = { it },
                requestDoh = { error("DoH should not be needed") },
                log = { _, _, _ -> }
            ).also { synchronized(created) { created.add(it) } }
        }
        try {
            // 1. Adopt warm preflight client and verify immediate reuse without opening a new socket.
            val preflight = Quad9Tls(
                openSocket = {
                    opened.incrementAndGet()
                    TestSocket(framed + framed)
                },
                authenticate = { it },
                requestDoh = { error("DoH should not be needed") },
                log = { _, _, _ -> }
            )
            assertArrayEquals(answer, preflight.request(query))
            assertTrue(pool.adopt(preflight))
            assertEquals(1, pool.idleCount())

            val adopted = pool.acquire()
            assertTrue(adopted === preflight)
            assertArrayEquals(answer, adopted!!.request(query))
            pool.release(adopted)
            assertEquals(1, opened.get())

            // 2. Evict idle, then fire 4 concurrent cold requests and verify coalescing to 1 connection.
            pool.evictIdle()
            assertEquals(0, pool.idleCount())
            val startGate = CountDownLatch(1)
            val done = CountDownLatch(4)
            val failures = AtomicInteger(0)
            repeat(4) {
                Thread {
                    if (startGate.await(5, TimeUnit.SECONDS)) {
                        val c = pool.acquire()
                        if (c == null) {
                            failures.incrementAndGet()
                        } else {
                            try {
                                val resp = c.request(query)
                                if (resp == null || !resp.contentEquals(answer)) failures.incrementAndGet()
                            } finally {
                                pool.release(c)
                            }
                        }
                    }
                    done.countDown()
                }.start()
            }
            startGate.countDown()
            assertTrue(done.await(10, TimeUnit.SECONDS))
            assertEquals(0, failures.get())
            assertEquals(2, opened.get()) // 1 preflight + 1 coalesced cold connection
            assertTrue(pool.totalCount() <= 2)
        } finally {
            pool.closeAll()
        }
    }

    private open class TestSocket(bytes: ByteArray) : Socket() {
        private val input = ByteArrayInputStream(bytes)
        private val output = ByteArrayOutputStream()

        override fun connect(endpoint: SocketAddress, timeout: Int) = Unit
        override fun setTcpNoDelay(on: Boolean) = Unit
        override fun setSoTimeout(timeout: Int) = Unit
        override fun getInputStream() = input
        override fun getOutputStream() = output
    }
}
