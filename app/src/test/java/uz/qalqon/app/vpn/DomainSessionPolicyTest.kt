package uz.qalqon.app.vpn

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicLong

class DomainSessionPolicyTest {

    private val nowMs = AtomicLong(1_000_000L)

    @Before
    fun setUp() {
        nowMs.set(1_000_000L)
        DomainSessionPolicy.resetForTest { nowMs.get() }
    }

    @After
    fun tearDown() {
        DomainSessionPolicy.resetForTest()
    }

    private fun encodeName(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun buildAQuery(txId: Int, domain: String): ByteArray =
        byteArrayOf(
            ((txId ushr 8) and 0xff).toByte(), (txId and 0xff).toByte(),
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        ) + encodeName(domain) + byteArrayOf(0x00, 0x01, 0x00, 0x01)

    private fun buildAResponse(txId: Int, domain: String, ttl: Int = 120): ByteArray {
        val q = encodeName(domain) + byteArrayOf(0x00, 0x01, 0x00, 0x01)
        val header = byteArrayOf(
            ((txId ushr 8) and 0xff).toByte(), (txId and 0xff).toByte(),
            0x81.toByte(), 0x80.toByte(),
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00
        )
        val rr = byteArrayOf(
            0xc0.toByte(), 12,
            0x00, 0x01,
            0x00, 0x01,
            ((ttl ushr 24) and 0xff).toByte(),
            ((ttl ushr 16) and 0xff).toByte(),
            ((ttl ushr 8) and 0xff).toByte(),
            (ttl and 0xff).toByte(),
            0x00, 0x04,
            93, 184.toByte(), 216.toByte(), 34
        )
        return header + q + rr
    }

    @Test
    fun blockDomainBlocksSubdomainsEvictsDnsCacheAndExpiresAfterTtl() {
        val cache = DnsResponseCache()
        val qMain = buildAQuery(0x1122, "evil-phish.example")
        val qSub = buildAQuery(0x1123, "cdn.evil-phish.example")
        val qSafe = buildAQuery(0x1124, "safe-site.example")
        cache.put(qMain, buildAResponse(0x1122, "evil-phish.example"))
        cache.put(qSub, buildAResponse(0x1123, "cdn.evil-phish.example"))
        cache.put(qSafe, buildAResponse(0x1124, "safe-site.example"))
        assertNotNull(cache.get(qMain))
        assertNotNull(cache.get(qSub))
        assertNotNull(cache.get(qSafe))

        DomainSessionPolicy.registerDnsCacheEvictor { cache.evictDomain(it) }
        DomainSessionPolicy.blockDomain("EVIL-PHISH.EXAMPLE.")

        assertTrue(DomainSessionPolicy.isSessionBlocked("evil-phish.example"))
        assertTrue(DomainSessionPolicy.isSessionBlocked("sub.evil-phish.example"))
        assertEquals("evil-phish.example", DomainSessionPolicy.matchedSessionBlockedDomain("sub.evil-phish.example"))
        assertNull(DomainSessionPolicy.matchedSessionBlockedDomain("safe-site.example"))
        assertFalse(DomainSessionPolicy.isSessionBlocked("safe-site.example"))

        assertNull("Main domain should be evicted from DNS cache", cache.get(qMain))
        assertNull("Subdomain should be evicted from DNS cache", cache.get(qSub))
        assertNotNull("Unrelated safe domain should remain cached", cache.get(qSafe))

        nowMs.addAndGet(DomainSessionPolicy.SESSION_BLOCK_TTL_MS + 1L)
        assertFalse(DomainSessionPolicy.isSessionBlocked("evil-phish.example"))
    }

    @Test
    fun blockDomainTriggersRelayRevocationCallback() {
        val revokedDomains = mutableListOf<String>()
        DomainSessionPolicy.registerDnsCacheEvictor { revokedDomains.add(it) }
        DomainSessionPolicy.blockDomain("WWW.EVIL-PHISH.UZ.")
        assertEquals(listOf("www.evil-phish.uz"), revokedDomains)
        assertTrue(DomainSessionPolicy.isSessionBlocked("www.evil-phish.uz"))
    }

    @Test
    fun temporaryBypassOverridesSessionAndQuad9BlocksAndHandlesWwwCounterpart() {
        DomainSessionPolicy.blockDomain("fp-site.example")
        DomainSessionPolicy.recordQuad9Block("www.fp-site.example")
        assertTrue(DomainSessionPolicy.isSessionBlocked("fp-site.example"))
        assertTrue(DomainSessionPolicy.isQuad9Blocked("www.fp-site.example"))

        DomainSessionPolicy.allowTemporarily("www.fp-site.example")
        assertTrue(DomainSessionPolicy.isTemporarilyBypassed("www.fp-site.example"))
        assertTrue(DomainSessionPolicy.isTemporarilyBypassed("fp-site.example"))
        assertFalse(DomainSessionPolicy.isSessionBlocked("fp-site.example"))
        assertFalse(DomainSessionPolicy.isQuad9Blocked("www.fp-site.example"))

        // Recording a Quad9 block while bypassed does not override the active RAM bypass.
        DomainSessionPolicy.recordQuad9Block("fp-site.example")
        assertFalse(DomainSessionPolicy.isQuad9Blocked("fp-site.example"))

        // Bypass expires after TTL.
        nowMs.addAndGet(DomainSessionPolicy.TEMP_BYPASS_TTL_MS + 1L)
        assertFalse(DomainSessionPolicy.isTemporarilyBypassed("fp-site.example"))
    }

    @Test
    fun detectsQuad9ThreatNxdomainWithoutFlaggingNormalNxdomainOrNoerror() {
        // Quad9 threat block: QR=1, RCODE=3 (NXDOMAIN), AN=0, NS=0.
        val quad9Blocked = byteArrayOf(
            0x12, 0x34,
            0x81.toByte(), 0x83.toByte(),
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        )
        assertTrue(PacketCodec.isQuad9BlockedResponse(quad9Blocked))

        // Standard DNS NXDOMAIN includes SOA in Authority section (NS=1).
        val normalNxdomainWithSoa = byteArrayOf(
            0x12, 0x34,
            0x81.toByte(), 0x83.toByte(),
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x01,
            0x00, 0x00
        )
        assertFalse(PacketCodec.isQuad9BlockedResponse(normalNxdomainWithSoa))

        // NOERROR response (RCODE=0).
        val noError = byteArrayOf(
            0x12, 0x34,
            0x81.toByte(), 0x80.toByte(),
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00
        )
        assertFalse(PacketCodec.isQuad9BlockedResponse(noError))

        // SERVFAIL response (RCODE=2).
        val servfail = byteArrayOf(
            0x12, 0x34,
            0x81.toByte(), 0x82.toByte(),
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        )
        assertFalse(PacketCodec.isQuad9BlockedResponse(servfail))
        assertEquals(false, PacketCodec.isQuad9BlockedResponse(ByteArray(8)))
    }
}
