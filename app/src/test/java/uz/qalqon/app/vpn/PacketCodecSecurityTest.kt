package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.AllowlistCodec

class PacketCodecSecurityTest {

    private fun buildQuery(domain: String, txIdHi: Int = 0x12, txIdLo: Int = 0x34, withEdns: Boolean = false): ByteArray {
        val header = byteArrayOf(
            txIdHi.toByte(), txIdLo.toByte(), 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, if (withEdns) 0x01 else 0x00
        )
        val qname = if (domain.isEmpty()) byteArrayOf(0) else {
            val out = java.io.ByteArrayOutputStream()
            for (label in domain.split('.')) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0)
            out.toByteArray()
        }
        val tail = byteArrayOf(0x00, 0x01, 0x00, 0x01)
        val edns = if (withEdns) byteArrayOf(0, 0, 41, 0x04, 0xd0.toByte(), 0, 0, 0, 0, 0, 0) else ByteArray(0)
        return header + qname + tail + edns
    }

    @Test
    fun longDomainBeyond220CharsIsNotTruncatedToBypassAllowlist() {
        val prefix = listOf("a".repeat(50), "b".repeat(50), "c".repeat(50), "d".repeat(56)).joinToString(".")
        val full = "$prefix.google.com.evil.xyz"
        assertTrue("Test domain must be > 220 and <= 253 chars, was ${full.length}", full.length in 221..253)

        val parsed = PacketCodec.domain(buildQuery(full))
        assertEquals(full, parsed)

        val allowlist = setOf("google.com")
        assertFalse("Truncated suffix must never allow evil.xyz", AllowlistCodec.matches(allowlist, parsed!!))
    }

    @Test
    fun oversizedDomainOver253CharsAndEmptyRootReturnNull() {
        val tooLong = listOf("a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(60), "e".repeat(20)).joinToString(".")
        assertTrue(tooLong.length > 253)
        assertNull(PacketCodec.domain(buildQuery(tooLong)))
        assertNull(PacketCodec.domain(buildQuery("")))
    }

    @Test
    fun truncatedReplySetsTcFlagAndPreservesTransactionIdAndQuestion() {
        val q = buildQuery("example.com", txIdHi = 0xAB, txIdLo = 0xCD, withEdns = true)
        val reply = PacketCodec.truncated(q)
        assertTrue(PacketCodec.idMatch(q, reply))
        assertEquals(0, PacketCodec.rcode(reply))
        val flags = ((reply[2].toInt() and 0xff) shl 8) or (reply[3].toInt() and 0xff)
        assertTrue("QR flag must be set", (flags and 0x8000) != 0)
        assertTrue("TC flag must be set", (flags and 0x0200) != 0)
        // ARCOUNT must be 0 (EDNS OPT stripped cleanly).
        assertEquals(0, ((reply[10].toInt() and 0xff) shl 8) or (reply[11].toInt() and 0xff))
        assertEquals("example.com", PacketCodec.domain(reply))
    }

    @Test
    fun dnsCacheDoesNotCollideOnDomainsSharing220CharPrefix() {
        val prefix = listOf("a".repeat(55), "b".repeat(55), "c".repeat(55), "d".repeat(55)).joinToString(".")
        val d1 = "$prefix.one.example"
        val d2 = "$prefix.two.example"
        assertTrue(d1.length in 221..253 && d2.length in 221..253)

        val q1 = buildQuery(d1, 0x11, 0x22)
        val q2 = buildQuery(d2, 0x33, 0x44)
        val r1 = q1.clone().apply {
            this[2] = 0x81.toByte(); this[3] = 0x80.toByte(); this[7] = 1
        } + byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)

        val cache = DnsResponseCache()
        cache.put(q1, r1)
        assertNotNull(cache.get(q1))
        assertNull("Distinct >220-char domain must not hit cached entry for sibling domain", cache.get(q2))
    }

    @Test
    fun servfailAndNxdomainStripTrailingEdnsOptAndSetRa() {
        val q = buildQuery("example.com", txIdHi = 0x55, txIdLo = 0x66, withEdns = true)
        val sf = PacketCodec.servfail(q)
        val nx = PacketCodec.nxdomain(q)

        for ((reply, expectedRcode) in listOf(sf to 2, nx to 3)) {
            assertTrue(PacketCodec.idMatch(q, reply))
            assertEquals(expectedRcode, PacketCodec.rcode(reply))
            val flags = ((reply[2].toInt() and 0xff) shl 8) or (reply[3].toInt() and 0xff)
            assertTrue("QR flag must be set", (flags and 0x8000) != 0)
            assertTrue("RA flag must be set", (flags and 0x0080) != 0)
            assertEquals("ARCOUNT must be 0", 0, ((reply[10].toInt() and 0xff) shl 8) or (reply[11].toInt() and 0xff))
            assertEquals("example.com", PacketCodec.domain(reply))
            assertTrue(reply.copyOfRange(12, q.size - 11).contentEquals(q.copyOfRange(12, q.size - 11)))
        }
        assertEquals(q.size - 11, sf.size)
        assertEquals(0, sf[9].toInt())
        assertEquals(1, nx[9].toInt())
        val soa = java.nio.ByteBuffer.wrap(nx).apply { position(q.size - 11) }
        assertEquals(0xc00c, soa.short.toInt() and 0xffff)
        assertEquals(6, soa.short.toInt())
        assertEquals(1, soa.short.toInt())
        assertEquals(60, soa.int)
        assertEquals(22, soa.short.toInt())
        assertEquals(22, soa.remaining())
        assertEquals(0, soa.short.toInt())
        soa.position(soa.position() + 16)
        assertEquals(60, soa.int)
        assertFalse(PacketCodec.isQuad9BlockedResponse(nx))
        assertEquals(12, PacketCodec.nxdomain(ByteArray(12)).size)
    }

    @Test
    fun stripAdditionalFitsOversizedResponseWithinUdpLimit() {
        val q = buildQuery("example.com", txIdHi = 0x10, txIdLo = 0x20, withEdns = false)
        val answerRr = byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184.toByte(), 216.toByte(), 34)
        val padLen = 1400
        val optRr = byteArrayOf(
            0, // root
            0, 41, // OPT
            0x04, 0xd0.toByte(), // UDP payload size
            0, 0, 0, 0, // ext rcode + flags
            ((padLen ushr 8) and 0xff).toByte(), (padLen and 0xff).toByte()
        ) + ByteArray(padLen)
        val oversized = q.clone().apply {
            this[2] = 0x81.toByte(); this[3] = 0x80.toByte()
            this[7] = 1 // ANCOUNT=1
            this[11] = 1 // ARCOUNT=1
        } + answerRr + optRr
        assertTrue(oversized.size > 1400)

        val trimmed = PacketCodec.stripAdditional(oversized, 1400)
        assertNotNull(trimmed)
        assertTrue(trimmed!!.size <= 1400)
        assertEquals(1, ((trimmed[6].toInt() and 0xff) shl 8) or (trimmed[7].toInt() and 0xff))
        assertEquals(0, ((trimmed[10].toInt() and 0xff) shl 8) or (trimmed[11].toInt() and 0xff))
    }

    @Test
    fun dnsCachePreserves0x20CaseHonorsRdCdDoAndRejectsTruncated() {
        val qLower = buildQuery("example.com", 0x01, 0x02, withEdns = true)
        val qMixed = buildQuery("ExAmPlE.CoM", 0x03, 0x04, withEdns = true)
        val qNoRd = buildQuery("example.com", 0x05, 0x06, withEdns = true).apply { this[2] = 0x00 }
        val qCd = buildQuery("example.com", 0x07, 0x08, withEdns = true).apply { this[3] = 0x10 }
        val qDo = buildQuery("example.com", 0x09, 0x0a, withEdns = true).apply { this[this.size - 4] = 0x80.toByte() }

        val answerRr = byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
        val validResp = buildQuery("example.com", 0x01, 0x02, withEdns = false).apply {
            this[2] = 0x81.toByte(); this[3] = 0x80.toByte(); this[7] = 1
        } + answerRr

        val cache = DnsResponseCache()
        // Must not cache TC=1 truncated responses.
        val tcResp = validResp.clone().apply { this[2] = 0x83.toByte() }
        cache.put(qLower, tcResp)
        assertNull(cache.get(qLower))

        cache.put(qLower, validResp)
        val hit = cache.get(qMixed)
        assertNotNull(hit)
        // Mixed-case QNAME bytes (0x20 randomization) must be mirrored back.
        assertEquals("ExAmPlE", String(hit!!, 13, 7, Charsets.US_ASCII))
        assertEquals("CoM", String(hit, 21, 3, Charsets.US_ASCII))
        // Different RD / CD / DO flags must not collide with cached entry.
        assertNull(cache.get(qNoRd))
        assertNull(cache.get(qCd))
        assertNull(cache.get(qDo))
    }

    @Test
    fun tcpResetRejectsLengthExceedingBuffer() {
        val small = ByteArray(40)
        assertNull(TcpResetPacket.reset(small, 60))
    }

    @Test
    fun udpRejectSynthesizesIcmpPortUnreachableForIpv4AndIpv6AndRejectsInvalid() {
        // IPv4 UDP packet: 10.88.0.2:12345 -> 8.8.8.8:443
        val udp4 = ByteArray(32).apply {
            this[0] = 0x45; this[2] = 0; this[3] = 32
            this[9] = 17
            byteArrayOf(10, 88, 0, 2).copyInto(this, 12)
            byteArrayOf(8, 8, 8, 8).copyInto(this, 16)
            this[20] = 0x30; this[21] = 0x39
            this[22] = 0x01; this[23] = 0xbb.toByte()
            this[24] = 0; this[25] = 12
        }
        val icmp4 = TcpResetPacket.udpReject(udp4, udp4.size)
        assertNotNull(icmp4)
        assertEquals(20 + 8 + 28, icmp4!!.size)
        assertEquals(1, icmp4[9].toInt() and 0xff) // ICMPv4
        assertEquals(3, icmp4[20].toInt() and 0xff) // Type 3
        assertEquals(3, icmp4[21].toInt() and 0xff) // Code 3
        assertTrue(icmp4.copyOfRange(12, 16).contentEquals(byteArrayOf(8, 8, 8, 8)))
        assertTrue(icmp4.copyOfRange(16, 20).contentEquals(byteArrayOf(10, 88, 0, 2)))

        // IPv6 UDP packet: fd88::2:12345 -> 2001:4860:4860::8888:443
        val src6 = byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)
        val dst6 = byteArrayOf(0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88.toByte(), 0x88.toByte())
        val udp6 = ByteArray(52).apply {
            this[0] = 0x60
            this[4] = 0; this[5] = 12
            this[6] = 17; this[7] = 64
            src6.copyInto(this, 8)
            dst6.copyInto(this, 24)
            this[40] = 0x30; this[41] = 0x39
            this[42] = 0x01; this[43] = 0xbb.toByte()
            this[44] = 0; this[45] = 12
        }
        val icmp6 = TcpResetPacket.udpReject(udp6, udp6.size)
        assertNotNull(icmp6)
        assertEquals(40 + 8 + 48, icmp6!!.size)
        assertEquals(58, icmp6[6].toInt() and 0xff) // ICMPv6
        assertEquals(1, icmp6[40].toInt() and 0xff) // Type 1
        assertEquals(4, icmp6[41].toInt() and 0xff) // Code 4
        assertTrue(icmp6.copyOfRange(8, 24).contentEquals(dst6))
        assertTrue(icmp6.copyOfRange(24, 40).contentEquals(src6))

        // TCP or truncated inputs must return null.
        assertNull(TcpResetPacket.udpReject(udp4.clone().apply { this[9] = 6 }, 32))
        assertNull(TcpResetPacket.udpReject(ByteArray(20), 20))
    }

    @Test
    fun isVirtualDnsDestinationMatchesIpv4AndIpv6WithoutOversizeErrors() {
        val v4Match = ByteArray(1600).apply {
            this[0] = 0x45
            byteArrayOf(10, 88, 0, 1).copyInto(this, 16)
        }
        val v4Other = v4Match.clone().apply { this[19] = 2 }
        assertTrue(PacketCodec.isVirtualDnsDestination(v4Match, 20))
        assertFalse(PacketCodec.isVirtualDnsDestination(v4Other, 20))
        assertFalse(PacketCodec.isVirtualDnsDestination(v4Match, 19))
        assertFalse(PacketCodec.isVirtualDnsDestination(v4Match, 1601))

        val v6Dns = byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
        val v6Match = ByteArray(1600).apply {
            this[0] = 0x60
            v6Dns.copyInto(this, 24)
        }
        val v6Other = v6Match.clone().apply { this[39] = 2 }
        assertTrue(PacketCodec.isVirtualDnsDestination(v6Match, 40))
        assertFalse(PacketCodec.isVirtualDnsDestination(v6Other, 40))
        assertFalse(PacketCodec.isVirtualDnsDestination(v6Match, 39))

        val invalidVersion = v4Match.clone().apply { this[0] = 0x55 }
        assertFalse(PacketCodec.isVirtualDnsDestination(invalidVersion, 40))

        // parse() rejects non-virtual-DNS destinations for both IPv4 and IPv6.
        val v4NonDnsUdp = ByteArray(40).apply {
            this[0] = 0x45; this[3] = 40; this[9] = 17
            byteArrayOf(10, 88, 0, 2).copyInto(this, 12)
            byteArrayOf(8, 8, 8, 8).copyInto(this, 16)
            this[23] = 53; this[25] = 20
        }
        assertNull(PacketCodec.parse(v4NonDnsUdp, v4NonDnsUdp.size))
        val v6NonDnsUdp = ByteArray(60).apply {
            this[0] = 0x60; this[5] = 20; this[6] = 17
            byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2).copyInto(this, 8)
            byteArrayOf(0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88.toByte(), 0x88.toByte()).copyInto(this, 24)
            this[43] = 53; this[45] = 20
        }
        assertNull(PacketCodec.parse(v6NonDnsUdp, v6NonDnsUdp.size))
    }
}
