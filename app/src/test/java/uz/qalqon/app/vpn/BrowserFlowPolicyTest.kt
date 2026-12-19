package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class BrowserFlowPolicyTest {
    private var now = 1_000L
    private val policy = BrowserFlowPolicy(elapsedMillis = { now })
    private val v4 = InetAddress.getByName("192.0.2.10")
    private val v6 = InetAddress.getByName("2001:db8::10")
    private val question = byteArrayOf(1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
        byteArrayOf(4) + "site".toByteArray() + byteArrayOf(4) + "test".toByteArray() +
        byteArrayOf(0, 0, 1, 0, 1)
    private val pointer = byteArrayOf(0xc0.toByte(), 12)

    private fun response(query: ByteArray, answers: Int) = query.clone().apply {
        this[2] = 0x81.toByte()
        this[3] = 0x80.toByte()
        this[7] = answers.toByte()
    }

    private fun rr(name: ByteArray, type: Int, ttl: Int, data: ByteArray) =
        name + byteArrayOf(0, type.toByte(), 0, 1, 0, 0, (ttl ushr 8).toByte(), ttl.toByte(),
            0, data.size.toByte()) + data

    @Test fun onlyIdentifiedSelectedBrowserUidsReceiveExtraRestrictions() {
        val chrome = "com.android.chrome"
        val telegram = "org.telegram.messenger"
        val names = mapOf(1 to setOf(chrome), 2 to setOf(telegram), 3 to setOf(chrome, telegram),
            4 to setOf("org.mozilla.firefox"), 5 to emptySet(), 6 to setOf("custom.online.app"))
        assertEquals(setOf(1), BrowserFlowPolicy.browserUids(names, setOf(chrome, telegram, "custom.online.app")))
    }

    @Test fun addressesRequireRecentSuccessfulAnswerAndExpire() {
        assertFalse(policy.allows(v4, 443))
        policy.remember(question, response(question, 1) + rr(pointer, 1, 999, v4.address))
        assertTrue(policy.allows(v4, 443))
        assertFalse(policy.allows(v4, 853))
        assertFalse(policy.allows(v4, 53))
        assertFalse(policy.allows(v6, 443))
        now += 300_000L
        assertFalse(policy.allows(v4, 443))
    }

    @Test fun cnameLimitsExpiryAndCacheCanBeReset() {
        val q6 = question.clone().apply { this[size - 3] = 28 }
        val alias = byteArrayOf(3) + "cdn".toByteArray() + pointer
        val reply = response(q6, 2) + rr(pointer, 5, 3, alias) + rr(alias, 28, 80, v6.address)
        policy.remember(q6, reply)
        assertTrue(policy.allows(v6, 443))
        now += 3_000L
        assertFalse(policy.allows(v6, 443))
        policy.remember(q6, reply)
        policy.clear()
        assertFalse(policy.allows(v6, 443))
    }

    @Test fun malformedAndUnrelatedAnswersNeverAuthorizeAddresses() {
        val good = response(question, 1) + rr(pointer, 1, 120, v4.address)
        for (length in 0 until good.size) policy.remember(question, good.copyOf(length))
        policy.remember(question, good.clone().apply { this[0] = 3 })
        policy.remember(question, good.clone().apply { this[3] = 3 })
        policy.remember(question, good.clone().apply { this[2] = 0x83.toByte() })
        policy.remember(question, good.clone().apply { this[13] = 'b'.code.toByte() })
        policy.remember(question, good.clone().apply { this[7] = 0; this[11] = 1 })
        policy.remember(question, response(question, 1) + rr(byteArrayOf(1, 'x'.code.toByte()) + pointer, 1, 90, v4.address))
        assertFalse(policy.allows(v4, 443))
    }

    @Test fun lanAndResolverExceptionsAreSeparate() {
        assertTrue(policy.allows(InetAddress.getByName("192.168.1.1"), 80))
        assertTrue(policy.allows(InetAddress.getByName("fd12::1"), 443))
        assertFalse(policy.allows(InetAddress.getByName("192.168.1.1"), 53))
        val resolver = InetAddress.getByName("1.1.1.1")
        policy.remember(question, response(question, 1) + rr(pointer, 1, 90, resolver.address))
        assertFalse(policy.allows(resolver, 443))
    }

    @Test fun revokeDomainRemovesAuthorizedIpsSubdomainsAndCnameTargetsAndBlocksReRemember() {
        val blockedSet = HashSet<String>()
        val scopedPolicy = BrowserFlowPolicy({ now }, isDomainBlocked = { dom ->
            blockedSet.any { dom == it || dom.endsWith(".$it") }
        })
        val evilIp = InetAddress.getByName("203.0.113.10")
        val subIp = InetAddress.getByName("203.0.113.11")
        val safeIp = InetAddress.getByName("203.0.113.20")
        val qSub = byteArrayOf(2, 3, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
            byteArrayOf(3) + "sub".toByteArray() + byteArrayOf(4) + "site".toByteArray() +
            byteArrayOf(4) + "test".toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
        val qSafe = byteArrayOf(4, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) +
            byteArrayOf(4) + "safe".toByteArray() + byteArrayOf(4) + "test".toByteArray() +
            byteArrayOf(0, 0, 1, 0, 1)

        scopedPolicy.remember(question, response(question, 1) + rr(pointer, 1, 300, evilIp.address))
        scopedPolicy.remember(qSub, response(qSub, 1) + rr(pointer, 1, 300, subIp.address))
        scopedPolicy.remember(qSafe, response(qSafe, 1) + rr(pointer, 1, 300, safeIp.address))

        assertTrue(scopedPolicy.allows(evilIp, 443))
        assertTrue(scopedPolicy.allows(subIp, 443))
        assertTrue(scopedPolicy.allows(safeIp, 443))

        blockedSet.add("site.test")
        val revoked = scopedPolicy.revokeDomain("SITE.TEST.")
        assertEquals(setOf(evilIp, subIp), revoked)
        assertFalse(scopedPolicy.allows(evilIp, 443))
        assertFalse(scopedPolicy.allows(subIp, 443))
        assertTrue(scopedPolicy.allows(safeIp, 443))

        // Racing DNS answer for the blocked domain must not re-authorize its IPs.
        scopedPolicy.remember(question, response(question, 1) + rr(pointer, 1, 300, evilIp.address))
        assertFalse(scopedPolicy.allows(evilIp, 443))

        // Revoked IPs are also denied for unattributed flows until TTL expires.
        assertFalse(scopedPolicy.allowsUnattributed(evilIp, 443))
        now += 300_000L
        assertTrue(scopedPolicy.allowsUnattributed(evilIp, 443))
    }

    @Test fun invalidUidNeverBypassesDnsDohOrDedicatedResolverBlocking() {
        val browserUids = setOf(10100)
        val telegramUid = 10200
        val invalidUid = -1
        val resolvers = listOf(
            "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
            "2606:4700:4700::1111", "2001:4860:4860::8888",
            "9.9.9.9", "149.112.112.112", "94.140.14.14",
            "208.67.222.222", "45.90.28.0", "2620:fe::fe"
        )
        for (ip in resolvers) {
            val addr = InetAddress.getByName(ip)
            assertFalse(
                "INVALID_UID must block resolver $ip:443",
                policy.allowsForUid(invalidUid, addr, 443, browserUids, invalidUid)
            )
        }
        val publicIp = InetAddress.getByName("149.154.167.50")
        assertFalse(policy.allowsForUid(invalidUid, publicIp, 53, browserUids, invalidUid))
        assertFalse(policy.allowsForUid(invalidUid, publicIp, 853, browserUids, invalidUid))
        assertFalse(policy.allowsForUid(invalidUid, InetAddress.getByName("192.168.1.1"), 53, browserUids, invalidUid))
        assertTrue(policy.allowsForUid(invalidUid, publicIp, 443, browserUids, invalidUid))

        // Browser UID still requires DNS authorization; non-browser attributed UID retains fallback exception.
        assertFalse(policy.allowsForUid(10100, publicIp, 443, browserUids, invalidUid))
        assertTrue(policy.allowsForUid(telegramUid, InetAddress.getByName("1.1.1.1"), 443, browserUids, invalidUid))
    }

    @Test fun poolTimeoutBuildsValidServfailReplyPacket() {
        val req = PacketCodec.Request(
            request = question,
            source = InetAddress.getByName("10.88.0.2").address,
            destination = InetAddress.getByName("10.88.0.1").address,
            sourcePort = 54321,
            ipv6 = false
        )
        val packet = Quad9VpnService.buildBusyServfailPacket(req)
        // IPv4 header (20) + UDP header (8) + DNS message (>= 12)
        assertTrue(packet.size >= 40)
        val dns = packet.copyOfRange(28, packet.size)
        assertTrue(PacketCodec.idMatch(question, dns))
        assertEquals(2, PacketCodec.rcode(dns)) // SERVFAIL
        assertTrue((dns[2].toInt() and 0x80) != 0) // QR=1
    }
}
