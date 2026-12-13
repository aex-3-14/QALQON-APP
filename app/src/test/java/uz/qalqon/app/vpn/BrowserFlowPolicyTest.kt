package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class BrowserFlowPolicyTest {
    private var now = 1_000L
    private val policy = BrowserFlowPolicy { now }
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
}
