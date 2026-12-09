package uz.qalqon.app.vpn

import java.util.LinkedHashMap
import java.util.Locale

/** Bounded DNS response cache. Only well-formed, single-question, successful
 * UDP-sized DNS messages are cached. TTLs in responses are decremented on read.
 * Local allowlist policy MUST execute before consulting this cache.
 */
internal class DnsResponseCache {
    private data class Record(val response: ByteArray, val storedAtNanos: Long,
                             val ttlOffsets: List<Pair<Int, Long>>, val validFor: Long)
    private val cache = object : LinkedHashMap<String, Record>(512, .75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Record>?) = size > 512
    }
    private fun u16(b: ByteArray, p: Int) = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun u32(b: ByteArray, p: Int): Long = ((u16(b, p).toLong() shl 16) or u16(b, p + 2).toLong())
    private fun put32(b: ByteArray, p: Int, v: Long) {
        b[p] = (v ushr 24).toByte(); b[p + 1] = (v ushr 16).toByte()
        b[p + 2] = (v ushr 8).toByte(); b[p + 3] = v.toByte()
    }
    private fun key(q: ByteArray): Pair<String, Int>? {
        val ar = if (q.size >= 12) u16(q, 10) else return null
        if (q.size !in 17..700 || u16(q, 4) != 1 || u16(q, 6) != 0 || u16(q, 8) != 0 ||
            (ar != 0 && ar != 1)) return null
        val domain = PacketCodec.domain(q) ?: return null
        var p = 12
        while (p < q.size) {
            val n = q[p++].toInt() and 255
            if (n == 0) break
            if (n > 63 || p + n >= q.size) return null
            p += n
        }
        val qnameEnd = p
        if (p + 4 > q.size) return null
        val qtype = u16(q, p)
        val qclass = u16(q, p + 2)
        p += 4
        var doBit = 0
        if (ar == 0) {
            if (p != q.size) return null
        } else {
            // Standard empty EDNS0 OPT RR: root name (0), TYPE=41, RDLENGTH=0 (11 bytes total).
            if (p + 11 != q.size || q[p] != 0.toByte() || u16(q, p + 1) != 41 || u16(q, p + 9) != 0) return null
            doBit = (q[p + 7].toInt() and 0x80) ushr 7
        }
        val rd = q[2].toInt() and 0x01
        val cd = (q[3].toInt() and 0x10) ushr 4
        return "$domain:$qtype:$qclass:$ar:$rd:$cd:$doBit" to qnameEnd
    }
    private fun nameEnd(b: ByteArray, from: Int): Int? {
        var p = from
        repeat(80) {
            if (p !in b.indices) return null
            val n = b[p++].toInt() and 255
            when {
                n == 0 -> return p
                n and 0xc0 == 0xc0 -> return if (p < b.size) p + 1 else null
                n in 1..63 && p + n <= b.size -> p += n
                else -> return null
            }
        }
        return null
    }
    @Synchronized fun get(q: ByteArray): ByteArray? {
        val (k, qnameEnd) = key(q) ?: return null
        val item = cache[k] ?: return null
        val elapsed = ((System.nanoTime() - item.storedAtNanos).coerceAtLeast(0L)) / 1_000_000_000L
        if (elapsed >= item.validFor) { cache.remove(k); return null }
        val result = item.response.clone()
        q.copyInto(result, 0, 0, 2) // Preserve this client's transaction ID.
        // Preserve incoming QNAME casing (DNS 0x20 bit randomization) when uncompressed lengths match.
        val respNameEnd = nameEnd(result, 12)
        if (respNameEnd == qnameEnd) {
            q.copyInto(result, 12, 12, qnameEnd)
        }
        for ((offset, original) in item.ttlOffsets) put32(result, offset, (original - elapsed).coerceAtLeast(0))
        return result
    }
    @Synchronized fun put(q: ByteArray, response: ByteArray) {
        val (k, _) = key(q) ?: return
        if (response.size !in 17..1400 || !PacketCodec.idMatch(q, response) ||
            (response[2].toInt() and 0x80) == 0 || // must have QR=1
            (response[2].toInt() and 0x02) != 0 || // never cache TC=1 truncated responses
            PacketCodec.rcode(response) != 0 || u16(response, 4) != 1) return
        val rr = u16(response, 6) + u16(response, 8) + u16(response, 10)
        if (rr !in 1..40) return
        var p = nameEnd(response, 12) ?: return
        if (p + 4 > response.size) return
        p += 4
        val ttls = ArrayList<Pair<Int, Long>>()
        repeat(rr) {
            p = nameEnd(response, p) ?: return
            if (p + 10 > response.size) return
            val type = u16(response, p)
            val ttl = u32(response, p + 4)
            val dataSize = u16(response, p + 8)
            if (p + 10 + dataSize > response.size) return
            // OPT pseudo-RR has an unrelated TTL field.
            if (type != 41) ttls += (p + 4) to ttl
            p += 10 + dataSize
        }
        if (p != response.size || ttls.isEmpty()) return
        val min = ttls.minOf { it.second }.coerceAtMost(300)
        if (min < 2) return
        cache[k] = Record(response.clone(), System.nanoTime(), ttls, min)
    }
    @Synchronized fun evictDomain(domain: String) {
        val target = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (target.isEmpty()) return
        val iter = cache.entries.iterator()
        while (iter.hasNext()) {
            val host = iter.next().key.substringBefore(':')
            if (host == target || host.endsWith(".$target")) {
                iter.remove()
            }
        }
    }
    @Synchronized fun clear() = cache.clear()
}
