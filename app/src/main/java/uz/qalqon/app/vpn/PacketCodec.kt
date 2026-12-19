package uz.qalqon.app.vpn

import java.net.InetAddress
import java.nio.ByteBuffer

/** DNS-only IPv4/IPv6 UDP TUN codec. No generic traffic forwarding. */
object PacketCodec {
    private val dns4 = byteArrayOf(10, 88, 0, 1)
    private val dns6 = byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 1)

    private fun matchesAt(bytes: ByteArray, offset: Int, target: ByteArray): Boolean {
        for (i in target.indices) {
            if (bytes[offset + i] != target[i]) return false
        }
        return true
    }

    fun isVirtualDnsDestination(bytes: ByteArray, size: Int): Boolean {
        if (size < 20 || size > bytes.size) return false
        return when ((bytes[0].toInt() and 0xff) ushr 4) {
            4 -> matchesAt(bytes, 16, dns4)
            6 -> size >= 40 && matchesAt(bytes, 24, dns6)
            else -> false
        }
    }

    data class Request(val request: ByteArray, val source: ByteArray, val destination: ByteArray,
                       val sourcePort: Int, val ipv6: Boolean = false)

    fun parse(bytes: ByteArray, size: Int): Request? {
        if (size < 28 || size > bytes.size) return null
        val version = (bytes[0].toInt() and 0xff) ushr 4
        val ipv6 = version == 6
        val header: Int
        val ipLength: Int
        val src: ByteArray
        val dst: ByteArray
        when (version) {
            4 -> {
                header = (bytes[0].toInt() and 0x0f) * 4
                if (header < 20 || header + 8 > size) return null
                ipLength = u16(bytes, 2)
                if (ipLength < header + 8 || ipLength > size ||
                    (u16(bytes, 6) and 0x3fff) != 0 || u8(bytes, 9) != 17) return null
                if (!matchesAt(bytes, 16, dns4)) return null
                src = bytes.copyOfRange(12, 16)
                dst = bytes.copyOfRange(16, 20)
            }
            6 -> {
                header = 40
                if (size < 48 || u8(bytes, 6) != 17) return null // no extension headers
                ipLength = 40 + u16(bytes, 4)
                if (ipLength < 48 || ipLength > size) return null
                if (!matchesAt(bytes, 24, dns6)) return null
                src = bytes.copyOfRange(8, 24)
                dst = bytes.copyOfRange(24, 40)
            }
            else -> return null
        }
        if (u16(bytes, header + 2) != 53) return null
        val udpLength = u16(bytes, header + 4)
        if (udpLength < 20 || header + udpLength != ipLength) return null
        val payload = bytes.copyOfRange(header + 8, ipLength)
        if (payload.size !in 12..1400) return null
        return Request(payload, src, dst, u16(bytes, header), ipv6)
    }

    fun reply(req: Request, dns: ByteArray): ByteArray {
        require(dns.size in 12..1400)
        val udpLength = 8 + dns.size
        val ipHeader = if (req.ipv6) 40 else 20
        val result = ByteArray(ipHeader + udpLength)
        if (req.ipv6) {
            require(req.source.size == 16 && req.destination.size == 16)
            result[0] = 0x60.toByte()
            put16(result, 4, udpLength)
            result[6] = 17 // UDP
            result[7] = 64 // Hop limit
            req.destination.copyInto(result, 8)
            req.source.copyInto(result, 24)
        } else {
            require(req.source.size == 4 && req.destination.size == 4)
            result[0] = 0x45.toByte()
            put16(result, 2, result.size)
            put16(result, 6, 0x4000)
            result[8] = 64
            result[9] = 17
            req.destination.copyInto(result, 12)
            req.source.copyInto(result, 16)
            put16(result, 10, checksum(result, 0, 20))
        }
        put16(result, ipHeader, 53)
        put16(result, ipHeader + 2, req.sourcePort)
        put16(result, ipHeader + 4, udpLength)
        dns.copyInto(result, ipHeader + 8)
        // IPv6 requires UDP checksums; populate them for IPv4 as well.
        var sum = 17L + udpLength.toLong()
        for (addr in arrayOf(req.destination, req.source)) {
            for (i in addr.indices step 2) sum += u16(addr, i)
        }
        for (i in ipHeader until result.size step 2) {
            sum += (u8(result, i) shl 8) +
                if (i + 1 < result.size) u8(result, i + 1) else 0
        }
        val value = fold(sum).inv() and 0xffff
        put16(result, ipHeader + 6, if (value == 0) 0xffff else value)
        return result
    }

    /** Computes the end offset of Header + single Question (stripping any trailing EDNS0 OPT RR). */
    private fun questionEnd(query: ByteArray): Int {
        if (query.size < 12) return 12
        var qEnd = 12
        if (u16(query, 4) == 1) {
            while (qEnd < query.size) {
                val len = u8(query, qEnd++)
                if (len == 0) break
                if (len > 63 || qEnd + len > query.size) return 12
                qEnd += len
            }
            if (qEnd > 12 && qEnd + 4 <= query.size) return qEnd + 4
        }
        return 12
    }

    /** SERVFAIL instead of an unauthenticated resolver fallback; strips trailing EDNS0 OPT cleanly. */
    fun servfail(query: ByteArray): ByteArray {
        if (query.size < 12) return ByteArray(12)
        val qEnd = questionEnd(query)
        val r = query.copyOf(qEnd)
        val flags = u16(query, 2)
        // QR=1 (0x8000), RA=1 (0x0080), preserve OPCODE/RD, RCODE=2 (SERVFAIL).
        put16(r, 2, 0x8080 or (flags and 0x7900) or 2)
        put16(r, 4, if (qEnd > 12) 1 else 0)
        put16(r, 6, 0); put16(r, 8, 0); put16(r, 10, 0)
        return r
    }
    // RFC 2308 negative caching uses the smaller of the SOA TTL and MINIMUM.
    private const val BLOCK_TTL_SECONDS = 60
    private val blockSoa = ByteBuffer.allocate(34).apply {
        putShort(0xc00c.toShort()) // Owner points to the original question name.
        putShort(6) // SOA
        putShort(1) // IN
        putInt(BLOCK_TTL_SECONDS)
        putShort(22) // RDLENGTH
        put(0).put(0) // Root MNAME and RNAME
        putInt(1).putInt(60).putInt(60).putInt(3600) // Serial, refresh, retry, expire
        putInt(BLOCK_TTL_SECONDS)
    }.array()

    /** Return a cacheable NXDOMAIN for a blocked question. */
    fun nxdomain(query: ByteArray): ByteArray {
        val result = servfail(query)
        result[3] = ((result[3].toInt() and 0xf0) or 3).toByte()
        if (result.size == 12 || result.size + blockSoa.size > 1400) return result
        put16(result, 8, 1) // NSCOUNT
        return result + blockSoa
    }
    /** TC=1 truncated reply when a valid upstream DoT/DoH answer exceeds UDP TUN MTU. */
    fun truncated(query: ByteArray): ByteArray {
        if (query.size < 12) return ByteArray(12)
        val qEnd = questionEnd(query)
        val r = query.copyOf(qEnd)
        val flags = u16(query, 2)
        // QR=1 (0x8000), preserve OPCODE/RD, set TC=1 (0x0200), RA=1 (0x0080), RCODE=0.
        put16(r, 2, 0x8280 or (flags and 0x7900))
        put16(r, 4, if (qEnd > 12) 1 else 0)
        put16(r, 6, 0); put16(r, 8, 0); put16(r, 10, 0)
        return r
    }

    private fun skipDnsName(b: ByteArray, start: Int): Int? {
        var p = start
        repeat(128) {
            if (p !in b.indices) return null
            val n = u8(b, p++)
            when {
                n == 0 -> return p
                (n and 0xc0) == 0xc0 -> return if (p < b.size) p + 1 else null
                n in 1..63 && p + n <= b.size -> p += n
                else -> return null
            }
        }
        return null
    }

    /**
     * When a valid upstream DoT/DoH response exceeds the 1400-byte UDP TUN budget solely due to
     * Additional RRs (EDNS0 padding/glue), strip the Additional section so the real answer fits UDP
     * instead of forcing a TCP retry that a DNS-only UDP TUN cannot proxy.
     */
    fun stripAdditional(dns: ByteArray, maxSize: Int = 1400): ByteArray? {
        if (dns.size <= maxSize) return dns
        if (dns.size < 12) return null
        val qd = u16(dns, 4)
        val an = u16(dns, 6)
        val ns = u16(dns, 8)
        val ar = u16(dns, 10)
        if (ar == 0 || qd > 8 || an + ns > 128) return null
        var p = 12
        repeat(qd) {
            p = skipDnsName(dns, p) ?: return null
            if (p + 4 > dns.size) return null
            p += 4
        }
        repeat(an + ns) {
            p = skipDnsName(dns, p) ?: return null
            if (p + 10 > dns.size) return null
            val rdLen = u16(dns, p + 8)
            p += 10 + rdLen
            if (p > dns.size) return null
        }
        if (p !in 12..maxSize) return null
        val trimmed = dns.copyOf(p)
        put16(trimmed, 10, 0)
        return trimmed
    }
    /** Only decodes uncompressed query names; not used for persistent DNS logging. */
    private fun validLabel(bytes: ByteArray, off: Int, len: Int): Boolean {
        for (i in off until off + len) {
            val c = bytes[i].toInt() and 0xff
            val ok = (c in 'a'.code..'z'.code) || (c in 'A'.code..'Z'.code) ||
                (c in '0'.code..'9'.code) || c == '-'.code || c == '_'.code
            if (!ok) return false
        }
        return true
    }

    private fun decodeDnsName(packet: ByteArray, start: Int, rdataEnd: Int): String? {
        if (start < 12 || rdataEnd > packet.size || start >= rdataEnd) return null
        var p = start
        var jumped = false
        var jumps = 0
        var totalLen = 0
        val labels = ArrayList<String>()
        val visitedPointers = HashSet<Int>()
        while (labels.size < 127) {
            val limit = if (jumped) packet.size else rdataEnd
            if (p < 0 || p >= limit) return null
            val len = u8(packet, p++)
            when {
                len == 0 -> {
                    if (!jumped && p != rdataEnd) return null
                    if (labels.isEmpty() || totalLen > 253) return null
                    return labels.joinToString(".")
                }
                (len and 0xc0) == 0xc0 -> {
                    if (p >= limit) return null
                    if (!jumped && p + 1 != rdataEnd) return null
                    val target = ((len and 0x3f) shl 8) or u8(packet, p++)
                    if (target !in 12 until packet.size) return null
                    if (!visitedPointers.add(target) || ++jumps > 16) return null
                    p = target
                    jumped = true
                }
                len in 1..63 -> {
                    if (p + len > limit) return null
                    if (!validLabel(packet, p, len)) return null
                    totalLen += if (labels.isEmpty()) len else (len + 1)
                    if (totalLen > 253) return null
                    labels.add(String(packet, p, len, Charsets.US_ASCII).lowercase())
                    p += len
                }
                else -> return null
            }
        }
        return null
    }

    /** Extracts CNAME target domain names from the Answer section of a DNS response. */
    fun cnameTargets(response: ByteArray): List<String> {
        if (response.size < 12) return emptyList()
        if ((response[2].toInt() and 0x80) == 0) return emptyList() // must be QR=1 response
        val qd = u16(response, 4)
        val an = u16(response, 6)
        if (qd > 8 || an !in 1..128) return emptyList()
        var p = 12
        repeat(qd) {
            p = skipDnsName(response, p) ?: return emptyList()
            if (p + 4 > response.size) return emptyList()
            p += 4
        }
        val targets = ArrayList<String>(an.coerceAtMost(8))
        repeat(an) {
            p = skipDnsName(response, p) ?: return targets
            if (p + 10 > response.size) return targets
            val type = u16(response, p)
            val clazz = u16(response, p + 2)
            val rdLen = u16(response, p + 8)
            val rdataStart = p + 10
            val rdataEnd = rdataStart + rdLen
            if (rdataEnd > response.size) return targets
            if (type == 5 && clazz == 1 && rdLen > 0) {
                decodeDnsName(response, rdataStart, rdataEnd)?.let { targets.add(it) }
            }
            p = rdataEnd
        }
        return targets
    }

    /** Accept only A/AAAA answers for the question or its CNAME chain.
     * Ignore additional records, truncated replies and mismatched questions. */
    internal fun answerAddresses(query: ByteArray, response: ByteArray): List<Pair<InetAddress, Long>> {
        val name = domain(query) ?: return emptyList()
        if (!idMatch(query, response) || domain(response) != name ||
            u16(response, 2) and 0xfa0f != 0x8000) return emptyList()
        val question = questionEnd(query)
        if (question < 17 || questionEnd(response) != question) return emptyList()
        val type = u16(query, question - 4)
        if ((type != 1 && type != 28) || u16(query, question - 2) != 1 ||
            u16(response, question - 4) != type || u16(response, question - 2) != 1) return emptyList()
        val answers = u16(response, 6)
        if (answers !in 1..128) return emptyList()
        val aliases = HashMap<String, Pair<String, Long>>()
        val records = HashMap<String, MutableList<Pair<InetAddress, Long>>>()
        var p = question
        repeat(answers) {
            val end = skipDnsName(response, p) ?: return emptyList()
            if (end + 10 > response.size) return emptyList()
            val owner = decodeDnsName(response, p, end) ?: return emptyList()
            val rrType = u16(response, end)
            val ttl = (u16(response, end + 4).toLong() shl 16) or u16(response, end + 6).toLong()
            val start = end + 10
            p = start + u16(response, end + 8)
            if (p > response.size) return emptyList()
            if (u16(response, end + 2) == 1) {
                if (rrType == 5) {
                    val alias = decodeDnsName(response, start, p) ?: return emptyList()
                    aliases[owner] = alias to ttl
                } else if (rrType == type && p - start == (if (type == 1) 4 else 16)) {
                    val ip = InetAddress.getByAddress(response.copyOfRange(start, p))
                    records.getOrPut(owner) { ArrayList() }.add(ip to ttl)
                }
            }
        }
        var target = name
        var limit = Long.MAX_VALUE
        repeat(17) {
            val alias = aliases[target] ?: return records[target].orEmpty().map { (ip, ttl) ->
                ip to minOf(ttl, limit)
            }
            target = alias.first
            limit = minOf(alias.second, limit)
        }
        return emptyList()
    }

    fun domain(query: ByteArray): String? {
        if (query.size < 17 || u16(query, 4) != 1) return null
        var offset = 12
        var totalLen = 0
        val labels = ArrayList<String>()
        while (offset < query.size && labels.size < 127) {
            val length = u8(query, offset++)
            if (length == 0) {
                // Ensure QTYPE + QCLASS (4 bytes) follow and reject empty root / oversized names
                // without truncating (truncation would allow suffix-matching bypasses).
                if (labels.isEmpty() || offset + 4 > query.size || totalLen > 253) return null
                return labels.joinToString(".")
            }
            if (length > 63 || offset + length > query.size) return null
            if (!validLabel(query, offset, length)) return null
            totalLen += if (labels.isEmpty()) length else (length + 1)
            if (totalLen > 253) return null
            labels.add(String(query, offset, length, Charsets.US_ASCII).lowercase())
            offset += length
        }
        return null
    }
    fun idMatch(a: ByteArray, b: ByteArray) = a.size >= 2 && b.size >= 2 && a[0] == b[0] && a[1] == b[1]
    fun rcode(dns: ByteArray) = if (dns.size >= 4) dns[3].toInt() and 0x0f else -1

    /** Quad9 threat-blocked domains return NXDOMAIN with zero Answer and zero Authority RRs. */
    fun isQuad9BlockedResponse(dns: ByteArray): Boolean =
        dns.size >= 12 &&
            (dns[2].toInt() and 0x80) != 0 &&
            rcode(dns) == 3 &&
            u16(dns, 6) == 0 &&
            u16(dns, 8) == 0
    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xff
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
    private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v ushr 8).toByte(); b[i + 1] = v.toByte() }
    private fun fold(initial: Long): Int {
        var sum = initial
        while (sum ushr 16 != 0L) sum = (sum and 65535L) + (sum ushr 16)
        return sum.toInt()
    }
    private fun checksum(data: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        for (i in off until off + len step 2)
            sum += ((u8(data, i) shl 8) or u8(data, i + 1)).toLong()
        return fold(sum).inv() and 0xffff
    }
}
