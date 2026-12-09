package uz.qalqon.app.vpn

/** Stateless TCP RST synthesis for exact resolver-address sink routes, RFC 793.
 * Never used for generic TCP: QALQON's DNS-only TUN does not forward TCP flows.
 */
internal object TcpResetPacket {
    private fun u8(b: ByteArray, offset: Int): Int = b[offset].toInt() and 0xff
    private fun u16(b: ByteArray, offset: Int): Int = (u8(b, offset) shl 8) or u8(b, offset + 1)
    private fun put16(b: ByteArray, offset: Int, n: Int) {
        b[offset] = (n ushr 8).toByte(); b[offset + 1] = n.toByte()
    }
    private fun put32(b: ByteArray, offset: Int, n: Long) {
        b[offset] = (n ushr 24).toByte(); b[offset + 1] = (n ushr 16).toByte()
        b[offset + 2] = (n ushr 8).toByte(); b[offset + 3] = n.toByte()
    }
    private fun u32(b: ByteArray, offset: Int): Long =
        ((u16(b, offset).toLong() shl 16) or u16(b, offset + 2).toLong())
    private fun checksum(b: ByteArray): Int {
        var sum = 0L
        for (i in b.indices step 2) {
            sum += ((u8(b, i) shl 8) or if (i + 1 < b.size) u8(b, i + 1) else 0).toLong()
        }
        while (sum > 0xffffL) sum = (sum and 0xffffL) + (sum ushr 16)
        return sum.toInt().inv() and 0xffff
    }
    fun reset(data: ByteArray, length: Int): ByteArray? {
        if (length < 40 || length > data.size) return null
        val version = (u8(data, 0) ushr 4)
        val ipv6 = version == 6
        val h = when (version) {
            4 -> {
                val size = (u8(data, 0) and 15) * 4
                if (size < 20 || size + 20 > length || u8(data, 9) != 6 ||
                    (u16(data, 6) and 0x3fff) != 0) return null
                size
            }
            6 -> { if (length < 60 || u8(data, 6) != 6) return null; 40 }
            else -> return null
        }
        val ipLength = if (ipv6) 40 + u16(data, 4) else u16(data, 2)
        if (ipLength > length || ipLength < h + 20) return null
        val flags = u8(data, h + 13)
        if ((flags and 0x04) != 0) return null // never respond to another RST
        val tcpLength = ((u8(data, h + 12) ushr 4) * 4)
        if (tcpLength < 20 || tcpLength > ipLength - h) return null
        val result = ByteArray(if (ipv6) 60 else 40)
        val header = if (ipv6) 40 else 20
        if (ipv6) {
            result[0] = 0x60
            put16(result, 4, 20)
            result[6] = 6; result[7] = 64
            data.copyInto(result, 8, 24, 40) // source := original destination
            data.copyInto(result, 24, 8, 24) // destination := original source
        } else {
            result[0] = 0x45
            put16(result, 2, 40)
            put16(result, 6, 0x4000)
            result[8] = 64; result[9] = 6
            data.copyInto(result, 12, 16, 20)
            data.copyInto(result, 16, 12, 16)
            put16(result, 10, checksum(result.copyOfRange(0, 20)))
        }
        put16(result, header, u16(data, h + 2))
        put16(result, header + 2, u16(data, h))
        result[header + 12] = 0x50
        if ((flags and 0x10) != 0) {
            // If incoming packet has ACK, its ACK number becomes RST sequence.
            put32(result, header + 4, u32(data, h + 8))
            result[header + 13] = 4
        } else {
            // SYN consumes a sequence number, as do FIN and payload bytes.
            val consumed = ipLength - h - tcpLength +
                (if ((flags and 0x02) != 0) 1 else 0) +
                (if ((flags and 0x01) != 0) 1 else 0)
            put32(result, header + 8, (u32(data, h + 4) + consumed) and 0xffffffffL)
            result[header + 13] = 0x14 // RST+ACK
        }
        val src = if (ipv6) result.copyOfRange(8, 24) else result.copyOfRange(12, 16)
        val dst = if (ipv6) result.copyOfRange(24, 40) else result.copyOfRange(16, 20)
        val pseudo = if (ipv6) src + dst + byteArrayOf(0,0,0,20,0,0,0,6) else
            src + dst + byteArrayOf(0,6,0,20)
        put16(result, header + 16, checksum(pseudo + result.copyOfRange(header, result.size)))
        return result
    }

    /**
     * Synthesizes an ICMPv4 (Type 3, Code 3) or ICMPv6 (Type 1, Code 4) Port Unreachable
     * packet so QUIC/DoH/UDP probes to dedicated resolver sink routes fail fast instead of stalling.
     */
    fun udpReject(data: ByteArray, length: Int): ByteArray? {
        if (length < 28 || length > data.size) return null
        val version = u8(data, 0) ushr 4
        return when (version) {
            4 -> {
                val h = (u8(data, 0) and 15) * 4
                if (h < 20 || h + 8 > length || u8(data, 9) != 17 ||
                    (u16(data, 6) and 0x3fff) != 0) return null
                val ipLength = u16(data, 2)
                if (ipLength > length || ipLength < h + 8) return null
                val quoteLen = h + 8
                val totalLen = 20 + 8 + quoteLen
                val result = ByteArray(totalLen)
                result[0] = 0x45
                put16(result, 2, totalLen)
                put16(result, 6, 0x4000)
                result[8] = 64
                result[9] = 1 // ICMPv4
                data.copyInto(result, 12, 16, 20)
                data.copyInto(result, 16, 12, 16)
                put16(result, 10, checksum(result.copyOfRange(0, 20)))
                result[20] = 3 // Destination Unreachable
                result[21] = 3 // Port Unreachable
                data.copyInto(result, 28, 0, quoteLen)
                put16(result, 22, checksum(result.copyOfRange(20, result.size)))
                result
            }
            6 -> {
                if (length < 48 || u8(data, 6) != 17) return null
                val ipLength = 40 + u16(data, 4)
                if (ipLength > length || ipLength < 48) return null
                val quoteLen = 48
                val icmpLen = 8 + quoteLen
                val result = ByteArray(40 + icmpLen)
                result[0] = 0x60
                put16(result, 4, icmpLen)
                result[6] = 58 // ICMPv6
                result[7] = 64
                data.copyInto(result, 8, 24, 40)
                data.copyInto(result, 24, 8, 24)
                result[40] = 1 // Destination Unreachable
                result[41] = 4 // Port Unreachable
                data.copyInto(result, 48, 0, quoteLen)
                val pseudo = result.copyOfRange(8, 24) + result.copyOfRange(24, 40) +
                    byteArrayOf(0, 0, 0, icmpLen.toByte(), 0, 0, 0, 58)
                put16(result, 42, checksum(pseudo + result.copyOfRange(40, result.size)))
                result
            }
            else -> null
        }
    }
}
