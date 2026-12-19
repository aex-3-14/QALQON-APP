package uz.qalqon.app.vpn

import java.net.InetAddress
import java.util.Locale

/** A bounded list of dedicated public DNS resolver IPs. In protected-app mode the
 * Android VPN OS routes these exact IPs into the TUN, where QALQON rejects the
 * connections instead of silently forwarding DoH/DoT or plaintext DNS outside policy.
 * Google Public DNS and Cloudflare DNS IPs are intentionally excluded so Telegram's
 * fallback DNS/DoH connectivity remains functional without generic traffic forwarding
 * in the DNS-only TUN, while browser canary probes and other dedicated resolvers stay blocked.
 * This is deliberately NOT a complete DoH blocklist: third parties may use dynamic
 * CDN IPs, and routing every HTTPS IP would require a genuine TCP/IP VPN proxy.
 */
internal object ResolverBypassRoutes {
    val ipv4 = listOf(
        "9.9.9.9", "149.112.112.112",  // Quad9
        "94.140.14.14", "94.140.15.15",// AdGuard DNS
        "208.67.222.222", "208.67.220.220", // OpenDNS
        "45.90.28.0", "45.90.30.0"     // NextDNS
    )
    val ipv6 = listOf(
        "2620:fe::fe", "2620:fe::9",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "2620:119:35::35", "2620:119:53::53",
        "2a07:a8c0::", "2a07:a8c1::"
    )
    private val bypassCanaryDomains = setOf(
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com"
    )
    private val ip4: Array<ByteArray> = ipv4.map { InetAddress.getByName(it).address }.toTypedArray()
    private val ip6: Array<ByteArray> = ipv6.map { InetAddress.getByName(it).address }.toTypedArray()

    fun isBypassCanaryDomain(domain: String?): Boolean {
        val norm = domain?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT).orEmpty()
        return norm.isNotEmpty() && norm in bypassCanaryDomains
    }

    fun describeDestination(packet: ByteArray, length: Int): String? {
        if (length < 20 || length > packet.size) return null
        return when ((packet[0].toInt() ushr 4) and 15) {
            4 -> {
                val hdrLen = (packet[0].toInt() and 0x0f) * 4
                if (hdrLen < 20 || length < hdrLen) return null
                val proto = packet[9].toInt() and 0xff
                val ip = runCatching { InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress }.getOrNull()
                    ?: return null
                if ((proto == 6 || proto == 17) && length >= hdrLen + 4) {
                    val dport = ((packet[hdrLen + 2].toInt() and 0xff) shl 8) or (packet[hdrLen + 3].toInt() and 0xff)
                    "${if (proto == 6) "TCP" else "UDP"} $ip:$dport"
                } else {
                    "PROTO_$proto $ip"
                }
            }
            6 -> {
                if (length < 40) return null
                val proto = packet[6].toInt() and 0xff
                val ip = runCatching { InetAddress.getByAddress(packet.copyOfRange(24, 40)).hostAddress }.getOrNull()
                    ?: return null
                if ((proto == 6 || proto == 17) && length >= 44) {
                    val dport = ((packet[42].toInt() and 0xff) shl 8) or (packet[43].toInt() and 0xff)
                    "${if (proto == 6) "TCP" else "UDP"} [$ip]:$dport"
                } else {
                    "PROTO_$proto [$ip]"
                }
            }
            else -> null
        }
    }

    private fun matchesAny(packet: ByteArray, offset: Int, targets: Array<ByteArray>, len: Int): Boolean {
        for (target in targets) {
            var eq = true
            for (i in 0 until len) {
                if (packet[offset + i] != target[i]) { eq = false; break }
            }
            if (eq) return true
        }
        return false
    }

    fun isBlockedAddress(address: InetAddress): Boolean {
        val raw = address.address
        return when (raw.size) {
            4 -> matchesAny(raw, 0, ip4, 4)
            16 -> matchesAny(raw, 0, ip6, 16)
            else -> false
        }
    }

    fun isBlockedDestination(packet: ByteArray, length: Int): Boolean {
        if (length < 20 || length > packet.size) return false
        return when ((packet[0].toInt() ushr 4) and 15) {
            4 -> matchesAny(packet, 16, ip4, 4)
            6 -> length >= 40 && matchesAny(packet, 24, ip6, 16)
            else -> false
        }
    }
}
