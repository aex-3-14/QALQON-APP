package uz.qalqon.app.vpn

import java.net.InetAddress

/**
 * Short-lived evidence of a successful browser DNS lookup, shared across browser
 * UIDs because Android's system resolver can issue and cache lookups on their behalf.
 * An address is not a site identity. Multiple sites can share a CDN address.
 */
internal class BrowserFlowPolicy(
    private val elapsedMillis: () -> Long
) {
    private val addresses = object : LinkedHashMap<InetAddress, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<InetAddress, Long>?) = size > 4096
    }

    @Synchronized
    fun clear() = addresses.clear()

    @Synchronized
    fun remember(query: ByteArray, response: ByteArray) {
        val now = elapsedMillis()
        for ((address, ttl) in PacketCodec.answerAddresses(query, response)) {
            val expiry = now + ttl.coerceIn(1L, 300L) * 1000
            addresses[address] = maxOf(addresses[address] ?: 0L, expiry)
        }
    }

    @Synchronized
    fun allows(address: InetAddress, port: Int): Boolean {
        if (port == 53 || port == 853 || address in fallbackResolvers) return false
        // LAN devices commonly use literal addresses rather than DNS.
        if (address.isSiteLocalAddress || address.isLinkLocalAddress ||
            (address.address.size == 16 && address.address[0].toInt() and 0xfe == 0xfc)) return true
        val expiry = addresses[address] ?: return false
        if (elapsedMillis() < expiry) return true
        addresses.remove(address)
        return false
    }

    companion object {
        // Keep the existing Telegram exceptions outside the browser-only policy.
        private val fallbackResolvers = listOf(
            "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2001:4860:4860::8888", "2001:4860:4860::8844"
        ).mapTo(HashSet()) { InetAddress.getByName(it) }

        fun browserUids(
            packages: Map<Int, Set<String>>,
            selected: Set<String>,
            catalog: ProtectedPackages = ProtectedPackages()
        ): Set<Int> =
            packages.filter { (uid, names) ->
                uid > 0 && names.isNotEmpty() && names.all { it in selected && catalog.category(it) == AppCategory.BROWSER }
            }.keys
    }
}
