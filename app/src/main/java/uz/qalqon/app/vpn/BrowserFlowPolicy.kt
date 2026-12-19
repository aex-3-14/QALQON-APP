package uz.qalqon.app.vpn

import java.net.InetAddress

/**
 * Short-lived evidence of a successful browser DNS lookup, shared across browser
 * UIDs because Android's system resolver can issue and cache lookups on their behalf.
 * An address is not a site identity. Multiple sites can share a CDN address.
 */
internal class BrowserFlowPolicy(
    private val elapsedMillis: () -> Long,
    private val isDomainBlocked: (String) -> Boolean = DomainSessionPolicy::isSessionBlocked
) {
    private val addresses = object : LinkedHashMap<InetAddress, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<InetAddress, Long>?) = size > 4096
    }
    private val domainAddresses = object : LinkedHashMap<String, MutableSet<InetAddress>>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MutableSet<InetAddress>>?) = size > 4096
    }
    private val recentlyRevoked = object : LinkedHashMap<InetAddress, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<InetAddress, Long>?) = size > 1024
    }

    @Synchronized
    fun clear() {
        addresses.clear()
        domainAddresses.clear()
        recentlyRevoked.clear()
    }

    fun remember(query: ByteArray, response: ByteArray) {
        val answers = PacketCodec.answerAddresses(query, response)
        if (answers.isEmpty()) return
        val queryDomain = PacketCodec.domain(query)?.let(DomainSessionPolicy::normalizeHost)
        val cnames = PacketCodec.cnameTargets(response).mapNotNull(DomainSessionPolicy::normalizeHost)
        if ((queryDomain != null && isDomainBlocked(queryDomain)) || cnames.any(isDomainBlocked)) {
            return
        }
        synchronized(this) {
            val now = elapsedMillis()
            val resolvedIps = ArrayList<InetAddress>(answers.size)
            for ((address, ttl) in answers) {
                val expiry = now + ttl.coerceIn(1L, MAX_ENTRY_TTL_SEC) * 1000L
                addresses[address] = maxOf(addresses[address] ?: 0L, expiry)
                recentlyRevoked.remove(address)
                resolvedIps.add(address)
            }
            if (queryDomain != null) {
                domainAddresses.getOrPut(queryDomain) { HashSet(4) }.addAll(resolvedIps)
            }
            for (cname in cnames) {
                domainAddresses.getOrPut(cname) { HashSet(4) }.addAll(resolvedIps)
            }
        }
    }

    /**
     * Revokes all authorized IP addresses associated with [domain] (or any of its subdomains)
     * and returns the revoked addresses so the relay can immediately tear down active flows.
     */
    @Synchronized
    fun revokeDomain(domain: String): Set<InetAddress> {
        val host = DomainSessionPolicy.normalizeHost(domain) ?: return emptySet()
        val now = elapsedMillis()
        val revoked = LinkedHashSet<InetAddress>()
        val iter = domainAddresses.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            val key = entry.key
            if (key == host || key.endsWith(".$host")) {
                revoked.addAll(entry.value)
                iter.remove()
            }
        }
        if (revoked.isEmpty()) return emptySet()
        val revokedExpiry = now + MAX_ENTRY_TTL_SEC * 1000L
        for (ip in revoked) {
            addresses.remove(ip)
            recentlyRevoked[ip] = revokedExpiry
        }
        val remainingIter = domainAddresses.entries.iterator()
        while (remainingIter.hasNext()) {
            val set = remainingIter.next().value
            set.removeAll(revoked)
            if (set.isEmpty()) remainingIter.remove()
        }
        return revoked
    }

    private fun isBlockedDnsEndpoint(address: InetAddress, port: Int): Boolean =
        port == 53 || port == 853 || address in fallbackResolvers || ResolverBypassRoutes.isBlockedAddress(address)

    @Synchronized
    fun allows(address: InetAddress, port: Int): Boolean {
        if (isBlockedDnsEndpoint(address, port)) return false
        // LAN devices commonly use literal addresses rather than DNS.
        if (address.isSiteLocalAddress || address.isLinkLocalAddress ||
            (address.address.size == 16 && address.address[0].toInt() and 0xfe == 0xfc)) return true
        val expiry = addresses[address] ?: return false
        if (elapsedMillis() < expiry) return true
        addresses.remove(address)
        return false
    }

    /**
     * Fail-safe policy for flows whose UID could not be attributed (e.g. Process.INVALID_UID).
     * Never allows DNS/DoT ports, known fallback/dedicated DoH resolvers, or recently revoked IPs.
     */
    @Synchronized
    fun allowsUnattributed(address: InetAddress, port: Int): Boolean {
        if (isBlockedDnsEndpoint(address, port)) return false
        val revokedExpiry = recentlyRevoked[address]
        if (revokedExpiry != null) {
            if (elapsedMillis() < revokedExpiry) return false
            recentlyRevoked.remove(address)
        }
        return true
    }

    fun allowsForUid(
        uid: Int,
        address: InetAddress,
        port: Int,
        browserUids: Set<Int>,
        invalidUid: Int = -1
    ): Boolean = when {
        uid in browserUids -> allows(address, port)
        uid == invalidUid || uid < 0 -> allowsUnattributed(address, port)
        else -> true
    }

    companion object {
        private const val MAX_ENTRY_TTL_SEC = 300L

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
