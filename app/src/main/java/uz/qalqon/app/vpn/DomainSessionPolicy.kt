package uz.qalqon.app.vpn

import java.util.LinkedHashMap
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

/**
 * In-memory, session-scoped domain state shared between the DNS-only VPN filter
 * and the browser Accessibility protection zone.
 *
 * Privacy guarantee: strictly RAM-only, bounded LRU, never persisted to disk,
 * and never transmitted externally.
 */
object DomainSessionPolicy {
    internal const val MAX_SESSION_BLOCKED = 512
    internal const val MAX_TEMP_BYPASS = 128
    internal const val MAX_QUAD9_BLOCKED = 512

    internal const val SESSION_BLOCK_TTL_MS = 24L * 60 * 60 * 1000L
    internal const val TEMP_BYPASS_TTL_MS = 30L * 60 * 1000L
    internal const val QUAD9_BLOCK_TTL_MS = 5L * 60 * 1000L

    private val lock = Any()
    @Volatile private var clockMs: () -> Long = { System.nanoTime() / 1_000_000L }

    private val sessionBlocked = boundedMap(MAX_SESSION_BLOCKED)
    private val tempBypass = boundedMap(MAX_TEMP_BYPASS)
    private val quad9Blocked = boundedMap(MAX_QUAD9_BLOCKED)
    private val quad9Listeners = CopyOnWriteArrayList<(String) -> Unit>()
    private val cacheEvictors = CopyOnWriteArrayList<(String) -> Unit>()

    private fun boundedMap(maxEntries: Int) = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean =
            size > maxEntries
    }

    internal fun normalizeHost(raw: String?): String? {
        val norm = raw?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT).orEmpty()
        if (norm.isEmpty() || '.' !in norm) return null
        if (norm.any { it.isWhitespace() }) return null
        return norm
    }

    private fun wwwCounterpart(host: String): String =
        if (host.startsWith("www.") && host.count { it == '.' } >= 2) {
            host.removePrefix("www.")
        } else {
            "www.$host"
        }

    private fun findMatchingDomain(
        map: LinkedHashMap<String, Long>,
        host: String,
        ttlMs: Long,
        now: Long
    ): String? {
        var candidate = host
        while (true) {
            val recordedAt = map[candidate]
            if (recordedAt != null) {
                if (now - recordedAt in 0L until ttlMs) {
                    return candidate
                }
                map.remove(candidate)
            }
            val dot = candidate.indexOf('.')
            if (dot <= 0 || dot >= candidate.lastIndex) break
            candidate = candidate.substring(dot + 1)
        }
        return null
    }

    private fun matchesWithParents(
        map: LinkedHashMap<String, Long>,
        host: String,
        ttlMs: Long,
        now: Long
    ): Boolean = findMatchingDomain(map, host, ttlMs, now) != null

    private fun isTemporarilyBypassedLocked(host: String, now: Long): Boolean {
        val exact = tempBypass[host]
        if (exact != null) {
            if (now - exact in 0L until TEMP_BYPASS_TTL_MS) return true
            tempBypass.remove(host)
        }
        val counterpart = wwwCounterpart(host)
        val alt = tempBypass[counterpart]
        if (alt != null) {
            if (now - alt in 0L until TEMP_BYPASS_TTL_MS) return true
            tempBypass.remove(counterpart)
        }
        return false
    }

    /** Registers a callback to evict DNS cache entries when a domain is blocked via "Leave site". */
    fun registerDnsCacheEvictor(evictor: (String) -> Unit) {
        cacheEvictors.addIfAbsent(evictor)
    }

    fun unregisterDnsCacheEvictor(evictor: (String) -> Unit) {
        cacheEvictors.remove(evictor)
    }

    /**
     * Adds [domain] to the VPN's Dynamic Session Blocklist (NXDOMAIN) and evicts
     * cached DNS answers for the domain so background sub-requests and future visits fail closed.
     */
    fun blockDomain(domain: String) {
        val host = normalizeHost(domain) ?: return
        val counterpart = wwwCounterpart(host)
        val now = clockMs()
        synchronized(lock) {
            tempBypass.remove(host)
            tempBypass.remove(counterpart)
            sessionBlocked[host] = now
        }
        for (evictor in cacheEvictors) {
            runCatching { evictor(host) }
        }
    }

    /** Returns true if [domain] or any parent domain is in the Dynamic Session Blocklist. */
    fun isSessionBlocked(domain: String?): Boolean = matchedSessionBlockedDomain(domain) != null

    /** Returns the matched session-blocked host (exact or parent), or null if not blocked. */
    fun matchedSessionBlockedDomain(domain: String?): String? {
        val host = normalizeHost(domain) ?: return null
        val now = clockMs()
        return synchronized(lock) {
            findMatchingDomain(sessionBlocked, host, SESSION_BLOCK_TTL_MS, now)
        }
    }

    /**
     * Stores a temporary RAM-only bypass for [domain] when the user taps
     * "Continue at your own risk", preventing infinite overlay loops on false positives.
     */
    fun allowTemporarily(domain: String) {
        val host = normalizeHost(domain) ?: return
        val counterpart = wwwCounterpart(host)
        val now = clockMs()
        synchronized(lock) {
            sessionBlocked.remove(host)
            sessionBlocked.remove(counterpart)
            quad9Blocked.remove(host)
            quad9Blocked.remove(counterpart)
            tempBypass[host] = now
        }
    }

    /** Returns true if [domain] (or its www./non-www. counterpart) has an active RAM bypass. */
    fun isTemporarilyBypassed(domain: String?): Boolean {
        val host = normalizeHost(domain) ?: return false
        val now = clockMs()
        return synchronized(lock) {
            isTemporarilyBypassedLocked(host, now)
        }
    }

    internal fun registerQuad9Listener(listener: (String) -> Unit) {
        quad9Listeners.addIfAbsent(listener)
    }

    internal fun unregisterQuad9Listener(listener: (String) -> Unit) {
        quad9Listeners.remove(listener)
    }

    /**
     * Records a Quad9 threat-blocked domain observed in the VPN DNS path so the
     * browser Accessibility zone can consult Quad9 verdicts locally without external calls.
     */
    fun recordQuad9Block(domain: String) {
        val host = normalizeHost(domain) ?: return
        val now = clockMs()
        synchronized(lock) {
            if (isTemporarilyBypassedLocked(host, now)) return
            quad9Blocked[host] = now
        }
        for (listener in quad9Listeners) runCatching { listener(host) }
    }

    /** Returns true if Quad9 recently blocked [domain] (or a parent) and no RAM bypass is active. */
    fun isQuad9Blocked(domain: String?): Boolean {
        val host = normalizeHost(domain) ?: return false
        val now = clockMs()
        return synchronized(lock) {
            if (isTemporarilyBypassedLocked(host, now)) return@synchronized false
            matchesWithParents(quad9Blocked, host, QUAD9_BLOCK_TTL_MS, now)
        }
    }

    internal fun resetForTest(clock: () -> Long = { System.nanoTime() / 1_000_000L }) {
        synchronized(lock) {
            clockMs = clock
            sessionBlocked.clear()
            tempBypass.clear()
            quad9Blocked.clear()
        }
        cacheEvictors.clear()
        quad9Listeners.clear()
    }
}
