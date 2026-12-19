package uz.qalqon.app.vpn

import android.content.Context
import uz.qalqon.app.core.DebugLog
import java.util.LinkedHashMap

/** Debug-build VPN denial logger with deduplicated per-domain and per-destination diagnostics. */
internal class VpnDenialLogger {
    private val denialLogLock = Any()
    private data class DenialLogState(var lastLoggedAt: Long, var suppressed: Int = 0)
    private val debugDenialDedup = object : LinkedHashMap<String, DenialLogState>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DenialLogState>?): Boolean = size > 128
    }

    fun reset() {
        synchronized(denialLogLock) { debugDenialDedup.clear() }
    }

    private fun shouldEmitDebugDenialLog(kind: String, key: String, now: Long): Int? {
        val cacheKey = "$kind:$key"
        synchronized(denialLogLock) {
            val existing = debugDenialDedup[cacheKey]
            if (existing == null) {
                debugDenialDedup[cacheKey] = DenialLogState(now, 0)
                return 0
            }
            if (now - existing.lastLoggedAt < 15_000L) {
                existing.suppressed++
                return null
            }
            val priorSuppressed = existing.suppressed
            existing.lastLoggedAt = now
            existing.suppressed = 0
            return priorSuppressed
        }
    }

    fun logAllowlistBlock(
        context: Context,
        packet: PacketCodec.Request,
        @Suppress("UNUSED_PARAMETER") deniedCount: Long
    ) {
        val now = System.currentTimeMillis()
        val domain = PacketCodec.domain(packet.request).orEmpty().take(160)
        val suppressed = shouldEmitDebugDenialLog("ALLOWLIST", domain, now)
        if (suppressed != null) {
            val suffix = if (suppressed > 0) " (+$suppressed repeats suppressed)" else ""
            DebugLog.info(context, "DNSPolicy", "Denied non-allowlisted DNS name: $domain$suffix")
        }
    }

    fun logAiBlock(
        context: Context,
        packet: PacketCodec.Request,
        fromCname: Boolean,
        matchedCname: String?,
        reason: String,
        @Suppress("UNUSED_PARAMETER") categoryCount: Long
    ) {
        val now = System.currentTimeMillis()
        val domain = PacketCodec.domain(packet.request).orEmpty().take(160)
        val cnameNote = if (fromCname && !matchedCname.isNullOrBlank()) {
            " (cname=${matchedCname.take(160)})"
        } else ""
        val suppressed = shouldEmitDebugDenialLog(if (fromCname) "CNAME" else "AI", "$domain$cnameNote", now)
        if (suppressed != null) {
            val suffix = if (suppressed > 0) " (+$suppressed repeats suppressed)" else ""
            DebugLog.info(context, "DNSPolicy", "$reason: $domain$cnameNote$suffix")
        }
    }

    fun logSessionBlock(
        context: Context,
        packet: PacketCodec.Request,
        matchedRule: String?,
        appLabelProvider: () -> String,
        reason: String,
        @Suppress("UNUSED_PARAMETER") sessionCount: Long
    ) {
        val now = System.currentTimeMillis()
        val domain = PacketCodec.domain(packet.request).orEmpty().take(160)
        val ruleNote = if (!matchedRule.isNullOrBlank() && matchedRule != domain) {
            " (rule=${matchedRule.take(160)})"
        } else ""
        val suppressed = shouldEmitDebugDenialLog("SESSION", "$domain$ruleNote", now)
        if (suppressed != null) {
            val app = runCatching { appLabelProvider() }.getOrDefault("unknown").ifBlank { "unknown" }
            val suffix = if (suppressed > 0) " (+$suppressed repeats suppressed)" else ""
            DebugLog.info(context, "DNSPolicy", "$reason: $domain$ruleNote app=$app$suffix")
        }
    }

    fun logBypassReject(context: Context, packet: ByteArray, length: Int) {
        val dest = ResolverBypassRoutes.describeDestination(packet, length) ?: "unknown"
        val suppressed = shouldEmitDebugDenialLog("BYPASS", dest, System.currentTimeMillis())
        if (suppressed != null) {
            val suffix = if (suppressed > 0) " (+$suppressed repeats suppressed)" else ""
            DebugLog.info(context, "DNSPolicy", "Rejected dedicated resolver bypass: $dest$suffix")
        }
    }
}
