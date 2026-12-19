package uz.qalqon.app.vpn

import android.content.Context
import uz.qalqon.app.core.DebugLog
import java.util.concurrent.atomic.AtomicLong

/** Release VPN denial logger: emits only 15s rate-limited aggregate counts and never logs domains/IPs. */
internal class VpnDenialLogger {
    private val lastAllowlistLogAt = AtomicLong(0L)
    private val lastAiLogAt = AtomicLong(0L)
    private val lastCnameLogAt = AtomicLong(0L)
    private val lastSessionLogAt = AtomicLong(0L)

    fun reset() {
        lastAllowlistLogAt.set(0L)
        lastAiLogAt.set(0L)
        lastCnameLogAt.set(0L)
        lastSessionLogAt.set(0L)
    }

    fun logAllowlistBlock(
        context: Context,
        @Suppress("UNUSED_PARAMETER") packet: PacketCodec.Request,
        deniedCount: Long
    ) {
        val now = System.currentTimeMillis()
        val prev = lastAllowlistLogAt.get()
        if (now - prev >= 15_000L && lastAllowlistLogAt.compareAndSet(prev, now)) {
            DebugLog.info(context, "DNSPolicy", "Denied non-allowlisted DNS query (total=$deniedCount)")
        }
    }

    fun logAiBlock(
        context: Context,
        @Suppress("UNUSED_PARAMETER") packet: PacketCodec.Request,
        fromCname: Boolean,
        @Suppress("UNUSED_PARAMETER") matchedCname: String?,
        reason: String,
        categoryCount: Long
    ) {
        val now = System.currentTimeMillis()
        val stampRef = if (fromCname) lastCnameLogAt else lastAiLogAt
        val prev = stampRef.get()
        if (now - prev >= 15_000L && stampRef.compareAndSet(prev, now)) {
            DebugLog.info(context, "DNSPolicy", "$reason (total=$categoryCount)")
        }
    }

    fun logSessionBlock(
        context: Context,
        @Suppress("UNUSED_PARAMETER") packet: PacketCodec.Request,
        @Suppress("UNUSED_PARAMETER") matchedRule: String?,
        @Suppress("UNUSED_PARAMETER") appLabelProvider: () -> String,
        reason: String,
        sessionCount: Long
    ) {
        val now = System.currentTimeMillis()
        val prev = lastSessionLogAt.get()
        if (now - prev >= 15_000L && lastSessionLogAt.compareAndSet(prev, now)) {
            DebugLog.info(context, "DNSPolicy", "$reason (total=$sessionCount)")
        }
    }

    fun logBypassReject(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") packet: ByteArray,
        @Suppress("UNUSED_PARAMETER") length: Int
    ) {}
}
