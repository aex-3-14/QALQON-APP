package uz.qalqon.app.security

import android.app.ActivityManager
import android.content.Context
import uz.qalqon.app.core.DebugLog

/**
 * Evaluates system RAM and JVM heap headroom before starting a memory-intensive detailed scan.
 */
internal object ScanMemoryGuard {
    const val MIN_SYSTEM_AVAIL_BYTES = 128L * 1024 * 1024
    const val LOW_RAM_MIN_SYSTEM_AVAIL_BYTES = 64L * 1024 * 1024
    const val MIN_HEAP_HEADROOM_BYTES = 48L * 1024 * 1024
    const val LOW_RAM_MIN_HEAP_HEADROOM_BYTES = 24L * 1024 * 1024
    const val CRITICAL_HEAP_USED_PERCENT = 85

    data class Snapshot(
        val systemAvailBytes: Long,
        val systemThresholdBytes: Long,
        val systemLowMemory: Boolean,
        val isLowRamDevice: Boolean,
        val heapUsedBytes: Long,
        val heapMaxBytes: Long
    )

    data class Assessment(
        val allowDetailedScan: Boolean,
        val criticalMemory: Boolean,
        val reason: String
    )

    private fun mb(bytes: Long): Long = bytes / (1024L * 1024L)

    fun evaluate(snapshot: Snapshot): Assessment {
        if (snapshot.systemLowMemory) {
            return Assessment(
                allowDetailedScan = false,
                criticalMemory = true,
                reason = "Android reported low system memory"
            )
        }
        if (snapshot.systemThresholdBytes > 0L &&
            snapshot.systemAvailBytes >= 0L &&
            snapshot.systemAvailBytes <= snapshot.systemThresholdBytes
        ) {
            return Assessment(
                allowDetailedScan = false,
                criticalMemory = true,
                reason = "Available system RAM (${mb(snapshot.systemAvailBytes)} MB) is at or below OS low-memory threshold (${mb(snapshot.systemThresholdBytes)} MB)"
            )
        }
        val minSystemAvail = if (snapshot.isLowRamDevice) LOW_RAM_MIN_SYSTEM_AVAIL_BYTES else MIN_SYSTEM_AVAIL_BYTES
        if (snapshot.systemAvailBytes >= 0L && snapshot.systemAvailBytes < minSystemAvail) {
            return Assessment(
                allowDetailedScan = false,
                criticalMemory = true,
                reason = "Available system RAM (${mb(snapshot.systemAvailBytes)} MB) is below critical threshold (${mb(minSystemAvail)} MB)"
            )
        }
        if (snapshot.heapMaxBytes > 0L && snapshot.heapMaxBytes != Long.MAX_VALUE) {
            val used = snapshot.heapUsedBytes.coerceIn(0L, snapshot.heapMaxBytes)
            val headroom = snapshot.heapMaxBytes - used
            val minHeadroom = if (snapshot.isLowRamDevice) LOW_RAM_MIN_HEAP_HEADROOM_BYTES else MIN_HEAP_HEADROOM_BYTES
            val usedPercent = ((used.toDouble() / snapshot.heapMaxBytes.toDouble()) * 100.0).toInt()
            if (usedPercent >= CRITICAL_HEAP_USED_PERCENT || headroom < minHeadroom) {
                return Assessment(
                    allowDetailedScan = false,
                    criticalMemory = true,
                    reason = "JVM heap headroom (${mb(headroom)} MB, $usedPercent% used) is below critical threshold (${mb(minHeadroom)} MB)"
                )
            }
        }
        return Assessment(allowDetailedScan = true, criticalMemory = false, reason = "")
    }

    fun checkForDetailedScan(c: Context): Assessment {
        val am = runCatching { c.getSystemService(ActivityManager::class.java) }.getOrNull()
        val mi = ActivityManager.MemoryInfo()
        val hasMemoryInfo = if (am != null) {
            runCatching {
                am.getMemoryInfo(mi)
                mi.totalMem > 0L || mi.availMem > 0L || mi.lowMemory
            }.getOrDefault(false)
        } else false
        val isLowRamDevice = runCatching { am?.isLowRamDevice == true }.getOrDefault(false)
        val rt = Runtime.getRuntime()
        val heapMax = rt.maxMemory()
        val heapUsed = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)
        val snapshot = Snapshot(
            systemAvailBytes = if (hasMemoryInfo) mi.availMem else -1L,
            systemThresholdBytes = if (hasMemoryInfo) mi.threshold else -1L,
            systemLowMemory = if (hasMemoryInfo) mi.lowMemory else false,
            isLowRamDevice = isLowRamDevice,
            heapUsedBytes = heapUsed,
            heapMaxBytes = heapMax
        )
        val assessment = evaluate(snapshot)
        if (assessment.criticalMemory) {
            runCatching {
                DebugLog.info(c, "ScanMemory", "Detailed scan blocked: ${assessment.reason}")
            }
        }
        return assessment
    }
}
