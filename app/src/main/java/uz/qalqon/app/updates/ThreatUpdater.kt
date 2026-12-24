package uz.qalqon.app.updates

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AppAllowlistUpdater.Status
import uz.qalqon.app.vpn.Quad9VpnService
import uz.qalqon.app.vpn.UnderlyingNetwork
import java.security.SecureRandom
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.TimeUnit

/**
 * Independent staggered scheduler for GitHub DNS/app allowlist updates.
 * The offline AI phishing model (`ai_model/`) is bundled inside the app
 * and updated exclusively through QALQON app releases.
 *
 * Anti-thundering-herd strategy:
 * - Each installation selects a random 12-hour phase (15 min .. 9 hours) combined with
 *   a 3-hour WorkManager flex window so devices spread checks smoothly across 12 hours.
 * - First-run missing-snapshot fetches apply a random 5..15 second delay.
 * - Offline checks are deferred without spamming via a WorkManager CONNECTED retry
 *   and jittered backoff (minimum 15s), plus a 15s per-feed automatic attempt floor.
 * - Manual checks apply progressive cooldowns (5 min -> 15 min -> 4 h) that reset
 *   after 4 hours of inactivity; DNS and app allowlists maintain independent failure
 *   cooldowns and honor HTTP Retry-After.
 * - Periodic workers skip feeds already checked within the last 6 hours (e.g. after manual or initial sync).
 */
object ThreatUpdater {
    const val LEGACY_WEEKLY_SYNC_WORK = "qalqon_weekly_db_sync"
    internal const val LEGACY_ALLOWLIST_PERIODIC_24H = "qalqon_allowlist_update_24h"
    internal const val ALLOWLIST_PERIODIC = "qalqon_allowlist_update_12h"
    internal const val ALLOWLIST_INITIAL = "qalqon_allowlist_update_first_v062"
    internal const val ALLOWLIST_OFFLINE_RETRY = "qalqon_allowlist_update_offline_retry"
    private const val PREFS_NAME = "qalqon_allowlist_sync"
    internal const val MANUAL_INTERVAL_MS = 5 * 60_000L
    internal val MANUAL_COOLDOWNS_MS = longArrayOf(
        5L * 60_000L,
        15L * 60_000L,
        4L * 60L * 60_000L
    )
    internal const val MANUAL_RESET_WINDOW_MS = 4L * 60L * 60_000L
    internal const val DEFERRED = "Feed in cooldown"
    internal const val OFFLINE = "No internet connection"

    internal const val PERIODIC_INTERVAL_HOURS = 12L
    internal const val PERIODIC_FLEX_HOURS = 3L
    internal const val MIN_PERIODIC_OFFSET_MIN = 15L
    internal const val MAX_PERIODIC_OFFSET_MIN = 9L * 60L // Spread 12h slots across 9h + 3h flex
    internal const val INITIAL_MIN_JITTER_SEC = 5L
    internal const val INITIAL_MAX_JITTER_SEC = 15L
    internal const val PERIODIC_FRESH_MS = 6L * 60L * 60L * 1000L
    internal const val MIN_AUTO_ATTEMPT_GAP_MS = 15_000L
    internal const val MIN_OFFLINE_RETRY_MS = 15_000L
    internal const val MAX_OFFLINE_RETRY_MS = 24L * 60L * 60_000L

    private val rng = SecureRandom()

    private fun prefs(c: Context) =
        c.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    internal fun randomLong(minInclusive: Long, maxInclusive: Long): Long {
        if (maxInclusive <= minInclusive) return minInclusive
        val span = maxInclusive - minInclusive + 1L
        val r = rng.nextLong() and Long.MAX_VALUE
        return minInclusive + (r % span)
    }

    /** Applies ±25% random jitter so retries across many devices never synchronize. */
    internal fun applyJitter(
        baseMillis: Long,
        jitterFactor: Double = 0.25,
        minFloorMs: Long = TimeUnit.SECONDS.toMillis(30)
    ): Long {
        if (baseMillis <= 0L) return 0L
        val spread = (baseMillis * jitterFactor).toLong().coerceAtLeast(1L)
        val delta = randomLong(-spread, spread)
        return (baseMillis + delta).coerceAtLeast(minFloorMs)
    }

    internal fun initialDelayMillis(): Long = randomLong(
        TimeUnit.SECONDS.toMillis(INITIAL_MIN_JITTER_SEC),
        TimeUnit.SECONDS.toMillis(INITIAL_MAX_JITTER_SEC)
    )

    internal fun periodicOffsetMinutes(c: Context): Long {
        val p = prefs(c)
        val stored = p.getLong("periodic_offset_min", -1L)
        if (stored in MIN_PERIODIC_OFFSET_MIN..MAX_PERIODIC_OFFSET_MIN) return stored
        val chosen = randomLong(MIN_PERIODIC_OFFSET_MIN, MAX_PERIODIC_OFFSET_MIN)
        p.edit().putLong("periodic_offset_min", chosen).apply()
        return chosen
    }

    internal fun isDnsInCooldown(c: Context): Boolean =
        System.currentTimeMillis() < prefs(c).getLong("dns_next_allowed_at", 0L)

    internal fun nextAllowedAt(c: Context, key: String): Long =
        prefs(c).getLong("${key}_next_allowed_at", 0L)

    internal fun retryAfterUntil(c: Context, key: String): Long =
        prefs(c).getLong("${key}_retry_after_until", 0L)

    internal fun isBlockedForCheck(
        nextAllowedAtMs: Long,
        retryAfterUntilMs: Long,
        manual: Boolean,
        now: Long
    ): Boolean = now < if (manual) retryAfterUntilMs else nextAllowedAtMs

    internal fun isFeedBlockedForCheck(
        c: Context,
        key: String,
        manual: Boolean,
        now: Long = System.currentTimeMillis()
    ): Boolean = isBlockedForCheck(nextAllowedAt(c, key), retryAfterUntil(c, key), manual, now)

    internal fun allFeedsDeferredForManualCheck(c: Context, now: Long = System.currentTimeMillis()): Boolean =
        isFeedBlockedForCheck(c, "dns", manual = true, now = now) &&
            isFeedBlockedForCheck(c, "browser", manual = true, now = now) &&
            isFeedBlockedForCheck(c, "messenger", manual = true, now = now)

    internal data class ManualCheckState(
        val lastAttemptMs: Long,
        val nextAllowedAtMs: Long,
        val streak: Int
    )

    internal fun manualCooldownForStreak(streak: Int): Long {
        val idx = (streak - 1).coerceIn(0, MANUAL_COOLDOWNS_MS.lastIndex)
        return MANUAL_COOLDOWNS_MS[idx]
    }

    internal fun manualWaitMillis(state: ManualCheckState, now: Long): Long {
        if (state.lastAttemptMs <= 0L || now < state.lastAttemptMs) return 0L
        val effectiveNextAllowed = if (state.nextAllowedAtMs > 0L) {
            state.nextAllowedAtMs
        } else {
            state.lastAttemptMs + MANUAL_INTERVAL_MS
        }
        val remaining = effectiveNextAllowed - now
        if (remaining <= 0L || remaining > MANUAL_COOLDOWNS_MS.last()) return 0L
        return remaining
    }

    internal fun manualWaitMillis(lastAttempt: Long, now: Long): Long =
        manualWaitMillis(ManualCheckState(lastAttempt, 0L, 1), now)

    internal fun nextManualCheckState(prev: ManualCheckState, now: Long): ManualCheckState {
        val withinResetWindow = prev.lastAttemptMs > 0L &&
            now >= prev.lastAttemptMs &&
            (now - prev.lastAttemptMs) < MANUAL_RESET_WINDOW_MS
        val nextStreak = if (withinResetWindow) {
            (prev.streak.coerceAtLeast(1) + 1).coerceAtMost(MANUAL_COOLDOWNS_MS.size)
        } else {
            1
        }
        val cooldown = manualCooldownForStreak(nextStreak)
        return ManualCheckState(
            lastAttemptMs = now,
            nextAllowedAtMs = now + cooldown,
            streak = nextStreak
        )
    }

    /** Reserve before network I/O, including failed attempts and Activity recreation. */
    @Synchronized internal fun reserveManualCheck(c: Context): Long {
        val p = prefs(c)
        val now = System.currentTimeMillis()
        val state = ManualCheckState(
            lastAttemptMs = p.getLong("manual_last_attempt", 0L),
            nextAllowedAtMs = p.getLong("manual_next_allowed_at", 0L),
            streak = p.getInt("manual_streak", 0)
        )
        val wait = manualWaitMillis(state, now)
        if (wait > 0L) return wait
        val next = nextManualCheckState(state, now)
        val committed = p.edit()
            .putLong("manual_last_attempt", next.lastAttemptMs)
            .putLong("manual_next_allowed_at", next.nextAllowedAtMs)
            .putInt("manual_streak", next.streak)
            .commit()
        return if (committed) 0L else (next.nextAllowedAtMs - now).coerceAtLeast(MANUAL_INTERVAL_MS)
    }

    internal fun evaluateActiveInternet(
        hasActiveNetwork: Boolean,
        activeIsVpn: Boolean,
        activeValidated: Boolean,
        hasPhysicalNetwork: Boolean,
        physicalValidated: Boolean
    ): Boolean {
        if (!hasActiveNetwork) return false
        if (!activeIsVpn) return activeValidated
        return if (hasPhysicalNetwork) physicalValidated else activeValidated
    }

    internal fun hasActiveInternet(c: Context): Boolean {
        val cm = c.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        return runCatching {
            val active = cm.activeNetwork
            val activeCaps = active?.let(cm::getNetworkCapabilities) ?: return@runCatching false
            val activeIsVpn = activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val activeValidated = activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (!activeIsVpn) {
                return@runCatching evaluateActiveInternet(
                    hasActiveNetwork = true,
                    activeIsVpn = false,
                    activeValidated = activeValidated,
                    hasPhysicalNetwork = false,
                    physicalValidated = false
                )
            }
            val physical = UnderlyingNetwork.selectedNetwork(cm)
            val physicalCaps = physical?.let(cm::getNetworkCapabilities)
            val physicalValidated = physicalCaps != null &&
                physicalCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                physicalCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = true,
                activeValidated = activeValidated,
                hasPhysicalNetwork = physicalCaps != null,
                physicalValidated = physicalValidated
            )
        }.getOrDefault(false)
    }

    internal fun autoAttemptWaitMillis(lastAttempt: Long, now: Long): Long {
        if (lastAttempt <= 0L || now < lastAttempt) return 0L
        return (MIN_AUTO_ATTEMPT_GAP_MS - (now - lastAttempt)).coerceAtLeast(0L)
    }

    @Synchronized internal fun tryReserveAutoAttempt(c: Context, prefix: String): Boolean {
        val p = prefs(c)
        val now = System.currentTimeMillis()
        val key = "${prefix}_last_auto_attempt"
        if (autoAttemptWaitMillis(p.getLong(key, 0L), now) > 0L) return false
        return p.edit().putLong(key, now).commit()
    }

    internal fun offlineRetryDelayMillis(deferCount: Int): Long {
        val baseMs = when (deferCount) {
            1 -> TimeUnit.SECONDS.toMillis(30)
            2 -> TimeUnit.MINUTES.toMillis(2)
            3 -> TimeUnit.MINUTES.toMillis(5)
            4 -> TimeUnit.MINUTES.toMillis(15)
            5 -> TimeUnit.MINUTES.toMillis(30)
            6 -> TimeUnit.HOURS.toMillis(1)
            7 -> TimeUnit.HOURS.toMillis(3)
            8 -> TimeUnit.HOURS.toMillis(6)
            9 -> TimeUnit.HOURS.toMillis(12)
            else -> TimeUnit.HOURS.toMillis(24)
        }
        return applyJitter(baseMs, minFloorMs = MIN_OFFLINE_RETRY_MS)
            .coerceIn(MIN_OFFLINE_RETRY_MS, MAX_OFFLINE_RETRY_MS)
    }

    internal fun recordOfflineDeferral(c: Context): Long {
        val p = prefs(c)
        val count = p.getInt("offline_defer_count", 0) + 1
        p.edit().putInt("offline_defer_count", count).apply()
        return offlineRetryDelayMillis(count)
    }

    internal fun clearOfflineDeferrals(c: Context) {
        prefs(c).edit().remove("offline_defer_count").apply()
    }

    internal fun scheduleOfflineRetry(c: Context, delayMs: Long, policy: ExistingWorkPolicy) {
        if (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c)) return
        val boundedDelay = delayMs.coerceIn(MIN_OFFLINE_RETRY_MS, MAX_OFFLINE_RETRY_MS)
        val connected = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        WorkManager.getInstance(c.applicationContext).enqueueUniqueWork(
            ALLOWLIST_OFFLINE_RETRY,
            policy,
            OneTimeWorkRequestBuilder<AllowlistUpdateWorker>()
                .setInputData(workDataOf("is_offline_retry" to true))
                .setConstraints(connected)
                .setInitialDelay(boundedDelay, TimeUnit.MILLISECONDS)
                .build()
        )
    }

    internal fun nextRetryDelayMillis(c: Context): Long {
        val now = System.currentTimeMillis()
        val dnsNext = if (!AllowlistUpdater.hasValidSnapshot(c))
            (prefs(c).getLong("dns_next_allowed_at", 0L) - now).coerceAtLeast(0L) else Long.MAX_VALUE
        val appNext = AppAllowlistUpdater.nextRetryDelayMillis(c, now)
        val soonest = minOf(dnsNext, appNext)
        return if (soonest == Long.MAX_VALUE) 0L else soonest
    }

    internal fun cooldownMillis(failCount: Int, missingRemote: Boolean, retryAfterSec: Long = 0L): Long {
        val hours = if (missingRemote) {
            when (failCount) {
                1 -> 6L
                2 -> 24L
                3 -> 72L
                else -> 168L
            }
        } else {
            when (failCount) {
                1 -> 1L
                2 -> 3L
                3 -> 6L
                4 -> 12L
                else -> 24L
            }
        }
        val base = TimeUnit.HOURS.toMillis(hours)
        val serverHint = if (retryAfterSec > 0L) TimeUnit.SECONDS.toMillis(retryAfterSec.coerceAtMost(48L * 3600L)) else 0L
        return maxOf(base, serverHint)
    }

    internal fun recordFeedResult(
        c: Context,
        prefix: String,
        failed: Boolean,
        missingRemote: Boolean,
        retryAfterSec: Long = 0L
    ): Long {
        val p = prefs(c)
        if (!failed) {
            p.edit()
                .remove("${prefix}_fail_count")
                .remove("${prefix}_next_allowed_at")
                .remove("${prefix}_retry_after_until")
                .remove("allowlist_fail_count")
                .remove("allowlist_next_allowed_at")
                .apply()
            return 0L
        }
        val now = System.currentTimeMillis()
        val count = p.getInt("${prefix}_fail_count", 0) + 1
        val waitMs = retryDelayMillis(count, missingRemote, retryAfterSec)
        val editor = p.edit()
            .putInt("${prefix}_fail_count", count)
            .putLong("${prefix}_next_allowed_at", now + waitMs)
        if (retryAfterSec > 0L) {
            editor.putLong(
                "${prefix}_retry_after_until",
                now + TimeUnit.SECONDS.toMillis(retryAfterSec.coerceIn(0L, 48L * 3600L))
            )
        } else {
            editor.remove("${prefix}_retry_after_until")
        }
        editor.apply()
        return waitMs
    }

    internal fun retryAfterSeconds(header: String?, now: Long): Long {
        val value = header?.trim() ?: return 0L
        val seconds = value.toLongOrNull() ?: runCatching {
            val date = ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME)
            (date.toInstant().toEpochMilli() - now + 999L) / 1000L
        }.getOrDefault(0L)
        return seconds.coerceIn(0L, 48L * 3600L)
    }

    internal fun retryDelayMillis(count: Int, missingRemote: Boolean, retryAfterSec: Long): Long =
        maxOf(applyJitter(cooldownMillis(count, missingRemote, retryAfterSec)),
            TimeUnit.SECONDS.toMillis(retryAfterSec.coerceIn(0L, 48L * 3600L)))

    internal fun scheduleInitialRetry(c: Context, delayMs: Long, policy: ExistingWorkPolicy) {
        if (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c)) return
        val boundedDelay = delayMs.coerceIn(
            TimeUnit.SECONDS.toMillis(INITIAL_MIN_JITTER_SEC),
            TimeUnit.DAYS.toMillis(7)
        )
        val initialNetwork = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        WorkManager.getInstance(c.applicationContext).enqueueUniqueWork(
            ALLOWLIST_INITIAL,
            policy,
            OneTimeWorkRequestBuilder<AllowlistUpdateWorker>()
                .setInputData(workDataOf("is_initial" to true))
                .setConstraints(initialNetwork)
                .setInitialDelay(boundedDelay, TimeUnit.MILLISECONDS)
                .build()
        )
    }

    fun schedule(c: Context) {
        val wm = WorkManager.getInstance(c.applicationContext)
        // Cancel obsolete threat-DB and scan workers from earlier app releases.
        wm.cancelUniqueWork(LEGACY_WEEKLY_SYNC_WORK)
        wm.cancelUniqueWork("qalqon_threat_update_6h")
        wm.cancelUniqueWork("qalqon_threat_update_24h")
        wm.cancelUniqueWork("qalqon_threat_update_first")
        wm.cancelUniqueWork("qalqon_threat_update_first_v062")
        wm.cancelUniqueWork("qalqon_allowlist_update_first")
        wm.cancelUniqueWork(LEGACY_ALLOWLIST_PERIODIC_24H)
        wm.cancelUniqueWork("qalqon_manual_device_scan")
        wm.cancelUniqueWork("qalqon_post_install_scan_queue")
        wm.cancelUniqueWork("qalqon_app_scan_12h")
        wm.cancelUniqueWork("qalqon_app_scan_once")
        wm.cancelUniqueWork("qalqon_app_scan_first")
        wm.cancelUniqueWork("qalqon_scan_after_threat_update")

        if (!Prefs.accepted(c) || Prefs.isPaused(c) || !Prefs.autoUpdates(c)) {
            wm.cancelUniqueWork(ALLOWLIST_PERIODIC)
            wm.cancelUniqueWork(ALLOWLIST_INITIAL)
            wm.cancelUniqueWork(ALLOWLIST_OFFLINE_RETRY)
            return
        }

        val allowlistConstraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .setRequiresBatteryNotLow(true)
            .build()
        // Random per-device 12h slot (15 min..9 h) + 3-hour flex window spreads fleet traffic across 12 h.
        val offsetMinutes = periodicOffsetMinutes(c)
        wm.enqueueUniquePeriodicWork(
            ALLOWLIST_PERIODIC,
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<AllowlistUpdateWorker>(
                PERIODIC_INTERVAL_HOURS, TimeUnit.HOURS,
                PERIODIC_FLEX_HOURS, TimeUnit.HOURS
            )
                .setConstraints(allowlistConstraints)
                .setInitialDelay(offsetMinutes, TimeUnit.MINUTES)
                .build()
        )

        if (!AllowlistUpdater.hasValidSnapshot(c) || !AppAllowlistUpdater.hasValidSnapshot(c)) {
            val jitter = initialDelayMillis()
            scheduleInitialRetry(c, maxOf(jitter, nextRetryDelayMillis(c)), ExistingWorkPolicy.KEEP)
        }
    }

    /** An updated routing list also takes effect when the requesting Activity has closed. */
    internal fun refreshAppList(c: Context, manual: Boolean = false): Set<Status> {
        val before = AppAllowlistUpdater.active(c)
        val result = AppAllowlistUpdater.checkNow(c, manual)
        if (Status.UPDATED in result && (Quad9VpnService.isRunning || Quad9VpnService.isStarting) &&
            Prefs.vpnAllowed(c) && !Prefs.isPaused(c)) {
            @Suppress("DEPRECATION")
            val installed = runCatching { c.packageManager.getInstalledApplications(0).map { it.packageName } }
                .getOrElse { return result }
            if (before.installed(installed) != AppAllowlistUpdater.active(c).installed(installed)) {
                runCatching { c.startService(Intent(c, Quad9VpnService::class.java)
                    .setAction(Quad9VpnService.ACTION_RECONFIGURE)
                    .putExtra(Quad9VpnService.EXTRA_REASON, "app_allowlist_update")) }
            }
        }
        return result
    }
}

/** Staggered worker for DNS and VPN-app allowlists with per-feed jittered cooldowns. */
class AllowlistUpdateWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
    override fun doWork(): Result {
        val ctx = applicationContext
        if (!Prefs.accepted(ctx) || Prefs.isPaused(ctx) || !Prefs.autoUpdates(ctx)) {
            return Result.success()
        }
        val isInitial = inputData.getBoolean("is_initial", false)
        val isOfflineRetry = inputData.getBoolean("is_offline_retry", false)
        if (!ThreatUpdater.hasActiveInternet(ctx)) {
            val delay = ThreatUpdater.recordOfflineDeferral(ctx)
            val policy = if (isOfflineRetry) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.KEEP
            ThreatUpdater.scheduleOfflineRetry(ctx, delay, policy)
            return Result.success()
        }
        val dnsResult = AllowlistUpdater.checkNow(ctx)
        if (isStopped) return Result.success()
        if (dnsResult == ThreatUpdater.OFFLINE) {
            val delay = ThreatUpdater.recordOfflineDeferral(ctx)
            val policy = if (isOfflineRetry) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.KEEP
            ThreatUpdater.scheduleOfflineRetry(ctx, delay, policy)
            return Result.success()
        }
        val appResult = ThreatUpdater.refreshAppList(ctx)
        if (isStopped) return Result.success()
        if (Status.OFFLINE in appResult) {
            val delay = ThreatUpdater.recordOfflineDeferral(ctx)
            val policy = if (isOfflineRetry) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.KEEP
            ThreatUpdater.scheduleOfflineRetry(ctx, delay, policy)
            return Result.success()
        }
        ThreatUpdater.clearOfflineDeferrals(ctx)
        val next = ThreatUpdater.nextRetryDelayMillis(ctx)
        if (next > 0L && !isStopped) {
            val policy = if (isInitial) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.KEEP
            ThreatUpdater.scheduleInitialRetry(ctx, next, policy)
        }
        return Result.success()
    }
}
