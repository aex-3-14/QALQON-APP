package uz.qalqon.app.updates

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.TimeUnit

class ThreatUpdaterJitterTest {
    @Test fun manualCooldownCoversFailuresAndExpiresAtFiveMinutes() {
        val start = 1_000_000L
        assertEquals(0L, ThreatUpdater.manualWaitMillis(0L, start))
        assertEquals(300_000L, ThreatUpdater.manualWaitMillis(start, start))
        assertEquals(1L, ThreatUpdater.manualWaitMillis(start, start + 299_999L))
        assertEquals(0L, ThreatUpdater.manualWaitMillis(start, start + 300_000L))
        assertEquals(0L, ThreatUpdater.manualWaitMillis(start, start - 1))
    }

    @Test fun retryAfterAcceptsDeltaSecondsAndHttpDates() {
        assertEquals(3600L, ThreatUpdater.retryAfterSeconds("3600", 0L))
        assertEquals(1L, ThreatUpdater.retryAfterSeconds("Thu, 1 Jan 1970 00:00:02 GMT", 1500L))
        assertEquals(0L, ThreatUpdater.retryAfterSeconds("invalid", 0L))
    }

    @Test fun negativeJitterCannotShortenServerBackoff() {
        repeat(64) {
            assertTrue(ThreatUpdater.retryDelayMillis(1, false, 7200L) >= 7_200_000L)
        }
    }


    @Test
    fun cooldownScalesForTransientAndMissingRemoteAndHonorsRetryAfter() {
        assertEquals(TimeUnit.HOURS.toMillis(1), ThreatUpdater.cooldownMillis(1, missingRemote = false))
        assertEquals(TimeUnit.HOURS.toMillis(24), ThreatUpdater.cooldownMillis(5, missingRemote = false))
        assertEquals(TimeUnit.HOURS.toMillis(6), ThreatUpdater.cooldownMillis(1, missingRemote = true))
        assertEquals(TimeUnit.HOURS.toMillis(168), ThreatUpdater.cooldownMillis(4, missingRemote = true))

        // Retry-After larger than base cooldown overrides base, capped at 48h.
        assertEquals(
            TimeUnit.HOURS.toMillis(4),
            ThreatUpdater.cooldownMillis(1, missingRemote = false, retryAfterSec = 4L * 3600L)
        )
        assertEquals(
            TimeUnit.HOURS.toMillis(48),
            ThreatUpdater.cooldownMillis(1, missingRemote = false, retryAfterSec = 999L * 3600L)
        )
    }

    @Test
    fun jitterStaysWithinBoundsAndSpreadsRequestsAcrossDevices() {
        val base = TimeUnit.HOURS.toMillis(1)
        val minExpected = (base * 0.75).toLong()
        val maxExpected = (base * 1.25).toLong()
        val samples = HashSet<Long>()
        repeat(64) {
            val v = ThreatUpdater.applyJitter(base)
            assertTrue("Expected $v in $minExpected..$maxExpected", v in minExpected..maxExpected)
            samples.add(v)
        }
        assertTrue("Expected distinct jittered values, got ${samples.size}", samples.size > 20)
    }

    @Test
    fun randomLongRespectsInclusiveRange() {
        repeat(100) {
            val v = ThreatUpdater.randomLong(15L, 1200L)
            assertTrue("Out of bounds: $v", v in 15L..1200L)
        }
        assertEquals(42L, ThreatUpdater.randomLong(42L, 42L))
    }

    @Test
    fun manualCooldownEscalates5m15m4hAndResetsAfterQuietWindow() {
        val fiveMin = 5L * 60_000L
        val fifteenMin = 15L * 60_000L
        val fourHours = 4L * 60L * 60_000L

        val t0 = 10_000_000L
        val empty = ThreatUpdater.ManualCheckState(0L, 0L, 0)
        assertEquals(0L, ThreatUpdater.manualWaitMillis(empty, t0))

        // 1st manual check -> 5 min cooldown.
        val s1 = ThreatUpdater.nextManualCheckState(empty, t0)
        assertEquals(1, s1.streak)
        assertEquals(t0 + fiveMin, s1.nextAllowedAtMs)
        assertEquals(fiveMin, ThreatUpdater.manualWaitMillis(s1, t0))
        assertEquals(fiveMin - 100L, ThreatUpdater.manualWaitMillis(s1, t0 + 100L))
        assertEquals(1L, ThreatUpdater.manualWaitMillis(s1, t0 + fiveMin - 1L))
        assertEquals(0L, ThreatUpdater.manualWaitMillis(s1, t0 + fiveMin))

        // 2nd manual check when 5 min expires -> 15 min cooldown.
        val t1 = t0 + fiveMin
        val s2 = ThreatUpdater.nextManualCheckState(s1, t1)
        assertEquals(2, s2.streak)
        assertEquals(t1 + fifteenMin, s2.nextAllowedAtMs)
        assertEquals(fifteenMin, ThreatUpdater.manualWaitMillis(s2, t1))
        assertEquals(1L, ThreatUpdater.manualWaitMillis(s2, t1 + fifteenMin - 1L))
        assertEquals(0L, ThreatUpdater.manualWaitMillis(s2, t1 + fifteenMin))

        // 3rd manual check when 15 min expires -> 4 h cooldown (and caps at tier 3).
        val t2 = t1 + fifteenMin
        val s3 = ThreatUpdater.nextManualCheckState(s2, t2)
        assertEquals(3, s3.streak)
        assertEquals(t2 + fourHours, s3.nextAllowedAtMs)
        assertEquals(fourHours, ThreatUpdater.manualWaitMillis(s3, t2))
        assertEquals(1L, ThreatUpdater.manualWaitMillis(s3, t2 + fourHours - 1L))
        assertEquals(0L, ThreatUpdater.manualWaitMillis(s3, t2 + fourHours))

        // 4th manual check after >= 4h quiet window resets streak back to 5 min.
        val t3 = t2 + fourHours
        val s4 = ThreatUpdater.nextManualCheckState(s3, t3)
        assertEquals(1, s4.streak)
        assertEquals(t3 + fiveMin, s4.nextAllowedAtMs)

        // Clock rollback does not lock out user and resets streak cleanly.
        assertEquals(0L, ThreatUpdater.manualWaitMillis(s3, t2 - 1L))
        val sRollback = ThreatUpdater.nextManualCheckState(s3, t2 - 1L)
        assertEquals(1, sRollback.streak)

        // Legacy persisted state without nextAllowedAtMs/streak still enforces 5 min and escalates to 15 min.
        val legacy = ThreatUpdater.ManualCheckState(lastAttemptMs = t0, nextAllowedAtMs = 0L, streak = 0)
        assertEquals(fiveMin - 1000L, ThreatUpdater.manualWaitMillis(legacy, t0 + 1000L))
        val sLegacyNext = ThreatUpdater.nextManualCheckState(legacy, t0 + fiveMin)
        assertEquals(2, sLegacyNext.streak)
        assertEquals(fifteenMin, sLegacyNext.nextAllowedAtMs - (t0 + fiveMin))
    }

    @Test
    fun initialRunDelayIsRandomWithinFifteenSeconds() {
        val samples = HashSet<Long>()
        repeat(100) {
            val delay = ThreatUpdater.initialDelayMillis()
            assertTrue("Expected $delay in 5000..15000", delay in 5_000L..15_000L)
            samples.add(delay)
        }
        assertTrue("Expected distinct jittered delays, got ${samples.size}", samples.size > 20)
    }

    @Test
    fun periodicScheduleIsTwelveHoursWithConsistentFreshnessWindow() {
        assertEquals(12L, ThreatUpdater.PERIODIC_INTERVAL_HOURS)
        assertEquals(3L, ThreatUpdater.PERIODIC_FLEX_HOURS)
        assertEquals(
            12L * 60L,
            ThreatUpdater.MAX_PERIODIC_OFFSET_MIN + ThreatUpdater.PERIODIC_FLEX_HOURS * 60L
        )
        val minConsecutiveFlexGapMs = TimeUnit.HOURS.toMillis(
            ThreatUpdater.PERIODIC_INTERVAL_HOURS - ThreatUpdater.PERIODIC_FLEX_HOURS
        )
        assertTrue(
            "PERIODIC_FRESH_MS (${ThreatUpdater.PERIODIC_FRESH_MS}) must be < min flex gap ($minConsecutiveFlexGapMs)",
            ThreatUpdater.PERIODIC_FRESH_MS < minConsecutiveFlexGapMs
        )
    }

    @Test
    fun offlineRetryBackoffPreventsRapidSpamAndScalesBoundedly() {
        val expectedBases = mapOf(
            1 to TimeUnit.SECONDS.toMillis(30),
            2 to TimeUnit.MINUTES.toMillis(2),
            3 to TimeUnit.MINUTES.toMillis(5),
            4 to TimeUnit.MINUTES.toMillis(15),
            5 to TimeUnit.MINUTES.toMillis(30),
            6 to TimeUnit.HOURS.toMillis(1),
            7 to TimeUnit.HOURS.toMillis(3),
            8 to TimeUnit.HOURS.toMillis(6),
            9 to TimeUnit.HOURS.toMillis(12),
            10 to TimeUnit.HOURS.toMillis(24),
            11 to TimeUnit.HOURS.toMillis(24)
        )
        for ((deferCount, base) in expectedBases) {
            val minBound = maxOf(ThreatUpdater.MIN_OFFLINE_RETRY_MS, (base * 0.75).toLong())
            val maxBound = minOf(ThreatUpdater.MAX_OFFLINE_RETRY_MS, (base * 1.25).toLong())
            repeat(64) {
                val delay = ThreatUpdater.offlineRetryDelayMillis(deferCount)
                assertTrue("Expected delay >= 15s (no 100-200ms spam), got $delay", delay >= 15_000L)
                assertTrue("Expected delay <= 24h, got $delay", delay <= ThreatUpdater.MAX_OFFLINE_RETRY_MS)
                assertTrue("Expected $delay in $minBound..$maxBound for deferCount=$deferCount", delay in minBound..maxBound)
            }
        }
    }

    @Test
    fun autoAttemptGuardPreventsSubSecondSpamAndAllowsAfterFloor() {
        val start = 5_000_000L
        assertEquals(0L, ThreatUpdater.autoAttemptWaitMillis(0L, start))
        assertTrue(ThreatUpdater.autoAttemptWaitMillis(start, start + 100L) > 0L)
        assertTrue(ThreatUpdater.autoAttemptWaitMillis(start, start + 200L) > 0L)
        assertEquals(1L, ThreatUpdater.autoAttemptWaitMillis(start, start + ThreatUpdater.MIN_AUTO_ATTEMPT_GAP_MS - 1L))
        assertEquals(0L, ThreatUpdater.autoAttemptWaitMillis(start, start + ThreatUpdater.MIN_AUTO_ATTEMPT_GAP_MS))
        assertEquals(0L, ThreatUpdater.autoAttemptWaitMillis(start, start - 1L))
    }

    @Test
    fun manualChecksBypassGenericCooldownButHonorRetryAfter() {
        val now = 10_000_000L
        val genericUntil = now + TimeUnit.HOURS.toMillis(1)
        val retryAfterUntil = now + TimeUnit.MINUTES.toMillis(10)

        assertTrue(ThreatUpdater.isBlockedForCheck(genericUntil, 0L, manual = false, now = now))
        assertFalse(ThreatUpdater.isBlockedForCheck(genericUntil, 0L, manual = false, now = genericUntil))

        assertFalse(ThreatUpdater.isBlockedForCheck(genericUntil, 0L, manual = true, now = now))
        assertFalse(ThreatUpdater.isBlockedForCheck(genericUntil, now, manual = true, now = now))
        assertTrue(ThreatUpdater.isBlockedForCheck(genericUntil, retryAfterUntil, manual = true, now = now))
        assertFalse(ThreatUpdater.isBlockedForCheck(genericUntil, retryAfterUntil, manual = true, now = retryAfterUntil))
    }

    @Test
    fun activeInternetEvaluationDoesNotFallbackForNonVpnUnvalidatedNetwork() {
        assertFalse(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = false,
                activeIsVpn = false,
                activeValidated = false,
                hasPhysicalNetwork = true,
                physicalValidated = true
            )
        )
        assertFalse(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = false,
                activeValidated = false,
                hasPhysicalNetwork = true,
                physicalValidated = true
            )
        )
        assertTrue(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = false,
                activeValidated = true,
                hasPhysicalNetwork = false,
                physicalValidated = false
            )
        )
        assertFalse(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = true,
                activeValidated = true,
                hasPhysicalNetwork = true,
                physicalValidated = false
            )
        )
        assertTrue(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = true,
                activeValidated = false,
                hasPhysicalNetwork = true,
                physicalValidated = true
            )
        )
        assertTrue(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = true,
                activeValidated = true,
                hasPhysicalNetwork = false,
                physicalValidated = false
            )
        )
        assertFalse(
            ThreatUpdater.evaluateActiveInternet(
                hasActiveNetwork = true,
                activeIsVpn = true,
                activeValidated = false,
                hasPhysicalNetwork = false,
                physicalValidated = false
            )
        )
    }
}
