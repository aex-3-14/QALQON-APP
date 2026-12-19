package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallGuardDismissTrackerTest {

    @Test
    fun suppressesDuplicateEventsForSameWindowDuringInFlightCooldown() {
        val tracker = InstallGuardService.DismissTracker(inFlightMs = 350L, maxRecheckAttempts = 3)
        tracker.recordDismiss(nowElapsedMs = 1_000L, nowUptimeMs = 500L, windowId = 42, fromRecheck = false)

        assertTrue(tracker.hasInFlightDismiss(1_200L))
        assertEquals(150L, tracker.remainingInFlightMs(1_200L))
        // Stale event emitted before dismissal uptime is suppressed.
        assertTrue(
            tracker.shouldSuppress(
                eventTimeMs = 450L,
                nowElapsedMs = 1_400L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = false
            )
        )
        // Same window within in-flight cooldown is suppressed.
        assertTrue(
            tracker.shouldSuppress(
                eventTimeMs = 600L,
                nowElapsedMs = 1_200L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = false
            )
        )
        // Same window after cooldown expires is no longer suppressed.
        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 900L,
                nowElapsedMs = 1_360L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = false
            )
        )
    }

    @Test
    fun distinctActiveWindowFromSwiftSecondTapIsNeverSuppressed() {
        val tracker = InstallGuardService.DismissTracker(inFlightMs = 350L, maxRecheckAttempts = 3)
        tracker.recordDismiss(nowElapsedMs = 1_000L, nowUptimeMs = 500L, windowId = 42, fromRecheck = false)

        // Rapid 2nd tap opens a distinct active installer window (windowId = 43) only 50 ms later.
        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 550L,
                nowElapsedMs = 1_050L,
                fromActiveWindow = true,
                windowId = 43,
                isRecheck = false
            )
        )
    }

    @Test
    fun recheckDismissesSurvivingSameWindowAndCapsAttempts() {
        val tracker = InstallGuardService.DismissTracker(inFlightMs = 350L, maxRecheckAttempts = 2)
        tracker.recordDismiss(nowElapsedMs = 1_000L, nowUptimeMs = 500L, windowId = 42, fromRecheck = false)

        assertTrue(tracker.canScheduleRecheck())
        // Re-check after cooldown passes allows dismissing surviving/stacked installer sharing windowId.
        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 0L,
                nowElapsedMs = 1_400L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = true
            )
        )
        tracker.recordDismiss(nowElapsedMs = 1_400L, nowUptimeMs = 900L, windowId = 42, fromRecheck = true)
        assertTrue(tracker.canScheduleRecheck())

        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 0L,
                nowElapsedMs = 1_800L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = true
            )
        )
        tracker.recordDismiss(nowElapsedMs = 1_800L, nowUptimeMs = 1_300L, windowId = 42, fromRecheck = true)
        assertFalse(tracker.canScheduleRecheck())
        assertTrue(
            tracker.shouldSuppress(
                eventTimeMs = 0L,
                nowElapsedMs = 2_200L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = true
            )
        )
    }

    @Test
    fun noticeDismissalAndNonInstallerResetStateImmediately() {
        val tracker = InstallGuardService.DismissTracker(inFlightMs = 350L, maxRecheckAttempts = 3)
        tracker.recordDismiss(nowElapsedMs = 1_000L, nowUptimeMs = 500L, windowId = 42, fromRecheck = false)

        tracker.onNoticeDismissed()
        assertFalse(tracker.hasInFlightDismiss(1_050L))
        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 510L,
                nowElapsedMs = 1_050L,
                fromActiveWindow = true,
                windowId = 42,
                isRecheck = false
            )
        )

        tracker.recordDismiss(nowElapsedMs = 2_000L, nowUptimeMs = 1_500L, windowId = 99, fromRecheck = false)
        tracker.onNonInstallerActive()
        assertFalse(tracker.hasInFlightDismiss(2_050L))
        assertFalse(
            tracker.shouldSuppress(
                eventTimeMs = 1_510L,
                nowElapsedMs = 2_050L,
                fromActiveWindow = true,
                windowId = 99,
                isRecheck = false
            )
        )
    }
}
