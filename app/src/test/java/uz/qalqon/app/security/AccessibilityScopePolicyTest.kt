package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AccessibilityScopePolicyTest {

    private val selfPkg = "uz.qalqon.security"
    private val installers = setOf("com.android.packageinstaller", "com.google.android.packageinstaller")
    private val browsers = setOf("com.android.chrome", "org.mozilla.firefox")

    @Test
    fun inactiveStatesDisableEventsAndNeverUseEmptyOrNullPackageNames() {
        val cases = listOf(
            AccessibilityScopePolicy.resolveScope(
                accepted = false,
                guardEnabled = true,
                paused = false,
                webProtectionActive = true,
                verifiedInstallers = installers,
                installedActiveBrowsers = browsers,
                selfPackage = selfPkg,
                overlayOrDismissActive = true
            ),
            AccessibilityScopePolicy.resolveScope(
                accepted = true,
                guardEnabled = false,
                paused = false,
                webProtectionActive = true,
                verifiedInstallers = installers,
                installedActiveBrowsers = browsers,
                selfPackage = selfPkg,
                overlayOrDismissActive = true
            ),
            AccessibilityScopePolicy.resolveScope(
                accepted = true,
                guardEnabled = true,
                paused = true,
                webProtectionActive = true,
                verifiedInstallers = installers,
                installedActiveBrowsers = browsers,
                selfPackage = selfPkg,
                overlayOrDismissActive = true
            )
        )

        for (scope in cases) {
            assertEquals(0, scope.eventTypes)
            assertNotNull(scope.packageNames)
            assertEquals(setOf(selfPkg), scope.packageNames)
            assertFalse(scope.wideOverlayWatch)
        }
    }

    @Test
    fun activeWithVpnOffMonitorsOnlyVerifiedInstallersWithoutWindowsChanged() {
        val scope = AccessibilityScopePolicy.resolveScope(
            accepted = true,
            guardEnabled = true,
            paused = false,
            webProtectionActive = false,
            verifiedInstallers = installers,
            installedActiveBrowsers = browsers,
            selfPackage = selfPkg,
            overlayOrDismissActive = false
        )

        val expectedEvents = AccessibilityScopePolicy.EVENT_WINDOW_STATE_CHANGED or
            AccessibilityScopePolicy.EVENT_WINDOW_CONTENT_CHANGED
        assertEquals(expectedEvents, scope.eventTypes)
        assertEquals(0, scope.eventTypes and AccessibilityScopePolicy.EVENT_WINDOWS_CHANGED)
        assertEquals(installers, scope.packageNames)
        assertFalse(scope.wideOverlayWatch)
    }

    @Test
    fun activeWithVpnOnMonitorsVerifiedInstallersAndInstalledBrowsers() {
        val scope = AccessibilityScopePolicy.resolveScope(
            accepted = true,
            guardEnabled = true,
            paused = false,
            webProtectionActive = true,
            verifiedInstallers = installers,
            installedActiveBrowsers = browsers,
            selfPackage = selfPkg,
            overlayOrDismissActive = false
        )

        val expectedEvents = AccessibilityScopePolicy.EVENT_WINDOW_STATE_CHANGED or
            AccessibilityScopePolicy.EVENT_WINDOW_CONTENT_CHANGED
        assertEquals(expectedEvents, scope.eventTypes)
        assertEquals(0, scope.eventTypes and AccessibilityScopePolicy.EVENT_WINDOWS_CHANGED)
        assertEquals(installers + browsers, scope.packageNames)
        assertFalse(scope.wideOverlayWatch)
    }

    @Test
    fun activeWithEmptyTargetsFallsBackToSelfPackageRatherThanNullOrEmpty() {
        val scope = AccessibilityScopePolicy.resolveScope(
            accepted = true,
            guardEnabled = true,
            paused = false,
            webProtectionActive = false,
            verifiedInstallers = emptySet(),
            installedActiveBrowsers = browsers,
            selfPackage = selfPkg,
            overlayOrDismissActive = false
        )

        assertNotNull(scope.packageNames)
        assertEquals(setOf(selfPkg), scope.packageNames)
        assertFalse(scope.wideOverlayWatch)
    }

    @Test
    fun overlayOrDismissActiveTemporarilyWidensScopeIncludingWindowsChanged() {
        val scope = AccessibilityScopePolicy.resolveScope(
            accepted = true,
            guardEnabled = true,
            paused = false,
            webProtectionActive = false,
            verifiedInstallers = installers,
            installedActiveBrowsers = browsers,
            selfPackage = selfPkg,
            overlayOrDismissActive = true
        )

        val expectedEvents = AccessibilityScopePolicy.EVENT_WINDOW_STATE_CHANGED or
            AccessibilityScopePolicy.EVENT_WINDOW_CONTENT_CHANGED or
            AccessibilityScopePolicy.EVENT_WINDOWS_CHANGED
        assertEquals(expectedEvents, scope.eventTypes)
        assertNull(scope.packageNames)
        assertTrue(scope.wideOverlayWatch)
    }

    @Test
    fun browserContentThrottlePreservesZeroLatencyForLeadingAndWindowStateEvents() {
        val throttle = AccessibilityScopePolicy.BrowserContentThrottle(minIntervalMs = 150L)

        // Leading content event runs immediately even at nowMs = 0L.
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.RUN_NOW,
                0L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 0L)
        )

        // Rapid content burst within 150ms schedules one trailing pass with exact remaining delay.
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.SCHEDULE_TRAILING,
                130L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 20L)
        )
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.ALREADY_SCHEDULED,
                0L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 50L)
        )

        // TYPE_WINDOW_STATE_CHANGED always runs immediately with 0ms delay and clears pending state.
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.RUN_NOW,
                0L
            ),
            throttle.onEvent(isWindowStateChanged = true, nowMs = 60L)
        )

        // Next content event 10ms after window state change schedules trailing for 140ms.
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.SCHEDULE_TRAILING,
                140L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 70L)
        )

        throttle.onTrailingFired(nowMs = 210L)

        // After >= 150ms since last run, content runs immediately again.
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.RUN_NOW,
                0L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 360L)
        )

        // Reset restores clean leading-edge state.
        throttle.reset()
        assertEquals(
            AccessibilityScopePolicy.BrowserContentThrottle.Decision(
                AccessibilityScopePolicy.BrowserContentThrottle.Action.RUN_NOW,
                0L
            ),
            throttle.onEvent(isWindowStateChanged = false, nowMs = 365L)
        )
    }
}
