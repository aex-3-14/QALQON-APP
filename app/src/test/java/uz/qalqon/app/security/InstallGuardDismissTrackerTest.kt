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

    @Test
    fun resolveWindowSourceFallsBackToInstallerEventUnderOverlayOrSplitScreen() {
        val verified = setOf("com.google.android.packageinstaller", "com.oplus.appdetail")
        val isVerified: (String) -> Boolean = { it in verified }

        // 1x1 overlay holding active window focus must not bypass a verified installer event.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "com.evil.overlay",
                isVerifiedInstaller = isVerified
            )
        )

        // Split-screen unfocused installer pane must still be inspected via event.source.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.oplus.appdetail",
                activeWindowPkg = "com.android.chrome",
                isVerifiedInstaller = isVerified
            )
        )

        // Missing or empty active window falls back safely to the verified event source.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = null,
                isVerifiedInstaller = isVerified
            )
        )
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "",
                isVerifiedInstaller = isVerified
            )
        )

        // Own overlay holding active focus falls back to the installer event.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.FALLBACK_TO_EVENT_SOURCE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "uz.qalqon.security",
                isVerifiedInstaller = isVerified
            )
        )

        // Genuine Play Protect active windows must abort immediately and never fall back.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.ABORT_PLAY_PROTECT,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "com.android.vending",
                isVerifiedInstaller = isVerified
            )
        )
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.ABORT_PLAY_PROTECT,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "com.google.android.gms",
                isVerifiedInstaller = isVerified
            )
        )

        // Normal case uses active window directly; unverified event source is ignored.
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.USE_ACTIVE_WINDOW,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.google.android.packageinstaller",
                activeWindowPkg = "com.google.android.packageinstaller",
                isVerifiedInstaller = isVerified
            )
        )
        assertEquals(
            InstallGuardService.Companion.WindowSourceDecision.IGNORE,
            InstallGuardService.resolveWindowSource(
                eventSourcePkg = "com.evil.app",
                activeWindowPkg = "com.evil.overlay",
                isVerifiedInstaller = isVerified
            )
        )
    }

    private class FakeUiNode(
        val text: String? = null,
        val desc: String? = null,
        val viewId: String? = null,
        val className: String = "android.widget.TextView",
        val clickable: Boolean = false,
        val visible: Boolean = true,
        val password: Boolean = false,
        val children: List<FakeUiNode> = emptyList()
    ) {
        var recycledCount = 0
        var textRead = false
        var descRead = false
    }

    @Test
    fun collectNodeTreeSkipsPasswordNodesAndStripsUntrustedInstallerLabels() {
        val secretChild = FakeUiNode(text = "should-not-be-read", viewId = "com.android.packageinstaller:id/install_button")
        val passwordNode = FakeUiNode(
            text = "super-secret-password",
            desc = "password-desc",
            viewId = "com.android.packageinstaller:id/pin_input",
            password = true,
            children = listOf(secretChild)
        )
        val spoofTitle = FakeUiNode(
            text = "Play Protect",
            viewId = "android:id/alertTitle",
            clickable = true
        )
        val spoofQuestion = FakeUiNode(
            text = "Do you want to install Install anyway?",
            viewId = "com.android.packageinstaller:id/install_confirm_question",
            clickable = true
        )
        val cancelBtn = FakeUiNode(
            text = "Cancel",
            viewId = "android:id/button2",
            className = "android.widget.Button",
            clickable = true
        )
        val installBtn = FakeUiNode(
            text = "Install",
            viewId = "android:id/button1",
            className = "android.widget.Button",
            clickable = true
        )
        val root = FakeUiNode(
            className = "android.widget.LinearLayout",
            children = listOf(passwordNode, spoofTitle, spoofQuestion, cancelBtn, installBtn)
        )

        val out = StringBuilder()
        val systemOut = StringBuilder()
        val buttons = mutableListOf<String>()
        val viewIds = mutableListOf<String>()
        val buttonViewIds = mutableListOf<String>()

        InstallGuardService.collectNodeTree(
            node = root,
            out = out,
            systemOut = systemOut,
            buttons = buttons,
            viewIds = viewIds,
            buttonViewIds = buttonViewIds,
            state = intArrayOf(0, 0),
            insideButton = false,
            insideUntrustedLabel = false,
            isPasswordOf = { it.password },
            childCountOf = { it.children.size },
            isVisibleToUserOf = { it.visible },
            viewIdOf = { it.viewId },
            classNameOf = { it.className },
            isClickableOf = { it.clickable },
            textOf = { it.textRead = true; it.text },
            contentDescriptionOf = { it.descRead = true; it.desc },
            childAt = { parent, i -> parent.children[i] },
            recycle = { it.recycledCount++ }
        )

        // Password node and its subtree must never be read or collected.
        assertFalse(passwordNode.textRead)
        assertFalse(passwordNode.descRead)
        assertFalse(secretChild.textRead)
        assertFalse(out.toString().contains("super-secret-password"))
        assertFalse(out.toString().contains("should-not-be-read"))
        assertFalse("com.android.packageinstaller:id/pin_input" in viewIds)

        // Untrusted alertTitle / install_confirm_question remain in viewIds but not systemOut, buttons, or buttonViewIds.
        assertTrue("android:id/alertTitle" in viewIds)
        assertTrue("com.android.packageinstaller:id/install_confirm_question" in viewIds)
        assertFalse(systemOut.toString().contains("play protect"))
        assertFalse(systemOut.toString().contains("install anyway"))
        assertEquals(listOf("cancel", "install"), buttons)
        assertEquals(listOf("android:id/button2", "android:id/button1"), buttonViewIds)

        // End-to-end assessment blocks the spoofed APK install.
        val assessed = InstallerScreenPolicy.assessScreen(
            allVisibleText = out.toString(),
            buttonTexts = buttons,
            strict = true,
            viewIds = viewIds,
            buttonViewIds = buttonViewIds,
            windowPackage = "com.google.android.packageinstaller",
            systemText = systemOut.toString()
        )
        assertTrue(assessed.shouldBlock)
        assertFalse(assessed.playProtectWarning)

        // Every visited child is recycled exactly once; root is not recycled by collectNodeTree.
        assertEquals(0, root.recycledCount)
        assertEquals(1, passwordNode.recycledCount)
        assertEquals(0, secretChild.recycledCount)
        assertEquals(1, spoofTitle.recycledCount)
        assertEquals(1, spoofQuestion.recycledCount)
        assertEquals(1, cancelBtn.recycledCount)
        assertEquals(1, installBtn.recycledCount)
    }
}
