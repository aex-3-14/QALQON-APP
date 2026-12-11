package uz.qalqon.app.security

/**
 * Pure-Kotlin dynamic scope and burst-throttle policy for [InstallGuardService].
 *
 * Android's `AccessibilityServiceInfo.packageNames` treats `null` or an empty array as
 * "monitor all packages". To guarantee the service never runs globally in the background:
 * - When inactive (`!accepted || !guardEnabled || paused`), `eventTypes = 0` and
 *   `packageNames = setOf(selfPackage)` (non-empty).
 * - During normal active protection, events are scoped strictly to verified system
 *   package installers and (when web protection is active) installed supported browsers,
 *   without `TYPE_WINDOWS_CHANGED`.
 * - Only while a QALQON warning overlay is visible or an installer dismissal is in flight
 *   (`overlayOrDismissActive == true`) does scope widen temporarily so leaving the app or
 *   Play Protect appearing can dismiss/reset the overlay immediately.
 */
internal object AccessibilityScopePolicy {
    const val EVENT_WINDOW_STATE_CHANGED = 0x00000020
    const val EVENT_WINDOW_CONTENT_CHANGED = 0x00000800
    const val EVENT_WINDOWS_CHANGED = 0x00400000

    private const val BASE_EVENTS = EVENT_WINDOW_STATE_CHANGED or EVENT_WINDOW_CONTENT_CHANGED
    private const val OVERLAY_EVENTS = BASE_EVENTS or EVENT_WINDOWS_CHANGED

    data class Scope(
        val eventTypes: Int,
        val packageNames: Set<String>?,
        val wideOverlayWatch: Boolean
    )

    fun resolveScope(
        accepted: Boolean,
        guardEnabled: Boolean,
        paused: Boolean,
        webProtectionActive: Boolean,
        verifiedInstallers: Set<String>,
        installedActiveBrowsers: Set<String>,
        selfPackage: String,
        overlayOrDismissActive: Boolean
    ): Scope {
        if (!accepted || !guardEnabled || paused) {
            return Scope(
                eventTypes = 0,
                packageNames = setOf(selfPackage),
                wideOverlayWatch = false
            )
        }
        if (overlayOrDismissActive) {
            return Scope(
                eventTypes = OVERLAY_EVENTS,
                packageNames = null,
                wideOverlayWatch = true
            )
        }
        val targets = LinkedHashSet<String>(
            verifiedInstallers.size + if (webProtectionActive) installedActiveBrowsers.size else 0
        )
        for (pkg in verifiedInstallers) {
            if (pkg.isNotEmpty()) targets.add(pkg)
        }
        if (webProtectionActive) {
            for (pkg in installedActiveBrowsers) {
                if (pkg.isNotEmpty()) targets.add(pkg)
            }
        }
        if (targets.isEmpty()) {
            targets.add(selfPackage)
        }
        return Scope(
            eventTypes = BASE_EVENTS,
            packageNames = targets,
            wideOverlayWatch = false
        )
    }

    /**
     * Leading-edge + trailing-edge burst coalescer for browser `TYPE_WINDOW_CONTENT_CHANGED`.
     * `TYPE_WINDOW_STATE_CHANGED` and the leading content change always run immediately (0 ms),
     * preserving zero-latency detection while coalescing rapid scroll/animation bursts.
     */
    internal class BrowserContentThrottle(
        private val minIntervalMs: Long = 150L
    ) {
        enum class Action { RUN_NOW, SCHEDULE_TRAILING, ALREADY_SCHEDULED }
        data class Decision(val action: Action, val delayMs: Long)

        private var hasRun: Boolean = false
        private var lastRunMs: Long = 0L
        private var trailingScheduled: Boolean = false

        fun onEvent(isWindowStateChanged: Boolean, nowMs: Long): Decision {
            if (isWindowStateChanged) {
                trailingScheduled = false
                hasRun = true
                lastRunMs = nowMs
                return Decision(Action.RUN_NOW, 0L)
            }
            val elapsed = nowMs - lastRunMs
            if (!hasRun || elapsed < 0L || elapsed >= minIntervalMs) {
                trailingScheduled = false
                hasRun = true
                lastRunMs = nowMs
                return Decision(Action.RUN_NOW, 0L)
            }
            if (!trailingScheduled) {
                trailingScheduled = true
                val delay = (minIntervalMs - elapsed).coerceAtLeast(1L)
                return Decision(Action.SCHEDULE_TRAILING, delay)
            }
            return Decision(Action.ALREADY_SCHEDULED, 0L)
        }

        fun onTrailingFired(nowMs: Long) {
            trailingScheduled = false
            hasRun = true
            lastRunMs = nowMs
        }

        fun reset() {
            hasRun = false
            lastRunMs = 0L
            trailingScheduled = false
        }
    }
}
