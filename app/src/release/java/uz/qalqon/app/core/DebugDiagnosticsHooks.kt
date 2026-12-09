package uz.qalqon.app.core

import android.content.Context
import uz.qalqon.app.security.DeviceScanner

/** Release no-op hooks: excludes debug-only scan finding and package-removal diagnostics. */
internal object DebugDiagnosticsHooks {
    fun logScanFindings(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") issues: List<DeviceScanner.Issue>
    ) {}

    fun logUninstallConfirmed(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") pkg: String
    ) {}
}
