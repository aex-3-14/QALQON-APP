package uz.qalqon.app.core

import android.content.Context
import uz.qalqon.app.security.DeviceScanner

/** Debug-only detailed diagnostic logging hooks for scan findings and uninstall confirmations. */
internal object DebugDiagnosticsHooks {
    fun logScanFindings(context: Context, issues: List<DeviceScanner.Issue>) {
        issues.take(20).forEach { issue ->
            DebugLog.info(context, "ScanFinding", "${issue.verdict} ${issue.label.take(100)}: ${issue.reason.take(160)}")
        }
    }

    fun logUninstallConfirmed(context: Context, pkg: String) {
        DebugLog.info(context, "Uninstall", "Android confirmed package removal: $pkg")
    }
}
