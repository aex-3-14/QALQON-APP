package uz.qalqon.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Remove cached verdicts as soon as Android broadcasts a real package removal. */
class PackageRemovedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_PACKAGE_REMOVED) {
            if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        } else if (action != Intent.ACTION_PACKAGE_FULLY_REMOVED) {
            return
        }
        val pkg = intent.data?.schemeSpecificPart ?: return
        PackageMonitor.handlePackageRemoved(context, pkg)
    }
}
