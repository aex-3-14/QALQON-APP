package uz.qalqon.app.ui

import android.os.Bundle
import android.widget.LinearLayout

/** Release no-op bridge: excludes all debug menu UI, state, launchers, and settings entries. */
internal class DebugMenuBridge(@Suppress("UNUSED_PARAMETER") activity: MainActivity) {
    fun isDebugPage(@Suppress("UNUSED_PARAMETER") page: String): Boolean = false
    fun onEnterPage(@Suppress("UNUSED_PARAMETER") target: String) {}
    fun onActivityCreated() {}
    fun onActivityDestroyed() {}
    fun restoreInstanceState(@Suppress("UNUSED_PARAMETER") savedInstanceState: Bundle) {}
    fun saveInstanceState(@Suppress("UNUSED_PARAMETER") outState: Bundle) {}
    fun renderIfDebugPage(
        @Suppress("UNUSED_PARAMETER") page: String,
        @Suppress("UNUSED_PARAMETER") container: LinearLayout
    ): Boolean = false
    fun addSettingsEntry(@Suppress("UNUSED_PARAMETER") panel: LinearLayout) {}
}
