package uz.qalqon.app.ui

import android.content.Intent
import android.os.Bundle
import android.widget.LinearLayout
import androidx.activity.result.contract.ActivityResultContracts
import java.lang.ref.WeakReference

/** Debug-build bridge connecting [MainActivity] and [SettingsUi] to [DebugMenuUi]. */
internal class DebugMenuBridge(private val activity: MainActivity) {
    var previewText: String? = null
    var previewShownLines: Int = 0
    var previewTotalLines: Int = 0
    var previewTruncated: Boolean = false
    var loading: Boolean = false
    var loadSerial: Int = 0
    var exportError: String = ""

    private val logExportLauncher = activity.registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        activity.onDebugDocumentPicked(result.resultCode, result.data)
    }

    fun launchDocumentPicker(intent: Intent) {
        logExportLauncher.launch(intent)
    }

    fun isDebugPage(page: String): Boolean = page == DEBUG_PAGE

    fun onEnterPage(target: String) {
        if (target == DEBUG_PAGE) {
            previewText = null
            previewShownLines = 0
            previewTotalLines = 0
            previewTruncated = false
            exportError = ""
        }
    }

    fun onActivityCreated() {
        DebugUiState.activeActivity = WeakReference(activity)
    }

    fun onActivityDestroyed() {
        if (DebugUiState.activeActivity?.get() === activity) {
            DebugUiState.activeActivity = null
        }
    }

    fun restoreInstanceState(savedInstanceState: Bundle) {
        exportError = savedInstanceState.getString("debug_export_error", "")
    }

    fun saveInstanceState(outState: Bundle) {
        outState.putString("debug_export_error", exportError)
    }

    fun renderIfDebugPage(page: String, container: LinearLayout): Boolean {
        if (page != DEBUG_PAGE) return false
        activity.debugMenu(container)
        return true
    }

    fun addSettingsEntry(panel: LinearLayout) {
        panel.addView(UiKit.divider(activity))
        activity.row(
            panel,
            "file",
            activity.l("Debug", "Debug", "Отладка", "Debug"),
            activity.l(
                "Tashxis jurnali va .log eksporti",
                "Ташхис журнали ва .log экспорти",
                "Журнал диагностики и экспорт .log",
                "Diagnostic logs and .log export"
            ),
            onRow = { activity.show(DEBUG_PAGE) }
        )
    }

    companion object {
        internal const val DEBUG_PAGE = "debug"
    }
}
