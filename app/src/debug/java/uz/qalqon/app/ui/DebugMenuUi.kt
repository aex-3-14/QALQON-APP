package uz.qalqon.app.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.net.Uri
import android.view.Gravity
import android.webkit.MimeTypeMap
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import uz.qalqon.app.core.DebugDiagnosticsRunner
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.PREVIEW_MAX_LINES
import uz.qalqon.app.core.clear
import uz.qalqon.app.core.latestLines
import uz.qalqon.app.core.snapshot
import java.io.IOException
import java.io.OutputStream
import java.lang.ref.WeakReference
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Debug diagnostic log preview and UTF-8 .log export screen (debug builds only). */
internal object DebugUiState {
    @Volatile var exportInFlight: Boolean = false
    @Volatile var clearInFlight: Boolean = false
    @Volatile var testsInFlight: Boolean = false
    @Volatile var testProgress: Int = 0
    @Volatile var testTotal: Int = 0
    @Volatile var testStatusLabel: String = ""
    @Volatile var lastTestReport: String? = null
    @Volatile var testProgressBar: WeakReference<ProgressBar>? = null
    @Volatile var testStatusView: WeakReference<TextView>? = null
    @Volatile var activeActivity: WeakReference<MainActivity>? = null
}

internal fun suggestedDebugLogFilename(nowMillis: Long = System.currentTimeMillis()): String {
    val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(nowMillis))
    return "qalqon-debug-$stamp.log"
}

internal fun writeDebugSnapshot(stream: OutputStream, snapshot: String) {
    stream.use { out ->
        out.write(snapshot.toByteArray(Charsets.UTF_8))
        out.flush()
    }
}

private fun debugLogMimeType(): String =
    MimeTypeMap.getSingleton().getMimeTypeFromExtension("log") ?: "application/octet-stream"

internal fun MainActivity.debugMenu(c: LinearLayout) {
    backToMore(
        c,
        l("Debug", "Debug", "Отладка", "Debug"),
        l(
            "Ilova tashxis jurnali va to‘liq .log eksporti.",
            "Илова ташхис журнали ва тўлиқ .log экспорти.",
            "Диагностический журнал и экспорт полного .log.",
            "Diagnostic log viewer and full .log export."
        ),
        "advanced"
    )

    if (debugBridge.previewText == null && !debugBridge.loading) {
        loadDebugPreview()
    }

    card(c) { block ->
        add(
            block,
            l(
                "Ko‘rib chiqishda faqat oxirgi ${DebugLog.PREVIEW_MAX_LINES} ta qator ko‘rsatiladi. «.log saqlash» saqlangan barcha jurnalni (avvalgi zaxira fayl bilan birga) yozadi.",
                "Кўриб чиқишда фақат охирги ${DebugLog.PREVIEW_MAX_LINES} та қатор кўрсатилади. «.log сақлаш» сақланган барча журнални (аввалги захира файл билан бирга) ёзади.",
                "Предпросмотр показывает только последние ${DebugLog.PREVIEW_MAX_LINES} строк. «Сохранить .log» экспортирует весь сохранённый журнал (включая прошлый файл ротации).",
                "Preview shows only the latest ${DebugLog.PREVIEW_MAX_LINES} lines. Save .log exports the full retained log, including the rotated backup."
            ),
            13f,
            muted = true
        )
        gap(block, 12)
        val refreshLabel = if (debugBridge.loading) {
            l("Yangilanmoqda…", "Янгиланмоқда…", "Обновление…", "Refreshing…")
        } else {
            l("Yangilash", "Янгилаш", "Обновить", "Refresh")
        }
        button(block, refreshLabel, primary = false) {
            if (!debugBridge.loading) {
                loadDebugPreview()
                render()
            }
        }
        val exporting = DebugUiState.exportInFlight
        val clearing = DebugUiState.clearInFlight
        val saveLabel = if (exporting) {
            l("Saqlanmoqda…", "Сақланмоқда…", "Сохранение…", "Saving…")
        } else {
            l(".log saqlash", ".log сақлаш", "Сохранить .log", "Save .log")
        }
        button(block, saveLabel, primary = true) {
            if (!exporting && !clearing) startDebugLogExport()
        }
        val clearLabel = if (clearing) {
            l("Tozalanmoqda…", "Тозаланмоқда…", "Очистка…", "Clearing…")
        } else {
            l("Jurnalni tozalash", "Журнални тозалаш", "Очистить журнал", "Clear log")
        }
        button(block, clearLabel, primary = false) {
            if (!clearing && !exporting) confirmClearDebugLog()
        }
    }

    if (debugBridge.exportError.isNotBlank()) {
        card(c) { block ->
            val head = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            head.addView(UiKit.iconBox(this, "warning", p.red, p.tint, 40))
            val msg = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
            msg.addView(text(debugBridge.exportError, 14f, bold = true).apply { setTextColor(p.red) })
            head.addView(msg, LinearLayout.LayoutParams(0, -2, 1f))
            block.addView(head)
            gap(block, 10)
            button(
                block,
                l("Qayta urinish", "Қайта уриниш", "Повторить", "Retry"),
                primary = false
            ) {
                debugBridge.exportError = ""
                render()
                startDebugLogExport()
            }
        }
    }

    card(c) { block ->
        add(
            block,
            l("UNUMDORLIK VA XOTIRA", "УНУМДОРЛИК ВА ХОТИРА", "ПРОИЗВОДИТЕЛЬНОСТЬ И RAM", "PERFORMANCE & RAM"),
            12f,
            bold = true,
            muted = true
        )
        gap(block, 6)
        val perfView = TextView(this).apply {
            text = DebugDiagnosticsRunner.collectPerfAndRamSnapshot(this@debugMenu)
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(p.text)
            setTextIsSelectable(true)
            setHorizontallyScrolling(true)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val perfScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = true
            background = UiKit.shape(p.tint, dp(12).toFloat(), p.border, dp(1))
            addView(perfView, LinearLayout.LayoutParams(-2, -2))
        }
        block.addView(perfScroll, LinearLayout.LayoutParams(-1, -2))
        gap(block, 8)
        button(
            block,
            l("Ko‘rsatkichlarni yangilash", "Кўрсаткичларни янгилаш", "Обновить показатели", "Refresh stats"),
            primary = false
        ) {
            perfView.text = DebugDiagnosticsRunner.collectPerfAndRamSnapshot(this@debugMenu)
        }
    }

    card(c) { block ->
        add(
            block,
            l("QURILMA TESTLARI", "ҚУРИЛМА ТЕСТЛАРИ", "ТЕСТЫ НА УСТРОЙСТВЕ", "ON-DEVICE TESTS"),
            12f,
            bold = true,
            muted = true
        )
        gap(block, 6)
        add(
            block,
            l(
                "30 ta AI yuklash/tushirish sikli va VPN, ruxsatlar ro‘yxati hamda himoya tekshiruvlarini ishga tushiradi. Hisobot Logcat-ga ham chiqariladi.",
                "30 та AI юклаш/тушириш цикли ва VPN, рухсатлар рўйхати ҳамда ҳимоя текширувларини ишга туширади. Ҳисобот Logcat-га ҳам чиқарилади.",
                "Запускает 30 циклов загрузки/выгрузки ИИ и проверки VPN, списков и защиты. Отчёт также выводится в Logcat.",
                "Runs 30 AI reload/offload cycles plus non-destructive AI, VPN/DNS, and allowlist/guard smoke checks. Report is also printed to Logcat."
            ),
            13f,
            muted = true
        )
        gap(block, 12)
        val runningTests = DebugUiState.testsInFlight
        val runLabel = if (runningTests) {
            l("Testlar bajarilmoqda…", "Тестлар бажарилмоқда…", "Выполнение тестов…", "Running Tests…")
        } else {
            l("Testlarni ishga tushirish", "Тестларни ишга тушириш", "Запустить тесты", "Run Tests")
        }
        button(block, runLabel, primary = true) {
            if (!runningTests) startDebugDiagnostics()
        }

        if (runningTests) {
            val total = DebugUiState.testTotal
            val progress = DebugUiState.testProgress
            val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                isIndeterminate = total <= 0
                if (total > 0) {
                    max = total
                    this.progress = progress.coerceIn(0, total)
                }
                progressTintList = ColorStateList.valueOf(p.blue)
            }
            DebugUiState.testProgressBar = WeakReference(bar)
            block.addView(bar, LinearLayout.LayoutParams(-1, dp(8)))
            gap(block, 6)
            val statusText = DebugUiState.testStatusLabel.ifBlank {
                l("Tayyorlanmoqda…", "Тайёрланмоқда…", "Подготовка…", "Preparing…")
            }
            val statusView = text(statusText, 12.5f, muted = true)
            DebugUiState.testStatusView = WeakReference(statusView)
            block.addView(statusView)
        } else {
            DebugUiState.testProgressBar = null
            DebugUiState.testStatusView = null
        }

        val report = DebugUiState.lastTestReport
        if (!runningTests && !report.isNullOrBlank()) {
            gap(block, 8)
            button(
                block,
                l("Hisobotni nusxalash", "Ҳисоботни нусхалаш", "Копировать отчёт", "Copy report"),
                primary = false
            ) {
                copyDebugTestReport(report)
            }
            gap(block, 6)
            val reportView = TextView(this).apply {
                text = report
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(p.text)
                setTextIsSelectable(true)
                setHorizontallyScrolling(true)
                setPadding(dp(12), dp(10), dp(12), dp(10))
            }
            val hScroll = HorizontalScrollView(this).apply {
                isHorizontalScrollBarEnabled = true
                background = UiKit.shape(p.tint, dp(12).toFloat(), p.border, dp(1))
                addView(reportView, LinearLayout.LayoutParams(-2, -2))
            }
            block.addView(hScroll, LinearLayout.LayoutParams(-1, -2))
        }
    }

    card(c) { block ->
        add(
            block,
            l("SO‘NGGI QATORLAR", "СЎНГГИ ҚАТОРЛАР", "ПОСЛЕДНИЕ СТРОКИ", "RECENT LINES"),
            12f,
            bold = true,
            muted = true
        )
        gap(block, 6)
        val preview = debugBridge.previewText
        when {
            preview == null || (debugBridge.loading && preview.isEmpty()) -> {
                val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                    isIndeterminate = true
                    progressTintList = ColorStateList.valueOf(p.blue)
                }
                block.addView(bar, LinearLayout.LayoutParams(-1, dp(8)))
                gap(block, 8)
                add(
                    block,
                    l(
                        "So‘nggi jurnal qatorlari yuklanmoqda…",
                        "Сўнгги журнал қаторлари юкланмоқда…",
                        "Загружаются последние строки журнала…",
                        "Loading recent log lines…"
                    ),
                    13f,
                    muted = true
                )
            }
            preview.isEmpty() -> {
                add(
                    block,
                    l(
                        "Hozircha tashxis jurnali bo‘sh.",
                        "Ҳозирча ташхис журнали бўш.",
                        "Диагностический журнал пока пуст.",
                        "No diagnostic log entries yet."
                    ),
                    14f,
                    muted = true
                )
            }
            else -> {
                val shown = debugBridge.previewShownLines
                val total = debugBridge.previewTotalLines
                val summary = if (debugBridge.previewTruncated) {
                    l(
                        "Oxirgi $shown / $total qator ko‘rsatilmoqda (.log saqlash to‘liq jurnalni yozadi)",
                        "Охирги $shown / $total қатор кўрсатилмоқда (.log сақлаш тўлиқ журнални ёзади)",
                        "Показаны последние $shown из $total строк (сохранение .log включает весь журнал)",
                        "Showing latest $shown of $total lines (Save .log exports the full retained log)"
                    )
                } else {
                    l(
                        "Oxirgi $shown qator ko‘rsatilmoqda (.log saqlash to‘liq jurnalni yozadi)",
                        "Охирги $shown қатор кўрсатилмоқда (.log сақлаш тўлиқ журнални ёзади)",
                        "Показаны последние $shown строк (сохранение .log включает весь журнал)",
                        "Showing latest $shown lines (Save .log exports the full retained log)"
                    )
                }
                add(block, summary, 12.5f, muted = true)
                gap(block, 10)
                val logView = TextView(this).apply {
                    text = preview
                    textSize = 11.5f
                    typeface = Typeface.MONOSPACE
                    setTextColor(p.text)
                    setTextIsSelectable(true)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    background = UiKit.shape(p.tint, dp(12).toFloat(), p.border, dp(1))
                }
                block.addView(logView, LinearLayout.LayoutParams(-1, -2))
            }
        }
    }
}

internal fun MainActivity.loadDebugPreview() {
    if (debugBridge.loading) return
    debugBridge.loading = true
    val serial = ++debugBridge.loadSerial
    val appCtx = applicationContext
    Thread({
        val snapshot = DebugLog.snapshot(appCtx)
        val preview = DebugLog.latestLines(snapshot)
        val target = DebugUiState.activeActivity?.get() ?: this
        target.runOnUiThread {
            if (target.isFinishing || target.isDestroyed) return@runOnUiThread
            if (this === target && serial != target.debugBridge.loadSerial) return@runOnUiThread
            if (this !== target && target.debugBridge.loading) return@runOnUiThread
            target.debugBridge.loading = false
            target.debugBridge.previewText = preview.text
            target.debugBridge.previewShownLines = preview.shownLines
            target.debugBridge.previewTotalLines = preview.totalLines
            target.debugBridge.previewTruncated = preview.truncated
            if (target.page == DebugMenuBridge.DEBUG_PAGE) target.render()
        }
    }, "QALQON-DebugPreview").apply { isDaemon = true }.start()
}

internal fun MainActivity.startDebugLogExport() {
    if (DebugUiState.exportInFlight) return
    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = debugLogMimeType()
        putExtra(Intent.EXTRA_TITLE, suggestedDebugLogFilename())
    }
    runCatching { debugBridge.launchDocumentPicker(intent) }.onFailure { err ->
        DebugLog.error(this, "DebugMenu", "Could not open document picker", err)
        debugBridge.exportError = l(
            "Fayl saqlash oynasini ochib bo‘lmadi. Qayta urinib ko‘ring.",
            "Файл сақлаш ойнасини очиб бўлмади. Қайта уриниб кўринг.",
            "Не удалось открыть выбор места сохранения. Попробуйте ещё раз.",
            "Could not open the document picker. Please try again."
        )
        if (page == DebugMenuBridge.DEBUG_PAGE) render()
        showDebugExportRetryDialog()
    }
}

internal fun MainActivity.onDebugDocumentPicked(resultCode: Int, data: Intent?) {
    if (resultCode != android.app.Activity.RESULT_OK) return
    val uri = data?.data ?: return
    exportDebugLogToUri(uri)
}

internal fun MainActivity.exportDebugLogToUri(uri: Uri) {
    if (DebugUiState.exportInFlight) return
    debugBridge.exportError = ""
    DebugUiState.exportInFlight = true
    if (page == DebugMenuBridge.DEBUG_PAGE) render()

    val appCtx = applicationContext
    Thread({
        val writeResult = runCatching {
            val fullSnapshot = DebugLog.snapshot(appCtx)
            val stream = appCtx.contentResolver.openOutputStream(uri)
                ?: throw IOException("Unable to open destination output stream")
            writeDebugSnapshot(stream, fullSnapshot)
        }
        val target = DebugUiState.activeActivity?.get() ?: this
        target.runOnUiThread {
            DebugUiState.exportInFlight = false
            if (target.isFinishing || target.isDestroyed) return@runOnUiThread
            writeResult.onSuccess {
                target.debugBridge.exportError = ""
                if (target.page == DebugMenuBridge.DEBUG_PAGE) target.render()
                Toast.makeText(
                    target,
                    target.l(
                        "Jurnal .log fayliga saqlandi",
                        "Журнал .log файлига сақланди",
                        "Журнал сохранён в файл .log",
                        "Debug log saved to .log file"
                    ),
                    Toast.LENGTH_LONG
                ).show()
            }.onFailure { err ->
                DebugLog.error(appCtx, "DebugMenu", "Failed to export debug log", err)
                target.debugBridge.exportError = target.l(
                    ".log faylini yozib bo‘lmadi. Qayta urinib ko‘ring.",
                    ".log файлини ёзиб бўлмади. Қайта уриниб кўринг.",
                    "Не удалось записать файл .log. Попробуйте ещё раз.",
                    "Failed to write the .log file. Please try again."
                )
                if (target.page == DebugMenuBridge.DEBUG_PAGE) target.render()
                target.showDebugExportRetryDialog()
            }
        }
    }, "QALQON-DebugExport").apply { isDaemon = true }.start()
}

private fun MainActivity.showDebugExportRetryDialog() {
    if (isFinishing || isDestroyed) return
    val dialog = AlertDialog.Builder(this)
        .setTitle(
            l(
                "Jurnalni saqlab bo‘lmadi",
                "Журнални сақлаб бўлмади",
                "Ошибка сохранения журнала",
                "Could not save log"
            )
        )
        .setMessage(debugBridge.exportError)
        .setPositiveButton(
            l("Qayta urinish", "Қайта уриниш", "Повторить", "Retry")
        ) { _, _ ->
            debugBridge.exportError = ""
            if (page == DebugMenuBridge.DEBUG_PAGE) render()
            startDebugLogExport()
        }
        .setNegativeButton(
            l("Yopish", "Ёпиш", "Закрыть", "Close"),
            null
        )
        .show()
    styleDialog(dialog)
}

private fun MainActivity.confirmClearDebugLog() {
    if (isFinishing || isDestroyed) return
    val dialog = AlertDialog.Builder(this)
        .setTitle(
            l(
                "Tashxis jurnalini tozalash",
                "Ташхис журналини тозалаш",
                "Очистить журнал диагностики",
                "Clear diagnostic log"
            )
        )
        .setMessage(
            l(
                "Saqlangan joriy va avvalgi zaxira tashxis jurnallari o‘chiriladi.",
                "Сақланган жорий ва аввалги захира ташхис журналлари ўчирилади.",
                "Сохранённый текущий и прошлый файлы журнала диагностики будут удалены.",
                "This deletes both the current diagnostic log and the rotated backup file."
            )
        )
        .setPositiveButton(
            l("Tozalash", "Тозалаш", "Очистить", "Clear")
        ) { _, _ ->
            clearDebugLog()
        }
        .setNegativeButton(
            l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"),
            null
        )
        .show()
    styleDialog(dialog)
}

internal fun MainActivity.clearDebugLog() {
    if (DebugUiState.clearInFlight || DebugUiState.exportInFlight) return
    debugBridge.exportError = ""
    DebugUiState.clearInFlight = true
    if (page == DebugMenuBridge.DEBUG_PAGE) render()

    val appCtx = applicationContext
    Thread({
        val cleared = DebugLog.clear(appCtx)
        val target = DebugUiState.activeActivity?.get() ?: this
        target.runOnUiThread {
            DebugUiState.clearInFlight = false
            if (target.isFinishing || target.isDestroyed) return@runOnUiThread
            if (cleared) {
                target.debugBridge.loadSerial++
                target.debugBridge.loading = false
                target.debugBridge.previewText = ""
                target.debugBridge.previewShownLines = 0
                target.debugBridge.previewTotalLines = 0
                target.debugBridge.previewTruncated = false
                target.debugBridge.exportError = ""
                if (target.page == DebugMenuBridge.DEBUG_PAGE) target.render()
                Toast.makeText(
                    target,
                    target.l(
                        "Tashxis jurnali tozalandi",
                        "Ташхис журнали тозаланди",
                        "Диагностический журнал очищен",
                        "Diagnostic log cleared"
                    ),
                    Toast.LENGTH_SHORT
                ).show()
            } else {
                if (target.page == DebugMenuBridge.DEBUG_PAGE) target.render()
                Toast.makeText(
                    target,
                    target.l(
                        "Tashxis jurnalini tozalab bo‘lmadi",
                        "Ташхис журналини тозалаб бўлмади",
                        "Не удалось очистить диагностический журнал",
                        "Failed to clear diagnostic log"
                    ),
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }, "QALQON-DebugClear").apply { isDaemon = true }.start()
}

internal fun MainActivity.startDebugDiagnostics() {
    if (DebugUiState.testsInFlight) return
    DebugUiState.testsInFlight = true
    DebugUiState.testProgress = 0
    DebugUiState.testTotal = 33
    DebugUiState.testStatusLabel = l(
        "Testlar boshlanmoqda…",
        "Тестлар бошланмоқда…",
        "Запуск тестов…",
        "Starting diagnostics…"
    )
    if (page == DebugMenuBridge.DEBUG_PAGE) render()

    val appCtx = applicationContext
    Thread({
        val result = runCatching {
            DebugDiagnosticsRunner.runAll(appCtx) { completed, total, statusText ->
                DebugUiState.testProgress = completed
                DebugUiState.testTotal = total
                DebugUiState.testStatusLabel = statusText
                val target = DebugUiState.activeActivity?.get() ?: this
                target.runOnUiThread {
                    if (target.isFinishing || target.isDestroyed) return@runOnUiThread
                    if (target.page != DebugMenuBridge.DEBUG_PAGE) return@runOnUiThread
                    DebugUiState.testProgressBar?.get()?.let { bar ->
                        bar.isIndeterminate = total <= 0
                        if (total > 0) {
                            bar.max = total
                            bar.progress = completed.coerceIn(0, total)
                        }
                    }
                    DebugUiState.testStatusView?.get()?.text = statusText
                }
            }
        }.getOrElse { err ->
            val msg = "${err.javaClass.simpleName}: ${err.message.orEmpty()}"
            DebugLog.error(appCtx, "DebugTests", "Diagnostics runner crashed", err)
            DebugDiagnosticsRunner.DiagnosticResult(
                report = "Diagnostics failed: $msg",
                passedSmoke = 0,
                totalSmoke = 3,
                error = msg
            )
        }

        val target = DebugUiState.activeActivity?.get() ?: this
        target.runOnUiThread {
            DebugUiState.testsInFlight = false
            DebugUiState.lastTestReport = result.report
            if (target.isFinishing || target.isDestroyed) return@runOnUiThread
            if (target.page == DebugMenuBridge.DEBUG_PAGE) {
                target.render()
                target.loadDebugPreview()
            }
            Toast.makeText(
                target,
                target.l(
                    "Testlar yakunlandi (${result.passedSmoke}/${result.totalSmoke})",
                    "Тестлар якунланди (${result.passedSmoke}/${result.totalSmoke})",
                    "Тесты завершены (${result.passedSmoke}/${result.totalSmoke})",
                    "Tests finished (${result.passedSmoke}/${result.totalSmoke} smoke passed)"
                ),
                Toast.LENGTH_LONG
            ).show()
        }
    }, "QALQON-DebugTests").apply { isDaemon = true }.start()
}

private fun MainActivity.copyDebugTestReport(report: String) {
    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("QALQON Debug Report", report))
    Toast.makeText(
        this,
        l(
            "Hisobot nusxalandi",
            "Ҳисобот нусхаланди",
            "Отчёт скопирован",
            "Report copied to clipboard"
        ),
        Toast.LENGTH_SHORT
    ).show()
}
