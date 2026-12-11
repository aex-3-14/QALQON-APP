package uz.qalqon.app.ui

import android.Manifest
import android.animation.ValueAnimator
import android.app.AlertDialog
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.BackgroundScanJob
import uz.qalqon.app.security.DeviceScanner
import uz.qalqon.app.security.ManualScanWorker
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.security.ScanCoverage
import uz.qalqon.app.security.ScanEngine
import uz.qalqon.app.security.SplitArchiveScanner
import uz.qalqon.app.security.StoredApkStore
import uz.qalqon.app.security.Verdict
import java.io.File

/** Live scan progress, scan summary dashboard, saved-APK browser, and single-APK result screens. */
private val PACKAGE_LIKE_RE = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")
internal fun MainActivity.scanPage(c: LinearLayout) {
    if (initialScanRunning && !scanInProgress) {
        card(c) { block ->
            add(block, l("Birinchi tekshiruv davom etmoqda", "Биринчи текширув давом этмоқда",
                "Идёт первая проверка", "First scan in progress"), 19f, bold = true)
            gap(block, 12)
            initialScanCaption = text("", 15f, muted = true).apply {
                gravity = Gravity.CENTER
                block.addView(this)
            }
            initialScanProgress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                progressTintList = ColorStateList.valueOf(p.blue)
            }.also { block.addView(it, LinearLayout.LayoutParams(-1, dp(9))) }
            initialScanCurrentView = text(initialScanCurrent.take(90), 12f, muted = true).apply {
                gravity = Gravity.CENTER; textAlignment = View.TEXT_ALIGNMENT_CENTER
                block.addView(this)
            }
            add(block, l("Tekshiruv ilovadan chiqsangiz ham davom etadi.",
                "Текширув иловадан чиқсангиз ҳам давом этади.",
                "Проверка продолжится, даже если закрыть приложение.",
                "Checking continues when you leave QALQON."), 13f, muted = true)
            updateInitialScanWidgets()
        }
        button(c, l("To‘xtatish", "Тўхтатиш", "Остановить", "Stop"), primary = false) {
            BackgroundScanJob.cancelInitial(applicationContext)
            initialScanRunning = false
            render()
        }
        return
    }
    if (scanInProgress) {
        add(c, l("Tekshirilmoqda", "Текширилмоқда", "Идёт проверка", "Scanning your device"), 26f, bold = true)
        gap(c, 20)
    } else {
        // The persistent QALQON header already shows "Scan results" in compact mode.
        gap(c, 4)
    }
    initialScanProgress = null; initialScanCaption = null; initialScanCurrentView = null
    val summary = scanSummary
    if (scanInProgress) {
        card(c) { block ->
            val dial = UiKit.ProgressRing(this).apply {
                progress = scanPercent / 100f
            }
            scanProgressRing = dial
            val centered = FrameLayout(this)
            centered.addView(dial, FrameLayout.LayoutParams(dp(228), dp(228), Gravity.CENTER))
            block.addView(centered, LinearLayout.LayoutParams(-1, dp(234)))
            val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                isIndeterminate = !scanPercentAvailable
                max = 100
                progress = scanPercent
                progressTintList = ColorStateList.valueOf(p.blue)
            }
            scanProgressBar = bar
            block.addView(bar, LinearLayout.LayoutParams(-1, dp(12)))
            gap(block, 14)
            scanProgressText = text(manualScanLabel(), 20f, bold = true)
                .also { block.addView(it) }
            scanCurrentText = text(scanName.take(90), 13f, muted = true).also { block.addView(it) }
            gap(block)
            add(block, l("Ilovalar tekshirilmoqda. Bu biroz vaqt olishi mumkin.",
                "Иловалар текширилмоқда. Бу бироз вақт олиши мумкин.",
                "Проверяем приложения. Это может занять некоторое время.",
                "Checking your apps. This may take a little while."), 14f, muted = true)
        }
        button(c, if (scanStopping) l("To‘xtatilmoqda…", "Тўхтатилмоқда…", "Останавливается…", "Stopping…")
            else l("To‘xtatish", "Тўхтатиш", "Остановить", "Stop"), primary = false) { cancelScan() }
        return
    }
    scanProgressRing = null
    scanProgressBar = null
    if (summary == null) {
        card(c) { add(it, l("Hali tekshiruv natijalari yo‘q", "Ҳали текширув натижалари йўқ",
            "Пока нет результатов проверки", "No scan results yet"), 17f) }
        button(c, l("Tekshiruvni boshlash", "Текширувни бошлаш",
            "Начать проверку", "Start device scan")) { startDeviceScan() }
        return
    }
    scanResultDashboard(c, summary)
}

/** Native Android recreation of the supplied HTML layout; all values come from real scans. */
internal fun MainActivity.scanResultDashboard(c: LinearLayout, summary: DeviceScanner.Summary) {
    val activity = this
    val attention = summary.warnings > 0
    val dangerousCount = summary.maliciousCount + summary.highRiskCount
    val incomplete = summary.coverage != ScanCoverage.FULL
    val detailedCleanCompleted = summary.mode == ManualScanWorker.MODE_DETAILED &&
        !summary.cancelled && dangerousCount == 0 && !attention && summary.coverage != ScanCoverage.NOT_ANALYZED
    val showIncompleteHero = incomplete && !detailedCleanCompleted
    val tone = if (dangerousCount > 0) p.red
        else if (attention || showIncompleteHero) 0xFFFFB74D.toInt() else p.green
    val dark = p.bg == 0xFF0A1024.toInt()
    val toneBg = if (dangerousCount > 0) {
        if (dark) 0xFF3A1420.toInt() else 0xFFFFE8EB.toInt()
    } else if (attention || showIncompleteHero) {
        if (dark) 0xFF37280D.toInt() else 0xFFFFF0DA.toInt()
    } else if (dark) 0xFF103628.toInt() else 0xFFE2F7EB.toInt()
    val title = when {
        summary.cancelled -> l("Tekshiruv bekor qilindi", "Текширув бекор қилинди", "Проверка прервана", "Scan cancelled")
        dangerousCount > 0 -> l("Xavfli ilova topildi", "Хавфли илова топилди", "Обнаружено опасное приложение", "Dangerous app detected")
        attention -> l("Diqqat talab etiladi", "Диққат талаб этилади", "Требуется внимание", "Attention needed")
        showIncompleteHero -> l("Tekshiruv to‘liq emas", "Текширув тўлиқ эмас", "Проверка неполная", "Scan incomplete")
        else -> l("Xavf topilmadi", "Хавф топилмади", "Угроз не обнаружено", "No threats detected")
    }
    card(c) { hero ->
        val badge = FrameLayout(this)
        val outer = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.TRANSPARENT)
                setStroke(dp(1), tone)
            }
            alpha = .45f
        }
        badge.addView(outer, FrameLayout.LayoutParams(dp(116), dp(116), Gravity.CENTER))
        val bubble = FrameLayout(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(toneBg)
            }
        }
        badge.addView(bubble, FrameLayout.LayoutParams(dp(100), dp(100), Gravity.CENTER))
        val icon = UiKit.Icon(this, if (attention || showIncompleteHero) "warning" else "check", tone)
        bubble.addView(icon, FrameLayout.LayoutParams(dp(56), dp(56), Gravity.CENTER))
        hero.addView(badge, LinearLayout.LayoutParams(-1, dp(122)))
        val currentId = ManualScanWorker.activeId(this)
        if (currentId.isNotBlank() && lastResultRingAnimationId != currentId &&
            ValueAnimator.areAnimatorsEnabled()) {
            lastResultRingAnimationId = currentId
            badge.scaleX = .82f; badge.scaleY = .82f; badge.alpha = .4f
            badge.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(360L)
                .setInterpolator(DecelerateInterpolator()).start()
        }
        gap(hero, 10)
        hero.addView(text(title, 22f, bold = true).apply { gravity = Gravity.CENTER; textAlignment = View.TEXT_ALIGNMENT_CENTER })
        gap(hero, 6)
        hero.addView(text(when {
            summary.cancelled -> l("Ba’zi ilovalar tekshirilmagan.", "Айрим иловалар текширилмади.", "Часть приложений не проверена.", "Some applications were not checked.")
            attention -> l("Bu ilovalarni ko‘rib chiqing. Zararli va shubhali topilmalar farqlanadi.",
                "Бу иловаларни кўриб чиқинг.", "Проверьте найденные угрозы и предупреждения.",
                "Review the findings below. Known malware and suspicious apps are shown separately.")
            showIncompleteHero -> if (summary.skipped > 0) l("Ayrim fayllarni ochib bo‘lmadi. Qayta tekshiring.",
                "Айрим файлларни очиб бўлмади. Қайта текширинг.",
                "Некоторые файлы не удалось прочитать. Повторите проверку.",
                "Some files could not be read. Try again.")
                else l("Fayllarning bir qismi tekshirildi. Qolganini keyin davom ettiring.",
                    "Файлларнинг бир қисми текширилди. Давомини кейин текширинг.",
                    "Часть файлов проверена. Остальные можно проверить позже.",
                    "Part of the scan was completed. You can resume the remaining files later.")
            else -> l("Tekshirilgan APKlar ma’lum zararli ro‘yxatga mos kelmadi.",
                "Текширилган APKлар маълум зарарли рўйхатга мос келмади.",
                "Совпадений с базой известных угроз не найдено.",
                "No known threat matches were found.")
        }, 13.5f, muted = true).apply { gravity = Gravity.CENTER; textAlignment = View.TEXT_ALIGNMENT_CENTER })
        gap(hero, 10)
        add(hero, when {
            detailedCleanCompleted -> l("Tekshiruv yakunlandi", "Текширув якунланди", "Проверка завершена", "Scan completed")
            summary.coverage == ScanCoverage.FULL -> l("Tekshiruv yakunlandi", "Текширув якунланди", "Проверка завершена", "Scan completed")
            summary.coverage == ScanCoverage.PARTIAL -> l("Qisman tekshirildi", "Қисман текширилди", "Проверено частично", "Partially scanned")
            else -> l("Tekshirilmagan", "Текширилмаган", "Не проверено", "Not analyzed")
        }, 15f, bold = true)
        if (summary.partiallyAnalyzed > 0 && !summary.moreStorageApks) {
            add(hero, l("Ba’zi ilovalarning kodi to‘liq ko‘rilmagan. Zararli ilovalar ro‘yxati baribir tekshirildi.",
                "Айрим иловалар коди тўлиқ кўрилмади. Зарарли иловалар рўйхати барибир текширилди.",
                "Не весь код приложений проверен. База известных угроз всё равно проверена.",
                "Some app code was not fully inspected. Known threat records were still checked."), 12f, muted = true)
        }
        if (summary.moreStorageApks) add(hero, l("Yana APK fayllar bor. Keyingi tekshiruv davom etadi.",
            "Яна APK файллар бор. Кейинги текширув давом этади.",
            "Есть ещё APK. Следующая проверка продолжит поиск.",
            "More APK files remain. The next scan resumes from the checkpoint."), 13f, muted = true)
        gap(hero, 12)
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun stat(n: Int, label: String, color: Int) {
            val cell = UiKit.stack(this, 7).apply {
                gravity = Gravity.CENTER
                background = UiKit.shape(p.tint, dp(14).toFloat(), p.border, dp(1))
            }
            cell.addView(text(n.toString(), 23f, bold = true).apply {
                gravity = Gravity.CENTER; setTextColor(color)
            })
            cell.addView(text(label, 10.5f, muted = true).apply {
                gravity = Gravity.CENTER; textAlignment = View.TEXT_ALIGNMENT_CENTER
            })
            stats.addView(cell, LinearLayout.LayoutParams(0, dp(71), 1f).apply {
                marginStart = dp(3); marginEnd = dp(3)
            })
        }
        if (summary.mode == ManualScanWorker.MODE_FILES)
            stat(summary.fileApksChecked, l("APK fayllar", "APK файллар", "APK-файлы", "APK files"), p.text)
        else stat(summary.installedChecked, l("Ilovalar", "Иловалар", "Приложения", "Apps checked"), p.text)
        if (summary.fileApksChecked > 0 && summary.installedChecked > 0) {
            add(hero, l("Saqlangan APK fayllar: ${summary.fileApksChecked}",
                "Сақланган APK файллар: ${summary.fileApksChecked}",
                "Сохранённые APK: ${summary.fileApksChecked}",
                "Saved APK files checked: ${summary.fileApksChecked}"), 12f, muted = true)
        }
        stat(dangerousCount, l("Xavfli", "Хавфли", "Опасные", "Dangerous"), if (dangerousCount > 0) p.red else p.green)
        stat(summary.warnings, l("Ogohlantirishlar", "Огоҳлантиришлар", "Предупреждения", "Warnings"),
            if (summary.warnings > 0) tone else p.text)
        hero.addView(stats)
        if (summary.unverifiedSourceCount > 0) {
            gap(hero, 10)
            add(hero, l("Noma’lum manbali ilovalar: ${summary.unverifiedSourceCount}",
                "Номаълум манбали иловалар: ${summary.unverifiedSourceCount}",
                "Приложения из непроверенных источников: ${summary.unverifiedSourceCount}",
                "Apps from unverified sources: ${summary.unverifiedSourceCount}"), 13f, muted = true)
        }
    }
    if ((!storedLoaded || appsSnapshot == null) && !appsLoading) loadAppsOffMainThread()
    val report = (appsSnapshot ?: AppVerdictStore.load(this)).associateBy { it.pkg }
    val storedIssues = storedSnapshot.associateBy { it.path }
    fun dangerousIssue(issue: DeviceScanner.Issue): Boolean =
        issue.verdict == Verdict.MALICIOUS || issue.reason.startsWith("High-risk:") ||
            report[issue.label]?.group == "malicious"
    val issuesContainer = UiKit.stack(this)
    fun populateIssues() {
        issuesContainer.removeAllViews()
        val visibleIssues = summary.issues.filter {
            val dangerous = dangerousIssue(it)
            when (scanIssueFilter) {
                "malicious" -> dangerous
                "risky" -> !dangerous
                else -> true
            }
        }.sortedWith(compareBy<DeviceScanner.Issue> {
            // 0.8.5: installed apps first, then saved APK archives.
            if (report[it.label] != null) 0 else 1
        }.thenBy {
            when {
                it.verdict == Verdict.MALICIOUS -> 0
                dangerousIssue(it) -> 1
                !it.reason.startsWith("Unverified installation source") -> 2
                else -> 3
            }
        }.thenBy { (report[it.label]?.name ?: storedIssues[it.label]?.filename ?: it.label).lowercase() })
        if (summary.issues.isNotEmpty() && visibleIssues.isEmpty()) {
            add(issuesContainer, l("Bu toifada topilma yo‘q", "Бу тоифада топилма йўқ",
                "В этой категории ничего нет", "No findings in this category"), 14f, muted = true)
            return
        }
        for (issue in visibleIssues) {
            val entry = report[issue.label]
            val storedFile = if (entry == null) storedIssues[issue.label] else null
            // A saved manual report must never show a removed package as a ghost alert.
            if (entry == null && storedFile == null &&
                issue.label.matches(PACKAGE_LIKE_RE)) continue
            val malicious = issue.verdict == Verdict.MALICIOUS
            val highRisk = dangerousIssue(issue) && !malicious
            val isOverlayReview = !malicious && !highRisk &&
                issue.reason.startsWith("Overlay permission requested")
            val color = if (malicious || highRisk) p.red else if (isOverlayReview) p.muted else 0xFFEAA43B.toInt()
            card(issuesContainer) { block ->
                val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
                row.addView(when {
                    entry != null -> AppIcons.installed(this, entry.pkg, entry.updateTime)
                    storedFile != null -> AppIcons.archive(this, storedFile.path, storedFile.size, storedFile.modified)
                    else -> UiKit.iconBox(this, "warning", color, if (malicious)
                        (if (dark) 0xFF3D141A.toInt() else 0xFFFDE6E8.toInt())
                        else toneBg, 40)
                })
                val info = UiKit.stack(this).apply { setPadding(dp(10), 0, dp(5), 0) }
                add(info, entry?.name ?: storedFile?.filename ?: issue.label, 15f, bold = true)
                if (storedFile != null) add(info,
                    l("Saqlangan APK fayl", "Сақланган APK файл", "Сохранённый APK", "Saved APK file") +
                        " • " + File(storedFile.path).parent.orEmpty(), 11.5f, muted = true)
                add(info, when {
                    storedFile != null && (malicious || highRisk) ->
                        l("Xavfli APK fayl", "Хавфли APK файл", "Опасный APK-файл", "Dangerous APK file")
                    malicious || highRisk ->
                        l("Xavfli ilova", "Хавфли илова", "Опасное приложение", "Dangerous app detected")
                    isOverlayReview ->
                        l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                    storedFile != null ->
                        l("Shubhali — APK faylni ko‘rib chiqing", "Шубҳали — APK файлни кўриб чиқинг",
                            "Подозрительно — проверьте APK", "Suspicious — review this APK")
                    issue.reason.startsWith("Unverified app store:") ->
                        l("Shubhali — tasdiqlanmagan do‘kon", "Шубҳали — тасдиқланмаган дўкон",
                            "Подозрительно — неподтверждённый магазин", "Suspicious — unverified app store")
                    issue.reason.startsWith("Unverified installation source") ->
                        l("Shubhali — noma’lum manba", "Шубҳали — номаълум манба",
                            "Подозрительно — неизвестный источник", "Suspicious — unknown source")
                    else -> l("Shubhali — ko‘rib chiqing", "Шубҳали — кўриб чиқинг",
                        "Подозрительно — проверьте", "Suspicious — review this app")
                }, 13f, bold = true)
                info.getChildAt(info.childCount - 1)
                    .let { (it as TextView).setTextColor(color) }
                row.addView(info, LinearLayout.LayoutParams(0, -2, 1f))
                val removable = entry != null && !entry.systemApp
                val action = text(l("Batafsil", "Батафсил", "Подробнее", "Details"),
                    13f, bold = true).apply {
                    gravity = Gravity.CENTER
                    setTextColor(Color.WHITE)
                    setPadding(dp(10), dp(7), dp(10), dp(7))
                    background = UiKit.shape(p.blue, dp(11).toFloat())
                    isClickable = true; isFocusable = true
                    setOnClickListener {
                        if (entry != null) showAppDetails(entry, if (malicious)
                            l("Ma’lum zararli dastur", "Маълум зарарли дастур", "Известная угроза", "Known malware")
                            else if (highRisk) l("Xavfli belgilar", "Хавфли белгилар", "Опасные признаки", "Dangerous indicators")
                            else if (isOverlayReview) l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                            else l("Shubhali", "Шубҳали", "Подозрительно", "Suspicious"))
                        else if (storedFile != null) showStoredApkDetails(storedFile)
                        else AlertDialog.Builder(activity)
                            .setTitle(issue.label).setMessage(localizedReason(issue.reason,
                                apkFile = SplitArchiveScanner.classifyFileName(issue.label) != null))
                            .setPositiveButton(l("Tayyor", "Тайёр", "Готово", "Done"), null)
                            .show().also { styleDialog(it) }
                    }
                }
                row.addView(action)
                if (storedFile != null) {
                    info.isClickable = true; info.isFocusable = true
                    info.contentDescription = storedFile.filename
                    info.setOnClickListener { showStoredApkDetails(storedFile) }
                }
                if (entry != null) {
                    info.isClickable = true; info.isFocusable = true
                    info.contentDescription = entry.name
                    info.setOnClickListener { showAppDetails(entry, if (malicious)
                        l("Xavfli", "Хавфли", "Опасное", "Dangerous")
                        else if (isOverlayReview) l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                        else l("Shubhali", "Шубҳали", "Подозрительное", "Suspicious")) }
                }
                block.addView(row)
                if (removable && entry != null) {
                    val delete = text(l("O‘chirish", "Ўчириш", "Удалить", "Delete"),
                        14f, bold = true).apply {
                        gravity = Gravity.CENTER
                        setTextColor(Color.WHITE)
                        background = UiKit.shape(p.red, dp(11).toFloat())
                        isClickable = true; isFocusable = true
                        contentDescription = "${entry.name}: " + l("O‘chirish", "Ўчириш", "Удалить", "Delete")
                        setOnClickListener { confirmUninstall(entry.pkg, entry.name) }
                    }
                    block.addView(delete, LinearLayout.LayoutParams(-1, dp(44)).apply {
                        topMargin = dp(10)
                    })
                }
            }
        }
    }
    if (summary.issues.isNotEmpty()) {
        add(c, l("Topilmalarni ko‘rish", "Топилмаларни кўриш", "Найденные проблемы", "Review findings"),
            18f, bold = true)
        gap(c, 8)
        val dangerousIssues = summary.issues.count(::dangerousIssue)
        val suspiciousIssues = summary.issues.size - dangerousIssues
        segmentedChoices(c, listOf(
            "all" to l("Barchasi (${summary.issues.size})", "Барчаси (${summary.issues.size})",
                "Все (${summary.issues.size})", "All (${summary.issues.size})"),
            "malicious" to l("Xavfli ($dangerousIssues)", "Хавфли ($dangerousIssues)",
                "Опасные ($dangerousIssues)", "Dangerous ($dangerousIssues)"),
            "risky" to l("Shubhali ($suspiciousIssues)", "Шубҳали ($suspiciousIssues)",
                "Подозрительные ($suspiciousIssues)", "Suspicious ($suspiciousIssues)")),
            scanIssueFilter, 3) { scanIssueFilter = it; populateIssues() }
        gap(c, 12)
        c.addView(issuesContainer)
        populateIssues()
    }
    val noteWarnBg = if (dark) 0xFF37280D.toInt() else 0xFFFFF0DA.toInt()
    if (!summary.sharedStorageIncluded && summary.mode != ManualScanWorker.MODE_FILES &&
        !(ManualScanWorker.lastCompletedAt(this) > 0L &&
            ManualScanWorker.loadResult(this, ManualScanWorker.activeId(this))?.let {
                it.mode == ManualScanWorker.MODE_FILES && it.fileApksChecked > 0
            } == true)) {
        card(c) { note ->
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.TOP }
            row.addView(UiKit.iconBox(this, "help", 0xFFFFB74D.toInt(), noteWarnBg, 36))
            val info = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
            add(info, l("Yuklangan APK fayllar tekshirilmagan", "Юкланган APKлар текширилмади",
                "Скачанные APK-файлы не проверялись", "Downloaded APK files weren't checked"), 14f, bold = true)
            gap(info, 4)
            add(info, l("Ularni tekshirish uchun chuqur tekshiruv va faylga ruxsat kerak.",
                "Чуқур текширув ва файлга рухсат керак.",
                "Для проверки APK нужна глубокая проверка и доступ к файлам.",
                "Enable deep scan and optional file access to scan APKs you've downloaded."), 12f, muted = true)
            gap(info, 5)
            val link = text(l("Ruxsat berish va tekshirish", "Рухсат ва текшириш", "Разрешить и проверить", "Allow and check downloads"), 13f, bold = true).apply {
                setTextColor(p.blue)
                setPadding(0, dp(5), 0, dp(5))
                isClickable = true; isFocusable = true
                setOnClickListener {
                    pendingDownloadsAfterPermission = true
                    if (!storageGranted()) {
                        if (Build.VERSION.SDK_INT >= 30) fileAccessSettings()
                        else requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 711)
                    } else {
                        pendingDownloadsAfterPermission = false
                        startStorageScan()
                    }
                }
            }
            info.addView(link)
            row.addView(info, LinearLayout.LayoutParams(0, -2, 1f))
            note.addView(row)
        }
    } else if (detailedCleanCompleted && incomplete && summary.sharedStorageIncluded) {
        card(c) { note ->
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.TOP }
            row.addView(UiKit.iconBox(this, "help", 0xFFFFB74D.toInt(), noteWarnBg, 36))
            val info = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
            add(info, l("Ayrim fayllar to‘liq tekshirilmadi", "Айрим файллар тўлиқ текширилмади",
                "Некоторые файлы не проверены полностью", "Some files were not fully checked"), 14f, bold = true)
            gap(info, 4)
            add(info, if (summary.moreStorageApks) l("Yana APK fayllar qoldi. Keyingi tekshiruv davom etadi.",
                "Яна APK файллар қолди. Кейинги текширув давом этади.",
                "Остались ещё APK-файлы. Следующая проверка продолжит с этого места.",
                "More APK files remain in storage. The next scan will continue from the checkpoint.")
            else l("Ayrim fayllarni ochib bo‘lmadi yoki o‘tkazib yuborildi.",
                "Айрим файлларни очиб бўлмади ёки ўтказиб юборилди.",
                "Часть файлов не удалось прочитать или они были пропущены.",
                "Some files could not be read or were skipped during inspection."), 12f, muted = true)
            row.addView(info, LinearLayout.LayoutParams(0, -2, 1f))
            note.addView(row)
        }
    }
    button(c, if (attention) {
        if (summary.mode == ManualScanWorker.MODE_FILES)
            l("APK fayllarni ko‘rib chiqish", "APK файлларни кўриш", "Просмотреть APK", "Review saved APK files")
        else l("Ilovalarni ko‘rib chiqish", "Иловаларни кўриш", "Проверить приложения", "Review apps")
    } else l("Tayyor", "Тайёр", "Готово", "Done")) {
        if (attention && summary.mode == ManualScanWorker.MODE_FILES) {
            storedFilter = "all"; show("stored_apks")
        } else if (attention) {
            appsFilter = if (dangerousCount > 0) "malicious" else "risky"
            show("apps")
        } else show("home")
    }
    gap(c, 12)
    val row = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        isBaselineAligned = false
    }
    fun small(label: String, action: () -> Unit) {
        val b = UiKit.button(this, row, label, primary = false, action = action)
        b.textSize = 14f
        b.maxLines = 2
        b.layoutParams = LinearLayout.LayoutParams(0, dp(64), 1f).apply {
            marginStart = dp(5); marginEnd = dp(5)
        }
    }
    small(l("Qayta tekshirish", "Қайта текшириш", "Повторить", "Rescan")) { startDeviceScan() }
    small(l("Ilovalar", "Иловалар", "Приложения", "Apps")) { show("apps") }
    c.addView(row)
    gap(c, 14)
    button(c, l("Xotiradagi APK fayllar", "Хотирадаги APK файллар",
        "APK-файлы в памяти телефона", "View stored APK files"), primary = false) { show("stored_apks") }
    gap(c, 12)
    card(c) { block ->
        val detailsBody = UiKit.stack(this).apply {
            visibility = if (scanTechnicalExpanded) View.VISIBLE else View.GONE
        }
        gap(detailsBody, 12)
        info(detailsBody, l("O‘rnatilgan ilovalar", "Ўрнатилган иловалар", "Установленные приложения", "Installed apps"), summary.installedChecked.toString())
        info(detailsBody, "APK ${l("fayllar", "файллар", "файлов", "files")}", summary.fileApksChecked.toString())
        info(detailsBody, l("Ma’lum zararli", "Маълум зарарли", "Известные угрозы", "Known malware"), summary.maliciousCount.toString())
        info(detailsBody, l("Shubhali topilmalar", "Шубҳали топилмалар", "Подозрительные находки", "Suspicious findings"), summary.suspiciousCount.toString())
        info(detailsBody, l("Noma’lum manbalar", "Номаълум манбалар", "Непроверенные источники", "Unverified sources"), summary.unverifiedSourceCount.toString())
        info(detailsBody, l("Jami ogohlantirish", "Жами огоҳлантириш", "Всего предупреждений", "Total warnings"), summary.warnings.toString())
        info(detailsBody, l("Zararli ro‘yxatda yo‘q", "Зарарли рўйхатда йўқ", "Нет в базе угроз", "Not in malware list"), summary.unknown.toString())
        info(detailsBody, l("O‘tkazib yuborilgan", "Ўтказиб юборилган", "Пропущено", "Skipped"), summary.skipped.toString())
        lateinit var head: LinearLayout
        head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            isClickable = true; isFocusable = true
            setOnClickListener {
                scanTechnicalExpanded = !scanTechnicalExpanded
                detailsBody.visibility = if (scanTechnicalExpanded) View.VISIBLE else View.GONE
                head.removeViewAt(head.childCount - 1)
                head.addView(UiKit.Icon(this@scanResultDashboard, if (scanTechnicalExpanded) "chevron-up" else "chevron-down", p.muted),
                    LinearLayout.LayoutParams(dp(20), dp(20)))
            }
        }
        head.addView(text(l("Texnik tafsilotlar", "Техник тафсилотлар", "Технические сведения", "Technical details"),
            14f, bold = true), LinearLayout.LayoutParams(0, -2, 1f))
        head.addView(UiKit.Icon(this, if (scanTechnicalExpanded) "chevron-up" else "chevron-down", p.muted),
            LinearLayout.LayoutParams(dp(20), dp(20)))
        block.addView(head)
        block.addView(detailsBody)
    }
}

/** Scanned APK archives in shared storage: these files are NOT installed apps. */
internal fun MainActivity.storedApksPage(c: LinearLayout) {
    add(c, l("Xotiradagi APK fayllar", "Хотирадаги APK файллар",
        "APK-файлы в памяти телефона", "APK files on device"), 25f, bold = true)
    gap(c, 8)
    add(c, l("Bu o‘rnatilmagan APK fayllar. Belgilar fayllarning o‘zidan olinadi.",
        "Булар ўрнатилмаган APK файллар. Белгилар APKдан олинади.",
        "Это сохранённые APK, а не установленные приложения. Значки читаются из APK.",
        "These are saved APK archives, not installed apps. Icons are read from the APK files."),
        13f, muted = true)
    gap(c, 12)
    button(c, l("Xotirani APK uchun tekshirish", "Хотирани APK учун текшириш",
        "Сканировать память на APK", "Scan device storage for APKs")) { startStorageScan() }
    button(c, l("APK faylni tekshirish", "APK файлни текшириш",
        "Проверить APK-файл", "Check an APK file"), primary = false) { selectFile() }
    if (!storedLoaded && !appsLoading) loadAppsOffMainThread()
    if (!storedLoaded) {
        gap(c, 16)
        add(c, l("APK fayllar yuklanmoqda…", "APK файллар юкланмоқда…",
            "Загружается список APK…", "Loading APK files…"), 15f, muted = true)
        return
    }
    val entries = storedSnapshot
    gap(c, 10)
    add(c, l("Topilgan APK fayllar: ${entries.size}", "Топилган APK файллар: ${entries.size}",
        "Найдено APK: ${entries.size}", "Found APK files: ${entries.size}"), 16f, bold = true)
    if (entries.isEmpty()) {
        card(c) { block ->
            add(block, l("Hozircha APK natijalari yo‘q. Xotirani tekshirish tugmasini bosing.",
                "Ҳозирча APK натижалари йўқ. Хотирангизни текширинг.",
                "Нет результатов. Нажмите кнопку сканирования памяти.",
                "No saved APK results yet. Run the storage scan above."), 15f, muted = true)
            if (!storageGranted()) {
                gap(block, 7)
                add(block, l("Fayllarga ruxsat kerak", "Файлларга рухсат керак",
                    "Требуется доступ к файлам", "Shared-file access permission is required"), 13f)
            }
        }
        return
    }
    fun savedApkNeedsAttention(entry: StoredApkStore.Entry): Boolean =
        (entry.verdict == Verdict.SUSPICIOUS || entry.reason.startsWith("Overlay permission requested")) &&
            !savedApkShownDangerous(entry)
    val attentionStoredCount = entries.count(::savedApkNeedsAttention)
    val list = UiKit.stack(this)
    fun populate(query: String) {
        list.removeAllViews()
        val matches = entries.filter {
            (storedFilter == "all" ||
                (storedFilter == "malicious" && savedApkShownDangerous(it)) ||
                (storedFilter == "risky" && savedApkNeedsAttention(it))) &&
                (query.isBlank() || it.filename.contains(query, true) ||
                    it.packageName.contains(query, true) || it.path.contains(query, true))
        }
        if (matches.isEmpty()) {
            add(list, l("APK topilmadi", "APK топилмади",
                "APK не найдены", "No matching APK files"), 15f, muted = true)
            return
        }
        var shownCount = 0
        var moreButton: View? = null
        fun appendBatch() {
            moreButton?.let { list.removeView(it) }
            moreButton = null
            val target = minOf(storedLimit, matches.size)
            for (idx in shownCount until target) {
                val entry = matches[idx]
                card(list) { block ->
                    val line = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                    }
                    line.addView(AppIcons.archive(this, entry.path, entry.size, entry.modified))
                    val labels = UiKit.stack(this).apply { setPadding(dp(10), 0, dp(6), 0) }
                    labels.addView(text(entry.filename, 15f, bold = true).apply {
                        maxLines = 2; ellipsize = TextUtils.TruncateAt.END
                    })
                    labels.addView(text(entry.path, 11f, muted = true).apply {
                        maxLines = 2; ellipsize = TextUtils.TruncateAt.MIDDLE
                    })
                    val isOverlayReview = entry.reason.startsWith("Overlay permission requested") &&
                        !savedApkShownDangerous(entry) && entry.verdict != Verdict.MALICIOUS
                    val isNotScanned = entry.verdict == Verdict.UNKNOWN &&
                        SplitArchiveScanner.isNotScannedReason(entry.reason)
                    val status = if (savedApkShownDangerous(entry) && entry.verdict != Verdict.MALICIOUS)
                        l("Xavfli belgilar", "Хавфли белгилар", "Опасные признаки", "Dangerous indicators")
                        else if (isOverlayReview)
                        l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                        else if (isNotScanned)
                        l("Tekshirilmagan", "Текширилмаган", "Не проверено", "Not scanned")
                        else when (entry.verdict) {
                        Verdict.MALICIOUS -> l("Xavfli — zararli belgi", "Хавфли — зарарли белги",
                            "Опасный — известная угроза", "Dangerous — known threat")
                        Verdict.SUSPICIOUS -> l("Shubhali", "Шубҳали", "Подозрительно", "Suspicious")
                        Verdict.CLEAN -> l("Ishonchli", "Ишончли", "Доверенный", "Trusted")
                        Verdict.UNKNOWN -> l("Zararli belgi topilmadi", "Зарарли белги топилмади",
                            "Совпадений с угрозами нет", "No threat match")
                    }
                    labels.addView(text(status, 12f, bold = true).apply {
                        setTextColor(if (savedApkShownDangerous(entry)) p.red else if (isOverlayReview || isNotScanned) p.muted else when (entry.verdict) {
                            Verdict.MALICIOUS -> p.red
                            Verdict.SUSPICIOUS -> if (p.bg == 0xFF0A1024.toInt())
                                0xFFFFB44F.toInt() else 0xFFAD6500.toInt()
                            Verdict.CLEAN -> p.green
                            else -> p.muted
                        })
                    })
                    labels.isClickable = true
                    labels.isFocusable = true
                    labels.setOnClickListener { showStoredApkDetails(entry) }
                    line.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
                    block.addView(line)
                    val controls = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.END or Gravity.CENTER_VERTICAL
                        setPadding(0, dp(8), 0, 0)
                    }
                    val lookup = TextView(this).apply {
                        text = l("Fayl kodini ko‘rish", "Файл кодини кўриш", "Код файла", "File ID code")
                        textSize = 12.5f
                        setTypeface(typeface, Typeface.BOLD)
                        setTextColor(p.text)
                        gravity = Gravity.CENTER
                        setPadding(dp(12), 0, dp(12), 0)
                        background = UiKit.shape(p.tint, dp(13).toFloat(), p.border, dp(1))
                        minHeight = dp(48)
                        isClickable = true; isFocusable = true
                        setOnClickListener { showStoredApkSha256(entry) }
                    }
                    controls.addView(lookup, LinearLayout.LayoutParams(0, dp(48), 1f))
                    val delete = FrameLayout(this).apply {
                        background = UiKit.shape(if (p.bg == 0xFF0A1024.toInt())
                            0xFF451F2A.toInt() else 0xFFFDEEF0.toInt(), dp(13).toFloat(), p.border, dp(1))
                        isClickable = true; isFocusable = true
                        contentDescription = l("APK faylni o‘chirish", "APK файлни ўчириш",
                            "Удалить APK-файл", "Delete APK file") + ": ${entry.filename}"
                        setOnClickListener { confirmDeleteStoredApk(entry) }
                    }
                    delete.addView(UiKit.Icon(this, "trash", p.red),
                        FrameLayout.LayoutParams(dp(23), dp(23), Gravity.CENTER))
                    controls.addView(delete, LinearLayout.LayoutParams(dp(50), dp(48)).apply {
                        marginStart = dp(8)
                    })
                    block.addView(controls)
                }
            }
            shownCount = target
            if (matches.size > shownCount) {
                moreButton = button(list,
                    l("Yana ko‘rsatish", "Яна кўрсатиш", "Показать ещё", "Show more"), primary = false) {
                    storedLimit += 60
                    appendBatch()
                }
            }
        }
        appendBatch()
    }
    segmentedChoices(c, listOf(
        "all" to l("Barchasi", "Барчаси", "Все", "All"),
        "malicious" to l("Xavfli (${entries.count(::savedApkShownDangerous)})",
            "Хавфли (${entries.count(::savedApkShownDangerous)})",
            "Опасные (${entries.count(::savedApkShownDangerous)})",
            "Dangerous (${entries.count(::savedApkShownDangerous)})"),
        "risky" to l("Shubhali ($attentionStoredCount)",
            "Шубҳали ($attentionStoredCount)",
            "Подозрительные ($attentionStoredCount)",
            "Suspicious ($attentionStoredCount)")),
        storedFilter, 3) { storedFilter = it; storedLimit = 60; populate(storedQuery) }
    gap(c, 12)
    val search = EditText(this).apply {
        setSingleLine(true)
        hint = l("APK qidirish", "APK қидириш", "Поиск APK", "Search APK files")
        textSize = 16f
        setTextColor(p.text)
        setHintTextColor(p.muted)
        setPadding(dp(16), dp(12), dp(16), dp(12))
        background = UiKit.shape(p.card, dp(16).toFloat(), p.border)
        setText(storedQuery)
    }
    c.addView(search, LinearLayout.LayoutParams(-1, dp(54)))
    gap(c, 12)
    c.addView(list)
    populate(storedQuery)
    // Debounce search redraws so rapid typing does not rebuild 60 cards and spawn APK icon reads per keystroke.
    search.addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
            storedQuery = s?.toString().orEmpty()
            storedLimit = 60
            storedSearchRunnable?.let { handler.removeCallbacks(it) }
            val task = Runnable {
                if (!isFinishing && !isDestroyed && page == "stored_apks") {
                    populate(storedQuery)
                }
            }
            storedSearchRunnable = task
            handler.postDelayed(task, 180L)
        }
        override fun afterTextChanged(s: Editable?) = Unit
    })
}

/** Exact saved-APK finding: show the file and its reason before any delete action. */
internal fun MainActivity.showStoredApkDetails(entry: StoredApkStore.Entry) {
    val isOverlayReview = entry.reason.startsWith("Overlay permission requested") &&
        !savedApkShownDangerous(entry) && entry.verdict != Verdict.MALICIOUS
    val isNotScanned = entry.verdict == Verdict.UNKNOWN &&
        SplitArchiveScanner.isNotScannedReason(entry.reason)
    val title = if (savedApkShownDangerous(entry) && entry.verdict != Verdict.MALICIOUS)
        l("Xavfli belgilar", "Хавфли белгилар", "Опасные признаки", "Dangerous indicators")
        else if (isOverlayReview)
        l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
        else if (isNotScanned)
        l("Tekshirilmagan", "Текширилмаган", "Не проверено", "Not scanned")
        else when (entry.verdict) {
        Verdict.MALICIOUS -> l("Xavfli APK", "Хавфли APK", "Опасный APK", "Dangerous APK")
        Verdict.SUSPICIOUS -> l("Shubhali APK", "Шубҳали APK", "Подозрительный APK", "Suspicious APK")
        else -> l("APK natijasi", "APK натижаси", "Результат APK", "APK result")
    }
    Thread({
        val isPlainApk = SplitArchiveScanner.classifyFileName(entry.filename) == SplitArchiveScanner.ArchiveKind.APK
        val accessSection = if (isPlainApk && !isNotScanned) requestedAccessSummary(null, entry.path) else ""
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            val detailsMessage = buildString {
                append(localizedReason(entry.reason, apkFile = true))
                if (accessSection.isNotBlank()) append("\n\n$accessSection")
                append("\n\n" + l("Saqlangan joyi:", "Сақланган жойи:", "Расположение файла:", "File location:") + "\n${entry.path}")
            }
            AlertDialog.Builder(this)
                .setTitle("$title — ${entry.filename}")
                .setMessage(detailsMessage)
                .setPositiveButton(l("Fayl kodini ko‘rish", "Файл кодини кўриш", "Код файла", "File ID code")) { _, _ ->
                    showStoredApkSha256(entry)
                }
                .setNeutralButton(l("O‘chirish", "Ўчириш", "Удалить", "Delete")) { _, _ ->
                    confirmDeleteStoredApk(entry)
                }
                .setNegativeButton(l("Yopish", "Ёпиш", "Закрыть", "Close"), null)
                .show().also { styleDialog(it) }
        }
    }, "QALQON-ApkDetails").start()
}

/** Calculates the stored APK's unique code locally and shows a manual online-check guide. */
internal fun MainActivity.showStoredApkSha256(entry: StoredApkStore.Entry) {
    if (pendingApkHash) return
    if (!storageGranted()) {
        startStorageScan()
        return
    }
    pendingApkHash = true
    Toast.makeText(this, l("Fayl kodi tayyorlanmoqda…", "Файл коди тайёрланмоқда…",
        "Подготовка кода файла…", "Preparing file code…"), Toast.LENGTH_SHORT).show()
    Thread({
        val sha = runCatching {
            val file = File(entry.path)
            if (!StoredApkStore.isSharedApk(file) || !file.isFile || !file.canRead()) null
            else ScanEngine.sha256(file)
        }.getOrNull()
        runOnUiThread {
            pendingApkHash = false
            if (isFinishing || isDestroyed) return@runOnUiThread
            if (sha != null && sha.matches(Regex("[a-fA-F0-9]{64}"))) {
                showSha256Dialog(entry.filename, sha)
            } else {
                Toast.makeText(this, l("Fayl kodini olib bo‘lmadi", "Файл кодини олиб бўлмади",
                    "Не удалось получить код файла", "Could not read the file code"), Toast.LENGTH_LONG).show()
            }
        }
    }, "QALQON-ApkHashLookup").start()
}

/** Only delete a known unchanged APK archive in shared storage, with confirmation. */
internal fun MainActivity.confirmDeleteStoredApk(entry: StoredApkStore.Entry) {
    if (!storageGranted()) {
        startStorageScan() // Opens the file-access explanation/settings.
        return
    }
    AlertDialog.Builder(this)
        .setTitle(l("APK faylni o‘chirish?", "APK файлни ўчириш?",
            "Удалить APK-файл?", "Delete this APK file?"))
        .setMessage("${entry.filename}\n${entry.path}\n\n" + l(
            "Faqat saqlangan APK fayl o‘chiriladi. O‘rnatilgan ilova o‘chirilmaydi.",
            "Фақат APK файл ўчирилади. Ўрнатилган илова ўчирилмайди.",
            "Удалится только файл APK, а не установленное приложение.",
            "Only the stored APK archive will be removed; installed apps are unaffected."))
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .setPositiveButton(l("O‘chirish", "Ўчириш", "Удалить", "Delete")) { _, _ ->
            Thread {
                val file = File(entry.path)
                val deleted = runCatching {
                    StoredApkStore.isSharedApk(file) && file.length() == entry.size &&
                        file.lastModified() == entry.modified && file.delete()
                }.getOrDefault(false)
                val updatedSummary = if (deleted) {
                    StoredApkStore.remove(applicationContext, entry.path)
                    runCatching { ProtectionStatus.recomputeAfterRemoval(applicationContext) }
                    ManualScanWorker.removeIssue(applicationContext, entry.path)
                } else null
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        if (deleted) {
                            storedSnapshot = storedSnapshot.filterNot { it.path == entry.path }
                            scanSummary = updatedSummary ?: scanSummary?.let { old ->
                                old.copy(issues = old.issues.filterNot { it.label == entry.path })
                            }
                            appsSnapshotAt = 0L
                        }
                        Toast.makeText(this, if (deleted) l("APK o‘chirildi", "APK ўчирилди",
                            "APK удалён", "APK deleted") else l("O‘chirib bo‘lmadi. Fayl o‘zgargan yoki ruxsat yo‘q.",
                            "Ўчирилмади. Файл ўзгарган ёки рухсат йўқ.",
                            "Не удалось удалить: файл изменился или нет доступа.",
                            "Could not delete: file changed or access denied."), Toast.LENGTH_LONG).show()
                        if (page in setOf("stored_apks", "scan", "home")) render()
                    }
                }
            }.start()
        }
        .show().also { styleDialog(it) }
}

internal fun MainActivity.filePage(c: LinearLayout) {
    add(c, l("APK tekshiruvi", "APK текшируви", "Проверка APK", "APK scan"), 26f, bold = true); gap(c)
    val r = lastResult ?: MainActivity.ScanUiState.lastFileResult
    if (r == null) {
        if (MainActivity.ScanUiState.fileScanInFlight) {
            card(c) { add(it, l("Tekshirilmoqda...", "Текширилмоқда...", "Проверяется файл...", "Inspecting file..."), 17f) }
        } else {
            card(c) { add(it, l("APK fayl tanlanmagan.", "APK файл танланмаган.",
                "APK-файл не выбран.", "No APK file selected."), 16f, muted = true) }
            button(c, l("APK faylni tanlash", "APK файлни танлаш", "Выбрать APK", "Select APK")) { selectFile() }
            button(c, l("Asosiy sahifaga", "Асосий саҳифага", "На главную", "Back to home"), primary = false) { show("home") }
        }
        return
    }
    card(c) {
        val isOverlayReview = r.verdict != Verdict.MALICIOUS &&
            r.reasons.any { it.startsWith("Overlay permission requested") }
        val isNotScanned = r.verdict == Verdict.UNKNOWN &&
            (r.coverage == ScanCoverage.NOT_ANALYZED ||
                r.reasons.any { SplitArchiveScanner.isNotScannedReason(it) })
        val verdict = if (r.verdict == Verdict.SUSPICIOUS &&
            r.reasons.any { reason -> reason.startsWith("High-risk:") })
            l("Xavfli belgilar", "Хавфли белгилар", "Опасные признаки", "Dangerous indicators")
            else if (isOverlayReview)
            l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
            else if (isNotScanned)
            l("Tekshirilmagan", "Текширилмаган", "Не проверено", "Not scanned")
            else when (r.verdict) {
            Verdict.MALICIOUS -> l("Xavfli belgi topildi", "Хавфли белги топилди", "Найдена угроза", "Known threat match")
            Verdict.SUSPICIOUS -> l("Shubhali", "Шубҳали", "Подозрительно", "Suspicious")
            Verdict.CLEAN -> l("Ishonchli ro‘yxatda", "Ишончли рўйхатда", "В доверенном списке", "Trusted")
            Verdict.UNKNOWN -> l("Ma’lum zararli belgi topilmadi", "Маълум зарарли белги топилмади", "Совпадений с угрозами нет", "No known threat match")
        }
        add(it, verdict, 23f, bold = true); gap(it)
        add(it, r.label, 16f, bold = true)
        it.addView(text(l("Faylning noyob kodi: ", "Файлнинг ноёб коди: ",
            "Уникальный код файла: ", "Unique file code: ") + (r.sha256 ?: "—"), 12f, muted = true).apply {
            setTextIsSelectable(true)
        })
        gap(it)
        for (line in r.reasons.map { localizedReason(it, apkFile = true) }.distinct()) add(it, "• $line", 14f)
    }
    r.sha256?.let { sha ->
        button(c, l("Kodni nusxalash", "Кодни нусхалаш", "Скопировать код", "Copy code"), primary = false) {
            copySha256(sha)
        }
        card(c) { guide ->
            add(guide, sha256OnlineGuideText(), 13.5f, muted = true)
        }
    }
    button(c, l("Boshqa APK", "Бошқа APK", "Другой APK", "Another APK")) { selectFile() }
    button(c, l("Tayyor", "Тайёр", "Готово", "Done"), primary = false) { show("home") }
}
