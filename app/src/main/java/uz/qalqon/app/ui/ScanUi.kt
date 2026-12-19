package uz.qalqon.app.ui

import android.Manifest
import android.animation.ValueAnimator
import android.app.AlertDialog
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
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
import java.lang.ref.WeakReference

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

internal fun MainActivity.scanResultDashboard(c: LinearLayout, summary: DeviceScanner.Summary) {
    val activity = this
    if ((!storedLoaded || appsSnapshot == null) && !appsLoading) loadAppsOffMainThread()
    val report = (appsSnapshot ?: AppVerdictStore.load(this)).associateBy { it.pkg }
    val storedIssues = storedSnapshot.associateBy { it.path }
    fun dangerousIssue(issue: DeviceScanner.Issue): Boolean =
        issue.verdict == Verdict.MALICIOUS || issue.reason.startsWith("High-risk:") ||
            report[issue.label]?.group == "malicious"

    val visibleIssues = summary.issues.filter { issue ->
        val entry = report[issue.label]
        val storedFile = if (entry == null) storedIssues[issue.label] else null
        // A saved manual report must never show a removed package as a ghost alert.
        !(entry == null && storedFile == null && issue.label.matches(PACKAGE_LIKE_RE))
    }.sortedWith(compareBy<DeviceScanner.Issue> {
        when {
            it.verdict == Verdict.MALICIOUS -> 0
            dangerousIssue(it) -> 1
            !it.reason.startsWith("Unverified installation source") -> 2
            else -> 3
        }
    }.thenBy {
        if (report[it.label] != null) 0 else 1
    }.thenBy { (report[it.label]?.name ?: storedIssues[it.label]?.filename ?: it.label).lowercase() })

    val dark = p.bg == 0xFF0A1024.toInt()
    val dangerousCount = summary.maliciousCount + summary.highRiskCount
    val attentionCount = (summary.warnings - dangerousCount).coerceAtLeast(0)
    val hasWarnings = summary.warnings > 0
    val incomplete = summary.coverage != ScanCoverage.FULL
    val detailedCleanCompleted = summary.mode == ManualScanWorker.MODE_DETAILED &&
        !summary.cancelled && dangerousCount == 0 && !hasWarnings && summary.coverage != ScanCoverage.NOT_ANALYZED
    val showIncompleteHero = incomplete && !detailedCleanCompleted
    val checkedCount = if (summary.mode == ManualScanWorker.MODE_FILES) summary.fileApksChecked else summary.installedChecked

    val warnColor = if (dark) 0xFFFFB74D.toInt() else 0xFFC87500.toInt()
    val dividerColor = p.border
    val dividerAlpha = if (dark) 0.7f else 0.85f

    val heroTone: Int
    val heroBg: Int
    val heroStroke: Int
    val heroIcon: String
    when {
        dangerousCount > 0 -> {
            heroTone = p.red
            heroBg = if (dark) 0xFF3E192B.toInt() else 0xFFFFE4E8.toInt()
            heroStroke = if (dark) 0xFF6B283A.toInt() else 0xFFFFC5CC.toInt()
            heroIcon = "shieldalert"
        }
        summary.cancelled || hasWarnings || showIncompleteHero -> {
            heroTone = warnColor
            heroBg = if (dark) 0xFF3B2C1B.toInt() else 0xFFFFF0D9.toInt()
            heroStroke = if (dark) 0xFF6B4E2D.toInt() else 0xFFFFE0B2.toInt()
            heroIcon = "shieldalert"
        }
        else -> {
            heroTone = p.green
            heroBg = if (dark) 0xFF133A30.toInt() else 0xFFDFF8EB.toInt()
            heroStroke = if (dark) 0xFF216351.toInt() else 0xFFB8EED6.toInt()
            heroIcon = "shieldcheck"
        }
    }

    gap(c, 12)
    val badge = FrameLayout(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(heroBg)
            setStroke(dp(4), heroStroke)
        }
    }
    badge.addView(UiKit.Icon(this, heroIcon, heroTone), FrameLayout.LayoutParams(dp(36), dp(36), Gravity.CENTER))
    val badgeHolder = FrameLayout(this)
    badgeHolder.addView(badge, FrameLayout.LayoutParams(dp(84), dp(84), Gravity.CENTER))
    c.addView(badgeHolder, LinearLayout.LayoutParams(-1, -2))
    val currentId = ManualScanWorker.activeId(this)
    if (currentId.isNotBlank() && lastResultRingAnimationId != currentId && ValueAnimator.areAnimatorsEnabled()) {
        lastResultRingAnimationId = currentId
        badge.scaleX = .82f; badge.scaleY = .82f; badge.alpha = .4f
        badge.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(360L)
            .setInterpolator(DecelerateInterpolator()).start()
    }

    gap(c, 16)
    val heroTitle = when {
        summary.cancelled -> l("Tekshiruv bekor qilindi", "Текширув бекор қилинди", "Проверка прервана", "Scan cancelled")
        dangerousCount > 0 -> if (dangerousCount == 1) {
            l("Xavfli dastur topildi", "Хавфли дастур топилди", "Найдена опасная программа", "Dangerous program found")
        } else {
            l("Xavfli dasturlar topildi", "Хавфли дастурлар топилди", "Найдены опасные программы", "Dangerous programs found")
        }
        attentionCount > 0 -> {
            val onlyFiles = summary.mode == ManualScanWorker.MODE_FILES ||
                (visibleIssues.isNotEmpty() && visibleIssues.all { report[it.label] == null && storedIssues[it.label] != null })
            val onlyApps = visibleIssues.isNotEmpty() && visibleIssues.all { report[it.label] != null }
            when {
                onlyFiles -> if (attentionCount == 1) {
                    l("Bitta APK faylni tekshiring", "Битта APK файлни текширинг", "Проверьте один APK-файл", "Review one APK file")
                } else {
                    l("$attentionCount ta APK faylni tekshiring", "$attentionCount та APK файлни текширинг",
                        "Проверьте $attentionCount ${ruPlural(attentionCount, "APK-файл", "APK-файла", "APK-файлов")}",
                        "Review $attentionCount APK files")
                }
                onlyApps -> if (attentionCount == 1) {
                    l("Bitta ilovani tekshiring", "Битта иловани текширинг", "Проверьте одно приложение", "Review one app")
                } else {
                    l("$attentionCount ta ilovani tekshiring", "$attentionCount та иловани текширинг",
                        "Проверьте $attentionCount ${ruPlural(attentionCount, "приложение", "приложения", "приложений")}",
                        "Review $attentionCount apps")
                }
                else -> l("E’tibor talab etiladi", "Эътибор талаб этилади", "Требуется внимание", "Attention needed")
            }
        }
        showIncompleteHero -> l("Tekshiruv to‘liq emas", "Текширув тўлиқ эмас", "Проверка неполная", "Scan incomplete")
        else -> l("Xavf topilmadi", "Хавф топилмади", "Угроз не обнаружено", "No threats detected")
    }
    c.addView(text(heroTitle, 22f, bold = true).apply {
        gravity = Gravity.CENTER
        textAlignment = View.TEXT_ALIGNMENT_CENTER
        setPadding(dp(10), 0, dp(10), 0)
    })

    gap(c, 8)
    val heroSubtitle = when {
        summary.cancelled -> l("Ba’zi ilovalar tekshirilmagan.", "Айрим иловалар текширилмади.",
            "Часть приложений не проверена.", "Some applications were not checked.")
        dangerousCount > 0 -> {
            val dangerousVisible = visibleIssues.filter(::dangerousIssue)
            val hasDangerApp = dangerousVisible.any { report[it.label] != null }
            val hasDangerFile = dangerousVisible.any { report[it.label] == null && storedIssues[it.label] != null }
            val firstSentence = when {
                hasDangerFile && !hasDangerApp -> if (dangerousCount == 1) {
                    l("Xavfli faylni o‘chiring.", "Хавфли файлни ўчиринг.", "Удалите опасный файл.", "Delete the dangerous file.")
                } else {
                    l("Xavfli fayllarni o‘chiring.", "Хавфли файлларни ўчиринг.", "Удалите опасные файлы.", "Delete the dangerous files.")
                }
                hasDangerApp && !hasDangerFile -> if (dangerousCount == 1) {
                    l("Xavfli ilovani o‘chiring.", "Хавфли иловани ўчиринг.", "Удалите опасное приложение.", "Delete the dangerous app.")
                } else {
                    l("Xavfli ilovalarni o‘chiring.", "Хавфли иловаларни ўчиринг.", "Удалите опасные приложения.", "Delete the dangerous apps.")
                }
                else -> l("Xavfli dasturlar va fayllarni o‘chiring.", "Хавфли дастурлар ва файлларни ўчиринг.",
                    "Удалите опасные программы и файлы.", "Delete dangerous programs and files.")
            }
            if (attentionCount > 0) {
                val nonDanger = visibleIssues.filterNot(::dangerousIssue)
                val secondSentence = if (nonDanger.isNotEmpty() &&
                    nonDanger.all { it.reason.startsWith("Unverified installation source") }) {
                    if (attentionCount == 1) {
                        l("Yana bitta ilovaning manbasi tasdiqlanmagan.",
                            "Яна битта илованинг манбаси тасдиқланмаган.",
                            "Ещё у одного приложения источник не подтверждён.",
                            "One more app has an unverified source.")
                    } else {
                        l("Yana $attentionCount ta ilovaning manbasi tasdiqlanmagan.",
                            "Яна $attentionCount та илованинг манбаси тасдиқланмаган.",
                            "Ещё у $attentionCount ${ruPlural(attentionCount, "приложения", "приложений", "приложений")} источник не подтверждён.",
                            "$attentionCount more apps have an unverified source.")
                    }
                } else {
                    if (attentionCount == 1) {
                        l("Yana bitta obyekt e’tibor talab qiladi.",
                            "Яна битта объект эътибор талаб қилади.",
                            "Ещё один объект требует внимания.",
                            "One more item needs attention.")
                    } else {
                        l("Yana $attentionCount ta obyekt e’tibor talab qiladi.",
                            "Яна $attentionCount та объект эътибор талаб қилади.",
                            "Ещё $attentionCount ${ruPlural(attentionCount, "объект требует", "объекта требуют", "объектов требуют")} внимания.",
                            "$attentionCount more items need attention.")
                    }
                }
                "$firstSentence $secondSentence"
            } else firstSentence
        }
        attentionCount > 0 -> {
            if (visibleIssues.isNotEmpty() && visibleIssues.all { it.reason.startsWith("Unverified installation source") }) {
                if (attentionCount == 1) {
                    l("Xavfli dasturlar topilmadi. Bitta ilovaning manbasi tasdiqlanmagan.",
                        "Хавфли дастурлар топилмади. Битта илованинг манбаси тасдиқланмаган.",
                        "Опасных программ не найдено. У одного приложения источник не подтверждён.",
                        "No dangerous programs found. One app has an unverified source.")
                } else {
                    l("Xavfli dasturlar topilmadi. $attentionCount ta ilovaning manbasi tasdiqlanmagan.",
                        "Хавфли дастурлар топилмади. $attentionCount та илованинг манбаси тасдиқланмаган.",
                        "Опасных программ не найдено. У $attentionCount ${ruPlural(attentionCount, "приложения", "приложений", "приложений")} источник не подтверждён.",
                        "No dangerous programs found. $attentionCount apps have an unverified source.")
                }
            } else {
                l("Xavfli dasturlar topilmadi, lekin quyidagi topilmalarni ko‘rib chiqing.",
                    "Хавфли дастурлар топилмади, лекин қуйидаги топилмаларни кўриб чиқинг.",
                    "Опасных программ не найдено, но проверьте найденные предупреждения.",
                    "No dangerous programs found, but review the warnings below.")
            }
        }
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
    }
    c.addView(text(heroSubtitle, 14f, muted = true).apply {
        gravity = Gravity.CENTER
        textAlignment = View.TEXT_ALIGNMENT_CENTER
        setPadding(dp(14), 0, dp(14), 0)
    })

    gap(c, 20)
    c.addView(View(this).apply {
        setBackgroundColor(dividerColor)
        alpha = dividerAlpha
        layoutParams = LinearLayout.LayoutParams(-1, dp(1))
    })
    val statsRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(14), 0, dp(14))
    }
    fun addStatCell(count: Int, label: String, color: Int) {
        val cell = UiKit.stack(this).apply { gravity = Gravity.CENTER }
        cell.addView(text(count.toString(), 22f, bold = true).apply {
            gravity = Gravity.CENTER
            setTextColor(color)
        })
        cell.addView(text(label, 12f, muted = true).apply {
            gravity = Gravity.CENTER
            textAlignment = View.TEXT_ALIGNMENT_CENTER
        })
        statsRow.addView(cell, LinearLayout.LayoutParams(0, -2, 1f))
    }
    fun addStatDivider() {
        statsRow.addView(View(this).apply {
            setBackgroundColor(dividerColor)
            alpha = dividerAlpha
            layoutParams = LinearLayout.LayoutParams(dp(1), dp(34))
        })
    }
    addStatCell(checkedCount, l("tekshirildi", "текширилди", "проверено", "checked"), p.text)
    addStatDivider()
    addStatCell(dangerousCount, l("xavfli", "хавфли", "опасных", "dangerous"),
        if (dangerousCount > 0) p.red else p.green)
    addStatDivider()
    addStatCell(attentionCount,
        l("shubhali", "шубҳали", "подозрительных", "suspicious"),
        if (attentionCount > 0) warnColor else p.muted)
    c.addView(statsRow, LinearLayout.LayoutParams(-1, -2))
    c.addView(View(this).apply {
        setBackgroundColor(dividerColor)
        alpha = dividerAlpha
        layoutParams = LinearLayout.LayoutParams(-1, dp(1))
    })

    gap(c, 18)
    if (visibleIssues.isNotEmpty()) {
        add(c, l("E’tibor talab etiladi", "Эътибор талаб этилади", "Требует внимания", "Needs attention"),
            16f, bold = true)
        gap(c, 12)
        val detailsLabel = l("Tafsilotlar", "Тафсилотлар", "Детали", "Details")
        for (issue in visibleIssues) {
            val entry = report[issue.label]
            val storedFile = if (entry == null) storedIssues[issue.label] else null
            val malicious = issue.verdict == Verdict.MALICIOUS
            val highRisk = dangerousIssue(issue) && !malicious
            val isDangerous = malicious || highRisk
            val isOverlayReview = !isDangerous && issue.reason.startsWith("Overlay permission requested")
            val statusColor = if (isDangerous) p.red else if (isOverlayReview) p.muted else warnColor
            val displayName = entry?.name ?: storedFile?.filename ?: issue.label

            val cardView = card(c) { cardBox ->
                val openDetails: () -> Unit = {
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

                val head = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true; isFocusable = true
                    contentDescription = displayName
                    setOnClickListener { openDetails() }
                }
                head.addView(when {
                    entry != null -> AppIcons.installed(this, entry.pkg, entry.updateTime)
                    storedFile != null -> AppIcons.archive(this, storedFile.path, storedFile.size, storedFile.modified)
                    else -> UiKit.iconBox(this, "warning", statusColor,
                        if (isDangerous) (if (dark) 0xFF4B2430.toInt() else 0xFFFFE4E8.toInt()) else heroBg, 44)
                })
                val headText = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
                headText.addView(text(displayName, 16f, bold = true).apply {
                    maxLines = 2
                    ellipsize = TextUtils.TruncateAt.END
                })
                val statusText = when {
                    storedFile != null && isDangerous -> l("Xavfli fayl", "Хавфли файл", "Опасный файл", "Dangerous file")
                    isDangerous -> l("Xavfli ilova", "Хавфли илова", "Опасное приложение", "Dangerous app")
                    isOverlayReview -> l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                    storedFile != null -> l("Shubhali fayl", "Шубҳали файл", "Подозрительный файл", "Suspicious file")
                    issue.reason.startsWith("Unverified app store:") ->
                        l("Shubhali — tasdiqlanmagan do‘kon", "Шубҳали — тасдиқланмаган дўкон",
                            "Подозрительно — неподтверждённый магазин", "Suspicious — unverified app store")
                    issue.reason.startsWith("Unverified installation source") ->
                        l("Shubhali — tasdiqlanmagan manba", "Шубҳали — тасдиқланмаган манба",
                            "Подозрительно — неизвестный источник", "Suspicious — unverified source")
                    else -> l("Shubhali ilova", "Шубҳали илова", "Подозрительное приложение", "Suspicious app")
                }
                headText.addView(text(statusText, 13f, bold = true).apply { setTextColor(statusColor) })
                head.addView(headText, LinearLayout.LayoutParams(0, -2, 1f))
                cardBox.addView(head)

                gap(cardBox, 10)
                val description = when {
                    storedFile != null -> {
                        val parentDir = File(storedFile.path).parentFile?.name.orEmpty()
                        val folderPrefix = if (parentDir.isNotBlank()) {
                            val folderName = if (parentDir.equals("Download", true) || parentDir.equals("Downloads", true)) {
                                l("«Yuklamalar»", "«Юкламалар»", "«Загрузки»", "\"Downloads\"")
                            } else {
                                "«$parentDir»"
                            }
                            l("$folderName papkasidagi saqlangan APK fayl. ",
                                "$folderName папкасидаги сақланган APK файл. ",
                                "Сохранённый APK-файл в папке $folderName. ",
                                "Saved APK file in $folderName. ")
                        } else ""
                        folderPrefix + if (malicious) {
                            l("Xavfli deb belgilangan.", "Хавфли деб белгиланган.", "Отмечен как опасный.", "Marked as dangerous.")
                        } else {
                            localizedReason(issue.reason, apkFile = true)
                        }
                    }
                    else -> localizedReason(issue.reason, apkFile = SplitArchiveScanner.classifyFileName(issue.label) != null)
                }
                add(cardBox, description, 13.5f, muted = true)

                gap(cardBox, 14)
                val actions = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    isBaselineAligned = false
                }
                val detailsBtn = text(detailsLabel, 14f, bold = true).apply {
                    gravity = Gravity.CENTER
                    maxLines = 1
                    setTextColor(if (dark) 0xFFE7EDFF.toInt() else 0xFF22456F.toInt())
                    background = RippleDrawable(
                        ColorStateList.valueOf(0x33276BF1),
                        UiKit.shape(p.tint, dp(15).toFloat(),
                            if (dark) 0xFF566482.toInt() else 0xFFAABBD6.toInt(), dp(1)),
                        null)
                    isClickable = true; isFocusable = true
                    contentDescription = "$displayName: $detailsLabel"
                    setOnClickListener { openDetails() }
                }
                actions.addView(detailsBtn, LinearLayout.LayoutParams(0, dp(48), 1f))

                val canRemoveApp = entry != null && !entry.systemApp
                if (canRemoveApp || storedFile != null) {
                    val deleteLabel = if (storedFile != null)
                        l("Faylni o‘chirish", "Файлни ўчириш", "Удалить файл", "Delete file")
                    else l("O‘chirish", "Ўчириш", "Удалить", "Delete")
                    val deleteBg = if (isDangerous) {
                        UiKit.shape(p.red, dp(15).toFloat())
                    } else {
                        UiKit.shape(if (dark) 0xFF451F2A.toInt() else 0xFFFDEEF0.toInt(), dp(15).toFloat(),
                            if (dark) 0xFF7A384B.toInt() else 0xFFF2B6BE.toInt(), dp(1))
                    }
                    val deleteBtn = text(deleteLabel, 14f, bold = true).apply {
                        gravity = Gravity.CENTER
                        maxLines = 1
                        setTextColor(if (isDangerous) Color.WHITE else if (dark) 0xFFFF96A6.toInt() else p.red)
                        background = RippleDrawable(
                            ColorStateList.valueOf(if (isDangerous) 0x44FFFFFF else 0x33FF405C),
                            deleteBg, null)
                        isClickable = true; isFocusable = true
                        contentDescription = "$displayName: $deleteLabel"
                        setOnClickListener {
                            if (storedFile != null) confirmDeleteStoredApk(storedFile)
                            else confirmUninstall(entry!!.pkg, entry.name)
                        }
                    }
                    actions.addView(deleteBtn, LinearLayout.LayoutParams(0, dp(48), 1f).apply {
                        marginStart = dp(10)
                    })
                }
                cardBox.addView(actions)
            }
            if (isDangerous) {
                (cardView.background as? GradientDrawable)?.setStroke(
                    dp(1), if (dark) 0xFF8C3A4E.toInt() else 0xFFE88A96.toInt()
                )
            }
        }
    }

    card(c) { downloadedCard ->
        if (!summary.sharedStorageIncluded && summary.mode != ManualScanWorker.MODE_FILES &&
            !(ManualScanWorker.lastCompletedAt(this) > 0L &&
                ManualScanWorker.loadResult(this, ManualScanWorker.activeId(this))?.let {
                    it.mode == ManualScanWorker.MODE_FILES && it.fileApksChecked > 0
                } == true)) {
            val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            top.addView(UiKit.Icon(this, "info", warnColor), LinearLayout.LayoutParams(dp(20), dp(20)))
            top.addView(text(l("Yuklangan fayllar tekshirilmagan", "Юкланган файллар текширилмаган",
                "Скачанные файлы не проверены", "Downloaded files not checked"), 14.5f, bold = true).apply {
                setPadding(dp(10), 0, 0, 0)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            downloadedCard.addView(top)
            gap(downloadedCard, 6)
            add(downloadedCard, l("Yuklangan APK fayllarni tekshirish uchun fayllarga ruxsat bering.",
                "Юкланган APK файлларни текшириш учун файлларга рухсат беринг.",
                "Разрешите доступ к файлам, чтобы проверить скачанные APK.",
                "Allow file access to check downloaded APK files."), 13.5f, muted = true)
            gap(downloadedCard, 8)
            val link = text(l("Ruxsat berish va tekshirish", "Рухсат бериш ва текшириш",
                "Разрешить и проверить", "Allow and scan"), 14f, bold = true).apply {
                setTextColor(p.blue)
                setPadding(0, dp(4), 0, dp(4))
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
            downloadedCard.addView(link)
        } else if (summary.sharedStorageIncluded && (summary.moreStorageApks || (detailedCleanCompleted && incomplete))) {
            val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            top.addView(UiKit.Icon(this, "info", warnColor), LinearLayout.LayoutParams(dp(20), dp(20)))
            top.addView(text(l("Ayrim fayllar to‘liq tekshirilmadi", "Айрим файллар тўлиқ текширилмади",
                "Некоторые файлы не проверены полностью", "Some files were not fully checked"), 14.5f, bold = true).apply {
                setPadding(dp(10), 0, 0, 0)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            downloadedCard.addView(top)
            gap(downloadedCard, 6)
            add(downloadedCard, if (summary.moreStorageApks) l("Yana APK fayllar qoldi. Keyingi tekshiruv davom etadi.",
                "Яна APK файллар қолди. Кейинги текширув давом этади.",
                "Остались ещё APK-файлы. Следующая проверка продолжит с этого места.",
                "More APK files remain in storage. The next scan will continue from the checkpoint.")
            else l("Ayrim fayllarni ochib bo‘lmadi yoki o‘tkazib yuborildi.",
                "Айрим файлларни очиб бўлмади ёки ўтказиб юборилди.",
                "Часть файлов не удалось прочитать или они были пропущены.",
                "Some files could not be read or were skipped during inspection."), 13.5f, muted = true)
        } else {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            row.addView(UiKit.Icon(this, "checkcircle", p.green), LinearLayout.LayoutParams(dp(22), dp(22)))
            val words = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
            add(words, l("Yuklangan fayllar tekshirildi", "Юкланган файллар текширилди",
                "Скачанные файлы проверены", "Downloaded files checked"), 14.5f, bold = true)
            add(words, l("${summary.fileApksChecked} ta APK fayl", "${summary.fileApksChecked} та APK файл",
                "${summary.fileApksChecked} ${ruPlural(summary.fileApksChecked, "APK-файл", "APK-файла", "APK-файлов")}",
                enCount(summary.fileApksChecked, "APK file", "APK files")), 13f, muted = true)
            row.addView(words, LinearLayout.LayoutParams(0, -2, 1f))
            downloadedCard.addView(row)
        }
    }

    gap(c, 4)
    button(c, l("Qayta tekshirish", "Қайта текшириш", "Проверить снова", "Scan again")) { startDeviceScan() }

    val moreLabel = l("Qo‘shimcha", "Қўшимча", "Дополнительно", "More")
    val moreBtn = text(moreLabel, 15f).apply {
        gravity = Gravity.CENTER
        minHeight = dp(48)
        setTextColor(if (dark) 0xFFCBD7EF.toInt() else p.muted)
        background = RippleDrawable(
            ColorStateList.valueOf(0x336BA1FF),
            UiKit.shape(Color.TRANSPARENT, dp(15).toFloat()),
            null)
        isClickable = true; isFocusable = true
        contentDescription = moreLabel
        setOnClickListener { show("scan_more") }
    }
    c.addView(moreBtn, LinearLayout.LayoutParams(-1, -2))
}

/** Sub-menu for secondary scan views and technical scan counters. */
internal fun MainActivity.scanMorePage(c: LinearLayout) {
    val back = text(l("‹ Tekshiruv natijalari", "‹ Текширув натижалари", "‹ Результаты проверки", "‹ Scan results"),
        14f, bold = true).apply {
        setTextColor(p.blue); setPadding(0, dp(5), 0, dp(13))
        isClickable = true; isFocusable = true
        setOnClickListener { show("scan") }
    }
    c.addView(back)
    add(c, l("Qo‘shimcha", "Қўшимча", "Дополнительно", "More"), 23f, bold = true)
    gap(c, 5)
    add(c, l("Tekshiruv bo‘limlari va texnik ma’lumotlar.",
        "Текширув бўлимлари ва техник маълумотлар.",
        "Дополнительные разделы и сведения о проверке.",
        "Additional sections and scan details."), 13f, muted = true)
    gap(c, 15)
    card(c) { block ->
        row(block, "app-status",
            l("Ilovalar", "Иловалар", "Приложения", "Apps"),
            l("O‘rnatilgan ilovalar natijalari", "Ўрнатилган иловалар натижалари",
                "Все проверенные приложения", "All checked installed apps"),
            onRow = { show("apps") })
        block.addView(UiKit.divider(this))
        row(block, "download",
            l("Xotiradagi APK fayllar", "Хотирадаги APK файллар",
                "APK-файлы в памяти телефона", "Stored APK files"),
            l("Saqlangan o‘rnatish fayllari", "Сақланган ўрнатиш файллари",
                "Сохранённые установочные файлы", "Saved installer archives"),
            onRow = { show("stored_apks") })
    }
    scanSummary?.let { summary ->
        val dangerousCount = summary.maliciousCount + summary.highRiskCount
        val detailedCleanCompleted = summary.mode == ManualScanWorker.MODE_DETAILED &&
            !summary.cancelled && dangerousCount == 0 && summary.warnings == 0 &&
            summary.coverage != ScanCoverage.NOT_ANALYZED
        card(c) { block ->
            add(block, l("Texnik tafsilotlar", "Техник тафсилотлар", "Технические сведения", "Technical details"),
                16f, bold = true)
            gap(block, 4)
            add(block, when {
                detailedCleanCompleted || summary.coverage == ScanCoverage.FULL ->
                    l("Tekshiruv yakunlandi", "Текширув якунланди", "Проверка завершена", "Scan completed")
                summary.coverage == ScanCoverage.PARTIAL ->
                    l("Qisman tekshirildi", "Қисман текширилди", "Проверено частично", "Partially scanned")
                else -> l("Tekshirilmagan", "Текширилмаган", "Не проверено", "Not analyzed")
            }, 12.5f, muted = true)
            if (summary.partiallyAnalyzed > 0 && !summary.moreStorageApks) {
                gap(block, 6)
                add(block, l("Ba’zi ilovalarning kodi to‘liq ko‘rilmagan. Zararli ilovalar ro‘yxati baribir tekshirildi.",
                    "Айрим иловалар коди тўлиқ кўрилмади. Зарарли иловалар рўйхати барибир текширилди.",
                    "Не весь код приложений проверен. База известных угроз всё равно проверена.",
                    "Some app code was not fully inspected. Known threat records were still checked."), 12f, muted = true)
            }
            if (summary.moreStorageApks) {
                gap(block, 6)
                add(block, l("Yana APK fayllar bor. Keyingi tekshiruv davom etadi.",
                    "Яна APK файллар бор. Кейинги текширув давом этади.",
                    "Есть ещё APK. Следующая проверка продолжит поиск.",
                    "More APK files remain. The next scan resumes from the checkpoint."), 12f, muted = true)
            }
            gap(block, 8)
            info(block, l("O‘rnatilgan ilovalar", "Ўрнатилган иловалар", "Установленные приложения", "Installed apps"), summary.installedChecked.toString())
            info(block, "APK ${l("fayllar", "файллар", "файлов", "files")}", summary.fileApksChecked.toString())
            info(block, l("Ma’lum zararli", "Маълум зарарли", "Известные угрозы", "Known malware"), summary.maliciousCount.toString())
            info(block, l("Shubhali topilmalar", "Шубҳали топилмалар", "Подозрительные находки", "Suspicious findings"), summary.suspiciousCount.toString())
            info(block, l("Noma’lum manbalar", "Номаълум манбалар", "Непроверенные источники", "Unverified sources"), summary.unverifiedSourceCount.toString())
            info(block, l("Jami ogohlantirish", "Жами огоҳлантириш", "Всего предупреждений", "Total warnings"), summary.warnings.toString())
            info(block, l("Zararli ro‘yxatda yo‘q", "Зарарли рўйхатда йўқ", "Нет в базе угроз", "Not in malware list"), summary.unknown.toString())
            info(block, l("O‘tkazib yuborilgan", "Ўтказиб юборилган", "Пропущено", "Skipped"), summary.skipped.toString())
        }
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
    button(c, l("APK yoki ZIP faylni tekshirish", "APK ёки ZIP файлни текшириш",
        "Проверить APK или ZIP-файл", "Check an APK or ZIP file"), primary = false) { selectFile() }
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
    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        val isPlainApk = SplitArchiveScanner.classifyFileName(entry.filename) == SplitArchiveScanner.ArchiveKind.APK
        val perms = if (isPlainApk && !isNotScanned) {
            requestedAccessPermissions(appCtx.packageManager, null, entry.path)
        } else emptySet()
        mainHandler.post {
            val act = actRef.get() ?: return@post
            if (act.isFinishing || act.isDestroyed) return@post
            val accessSection = if (perms.isNotEmpty()) act.formatRequestedAccessSummary(perms) else ""
            val detailsMessage = buildString {
                append(act.localizedReason(entry.reason, apkFile = true))
                if (accessSection.isNotBlank()) append("\n\n$accessSection")
                append("\n\n" + act.l("Saqlangan joyi:", "Сақланган жойи:", "Расположение файла:", "File location:") + "\n${entry.path}")
            }
            AlertDialog.Builder(act)
                .setTitle("$title — ${entry.filename}")
                .setMessage(detailsMessage)
                .setPositiveButton(act.l("Fayl kodini ko‘rish", "Файл кодини кўриш", "Код файла", "File ID code")) { _, _ ->
                    act.showStoredApkSha256(entry)
                }
                .setNeutralButton(act.l("O‘chirish", "Ўчириш", "Удалить", "Delete")) { _, _ ->
                    act.confirmDeleteStoredApk(entry)
                }
                .setNegativeButton(act.l("Yopish", "Ёпиш", "Закрыть", "Close"), null)
                .show().also { act.styleDialog(it) }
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
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        val sha = runCatching {
            val file = File(entry.path)
            if (!StoredApkStore.isSharedApk(file) || !file.isFile || !file.canRead()) null
            else ScanEngine.sha256(file)
        }.getOrNull()
        mainHandler.post {
            val act = actRef.get() ?: return@post
            act.pendingApkHash = false
            if (act.isFinishing || act.isDestroyed) return@post
            if (sha != null && sha.matches(Regex("[a-fA-F0-9]{64}"))) {
                act.showSha256Dialog(entry.filename, sha)
            } else {
                Toast.makeText(act, act.l("Fayl kodini olib bo‘lmadi", "Файл кодини олиб бўлмади",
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
            val appCtx = applicationContext
            val actRef = WeakReference(this)
            val mainHandler = handler
            Thread({
                val file = File(entry.path)
                val deleted = runCatching {
                    StoredApkStore.isSharedApk(file) && file.length() == entry.size &&
                        file.lastModified() == entry.modified && file.delete()
                }.getOrDefault(false)
                val updatedSummary = if (deleted) {
                    StoredApkStore.remove(appCtx, entry.path)
                    runCatching { ProtectionStatus.recomputeAfterRemoval(appCtx) }
                    ManualScanWorker.removeIssue(appCtx, entry.path)
                } else null
                mainHandler.post {
                    val act = actRef.get() ?: return@post
                    if (!act.isFinishing && !act.isDestroyed) {
                        if (deleted) {
                            act.storedSnapshot = act.storedSnapshot.filterNot { it.path == entry.path }
                            act.scanSummary = updatedSummary ?: act.scanSummary?.let { old ->
                                old.copy(issues = old.issues.filterNot { it.label == entry.path })
                            }
                            act.appsSnapshotAt = 0L
                        }
                        Toast.makeText(act, if (deleted) act.l("APK o‘chirildi", "APK ўчирилди",
                            "APK удалён", "APK deleted") else act.l("O‘chirib bo‘lmadi. Fayl o‘zgargan yoki ruxsat yo‘q.",
                            "Ўчирилмади. Файл ўзгарган ёки рухсат йўқ.",
                            "Не удалось удалить: файл изменился или нет доступа.",
                            "Could not delete: file changed or access denied."), Toast.LENGTH_LONG).show()
                        if (act.page in setOf("stored_apks", "scan", "home")) act.render()
                    }
                }
            }, "QALQON-ApkDelete").start()
        }
        .show().also { styleDialog(it) }
}

internal fun MainActivity.filePage(c: LinearLayout) {
    add(c, l("APK / ZIP tekshiruvi", "APK / ZIP текшируви", "Проверка APK / ZIP", "APK / ZIP scan"), 26f, bold = true); gap(c)
    val r = lastResult ?: MainActivity.ScanUiState.lastFileResult
    if (r == null) {
        if (MainActivity.ScanUiState.fileScanInFlight) {
            card(c) { add(it, l("Tekshirilmoqda...", "Текширилмоқда...", "Проверяется файл...", "Inspecting file..."), 17f) }
        } else {
            card(c) { add(it, l("Fayl tanlanmagan.", "Файл танланмаган.",
                "Файл не выбран.", "No file selected."), 16f, muted = true) }
            button(c, l("APK yoki ZIP tanlash", "APK ёки ZIP танлаш", "Выбрать APK или ZIP", "Select APK or ZIP")) { selectFile() }
            button(c, l("Asosiy sahifaga", "Асосий саҳифага", "На главную", "Back to home"), primary = false) { show("home") }
        }
        return
    }
    card(c) {
        val isOverlayReview = r.verdict != Verdict.MALICIOUS &&
            r.reasons.any { it.startsWith("Overlay permission requested") }
        val isZipBomb = r.verdict == Verdict.SUSPICIOUS &&
            r.reasons.any { it.startsWith("High-risk:") && it.contains("zip-bomb", ignoreCase = true) }
        val isHighRisk = r.verdict == Verdict.SUSPICIOUS &&
            r.reasons.any { reason -> reason.startsWith("High-risk:") }
        val isNotScanned = r.verdict == Verdict.UNKNOWN &&
            (r.coverage == ScanCoverage.NOT_ANALYZED ||
                r.reasons.any { SplitArchiveScanner.isNotScannedReason(it) })
        val verdict = if (isZipBomb)
            l("Xavfli fayl — zip-bomba", "Хавфли файл — zip-бомба", "Опасный файл — zip-бомба", "Dangerous file — zip-bomb")
            else if (isHighRisk)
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
        val verdictView = text(verdict, 23f, bold = true).apply {
            if (r.verdict == Verdict.MALICIOUS || isHighRisk) setTextColor(p.red)
        }
        it.addView(verdictView); gap(it)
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
    button(c, l("Boshqa fayl", "Бошқа файл", "Другой файл", "Another file")) { selectFile() }
    button(c, l("Tayyor", "Тайёр", "Готово", "Done"), primary = false) { show("home") }
}
