package uz.qalqon.app.ui

import android.animation.ValueAnimator
import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.SystemClock
import android.text.format.DateUtils
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.InstallGuardService
import uz.qalqon.app.security.ManualScanWorker
import uz.qalqon.app.security.PauseControl
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.security.ShieldPolicy
import uz.qalqon.app.security.Verdict
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Home protection dashboard, shield state copy, and confirmation dialogs. */
internal fun MainActivity.shieldStatus(): ProtectionStatus.State {
    val access = grantAccess()
    return ProtectionStatus.inspect(
        this,
        Prefs.effective(this) && access && InstallGuardService.connected,
        access
    )
}

internal fun MainActivity.statusMessage(
    status: ProtectionStatus.State = shieldStatus()
): Pair<String, String> = when (status.reason) {
    ProtectionStatus.Reason.RED_THREAT ->
        l("Xavf aniqlandi!", "Хавф аниқланди!", "Обнаружена угроза!", "Threat detected!") to
            l("Zararli ilovalarni o‘chirib, qayta tekshiring.", "Зарарли иловаларни ўчириб, қайта текширинг.",
                "Удалите вредоносные приложения и повторите проверку.", "Remove malicious apps and scan again.")
    ProtectionStatus.Reason.PAUSED ->
        l("Himoya vaqtincha to‘xtatildi", "Ҳимоя вақтинча тўхтатилди", "Защита временно на паузе", "Protection temporarily paused") to
            l("Tekshiruv, sayt va o‘rnatish himoyasi vaqtincha to‘xtagan.",
                "Текширув, сайт ва ўрнатиш ҳимояси вақтинча тўхтаган.",
                "Проверки, защита сайтов и контроль установки приостановлены.",
                "Scanning, website protection, and installation guard are paused.")
    ProtectionStatus.Reason.GUARD_OFF ->
        l("Himoya o‘chiq", "Ҳимоя ўчиқ", "Защита выключена", "Protection disabled") to
            l("O‘rnatish himoyasini qayta yoqing.", "Ўрнатиш ҳимоясини қайта ёқинг.",
                "Включите защиту установки.", "Turn on installation protection.")
    ProtectionStatus.Reason.PERMISSION_NEEDED ->
        l("Ruxsat kerak", "Рухсат керак", "Нужен доступ", "Permission needed") to
            l("O‘rnatish himoyasi yoqilmagan.", "Ўрнатиш ҳимояси ёқилмаган.",
                "Защита установки выключена.", "Install protection is not enabled.")
    ProtectionStatus.Reason.SERVICE_CONNECTING ->
        l("Xizmat ulanmoqda", "Хизмат уланмоқда", "Служба подключается", "Service connecting") to
            l("Android holatini tekshiring.", "Android ҳолатини текширинг.",
                "Проверьте разрешения Android.", "Check Android permissions.")
    ProtectionStatus.Reason.ORANGE_FINDINGS ->
        l("Shubhali ilovalar topildi", "Шубҳали иловалар топилди", "Найдены подозрительные приложения", "Suspicious apps found") to
            l("Natijalarni tekshiring yoki shubhali ilovalarni o‘chiring.", "Натижаларни текширинг ёки шубҳали иловаларни ўчиринг.",
                "Проверьте приложения или удалите подозрительные.", "Review or remove suspicious apps.")
    ProtectionStatus.Reason.ORANGE_PENDING_INSTALL ->
        l("Yangi ilova tekshirilmoqda", "Янги илова текширилмоқда", "Проверяется новое приложение", "Checking newly installed app") to
            l("O‘rnatilgan ilova tahlil qilinmoqda.", "Ўрнатилган илова таҳлил қилинмоқда.",
                "Идёт анализ установленного приложения.", "Analyzing the newly installed app.")
    ProtectionStatus.Reason.ORANGE_SCAN_NEEDED ->
        l("Tekshiruv kerak", "Текширув керак", "Требуется проверка", "Scan needed") to
            l("Ilovalarni tekshirish uchun tekshiruvni ishga tushiring.", "Иловаларни текшириш учун текширувни бошланг.",
                "Запустите проверку установленных приложений.", "Run a scan to check installed apps.")
    ProtectionStatus.Reason.ORANGE_DB_UPDATED ->
        l("Xavfsizlik bazasi yangilandi", "Хавфсизлик базаси янгиланди", "База угроз обновлена", "Threat database updated") to
            l("Yangi baza bilan qayta tekshiruv o‘tkazing.", "Янги база билан қайта текширув ўтказинг.",
                "Выполните проверку с обновлённой базой угроз.", "Run a scan with the updated threat database.")
    ProtectionStatus.Reason.BLUE_PROTECTED ->
        l("Siz himoyadasiz", "Сиз ҳимоядасиз", "Вы под защитой", "You're protected") to
            l("O‘rnatish himoyasi ishlayapti.", "Ўрнатиш ҳимояси ишлаяпти.",
                "Защита установки работает.", "Installation guard is active.")
}

/** Homepage from the supplied v0.6.3 reference. All numbers come from stored scans. */
internal fun MainActivity.home(c: LinearLayout) {
    val activity = this
    // Never query PackageManager synchronously while drawing the home screen.
    // The same asynchronously refreshed snapshot powers Home and the app list.
    val report = appsSnapshot ?: emptyList()
    if ((appsSnapshot == null || appsSnapshotAt == 0L ||
            SystemClock.elapsedRealtime() - appsSnapshotAt > 30_000L)
        && !appsLoading) loadAppsOffMainThread()
    val threatCount = report.count { it.group == "malicious" }
    // Include "review" (overlay-risk sideloads) in attention count so an ORANGE shield never shows 0 findings.
    val attentionCount = report.count { it.group == "suspicious" || it.group == "risky" || it.group == "review" }
    val fileThreats = storedSnapshot.filter(::savedApkShownDangerous)
    val fileRisks = storedSnapshot.filter {
        (it.verdict == Verdict.SUSPICIOUS || it.reason.startsWith("Overlay permission requested")) &&
            !savedApkShownDangerous(it)
    }
    val totalThreatCount = threatCount + fileThreats.size
    val totalAttentionCount = attentionCount + fileRisks.size
    val lastManual = ManualScanWorker.loadResult(this, ManualScanWorker.activeId(this))
    // The latest scan has its own type and counter. Stored APKs are never
    // added to the phone-app counter or to an earlier scan's total.
    val manualIsLatest = lastManual != null &&
        ManualScanWorker.lastCompletedAt(this) >= AppVerdictStore.completedAt(this)
    val completedAt = if (manualIsLatest) ManualScanWorker.lastCompletedAt(this)
        else AppVerdictStore.completedAt(this)
    val checkedCount = if (manualIsLatest) {
        if (lastManual!!.mode == ManualScanWorker.MODE_FILES) lastManual.fileApksChecked
        else lastManual.installedChecked
    } else if (report.isNotEmpty()) report.size
        else getSharedPreferences("background_scan", Context.MODE_PRIVATE).getInt("checked", 0)
    val latestWasFiles = manualIsLatest && lastManual!!.mode == ManualScanWorker.MODE_FILES
    val timeLabel = if (completedAt > 0L) {
        val today = DateUtils.isToday(completedAt)
        val time = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(completedAt))
        if (today) l("Bugun, ", "Бугун, ", "Сегодня, ", "Today, ") + time
        else DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(completedAt))
    } else l("Hali tekshirilmagan", "Ҳали текширилмаган", "Ещё не проверено", "Not scanned yet")
    val isDark = p.bg == 0xFF0A1024.toInt()
    // Hero includes the actual scan action, as in the design; no duplicate button below it.
    val hero = UiKit.stack(this, 17).apply {
        gravity = Gravity.CENTER_HORIZONTAL
        background = if (isDark)
            GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF303049.toInt(), 0xFF1A2442.toInt())).apply {
                cornerRadius = dp(23).toFloat(); setStroke(dp(1), 0xFF414E77.toInt())
            } else UiKit.shape(0xFFFFFAF5.toInt(), dp(23).toFloat(), p.border)
    }
    val disc = FrameLayout(this).apply {
        elevation = dp(4).toFloat()
    }
    disc.addView(UiKit.Icon(this, "shield", Color.WHITE),
        FrameLayout.LayoutParams(dp(57), dp(57), Gravity.CENTER))
    hero.addView(disc, LinearLayout.LayoutParams(dp(106), dp(106)).apply {
        topMargin = dp(9); bottomMargin = dp(9)
    })
    val checking = scanInProgress || initialScanRunning
    val heading = text("", 22f, bold = true).apply { gravity = Gravity.CENTER }
    val subtitle = text("", 13f, muted = true).apply { gravity = Gravity.CENTER }
    hero.addView(heading)
    hero.addView(subtitle)
    homeScanSubtitle = subtitle
    fun updateHero() {
        val status = shieldStatus()
        val state = ShieldPolicy.dashboardLevel(status.level, totalThreatCount, totalAttentionCount)
        val accent = when (state) {
            ShieldPolicy.Level.RED -> p.red
            ShieldPolicy.Level.ORANGE -> 0xFFF5A02C.toInt()
            ShieldPolicy.Level.BLUE -> 0xFF398FFF.toInt()
            ShieldPolicy.Level.GRAY -> 0xFF8995AB.toInt()
        }
        val statusCopy = statusMessage(status)
        val title = when {
            threatCount > 0 -> l("$threatCount ta xavfli ilova topildi", "$threatCount та хавфли илова топилди",
                "$threatCount ${ruPlural(threatCount, "опасное приложение", "опасных приложения", "опасных приложений")}",
                "${enCount(threatCount, "dangerous app", "dangerous apps")} found")
            fileThreats.isNotEmpty() -> l("${fileThreats.size} ta xavfli APK fayl topildi",
                "${fileThreats.size} та хавфли APK файл топилди",
                "Найдено ${ruPlural(fileThreats.size, "опасный APK-файл", "опасных APK-файла", "опасных APK-файлов")}: ${fileThreats.size}",
                "${enCount(fileThreats.size, "dangerous APK file", "dangerous APK files")} found")
            state == ShieldPolicy.Level.GRAY || state == ShieldPolicy.Level.RED -> statusCopy.first
            attentionCount > 0 -> l("$attentionCount ta ilovaga e’tibor kerak", "$attentionCount та иловага эътибор керак",
                "$attentionCount ${ruPlural(attentionCount, "приложение требует внимания", "приложения требуют внимания", "приложений требуют внимания")}",
                if (attentionCount == 1) "1 app needs attention" else "$attentionCount apps need attention")
            fileRisks.isNotEmpty() -> l("${fileRisks.size} ta APK faylni ko‘rib chiqing",
                "${fileRisks.size} та APK файлни кўриб чиқинг", "Проверьте APK: ${fileRisks.size}",
                "Review ${enCount(fileRisks.size, "saved APK file", "saved APK files")}")
            else -> statusCopy.first
        }
        disc.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(accent)
            setStroke(dp(8), when (state) {
                ShieldPolicy.Level.RED -> if (isDark) 0xFF7A2D3C.toInt() else 0xFFFFC5CC.toInt()
                ShieldPolicy.Level.ORANGE -> if (isDark) 0xFF795B45.toInt() else 0xFFFFE0B2.toInt()
                ShieldPolicy.Level.BLUE -> if (isDark) 0xFF214A82.toInt() else 0xFFC5DEFF.toInt()
                ShieldPolicy.Level.GRAY -> if (isDark) 0xFF475166.toInt() else 0xFFD5DCE8.toInt()
            })
        }
        heading.text = if (checking) l("Telefon tekshirilmoqda", "Телефон текширилмоқда",
            "Проверка телефона", "Scanning phone") else title
        subtitle.text = if (!checking) {
            if (state == ShieldPolicy.Level.GRAY ||
                (state == ShieldPolicy.Level.ORANGE && totalAttentionCount == 0 && totalThreatCount == 0)) {
                statusCopy.second
            } else {
                l("Oxirgi tekshiruv: ", "Охирги текширув: ", "Последняя проверка: ", "Last scan: ") + timeLabel
            }
        } else if (scanInProgress) manualScanLabel()
        else if (initialScanTotal > 0) scanProgressLabel(initialScanChecked, initialScanTotal)
        else l("Tekshiruv boshlanmoqda…", "Текширув бошланмоқда…", "Проверка начинается…", "Preparing the first scan…")
    }
    updateHero()
    refreshProtectionViews.add(::updateHero)
    if (checking) {
        homeScanProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            val count = if (scanInProgress) scanPercent else initialScanChecked
            val maximum = if (scanInProgress) 100 else initialScanTotal
            isIndeterminate = if (scanInProgress) !scanPercentAvailable else maximum <= 0
            max = maximum.coerceAtLeast(1)
            progress = count.coerceIn(0, max)
            progressTintList = ColorStateList.valueOf(p.blue)
        }.also { hero.addView(it, LinearLayout.LayoutParams(-1, dp(8)).apply { topMargin = dp(12) }) }
        homeScanCurrentLabel = text(if (scanInProgress) scanName.take(90)
            else initialScanCurrent.take(90), 12f, muted = true).also {
            it.gravity = Gravity.CENTER; it.textAlignment = View.TEXT_ALIGNMENT_CENTER
            hero.addView(it)
        }
        gap(hero, 6)
        button(hero, l("Jarayonni ko‘rish", "Жараённи кўриш", "Открыть проверку", "View scan")) { show("scan") }
    } else {
        homeScanProgressBar = null; homeScanCurrentLabel = null
        gap(hero, 5)
        button(hero, l("Telefonni tekshirish", "Телефонни текшириш", "Проверить телефон", "Scan phone")) { startDeviceScan() }
    }
    c.addView(hero, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(11) })
    // Detailed scanning is a manual action, never a permanent change to normal scans.
    val detailedLabel = l("Batafsil tekshiruv", "Батафсил текширув", "Подробная проверка", "Detailed scan")
    val detailedIconColor = if (p.bg == 0xFF0A1024.toInt()) 0xFFE7EDFF.toInt() else 0xFF22456F.toInt()
    val detailedBtn = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER
        minimumHeight = dp(56)
        setPadding(dp(12), dp(6), dp(12), dp(6))
        background = RippleDrawable(
            ColorStateList.valueOf(0x33276BF1),
            UiKit.shape(p.tint, dp(17).toFloat(),
                if (p.bg == 0xFF0A1024.toInt()) 0xFF566482.toInt() else 0xFFAABBD6.toInt(), dp(1)),
            null)
        elevation = 0f
        isClickable = true
        isFocusable = true
        contentDescription = detailedLabel
        setOnTouchListener { view, event ->
            if (ValueAnimator.areAnimatorsEnabled()) {
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> view.animate().scaleX(.985f).scaleY(.96f).setDuration(85).start()
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                        view.animate().scaleX(1f).scaleY(1f).setDuration(155).start()
                }
            }
            false
        }
        setOnClickListener { startDeviceScan(detailed = true) }
        addView(UiKit.Icon(activity, "search", detailedIconColor),
            LinearLayout.LayoutParams(dp(20), dp(20)).apply { marginEnd = dp(8) })
        addView(TextView(activity).apply {
            text = detailedLabel
            textSize = 16f
            maxLines = 2
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(detailedIconColor)
            gravity = Gravity.CENTER
        }, LinearLayout.LayoutParams(-2, -2))
    }
    c.addView(detailedBtn, LinearLayout.LayoutParams(-1, -2).apply {
        topMargin = dp(3)
        bottomMargin = dp(10)
    })
    // First-run progress is shown in the hero, not a second scan card.
    initialScanProgress = null; initialScanCaption = null; initialScanCurrentView = null
    if (threatCount > 0 || attentionCount > 0) {
        val warning = UiKit.stack(this, 17).apply {
            background = UiKit.shape(p.card, dp(22).toFloat(),
                if (p.bg == 0xFF0A1024.toInt()) 0xFFB78343.toInt() else 0xFFE6BB80.toInt())
        }
        val line = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            isClickable = true; isFocusable = true
            setOnClickListener { appsFilter = if (threatCount > 0) "malicious" else "risky"; show("apps") }
        }
        line.addView(UiKit.iconBox(this, "warning",
            if (p.bg == 0xFF0A1024.toInt()) 0xFFFFC579.toInt() else 0xFFA76608.toInt(),
            if (p.bg == 0xFF0A1024.toInt()) 0xFF674837.toInt() else 0xFFFFF0D9.toInt(), 47))
        val words = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
        add(words, if (threatCount > 0) l("$threatCount ta xavfli ilovani tekshiring", "$threatCount та хавфли иловани текширинг",
            "Проверьте ${ruPlural(threatCount, "опасное приложение", "опасных приложения", "опасных приложений")}: $threatCount",
            "Review ${enCount(threatCount, "dangerous app", "dangerous apps")}")
        else l("$attentionCount ta ilovani ko‘rib chiqing", "$attentionCount та иловани кўриб чиқинг",
            "Проверьте ${ruPlural(attentionCount, "приложение", "приложения", "приложений")}: $attentionCount",
            "Review ${enCount(attentionCount, "app", "apps")}"), 16f, bold = true)
        add(words, if (threatCount > 0) l("Xavfli belgi topilgan.", "Хавфли белги топилди.",
            "Обнаружен опасный признак.", "Malicious evidence was found.")
        else l("Ilova ma’lumotlarini ko‘rib chiqing.", "Илова маълумотларини кўриб чиқинг.",
            "Просмотрите сведения о приложении.", "Review the app details."), 12f, muted = true)
        line.addView(words, LinearLayout.LayoutParams(0, -2, 1f))
        line.addView(UiKit.Icon(this, "chevron", 0xFFFFC579.toInt()),
            LinearLayout.LayoutParams(dp(15), dp(19)))
        warning.addView(line)
        gap(warning, 12)
        button(warning, l("Natijani ko‘rish", "Натижани кўриш", "Посмотреть результат", "View result"),
            primary = false) { appsFilter = if (threatCount > 0) "malicious" else "risky"; show("apps") }
        c.addView(warning, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
    }
    if (fileThreats.isNotEmpty() || fileRisks.isNotEmpty()) {
        card(c) { block ->
            val serious = fileThreats.isNotEmpty()
            val tone = if (serious) p.red else 0xFFE8A044.toInt()
            val headingText = l("Yuklab olingan APK fayllarni ko‘rib chiqing", "Юклаб олинган APK файлларни кўриб чиқинг",
                "Проверьте скачанные APK-файлы", "Review downloaded APK files")
            val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            head.addView(UiKit.iconBox(this, "warning", tone,
                if (p.bg == 0xFF0A1024.toInt()) {
                    if (serious) 0xFF4B2430.toInt() else 0xFF483723.toInt()
                } else {
                    if (serious) 0xFFFFE4E8.toInt() else 0xFFFFF0D9.toInt()
                }, 43))
            val labels = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
            add(labels, headingText, 16f, bold = true)
            head.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
            block.addView(head)
            gap(block, 8)
            button(block, l("APK fayllarni ko‘rish", "APK файлларни кўриш", "Посмотреть APK", "Review saved APK files"),
                primary = false) { show("stored_apks") }
        }
    }
    card(c) { protection ->
        add(protection, l("Himoya", "Ҳимоя", "Защита", "Protection"), 17f, bold = true)
        row(protection, "shieldcheck", l("O‘rnatishni nazorat qilish", "Ўрнатишни назорат қилиш",
            "Контроль установки", "Installation guard"),
            { if (guardLive()) l("Yoqilgan", "Ёқилган", "Включено", "Enabled")
            else if (!Prefs.enabled(this)) l("O‘chirilgan", "Ўчирилган", "Выключено", "Off")
            else l("Ruxsat yoki ulanish kerak", "Рухсат ёки уланиш керак", "Нужен доступ", "Permission needed") },
            checked = { guardLive() }, onSwitch = { enabled ->
                if (enabled && !grantAccess()) show("setup")
                else if (!enabled) confirmDisableGuard()
                else {
                    Prefs.setEnabled(this, true)
                    PauseControl.resume(this)
                    ProtectionStatus.stateChanged(this)
                }
            }, onRow = { show("setup") })
        protection.addView(UiKit.divider(this))
        row(protection, "globe", l("Veb-himoya", "Веб-ҳимоя", "Веб-защита", "Web protection"),
            { if (Prefs.isPaused(this)) l("Vaqtincha to‘xtatilgan", "Вақтинча тўхтатилган",
                "Временно приостановлена", "Temporarily paused")
            else if (vpnLive()) l("Yoqilgan — saytlar tekshiriladi", "Ёқилган — сайтлар текширилади",
                "Включено — сайты проверяются", "On — websites checked")
            else if (vpnWaiting()) l("Internet kutilmoqda — avtomatik ulanadi", "Интернет кутилмоқда — автоматик уланади",
                "Ожидание сети — подключится автоматически", "Waiting for internet — connects automatically")
            else l("O‘chirilgan", "Ўчирилган", "Выключено", "Off") },
            checked = { vpnLive() || vpnWaiting() }, onSwitch = { if (it) requestVpnConsent() else confirmStopVpn() },
            onRow = { show("web_home") })
        vpnModeSelector(protection)
    }
    card(c) { summary ->
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val words = UiKit.stack(this)
        words.addView(text(l("Oxirgi tekshiruv", "Охирги текширув", "Последняя проверка", "Latest scan"),
            16f, bold = true).apply {
            setTextColor(if (totalThreatCount > 0) p.red else if (totalAttentionCount > 0)
                0xFFFFB34E.toInt() else p.text)
        })
        add(words, if (completedAt > 0 && latestWasFiles)
            l("$checkedCount ta APK fayl tekshirildi", "$checkedCount та APK файл текширилди",
                "Проверено ${ruPlural(checkedCount, "APK-файл", "APK-файла", "APK-файлов")}: $checkedCount",
                "${enCount(checkedCount, "saved APK file", "saved APK files")} checked")
        else if (completedAt > 0) l("$checkedCount ta ilova ko‘rib chiqildi", "$checkedCount та илова кўриб чиқилди",
            "Проверено ${ruPlural(checkedCount, "приложение", "приложения", "приложений")}: $checkedCount",
            "${enCount(checkedCount, "app", "apps")} reviewed")
            else l("Hali tekshirilmagan", "Ҳали текширилмаган", "Проверок ещё нет", "Not scanned yet"), 12f, muted = true)
        head.addView(words, LinearLayout.LayoutParams(0, -2, 1f))
        val chipText = when {
            totalThreatCount > 0 -> l("$totalThreatCount ta xavf", "$totalThreatCount та хавф",
                "${ruPlural(totalThreatCount, "угроза", "угрозы", "угроз")}: $totalThreatCount",
                enCount(totalThreatCount, "threat", "threats"))
            totalAttentionCount > 0 -> when {
                attentionCount > 0 && fileRisks.isEmpty() -> l(
                    "$attentionCount ta shubhali ilova",
                    "$attentionCount та шубҳали илова",
                    "Подозрительных: $attentionCount",
                    enCount(attentionCount, "suspicious app", "suspicious apps")
                )
                attentionCount == 0 && fileRisks.isNotEmpty() -> l(
                    "${fileRisks.size} ta shubhali APK",
                    "${fileRisks.size} та шубҳали APK",
                    "Подозрительных APK: ${fileRisks.size}",
                    enCount(fileRisks.size, "suspicious APK", "suspicious APKs")
                )
                else -> l(
                    "$totalAttentionCount ta shubhali",
                    "$totalAttentionCount та шубҳали",
                    "Подозрительных: $totalAttentionCount",
                    "$totalAttentionCount suspicious"
                )
            }
            completedAt == 0L -> l("Kutilmoqda", "Кутилмоқда", "Ожидание", "Pending")
            else -> l("0 ta aniq xavf", "0 та аниқ хавф", "0 угроз", "0 known threats")
        }
        val chipTextColor = when {
            totalThreatCount > 0 -> p.red
            totalAttentionCount > 0 -> if (isDark) 0xFFFFC579.toInt() else 0xFFA66610.toInt()
            else -> if (isDark) 0xFFB4FBE1.toInt() else 0xFF087858.toInt()
        }
        val chipBgColor = when {
            totalThreatCount > 0 -> if (isDark) 0xFF4E2337.toInt() else 0xFFFFE4E7.toInt()
            totalAttentionCount > 0 -> if (isDark) 0xFF483723.toInt() else 0xFFFFF0D9.toInt()
            else -> if (isDark) 0xFF1C554A.toInt() else 0xFFDFF8EB.toInt()
        }
        val chip = text(chipText, 11f, bold = true).apply {
            setTextColor(chipTextColor)
            background = UiKit.shape(chipBgColor, dp(20).toFloat())
            setPadding(dp(8), dp(5), dp(8), dp(5))
        }
        head.addView(chip)
        summary.addView(head)
        gap(summary, 13)
        val three = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun mini(number: Int, label: String, shade: Int) {
            val tile = UiKit.stack(this, 8).apply {
                gravity = Gravity.CENTER
                background = UiKit.shape(if (p.bg == 0xFF0A1024.toInt()) 0xFF1F2A4A.toInt() else 0xFFF3F6FD.toInt(),
                    dp(16).toFloat(), p.border)
            }
            tile.addView(text(number.toString(), 23f, bold = true).apply { gravity = Gravity.CENTER; setTextColor(shade) })
            tile.addView(text(label, 10f, muted = true).apply { gravity = Gravity.CENTER })
            three.addView(tile, LinearLayout.LayoutParams(0, dp(76), 1f).apply { marginEnd = dp(7) })
        }
        mini(checkedCount, l("Ko‘rildi", "Кўрилди", "Проверено", "Reviewed"), p.text)
        mini(totalThreatCount, l("Xavfli", "Хавфли", "Опасные", "Dangerous"),
            if (totalThreatCount > 0) p.red else p.green)
        mini(totalAttentionCount, l("Ko‘rib chiqing", "Кўриб чиқинг", "Проверить", "Review"), 0xFFFFB34E.toInt())
        summary.addView(three)
        summary.isClickable = true; summary.isFocusable = true
        summary.contentDescription = l("Oxirgi tekshiruvni ochish", "Охирги текширувни очиш",
            "Открыть результаты", "Open latest results")
        summary.setOnClickListener { openSavedScanResults() }
    }
    card(c) { files ->
        row(files, "download", l("Yuklab olingan ilova fayllari", "Юклаб олинган илова файллари",
            "Скачанные файлы приложений", "Downloaded app files"),
            l("Telefon xotirasidagi APK fayllar", "Телефон хотирасидаги APK файллар",
                "APK-файлы в памяти телефона", "APK files in phone storage"), onRow = { show("stored_apks") })
    }
    if (!storageGranted()) add(c, l("APK fayllarni tekshirish uchun xotiraga ruxsat berish mumkin.",
        "APK файлларни текшириш учун хотирага рухсат беринг.",
        "Для проверки APK можно разрешить доступ к памяти.",
        "Allow storage access to include downloaded APK files."), 12f, muted = true)
}

internal fun MainActivity.confirmDisableGuard() {
    AlertDialog.Builder(this)
        .setTitle(l("O‘rnatish himoyasini o‘chirasizmi?", "Ўрнатиш ҳимоясини ўчирасизми?",
            "Отключить защиту установки?", "Turn off Installation Guard?"))
        .setMessage(l("Noma’lum APK o‘rnatish haqida ogohlantirish bo‘lmaydi.",
            "Номаълум APK ҳақида огоҳлантириш бўлмайди.",
            "QALQON больше не будет предупреждать об установке APK из неизвестных источников.",
            "QALQON will no longer try to dismiss risky installer screens. App scanning remains available."))
        .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ ->
            Prefs.setEnabled(this, false)
            ProtectionStatus.stateChanged(this)
        }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Keep protection"), null)
        .show().also { styleDialog(it) }
}

internal fun MainActivity.confirmStopVpn() {
    AlertDialog.Builder(this)
        .setTitle(l("Sayt himoyasini o‘chirasizmi?", "Сайт ҳимоясини ўчирасизми?",
            "Отключить защиту сайтов?", "Turn off website protection?"))
        .setMessage(l("Brauzer va messenjerlarda zararli saytlar to‘silmasligi mumkin.",
            "Браузер ва мессенжерларда хавфли сайтлар очилиши мумкин.",
            "Опасные сайты могут открываться в браузерах и мессенджерах.",
            "Unapproved or malicious websites may open in your browsers and messengers."))
        .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ -> stopVpn() }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Keep protection"), null)
        .show().also { styleDialog(it) }
}

internal fun MainActivity.confirmPause(minutes: Int) {
    AlertDialog.Builder(this)
        .setTitle(l("Himoyani vaqtincha to‘xtatasizmi?", "Ҳимояни вақтинча тўхтатасизми?",
            "Приостановить защиту?", "Pause protection?"))
        .setMessage(l("QALQON saytlarga, ilovalarga va o‘rnatishga oid barcha himoyani $minutes daqiqaga to‘xtatadi. Keyin tiklashga urinadi.",
            "QALQON сайт, илова ва ўрнатиш ҳимоясини $minutes дақиқага тўхтатади. Кейин тиклашга уринади.",
            "QALQON приостановит защиту сайтов, проверку приложений и контроль установки на $minutes мин., затем попытается возобновить их.",
            "All QALQON protections, including installation guard, will pause for $minutes minutes. QALQON will then attempt to resume."))
        .setPositiveButton(l("To‘xtatish", "Тўхтатиш", "Приостановить", "Pause")) { _, _ ->
            PauseControl.pause(this, minutes)
            scanInProgress = false
            initialScanRunning = false
            render()
        }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .show().also { styleDialog(it) }
}
