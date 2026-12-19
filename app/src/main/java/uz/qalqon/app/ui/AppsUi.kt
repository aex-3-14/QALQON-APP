package uz.qalqon.app.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import uz.qalqon.app.core.DebugDiagnosticsHooks
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.ManualScanWorker
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.security.ScanCache
import uz.qalqon.app.security.ScanCoverage
import uz.qalqon.app.security.StoredApkStore
import uz.qalqon.app.security.Verdict
import java.io.File
import java.lang.ref.WeakReference
import java.text.DateFormat
import java.util.Date

/** Installed-apps results screen, finding localization, SHA-256 inspection, and uninstall flow. */
internal val APP_RANK_COMPARATOR = compareBy<AppVerdictStore.Entry> {
    when {
        it.verdict == Verdict.MALICIOUS -> 0
        it.group == "malicious" -> 1
        it.group == "suspicious" -> 2
        it.group == "risky" -> 3
        it.group == "review" -> 4
        it.group == "unknown" -> 5
        it.group == "play" -> 6
        it.group == "trusted" -> 7
        else -> 8
    }
}.thenBy { it.name.lowercase() }

internal val STORED_APK_RANK_COMPARATOR = compareBy<StoredApkStore.Entry> {
    when {
        it.verdict == Verdict.MALICIOUS -> 0
        it.verdict == Verdict.SUSPICIOUS && it.reason.startsWith("High-risk:") -> 1
        it.verdict == Verdict.SUSPICIOUS -> 2
        it.reason.startsWith("Overlay permission requested") -> 3
        it.verdict == Verdict.UNKNOWN -> 4
        else -> 5
    }
}.thenBy { it.filename.lowercase() }

internal fun MainActivity.loadAppsOffMainThread() {
    if (appsLoading) return
    appsLoading = true
    val serial = ++appsLoadSerial
    val context = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        // getInstalledPackages and reading/parsing the full report must not
        // run on Android's main thread, especially on budget devices.
        // Reconcile stored verdicts and shield severity with currently installed apps/APKs
        // so apps removed outside QALQON immediately clear stale RED/ORANGE shield states.
        val installed = AppVerdictStore.fetchInstalledSnapshot(context)
        runCatching {
            ProtectionStatus.reconcileWithDevice(
                context,
                broadcastIfChanged = false,
                preloadedInstalled = installed?.keys
            )
        }
        val result = if (installed == null) {
            Result.success(emptyList())
        } else {
            runCatching {
                AppVerdictStore.loadFresh(context, preloadedInstalled = installed)
                    .sortedWith(APP_RANK_COMPARATOR)
            }
        }
        val saved = runCatching { StoredApkStore.load(context).sortedWith(STORED_APK_RANK_COMPARATOR) }
        mainHandler.post {
            val act = actRef.get() ?: return@post
            if (serial != act.appsLoadSerial || act.isFinishing || act.isDestroyed) return@post
            act.appsLoading = false
            val prevApps = act.appsSnapshot
            val prevStored = act.storedSnapshot
            val prevStoredLoaded = act.storedLoaded
            val nextStored = saved.getOrDefault(emptyList())
            var nextApps: List<AppVerdictStore.Entry> = emptyList()
            result.onSuccess {
                nextApps = it
                act.appsSnapshot = it
                act.storedSnapshot = nextStored
                act.storedLoaded = true
                act.appsSnapshotAt = SystemClock.elapsedRealtime()
            }.onFailure {
                DebugLog.error(context, "AppList", "Could not load installed app results", it)
                // Debounce retries on devices where PackageManager fails.
                act.appsSnapshot = emptyList()
                act.storedSnapshot = nextStored
                act.storedLoaded = true
                act.appsSnapshotAt = SystemClock.elapsedRealtime()
            }
            val changed = prevApps != nextApps || prevStored != nextStored || !prevStoredLoaded
            if (changed && !act.uninstallUiPending && act.page in setOf("apps", "home", "stored_apks", "scan")) {
                act.render()
            }
        }
    }, "QALQON-AppList").start()
}

internal fun MainActivity.appsPage(c: LinearLayout) {
    add(c, l("Ilovalar xavfsizligi", "Иловалар хавфсизлиги", "Безопасность приложений",
        "Installed app results"), 25f, bold = true)
    gap(c, 8)
    val report = appsSnapshot
    if (report == null || (!appsLoading && (appsSnapshotAt == 0L ||
            SystemClock.elapsedRealtime() - appsSnapshotAt > 30_000L))) {
        loadAppsOffMainThread()
    }
    if (report == null) {
        gap(c, 20)
        add(c, l("Ilovalar ro‘yxati tayyorlanmoqda…", "Иловалар рўйхати тайёрланмоқда…",
            "Загружается список приложений…", "Loading installed apps…"), 15f, muted = true)
        return
    }
    val ranked = report
    val last = AppVerdictStore.completedAt(this)
    add(c, if (last == 0L) l("Hali tekshiruv bo‘lmagan", "Ҳали текширув бўлмаган",
            "Сканирование ещё не завершалось", "No completed scan yet")
        else l("Oxirgi tekshiruv: ", "Охирги текширув: ", "Последняя проверка: ", "Last scan: ") +
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(last)), 13f, muted = true)
    gap(c)
    card(c) { block ->
        add(block, l("Rasmiy ilova do‘konlaridan o‘rnatilgan ilovalar ma’lum zararli ilovalar ro‘yxati bo‘yicha tekshiriladi. Boshqa manbalardan o‘rnatilgan ilovalarning ruxsatlari va kodi ham tekshirilishi mumkin.",
            "Расмий илова дўконларидан ўрнатилган иловалар маълум зарарли иловалар рўйхати бўйича текширилади. Бошқа манбалардан ўрнатилган иловаларнинг рухсатлари ва коди ҳам текширилиши мумкин.",
            "Приложения из официальных магазинов проверяются по базе известных угроз. Для других источников также могут проверяться разрешения и код.",
            "Apps from official app stores are checked against known threat records. Apps from other sources may also be checked for sensitive permissions and risky code."),
            14f, muted = true)
    }
    val dangerousApps = ranked.count { it.group == "malicious" }
    val suspiciousApps = ranked.count { it.group == "risky" || it.group == "suspicious" || it.group == "review" }
    val options = listOf("all" to l("Barchasi", "Барчаси", "Все", "All"),
        "malicious" to l("Xavfli ($dangerousApps)", "Хавфли ($dangerousApps)",
            "Опасные ($dangerousApps)", "Dangerous ($dangerousApps)"),
        "risky" to l("Shubhali ($suspiciousApps)", "Шубҳали ($suspiciousApps)",
            "Подозрительные ($suspiciousApps)", "Suspicious ($suspiciousApps)"),
        "play" to l("Rasmiy do‘kon", "Расмий дўкон", "Официальный магазин", "Official store"))
    val listContainer = UiKit.stack(this)
    fun renderFilteredList() {
        listContainer.removeAllViews()
        val visible = ranked.filter { when (appsFilter) {
            "malicious" -> it.group == "malicious"
            "risky" -> it.group == "risky" || it.group == "suspicious" || it.group == "review"
            "play" -> it.group == "trusted" || it.group == "play"
            else -> true
        } }
        add(listContainer, l("Ilovalar: ", "Иловалар: ", "Приложений: ", "Apps: ") + visible.size,
            15f, bold = true)
        if (visible.isEmpty()) {
            gap(listContainer)
            add(listContainer, if (ranked.isEmpty() && AppVerdictStore.completedAt(this) > 0L)
                l("Ma’lumotlar eskirgan. Qayta tekshiring.", "Маълумотлар эскирган. Қайта текширинг.",
                    "Результаты устарели. Запустите проверку снова.", "Results are outdated. Rescan apps.")
            else if (ranked.isEmpty()) l("Natijalar uchun tekshiruvni boshlang.",
                "Натижалар учун текширувни бошланг.", "Запустите проверку для получения результатов.",
                "Run a device scan to populate the results.")
            else l("Bu toifada ilovalar yo‘q", "Бу тоифада иловалар йўқ",
                "Нет приложений в этой категории", "No apps in this category"), 14f, muted = true)
            return
        }
        var shownCount = 0
        var moreButton: View? = null
        fun appendBatch() {
            moreButton?.let { listContainer.removeView(it) }
            moreButton = null
            val target = minOf(appsLimit, visible.size)
            for (idx in shownCount until target) {
                val app = visible[idx]
                val badgeText = when (app.group) {
                    "malicious" -> if (app.verdict == Verdict.MALICIOUS)
                        l("Ma’lum zararli ilova", "Маълум зарарли илова", "Известная угроза", "Known threat")
                    else l("Xavfli belgilar", "Хавфли белгилар", "Опасные признаки", "Dangerous indicators")
                    "suspicious" -> if (app.reason.startsWith("Unverified app store:"))
                        l("Tasdiqlanmagan do‘kon", "Тасдиқланмаган дўкон",
                            "Неподтверждённый магазин", "Unverified app store")
                    else l("Shubhali", "Шубҳали", "Подозрительное", "Suspicious")
                    "review" -> l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
                    "trusted" -> l("Ishonchli", "Ишончли", "Доверенное", "Trusted")
                    "play" -> if (!app.inspected)
                        l("Rasmiy do‘kon • tekshirib bo‘lmadi", "Расмий дўкон • текшириб бўлмади",
                            "Официальный магазин • не проверено", "Official store • not verified")
                    else l("Rasmiy do‘kon • xavf topilmadi", "Расмий дўкон • хавф топилмади",
                        "Официальный магазин • угроз не найдено", "Official store • no threat match")
                    "system" -> l("Tizim ilovasi", "Тизим иловаси", "Системное приложение", "System app")
                    "unknown" -> l("Tekshirib bo‘lmadi", "Текшириб бўлмади",
                        "Не удалось проверить", "Could not check")
                    else -> if (app.verdict == Verdict.SUSPICIOUS)
                        l("Shubhali kod", "Шубҳали код", "Подозрительный код", "Suspicious code")
                    else l("Shubhali manba", "Шубҳали манба", "Неизвестный источник", "Unverified source")
                }
                val color = when (app.group) {
                    "malicious" -> p.red; "suspicious" -> 0xFFE8A044.toInt()
                    "trusted" -> p.green; "play" -> if (app.inspected) p.green else p.muted
                    "review", "unknown" -> p.muted; else -> 0xFFBE7912.toInt()
                }
                card(listContainer) { block ->
                    val line = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL; isClickable = true; isFocusable = true
                        setOnClickListener { showAppDetails(app, badgeText) }
                        contentDescription = "${app.name}. $badgeText"
                    }
                    val appRow = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                    }
                    appRow.addView(AppIcons.installed(this, app.pkg, app.updateTime))
                    val appLabels = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
                    appLabels.addView(text(app.name, 16f, bold = true))
                    appLabels.addView(text(app.pkg, 12f, muted = true))
                    appRow.addView(appLabels, LinearLayout.LayoutParams(0, -2, 1f))
                    line.addView(appRow)
                    line.addView(text(badgeText, 13f, bold = true).apply {
                        setTextColor(color); setPadding(0, dp(7), 0, 0)
                    })
                    line.addView(text(when (app.coverage) {
                        ScanCoverage.FULL -> l("Tekshiruv yakunlandi", "Текширув якунланди", "Проверка завершена", "Scan completed")
                        ScanCoverage.PARTIAL -> l("Qo‘shimcha ma’lumot mavjud", "Қўшимча маълумот мавжуд",
                            "Есть дополнительные сведения", "Technical details available")
                        ScanCoverage.NOT_ANALYZED -> l("Tekshirilmagan", "Текширилмаган", "Не анализировалось", "Not analyzed")
                    }, 12f, muted = true))
                    block.addView(line)
                    // Tapping an app opens its full findings. The two explicit
                    // actions are separately accessible and never perform removal silently.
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
                        background = UiKit.shape(p.tint, dp(13).toFloat(), p.border)
                        minHeight = dp(48)
                        isClickable = true; isFocusable = true
                        setOnClickListener { showInstalledAppSha256(app.pkg, app.name) }
                    }
                    controls.addView(lookup, LinearLayout.LayoutParams(0, dp(48), 1f))
                    if (!app.systemApp) {
                        val remove = FrameLayout(this).apply {
                            background = UiKit.shape(if (p.bg == 0xFF0A1024.toInt())
                                0xFF451F2A.toInt() else 0xFFFDEEF0.toInt(), dp(13).toFloat(), p.border, dp(1))
                            isClickable = true; isFocusable = true
                            contentDescription = l("O‘chirish", "Ўчириш", "Удалить", "Delete") + ": ${app.name}"
                            setOnClickListener { confirmUninstall(app.pkg, app.name) }
                        }
                        remove.addView(UiKit.Icon(this, "trash", p.red),
                            FrameLayout.LayoutParams(dp(23), dp(23), Gravity.CENTER))
                        controls.addView(remove, LinearLayout.LayoutParams(dp(50), dp(48)).apply {
                            marginStart = dp(8)
                        })
                    }
                    block.addView(controls)
                }
            }
            shownCount = target
            if (visible.size > shownCount) {
                moreButton = button(listContainer, l("Yana 30 ta", "Яна 30 та", "Показать ещё 30", "Show 30 more"),
                    primary = false) { appsLimit += 30; appendBatch() }
            }
        }
        appendBatch()
    }
    segmentedChoices(c, options, appsFilter, 2) { appsFilter = it; appsLimit = 30; renderFilteredList() }
    gap(c, 12)
    c.addView(listContainer)
    renderFilteredList()
    button(c, l("Xotiradagi APK natijalari", "Хотирадаги APK натижалари",
        "Результаты APK в памяти", "Stored APK scan results"), primary = false) { show("stored_apks") }
    button(c, if (scanInProgress) l("Tekshiruvni ko‘rish", "Текширувни кўриш", "Открыть проверку", "View ongoing scan")
        else l("Ilovalarni qayta tekshirish", "Иловаларни қайта текшириш", "Проверить повторно", "Rescan apps")) {
        if (scanInProgress) show("scan") else startDeviceScan()
    }
}

/** Friendly translations for common static-scan findings; keep unknown technical labels intact. */
internal fun MainActivity.localizedReason(reason: String, systemSafe: Boolean = false, apkFile: Boolean = false): String = when {
    systemSafe -> l("Tizim ilovasi. Zararli belgilar topilmadi.",
        "Тизим иловаси. Зарарли белгилар топилмади.",
        "Системное приложение. Вредоносных совпадений нет.",
        "System app. No known threat matches found.")
    (reason.contains("SHA-256", ignoreCase = true) || reason.contains("fingerprint", ignoreCase = true)) &&
        reason.contains("malicious", ignoreCase = true) ->
        l("Ushbu ilova ma’lum zararli dasturlar ro‘yxatida topildi.",
            "Ушбу илова маълум зарарли дастурлар рўйхатида топилди.",
            "Приложение совпало с базой известных вредоносных угроз.",
            "This file matches a known malicious entry in the threat database.")
    reason.startsWith("Overlay permission requested") -> l(
        "Ilova boshqa oynalar ustida ko‘rinish ruxsatini so‘raydi. Ruxsat berishdan oldin nimalarga kirishini tekshiring.",
        "Илова бошқа ойналар устида кўриниш рухсатини сўрайди. Рухсат беришдан олдин нималарга киришини текширинг.",
        "Приложение запрашивает показ поверх других окон. Перед разрешением проверьте, к чему оно просит доступ.",
        "This app can ask to appear over other apps. Check what it can access before granting permission.")
    reason.contains("Code inspection not needed") -> l(
        "Avvalgi tezkor tekshiruvda ilova kodi ko‘rilmagan. Qayta tekshiring.",
        "Аввалги тезкор текширувда илова коди текширилмаган. Қайта текширинг.",
        "При прошлой быстрой проверке код не изучался. Запустите проверку ещё раз.",
        "An earlier quick scan did not inspect code. Scan again for a fuller check.")
    reason.startsWith("Declares an Accessibility service") -> l(
        "Ilova maxsus imkoniyatlar (Accessibility) xizmatini e’lon qiladi. Ruxsat berishdan oldin ehtiyot bo‘ling.",
        "Илова махсус имкониятлар (Accessibility) хизматини эълон қилади. Рухсат беришдан олдин эҳтиёт бўлинг.",
        "Приложение объявляет службу спецвозможностей (Accessibility). Будьте осторожны перед выдачей доступа.",
        "This app declares an Accessibility service. Review carefully before granting access.")
    reason.startsWith("Requests ") -> {
        val code = reason.substringAfter("Requests ").substringBefore(' ')
        val detail = when (code) {
            "SYSTEM_ALERT_WINDOW" -> l("Ilova boshqa oynalar ustida ko‘rinishni so‘rayapti.",
                "Илова бошқа ойналар устида кўринишни сўраяпти.",
                "Приложение запрашивает показ поверх других окон.",
                "The app requests permission to appear over other apps.")
            "SEND_SMS", "READ_SMS", "RECEIVE_SMS" -> l("Ilova SMS xabarlarga kirishni so‘rayapti.",
                "Илова SMS хабарларга рухсат сўраяпти.",
                "Приложение запрашивает доступ к SMS.",
                "The app requests access to SMS messages.")
            "REQUEST_INSTALL_PACKAGES" -> l("Ilova boshqa ilovalarni o‘rnatish ruxsatini so‘rayapti.",
                "Илова бошқа иловаларни ўрнатиш рухсатини сўраяпти.",
                "Приложение запрашивает установку других приложений.",
                "The app requests permission to install other apps.")
            "READ_CALL_LOG" -> l("Ilova qo‘ng‘iroqlar tarixiga kirishni so‘rayapti.",
                "Илова қўнғироқлар тарихига рухсат сўраяпти.",
                "Приложение запрашивает доступ к журналу звонков.",
                "The app requests call-history access.")
            else -> l("Ilova qo‘shimcha ruxsat so‘rayapti.", "Илова қўшимча рухсат сўраяпти.",
                "Приложение запрашивает дополнительное разрешение.", "The app requests an additional permission.")
        }
        detail + " " + l("Ruxsat so‘rovini ko‘rib chiqing.",
            "Рухсат сўровини кўриб чиқинг.",
            "Проверьте запрос разрешения.",
            "Review the permission request.")
    }
    reason.startsWith("This app may be dangerous: sideloaded") ||
        reason.startsWith("High-risk sideload") -> if (apkFile) l(
        "Rasmiy do‘kon tashqarisidan olingan APK fayl SMS va maxsus imkoniyatlarni birga so‘raydi — juda xavfli belgi. O‘rnatmang.",
        "Расмий дўкон ташқарисидан олинган APK файл SMS ва махсус имкониятларни бирга сўрайди — хавфли белги. Ўрнатманг.",
        "APK-файл из стороннего источника одновременно запрашивает доступ к SMS и спецвозможностям — опасный признак. Не устанавливайте.",
        "APK file from outside an official app store requests both SMS access and Accessibility — a high-risk warning. Avoid installing it.")
        else l(
        "Noma’lum manbadan o‘rnatilgan ilova SMS va maxsus imkoniyatlarni birga so‘raydi — juda xavfli belgi.",
        "Номаълум манбадаги илова SMS ва махсус имкониятларни бирга сўрайди — хавфли белги.",
        "Приложение из стороннего источника одновременно запрашивает доступ к SMS и спецвозможностям — опасный признак.",
        "Sideloaded app requests both SMS access and Accessibility — a high-risk warning.")
    reason.startsWith("No exact hash") || reason.startsWith("No matching threat") -> l(
        "Ma’lum zararli belgilar topilmadi.",
        "Маълум зарарли белгилар топилмади.",
        "Совпадений с известными угрозами не найдено.",
        "No known threat matches found.")
    reason.startsWith("High-risk: unverified app store") -> {
        val sms = reason.contains("SMS", ignoreCase = true)
        val acc = reason.contains("Accessibility", ignoreCase = true)
        when {
            sms && acc -> l(
                "Tasdiqlanmagan ilova do‘koni (tizim ilovasi emas) SMS va maxsus imkoniyat ruxsatlarini so‘raydi. Uni o‘chirish tavsiya etiladi.",
                "Тасдиқланмаган илова дўкони (тизим иловаси эмас) SMS ва махсус имконият рухсатларини сўрайди. Уни ўчириш тавсия этилади.",
                "Неподтверждённый магазин приложений (не системное приложение) запрашивает доступ к SMS и спецвозможностям. Рекомендуется удалить.",
                "Unverified app store (not a preinstalled system app) requests SMS access and Accessibility control. Removal is recommended.")
            acc -> l(
                "Tasdiqlanmagan ilova do‘koni (tizim ilovasi emas) maxsus imkoniyatlar (Accessibility) xizmatini e’lon qiladi. Uni o‘chirish tavsiya etiladi.",
                "Тасдиқланмаган илова дўкони (тизим иловаси эмас) махсус имкониятлар (Accessibility) хизматини эълон қилади. Уни ўчириш тавсия этилади.",
                "Неподтверждённый магазин приложений (не системное приложение) объявляет службу спецвозможностей (Accessibility). Рекомендуется удалить.",
                "Unverified app store (not a preinstalled system app) declares an Accessibility service. Removal is recommended.")
            else -> l(
                "Tasdiqlanmagan ilova do‘koni (tizim ilovasi emas) SMS ruxsatlarini so‘raydi. Uni o‘chirish tavsiya etiladi.",
                "Тасдиқланмаган илова дўкони (тизим иловаси эмас) SMS рухсатларини сўрайди. Уни ўчириш тавсия этилади.",
                "Неподтверждённый магазин приложений (не системное приложение) запрашивает доступ к SMS. Рекомендуется удалить.",
                "Unverified app store (not a preinstalled system app) requests SMS access. Removal is recommended.")
        }
    }
    reason.startsWith("High-risk:") && reason.contains("declares Accessibility control", ignoreCase = true) -> if (apkFile) l(
        "Bu APK fayl rasmiy do‘kondan olinmagan va maxsus imkoniyatlar (Accessibility) hamda xavfli ruxsatlarni so‘raydi. Uni o‘rnatmaslik tavsiya etiladi.",
        "Бу APK файл расмий дўкондан олинмаган ва махсус имкониятлар (Accessibility) ҳамда хавфли рухсатларни сўрайди. Уни ўрнатмаслик тавсия этилади.",
        "Этот APK получен вне официального магазина и сочетает службу Accessibility с опасными возможностями. Не рекомендуется устанавливать.",
        "APK from outside an official store combines Accessibility control with high-risk capabilities. Avoid installing it.")
        else l(
        "Ilova rasmiy do‘kondan o‘rnatilmagan va maxsus imkoniyatlar (Accessibility) hamda xavfli ruxsatlardan foydalanadi. Uni o‘chirish tavsiya etiladi.",
        "Илова расмий дўкондан ўрнатилмаган ва махсус имкониятлар (Accessibility) ҳамда хавфли рухсатлардан фойдаланади. Уни ўчириш тавсия этилади.",
        "Приложение установлено вне официального магазина и сочетает службу Accessibility с опасными возможностями. Рекомендуется удалить.",
        "Installed outside an official store and combines Accessibility control with high-risk capabilities. Removal is recommended.")
    reason.startsWith("High-risk: APK uses fake ZIP encryption") -> l(
        "Bu APK fayl tekshiruvdan qochish uchun soxta shifrlash belgisidan va aldamchi ikki qavat kengaytmadan foydalanadi. Uni o‘rnatmang.",
        "Бу APK файл текширувдан қочиш учун сохта шифрлаш белгисидан ва алдамчи икки қават кенгайтмадан фойдаланади. Уни ўрнатманг.",
        "Этот APK-файл использует поддельный флаг шифрования и обманчивое двойное расширение, чтобы обойти проверку. Не устанавливайте его.",
        "This APK uses a fake ZIP encryption flag combined with a deceptive double file extension to evade inspection. Do not install it.")
    reason.startsWith("High-risk: APK sets the ZIP encryption flag") ||
        reason.startsWith("Anti-analysis:") -> l(
        "Bu APK fayl tahlildan qochish uchun ZIP shifrlash belgisidan (0x0001) foydalanadi. Uni o‘rnatmang.",
        "Бу APK файл таҳлилдан қочиш учун ZIP шифрлаш белгисидан (0x0001) фойдаланади. Уни ўрнатманг.",
        "Этот APK-файл использует флаг шифрования ZIP (0x0001) для обхода анализа. Не устанавливайте его.",
        "This APK sets the ZIP encryption flag (0x0001) to evade static analysis. Do not install it.")
    reason.startsWith("Deceptive double file extension") -> l(
        "Fayl nomi oddiy hujjat yoki rasm ko‘rinishida niqoblangan (ikki qavat kengaytma).",
        "Файл номи оддий ҳужжат ёки расм кўринишида ниқобланган (икки қават кенгайтма).",
        "Имя файла маскируется под обычный документ или изображение (двойное расширение).",
        "The filename uses a deceptive double extension to disguise an APK as a media or document file.")
    reason.startsWith("Combined fake encryption") -> l(
        "Soxta shifrlash va aldamchi fayl kengaytmasi birgalikda ishlatilgan.",
        "Сохта шифрлаш ва алдамчи файл кенгайтмаси биргаликда ишлатилган.",
        "Обнаружено сочетание поддельного шифрования и обманчивого расширения файла.",
        "Combined fake ZIP encryption and deceptive double extension evasion pattern detected.")
    reason.startsWith("High-risk:") && reason.contains("zip-bomb", ignoreCase = true) -> l(
        "Xavfli arxiv: zip-bomba belgilari (g‘ayritabiiy siqish yoki hajm) aniqlandi. Qurilmani himoya qilish uchun tekshiruv to‘xtatildi. Bu faylni ochmang va o‘rnatmang.",
        "Хавфли архив: zip-бомба белгилари (ғайритабиий сиқиш ёки ҳажм) аниқланди. Қурилмани ҳимоя қилиш учун текширув тўхтатилди. Бу файлни очманг ва ўрнатманг.",
        "Опасный архив: обнаружены признаки zip-бомбы (аномальное сжатие или размер). Проверка остановлена для защиты устройства. Не открывайте и не устанавливайте этот файл.",
        "Dangerous archive: zip-bomb indicators detected (abnormal compression or size). Inspection was stopped to protect the device. Do not open or install this file.")
    reason.startsWith("High-risk:") -> if (apkFile) l(
        "Bu APK fayl rasmiy do‘kon orqali yuklanmagan va SMS hamda maxsus imkoniyat ruxsatlarini so‘raydi. Uni o‘rnatmaslik va o‘chirish tavsiya etiladi.",
        "Бу APK файл расмий дўкон орқали юкланмаган ва SMS ҳамда махсус имконият рухсатларини сўрайди. Уни ўрнатмаслик ва ўчириш тавсия этилади.",
        "Этот APK-файл получен вне официального магазина и запрашивает доступ к SMS и спецвозможностям. Не рекомендуется устанавливать — лучше удалить файл.",
        "APK file from outside an official app store requesting SMS and Accessibility permissions. Avoid installing and consider deleting it.")
        else l(
        "Ilova rasmiy do‘kon orqali o‘rnatilmagan va SMS ruxsatlarini so‘raydi. Uni o‘chirish tavsiya etiladi.",
        "Илова расмий дўкон орқали ўрнатилмаган ва SMS рухсатларини сўрайди. Уни ўчириш тавсия этилади.",
        "Приложение установлено вне официального магазина и запрашивает доступ к SMS. Рекомендуется удалить.",
        "Installed outside an official app store and requests SMS access. Removal is recommended.")
    reason.startsWith("Unreadable") -> l(
        "Faylning dastur kodini ishonchli o‘qib bo‘lmadi. O‘rnatmaslikni tavsiya qilamiz.",
        "Дастур кодини ишончли ўқиб бўлмади. Ўрнатманг.",
        "Не удалось надёжно прочитать код приложения. Лучше не устанавливать.",
        "QALQON could not reliably inspect this APK. Avoid installing it until it is checked.")
    reason.startsWith("Unverified app store:") -> l(
        "Bu ilova tizim ilovasi bo‘lmagan holda rasmiy ilova do‘koni paket nomidan foydalanadi. U shubhali deb belgilandi va ishonchli o‘rnatish manbalaridan chiqarib tashlandi.",
        "Бу илова тизим иловаси бўлмаган ҳолда расмий илова дўкони пакет номидан фойдаланади. У шубҳали деб белгиланди ва ишончли ўрнатиш манбаларидан чиқариб ташланди.",
        "Это приложение использует имя пакета официального магазина приложений, но не является системным. Оно отмечено как подозрительное и исключено из доверенных источников установки.",
        "This app uses an official app store package ID without preinstalled system-app status. It is flagged as suspicious and excluded from trusted installation sources.")
    reason.startsWith("Unverified installation source") -> if (apkFile) l(
        "Bu APK faylning manbasi tasdiqlanmagan. O‘rnatishdan oldin manbasini tekshiring.",
        "Бу APK файлнинг манбаси тасдиқланмаган. Ўрнатишдан олдин манбасини текширинг.",
        "Источник этого APK-файла не подтверждён. Проверьте происхождение файла перед установкой.",
        "Unverified APK file source. Review where this file came from before installing it.")
        else l(
        "Ilova rasmiy do‘kon orqali o‘rnatilgani tasdiqlanmadi. Manbasini tekshiring.",
        "Илова расмий дўкон орқали ўрнатилгани тасдиқланмади. Манбасини текширинг.",
        "Установка через официальный магазин не подтверждена. Проверьте источник приложения.",
        "Official app store installation source could not be verified. Review the app source.")
    reason.contains("unverified", ignoreCase = true) || reason.contains("untrusted", ignoreCase = true) -> l(
        "Ilovaning manbasi va xavfsizligini qo‘shimcha tekshirish kerak.",
        "Илованинг манбаси ва хавфсизлигини қўшимча текшириш керак.",
        "Требуется дополнительная проверка источника и безопасности файла.",
        "The app source and safety need further review.")
    reason.startsWith("Installed APK not readable") || reason.startsWith("APK could not be inspected") -> l(
        "APK faylni o‘qib bo‘lmadi.", "APK файлни ўқиб бўлмади.",
        "Не удалось прочитать APK.", "APK could not be read.")
    reason.startsWith("SMS sending, SMS reading") -> l(
        "Ilova SMS yuborish, o‘qish va boshqa oynalar ustida ko‘rinish uchun ruxsat so‘rayapti.",
        "Илова SMS ўқиш, юбориш ва экран устида кўриниш учун рухсат сўраяпти.",
        "Приложение запрашивает SMS и показ поверх других окон.",
        "The app requests SMS and screen-overlay permissions together.")
    reason.startsWith("Correlated invoked APIs") || reason.startsWith("Invoked loader") ||
        reason.startsWith("Invoked SMS-sending") -> l(
        "Ilovada bir nechta xavfli harakat belgisi bor. Ehtiyot bo‘ling.",
        "Иловада бир нечта хавфли ҳаракат белгиси бор. Эҳтиёт бўлинг.",
        "В приложении замечено несколько опасных признаков. Будьте осторожны.",
        "Several potentially dangerous behaviors were detected. Use caution.")
    reason.startsWith("No standard DEX") -> l(
        "Ilova kodi topilmadi.",
        "Илова коди топилмади.",
        "Исполняемый код приложения не найден.",
        "No executable app code was found.")
    reason.startsWith("ZIP archive checked;") -> l(
        "ZIP arxiv tekshirildi: APK fayllar va zip-bomba belgilari topilmadi.",
        "ZIP архив текширилди: APK файллар ва zip-бомба белгилари топилмади.",
        "ZIP-архив проверен: APK-файлов и признаков zip-бомбы не найдено.",
        "ZIP archive checked: no APK files or zip-bomb indicators were found.")
    reason.startsWith("Not scanned:") -> when {
        reason.contains("150 MB", ignoreCase = true) -> l(
            "Tekshirilmagan: fayl 150 MB dan katta. Uni Qo‘shimcha sozlamalar orqali tekshirishingiz mumkin.",
            "Текширилмаган: файл 150 МБ дан катта. Уни Қўшимча созламалар орқали текширишингиз мумкин.",
            "Не проверено: файл больше 150 МБ. Вы можете включить проверку больших файлов в настройках.",
            "Not scanned: file is over 150 MB. You can turn on large-file checks in More settings.")
        reason.contains("encrypted", ignoreCase = true) || reason.contains("password", ignoreCase = true) -> l(
            "Tekshirilmagan: bu arxiv parol bilan himoyalangan.",
            "Текширилмаган: бу архив парол билан ҳимояланган.",
            "Не проверено: этот архив защищён паролем.",
            "Not scanned: this archive is password-protected.")
        reason.contains("unsupported archive", ignoreCase = true) -> l(
            "Tekshirilmagan: bu arxiv turi (.rar/.7z) qo‘llab-quvvatlanmaydi.",
            "Текширилмаган: бу архив тури (.rar/.7z) қўллаб-қувватланмайди.",
            "Не проверено: этот формат архива (.rar/.7z) не поддерживается.",
            "Not scanned: this archive format (.rar/.7z) is not supported.")
        reason.contains("zip-bomb", ignoreCase = true) || reason.contains("safe inspection limits", ignoreCase = true) -> l(
            "Tekshirilmagan: arxiv xavfsiz o‘qish chegarasidan oshadi.",
            "Текширилмаган: архив хавфсиз ўқиш чегарасидан ошади.",
            "Не проверено: архив превышает безопасные пределы проверки.",
            "Not scanned: this archive exceeds safe inspection limits.")
        reason.contains("corrupted", ignoreCase = true) || reason.contains("unreadable", ignoreCase = true) -> l(
            "Tekshirilmagan: fayl shikastlangan yoki o‘qib bo‘lmadi.",
            "Текширилмаган: файл шикастланган ёки ўқиб бўлмади.",
            "Не проверено: файл повреждён или нечитаем.",
            "Not scanned: this file appears damaged or unreadable.")
        else -> l(
            "Tekshirilmagan: faylni tekshirib bo‘lmadi.",
            "Текширилмаган: файлни текшириб бўлмади.",
            "Не проверено: не удалось проверить файл.",
            "Not scanned: this file could not be inspected.")
    }
    reason.startsWith("Code analysis incomplete") || reason.startsWith("Code analysis limited") ||
        reason.startsWith("DEX ") || reason.startsWith("Analyzed ") ||
        reason.startsWith("APK DEX time") || reason.startsWith("ZIP entry limit") -> l(
        "Faylning bir qismi ko‘rib chiqildi. Zarur bo‘lsa, qayta tekshiring.",
        "Файл қисман текширилди. Керак бўлса, қайта текширинг.",
        "Файл проверен частично. При необходимости повторите проверку.",
        "Part of the file was inspected. You can scan again if needed.")
    else -> reason // Unknown technical causes remain available without falsifying a verdict.
}

internal fun MainActivity.sha256OnlineGuideText(): String = l(
    "Har bir ilova faylining pasport raqami kabi o‘z noyob kodi bo‘ladi. Faylning o‘zini hech qayerga yubormasdan, uning xavfsizligini internetda tekshirishingiz mumkin:\n" +
        "1. «Kodni nusxalash» tugmasini bosing.\n" +
        "2. Brauzerda ishonchli ilova tekshiruvchi saytni oching.\n" +
        "3. Qidiruv qatoriga nusxalangan kodni joylashtiring. Shuning o‘zi yetarli — ilova faylini yuklash shart emas.",
    "Ҳар бир илова файлининг паспорт рақами каби ўз ноёб коди бўлади. Файлнинг ўзини ҳеч қаерга юбормасдан, унинг хавфсизлигини интернетда текширишингиз мумкин:\n" +
        "1. «Кодни нусхалаш» тугмасини босинг.\n" +
        "2. Браузерда ишончли файл текширувчи сайтни очинг.\n" +
        "3. Қидирув қаторига нусхаланган кодни жойлаштиринг. Файлнинг ўзини юклаш шарт эмас.",
    "У каждого файла приложения есть свой уникальный цифровой код — как номер паспорта. Вы можете проверить файл в интернете, не отправляя сам файл:\n" +
        "1. Нажмите «Скопировать код».\n" +
        "2. Откройте в браузере надёжный сайт проверки файлов.\n" +
        "3. Вставьте код в строку поиска. Сам файл загружать не нужно.",
    "Every app file has its own unique digital code — like a passport number. You can check whether a file is safe online without uploading the file itself:\n" +
        "1. Tap \"Copy code\".\n" +
        "2. Open a trusted file-checking website in your browser.\n" +
        "3. Paste the code into the website's search box. You do not need to upload the app file."
)

internal fun MainActivity.copySha256(sha: String) {
    val clip = ClipData.newPlainText("QALQON File Code", sha)
    (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
    Toast.makeText(this, l("Fayl kodi nusxalandi", "Файл коди нусхаланди",
        "Код файла скопирован", "File code copied"), Toast.LENGTH_SHORT).show()
}

internal fun MainActivity.showSha256Dialog(titleName: String, sha: String) {
    val body = UiKit.stack(this).apply { setPadding(dp(20), dp(12), dp(20), dp(8)) }
    add(body, l("Faylning noyob kodi (SHA-256):", "Файлнинг ноёб коди (SHA-256):",
        "Уникальный код файла (SHA-256):", "Unique file code (SHA-256):"), 13f, muted = true)
    gap(body, 6)
    val hashBox = TextView(this).apply {
        text = sha
        textSize = 13f
        typeface = Typeface.MONOSPACE
        setTextColor(p.text)
        setTextIsSelectable(true)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        background = UiKit.shape(p.tint, dp(12).toFloat(), p.border, dp(1))
    }
    body.addView(hashBox, LinearLayout.LayoutParams(-1, -2))
    gap(body, 12)
    body.addView(text(sha256OnlineGuideText(), 14f, muted = true))
    val scroll = ScrollView(this).apply { addView(body) }
    AlertDialog.Builder(this)
        .setTitle(l("$titleName — Fayl kodi", "$titleName — Файл коди",
            "$titleName — Код файла", "$titleName — File code"))
        .setView(scroll)
        .setPositiveButton(l("Kodni nusxalash", "Кодни нусхалаш", "Скопировать код", "Copy code")) { _, _ ->
            copySha256(sha)
        }
        .setNegativeButton(l("Yopish", "Ёпиш", "Закрыть", "Close"), null)
        .show().also { styleDialog(it) }
}

internal fun requestedAccessPermissions(pm: PackageManager, pkg: String?, apkPath: String?): Set<String> =
    runCatching {
        val info = when {
            !pkg.isNullOrBlank() -> if (Build.VERSION.SDK_INT >= 33)
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            else @Suppress("DEPRECATION") pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            !apkPath.isNullOrBlank() -> if (Build.VERSION.SDK_INT >= 33)
                pm.getPackageArchiveInfo(apkPath, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            else @Suppress("DEPRECATION") pm.getPackageArchiveInfo(apkPath, PackageManager.GET_PERMISSIONS)
            else -> null
        }
        info?.requestedPermissions?.toSet().orEmpty()
    }.getOrDefault(emptySet())

internal fun MainActivity.formatRequestedAccessSummary(perms: Set<String>): String {
    if (perms.isEmpty()) return ""
    val items = ArrayList<String>()
    if ("android.permission.SYSTEM_ALERT_WINDOW" in perms) items += l(
        "Boshqa ilovalar ustida ko‘rinish", "Бошқа иловалар устида кўриниш",
        "Показ поверх других приложений", "Display over other apps")
    if (perms.any { it in setOf("android.permission.SEND_SMS", "android.permission.READ_SMS", "android.permission.RECEIVE_SMS") }) items += l(
        "SMS xabarlarni o‘qish yoki yuborish", "SMS хабарларни ўқиш ёки юбориш",
        "Чтение или отправка SMS", "Read or send SMS messages")
    if (perms.any { it in setOf("android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE", "android.permission.READ_PHONE_STATE") }) items += l(
        "Qo‘ng‘iroqlar va telefon holati", "Қўнғироқлар ва телефон ҳолати",
        "Звонки и журнал вызовов", "Phone calls and call history")
    if ("android.permission.READ_CONTACTS" in perms || "android.permission.WRITE_CONTACTS" in perms) items += l(
        "Kontaktlar ro‘yxati", "Контактлар рўйхати", "Контакты", "Contacts")
    if ("android.permission.CAMERA" in perms) items += l("Kamera", "Камера", "Камера", "Camera")
    if ("android.permission.RECORD_AUDIO" in perms) items += l("Mikrofon", "Микрофон", "Микрофон", "Microphone")
    if ("android.permission.ACCESS_FINE_LOCATION" in perms || "android.permission.ACCESS_COARSE_LOCATION" in perms) items += l(
        "Joylashuv", "Жойлашув", "Местоположение", "Location")
    if ("android.permission.REQUEST_INSTALL_PACKAGES" in perms) items += l(
        "Boshqa ilovalarni o‘rnatish", "Бошқа иловаларни ўрнатиш",
        "Установка других приложений", "Install other apps")
    if (perms.any { it in setOf("android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE") }) items += l(
        "Qurilma fayllari va xotirasi", "Қурилма файллари ва хотираси",
        "Файлы и память устройства", "Files and storage")
    if ("android.permission.QUERY_ALL_PACKAGES" in perms) items += l(
        "O‘rnatilgan ilovalar ro‘yxati", "Ўрнатилган иловалар рўйхати",
        "Список установленных приложений", "Installed apps list")
    if (items.isEmpty()) return ""
    val heading = l("Nimalarga kirishi mumkin:", "Нималарга кириши мумкин:",
        "К чему запрашивает доступ:", "What this app can access:")
    return "$heading\n" + items.joinToString("\n") { "• $it" }
}

internal fun MainActivity.requestedAccessSummary(pkg: String?, apkPath: String?): String =
    formatRequestedAccessSummary(requestedAccessPermissions(packageManager, pkg, apkPath))

internal fun MainActivity.showAppDetails(app: AppVerdictStore.Entry, title: String) {
    // Official-store installations are checked against known threat records.
    // Older saved reports may still carry previous findings until a fresh scan.
    val playHashOnly = app.playSource && !app.systemApp && app.verdict != Verdict.MALICIOUS
    val isReview = app.group == "review"
    val storeName = app.sourceStore.ifBlank {
        if (app.playSource) AppVerdictStore.officialStoreName(this, app.pkg) ?: "Google Play Store" else ""
    }
    val coverageLabel = if (playHashOnly) {
        if (app.inspected) l("Tekshiruv yakunlandi", "Текширув якунланди",
            "Проверка завершена", "Scan completed")
        else l("Tekshirib bo‘lmadi", "Текшириб бўлмади",
            "Не удалось проверить", "Could not verify")
    } else if (isReview) {
        l("Ruxsatlar tekshirildi", "Рухсатлар текширилди",
            "Разрешения проверены", "Permissions checked")
    } else when (app.coverage) {
        ScanCoverage.FULL -> l("Tekshiruv yakunlandi", "Текширув якунланди", "Проверка завершена", "Scan completed")
        ScanCoverage.PARTIAL -> l("Ilova qisman ko‘rib chiqildi", "Илова қисман кўриб чиқилди",
            "Приложение проверено частично", "Partially inspected")
        ScanCoverage.NOT_ANALYZED -> l("Tekshirib bo‘lmadi", "Текшириб бўлмади",
            "Не удалось проверить", "Could not inspect")
    }
    val reason = if (playHashOnly) {
        if (app.inspected) l("Ma’lum zararli belgilar topilmadi.",
            "Маълум зарарли белгилар топилмади.",
            "Совпадений с известными угрозами не найдено.",
            "No known malicious matches found.")
        else l("Ilovani tekshirib bo‘lmadi. Qayta urinib ko‘ring.",
            "Иловани текшириб бўлмади. Қайта уриниб кўринг.",
            "Не удалось проверить приложение. Повторите проверку.",
            "Could not verify this app. Please scan again.")
    } else localizedReason(app.reason, app.systemApp && app.verdict != Verdict.MALICIOUS)
    val accessSection = if (!app.systemApp && (isReview || !app.playSource || app.verdict == Verdict.SUSPICIOUS)) {
        requestedAccessSummary(app.pkg, null)
    } else ""
    val sourceLine = if (app.systemApp) l("Tizim ilovasi", "Тизим иловаси", "Системное приложение", "System app")
        else if (app.playSource) l("Manba: $storeName", "Манба: $storeName", "Источник: $storeName", "Source: $storeName")
        else l("Rasmiy do‘kon manbasi tasdiqlanmadi", "Расмий дўкон манбаси тасдиқланмади",
            "Официальный магазин не подтверждён", "Official store source not confirmed")
    val message = buildString {
        append("${app.pkg}\n\n$coverageLabel\n\n$reason")
        if (accessSection.isNotBlank()) append("\n\n$accessSection")
        append("\n\n$sourceLine")
    }
    val dialogTitle = if (playHashOnly) {
        val detail = if (!app.inspected)
            l("tekshirib bo‘lmadi", "текшириб бўлмади", "не проверено", "could not be checked")
        else
            l("zararli belgi topilmadi", "зарарли белги топилмади", "угроз не найдено", "no malicious match")
        "${app.name} — $storeName • $detail"
    } else if (isReview) {
        "${app.name} — " + l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
    } else "${app.name} — $title"
    val dialog = AlertDialog.Builder(this).setTitle(dialogTitle).setMessage(message)
        .setPositiveButton(l("Ilova ma’lumotlari", "Илова маълумотлари", "Сведения о приложении", "App info")) { _, _ ->
            runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${app.pkg}"))) }
        }.setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
    // Any removable user app may be uninstalled, not only risky entries.
    val systemApp = runCatching {
        @Suppress("DEPRECATION") val info = packageManager.getApplicationInfo(app.pkg, 0)
        (info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
    }.getOrDefault(false)
    if (!systemApp) dialog.setNeutralButton(if (app.verdict == Verdict.MALICIOUS)
        l("Xavfli ilovani o‘chirish", "Хавфли иловани ўчириш", "Удалить опасное приложение", "Remove Dangerous App")
        else l("O‘chirish", "Ўчириш", "Удалить", "Uninstall")) { _, _ ->
        confirmUninstall(app.pkg, app.name)
    }
    dialog.show().also { styleDialog(it) }
}

internal fun MainActivity.isRemovableUserApp(pkg: String): Boolean = runCatching {
    @Suppress("DEPRECATION")
    val info = packageManager.getApplicationInfo(pkg, 0)
    (info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) == 0
}.getOrDefault(false)

internal fun MainActivity.confirmUninstall(pkg: String, name: String) {
    if (!isRemovableUserApp(pkg)) {
        Toast.makeText(this, l("Tizim ilovasini o‘chirib bo‘lmaydi", "Тизим иловасини ўчириб бўлмайди",
            "Системное приложение нельзя удалить здесь", "System apps cannot be removed here"), Toast.LENGTH_LONG).show()
        return
    }
    AlertDialog.Builder(this).setTitle(l("Ilovani o‘chirish?", "Иловани ўчириш?", "Удалить приложение?", "Delete app?"))
        .setMessage("$name\n\n" + l("Android o‘chirishni tasdiqlashingizni so‘raydi.",
            "Android ўчиришни тасдиқлашни сўрайди.",
            "Android попросит подтвердить удаление.", "Android will ask you to confirm the uninstall."))
        .setPositiveButton(l("O‘chirish", "Ўчириш", "Удалить", "Delete")) { _, _ -> requestUninstall(pkg) }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .show().also { styleDialog(it) }
}

/** Retry briefly: some OEM uninstall dialogs return before PackageManager updates. */
internal fun MainActivity.verifyUninstall(pkg: String, attempt: Int = 0) {
    if (isFinishing || isDestroyed) { uninstallUiPending = false; return }
    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    val removedNameHint = appsSnapshot?.firstOrNull { it.pkg == pkg }?.name?.takeIf { it.isNotBlank() } ?: pkg
    Thread({
        val installed = runCatching {
            @Suppress("DEPRECATION")
            appCtx.packageManager.getPackageInfo(pkg, 0)
            true
        }.getOrDefault(false)
        if (!installed) {
            AppVerdictStore.remove(appCtx, pkg)
            // 0.8.1: recompute the shield from the remaining findings so it does not
            // stay red/orange because of an app that no longer exists.
            runCatching { ProtectionStatus.recomputeAfterRemoval(appCtx) }
                .onFailure { DebugLog.error(appCtx, "Uninstall", "Shield refresh failed", it) }
            // A saved manual scan may include a now-removed application.
            val updatedSummary = ManualScanWorker.removeIssue(appCtx, pkg)
            History.append(appCtx, removedNameHint, "APP_REMOVED", "Application removed from this device")
            DebugDiagnosticsHooks.logUninstallConfirmed(appCtx, pkg)
            mainHandler.post {
                val act = actRef.get() ?: return@post
                if (act.isFinishing || act.isDestroyed) return@post
                act.scanSummary = updatedSummary
                    ?: act.scanSummary?.let { old -> old.copy(issues = old.issues.filterNot { it.label == pkg }) }
                // Remove only this row from the already drawn snapshot. Clearing the
                // whole snapshot made Home/apps briefly empty before an async reload.
                act.appsSnapshot = act.appsSnapshot?.filterNot { it.pkg == pkg }
                act.appsSnapshotAt = SystemClock.elapsedRealtime()
                Toast.makeText(act, act.l("Ilova o‘chirildi", "Илова ўчирилди", "Приложение удалено", "App uninstalled"),
                    Toast.LENGTH_SHORT).show()
                act.uninstallUiPending = false
                if (act.page == "apps" || act.page == "home" || act.page == "scan") act.render()
            }
        } else {
            mainHandler.post {
                val act = actRef.get() ?: return@post
                if (act.isFinishing || act.isDestroyed) { act.uninstallUiPending = false; return@post }
                if (attempt < 7) {
                    act.handler.postDelayed({
                        val live = actRef.get() ?: return@postDelayed
                        live.verifyUninstall(pkg, attempt + 1)
                    }, 450L)
                } else {
                    act.appsSnapshotAt = 0L
                    act.uninstallUiPending = false
                    Toast.makeText(act, act.l("Ilova hali o‘rnatilgan", "Илова ҳали ўрнатилган",
                        "Приложение не удалено", "App was not uninstalled"), Toast.LENGTH_SHORT).show()
                    if (act.page == "apps" || act.page == "home" || act.page == "scan") act.render()
                }
            }
        }
    }, "QALQON-VerifyUninstall").apply { isDaemon = true }.start()
}

/** Calculates the installed APK's unique code strictly on-device and explains how to search it online manually. */
internal fun MainActivity.showInstalledAppSha256(pkg: String, appName: String) {
    if (pendingAppHash) return
    pendingAppHash = true
    Toast.makeText(this, l("Fayl kodi tayyorlanmoqda…", "Файл коди тайёрланмоқда…",
        "Подготовка кода файла…", "Preparing file code…"), Toast.LENGTH_SHORT).show()
    val context = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        val sha = runCatching {
            @Suppress("DEPRECATION")
            val info = context.packageManager.getApplicationInfo(pkg, 0)
            ScanCache.fingerprintForLookup(context, File(info.sourceDir))
        }.getOrNull()
        mainHandler.post {
            val act = actRef.get() ?: return@post
            act.pendingAppHash = false
            if (act.isFinishing || act.isDestroyed) return@post
            if (sha != null && sha.matches(Regex("[a-fA-F0-9]{64}"))) {
                act.showSha256Dialog(appName, sha)
            } else {
                Toast.makeText(act, act.l("Fayl kodini olib bo‘lmadi", "Файл кодини олиб бўлмади",
                    "Не удалось получить код файла", "Could not read the file code"), Toast.LENGTH_LONG).show()
            }
        }
    }, "QALQON-HashLookup").start()
}

/** Android's confirmation UI performs removal; QALQON never silently deletes apps. */
@Suppress("DEPRECATION")
internal fun MainActivity.requestUninstall(pkg: String) {
    if (!pkg.matches(Regex("[A-Za-z0-9_.]{3,150}")) || !isRemovableUserApp(pkg)) return
    pendingUninstallPackage = pkg
    uninstallUiPending = true
    skipResumeRenderAfterUninstall = true
    val intent = Intent(Intent.ACTION_UNINSTALL_PACKAGE, Uri.parse("package:$pkg")).apply {
        putExtra(Intent.EXTRA_RETURN_RESULT, true)
    }
    runCatching { startActivityForResult(intent, uninstallRequest) }.onFailure { error ->
        DebugLog.error(this, "Uninstall", "System uninstall UI failed to launch", error)
        pendingUninstallPackage = null
        uninstallUiPending = false
        skipResumeRenderAfterUninstall = false
        Toast.makeText(this, l("O‘chirish oynasini ochib bo‘lmadi", "Ўчириш ойнасини очиб бўлмади",
            "Не удалось открыть удаление", "Unable to open Android uninstall"), Toast.LENGTH_LONG).show()
        runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:$pkg"))) }
    }
}
