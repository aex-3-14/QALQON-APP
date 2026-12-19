package uz.qalqon.app.ui

import android.app.AlertDialog
import android.content.pm.PackageManager
import android.os.Build
import android.text.format.DateUtils
import android.view.Gravity
import android.widget.LinearLayout
import uz.qalqon.app.core.History
import uz.qalqon.app.core.HistoryEventPolicy
import uz.qalqon.app.security.AppVerdictStore
import uz.qalqon.app.security.OfficialAppStores
import java.lang.ref.WeakReference
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Resolves verified on-device app metadata for legacy raw-package history entries off the main thread. */
private fun MainActivity.loadHistoryMetaOffMainThread(pkgs: Set<String>) {
    if (historyMetaLoading || pkgs.isEmpty()) return
    historyMetaLoading = true
    val context = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        val pm = context.packageManager
        val storedByPkg = runCatching { AppVerdictStore.load(context).associateBy { it.pkg } }
            .getOrDefault(emptyMap())
        val verifiedStoreCache = HashMap<String, Boolean>()
        val resolved = HashMap<String, HistoryEventPolicy.AppMetadata>(pkgs.size)
        for (pkg in pkgs) {
            val stored = storedByPkg[pkg]
            val appInfo = runCatching {
                if (Build.VERSION.SDK_INT >= 33) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
            }.getOrNull()
            if (appInfo != null) {
                val label = runCatching { pm.getApplicationLabel(appInfo).toString().take(90) }
                    .getOrNull()?.takeIf { it.isNotBlank() }
                    ?: stored?.name?.takeIf { it.isNotBlank() }
                    ?: pkg
                val isSystem = AppVerdictStore.isSystemApp(appInfo.flags)
                val store = if (isSystem || OfficialAppStores.isUnverifiedStoreApp(pkg, isSystem)) {
                    ""
                } else {
                    AppVerdictStore.officialStoreName(context, pkg, verifiedStoreCache)
                        ?: if (stored?.playSource == true) stored.sourceStore else ""
                }
                resolved[pkg] = HistoryEventPolicy.AppMetadata(
                    label = label,
                    systemApp = isSystem,
                    officialStore = store,
                    inspected = stored?.inspected
                )
            } else if (stored != null) {
                val label = stored.name.ifBlank { OfficialAppStores.exactStoreName(pkg) ?: pkg }
                resolved[pkg] = HistoryEventPolicy.AppMetadata(
                    label = label,
                    systemApp = stored.systemApp,
                    officialStore = if (stored.playSource) stored.sourceStore else "",
                    inspected = stored.inspected
                )
            } else {
                OfficialAppStores.exactStoreName(pkg)?.let { storeLabel ->
                    resolved[pkg] = HistoryEventPolicy.AppMetadata(label = storeLabel)
                }
            }
        }
        mainHandler.post {
            val act = actRef.get() ?: return@post
            act.historyMetaLoading = false
            if (act.isFinishing || act.isDestroyed) return@post
            act.historyMetaLoadedPkgs = act.historyMetaLoadedPkgs + pkgs
            if (resolved.isNotEmpty()) {
                act.historyMetaCache = act.historyMetaCache + resolved
                if (act.page == "history") act.render()
            }
        }
    }, "QALQON-HistoryMeta").start()
}

private val OLD_WARNING_COUNT_RE = Regex("""warnings\s+(\d+)""")
private val SCAN_KINDS = setOf("SCAN_DONE", "SCAN_PARTIAL", "SCAN_WARNINGS", "SCAN_THREATS")
private val SCAN_SOURCES = setOf("Device scan", "Background app scan")
private val WEB_SOURCES = setOf("Quad9 DNS VPN", "QALQON DNS allowlist", "QALQON VPN app allowlist", "AI Phishing Shield")
private val CHECK_RESOLVED_KINDS = setOf(
    HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN,
    HistoryEventPolicy.ResolvedKind.APK_CHECKED,
    HistoryEventPolicy.ResolvedKind.CLEAN
)
private val WARNING_RESOLVED_KINDS = setOf(
    HistoryEventPolicy.ResolvedKind.MALICIOUS,
    HistoryEventPolicy.ResolvedKind.HIGH_RISK,
    HistoryEventPolicy.ResolvedKind.SUSPICIOUS,
    HistoryEventPolicy.ResolvedKind.APP_REVIEW,
    HistoryEventPolicy.ResolvedKind.APP_UNVERIFIED,
    HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED
)
private val APP_EVENT_KINDS = setOf(
    HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN,
    HistoryEventPolicy.ResolvedKind.APP_REVIEW,
    HistoryEventPolicy.ResolvedKind.APP_UNVERIFIED,
    HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED,
    HistoryEventPolicy.ResolvedKind.MALICIOUS,
    HistoryEventPolicy.ResolvedKind.HIGH_RISK,
    HistoryEventPolicy.ResolvedKind.SUSPICIOUS,
    HistoryEventPolicy.ResolvedKind.CLEAN
)
private val DANGER_RESOLVED_KINDS = setOf(
    HistoryEventPolicy.ResolvedKind.MALICIOUS,
    HistoryEventPolicy.ResolvedKind.HIGH_RISK
)
private val ERROR_KINDS = setOf("ERROR", "UPDATE_FAILED", "DNS_DISABLED", "DNS_ERROR")
private val WARNING_KINDS = setOf("SUSPICIOUS", "MALICIOUS", "UNVERIFIED")
private val POSITIVE_KINDS = setOf("SCAN_DONE", "CLEAN")
private val SYNC_KINDS = setOf("UPDATED", "RESUMED")
private val REVIEW_KINDS = setOf("MALICIOUS", "SUSPICIOUS", "UNVERIFIED")

/** Local protection activity timeline screen. */
internal fun MainActivity.history(c: LinearLayout) {
    val activity = this
    add(c, l("Nimalar bo‘ldi?", "Нималар бўлди?", "Что произошло?", "What happened?"), 24f, bold = true)
    gap(c, 5)
    add(c, l("QALQON qilgan ishlarning oddiy ro‘yxati.", "QALQON қилган ишларнинг оддий рўйхати.",
        "Простой список действий QALQON.", "A simple record of QALQON activity."), 13f, muted = true)
    gap(c, 16)
    val rawEvents = History.all(this)
    val snapshotByPkg = appsSnapshot?.associateBy { it.pkg }.orEmpty()
    val timeFormatter = SimpleDateFormat("HH:mm", Locale.getDefault())
    val dateTimeFormatter = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
    fun metaFor(source: String): HistoryEventPolicy.AppMetadata? {
        historyMetaCache[source]?.let { return it }
        val entry = snapshotByPkg[source] ?: return null
        return HistoryEventPolicy.AppMetadata(
            label = entry.name.ifBlank { source },
            systemApp = entry.systemApp,
            officialStore = if (entry.playSource) entry.sourceStore else "",
            inspected = entry.inspected
        )
    }
    val missingPkgs = rawEvents.asSequence()
        .map { it.optString("title").trim() }
        .filter { HistoryEventPolicy.isPackageName(it) && it !in historyMetaLoadedPkgs }
        .filter { pkg ->
            val snap = snapshotByPkg[pkg]
            snap == null || (snap.playSource && snap.sourceStore.isBlank())
        }
        .take(70)
        .toSet()
    if (missingPkgs.isNotEmpty() && !historyMetaLoading) {
        loadHistoryMetaOffMainThread(missingPkgs)
    }

    val visibleEvents = rawEvents.mapNotNull { event ->
        val kind = event.optString("verdict")
        val source = event.optString("title")
        val detail = event.optString("detail")
        val resolved = HistoryEventPolicy.resolve(source, kind, detail, metaFor(source))
        if (resolved.kind == HistoryEventPolicy.ResolvedKind.HIDE) null else event to resolved
    }
    if (visibleEvents.isEmpty()) {
        card(c) { add(it, l("Hozircha hodisalar yo‘q", "Ҳозирча ҳодисалар йўқ",
            "Пока нет событий", "No events yet"), 15f, muted = true) }
        return
    }
    for ((event, resolved) in visibleEvents.take(70)) {
        val kind = event.optString("verdict")
        val source = event.optString("title")
        val detail = event.optString("detail")
        val installer = source == "Installer"
        val isScan = kind in SCAN_KINDS ||
            source in SCAN_SOURCES
        // Also correct history imported from 0.6.4, which recorded scans
        // with nonzero warnings under the clean-looking SCAN_DONE kind.
        val oldWarningCount = OLD_WARNING_COUNT_RE.find(detail)
            ?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
        val scanAttention = kind == "SCAN_WARNINGS" || kind == "SCAN_THREATS" ||
            (isScan && oldWarningCount > 0)
        val legacyCompletedDetailed = source == "Detailed scan" && kind == "SCAN_PARTIAL" &&
            !detail.startsWith("Skipped:") && !detail.contains("cancelled true")
        val isWeb = source in WEB_SOURCES
        val resolvedKind = resolved.kind
        val isAppEvent = resolvedKind in APP_EVENT_KINDS
        val isDanger = resolvedKind in DANGER_RESOLVED_KINDS || (isScan && kind == "SCAN_THREATS")
        val icon = when {
            resolvedKind in CHECK_RESOLVED_KINDS -> "check"
            resolvedKind in WARNING_RESOLVED_KINDS -> "warning"
            scanAttention || (kind == "SCAN_PARTIAL" && !legacyCompletedDetailed) -> "warning"
            kind == "APP_REMOVED" -> "trash"
            kind == "AI_BLOCKED" -> "warning"
            kind in POSITIVE_KINDS || legacyCompletedDetailed -> "check"
            kind in SYNC_KINDS -> "sync"
            installer -> "shield"
            isWeb -> "globe"
            kind in ERROR_KINDS -> "warning"
            kind in WARNING_KINDS -> "warning"
            else -> "shield"
        }
        val genericApkLabel = resolved.displayTitle == "Selected APK" || resolved.displayTitle == "Selected file"
        val title = when {
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN ->
                resolved.displayTitle.ifBlank { l("Ilova tekshirildi", "Илова текширилди", "Приложение проверено", "App checked") }
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_REVIEW ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("APK fayl", "APK файл", "APK-файл", "APK file")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_UNVERIFIED ->
                resolved.displayTitle.ifBlank { l("Ilovani ko‘rib chiqish kerak", "Иловани кўриб чиқиш керак",
                    "Нужно проверить приложение", "App needs review") }
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("Ilovani tekshirib bo‘lmadi", "Иловани текшириб бўлмади",
                        "Не удалось проверить приложение", "Could not check app")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.APK_CHECKED ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("APK fayl tekshirildi", "APK файл текширилди", "APK-файл проверен", "APK file checked")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.MALICIOUS ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("Xavfli ilova aniqlandi", "Хавфли илова аниқланди",
                        "Обнаружено вредоносное приложение", "Dangerous app detected")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.HIGH_RISK ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("Xavfli belgilar aniqlandi", "Хавфли белгилар аниқланди",
                        "Обнаружены опасные признаки", "Dangerous indicators detected")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.SUSPICIOUS ->
                if (resolved.displayTitle.isBlank() || genericApkLabel)
                    l("Ilovani ko‘rib chiqish kerak", "Иловани кўриб чиқиш керак",
                        "Нужно проверить приложение", "App needs review")
                else resolved.displayTitle
            resolvedKind == HistoryEventPolicy.ResolvedKind.CLEAN ->
                resolved.displayTitle.ifBlank { l("Ilova tekshirildi", "Илова текширилди", "Приложение проверено", "App checked") }
            isScan && kind == "SCAN_THREATS" -> l("Xavfli ilovalar topildi", "Хавфли иловалар топилди",
                "Обнаружены опасные приложения", "Dangerous apps found")
            isScan && (kind == "SCAN_WARNINGS" || oldWarningCount > 0) -> l("Shubhali ilovalar topildi", "Шубҳали иловалар топилди",
                "Найдены подозрительные приложения", "Suspicious apps found")
            isScan && (kind == "SCAN_DONE" || legacyCompletedDetailed) -> l("Telefon tekshirildi", "Телефон текширилди", "Телефон проверен", "Phone checked")
            isScan && kind == "SCAN_PARTIAL" -> l("Tekshiruv qisman yakunlandi", "Текширув қисман якунланди",
                "Частичная проверка", "Partial scan completed")
            installer -> l("O‘rnatish haqida ogohlantirish", "Ўрнатиш ҳақида огоҳлантириш",
                "Предупреждение об установке", "Installation warning")
            source == "QALQON VPN app allowlist" && kind == "UPDATED" -> l("Himoyalangan ilovalar ro‘yxati yangilandi",
                "Ҳимояланган иловалар рўйхати янгиланди", "Список защищённых приложений обновлён",
                "Protected apps list updated")
            isWeb && kind == "UPDATED" -> l("Saytlar ro‘yxati yangilandi", "Сайтлар рўйхати янгиланди",
                "Список сайтов обновлён", "Website list updated")
            kind == "UPDATE_UNCHANGED" -> l("Yangi yangilanish yo‘q", "Янги янгиланиш йўқ",
                "Новых обновлений нет", "No updates found")
            kind == "UPDATED" -> l("Xavfsizlik ro‘yxatlari yangilandi", "Хавфсизлик рўйхатлари янгиланди",
                "Списки безопасности обновлены", "Security lists updated")
            kind == "UNVERIFIED" -> l("Ilovani ko‘rib chiqish kerak", "Иловани кўриб чиқиш керак",
                "Нужно проверить приложение", "App needs review")
            kind == "PAUSED" -> l("Himoya vaqtincha to‘xtatildi", "Ҳимоя вақтинча тўхтатилди",
                "Защита приостановлена", "Protection paused")
            kind == "RESUMED" -> l("Himoya qayta ishga tushdi", "Ҳимоя қайта ишга тушди",
                "Защита возобновлена", "Protection resumed")
            kind == "STARTED" && isWeb -> l("Veb-himoya ishga tushdi", "Веб-ҳимоя ишга тушди",
                "Веб-защита включена", "Web protection started")
            kind == "AI_BLOCKED" -> l("Xavfli sayt to‘sildi", "Хавфли сайт тўсилди",
                "Опасный сайт заблокирован", "Unsafe website blocked")
            kind == "UPDATE_FAILED" ->
                l("Ro‘yxatlarni yangilab bo‘lmadi", "Рўйхатларни янгилаб бўлмади",
                    "Не удалось обновить списки", "List update failed")
            kind in ERROR_KINDS ->
                l("Himoya holatini tekshiring", "Ҳимоя ҳолатини текширинг", "Проверьте защиту", "Check protection status")
            kind == "APP_REMOVED" -> l("Ilova o‘chirildi", "Илова ўчирилди", "Приложение удалено", "App removed")
            else -> resolved.displayTitle.ifBlank { l("Hodisa", "Ҳодиса", "Событие", "Event") }
        }
        val description = when {
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_OFFICIAL_CLEAN -> {
                val store = resolved.officialStore
                if (store.isNotBlank()) l("$store • xavf topilmadi", "$store • хавф топилмади",
                    "$store • угроз не найдено", "$store • no threat match")
                else l("Rasmiy do‘kon • xavf topilmadi", "Расмий дўкон • хавф топилмади",
                    "Официальный магазин • угроз не найдено", "Official store • no threat match")
            }
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_REVIEW ->
                l("Ko‘rib chiqish kerak", "Кўриб чиқиш керак", "Нужно проверить", "Review needed")
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_UNVERIFIED ->
                l("Tasdiqlanmagan manba • ko‘rib chiqing", "Тасдиқланмаган манба • кўриб чиқинг",
                    "Неподтверждённый источник • проверьте", "Unverified source • review recommended")
            resolvedKind == HistoryEventPolicy.ResolvedKind.APP_SCAN_FAILED ->
                l("Ilovani tekshirib bo‘lmadi. Qayta tekshiring.", "Иловани текшириб бўлмади. Қайта текширинг.",
                    "Не удалось проверить приложение. Повторите проверку.", "Could not check this app. Please scan again.")
            resolvedKind == HistoryEventPolicy.ResolvedKind.APK_CHECKED ->
                l("Ma’lum zararli belgilar topilmadi", "Маълум зарарли белгилар топилмади",
                    "Совпадений с известными угрозами не найдено", "No known threat matches found")
            resolvedKind == HistoryEventPolicy.ResolvedKind.MALICIOUS ->
                l("Xavfli ilova aniqlandi • Natijani tekshiring", "Хавфли илова аниқланди • Натижани текширинг",
                    "Обнаружено вредоносное приложение • Проверьте результат", "Dangerous app detected • Review this finding")
            resolvedKind == HistoryEventPolicy.ResolvedKind.HIGH_RISK ->
                l("Xavfli belgilar • Natijani tekshiring", "Хавфли белгилар • Натижани текширинг",
                    "Опасные признаки • Проверьте результат", "Dangerous indicators • Review this finding")
            resolvedKind == HistoryEventPolicy.ResolvedKind.SUSPICIOUS ->
                if (detail.startsWith("Unverified app store:"))
                    l("Tasdiqlanmagan do‘kon • Natijani tekshiring", "Тасдиқланмаган дўкон • Натижани текширинг",
                        "Неподтверждённый магазин • Проверьте результат", "Unverified app store • Review this finding")
                else l("Shubhali ilova • Natijani tekshiring", "Шубҳали илова • Натижани текширинг",
                    "Подозрительное приложение • Проверьте результат", "Suspicious app • Review this finding")
            resolvedKind == HistoryEventPolicy.ResolvedKind.CLEAN ->
                l("Ishonchli • xavf topilmadi", "Ишончли • хавф топилмади",
                    "Доверенное • угроз не найдено", "Trusted • no threat match")
            scanAttention -> l("Xavfli yoki shubhali ilovalar haqida ma’lumotni oching.",
                "Хавфли ёки шубҳали иловаларни кўриб чиқинг.",
                "Посмотрите найденные опасные или подозрительные приложения.",
                "Open the results to review the flagged apps.")
            isScan && source == "Stored APK scan" -> l("Yuklab olingan fayllar tekshirildi",
                "Юклаб олинган файллар текширилди", "Скачанные файлы проверены", "Downloaded files checked")
            isScan && kind == "SCAN_PARTIAL" && !legacyCompletedDetailed -> l("Ba’zi ilovalar tekshirilmay qoldi. Qayta urinib ko‘ring.",
                "Айрим иловалар текширилмади. Қайта уриниб кўринг.",
                "Некоторые приложения не проверены. Попробуйте ещё раз.",
                "Some apps weren't checked. Please try again.")
            isScan -> l("Telefon ilovalari ko‘rib chiqildi", "Телефон иловалари кўриб чиқилди",
                "Приложения проверены", "Phone apps reviewed")
            installer -> l("Ilova o‘rnatish tekshirildi", "Илова ўрнатиш текширилди",
                "Проверка установки приложения", "An app installation was checked")
            kind == "UPDATE_UNCHANGED" -> l("Himoya ro‘yxatlari tekshirildi, yangi ma’lumot yo‘q.",
                "Ҳимоя рўйхатлари текширилди, янгилик йўқ.", "Списки проверены, обновлений нет.",
                "Both protection lists are already current.")
            kind == "UPDATED" -> if (source == "QALQON VPN app allowlist") l(
                "Himoyalanadigan brauzer va messenjerlar ro‘yxati yangilandi",
                "Ҳимояланадиган браузер ва мессенжерлар рўйхати янгиланди",
                "Обновлён список защищаемых браузеров и мессенджеров",
                "Protected browsers and messengers list updated"
            ) else if (source == "QALQON DNS allowlist") l(
                "Ruxsat etilgan saytlar ro‘yxati yangilandi",
                "Рухсат этилган сайтлар рўйхати янгиланди",
                "Обновлён список разрешённых сайтов",
                "Approved website list updated"
            ) else l(
                "Himoya ro‘yxatlari yangilandi", "Ҳимоя рўйхатлари янгиланди",
                "Списки защиты обновлены", "Protection lists updated"
            )
            kind == "UPDATE_FAILED" -> {
                if (detail.contains("HTTP 404") || detail.contains("HTTP 410")) {
                    l("Onlayn ro‘yxat topilmadi. Oldingi ma’lumotlar saqlandi.",
                        "Онлайн рўйхат топилмади. Олдинги маълумотлар сақланди.",
                        "Онлайн-список недоступен. Прежние данные сохранены.",
                        "Online protection list is unavailable. Existing data kept.")
                } else {
                    l("Yangilash serveriga ulanib bo‘lmadi. Oldingi ro‘yxatlar saqlandi.",
                        "Янгилаш серверига уланиб бўлмади. Олдинги рўйхатлар сақланди.",
                        "Не удалось подключиться к серверу обновлений. Прежние списки сохранены.",
                        "Could not reach the update server. Existing lists kept.")
                }
            }
            isWeb && kind == "STARTED" -> l("Saytlar himoyasi yoqildi", "Сайтлар ҳимояси ёқилди",
                "Защита сайтов запущена", "Website protection started")
            kind == "AI_BLOCKED" -> l("Firibgarlikka o‘xshash manzil oflayn AI orqali to‘sildi",
                "Фирибгарликка ўхшаш манзил офлайн AI орқали тўсилди",
                "Подозрительный сайт заблокирован офлайн AI-защитой",
                "Suspected phishing domain blocked locally by offline AI")
            kind == "APP_REMOVED" -> {
                val removedLabel = resolved.displayTitle
                val removedText = l("Ilova telefondan o‘chirildi", "Илова телефондан ўчирилди",
                    "Приложение удалено с телефона", "App removed from this phone")
                if (removedLabel.isNotBlank() && !HistoryEventPolicy.isPackageName(removedLabel)) {
                    "$removedLabel • $removedText"
                } else removedText
            }
            kind in REVIEW_KINDS -> l("Natijani tekshiring",
                "Натижани текширинг", "Проверьте результат", "Review this finding")
            else -> l("Himoya holati qayd etildi", "Ҳимоя ҳолати сақланди",
                "Состояние защиты сохранено", "Protection event recorded")
        }
        val eventTime = event.optLong("time")
        val timestamp = if (eventTime > 0L) {
            val formatted = timeFormatter.format(Date(eventTime))
            if (DateUtils.isToday(eventTime))
                l("Bugun, ", "Бугун, ", "Сегодня, ", "Today, ") + formatted
            else dateTimeFormatter.format(Date(eventTime))
        } else ""
        val dialogMessage = buildString {
            append(description)
            val extraReason = when (resolvedKind) {
                HistoryEventPolicy.ResolvedKind.APP_REVIEW,
                HistoryEventPolicy.ResolvedKind.MALICIOUS,
                HistoryEventPolicy.ResolvedKind.HIGH_RISK,
                HistoryEventPolicy.ResolvedKind.SUSPICIOUS -> {
                    val primaryDetail = detail.substringBefore("; ").trim()
                    if (primaryDetail.isNotBlank()) localizedReason(primaryDetail, apkFile = genericApkLabel) else ""
                }
                else -> ""
            }
            if (extraReason.isNotBlank() && extraReason != description) {
                append("\n\n")
                append(extraReason)
            }
            if (timestamp.isNotBlank()) {
                append("\n\n")
                append(timestamp)
            }
        }
        val bg = if (p.bg == 0xFF0A1024.toInt()) 0xFF1A2541.toInt() else p.card
        val panel = UiKit.stack(this, 13).apply {
            background = UiKit.shape(bg, dp(19).toFloat(), p.border)
            isClickable = true; isFocusable = true
            contentDescription = "$title. $description. $timestamp"
            setOnClickListener {
                AlertDialog.Builder(activity).setTitle(title)
                    .setMessage(dialogMessage)
                    .setPositiveButton(l("Yopish", "Ёпиш", "Закрыть", "Close"), null)
                    .apply {
                        if (isScan) {
                            setNeutralButton(l("Natijalarni ko‘rish", "Натижаларни кўриш",
                                "Посмотреть результаты", "View results")) { _, _ -> openSavedScanResults() }
                        } else if (isAppEvent && !genericApkLabel) {
                            setNeutralButton(l("Ilovalarni ko‘rish", "Иловаларни кўриш",
                                "Открыть приложения", "View apps")) { _, _ -> show("apps") }
                        }
                    }
                    .show().also { styleDialog(it) }
            }
        }
        val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val isDark = p.bg == 0xFF0A1024.toInt()
        val fill = when {
            icon == "check" -> if (isDark) 0xFF1B584D.toInt() else 0xFFE0F7ED.toInt()
            icon == "trash" || isDanger -> if (isDark) 0xFF542336.toInt() else 0xFFFDE6E8.toInt()
            icon == "warning" -> if (isDark) 0xFF413015.toInt() else 0xFFFFF0DA.toInt()
            else -> null
        }
        val color = when {
            icon == "check" -> if (isDark) 0xFF59EEC1.toInt() else 0xFF087858.toInt()
            icon == "trash" || isDanger -> p.red
            icon == "warning" -> if (isDark) 0xFFFFB44F.toInt() else 0xFFA66610.toInt()
            else -> null
        }
        line.addView(UiKit.iconBox(this, icon, color, fill, 48))
        val labels = UiKit.stack(this).apply { setPadding(dp(13), 0, dp(6), 0) }
        add(labels, title, 15f, bold = true)
        add(labels, description, 12f, muted = true)
        add(labels, timestamp, 12f, muted = true)
        line.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        line.addView(UiKit.Icon(this, "chevron", p.muted), LinearLayout.LayoutParams(dp(18), dp(20)))
        panel.addView(line)
        c.addView(panel, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(9) })
    }
    gap(c, 10)
    button(c, l("Tarixni tozalash", "Тарихни тозалаш", "Очистить историю", "Clear history"), primary = false) {
        AlertDialog.Builder(this)
            .setTitle(l("Tarixni tozalash?", "Тарихни тозалаш?", "Очистить историю?", "Clear history?"))
            .setMessage(l("Saqlangan hodisalar o‘chadi. Bu amalni ortga qaytarib bo‘lmaydi.",
                "Сақланган ҳодисалар ўчади. Буни орқага қайтариб бўлмайди.",
                "Сохранённые события будут удалены без возможности восстановления.",
                "Saved events will be deleted from this device. This cannot be undone."))
            .setPositiveButton(l("O‘chirish", "Ўчириш", "Удалить", "Clear")) { _, _ ->
                History.clear(this)
                historyMetaLoadedPkgs = emptySet()
                render()
            }
            .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
            .show().also { styleDialog(it) }
    }
}
