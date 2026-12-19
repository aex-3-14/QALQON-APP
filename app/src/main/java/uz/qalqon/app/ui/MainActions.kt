package uz.qalqon.app.ui

import android.Manifest
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.ManualScanWorker
import uz.qalqon.app.security.ScanMemoryGuard
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater.Status
import uz.qalqon.app.updates.ThreatUpdater
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.Quad9VpnService
import java.lang.ref.WeakReference

/** User-triggered protection actions: disclosures, VPN control, scans, and list updates. */

/** Prominent in-app disclosure required before opening Android Accessibility settings. */
internal fun MainActivity.confirmAccessibilityDisclosure() {
    AlertDialog.Builder(this)
        .setTitle(l("Maxsus imkoniyatlar (Accessibility) ruxsati", "Махсус имкониятлар (Accessibility) рухсати",
            "Разрешение специальных возможностей (Accessibility)", "Accessibility Service disclosure"))
        .setMessage(l(
            "QALQON Android Maxsus imkoniyatlar (Accessibility) xizmatidan FAQAT quyidagi ikki himoya vazifasi uchun foydalanadi:\n" +
                "1. Tanilgan paket o‘rnatuvchi oynalarini aniqlab, noma’lum manbadan kelgan xavfli APK o‘rnatishlarini yopish.\n" +
                "2. Qo‘llab-quvvatlanadigan brauzerlarning manzil satridan FAQAT asosiy domen nomini o‘qib, firibgar (fishing) saytlar haqida ogohlantirish.\n\n" +
                "Muhim ogohlantirish: Accessibility — sezgir tizim ruxsati. Keyingi ekranda Android tizimi ekran harakatlari va matnini kuzatish haqida ogohlantirish ko‘rsatadi. Bu ruxsatni yoqish ixtiyoriy (ilovalar tekshiruvi usiz ham ishlaydi) va uni istalgan vaqtda o‘chirishingiz mumkin.\n\n" +
                "• Sahifa mazmuni, to‘liq havola yo‘llari, yozishmalar, parollar yoki bank ekranlari o‘qilmaydi.\n" +
                "• Ekrandagi ma’lumotlar faqat qurilmangiz xotirasida tekshiriladi, saqlanmaydi va tashqariga yuborilmaydi.\n\n" +
                "Davom etish uchun keyingi ekranda «QALQON Installation Guard» ni yoqing.",
            "QALQON Android Махсус имкониятлар (Accessibility) хизматидан ФАҚАТ қуйидаги икки ҳимоя вазифаси учун фойдаланади:\n" +
                "1. Танилган ўрнатувчи ойналарини аниқлаб, номаълум манбадан келган хавфли APK ўрнатишларини ёпиш.\n" +
                "2. Қўллаб-қувватланадиган браузерларнинг манзил сатридан ФАҚАТ асосий домен номини ўқиб, фирибгар (фишинг) сайтлар ҳақида огоҳлантириш.\n\n" +
                "Муҳим огоҳлантириш: Accessibility — сезгир тизим рухсати. Кейинги экранда Android тизими экран ҳаракатлари ва матнини кузатиш ҳақида огоҳлантириш кўрсатади. Бу рухсатни ёқиш ихтиёрий ва уни исталган вақтда ўчиришингиз мумкин.\n\n" +
                "• Саҳифа мазмуни, тўлиқ ҳавола йўллари, ёзишмалар, пароллар ёки банк экранлари ўқилмайди.\n" +
                "• Маълумотлар фақат қурилмангиз хотирасида текширилади, сақланмайди ва ташқарига юборилмайди.\n\n" +
                "Давом этиш учун кейинги экранда «QALQON Installation Guard» ни ёқинг.",
            "QALQON использует службу специальных возможностей Android (Accessibility) ТОЛЬКО для двух защитных функций:\n" +
                "1. Распознавание экранов системного установщика для закрытия рискованных установок APK из неизвестных источников.\n" +
                "2. Чтение ТОЛЬКО основного домена из адресной строки поддерживаемых браузеров для предупреждения о фишинговых сайтах.\n\n" +
                "Важное предупреждение: Accessibility — чувствительное системное разрешение, и на следующем экране Android покажет стандартное предупреждение о наблюдении за действиями и содержимым экрана. Включение необязательно (проверка приложений работает и без него) и его можно отключить в любое время.\n\n" +
                "• Содержимое страниц, полные пути URL, переписки, пароли и банковские экраны не читаются.\n" +
                "• Данные обрабатываются только в памяти устройства, не сохраняются и никуда не отправляются.\n\n" +
                "Чтобы продолжить, включите «QALQON Installation Guard» на следующем экране.",
            "QALQON uses Android's Accessibility service ONLY for two protection tasks:\n" +
                "1. Detecting recognized system package-installer screens and pressing Back to dismiss risky unknown-source APK install prompts.\n" +
                "2. Reading ONLY the main domain name from the address bar of supported web browsers to warn about phishing or unsafe websites.\n\n" +
                "Important warning: Accessibility is a sensitive system permission, and Android will show a system warning about observing actions and viewing screen content. Enabling it is optional (app scanning works without it), and you can turn it off at any time in Android Settings.\n\n" +
                "• QALQON never reads webpage content, full URL paths/parameters, messages, passwords, banking screens, or keystrokes.\n" +
                "• Screen data is checked transiently in RAM on your device and is never saved or sent off-device.\n\n" +
                "To continue, enable \"QALQON Installation Guard\" on the next screen."
        ))
        .setPositiveButton(l("Roziman, sozlamalarni ochish", "Розиман, созламаларни очиш",
            "Согласен, открыть настройки", "Agree and open settings")) { _, _ ->
            settings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        }
        .setNegativeButton(l("Rad etish", "Рад этиш", "Отклонить", "Decline"), null)
        .show().also { styleDialog(it) }
}

internal fun MainActivity.requestVpnConsent() {
    val privateDns = PrivateDnsStatus.strictHostname(this)
    if (privateDns != null) {
        showPrivateDnsConflictDialog(privateDns)
        return
    }
    if (Prefs.isPaused(this)) {
        Toast.makeText(this, l("Himoyani avval davom ettiring", "Ҳимояни давом эттиринг", "Сначала возобновите защиту", "Resume protection first"), Toast.LENGTH_LONG).show()
        return
    }
    val advanced = Prefs.advancedVpn(this)
    AlertDialog.Builder(this)
        .setTitle(if (advanced) l("Kengaytirilgan VPN", "Кенгайтирилган VPN", "Продвинутый VPN", "Advanced VPN")
            else l("Quad9 DNS (ixtiyoriy)", "Quad9 DNS (ихтиёрий)", "Quad9 DNS (необязательно)", "Optional Quad9 DNS"))
        .setMessage(if (advanced) l(
            "QALQON tanlangan brauzer va messenjerlarning DNS, TCP va UDP trafigini telefonda qayta ishlaydi. Boshqa VPN bilan birga ishlamaydi. Davom etasizmi?",
            "QALQON танланган браузер ва мессенжерларнинг DNS, TCP ва UDP трафигини телефонда қайта ишлайди. Бошқа VPN билан бирга ишламайди. Давом этасизми?",
            "QALQON обрабатывает DNS, TCP и UDP выбранных браузеров и мессенджеров на телефоне. Android разрешает только один активный VPN. Продолжить?",
            "QALQON will process DNS, TCP and UDP traffic for selected browsers and messengers on this phone. Android permits only one active VPN at a time. Continue?")
        else l(
            "Brauzerlarda oflayn AI va Quad9 DNS ishlaydi, messenjerlarda esa sukut bo‘yicha faqat oflayn AI ishlaydi (Quad9 ni menyudan yoqish mumkin). Boshqa ilovalar ta’sirlanmaydi. Boshqa VPN bilan birga ishlamaydi. Rozimisiz?",
            "Браузерларда офлайн AI ва Quad9 DNS ишлайди, мессенжерларда эса сукут бўйича фақат офлайн AI ишлайди (Quad9 ни менюдан ёқиш мумкин). Бошқа иловалар ўзгармайди. Бошқа VPN билан бирга ишламайди. Розимисиз?",
            "В браузерах работают офлайн AI и Quad9 DNS, а в мессенджерах по умолчанию — только офлайн AI (Quad9 можно включить в меню). Остальные приложения не затрагиваются. Два VPN одновременно не работают. Продолжить?",
            "Browsers use Offline AI and Quad9 DNS, while messengers use only Offline AI by default (you can enable Quad9 for messengers in settings). Other apps are excluded. Android permits only one active VPN at a time. Continue?"))
        .setPositiveButton(l("Roziman", "Розиман", "Согласен", "Agree")) { _, _ ->
            runCatching {
                val consent = VpnService.prepare(this)
                if (consent != null) startActivityForResult(consent, vpnRequest)
                else { Prefs.setVpnAllowed(this, yes = true); startVpn() }
            }.onFailure { Toast.makeText(this, l("VPN ishlamayapti", "VPN ишламаяпти",
                "VPN недоступен", "VPN unavailable"), Toast.LENGTH_LONG).show() }
        }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .show().also { styleDialog(it) }
}

internal fun MainActivity.startVpn() {
    runCatching { startForegroundService(Intent(this, Quad9VpnService::class.java).setAction(Quad9VpnService.ACTION_START)) }
        .onFailure {
            DebugLog.error(this, "UI", "Start VPN command failed", it)
            Prefs.setVpnAllowed(this, yes = false)
            Toast.makeText(this, l("Veb-himoya ishga tushmadi", "Веб-ҳимоя ишга тушмади",
                "Не удалось запустить защиту сайтов", "Could not start website protection"),
                Toast.LENGTH_LONG).show()
        }
    // The service sends a state broadcast. Redrawing on timers caused shield flashing.
}

internal fun MainActivity.reconfigureDnsVpn(): Boolean {
    if (vpnLive() || ((Quad9VpnService.isStarting || Quad9VpnService.isWaitingForNetwork) &&
            Prefs.vpnAllowed(this) && !Prefs.isPaused(this))) {
        return runCatching { startService(Intent(this, Quad9VpnService::class.java)
            .setAction(Quad9VpnService.ACTION_RECONFIGURE)
            .putExtra(Quad9VpnService.EXTRA_REASON, "ui_settings")) != null }
            .onFailure { DebugLog.error(this, "UI", "Reconfiguring DNS VPN failed", it) }
            .getOrDefault(false)
    }
    return true
}

internal fun MainActivity.stopVpn() {
    Prefs.setVpnAllowed(this, yes = false)
    AiPhishingStore.offload(this, "vpn_stopped")
    runCatching {
        startService(Intent(this, Quad9VpnService::class.java)
            .setAction(Quad9VpnService.ACTION_STOP))
    }.onFailure {
        DebugLog.error(this, "UI", "Stop VPN command failed", it)
        // Fallback if Android refused to start an already-stopping service.
        stopService(Intent(this, Quad9VpnService::class.java))
    }
    refreshProtection()
}

internal fun MainActivity.startStorageScan() {
    if (!storageGranted()) {
        AlertDialog.Builder(this)
            .setTitle(l("APK fayllarni topish", "APK файлларни топиш", "Поиск APK", "Find APK files"))
            .setMessage(l("QALQON telefon xotirasidagi APK fayllarni qidirishi uchun fayllarga ruxsat kerak. Shaxsiy ilova papkalari tekshirilmaydi.",
                "APK файлларни қидириш учун файлларга рухсат керак. Бошқа иловаларнинг шахсий папкалари текширилмайди.",
                "Для поиска APK в памяти телефона нужен доступ к файлам. Личные папки других приложений не проверяются.",
                "File access is needed to find APKs in shared storage. Other apps' private folders cannot be scanned."))
            .setPositiveButton(l("Ruxsat berish", "Рухсат бериш", "Разрешить", "Allow")) { _, _ ->
                pendingDownloadsAfterPermission = true
                if (Build.VERSION.SDK_INT >= 30) fileAccessSettings()
                else requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 711)
            }
            .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
            .show().also { styleDialog(it) }
        return
    }
    if (Prefs.isPaused(this)) {
        Toast.makeText(this, l("Himoya vaqtincha to‘xtatilgan", "Ҳимоя вақтинча тўхтатилган",
            "Защита на паузе", "Protection is paused"), Toast.LENGTH_SHORT).show()
        return
    }
    if (scanInProgress || initialScanRunning) { show("scan"); return }
    scanCount = 0; scanTotal = 0; scanName = ""
    scanPercent = 0; scanPhase = "apps"; scanPercentAvailable = false
    scanSummary = null
    scanStopping = false
    scanInProgress = true
    page = "scan"
    render()
    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    ManualScanWorker.startAsync(appCtx, fileOnly = true) { started ->
        if (started.isFailure) {
            DebugLog.error(appCtx, "Scan", "Could not enqueue APK file scan", started.exceptionOrNull())
            mainHandler.post {
                val act = actRef.get() ?: return@post
                if (!act.isFinishing && !act.isDestroyed) {
                    act.scanInProgress = false
                    Toast.makeText(act, act.l("APK tekshiruvi boshlanmadi", "APK текшируви бошланмади",
                        "Проверка APK не запустилась", "APK scan could not start"), Toast.LENGTH_LONG).show()
                    act.render()
                }
            }
        }
    }
}

internal fun MainActivity.startDeviceScan(detailed: Boolean = false, systemOnly: Boolean = false) {
    if (Prefs.isPaused(this)) {
        Toast.makeText(this, l("Himoya vaqtincha to‘xtatilgan", "Ҳимоя вақтинча тўхтатилган", "Защита на паузе", "Protection is paused"), Toast.LENGTH_SHORT).show()
        return
    }
    if (scanInProgress || initialScanRunning) { show("scan"); return }
    if (detailed) {
        val memory = ScanMemoryGuard.checkForDetailedScan(this)
        if (memory.criticalMemory) {
            AlertDialog.Builder(this)
                .setTitle(l("Xotira juda kam", "Хотира жуда кам",
                    "Критически мало памяти", "Critically low memory"))
                .setMessage(l(
                    "Batafsil tekshiruv boshlanmadi, chunki qurilmada bo‘sh xotira kritik darajada kam. Boshqa ilovalarni yopib, qayta urinib ko‘ring.",
                    "Батафсил текширув бошланмади, чунки қурилмада бўш хотира критик даражада кам. Бошқа иловаларни ёпиб, қайта уриниб кўринг.",
                    "Подробная проверка не запущена из-за критически малого объёма свободной памяти. Закройте другие приложения и повторите попытку.",
                    "Detailed scan could not start because available device memory is critically low. Close other apps and try again."
                ))
                .setPositiveButton(l("Tushunarli", "Тушунарли", "Понятно", "OK"), null)
                .show().also { styleDialog(it) }
            return
        }
    }
    scanCount = 0; scanTotal = 0; scanName = ""
    scanPercent = 0; scanPhase = "apps"; scanPercentAvailable = false
    scanSummary = null
    scanStopping = false
    scanInProgress = true
    page = "scan"
    render()
    // Enqueue off the main thread before requesting POST_NOTIFICATIONS. The system dialog
    // can pause/recreate the Activity on the first scan, but must not block work.
    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    ManualScanWorker.startAsync(appCtx, detailed = detailed, systemOnly = systemOnly) { started ->
        if (started.isFailure) {
            DebugLog.error(appCtx, "Scan", "Could not enqueue first manual scan", started.exceptionOrNull())
            mainHandler.post {
                val act = actRef.get() ?: return@post
                if (!act.isFinishing && !act.isDestroyed) {
                    act.scanInProgress = false
                    Toast.makeText(act, act.l("Tekshiruv boshlanmadi", "Текширув бошланмади",
                        "Проверка не запустилась", "Scan could not start"), Toast.LENGTH_LONG).show()
                    act.render()
                }
            }
        }
    }
    if (Build.VERSION.SDK_INT >= 33 && !notificationsGranted()) {
        handler.post { if (!isFinishing && !isDestroyed) requestNotifications() }
    }
}

internal fun MainActivity.openSavedScanResults() {
    if (scanSummary == null) {
        val id = ManualScanWorker.activeId(this)
        if (id.isNotBlank()) scanSummary = ManualScanWorker.loadResult(this, id)
    }
    if (scanSummary != null) show("scan") else show("apps")
}

internal fun MainActivity.updateThreats() {
    if (protectionUpdateRunning) return
    protectionUpdateRunning = true
    val ctx = applicationContext
    val actRef = WeakReference(this)
    val mainHandler = handler
    Thread({
        var resetPosted = false
        try {
            if (ThreatUpdater.allFeedsDeferredForManualCheck(ctx)) {
                resetPosted = true
                mainHandler.post {
                    val act = actRef.get() ?: return@post
                    act.protectionUpdateRunning = false
                    if (!act.isFinishing && !act.isDestroyed) {
                        Toast.makeText(
                            act,
                            act.l("Ba’zi ro‘yxatlar uchun qayta urinish vaqti hali kelmagan.",
                                "Баъзи рўйхатлар учун қайта уриниш вақти ҳали келмаган.",
                                "Для части списков ещё действует интервал ожидания.",
                                "Some lists are waiting for their retry interval."),
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
                return@Thread
            }
            val wait = ThreatUpdater.reserveManualCheck(ctx)
            if (wait > 0L) {
                resetPosted = true
                mainHandler.post {
                    val act = actRef.get() ?: return@post
                    act.protectionUpdateRunning = false
                    if (!act.isFinishing && !act.isDestroyed) {
                        val totalMinutes = (wait + 59_999L) / 60_000L
                        val msg = if (totalMinutes < 60L) {
                            act.l("$totalMinutes daqiqadan keyin qayta urining.",
                                "$totalMinutes дақиқадан кейин қайта урининг.",
                                "Повторите через $totalMinutes мин.",
                                "Try again in $totalMinutes min.")
                        } else {
                            val hours = totalMinutes / 60L
                            val remMinutes = totalMinutes % 60L
                            if (remMinutes == 0L) {
                                act.l("$hours soatdan keyin qayta urining.",
                                    "$hours соатдан кейин қайта урининг.",
                                    "Повторите через $hours ч.",
                                    "Try again in $hours h.")
                            } else {
                                act.l("$hours soat $remMinutes daqiqadan keyin qayta urining.",
                                    "$hours соат $remMinutes дақиқадан кейин қайта урининг.",
                                    "Повторите через $hours ч $remMinutes мин.",
                                    "Try again in $hours h $remMinutes min.")
                            }
                        }
                        Toast.makeText(ctx, msg, Toast.LENGTH_SHORT).show()
                    }
                }
                return@Thread
            }
            mainHandler.post {
                val act = actRef.get() ?: return@post
                if (!act.isFinishing && !act.isDestroyed) {
                    Toast.makeText(act, act.l("Xavfsizlik ro‘yxatlari tekshirilmoqda…", "Хавфсизлик рўйхатлари текширилмоқда…",
                        "Проверяются списки безопасности…", "Checking security lists…"), Toast.LENGTH_SHORT).show()
                }
            }
            val allowlist = AllowlistUpdater.checkNow(ctx, manual = true)
            val appAllowlist = ThreatUpdater.refreshAppList(ctx, manual = true)
            resetPosted = true
            mainHandler.post {
                val act = actRef.get() ?: return@post
                act.protectionUpdateRunning = false
                if (!act.isFinishing && !act.isDestroyed) {
                    val appsChanged = Status.UPDATED in appAllowlist
                    val deferred = allowlist == ThreatUpdater.DEFERRED || Status.DEFERRED in appAllowlist
                    val allowFail = allowlist.startsWith("Allowlist check failed") ||
                        Status.FAILED in appAllowlist
                    val websiteChanged = allowlist.startsWith("Updated ")

                    val notice = when {
                        allowFail -> act.l(
                            "Yangilashning bir qismi bajarilmadi. Oldingi ro‘yxatlar saqlandi.",
                            "Янгилашнинг бир қисми бажарилмади. Олдинги рўйхатлар сақланди.",
                            "Не удалось обновить списки. Прежние данные сохранены.",
                            "Some lists could not be updated. Existing data was kept."
                        )
                        deferred -> act.l("Ba’zi ro‘yxatlar uchun qayta urinish vaqti hali kelmagan.",
                            "Баъзи рўйхатлар учун қайта уриниш вақти ҳали келмаган.",
                            "Для части списков ещё действует интервал ожидания.",
                            "Some lists are waiting for their retry interval.")
                        websiteChanged || appsChanged -> act.l(
                            "Xavfsizlik ro‘yxatlari yangilandi.", "Хавфсизлик рўйхатлари янгиланди.",
                            "Списки безопасности обновлены.", "Security lists updated."
                        )
                        else -> act.l(
                            "Yangi yangilanish topilmadi.", "Янги янгиланиш топилмади.",
                            "Новых обновлений нет.", "No updates found."
                        )
                    }

                    if (allowFail) {
                        History.append(ctx, "Security lists", "UPDATE_FAILED",
                            "One or more protection lists could not be refreshed. Previous data retained")
                    } else if (!deferred && !websiteChanged && !appsChanged) {
                        History.append(ctx, "Security lists", "UPDATE_UNCHANGED",
                            "No new protection list updates found")
                    }
                    Toast.makeText(act, notice, Toast.LENGTH_LONG).show()
                    if (act.page in setOf("advanced", "update_settings", "dns")) act.render()
                }
            }
        } finally {
            if (!resetPosted) {
                mainHandler.post { actRef.get()?.protectionUpdateRunning = false }
            }
        }
    }, "QALQON-ThreatUpdate").apply { isDaemon = true }.start()
}
