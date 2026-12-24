package uz.qalqon.app.ui

import android.app.AlertDialog
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.view.Gravity
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.Toast
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.PauseControl
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.security.ShieldPolicy
import uz.qalqon.app.updates.AllowlistUpdater

/** Home phishing-protection dashboard, shield state copy, and confirmation dialogs. */
internal fun MainActivity.shieldStatus(): ProtectionStatus.State =
    ProtectionStatus.inspect(this)

internal fun MainActivity.statusMessage(
    status: ProtectionStatus.State = shieldStatus()
): Pair<String, String> = when (status.reason) {
    ShieldPolicy.Reason.PAUSED ->
        l("Himoya vaqtincha to‘xtatildi", "Ҳимоя вақтинча тўхтатилди",
            "Защита временно на паузе", "Protection temporarily paused") to
            l("Sayt va brauzer fishing himoyasi vaqtincha to‘xtagan.",
                "Сайт ва браузер фишинг ҳимояси вақтинча тўхтаган.",
                "Защита сайтов и предупреждения в браузере приостановлены.",
                "Website and browser phishing protection are paused.")
    ShieldPolicy.Reason.PRIVATE_DNS_CONFLICT ->
        l("Private DNS faol", "Private DNS фаол", "Private DNS активен", "Private DNS conflict") to
            l("Saytlar ochilishi uchun Tarmoq sozlamalarida Private DNS ni o‘chiring yoki Avtomatik qiling.",
                "Сайтлар очилиши учун Тармоқ созламаларида Private DNS ни ўчиринг ёки Автоматик қилинг.",
                "Отключите Private DNS или выберите «Автоматически» в настройках сети.",
                "Set Private DNS to Off or Automatic in Network settings so web protection can run.")
    ShieldPolicy.Reason.VPN_WAITING ->
        l("Internet kutilmoqda", "Интернет кутилмоқда", "Ожидание сети", "Waiting for internet") to
            l("Tarmoq qaytganda veb-himoya avtomatik ulanadi.",
                "Тармоқ қайтганда веб-ҳимоя автоматик уланади.",
                "Веб-защита подключится автоматически при появлении сети.",
                "Website protection will connect automatically when the network returns.")
    ShieldPolicy.Reason.AI_UNAVAILABLE ->
        l("Oflayn AI mavjud emas", "Офлайн AI мавжуд эмас", "Офлайн AI недоступен", "Offline AI unavailable") to
            l("Veb-himoya ishlayapti, lekin oflayn AI modeli yuklanmadi. Quad9 va ro‘yxat filtri faol.",
                "Веб-ҳимоя ишлаяпти, лекин офлайн AI модели юкланмади. Quad9 ва рўйхат фильтри фаол.",
                "Веб-защита активна, но офлайн AI-модель недоступна. Работают Quad9 и списки.",
                "Web protection is running, but the offline AI model is unavailable. Quad9 and allowlist remain active.")
    ShieldPolicy.Reason.VPN_OFF ->
        l("Veb-himoya o‘chiq", "Веб-ҳимоя ўчиқ", "Веб-защита выключена", "Web protection is off") to
            l("Fishing saytlardan himoyalanish uchun veb-himoyani yoqing.",
                "Фишинг сайтлардан ҳимояланиш учун веб-ҳимояни ёқинг.",
                "Включите веб-защиту для блокировки фишинговых сайтов.",
                "Turn on web protection to block phishing websites.")
    ShieldPolicy.Reason.PROTECTED ->
        l("Siz himoyadasiz", "Сиз ҳимоядасиз", "Вы под защитой", "You're protected") to
            if (status.browserGuardConnected) {
                l("Veb-himoya va brauzer ogohlantirishlari ishlayapti.",
                    "Веб-ҳимоя ва браузер огоҳлантиришлари ишлаяпти.",
                    "Веб-защита и предупреждения в браузере активны.",
                    "Web protection and browser warnings are active.")
            } else {
                l("Fishingdan veb-himoya ishlayapti.",
                    "Фишингдан веб-ҳимоя ишлаяпти.",
                    "Веб-защита от фишинга работает.",
                    "Phishing web protection is active.")
            }
}

internal fun MainActivity.home(c: LinearLayout) {
    val isDark = p.bg == 0xFF0A1024.toInt()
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
    val heading = text("", 22f, bold = true).apply { gravity = Gravity.CENTER }
    val subtitle = text("", 13f, muted = true).apply { gravity = Gravity.CENTER }
    hero.addView(heading)
    hero.addView(subtitle)
    gap(hero, 10)
    var currentAction: () -> Unit = { requestVpnConsent() }
    val heroButton = button(hero, "") { currentAction() }

    fun updateHero() {
        val status = shieldStatus()
        val accent = when (status.level) {
            ShieldPolicy.Level.ORANGE -> 0xFFF5A02C.toInt()
            ShieldPolicy.Level.BLUE -> 0xFF398FFF.toInt()
            ShieldPolicy.Level.GRAY -> 0xFF8995AB.toInt()
        }
        val (title, desc) = statusMessage(status)
        disc.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(accent)
            setStroke(dp(8), when (status.level) {
                ShieldPolicy.Level.ORANGE -> if (isDark) 0xFF795B45.toInt() else 0xFFFFE0B2.toInt()
                ShieldPolicy.Level.BLUE -> if (isDark) 0xFF214A82.toInt() else 0xFFC5DEFF.toInt()
                ShieldPolicy.Level.GRAY -> if (isDark) 0xFF475166.toInt() else 0xFFD5DCE8.toInt()
            })
        }
        heading.text = title
        subtitle.text = desc
        when (status.reason) {
            ShieldPolicy.Reason.PAUSED -> {
                heroButton.text = l("Himoyani davom ettirish", "Ҳимояни давом эттириш",
                    "Возобновить защиту", "Resume protection")
                currentAction = { PauseControl.resume(this); render() }
            }
            ShieldPolicy.Reason.PRIVATE_DNS_CONFLICT -> {
                heroButton.text = l("Private DNS sozlamalari", "Private DNS созламалари",
                    "Настройки Private DNS", "Open Private DNS settings")
                currentAction = { settings(Settings.ACTION_WIRELESS_SETTINGS) }
            }
            ShieldPolicy.Reason.VPN_OFF -> {
                heroButton.text = l("Veb-himoyani yoqish", "Веб-ҳимояни ёқиш",
                    "Включить веб-защиту", "Turn on web protection")
                currentAction = { requestVpnConsent() }
            }
            ShieldPolicy.Reason.VPN_WAITING,
            ShieldPolicy.Reason.AI_UNAVAILABLE,
            ShieldPolicy.Reason.PROTECTED -> {
                heroButton.text = l("Veb-himoya sozlamalari", "Веб-ҳимоя созламалари",
                    "Настройки веб-защиты", "Web protection settings")
                currentAction = { show("web_home") }
            }
        }
        heroButton.contentDescription = heroButton.text
    }
    updateHero()
    refreshProtectionViews.add(::updateHero)
    c.addView(hero, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(11) })

    privateDnsWarningCard(c)

    card(c) { protection ->
        add(protection, l("Himoya", "Ҳимоя", "Защита", "Protection"), 17f, bold = true)
        row(
            protection,
            "globe",
            l("Veb-himoya", "Веб-ҳимоя", "Веб-защита", "Web protection"),
            {
                if (Prefs.isPaused(this)) l("Vaqtincha to‘xtatilgan", "Вақтинча тўхтатилган",
                    "Временно приостановлена", "Temporarily paused")
                else if (vpnLive()) l("Yoqilgan — saytlar tekshiriladi", "Ёқилган — сайтлар текширилади",
                    "Включено — сайты проверяются", "On — websites checked")
                else if (vpnWaiting()) l("Internet kutilmoqda — avtomatik ulanadi", "Интернет кутилмоқда — автоматик уланади",
                    "Ожидание сети — подключится автоматически", "Waiting for internet — connects automatically")
                else l("O‘chirilgan", "Ўчирилган", "Выключено", "Off")
            },
            checked = { vpnLive() || vpnWaiting() },
            onSwitch = { if (it) requestVpnConsent() else confirmStopVpn() },
            onRow = { show("web_home") }
        )
        vpnModeSelector(protection)
        protection.addView(UiKit.divider(this))
        row(
            protection,
            "shieldcheck",
            l("Brauzer ogohlantirishlari", "Браузер огоҳлантиришлари",
                "Предупреждения в браузере", "Browser warnings"),
            {
                when {
                    Prefs.isPaused(this) -> l("Vaqtincha to‘xtatilgan", "Вақтинча тўхтатилган",
                        "Временно приостановлено", "Temporarily paused")
                    !Prefs.browserGuard(this) -> l("O‘chirilgan", "Ўчирилган", "Выключено", "Off")
                    !grantAccess() -> l("Ixtiyoriy Accessibility ruxsati kerak",
                        "Ихтиёрий Accessibility рухсати керак",
                        "Требуется доступ Accessibility", "Optional Accessibility permission needed")
                    !vpnLive() -> l("Veb-himoya yoqilganda ishlaydi", "Веб-ҳимоя ёқилганда ишлайди",
                        "Работает при включённой веб-защите", "Ready when web protection is on")
                    browserGuardLive() -> l("Faol", "Фаол", "Активно", "Active")
                    else -> l("Xizmat ulanmoqda", "Хизмат уланмоқда", "Служба подключается", "Service connecting")
                }
            },
            checked = { Prefs.browserGuard(this) && grantAccess() && !Prefs.isPaused(this) },
            onSwitch = { enabled ->
                if (enabled) {
                    if (Prefs.isPaused(this)) {
                        Toast.makeText(this, l("Himoyani avval davom ettiring",
                            "Ҳимояни аввал давом эттиринг", "Сначала возобновите защиту",
                            "Resume protection first"), Toast.LENGTH_SHORT).show()
                    } else if (!grantAccess()) {
                        confirmAccessibilityDisclosure()
                    } else {
                        Prefs.setBrowserGuard(this, true)
                        ProtectionStatus.stateChanged(this)
                    }
                } else {
                    confirmDisableBrowserGuard()
                }
            },
            onRow = { show("setup") }
        )
    }

    card(c) { details ->
        add(details, l("Fishing himoyasi tafsilotlari", "Фишинг ҳимояси тафсилотлари",
            "Параметры защиты от фишинга", "Phishing shield details"), 17f, bold = true)
        row(
            details,
            "shield",
            l("Oflayn AI fishing himoyasi", "Офлайн AI фишинг ҳимояси",
                "Офлайн AI-защита от фишинга", "Offline AI phishing shield"),
            {
                val profileLabel = SensitivityProfile.fromKey(Prefs.aiSensitivityProfile(this)).label(::l)
                when {
                    !Prefs.aiPhishingProtection(this) -> l("O‘chirilgan", "Ўчирилган", "Выключена", "Off")
                    AiPhishingStore.status() == AiPhishingStore.Status.UNAVAILABLE ->
                        l("AI mavjud emas", "AI мавжуд эмас", "AI недоступен", "AI unavailable")
                    else -> "$profileLabel · " + l("qurilmada oflayn", "қурилмада офлайн",
                        "офлайн на устройстве", "offline on device")
                }
            },
            onRow = { show("dns") }
        )
        details.addView(UiKit.divider(this))
        row(
            details,
            "check",
            l("Faqat tasdiqlangan saytlar", "Фақат тасдиқланган сайтлар",
                "Только одобренные сайты", "Only approved websites"),
            {
                val count = AllowlistUpdater.count(this)
                val stateLabel = if (Prefs.browserAllowlist(this)) l("Yoqilgan", "Ёқилган", "Включено", "On")
                else l("O‘chirilgan", "Ўчирилган", "Выключено", "Off")
                if (count > 0) {
                    "$stateLabel · " + l("$count ta domen", "$count та домен",
                        "доменов: $count", "$count domains")
                } else {
                    "$stateLabel · " + l("ro‘yxat yuklanmagan", "рўйхат юкланмаган",
                        "список не загружен", "list not downloaded")
                }
            },
            onRow = { show("dns") }
        )
        details.addView(UiKit.divider(this))
        row(
            details,
            "settings",
            l("Ilova istisnolari", "Илова истиснолари", "Исключения приложений", "Protected apps & exclusions"),
            {
                val excludedCount = Prefs.vpnExcludedApps(this).size
                if (excludedCount > 0) l("$excludedCount ta ilova chiqarib tashlangan",
                    "$excludedCount та илова чиқариб ташланган",
                    "Исключено приложений: $excludedCount",
                    if (excludedCount == 1) "1 app excluded" else "$excludedCount apps excluded")
                else l("Barcha qo‘llab-quvvatlanadigan brauzer va messenjerlar himoyalangan",
                    "Барча қўллаб-қувватланадиган браузер ва мессенжерлар ҳимояланган",
                    "Все поддерживаемые браузеры и мессенджеры защищены",
                    "All supported browsers and messengers protected")
            },
            onRow = { show("vpn_exclusions") }
        )
    }
}

internal fun MainActivity.confirmDisableBrowserGuard() {
    AlertDialog.Builder(this)
        .setTitle(l("Brauzer ogohlantirishlarini o‘chirasizmi?", "Браузер огоҳлантиришларини ўчирасизми?",
            "Отключить предупреждения в браузере?", "Turn off browser warnings?"))
        .setMessage(l(
            "Brauzerda fishing haqida qalqib chiquvchi ogohlantirish oynasi ko‘rsatilmaydi. Veb-himoya (DNS va oflayn AI) ishlashda davom etadi.",
            "Браузерда фишинг ҳақида огоҳлантириш ойнаси кўрсатилмайди. Веб-ҳимоя (DNS ва офлайн AI) ишлашда давом этади.",
            "Всплывающие предупреждения о фишинге в браузере будут отключены. Веб-защита (DNS и офлайн AI) продолжит работать.",
            "Full-screen phishing warning overlays in browsers will pause. VPN/DNS and offline AI website blocking remain active."
        ))
        .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ ->
            Prefs.setBrowserGuard(this, false)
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
        .setMessage(l(
            "QALQON sayt va brauzer fishing himoyasini $minutes daqiqaga to‘xtatadi. Keyin tiklashga urinadi.",
            "QALQON сайт ва браузер фишинг ҳимоясини $minutes дақиқага тўхтатади. Кейин тиклашга уринади.",
            "QALQON приостановит защиту сайтов и предупреждения в браузере на $minutes мин., затем попытается возобновить их.",
            "Website and browser phishing protection will pause for $minutes minutes. QALQON will then attempt to resume."
        ))
        .setPositiveButton(l("To‘xtatish", "Тўхтатиш", "Приостановить", "Pause")) { _, _ ->
            PauseControl.pause(this, minutes)
            render()
        }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .show().also { styleDialog(it) }
}
