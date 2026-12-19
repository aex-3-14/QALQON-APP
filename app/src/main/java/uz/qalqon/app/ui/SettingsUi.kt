package uz.qalqon.app.ui

import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.security.BackgroundScanJob
import uz.qalqon.app.security.PauseControl
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.updates.ThreatStore
import uz.qalqon.app.updates.ThreatUpdater
import uz.qalqon.app.vpn.AppCategory
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.packageKey
import uz.qalqon.app.vpn.Quad9VpnService
import java.lang.ref.WeakReference
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.atomic.AtomicBoolean

private fun MainActivity.ensureAiPreloadCallback() {
    if (aiWaiterPending) return
    aiWaiterPending = true
    val actRef = WeakReference(this)
    val mainHandler = handler
    AiPhishingStore.preloadAsync(applicationContext) {
        mainHandler.post {
            val act = actRef.get() ?: return@post
            act.aiWaiterPending = false
            if (!act.isFinishing && !act.isDestroyed && act.page in setOf("web_home", "dns")) {
                act.refreshProtection()
            }
        }
    }
}

/** More/Settings tab, Detailed settings, Privacy, Scan settings, Updates, and Web/DNS protection screens. */
internal fun MainActivity.backToMore(
    c: LinearLayout,
    title: String,
    description: String,
    parent: String = "advanced"
) {
    val back = text(if (parent == "advanced")
        l("‹ Qo‘shimcha", "‹ Қўшимча", "‹ Дополнительно", "‹ More")
        else l("‹ Batafsil sozlamalar", "‹ Батафсил созламалар", "‹ Подробные настройки", "‹ Detailed settings"),
        14f, bold = true).apply {
        setTextColor(p.blue); setPadding(0, dp(5), 0, dp(13))
        isClickable = true; isFocusable = true
        setOnClickListener { show(parent) }
    }
    c.addView(back)
    add(c, title, 23f, bold = true)
    gap(c, 5)
    add(c, description, 13f, muted = true)
    gap(c, 15)
}

internal fun MainActivity.advanced(c: LinearLayout) {
    val activity = this
    add(c, l("Qo‘shimcha", "Қўшимча", "Дополнительно", "More"), 24f, bold = true)
    gap(c, 4)
    add(c, l("Kundalik foydalanish uchun kerakli sozlamalar.",
        "Кундалик фойдаланиш учун керакли созламалар.",
        "Настройки на каждый день.", "Everyday settings."), 13f, muted = true)
    gap(c, 15)
    card(c) { panel ->
        val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        top.addView(UiKit.iconBox(this, "sync", 0xFFE4D4FF.toInt(), 0xFF52449A.toInt(), 47))
        val labels = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
        add(labels, l("Xavfsizlik ro‘yxatlari", "Хавфсизлик рўйхатлари", "Списки безопасности", "Security lists"), 16f, bold = true)
        add(labels, if (Prefs.autoUpdates(this)) l("Sayt va ilova ro‘yxatlari avtomatik yangilanadi",
            "Сайт ва илова рўйхатлари автоматик янгиланади",
            "Списки сайтов и приложений обновляются автоматически", "Website & app lists update automatically")
            else l("Avtoyangilash o‘chirilgan", "Автоянгилаш ўчирилган",
                "Автообновление выключено", "Automatic updates off"), 12f, muted = true)
        top.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        val ready = AllowlistUpdater.hasValidSnapshot(this)
        val isDark = p.bg == 0xFF0A1024.toInt()
        val chip = text(if (ready) l("Tayyor", "Тайёр", "Готово", "Ready")
            else l("Kutilmoqda", "Кутилмоқда", "Ожидание", "Pending"), 11f, bold = true).apply {
            setTextColor(if (ready) (if (isDark) 0xFFB4FBE1.toInt() else 0xFF087858.toInt()) else p.muted)
            background = UiKit.shape(if (ready) (if (isDark) 0xFF1C554A.toInt() else 0xFFDFF8EB.toInt()) else p.tint, dp(18).toFloat())
            setPadding(dp(9), dp(6), dp(9), dp(6))
        }
        top.addView(chip)
        panel.addView(top)
        gap(panel, 12)
        button(panel, l("Hozir yangilash", "Ҳозир янгилаш", "Обновить сейчас", "Update now"),
            primary = false) { updateThreats() }
    }
    card(c) { block ->
        add(block, l("Vaqtincha to‘xtatish", "Вақтинча тўхтатиш", "Временно приостановить", "Pause temporarily"),
            18f, bold = true)
        gap(block, 6)
        add(block, l("Saytlar, ilovalarni tekshirish va o‘rnatish himoyasi vaqtincha to‘xtaydi.",
            "Сайтлар, иловаларни текшириш ва ўрнатиш ҳимояси вақтинча тўхтайди.",
            "Защита сайтов, сканирование и контроль установки временно остановятся.",
            "Website protection, scanning and installation guard will all pause."), 13f, muted = true)
        gap(block, 10)
        if (Prefs.isPaused(this)) {
            button(block, l("Himoyani davom ettirish", "Ҳимояни давом эттириш", "Возобновить защиту", "Resume protection")) {
                PauseControl.resume(this); render()
            }
        } else {
            val choices = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            for (minutes in listOf(5, 10, 15)) {
                val choice = TextView(this).apply {
                    text = l("$minutes daqiqa", "$minutes дақиқа", "$minutes мин", "$minutes min")
                    textSize = 15f
                    setTypeface(typeface, Typeface.BOLD)
                    gravity = Gravity.CENTER
                    setTextColor(Color.WHITE)
                    minHeight = dp(54)
                    background = RippleDrawable(
                        ColorStateList.valueOf(0x33FFFFFF),
                        UiKit.shape(p.red, dp(15).toFloat()), null)
                    isClickable = true; isFocusable = true
                    setOnClickListener { confirmPause(minutes) }
                }
                choices.addView(choice, LinearLayout.LayoutParams(0, dp(56), 1f).apply {
                    marginStart = dp(3); marginEnd = dp(3)
                })
            }
            block.addView(choices)
        }
    }
    card(c) { panel ->
        add(panel, l("KO‘RINISH", "КЎРИНИШ", "ОФОРМЛЕНИЕ", "APPEARANCE"), 12f, bold = true, muted = true)
        gap(panel, 11)
        val options = listOf(
            Triple("dark", "moon", l("Qorong‘i", "Қоронғи", "Тёмная", "Dark")),
            Triple("light", "sun", l("Yorug‘", "Ёруғ", "Светлая", "Light")),
            Triple("system", "desktop", l("Tizim rejimi", "Тизим режими", "Системная", "System"))
        )
        val themes = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((index, spec) in options.withIndex()) {
            val active = Prefs.appearance(this) == spec.first
            val light = p.bg != 0xFF0A1024.toInt()
            val tile = UiKit.stack(this, 9).apply {
                gravity = Gravity.CENTER
                background = UiKit.shape(if (light) 0xFFF6F8FD.toInt() else 0xFF141E38.toInt(),
                    dp(17).toFloat(), if (active) p.blue else p.border)
                isClickable = true; isFocusable = true; isSelected = active
                contentDescription = spec.third
                setOnClickListener { Prefs.setAppearance(activity, spec.first); render(themeTransition = true) }
            }
            val swatchFill = when (spec.first) {
                "light" -> 0xFFF8FAFC.toInt()
                "dark" -> 0xFF11172F.toInt()
                else -> 0xFF2F528E.toInt()
            }
            val swatchColor = when (spec.first) {
                "light" -> 0xFFF8AA22.toInt()
                "dark" -> 0xFFC4CCFF.toInt()
                else -> Color.WHITE
            }
            tile.addView(UiKit.iconBox(this, spec.second, swatchColor, swatchFill, 39))
            val label = text(spec.third, 13f, bold = true).apply { gravity = Gravity.CENTER }
            tile.addView(label)
            themes.addView(tile, LinearLayout.LayoutParams(0, dp(94), 1f).apply {
                if (index < options.lastIndex) marginEnd = dp(7)
            })
        }
        panel.addView(themes)
        gap(panel, 13)
        add(panel, l("Tanlangan ko‘rinish barcha bo‘limlarga qo‘llanadi.",
            "Танланган кўриниш барча бўлимларга қўлланади.",
            "Оформление применяется ко всем разделам.",
            "The selected appearance applies to every screen."), 12f, muted = true)
        gap(panel, 8)
        panel.addView(UiKit.divider(this))
        val langLine = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        langLine.addView(UiKit.iconBox(this, "globe", box = 47))
        val labels = UiKit.stack(this).apply { setPadding(dp(13), 0, 0, 0) }
        add(labels, l("Til", "Тил", "Язык", "Language"), 16f, bold = true)
        add(labels, when (Prefs.language(this)) {
            "uz" -> "\uD83C\uDDFA\uD83C\uDDFF O‘zbekcha"
            "uzc" -> "\uD83C\uDDFA\uD83C\uDDFF Ўзбекча"
            "ru" -> "\uD83C\uDDF7\uD83C\uDDFA Русский"
            else -> "\uD83C\uDDEC\uD83C\uDDE7 English"
        }, 13f, muted = true)
        langLine.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        val select = text(l("Tanlash", "Танлаш", "Выбрать", "Select"), 13f, bold = true).apply {
            setPadding(dp(10), dp(10), dp(10), dp(10)); gravity = Gravity.CENTER
            background = UiKit.shape(p.tint, dp(14).toFloat(), p.border)
            isClickable = true; isFocusable = true
            setOnClickListener {
                data class LangItem(val key: String, val flag: String, val title: String, val subtitle: String)
                val items = listOf(
                    LangItem("uz", "\uD83C\uDDFA\uD83C\uDDFF", "O‘zbekcha", "Lotin"),
                    LangItem("uzc", "\uD83C\uDDFA\uD83C\uDDFF", "Ўзбекча", "Кирилл"),
                    LangItem("ru", "\uD83C\uDDF7\uD83C\uDDFA", "Русский", ""),
                    LangItem("en", "\uD83C\uDDEC\uD83C\uDDE7", "English", "")
                )
                val langOptions = UiKit.stack(activity).apply {
                    setPadding(dp(18), dp(12), dp(18), dp(6))
                }
                val dialog = AlertDialog.Builder(activity)
                    .setTitle(l("Til", "Тил", "Язык", "Language"))
                    .setView(langOptions)
                    .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
                    .create()
                val current = Prefs.language(activity)
                items.forEachIndexed { index, item ->
                    val selected = item.key == current
                    val cardBg = GradientDrawable().apply {
                        setColor(if (selected) p.tint else p.card)
                        cornerRadius = dp(16).toFloat()
                        setStroke(dp(if (selected) 2 else 1), if (selected) p.blue else p.border)
                    }
                    val row = LinearLayout(activity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        minimumHeight = dp(58)
                        setPadding(dp(14), dp(12), dp(14), dp(12))
                        background = RippleDrawable(
                            ColorStateList.valueOf(0x22398FFF), cardBg, null)
                        isClickable = true; isFocusable = true
                        contentDescription = if (item.subtitle.isNotBlank()) "${item.title} (${item.subtitle})" else item.title
                        setOnClickListener {
                            Prefs.setLanguage(activity, item.key); dialog.dismiss(); render()
                        }
                    }
                    val flagView = TextView(activity).apply {
                        text = item.flag
                        textSize = 22f
                        gravity = Gravity.CENTER
                        background = UiKit.shape(if (selected) p.card else p.tint, dp(11).toFloat())
                    }
                    row.addView(flagView, LinearLayout.LayoutParams(dp(38), dp(38)))
                    val labelStack = UiKit.stack(activity).apply {
                        addView(text(item.title, 16f, bold = true))
                        if (item.subtitle.isNotBlank()) addView(text(item.subtitle, 12f, muted = true))
                    }
                    row.addView(labelStack, LinearLayout.LayoutParams(0, -2, 1f).apply {
                        marginStart = dp(12); marginEnd = dp(8)
                    })
                    if (selected) {
                        val badge = FrameLayout(activity).apply {
                            background = UiKit.shape(p.blue, dp(13).toFloat())
                        }
                        badge.addView(UiKit.Icon(activity, "check", Color.WHITE),
                            FrameLayout.LayoutParams(dp(14), dp(14), Gravity.CENTER))
                        row.addView(badge, LinearLayout.LayoutParams(dp(26), dp(26)))
                    } else {
                        val ring = View(activity).apply {
                            background = UiKit.shape(Color.TRANSPARENT, dp(11).toFloat(), p.border)
                        }
                        row.addView(ring, LinearLayout.LayoutParams(dp(22), dp(22)))
                    }
                    langOptions.addView(row, LinearLayout.LayoutParams(-1, -2).apply {
                        if (index < items.lastIndex) bottomMargin = dp(10)
                    })
                }
                dialog.show(); styleDialog(dialog)
            }
        }
        langLine.addView(select)
        panel.addView(langLine)
    }
    card(c) { panel ->
        row(panel, "settings", l("Batafsil sozlamalar", "Батафсил созламалар",
            "Подробные настройки", "Detailed settings"),
            l("Himoya va texnik yordam", "Ҳимоя ва техник ёрдам",
                "Защита и техническая помощь", "Protection and technical support"),
            onRow = { show("advanced_details") })
        debugBridge.addSettingsEntry(panel)
    }
}

internal fun MainActivity.advancedDetails(c: LinearLayout) {
    backToMore(c, l("Batafsil sozlamalar", "Батафсил созламалар", "Подробные настройки", "Detailed settings"),
        l("Bu bo‘limni faqat kerak bo‘lganda oching.", "Бу бўлимни фақат керак бўлганда очинг.",
            "Открывайте этот раздел при необходимости.", "Open this section only when needed."))
    card(c) { panel ->
        add(panel, l("HIMOYA", "ҲИМОЯ", "ЗАЩИТА", "PROTECTION"), 12f, bold = true, muted = true)
        row(panel, "globe", l("Saytlar himoyasi", "Сайтлар ҳимояси", "Защита сайтов", "Website protection"),
            l("Qaysi ilovalarda ishlashi va himoya holati", "Қайси иловаларда ишлаши ва ҳимоя ҳолати",
                "Приложения и состояние защиты", "Supported apps and protection status"), onRow = { show("dns") })
        panel.addView(UiKit.divider(this))
        row(panel, "shieldlock", l("Messenjerlar uchun Quad9", "Мессенжерлар учун Quad9",
            "Quad9 для мессенджеров", "Quad9 for messengers"),
            { messengerQuad9Summary() },
            onRow = { show("messenger_quad9") })
        panel.addView(UiKit.divider(this))
        val excludedCount = Prefs.vpnExcludedApps(this).size
        row(panel, "settings", l("Ilova istisnolari", "Илова истиснолари", "Исключения приложений", "App exclusions"),
            if (excludedCount > 0) l("$excludedCount ta ilova chiqarib tashlangan",
                "$excludedCount та илова чиқариб ташланган",
                "Исключено приложений: $excludedCount",
                if (excludedCount == 1) "1 app excluded" else "$excludedCount apps excluded")
            else l("Barcha qo‘llab-quvvatlanadigan brauzer va messenjerlar himoyalangan",
                "Барча қўллаб-қувватланадиган браузер ва мессенжерлар ҳимояланган",
                "Все поддерживаемые браузеры и мессенджеры защищены",
                "All supported browsers and messengers protected"),
            onRow = { show("vpn_exclusions") })
        panel.addView(UiKit.divider(this))
        row(panel, "shield", l("Ilovalarni tekshirish", "Иловаларни текшириш", "Проверка приложений", "App scanning"),
            l("Tizim ilovalari va katta fayllar sozlamalari",
                "Тизим иловалари ва катта файллар созламалари",
                "Системные приложения и большие файлы",
                "System apps and large-file options"), onRow = { show("scan_settings") })
    }
    card(c) { panel ->
        add(panel, l("XIZMAT", "ХИЗМАТ", "СЕРВИС", "SERVICE"), 12f, bold = true, muted = true)
        row(panel, "sync", l("Yangilanishlar", "Янгиланишлар", "Обновления", "Updates"),
            l("Xavfsizlik bazalari qachon yangilanishi", "Хавфсизлик базалари қачон янгиланиши",
                "Как обновляются базы безопасности", "How security databases update"), onRow = { show("update_settings") })
        panel.addView(UiKit.divider(this))
        row(panel, "lock", l("Ruxsatlar va maxfiylik", "Рухсатлар ва махфийлик",
            "Разрешения и конфиденциальность", "Permissions and privacy"),
            l("QALQON nima uchun ruxsat so‘rashi", "QALQON нима учун рухсат сўраши",
                "Почему QALQON запрашивает доступ", "Why QALQON requests access"), onRow = { show("privacy") })
        panel.addView(UiKit.divider(this))
        row(panel, "globe", l("Uchinchi tomon xizmatlari", "Учинчи томон хизматлари",
            "Сторонние сервисы", "Third-party services"),
            l("Quad9 va GitHub haqida", "Quad9 ва GitHub ҳақида",
                "О Quad9 и GitHub", "About Quad9 and GitHub"),
            onRow = { show("third_party_services") })
        panel.addView(UiKit.divider(this))
        row(panel, "file", l("Uchinchi tomon eslatmalari", "Учинчи томон эслатмалари",
            "Уведомления о третьих сторонах", "Third-party notices"),
            l("Ma’lumotlar bazalari va litsenziyalar", "Маълумотлар базалари ва лицензиялар",
                "Базы данных, благодарности и лицензии", "Datasets, acknowledgments, and licenses"),
            onRow = { show("third_party_notices") })
    }
}

internal fun MainActivity.privacy(c: LinearLayout) {
    backToMore(c, l("Ruxsatlar va maxfiylik", "Рухсатлар ва махфийлик",
        "Разрешения и конфиденциальность", "Permissions and privacy"),
        l("QALQON qanday ruxsatlardan va nima uchun foydalanishini tushuning.",
            "QALQON қандай рухсатлардан ва нима учун фойдаланишини тушунинг.",
            "Какие разрешения использует QALQON и зачем они нужны.", "Understand what permissions QALQON uses and why."), "advanced_details")
    card(c) { panel ->
        add(panel, l("MUHIM RUXSATLAR", "МУҲИМ РУХСАТЛАР", "ВАЖНЫЕ РАЗРЕШЕНИЯ", "KEY PERMISSIONS"),
            12f, bold = true, muted = true)
        row(panel, "shield", l("O‘rnatish va brauzer himoyasi (Maxsus imkoniyatlar)", "Ўрнатиш ва браузер ҳимояси (Accessibility)",
            "Защита установки и браузера (Спецвозможности)", "Install & browser guard (Accessibility)"),
            l("Ixtiyoriy ruxsat: faqat tanilgan APK o‘rnatish oynalarini yopish hamda qo‘llab-quvvatlanadigan brauzerlarning manzil satridagi asosiy domenni fishingga tekshirish uchun. Sahifa mazmuni, to‘liq havolalar, yozishmalar va parollar o‘qilmaydi hamda qurilmadan tashqariga yuborilmaydi.",
                "Ихтиёрий рухсат: фақат танилган APK ўрнатиш ойналарини ёпиш ва браузер манзил сатридаги асосий доменни фишингга текшириш учун. Саҳифа мазмуни, тўлиқ ҳаволалар, хабарлар ва пароллар ўқилмайди.",
                "Необязательное разрешение: только для закрытия рискованных окон установки APK и проверки основного домена в адресной строке поддерживаемых браузеров. Содержимое страниц, полные URL, переписки и пароли не читаются и не отправляются в сеть.",
                "Optional permission: used only on-device to dismiss risky APK install screens and check the main domain in supported browser address bars for phishing. Never reads webpage content, full URL paths, messages, or passwords."))
        panel.addView(UiKit.divider(this))
        row(panel, "globe", l("VPN ruxsati", "VPN рухсати", "Разрешение VPN", "VPN permission"),
            l("Nima uchun kerak: faqat brauzer va messenjerlardagi zararli sayt manzillarini tekshirish uchun. Boshqa ilovalar va yozishmalar kuzatilmaydi.",
                "Нима учун керак: фақат браузер ва мессенжерлардаги хавфли сайт манзилларини текшириш учун.",
                "Зачем нужно: чтобы проверять адреса сайтов только в браузерах и мессенджерах. Содержимое переписок не читается.",
                "Why it is needed: filters website addresses only for supported browsers and messengers. Other apps keep normal access."))
        panel.addView(UiKit.divider(this))
        row(panel, "download", l("Fayllarga kirish", "Файлларга кириш", "Доступ к файлам", "File access"),
            l("Nima uchun kerak: telefon xotirasiga yuklab olingan APK fayllarni topish va tekshirish uchun. Shaxsiy rasmlar yoki hujjatlar yuborilmaydi.",
                "Нима учун керак: хотирага юклаб олинган APK файлларни топиш ва текшириш учун.",
                "Зачем нужно: для поиска и проверки скачанных APK-файлов в памяти устройства.",
                "Why it is needed: scans APK files saved in device storage. Personal photos or documents are never sent anywhere."))
        panel.addView(UiKit.divider(this))
        row(panel, "bell", l("Bildirishnomalar", "Билдиришномалар", "Уведомления", "Notifications"),
            l("Nima uchun kerak: xavfli ilova aniqlanganda yoki fon tekshiruvi tugaganda sizni ogohlantirish uchun.",
                "Нима учун керак: хавфли илова топилганда сизни огоҳлантириш учун.",
                "Зачем нужно: чтобы предупреждать вас о найденных угрозах и результатах фоновых проверок.",
                "Why it is needed: alerts you immediately when a dangerous app is found or a background scan completes."))
    }
    card(c) { panel ->
        row(panel, "info", l("Maxfiylik haqida", "Махфийлик ҳақида", "О конфиденциальности", "About privacy"),
            l("Qanday ma’lumot ishlatiladi", "Қандай маълумот ишлатилади",
                "Какие данные используются", "What information is used"), onRow = { show("privacy_info") })
        panel.addView(UiKit.divider(this))
        row(panel, "globe", l("Uchinchi tomon xizmatlari", "Учинчи томон хизматлари",
            "Сторонние сервисы", "Third-party services"),
            l("Quad9 va GitHub", "Quad9 ва GitHub",
                "Quad9 и GitHub", "Quad9 and GitHub"),
            onRow = { show("third_party_services") })
        panel.addView(UiKit.divider(this))
        row(panel, "file", l("Uchinchi tomon eslatmalari", "Учинчи томон эслатмалари",
            "Уведомления о третьих сторонах", "Third-party notices"),
            l("Droidware, MalwareBazaar, FUSION-3, GPL-3.0", "Droidware, MalwareBazaar, FUSION-3, GPL-3.0",
                "Droidware, MalwareBazaar, FUSION-3, GPL-3.0", "Droidware, MalwareBazaar, FUSION-3, GPL-3.0"),
            onRow = { show("third_party_notices") })
    }
    button(c, l("Ruxsatlar holatini ko‘rish", "Рухсатлар ҳолатини кўриш",
        "Проверить разрешения", "Review permissions"), primary = false) { show("setup") }
}

internal fun MainActivity.privacyInfo(c: LinearLayout) {
    backToMore(c, l("Maxfiylik haqida", "Махфийлик ҳақида", "О конфиденциальности", "About privacy"),
        l("Ruxsatlar va ma’lumotlar bilan ishlash.", "Рухсатлар ва маълумотлар билан ишлаш.",
            "Разрешения и обработка данных.", "Permissions and data handling."), "privacy")
    legalContent(c, beforeConsent = false)
}

internal fun MainActivity.scanSettings(c: LinearLayout) {
    backToMore(c, l("Ilovalarni tekshirish", "Иловаларни текшириш", "Проверка приложений", "App scanning"),
        l("Oddiy tekshiruv Asosiy bo‘limida", "Оддий текширув Асосий бўлимида",
            "Обычная проверка — на главном экране", "Regular scanning is on the Home screen"), "advanced_details")
    card(c) { block ->
        row(block, "radar", l("Avtomatik tekshirish", "Автоматик текшириш",
            "Автоматическая проверка", "Automatic scanning"),
            { l("QALQON vaqti-vaqti bilan tekshiradi", "QALQON вақти-вақти билан текширади",
                "Периодически проверять приложения", "Check apps periodically") },
            checked = { Prefs.backgroundScan(this) }, onSwitch = {
                Prefs.setBackgroundScan(this, it); BackgroundScanJob.schedule(this)
            })
        block.addView(UiKit.divider(this))
        row(block, "file", l("Katta fayllarni ham tekshirish", "Катта файлларни ҳам текшириш",
            "Проверять большие файлы", "Check large files"),
            { l("150 MB dan katta yuklangan fayllarni ham tekshirish (ko‘proq vaqt olishi mumkin)",
                "150 МБ дан катта юкланган файлларни ҳам текшириш (кўпроқ вақт олиши мумкин)",
                "Также проверять загруженные файлы крупнее 150 МБ (может занять больше времени)",
                "Also check downloaded files over 150 MB (may take longer)") },
            checked = { Prefs.scanLargeFiles(this) }, onSwitch = {
                Prefs.setScanLargeFiles(this, it)
            })
        block.addView(UiKit.divider(this))
        add(block, l("Oddiy tekshiruv avtomatik ishlaydi. Batafsil tekshiruvni Asosiy oynadan boshlashingiz mumkin.",
            "Оддий текширув автоматик ишлайди. Батафсил текширув Асосий ойнада.",
            "Обычная проверка выполняется автоматически. Подробную проверку можно начать на главном экране.",
            "Normal scans run automatically. Start a detailed scan from the main screen."), 13f, muted = true)
        block.addView(UiKit.divider(this))
        add(block, l("Tizim ilovalari faqat so‘rov bo‘yicha tekshiriladi.",
            "Тизим иловалари фақат сўров бўйича текширилади.",
            "Системные приложения проверяются только по запросу.",
            "System apps are checked only when you request it."), 13f, muted = true)
        button(block, l("Tizim ilovalarini tekshirish", "Тизим иловаларини текшириш",
            "Проверить системные приложения", "Check system apps"), primary = false) {
            startDeviceScan(systemOnly = true)
        }
    }
    if (!storageGranted()) card(c) { block ->
        add(block, l("Yuklab olingan fayllarni tekshirish uchun xotiraga ruxsat bering.",
            "Юклаб олинган файлларни текшириш учун хотирага рухсат беринг.",
            "Чтобы проверить загруженные файлы, разрешите доступ к памяти.",
            "Allow storage access to check downloaded app files."), 14f)
        gap(block, 10)
        button(block, l("Ruxsat berish", "Рухсат бериш", "Разрешить доступ", "Allow access"),
            primary = false) { fileAccessSettings() }
    }
    button(c, l("Xotiradagi APK fayllar", "Хотирадаги APK файллар",
        "APK-файлы в памяти", "APK files in storage"), primary = false) { show("stored_apks") }
}

internal fun MainActivity.updateSettings(c: LinearLayout) {
    if (!ThreatStore.isLoaded() && !threatWaiterPending) {
        threatWaiterPending = true
        val actRef = WeakReference(this)
        val mainHandler = handler
        ThreatStore.preloadAsync(applicationContext) {
            mainHandler.post {
                val act = actRef.get() ?: return@post
                act.threatWaiterPending = false
                if (!act.isFinishing && !act.isDestroyed && act.page == "update_settings") act.render()
            }
        }
    }
    backToMore(c, l("Yangilanishlar", "Янгиланишлар", "Обновления", "Updates"),
        l("Zararli ilovalar bazasi ilova ichida oflayn ishlaydi; sayt va ilova ro‘yxatlari avtomatik yangilanadi",
            "Зарарли иловалар базаси илова ичида офлайн ишлайди; сайт ва илова рўйхатлари автоматик янгиланади",
            "База угроз работает офлайн внутри приложения; списки сайтов и приложений обновляются автоматически",
            "Threat databases run offline inside the app; website and app lists update automatically"), "advanced_details")
    card(c) { block ->
        row(block, "check", l("Avtomatik yangilash", "Автоматик янгилаш",
            "Автоматическое обновление", "Automatic updates"),
            { l("Sayt va himoyalangan ilovalar ro‘yxatlari yangilanadi", "Сайт ва ҳимояланган иловалар рўйхатлари янгиланади",
                "Обновляются списки сайтов и защищаемых приложений", "Updates website and protected-app lists") },
            checked = { Prefs.autoUpdates(this) }, onSwitch = {
                Prefs.setAutoUpdates(this, it); ThreatUpdater.schedule(this)
            })
        block.addView(UiKit.divider(this))
        val totalBundled = ThreatStore.totalBundledCount(this)
        val dwCount = ThreatStore.droidwareCount(this)
        val mbCount = ThreatStore.malwareBazaarCount(this)
        info(block, l("Zararli ilovalar bazasi (oflayn)", "Зарарли иловалар базаси (офлайн)",
            "База угроз (офлайн)", "Malware databases (offline)"),
            when {
                totalBundled > 0 && mbCount > 0 -> l("2 ta ichki baza ($totalBundled)",
                    "2 та ички база ($totalBundled)", "2 встроенные базы ($totalBundled)",
                    "2 built-in DBs ($totalBundled)")
                totalBundled > 0 -> l("Ichki baza ($totalBundled)",
                    "Ички база ($totalBundled)", "Встроенная база ($totalBundled)",
                    "Built-in DB ($totalBundled)")
                else -> l("Yuklanmoqda…", "Юкланмоқда…", "Загружается…", "Loading…")
            })
        if (dwCount > 0 || mbCount > 0) {
            info(block, "Droidware", if (dwCount > 0) dwCount.toString() else "—", good = dwCount > 0)
            info(block, "MalwareBazaar",
                if (mbCount > 0) mbCount.toString()
                else l("Kiritilmagan", "Киритилмаган", "Не включена", "Not bundled"),
                good = mbCount > 0)
        }
        val aiVer = AiPhishingStore.bundledVersion(this)
        val aiVerLabel = if (aiVer.isNotBlank()) {
            if (aiVer[0].isDigit()) "v$aiVer" else aiVer
        } else {
            l("Kiritilmagan", "Киритилмаган", "Не включена", "Not bundled")
        }
        info(block, l("Sun’iy intellekt modeli (oflayn)", "Сунъий интеллект модели (офлайн)",
            "ИИ-модель (офлайн)", "AI model (offline)"),
            aiVerLabel,
            good = aiVer.isNotBlank())
        info(block, l("Saytlar ro‘yxati", "Сайтлар рўйхати", "Список сайтов", "Website list"),
            if (AllowlistUpdater.count(this) > 0) l("Yangilangan", "Янгиланган", "Обновлён", "Updated")
            else l("Yuklanmagan", "Юкланмаган", "Не загружен", "Not downloaded"))
        val appAllowlistCount = AppAllowlistUpdater.count(this)
        info(block, l("Himoyalangan ilovalar ro‘yxati", "Ҳимояланган иловалар рўйхати",
            "Список защищённых приложений", "Protected apps list"),
            "${AppAllowlistUpdater.active(this).size} (" +
                (if (appAllowlistCount > 0) l("$appAllowlistCount onlayn",
                    "$appAllowlistCount онлайн", "$appAllowlistCount онлайн",
                    "$appAllowlistCount online")
                else l("ichki ro‘yxat", "ички рўйхат", "встроенный", "built-in")) + ")")
        fun updateDate(time: Long): String = if (time > 0L)
            DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(time))
        else l("Hali yangilanmagan", "Ҳали янгиланмаган", "Ещё не обновлялось", "Not updated yet")
        info(block, l("Saytlar ro‘yxati sanasi", "Сайтлар рўйхати санаси", "Дата списка сайтов", "Website list checked"),
            updateDate(AllowlistUpdater.lastCheck(this)))
        info(block, l("Ilovalar ro‘yxati sanasi", "Иловалар рўйхати санаси",
            "Дата списка приложений", "Protected apps checked"),
            updateDate(AppAllowlistUpdater.lastCheck(this)))
        if (AllowlistUpdater.lastError(this).isNotBlank() ||
            AppAllowlistUpdater.lastError(this).isNotBlank()) {
            gap(block, 10)
            add(block, l("Yangilashning bir qismi amalga oshmadi. Internetni tekshirib, qayta urinib ko‘ring.",
                "Янгилашнинг бир қисми бажарилмади. Интернетни текшириб, қайта уриниб кўринг.",
                "Часть обновления не удалась. Проверьте интернет и попробуйте ещё раз.",
                "Part of the update failed. Check your connection and try again."), 13f, muted = true)
        }
        gap(block, 13)
        button(block, l("Hozir yangilash", "Ҳозир янгилаш", "Обновить сейчас", "Update now")) { updateThreats() }
    }
    card(c) { block ->
        add(block, ThreatUpdater.MALWAREBAZAAR_ATTRIBUTION, 12.5f, muted = true)
        gap(block, 6)
        add(block, l("Ma’lumotlar abuse.ch foydalanish shartlariga bo‘ysunadi.",
            "Маълумотлар abuse.ch фойдаланиш шартларига бўйсунади.",
            "Данные регулируются Условиями использования abuse.ch.",
            "Data remains subject to the abuse.ch Terms of Use."), 12f, muted = true)
    }
}

internal fun MainActivity.showPrivateDnsConflictDialog(host: String) {
    val dialog = AlertDialog.Builder(this)
        .setTitle(l("Private DNS o‘chirilishi kerak", "Private DNS ўчирилиши керак",
            "Отключите Private DNS", "Private DNS conflict"))
        .setMessage(l(
            "Qurilmada Android Private DNS ($host) yoqilgan. Bu rejimda QALQON veb-himoyasi yoqilsa, saytlar ochilmay qoladi. QALQON DNS so‘rovlarini Quad9 orqali o‘zi shifrlaydi.\n\nDavom etish uchun Tarmoq sozlamalarida Private DNS ni O‘chirish yoki Avtomatik holatiga o‘tkazing.",
            "Қурилмада Android Private DNS ($host) ёқилган. Бу режимда QALQON веб-ҳимояси ёқилса, сайтлар очилмай қолади. QALQON DNS сўровларини Quad9 орқали ўзи шифрлайди.\n\nДавом этиш учун Тармоқ созламаларида Private DNS ни Ўчириш ёки Автоматик ҳолатига ўтказинг.",
            "На устройстве включён Android Private DNS ($host). При активной веб-защите QALQON в этом режиме сайты не будут загружаться. QALQON уже шифрует DNS-запросы через Quad9.\n\nЧтобы продолжить, выберите в настройках сети «Отключено» или «Автоматически» для Private DNS.",
            "Android Private DNS ($host) is enabled on this device. While it is active, websites cannot load when QALQON Website Protection is enabled. QALQON already encrypts DNS queries via Quad9.\n\nTo continue, set Private DNS to Off or Automatic in Network settings."))
        .setPositiveButton(l("Tarmoq sozlamalari", "Тармоқ созламалари",
            "Настройки сети", "Network settings")) { _, _ ->
            settings(Settings.ACTION_WIRELESS_SETTINGS)
        }
        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
        .show()
    styleDialog(dialog)
}

internal fun MainActivity.privateDnsWarningCard(c: LinearLayout) {
    val host = PrivateDnsStatus.strictHostname(this) ?: return
    card(c) { block ->
        val top = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        top.addView(UiKit.iconBox(this, "warning", Color.WHITE, p.red, 40))
        val labels = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
        add(labels, l("Private DNS faol", "Private DNS фаол", "Private DNS активен", "Private DNS active"), 16f, bold = true)
        add(labels, host, 12f, muted = true)
        top.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        block.addView(top)
        gap(block, 10)
        add(block, l(
            "Android Private DNS yoqilgan paytda veb-himoya yoqilsa, saytlar ochilmaydi. Uni O‘chirish yoki Avtomatik holatiga o‘tkazing.",
            "Android Private DNS ёқилган пайтда веб-ҳимоя ёқилса, сайтлар очилмайди. Уни Ўчириш ёки Автоматик ҳолатига ўтказинг.",
            "При включённом Private DNS Android сайты не загружаются с веб-защитой QALQON. Переключите Private DNS на «Отключено» или «Автоматически».",
            "Websites cannot load with QALQON Website Protection while Android Private DNS is enabled. Set Private DNS to Off or Automatic."),
            13f, muted = true)
        gap(block, 10)
        button(block, l("Private DNS sozlamalari", "Private DNS созламалари",
            "Настройки Private DNS", "Open Private DNS settings"), primary = false) {
            settings(Settings.ACTION_WIRELESS_SETTINGS)
        }
    }
}

internal fun MainActivity.vpnModeSelector(block: LinearLayout) {
    gap(block, 10)
    add(block, l("VEB-HIMOYA REJIMI", "ВЕБ-ҲИМОЯ РЕЖИМИ", "РЕЖИМ ВЕБ-ЗАЩИТЫ", "WEB PROTECTION MODE"),
        12f, bold = true, muted = true)
    gap(block, 7)
    if (Build.VERSION.SDK_INT < 29) {
        add(block, l(
            "Oddiy rejim. Kengaytirilgan rejim uchun Android 10 yoki yangiroq versiya kerak.",
            "Оддий режим. Кенгайтирилган режим учун Android 10 ёки янгироқ версия керак.",
            "Обычный режим. Для продвинутого режима нужен Android 10 или новее.",
            "Regular mode. Advanced requires Android 10 or later."
        ), 12.5f, muted = true)
        return
    }

    fun modeKey() = if (Prefs.advancedVpn(this)) "advanced" else "regular"
    fun modeCaption(): String {
        val selected = Prefs.advancedVpn(this)
        return when {
            vpnLive() && selected != Quad9VpnService.advancedActive ->
                l("Rejim o‘zgarmoqda…", "Режим ўзгармоқда…", "Смена режима…", "Switching modes…")
            !selected -> l("Oddiy rejim · DNS filtri", "Оддий режим · DNS фильтри",
                "Обычный режим · DNS-фильтр", "Regular mode · DNS filtering")
            vpnLive() -> l("Kengaytirilgan · brauzer ulanishlari tekshirilmoqda",
                "Кенгайтирилган · браузер уланишлари текширилмоқда",
                "Продвинутый · проверяются подключения браузеров",
                "Advanced · checking browser connections")
            else -> l("Kengaytirilgan · veb-himoya yoqilganda ishga tushadi",
                "Кенгайтирилган · веб-ҳимоя ёқилганда ишга тушади",
                "Продвинутый · включится с защитой сайтов",
                "Advanced · starts with website protection")
        }
    }

    fun selectMode(advanced: Boolean) {
        val previous = Prefs.advancedVpn(this)
        Prefs.setAdvancedVpn(this, advanced)
        if (!reconfigureDnsVpn()) {
            Prefs.setAdvancedVpn(this, previous)
            Toast.makeText(this, l("Rejimni o‘zgartirib bo‘lmadi", "Режимни ўзгартириб бўлмади",
                "Не удалось сменить режим", "Could not switch modes"), Toast.LENGTH_LONG).show()
        }
        refreshProtection()
    }

    val applySelection = segmentedChoices(
        block,
        listOf(
            "regular" to l("Oddiy", "Оддий", "Обычный", "Regular"),
            "advanced" to l("Kengaytirilgan", "Кенгайтирилган", "Продвинутый", "Advanced")
        ),
        modeKey(),
        2,
        autoSelect = false
    ) { chosen ->
        if (chosen == "regular") {
            selectMode(false)
        } else {
            AlertDialog.Builder(this)
                .setTitle(l("Kengaytirilgan rejim yoqilsinmi?", "Кенгайтирилган режим ёқилсинми?",
                    "Включить продвинутый режим?", "Enable Advanced mode?"))
                .setMessage(l(
                    "QALQON tanlangan brauzer va messenjerlarning TCP/UDP trafigini telefonda qayta ishlaydi. Brauzerda filtr yaqinda DNS orqali ko‘rmagan ommaviy IP manzillariga yangi ulanishlar to‘siladi.\n\nTelefon va internet sekinlashishi, batareya tezroq tugashi mumkin. Ba’zi saytlar ochilmasa yoki qo‘ng‘iroqlar uzilsa, oddiy rejimga qayting.",
                    "QALQON танланган браузер ва мессенжерларнинг TCP/UDP трафигини телефонда қайта ишлайди. Браузерда фильтр яқинда DNS орқали кўрмаган оммавий IP манзилларига янги уланишлар тўсилади.\n\nТелефон ва интернет секинлашиши, батарея тезроқ тугаши мумкин. Баъзи сайтлар очилмаса ёки қўнғироқлар узилса, оддий режимга қайтинг.",
                    "QALQON обрабатывает трафик TCP/UDP выбранных браузеров и мессенджеров на телефоне. Для браузеров блокируются новые подключения к публичным IP-адресам, которых нет в недавних ответах DNS-фильтра.\n\nТелефон и интернет могут работать медленнее, а батарея — разряжаться быстрее. Если сайты перестанут открываться или звонки начнут прерываться, вернитесь в обычный режим.",
                    "QALQON processes selected browsers’ and messengers’ TCP/UDP traffic on your phone. For recognized browser connections, it blocks public IP addresses missing from recent filtered DNS answers.\n\nYour phone and internet may slow down, and your battery may drain faster. If sites stop loading or calls drop, switch back to Regular mode."))
                .setNegativeButton(l("Oddiy rejimda qolish", "Оддий режимда қолиш",
                    "Оставить обычный", "Keep Regular"), null)
                .setPositiveButton(l("Yoqish", "Ёқиш", "Включить", "Enable")) { _, _ -> selectMode(true) }
                .show().also { styleDialog(it) }
        }
    }
    gap(block, 8)
    val caption = text(modeCaption(), 12.5f, muted = true)
    block.addView(caption)
    refreshProtectionViews.add {
        applySelection(modeKey())
        val updated = modeCaption()
        if (caption.text != updated) caption.text = updated
    }
}

/** Simple Home web-protection screen; detailed controls remain in More. */
internal fun MainActivity.webHome(c: LinearLayout) {
    if (vpnLive() && Prefs.aiPhishingProtection(this) && AiPhishingStore.status() == AiPhishingStore.Status.LOADING) {
        ensureAiPreloadCallback()
    }
    add(c, l("Veb-himoya", "Веб-ҳимоя", "Защита сайтов", "Web protection"), 25f, bold = true)
    gap(c, 8)
    add(c, l("Internetdagi xavfli saytlardan saqlanishga yordam beradi.",
        "Интернетдаги хавфли сайтлардан сақланишга ёрдам беради.",
        "Помогает защититься от опасных сайтов в интернете.",
        "Helps protect you from unsafe websites."), 15f, muted = true)
    gap(c, 15)
    privateDnsWarningCard(c)
    card(c) { block ->
        row(block, "globe", l("Saytlarni himoyalash", "Сайтларни ҳимоялаш", "Защита сайтов", "Protect websites"),
            { if (Prefs.isPaused(this)) l("Vaqtincha to‘xtagan", "Вақтинча тўхтаган", "Приостановлена", "Paused")
            else if (vpnLive()) l("Yoqilgan", "Ёқилган", "Включена", "On")
            else if (vpnWaiting()) l("Internet kutilmoqda", "Интернет кутилмоқда", "Ожидание сети", "Waiting for internet")
            else l("O‘chirilgan", "Ўчирилган", "Выключена", "Off") },
            checked = { vpnLive() || vpnWaiting() }, onSwitch = { if (it) requestVpnConsent() else confirmStopVpn() })
        gap(block, 10)
        add(block, l("QALQON brauzer va messenjerlardagi sayt manzillarini tekshiradi.",
            "QALQON браузер ва мессенжерлардаги сайт манзилларини текширади.",
            "QALQON проверяет адреса сайтов в браузерах и мессенджерах.",
            "QALQON checks website addresses in browsers and messengers."), 14f, muted = true)
    }
    card(c) { block ->
        row(block, "shieldcheck", l("Noma’lum saytlarni cheklash", "Номаълум сайтларни чеклаш",
            "Ограничение неизвестных сайтов", "Restrict unknown websites"),
            { if (Prefs.browserAllowlist(this)) l("Yoqilgan", "Ёқилган", "Включено", "On")
            else l("O‘chirilgan", "Ўчирилган", "Выключено", "Off") },
            checked = { Prefs.browserAllowlist(this) }, onSwitch = { enabled ->
                if (enabled) { Prefs.setBrowserAllowlist(this, true) }
                else AlertDialog.Builder(this)
                    .setTitle(l("Cheklovni o‘chirasizmi?", "Чекловни ўчирасизми?",
                        "Отключить ограничение?", "Turn off website restriction?"))
                    .setMessage(l("Noma’lum saytlar ochilishi mumkin.", "Номаълум сайтлар очилиши мумкин.",
                        "Неизвестные сайты могут открываться.", "Unknown websites may be allowed to open."))
                    .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ ->
                        Prefs.setBrowserAllowlist(this, false); refreshProtection()
                    }.setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
                    .show().also { styleDialog(it) }
            })
        block.addView(UiKit.divider(this))
        row(block, "shield", l("Oflayn AI firibgarlik himoyasi", "Офлайн AI фирибгарлик ҳимояси",
            "Офлайн AI-защита от фишинга", "Offline AI phishing shield"),
            { when {
                !Prefs.aiPhishingProtection(this) -> l("O‘chirilgan", "Ўчирилган", "Выключена", "Off")
                !vpnLive() -> l("O‘chirilgan (veb-himoya o‘chiq)", "Ўчирилган (веб-ҳимоя ўчиқ)",
                    "Выключена (защита сайтов выкл.)", "Off (web protection is off)")
                AiPhishingStore.status() == AiPhishingStore.Status.READY -> l("Tayyor — qurilmada oflayn ishlaydi",
                    "Тайёр — қурилмада офлайн ишлайди",
                    "Готова — работает офлайн на устройстве", "Ready — runs offline on device")
                AiPhishingStore.status() == AiPhishingStore.Status.UNAVAILABLE ->
                    l("AI mavjud emas", "AI мавжуд эмас", "AI недоступен", "AI unavailable")
                else -> l("Model yuklanmoqda…", "Модель юкланмоқда…", "Модель загружается…", "Loading model…")
            } },
            checked = { Prefs.aiPhishingProtection(this) }, onSwitch = { enabled ->
                if (enabled) {
                    Prefs.setAiPhishingProtection(this, true)
                    if (vpnLive()) ensureAiPreloadCallback()
                    refreshProtection()
                } else {
                    AlertDialog.Builder(this)
                        .setTitle(l("Oflayn AI himoyani o‘chirasizmi?", "Офлайн AI ҳимояни ўчирасизми?",
                            "Отключить AI-защиту?", "Turn off offline AI shield?"))
                        .setMessage(l("Cheklov o‘chirilgan bo‘lsa, firibgarlik saytlari mahalliy tekshirilmaydi.",
                            "Чеклов ўчирилган бўлса, фирибгарлик сайтлари маҳаллий текширилмайди.",
                            "Если ограничение сайтов выключено, фишинговые адреса не будут блокироваться локально.",
                            "When unknown-site restriction is off, suspected phishing domains will not be blocked locally."))
                        .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ ->
                            Prefs.setAiPhishingProtection(this, false)
                            AiPhishingStore.offload(this, "user_disabled")
                            refreshProtection()
                        }
                        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
                        .show().also { styleDialog(it) }
                }
            })
        block.addView(UiKit.divider(this))
        row(block, "shieldlock", l("Messenjerlar uchun Quad9", "Мессенжерлар учун Quad9",
            "Quad9 для мессенджеров", "Quad9 for messengers"),
            { messengerQuad9Summary() },
            onRow = { show("messenger_quad9") })
        gap(block, 8)
        add(block, l(
            "Quad9 — ma’lum xavfli saytlarni to‘sadigan qo‘shimcha filtr. Ayrim messenjerlar bilan to‘qnashishi mumkinligi sababli sukut bo‘yicha o‘chirilgan.",
            "Quad9 — маълум хавфли сайтларни тўсадиган қўшимча фильтр. Айрим мессенжерлар билан тўқнашиши мумкинлиги сабабли сукут бўйича ўчирилган.",
            "Quad9 — дополнительный фильтр опасных сайтов. Выключен по умолчанию, так как может мешать работе некоторых мессенджеров.",
            "Quad9 is an extra filter that blocks known dangerous websites. It is off by default because it can conflict with some messengers."
        ), 12.5f, muted = true)
    }
    button(c, l("Batafsil sozlamalar", "Батафсил созламалар", "Дополнительные настройки", "Advanced settings"),
        primary = false) { show("dns") }
}

internal fun MainActivity.dns(c: LinearLayout) {
    // Website protection is a first-class Home feature, not an advanced-setting page.
    val backHome = text(if (dnsOrigin == "web_home") l("‹ Veb-himoya", "‹ Веб-ҳимоя",
        "‹ Защита сайтов", "‹ Web protection") else l("‹ Qo‘shimcha", "‹ Қўшимча",
        "‹ Дополнительно", "‹ More"), 14f, bold = true).apply {
        setTextColor(p.blue); setPadding(0, dp(5), 0, dp(13))
        isClickable = true; isFocusable = true
        setOnClickListener { show(dnsOrigin) }
    }
    c.addView(backHome)
    add(c, l("Saytlar himoyasi", "Сайтлар ҳимояси", "Защита сайтов", "Website protection"), 23f, bold = true)
    gap(c, 6)
    add(c, l("Brauzer va messenjer havolalarini tekshirish", "Браузер ва мессенжер ҳаволаларини текшириш",
        "Проверка ссылок в браузерах и мессенджерах", "Check links in browsers and messengers"), 13f, muted = true)
    gap(c, 15)
    privateDnsWarningCard(c)
    card(c) { block ->
        row(block, "globe", l("Veb-himoya", "Веб-ҳимоя", "Защита сайтов", "Website protection"),
            { if (Prefs.isPaused(this)) l("Vaqtincha to‘xtatilgan", "Вақтинча тўхтатилган",
                "Временно приостановлена", "Temporarily paused")
            else if (vpnLive()) l("Saytlar tekshirilmoqda", "Сайтлар текширилмоқда",
                "Сайты проверяются", "Checking websites")
            else if (vpnWaiting()) l("Internet kutilmoqda — avtomatik ulanadi", "Интернет кутилмоқда — автоматик уланади",
                "Ожидание сети — подключится автоматически", "Waiting for internet — connects automatically")
            else l("O‘chirilgan", "Ўчирилган", "Выключена", "Off") },
            checked = { vpnLive() || vpnWaiting() }, onSwitch = { if (it) requestVpnConsent() else confirmStopVpn() })
        gap(block, 12)
        add(block, l("QALQON brauzerlar va messenjerlarda ochiladigan saytlarni tekshirishga yordam beradi. Boshqa ilovalar odatdagidek ishlaydi.",
            "QALQON браузер ва мессенжерларда очиладиган сайтларни текширишга ёрдам беради. Бошқа иловалар одатдагидек ишлайди.",
            "QALQON помогает проверять сайты в браузерах и мессенджерах. Остальные приложения работают как обычно.",
            "QALQON helps check websites opened in browsers and messengers. Other apps keep working normally."),
            14f, muted = true)
    }
    card(c) { block ->
        val count = AllowlistUpdater.count(this)
        row(block, "check", l("Saytlar ro‘yxati", "Сайтлар рўйхати", "Список сайтов", "Website list"),
            if (count > 0) l("${count} ta sayt manzili saqlangan", "${count} та сайт манзили сақланган",
                "Сохранено доменов: $count", "$count website domains saved")
            else l("Hali yuklanmagan. Yangilanish tekshirilmoqda.",
                "Ҳали юкланмаган. Янгиланиш текширилмоқда.",
                "Ещё не загружен. Проверяем обновления.",
                "Not downloaded yet. Checking for updates."))
        gap(block, 10)
        add(block, if (count == 0) l("Ro‘yxat kelmaguncha QALQON faqat ma’lum zararli saytlarni aniqlashga yordam beradi. Boshqa saytlarni ro‘yxat orqali bloklash hali ishlamaydi.",
            "Рўйхат келмагунча фақат маълум зарарли сайтлар текширилади. Рўйхат билан блоклаш ҳали ишламайди.",
            "Пока список не загружен, работает только проверка известных опасных сайтов. Ограничение по списку ещё не действует.",
            "Until the list downloads, only known malicious domains are checked. Unlisted websites are not blocked by the list.")
        else l("Ruxsat berilgan saytlar ro‘yxati saqlangan. Noma’lum manzillar ochilmasligi mumkin.",
            "Рухсат берилган сайтлар рўйхати сақланган. Номаълум манзиллар очилмаслиги мумкин.",
            "Список разрешённых сайтов сохранён. Другие адреса могут не открываться.",
            "The approved website list is saved. Other addresses may not open."), 13f, muted = true)
        button(block, l("Ro‘yxatni yangilash", "Рўйхатни янгилаш", "Обновить список", "Update website list"),
            primary = false) { updateThreats() }
        block.addView(UiKit.divider(this))
        row(block, "globe", l("Faqat tasdiqlangan saytlar", "Фақат тасдиқланган сайтлар",
            "Только одобренные сайты", "Only approved websites"),
            { l("Noma’lum saytlarni cheklash", "Номаълум сайтларни чеклаш",
                "Ограничивать неизвестные сайты", "Restrict unlisted websites") },
            checked = { Prefs.browserAllowlist(this) }, onSwitch = { enabled ->
                if (enabled) {
                    Prefs.setBrowserAllowlist(this, true)
                } else {
                    AlertDialog.Builder(this)
                        .setTitle(l("Sayt cheklovini o‘chirasizmi?", "Сайт чекловини ўчирасизми?",
                            "Отключить ограничение сайтов?", "Turn off the approved-site restriction?"))
                        .setMessage(l("Noma’lum saytlar ochilishi mumkin.", "Номаълум сайтлар очилиши мумкин.",
                            "Неизвестные сайты смогут открываться.", "Unknown websites may be allowed to open."))
                        .setPositiveButton(l("O‘chirish", "Ўчириш", "Выключить", "Turn off")) { _, _ ->
                            Prefs.setBrowserAllowlist(this, false); refreshProtection()
                        }
                        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
                        .show().also { styleDialog(it) }
                }
            })
    }
    card(c) { block ->
        if (vpnLive() && Prefs.aiPhishingProtection(this) && AiPhishingStore.status() == AiPhishingStore.Status.LOADING) {
            ensureAiPreloadCallback()
        }
        row(block, "shield", l("Oflayn AI firibgarlik himoyasi", "Офлайн AI фирибгарлик ҳимояси",
            "Офлайн AI-защита от фишинга", "Offline AI phishing shield"),
            { when {
                !Prefs.aiPhishingProtection(this) -> l("O‘chirilgan", "Ўчирилган", "Выключена", "Off")
                !vpnLive() -> l("O‘chirilgan (veb-himoya o‘chiq)", "Ўчирилган (веб-ҳимоя ўчиқ)",
                    "Выключена (защита сайтов выкл.)", "Off (web protection is off)")
                AiPhishingStore.status() == AiPhishingStore.Status.READY -> l("Tayyor — qurilmada oflayn ishlaydi",
                    "Тайёр — қурилмада офлайн ишлайди",
                    "Готова — работает офлайн на устройстве", "Ready — runs offline on device")
                AiPhishingStore.status() == AiPhishingStore.Status.UNAVAILABLE ->
                    l("AI mavjud emas", "AI мавжуд эмас", "AI недоступен", "AI unavailable")
                else -> l("Model yuklanmoqda…", "Модель юкланмоқда…", "Модель загружается…", "Loading model…")
            } },
            checked = { Prefs.aiPhishingProtection(this) }, onSwitch = { enabled ->
                if (enabled) {
                    Prefs.setAiPhishingProtection(this, true)
                    if (vpnLive()) AiPhishingStore.preloadAsync(this)
                    refreshProtection()
                } else {
                    AlertDialog.Builder(this)
                        .setTitle(l("Oflayn AI himoyani o‘chirasizmi?", "Офлайн AI ҳимояни ўчирасизми?",
                            "Отключить AI-защиту?", "Turn off offline AI shield?"))
                        .setMessage(l("Cheklov o‘chirilganda noma’lum firibgarlik saytlari mahalliy to‘silmaydi.",
                            "Чеклов ўчирилганда номаълум фирибгарлик сайтлари маҳаллий тўсилмайди.",
                            "Если ограничение выключено, фишинговые сайты не будут блокироваться локально.",
                            "When approved-site restriction is off, suspected phishing websites will not be blocked locally."))
                        .setPositiveButton(l("O‘chirish", "Ўчириш", "Отключить", "Turn off")) { _, _ ->
                            Prefs.setAiPhishingProtection(this, false)
                            AiPhishingStore.offload(this, "user_disabled")
                            refreshProtection()
                        }
                        .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
                        .show().also { styleDialog(it) }
                }
            })
        gap(block, 10)
        add(block, l("SEZGIRLIK DARAJASI", "СЕЗГИРЛИК ДАРАЖАСИ", "ЧУВСТВИТЕЛЬНОСТЬ", "SENSITIVITY"),
            12f, bold = true, muted = true)
        gap(block, 7)
        val selectedProfile = SensitivityProfile.fromKey(Prefs.aiSensitivityProfile(this)).key
        fun description(key: String) = when (key) {
            SensitivityProfile.STRICT.key -> l(
                "Minimal: faqat juda aniq firibgarlik belgilariga ega saytlarni to‘sadi, xato cheklovlar minimal.",
                "Минимал: фақат жуда аниқ фирибгарлик белгиларига эга сайтларни тўсади.",
                "Минимальная: блокирует только адреса с явными признаками фишинга, минимум ложных срабатываний.",
                "Minimal: blocks only high-confidence phishing domains to keep false blocks minimal."
            )
            SensitivityProfile.DEFAULT.key -> l(
                "Qat’iy: ko‘proq shubhali manzillarni ushlaydi, ayrim notanish saytlar ham to‘silishi mumkin.",
                "Қатъий: кўпроқ шубҳали манзилларни ушлайди.",
                "Строгая: выявляет больше подозрительных сайтов, но может чаще блокировать редкие домены.",
                "Strict: catches more suspicious domains, with a slightly higher chance of blocking unfamiliar sites."
            )
            else -> l(
                "Muvozanatli (tavsiya etiladi): oddiy saytlarni bezovta qilmasdan firibgar manzillarni to‘sadi.",
                "Мувозанатли (тавсия этилади): оддий сайтларни безовта қилмасдан фирибгар манзилларни тўсади.",
                "Сбалансированная (рекомендуется): надёжно блокирует фишинг при редких ложных срабатываниях.",
                "Balanced (recommended): blocks phishing domains reliably while avoiding false blocks on normal sites."
            )
        }
        val caption = text(description(selectedProfile), 12.5f, muted = true)
        segmentedChoices(block, SensitivityProfile.entries.map { it.key to it.label(::l) },
            selectedProfile, 3) { chosen ->
            Prefs.setAiSensitivityProfile(this, chosen)
            caption.text = description(chosen)
        }
        gap(block, 9)
        block.addView(caption)
        gap(block, 8)
        add(block, l(
            "Qanday ishlaydi: «Faqat tasdiqlangan saytlar» yoqilganda faqat ro‘yxatdagi saytlar ochiladi. Ro‘yxat o‘chirilgan yoki yuklanmagan paytda esa oflayn AI xavfli manzillarni qurilmada to‘sadi va xavfsiz so‘rovlarni Quad9 ga uzatadi.",
            "Қандай ишлайди: «Фақат тасдиқланган сайтлар» ёқилганда фақат рўйхатдаги сайтлар очилади. Рўйхат ўчирилган ёки юкланмаган пайтда офлайн AI хавфли манзилларни қурилмада тўсади ва хавфсиз сўровларни Quad9 га узатади.",
            "Как это работает: при включённом списке открываются только одобренные сайты. Когда ограничение выключено или список ещё не загружен, офлайн AI блокирует опасные адреса локально до отправки запроса в Quad9.",
            "How it works: when approved-site mode is active with a downloaded list, only approved websites open. When unrestricted or before the list downloads, offline AI blocks suspected phishing domains on-device before forwarding safe queries to Quad9."
        ), 12f, muted = true)
    }
    card(c) { block ->
        row(block, "shieldlock", l("Messenjerlar uchun Quad9", "Мессенжерлар учун Quad9",
            "Quad9 для мессенджеров", "Quad9 for messengers"),
            { messengerQuad9Summary() },
            onRow = { show("messenger_quad9") })
    }
    card(c) { block ->
        expandable(block, l("Cheklovlar haqida", "Чекловлар ҳақида", "Об ограничениях", "Protection limitations"),
            "globe", false, {}) { details ->
            add(details, l(
                "Oddiy rejimda ilovalar shifrlangan DNS yoki IP manzili orqali filtrni chetlab o‘tishi mumkin. Kengaytirilgan rejim aniqlangan brauzer ulanishlarini tekshiradi. Umumiy IP va yashirin DNS sababli ayrim saytlar tekshiruvdan o‘tmay qolishi mumkin.",
                "Оддий режимда иловалар шифрланган DNS ёки IP манзили орқали фильтрни четлаб ўтиши мумкин. Кенгайтирилган режим аниқланган браузер уланишларини текширади. Умумий IP ва яширин DNS сабабли айрим сайтлар текширувдан ўтмай қолиши мумкин.",
                "В обычном режиме приложения могут обойти фильтр через зашифрованный DNS или прямой IP. В продвинутом режиме проверяются подключения, которые Android связывает с браузерами. Общие IP-адреса и зашифрованный DNS могут скрывать отдельные сайты.",
                "In Regular mode, encrypted DNS or direct IP connections can bypass the filter. Advanced checks connections Android identifies as browser traffic. Shared IP addresses and encrypted DNS can still hide individual sites."), 13f, muted = true)
        }
    }
}

internal data class VpnAppRow(val packageName: String, val label: String, val category: AppCategory)

private fun installedVpnRows(context: Context, messengersOnly: Boolean): List<VpnAppRow> {
    val pm = context.packageManager
    @Suppress("DEPRECATION")
    val installed = pm.getInstalledApplications(0).associateBy { it.packageName }
    val catalog = AppAllowlistUpdater.active(context)
    return catalog.installed(installed.keys, context.packageName).mapNotNull { (pkg, category) ->
        if (messengersOnly && category != AppCategory.MESSENGER) return@mapNotNull null
        val label = runCatching { installed.getValue(pkg).loadLabel(pm).toString().trim() }
            .getOrNull()?.takeIf { it.isNotEmpty() } ?: pkg
        VpnAppRow(pkg, label, category)
    }.sortedWith(compareBy({ it.label.lowercase() }, { it.packageName }))
}

internal fun MainActivity.vpnExclusions(c: LinearLayout) {
    backToMore(
        c,
        l("Ilova istisnolari", "Илова истиснолари", "Исключения приложений", "App exclusions"),
        l("Brauzerlar oflayn AI va Quad9 bilan ishlaydi, messenjerlar esa sukut bo‘yicha faqat oflayn AI modeldan foydalanadi. Bu yerda istalgan ilova uchun veb-tekshiruvni o‘chirishingiz mumkin.",
            "Браузерлар офлайн AI ва Quad9 билан ишлайди, мессенжерлар эса сукут бўйича фақат офлайн AI моделдан фойдаланади. Бу ерда исталган илова учун веб-текширувни ўчиришингиз мумкин.",
            "Браузеры используют офлайн AI и Quad9, а мессенджеры по умолчанию работают только с офлайн AI-моделью. Здесь можно отключить веб-проверку для любого приложения.",
            "Browsers use Offline AI and Quad9, while messengers use only the Offline AI model by default. You can exclude any app from website checks here."),
        "advanced_details"
    )
    val content = UiKit.stack(this)
    c.addView(content)
    val cached = exclusionApps
    if (cached != null) showExclusionRows(content, cached)
    else card(content) { block ->
        add(block, l("Ilovalar ro‘yxati tayyorlanmoqda…", "Иловалар рўйхати тайёрланмоқда…",
            "Загружается список приложений…", "Loading apps…"), 14f, muted = true)
    }
    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val scrollChildRef = WeakReference(c)
    val contentRef = WeakReference(content)
    val mainHandler = handler
    val loading = AtomicBoolean(false)
    fun refresh() {
        if (!loading.compareAndSet(false, true)) return
        Thread({
            try {
                val loaded = runCatching {
                    installedVpnRows(appCtx, messengersOnly = false)
                }.getOrDefault(emptyList())
                mainHandler.post {
                    val act = actRef.get() ?: return@post
                    val rootContent = scrollChildRef.get() ?: return@post
                    val target = contentRef.get() ?: return@post
                    if (!act.isDestroyed && !act.isFinishing && act.activeScroll?.getChildAt(0) === rootContent && loaded != act.exclusionApps) {
                        act.exclusionApps = loaded
                        act.refreshProtectionViews.clear()
                        target.removeAllViews()
                        act.showExclusionRows(target, loaded)
                    }
                }
            } finally {
                loading.set(false)
            }
        }, "QALQON-ExclusionsLoad").apply { isDaemon = true }.start()
    }
    refreshExclusions = {
        refreshProtection()
        refresh()
    }
    refresh()
}

private fun MainActivity.showExclusionRows(c: LinearLayout, items: List<VpnAppRow>) {
    if (items.isEmpty()) {
        card(c) { block ->
            add(block, l("Hozircha mos brauzer yoki messenjer topilmadi.",
                "Ҳозирча мос браузер ёки мессенжер топилмади.",
                "Подходящие браузеры или мессенджеры не найдены.",
                "No supported browsers or messengers found on this device."), 14f, muted = true)
        }
        return
    }
    var excluded = Prefs.vpnExcludedApps(this)
    var includedMessengers = Prefs.vpnIncludedMessengers(this)
    var quad9ForAllMessengers = Prefs.quad9ForMessengers(this)
    val canAttributePerUid = Build.VERSION.SDK_INT >= 29
    refreshProtectionViews.add {
        excluded = Prefs.vpnExcludedApps(this)
        includedMessengers = Prefs.vpnIncludedMessengers(this)
        quad9ForAllMessengers = Prefs.quad9ForMessengers(this)
    }
    val isDark = p.bg == 0xFF0A1024.toInt()
    val protectedColor = if (isDark) 0xFFB4FBE1.toInt() else 0xFF087858.toInt()
    val excludedColor = p.muted
    card(c) { block ->
        add(block, l("CHETLAB O‘TILADIGAN ILOVALAR", "ЧЕТЛАБ ЎТИЛАДИГАН ИЛОВАЛАР",
            "ИСКЛЮЧЁННЫЕ ПРИЛОЖЕНИЯ", "SKIP WEBSITE CHECKS FOR"), 12f, bold = true, muted = true)
        gap(block, 6)
        items.forEachIndexed { index, (pkg, label, category) ->
            fun isExcluded() = category.isExcludedByPolicy(
                pkg, excluded, includedMessengers, quad9ForAllMessengers, canAttributePerUid
            )
            if (index > 0) block.addView(UiKit.divider(this))
            row(
                block,
                "globe",
                label,
                {
                    if (isExcluded()) {
                        l("Tekshiruvdan chiqarilgan", "Текширувдан чиқарилган",
                            "Проверка отключена", "Excluded from website checks")
                    } else if (category == AppCategory.MESSENGER) {
                        if (category.isQuad9EnabledForMessenger(pkg, quad9ForAllMessengers, includedMessengers)) {
                            l("Himoyalangan (Oflayn AI + Quad9)", "Ҳимояланган (Офлайн AI + Quad9)",
                                "Под защитой (Офлайн AI + Quad9)", "Protected (Offline AI + Quad9)")
                        } else {
                            l("Himoyalangan (Faqat oflayn AI)", "Ҳимояланган (Фақат офлайн AI)",
                                "Под защитой (Только офлайн AI)", "Protected (Offline AI only)")
                        }
                    } else {
                        l("Himoyalangan", "Ҳимояланган", "Под защитой", "Protected")
                    }
                },
                checked = { isExcluded() },
                packageName = pkg,
                onSwitch = { exclude ->
                    Prefs.setVpnAppExcluded(this, pkg, exclude)
                    if (!exclude && !canAttributePerUid && category == AppCategory.MESSENGER && !Prefs.quad9ForMessengers(this)) {
                        Prefs.addVpnIncludedMessenger(this, pkg)
                    }
                    excluded = Prefs.vpnExcludedApps(this)
                    includedMessengers = Prefs.vpnIncludedMessengers(this)
                    quad9ForAllMessengers = Prefs.quad9ForMessengers(this)
                    reconfigureDnsVpn()
                },
                subColor = { if (isExcluded()) excludedColor else protectedColor }
            )
        }
    }
}

private fun MainActivity.messengerQuad9Summary(): String {
    if (Prefs.quad9ForMessengers(this)) {
        return l("Barcha messenjerlar uchun yoqilgan", "Барча мессенжерлар учун ёқилган",
            "Включено для всех мессенджеров", "Enabled for all messengers")
    }
    val count = Prefs.vpnIncludedMessengers(this).size
    return if (count > 0) {
        l("$count ta messenjer uchun yoqilgan · qolganlari faqat oflayn AI",
            "$count та мессенжер учун ёқилган · қолганлари фақат офлайн AI",
            "Включено для $count · остальные используют только офлайн AI",
            if (count == 1) "Enabled for 1 messenger · others Offline AI only"
            else "Enabled for $count messengers · others Offline AI only")
    } else {
        l("O‘chirilgan — messenjerlarda faqat oflayn AI ishlaydi",
            "Ўчирилган — мессенжерларда фақат офлайн AI ишлайди",
            "Выключено — мессенджеры используют только офлайн AI",
            "Off — messengers use Offline AI only")
    }
}

internal fun MainActivity.messengerQuad9(c: LinearLayout) {
    val backLabel = when (messengerQuad9Origin) {
        "web_home" -> l("‹ Veb-himoya", "‹ Веб-ҳимоя", "‹ Защита сайтов", "‹ Web protection")
        "advanced_details" -> l("‹ Batafsil sozlamalar", "‹ Батафсил созламалар", "‹ Подробные настройки", "‹ Detailed settings")
        else -> l("‹ Saytlar himoyasi", "‹ Сайтлар ҳимояси", "‹ Защита сайтов", "‹ Website protection")
    }
    val back = text(backLabel, 14f, bold = true).apply {
        setTextColor(p.blue); setPadding(0, dp(5), 0, dp(13))
        isClickable = true; isFocusable = true
        setOnClickListener { show(messengerQuad9Origin) }
    }
    c.addView(back)
    add(c, l("Messenjerlar uchun Quad9", "Мессенжерлар учун Quad9",
        "Quad9 для мессенджеров", "Quad9 for messengers"), 23f, bold = true)
    gap(c, 5)
    add(c, l(
        "Quad9 — ma’lum xavfli va firibgar saytlarni ochilishidan oldin to‘sadigan qo‘shimcha xavfsizlik filtri. Ammo u ayrim messenjerlar (masalan, xabarlar, qo‘ng‘iroqlar yoki media yuklanishi) bilan to‘qnashishi mumkin — shu sababli sukut bo‘yicha o‘chirilgan. Oflayn AI himoyasi esa messenjerlarda ishlashda davom etadi.",
        "Quad9 — маълум хавфли ва фирибгар сайтларни очилишидан олдин тўсадиган қўшимча хавфсизлик фильтри. Аммо у айрим мессенжерлар (масалан, хабарлар, қўнғироқлар ёки медиа юкланиши) билан тўқнашиши мумкин — шу сабабли сукут бўйича ўчирилган. Офлайн AI ҳимояси эса мессенжерларда ишлашда давом этади.",
        "Quad9 — дополнительный защитный фильтр, который заранее блокирует известные опасные и мошеннические сайты. Однако он может мешать работе некоторых мессенджеров (сообщения, звонки или загрузка медиа), поэтому выключен по умолчанию. Офлайн AI-защита при этом продолжает работать.",
        "Quad9 is an extra safety filter that blocks known dangerous and scam websites before they open. However, it can conflict with some messengers (such as messages, calls, or media loading), which is why it is disabled by default. Offline AI protection continues working in messengers."
    ), 13.5f, muted = true)
    gap(c, 15)

    val canAttributePerUid = Build.VERSION.SDK_INT >= 29
    card(c) { block ->
        row(
            block,
            "shieldlock",
            l("Barcha messenjerlar uchun Quad9", "Барча мессенжерлар учун Quad9",
                "Quad9 для всех мессенджеров", "Quad9 for all messengers"),
            {
                if (Prefs.quad9ForMessengers(this)) {
                    l("Yoqilgan — barcha messenjerlar Quad9 orqali tekshiriladi",
                        "Ёқилган — барча мессенжерлар Quad9 орқали текширилади",
                        "Включено — все мессенджеры проверяются через Quad9",
                        "On — all messengers route DNS through Quad9")
                } else {
                    l("O‘chirilgan — messenjerlarda faqat oflayn AI ishlaydi",
                        "Ўчирилган — мессенжерларда фақат офлайн AI ишлайди",
                        "Выключено — в мессенджерах работает только офлайн AI",
                        "Off — messengers use Offline AI only")
                }
            },
            checked = { Prefs.quad9ForMessengers(this) },
            onSwitch = { enabled ->
                Prefs.setQuad9ForMessengers(this, enabled)
                refreshProtection()
                if (!canAttributePerUid) reconfigureDnsVpn()
            }
        )
        if (!canAttributePerUid) {
            gap(block, 8)
            add(block, l(
                "Android 8–9 qurilmalarida messenjerlar faqat Quad9 yoqilganda veb-himoyaga ulanadi.",
                "Android 8–9 қурилмаларида мессенжерлар фақат Quad9 ёқилганда веб-ҳимояга уланади.",
                "На Android 8–9 мессенджеры подключаются к веб-фильтру только при включённом Quad9.",
                "On Android 8–9, messengers join DNS protection only when Quad9 is enabled."
            ), 12f, muted = true)
        }
    }

    val content = UiKit.stack(this)
    c.addView(content)
    val cached = messengerQuad9Apps
    if (cached != null) showMessengerQuad9Rows(content, cached)
    else card(content) { block ->
        add(block, l("Messenjerlar ro‘yxati tayyorlanmoqda…", "Мессенжерлар рўйхати тайёрланмоқда…",
            "Загружается список мессенджеров…", "Loading messengers…"), 14f, muted = true)
    }

    val appCtx = applicationContext
    val actRef = WeakReference(this)
    val scrollChildRef = WeakReference(c)
    val contentRef = WeakReference(content)
    val mainHandler = handler
    val loading = AtomicBoolean(false)
    fun refresh() {
        if (!loading.compareAndSet(false, true)) return
        Thread({
            try {
                val loaded = runCatching {
                    installedVpnRows(appCtx, messengersOnly = true)
                }.getOrDefault(emptyList())
                mainHandler.post {
                    val act = actRef.get() ?: return@post
                    val rootContent = scrollChildRef.get() ?: return@post
                    val target = contentRef.get() ?: return@post
                    if (!act.isDestroyed && !act.isFinishing && act.activeScroll?.getChildAt(0) === rootContent && loaded != act.messengerQuad9Apps) {
                        val hadCache = act.messengerQuad9Apps != null
                        act.messengerQuad9Apps = loaded
                        if (hadCache) {
                            act.render()
                        } else {
                            target.removeAllViews()
                            act.showMessengerQuad9Rows(target, loaded)
                        }
                    }
                }
            } finally {
                loading.set(false)
            }
        }, "QALQON-MessengerQuad9Load").apply { isDaemon = true }.start()
    }
    refreshMessengerQuad9 = {
        refreshProtection()
        refresh()
    }
    refresh()
}

private fun MainActivity.showMessengerQuad9Rows(c: LinearLayout, items: List<VpnAppRow>) {
    if (items.isEmpty()) {
        card(c) { block ->
            add(block, l("Qurilmada qo‘llab-quvvatlanadigan messenjerlar topilmadi.",
                "Қурилмада қўллаб-қувватланадиган мессенжерлар топилмади.",
                "Поддерживаемые мессенджеры на устройстве не найдены.",
                "No supported messengers found on this device."), 14f, muted = true)
        }
        return
    }
    var excluded = Prefs.vpnExcludedApps(this)
    var includedMessengers = Prefs.vpnIncludedMessengers(this)
    var quad9ForAll = Prefs.quad9ForMessengers(this)
    val canAttributePerUid = Build.VERSION.SDK_INT >= 29
    refreshProtectionViews.add {
        excluded = Prefs.vpnExcludedApps(this)
        includedMessengers = Prefs.vpnIncludedMessengers(this)
        quad9ForAll = Prefs.quad9ForMessengers(this)
    }
    val isDark = p.bg == 0xFF0A1024.toInt()
    val activeColor = if (isDark) 0xFFB4FBE1.toInt() else 0xFF087858.toInt()
    val aiOnlyColor = p.muted
    card(c) { block ->
        add(block, l("ALOHIDA MESSENJERLAR", "АЛОҲИДА МЕССЕНЖЕРЛАР",
            "ОТДЕЛЬНЫЕ МЕССЕНДЖЕРЫ", "INDIVIDUAL MESSENGERS"), 12f, bold = true, muted = true)
        gap(block, 6)
        items.forEachIndexed { index, (pkg, label) ->
            if (index > 0) block.addView(UiKit.divider(this))
            if (packageKey(pkg) in excluded) {
                row(
                    block,
                    "globe",
                    label,
                    {
                        l("Ilova istisnolarida o‘chirilgan", "Илова истисноларида ўчирилган",
                            "Отключено в исключениях приложений", "Excluded in App exclusions")
                    },
                    packageName = pkg,
                    onRow = { show("vpn_exclusions") }
                )
            } else {
                val quad9On: () -> Boolean = {
                    quad9ForAll || packageKey(pkg) in includedMessengers
                }
                row(
                    block,
                    "globe",
                    label,
                    {
                        if (quad9On()) {
                            l("Oflayn AI + Quad9 DNS", "Офлайн AI + Quad9 DNS",
                                "Офлайн AI + Quad9 DNS", "Offline AI + Quad9 DNS")
                        } else {
                            l("Faqat oflayn AI (Quad9 o‘chiq)", "Фақат офлайн AI (Quad9 ўчиқ)",
                                "Только офлайн AI (Quad9 выкл.)", "Offline AI only (Quad9 off)")
                        }
                    },
                    checked = quad9On,
                    packageName = pkg,
                    onSwitch = { enabled ->
                        if (enabled) {
                            Prefs.addVpnIncludedMessenger(this, pkg)
                        } else if (Prefs.quad9ForMessengers(this)) {
                            // Keep saved choices for temporarily uninstalled or excluded apps.
                            val remaining = items.map { packageKey(it.packageName) } - excluded
                            Prefs.setIndividualQuad9Choices(this, (includedMessengers + remaining) - packageKey(pkg))
                        } else {
                            Prefs.removeVpnIncludedMessenger(this, pkg)
                        }
                        excluded = Prefs.vpnExcludedApps(this)
                        includedMessengers = Prefs.vpnIncludedMessengers(this)
                        quad9ForAll = Prefs.quad9ForMessengers(this)
                        refreshProtection()
                        if (!canAttributePerUid) reconfigureDnsVpn()
                    },
                    subColor = { if (quad9On()) activeColor else aiOnlyColor }
                )
            }
        }
    }
}
