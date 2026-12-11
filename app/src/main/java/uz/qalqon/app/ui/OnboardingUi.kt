package uz.qalqon.app.ui

import android.Manifest
import android.content.Intent
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.view.Gravity
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.Toast
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.LegalContent
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatUpdater

/** Welcome consent, legal notices, and initial 4-step permissions setup screens. */
internal fun MainActivity.consent() {
    refreshUiCache()
    preConsentSubpage = null
    val (_, c) = UiKit.page(this)
    gap(c, 18)
    val brand = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    brand.addView(UiKit.iconBox(this, "shield", p.blue, p.tint, 50))
    val name = UiKit.stack(this).apply { setPadding(dp(12), 0, 0, 0) }
    add(name, "QALQON", 19f, bold = true)
    add(name, "v${BuildConfig.VERSION_NAME}", 13f, muted = true)
    brand.addView(name)
    c.addView(brand)
    gap(c, 22)
    add(c, l("Xush kelibsiz", "Хуш келибсиз", "Добро пожаловать", "Welcome"), 30f, bold = true)
    gap(c, 5)
    add(c, l("QALQON telefoningizni shubhali ilovalar va zararli havolalardan himoyalashga yordam beradi.",
        "QALQON телефонингизни шубҳали иловалар ва зарарли ҳаволалардан ҳимоялашга ёрдам беради.",
        "QALQON помогает защитить телефон от подозрительных приложений и вредоносных ссылок.",
        "QALQON helps protect your phone from suspicious apps and harmful links."), 16f, muted = true)
    gap(c, 17)
    card(c) { block ->
        add(block, l("Nimalarni bilish kerak", "Нималарни билиш керак", "Что важно знать", "Good to know"), 19f, bold = true)
        gap(block, 12)
        val facts = listOf(
            l("O‘rnatish oynalari va brauzer manzil satri domenini faqat ixtiyoriy Accessibility ruxsatini berganingizdan keyin tekshiradi.",
                "Ўрнатиш ойналари ва браузер манзил сатри доменини фақат ихтиёрий Accessibility рухсатини берганингиздан сўнг текширади.",
                "Проверяет окна установки и домен в адресной строке браузера только после вашего согласия на разрешение Accessibility.",
                "Checks installation screens and browser address-bar domains only after you optionally grant Accessibility permission."),
            l("Xabarlaringizni o‘qimaydi.", "Хабарларингизни ўқимайди.",
                "Не читает ваши сообщения.", "Does not read your messages."),
            l("Ixtiyoriy veb-himoya sayt manzillarini Quad9 orqali tekshiradi.",
                "Ихтиёрий веб-ҳимоя сайт манзилларини Quad9 орқали текширади.",
                "Дополнительная веб-защита проверяет адреса сайтов через Quad9.",
                "Optional web protection checks website addresses through Quad9."),
            l("Ilovalar va yuklangan APK fayllar telefoningizning o‘zida tekshiriladi.",
                "Иловалар ва юкланган APK файллар телефоннинг ўзида текширилади.",
                "Проверка приложений и загруженных APK-файлов выполняется на телефоне.",
                "Apps and downloaded APK files are checked on your phone.")
        )
        facts.forEach { fact ->
            val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.TOP }
            line.addView(UiKit.iconBox(this, "check", p.blue, p.tint, 30))
            line.addView(text(fact, 15f), LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(10) })
            block.addView(line)
            gap(block, 11)
        }
        block.addView(UiKit.divider(this))
        add(block, l("Hech bir dastur 100% himoya bermaydi.", "Ҳеч бир дастур 100% ҳимоя бермайди.",
            "Ни одно приложение не гарантирует полную защиту.",
            "No app can guarantee complete protection."), 13f, muted = true)
    }
    gap(c, 6)
    add(c, l("Til / Язык", "Тил / Язык", "Язык / Language", "Language / Til"), 14f, muted = true)
    segmentedChoices(c, listOf("uz" to "\uD83C\uDDFA\uD83C\uDDFF O‘zbekcha (lotin)",
        "uzc" to "\uD83C\uDDFA\uD83C\uDDFF Ўзбекча (кирилл)",
        "ru" to "\uD83C\uDDF7\uD83C\uDDFA Русский",
        "en" to "\uD83C\uDDEC\uD83C\uDDE7 English"), Prefs.language(this), 2) { selected ->
        Prefs.setLanguage(this, selected); consent()
    }
    gap(c, 10)
    card(c) { block ->
        row(block, "file", l("Shartlar va maxfiylik", "Шартлар ва махфийлик",
            "Соглашение и конфиденциальность", "Agreement and privacy"),
            l("O‘qish uchun bosing", "Ўқиш учун босинг", "Нажмите, чтобы прочитать", "Tap to read"),
            onRow = { showLegalBeforeConsent() })
    }
    val legalConsent = CheckBox(this).apply {
        text = l("Shartlar va maxfiylik siyosatini o‘qidim va roziman",
            "Шартлар ва махфийлик сиёсатини ўқидим ва розиман",
            "Я прочитал(а) соглашение и политику и согласен(-на)",
            "I have read and agree to the terms and privacy policy")
        setTextColor(p.text)
        textSize = 15f
        isChecked = consentChecked
        setOnCheckedChangeListener { _, checked -> consentChecked = checked }
        buttonTintList = ColorStateList.valueOf(p.blue)
        minHeight = dp(64)
    }
    c.addView(legalConsent)
    gap(c, 8)
    button(c, l("Roziman, davom etish", "Розиман, давом этиш", "Согласен, продолжить", "Agree and continue")) {
        if (!legalConsent.isChecked) {
            Toast.makeText(this, l("Avval rozilik bering", "Аввал розилик беринг", "Сначала подтвердите согласие",
                "Please agree to continue"), Toast.LENGTH_LONG).show()
            return@button
        }
        Prefs.accept(this)
        // Download allowlists in the background, but do NOT scan until setup exits.
        ThreatUpdater.schedule(this)
        page = "setup"
        render()
    }
    button(c, l("Chiqish", "Чиқиш", "Выход", "Exit"), primary = false) { finish() }
}

internal fun MainActivity.showLegalBeforeConsent() {
    refreshUiCache()
    preConsentSubpage = "legal"
    val (_, content) = UiKit.page(this)
    legalContent(content, beforeConsent = true)
}

internal fun MainActivity.legalPage(c: LinearLayout) = legalContent(c, beforeConsent = false)

internal fun MainActivity.legalContent(c: LinearLayout, beforeConsent: Boolean) {
    add(c, l("Kelishuv va maxfiylik", "Келишув ва махфийлик", "Соглашение и конфиденциальность", "Agreement & privacy"), 25f, bold = true)
    gap(c, 10)
    card(c) { block ->
        add(block, l("Maxfiylik siyosati", "Махфийлик сиёсати", "Политика конфиденциальности", "Privacy Policy"), 20f, bold = true)
        gap(block, 9)
        add(block, LegalContent.privacy(Prefs.language(this)), 14f)
    }
    card(c) { block ->
        add(block, l("Foydalanuvchi kelishuvi", "Фойдаланувчи келишуви", "Пользовательское соглашение", "User Agreement"), 20f, bold = true)
        gap(block, 9)
        add(block, LegalContent.terms(Prefs.language(this)), 14f)
    }
    card(c) { block ->
        add(block, l("Litsenziya (GNU GPL-3.0)", "Лицензия (GNU GPL-3.0)",
            "Лицензия (GNU GPL-3.0)", "License (GNU GPL-3.0)"), 20f, bold = true)
        gap(block, 9)
        add(block, LegalContent.license(Prefs.language(this)), 14f)
    }
    if (beforeConsent) {
        button(c, l("Uchinchi tomon xizmatlari", "Учинчи томон хизматлари",
            "Сторонние сервисы", "Third-party services"), primary = false) {
            preConsentSubpage = "third_party_services"
            val (_, content) = UiKit.page(this)
            thirdPartyServicesPage(content, beforeConsent = true)
        }
        button(c, l("Uchinchi tomon eslatmalari", "Учинчи томон эслатмалари",
            "Уведомления о третьих сторонах", "Third-party notices"), primary = false) {
            preConsentSubpage = "third_party_notices"
            val (_, content) = UiKit.page(this)
            thirdPartyNoticesPage(content, beforeConsent = true)
        }
        button(c, l("Ortga", "Ортга", "Назад", "Back"), primary = false) { consent() }
    }
}

internal fun MainActivity.thirdPartyServicesPage(c: LinearLayout, beforeConsent: Boolean) {
    if (!beforeConsent) {
        backToMore(c, l("Uchinchi tomon xizmatlari", "Учинчи томон хизматлари",
            "Сторонние сервисы", "Third-party services"),
            l("QALQON bilan bog‘liq tashqi xizmatlar haqida ma’lumot.",
                "QALQON билан боғлиқ ташқи хизматлар ҳақида маълумот.",
                "Сведения о сторонних сервисах, с которыми работает QALQON.",
                "Information about external services used with QALQON."), "advanced_details")
    } else {
        add(c, l("Uchinchi tomon xizmatlari", "Учинчи томон хизматлари",
            "Сторонние сервисы", "Third-party services"), 24f, bold = true)
        gap(c, 10)
    }
    card(c) { block ->
        add(block, LegalContent.thirdPartyServices(Prefs.language(this)), 14f)
    }
    if (beforeConsent) {
        button(c, l("Ortga", "Ортга", "Назад", "Back"), primary = false) { showLegalBeforeConsent() }
    }
}

internal fun MainActivity.thirdPartyNoticesPage(c: LinearLayout, beforeConsent: Boolean) {
    if (!beforeConsent) {
        backToMore(c, l("Uchinchi tomon eslatmalari", "Учинчи томон эслатмалари",
            "Уведомления о третьих сторонах", "Third-party notices"),
            l("Foydalanilgan ma’lumotlar bazalari, minnatdorchilik va litsenziyalar.",
                "Фойдаланилган маълумотлар базалари, миннатдорчилик ва лицензиялар.",
                "Используемые базы данных, благодарности и лицензии.",
                "Datasets, acknowledgments, and open-source licenses."), "advanced_details")
    } else {
        add(c, l("Uchinchi tomon eslatmalari", "Учинчи томон эслатмалари",
            "Уведомления о третьих сторонах", "Third-party notices"), 24f, bold = true)
        gap(c, 10)
    }
    card(c) { block ->
        add(block, LegalContent.thirdPartyNotices(Prefs.language(this)), 14f)
    }
    if (beforeConsent) {
        button(c, l("Ortga", "Ортга", "Назад", "Back"), primary = false) { showLegalBeforeConsent() }
    }
}

internal fun MainActivity.setup(c: LinearLayout) {
    // 0.8.1: all four permission cards count toward progress.
    val batteryExempt = runCatching {
        getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName) == true
    }.getOrDefault(false)
    val permissionTotal = 4
    val granted = listOf(grantAccess(), notificationsGranted(), storageGranted(), batteryExempt).count { it }
    gap(c, 10)
    val logo = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    logo.addView(UiKit.iconBox(this, "shield", p.blue, p.tint, 42))
    val brand = UiKit.stack(this).apply { setPadding(dp(9), 0, 0, 0) }
    add(brand, "QALQON", 17f, bold = true)
    add(brand, "v${BuildConfig.VERSION_NAME}", 12f, muted = true)
    logo.addView(brand); c.addView(logo)
    gap(c, 19)
    add(c, l("Himoyani sozlash", "Ҳимояни созлаш", "Настроить защиту", "Set up protection"), 28f, bold = true)
    gap(c, 10)
    val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
        max = permissionTotal; this.progress = granted
        progressTintList = ColorStateList.valueOf(p.blue)
        progressBackgroundTintList = ColorStateList.valueOf(p.border)
    }
    c.addView(progress, LinearLayout.LayoutParams(-1, dp(6)))
    gap(c, 7)
    add(c, l("$granted / $permissionTotal ta ruxsat berildi", "$granted / $permissionTotal та рухсат берилди",
        "$granted из $permissionTotal разрешений предоставлено", "$granted of $permissionTotal permissions granted"), 13f, muted = true)
    gap(c, 17)
    fun permissionCard(number: Int, title: String, description: String,
                       allowed: Boolean, optional: Boolean = false, label: String, action: () -> Unit) {
        card(c) { block ->
            val heading = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val num = text("$number", 16f, bold = true).apply {
                gravity = Gravity.CENTER; setTextColor(p.blue)
                background = UiKit.shape(p.tint, dp(14).toFloat())
            }
            heading.addView(num, LinearLayout.LayoutParams(dp(37), dp(37)))
            val info = UiKit.stack(this).apply { setPadding(dp(10), 0, 0, 0) }
            add(info, title, 17f, bold = true)
            heading.addView(info, LinearLayout.LayoutParams(0, -2, 1f))
            val state = text(if (allowed) l("Tayyor", "Тайёр", "Готово", "Done")
                else if (optional) l("Ruxsat berilmagan", "Рухсат берилмаган", "Не разрешено", "Not allowed")
                else l("Ruxsat kerak", "Рухсат керак", "Нужен доступ", "Required"), 12f, bold = true).apply {
                setTextColor(if (allowed) p.green else p.blue)
                setPadding(dp(5), dp(5), dp(5), dp(5))
            }
            heading.addView(state)
            block.addView(heading)
            gap(block, 9)
            add(block, description, 14f, muted = true)
            gap(block, 8)
            button(block, label, primary = !allowed, action = action)
        }
    }
    permissionCard(1, l("O‘rnatish va brauzer himoyasi", "Ўрнатиш ва браузер ҳимояси", "Защита установки и браузера", "Install & browser guard"),
        l("Ixtiyoriy (sezgir Accessibility ruxsati): xavfli APK o‘rnatish oynalarini yopadi va brauzer manzil satridagi asosiy domenni fishingga tekshiradi. Android bu ruxsat haqida tizim ogohlantirishini ko‘rsatadi; xabarlar, parollar va sahifa mazmuni o‘qilmaydi.",
            "Ихтиёрий (сезгир Accessibility рухсати): хавфли APK ўрнатиш ойналарини ёпади ва браузер манзил сатридаги асосий доменни фишингга текширади. Android тизим огоҳлантиришини кўрсатади; хабарлар, пароллар ва саҳифа мазмуни ўқилмайди.",
            "Необязательно (чувствительное разрешение Accessibility): закрывает рискованные окна установки APK и проверяет основной домен в адресной строке браузера на фишинг. Android покажет системное предупреждение; переписки, пароли и содержимое страниц не читаются.",
            "Optional (sensitive Accessibility permission): dismisses risky APK install screens and checks main domains in supported browser address bars for phishing. Android will show a system warning; messages, passwords, and webpage content are never read."),
        grantAccess(), optional = true, label = if (grantAccess()) l("Sozlamalarni ochish", "Созламалар", "Открыть настройки", "Open settings")
            else l("Maxsus imkoniyatlarni yoqish", "Махсус имкониятларни ёқиш", "Включить спец. возможности", "Enable accessibility")) {
        if (grantAccess()) settings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        else confirmAccessibilityDisclosure()
    }
    permissionCard(2, l("Bildirishnomalar", "Билдиришномалар", "Уведомления", "Notifications"),
        l("Nima uchun kerak: xavfli ilova topilganda yoki tekshiruv tugaganda darhol xabar beradi.",
            "Нима учун керак: хавфли илова топилганда дарҳол хабар беради.",
            "Зачем нужно: чтобы сразу сообщать о найденных угрозах и завершённых проверках.",
            "Why it is needed: alerts you immediately when a threat is detected or a scan finishes."),
        notificationsGranted(), label = if (notificationsGranted()) l("Ruxsat berilgan", "Рухсат берилган", "Разрешено", "Allowed")
            else l("Ruxsat berish", "Рухсат бериш", "Разрешить", "Grant permission")) {
        if (notificationsGranted()) runCatching {
            startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        }
        else requestNotifications()
    }
    permissionCard(3, l("Fayllar", "Файллар", "Файлы", "Files"),
        l("Nima uchun kerak: o‘rnatilgan ilovalar bu ruxsatsiz tekshiriladi; yuklab olingan APK fayllarni tekshirish uchun esa xotiraga kirish kerak.",
            "Нима учун керак: ўрнатилган иловалар бу рухсатсиз текширилади; сақланган APK файллар учун хотира рухсати керак.",
            "Зачем нужно: установленные приложения проверяются без этого доступа; разрешение нужно только для проверки скачанных APK-файлов.",
            "Why it is needed: installed apps need no file permission; file access is only needed to scan downloaded APK files in storage."),
        storageGranted(), optional = true, label = if (storageGranted())
            l("Fayllarga kirish berilgan", "Файлларга рухсат берилган", "Доступ разрешён", "File access granted")
            else l("Fayllarga ruxsat berish", "Файлларга рухсат бериш", "Разрешить доступ к файлам", "Allow file access")) {
        if (Build.VERSION.SDK_INT >= 30) fileAccessSettings()
        else if (!storageGranted()) requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 711)
    }
    permissionCard(4, l("Batareya cheklovlari", "Батарея чекловлари", "Ограничения батареи", "Battery restrictions"),
        l("Nima uchun kerak: Android QALQON’ning avtomatik tekshiruvlari va veb-himoyasini fonda to‘xtatib qo‘ymasligi uchun.",
            "Нима учун керак: Android QALQON’нинг фон текширувлари ва веб-ҳимоясини тўхтатиб қўймаслиги учун.",
            "Зачем нужно: чтобы система не останавливала фоновые проверки и веб-защиту.",
            "Why it is needed: prevents Android from pausing scheduled background scans and website protection."),
        batteryExempt,
        optional = true, label = l("Batareya sozlamalari", "Батарея созламалари", "Настройки батареи", "Battery settings")) {
        val settingsIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        val appDetails = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
        runCatching { startActivity(settingsIntent) }
            .onFailure {
                DebugLog.error(this, "Permissions", "Battery optimization settings unavailable", it)
                runCatching { startActivity(appDetails) }
                    .onFailure { error -> DebugLog.error(this, "Permissions", "App details unavailable", error) }
            }
    }
    gap(c, 11)
    button(c, l("Asosiy sahifaga", "Асосий саҳифага", "На главную", "Go to home")) { show("home") }
}
