package uz.qalqon.app.core

/** Reader-facing release legal notices, third-party services, third-party notices, and GNU GPL-3.0 license summary. */
object LegalContent {
    private fun pick(language: String, uz: String, uzc: String, ru: String, en: String) =
        when (language) { "uzc" -> uzc; "ru" -> ru; "en" -> en; else -> uz }

    fun privacy(lang: String): String = pick(lang,
        """QALQON Maxfiylik siyosati — 3.0-versiya

Kuchga kirish sanasi: 2026-yil 24-dekabr
Nashriyotchi: Shoxjahon (aex-3-14)

1. Qo‘llanish doirasi va asosiy yondashuv

Ushbu siyosat QALQON Android fishingdan himoya ilovasiga tatbiq etiladi. QALQON ixtiyoriy Quad9-ga asoslangan per-app DNS VPN, qurilmaning o‘zida ishlaydigan oflayn FUSION-5.3 AI fishing himoyasi hamda ixtiyoriy Accessibility brauzer manzil satri ogohlantirishlarini taklif qiladi. AI tahlili va himoya qarorlari qurilmangizda qabul qilinadi. Ilova hisob talab qilmaydi, reklama yoki analitika SDK’larini o‘z ichiga olmaydi va xabarlar, parollar yoki mahalliy tarixni QALQON yoki tashqi AI serverlariga yubormaydi.

2. Qurilmangizda qayta ishlanadigan ma’lumotlar

QALQON qo‘llab-quvvatlanadigan brauzer va messenjerlarni aniqlash uchun o‘rnatilgan paket nomlari va Android UID bog‘lanishlarini qurilmada o‘qiydi. Veb-himoyada faqat normallashtirilgan domen nomi tekshiriladi; to‘liq URL yo‘llari, so‘rov parametrlari va parollar diskka yozilmaydi.

QALQON ilovaning shaxsiy xotirasida himoya hodisalari tarixini (eng so‘nggi 100 ta), sozlamalarni, istisnolar va messenjer Quad9 tanlovlarini hamda yuklab olingan sayt/ilova ro‘yxatlarini saqlaydi.

3. Ichki oflayn FUSION-5.3 AI modeli

ai_model/ (FUSION-5.3) — ONNX Runtime (fusion5_3_compact_int8.ort) asosidagi to‘liq oflayn AI firibgarlik domeni modeli. U Veb-himoya yoqilganda (ro‘yxat cheklovisiz rejimda) faqat normallashtirilgan domen nomini qurilmada tahlil qiladi (tezkor xotirada 4 096 tagacha yozuv keshlanadi); domenlar diskka yozilmaydi va tashqi AI serverlariga yuborilmaydi. Model faqat QALQON ilova yangilanishlari orqali yangilanadi.

4. Maxsus imkoniyatlar (Accessibility) brauzer himoyasi

Ixtiyoriy ravishda va alohida ogohlantirish oynasiga rozilik berib Android Accessibility ruxsatini yoqsangiz, QALQON faqat veb-himoya yoqilganda qo‘llab-quvvatlanadigan brauzerlarning manzil satridan faqat asosiy domen nomini (yo‘l, parametr va parollarni chiqarib tashlagan holda) o‘qib, fishing saytlar haqida ogohlantiradi. U sahifa mazmunini, chat oynalarini, yozishmalarni yoki parollarni o‘qimaydi va skrinshot olmaydi. Barcha tekshiruv faqat qurilma tezkor xotirasida bajariladi va ruxsatni istalgan vaqtda o‘chirishingiz mumkin.

5. Ixtiyoriy Quad9 DNS VPN

Veb-himoyani yoqsangiz va Android VPN ruxsatini bersangiz, QALQON faqat qo‘llab-quvvatlanadigan brauzerlar va messenjerlar uchun ilova bo‘yicha VPN yaratadi. Ruxsat etilgan saytlar cheklovi yoqilgan bo‘lsa, ro‘yxatda yo‘q domenlarga mahalliy javob qaytaradi; oflayn FUSION-5.3 AI modeli xavfli deb topgan domenlarni ham qurilmada to‘sadi; brauzerlar va Quad9 yoqilgan messenjerlarning ruxsat etilgan so‘rovlarini shifrlangan DNS-over-TLS (853-port) yoki DNS-over-HTTPS (443-port) orqali mustaqil Quad9 resolveriga (dns.quad9.net) yuboradi va javoblarni vaqtincha xotirada keshlaydi. Agar qurilmada Android Private DNS (maxsus xost nomi rejimi) yoqilgan bo‘lsa, saytlar ochilmay qolmasligi uchun QALQON DNS VPN’ni to‘xtatadi va sizni ogohlantiradi.

Quad9 unga yuborilgan domen so‘rovlarini va tarmoq IP manzilini oladi. Quad9 maxfiylik siyosati: https://quad9.net/privacy/policy/.

Kengaytirilgan rejimga rozilik bersangiz, QALQON tanlangan ilovalar TCP/UDP trafigini qurilmada qayta ishlab, bevosita manzilga uzatadi. U ulanish egasi, port va IP manzilini tekshiradi. DNS javoblaridagi IP manzillar tezkor xotirada besh daqiqagacha turadi. HTTPS ochilmaydi, trafik mazmuni saqlanmaydi.

6. GitHub ro‘yxatlarini yuklab olish

Avtomatik yangilash yoqilganida QALQON HTTPS orqali GitHub’dan (aex-3-14/QALQON-Allowlist) ruxsat etilgan sayt domenlari va himoyalanadigan brauzer/messenjer ilovalari ro‘yxatlarini yuklab oladi. GitHub IP manzil, so‘rov URL’i va User-Agent sarlavhasini ko‘rishi mumkin. QALQON hech qachon ilovalar ro‘yxatingizni yoki ko‘rilgan domenlarni GitHub’ga yubormaydi. GitHub maxfiylik bayonoti: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Ichki diagnostika, tanlovlaringiz va mustaqillik

QALQON ilovaning shaxsiy xotirasiga vaqt belgili ichki texnik qaydlarni yozadi (xatolik izlari va umumiy DNS hisoblagichlari). Reliz versiyasida rad etilgan sayt domenlari diskka yozilmaydi, logcat chiqishi o‘chirilgan, jurnalni ko‘rish yoki eksport qilish funksiyasi yo‘q va qaydlar hech qanday serverga yuborilmaydi. Barcha ixtiyoriy himoya funksiyalari va ruxsatlarni istalgan vaqtda o‘chirishingiz, ilova ma’lumotlarini tozalashingiz yoki ilovani o‘chirib barcha mahalliy ma’lumotlarni olib tashlashingiz mumkin. QALQON mustaqil loyiha bo‘lib, Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas va ular tomonidan qo‘llab-quvvatlanmaydi.""",
        """QALQON Махфийлик сиёсати — 3.0-версия

Кучга кириш санаси: 2026 йил 24 декабрь
Нашриётчи: Shoxjahon (aex-3-14)

1. Қўлланиш доираси ва асосий ёндашув

Ушбу сиёсат QALQON Android фишингдан ҳимоя иловасига татбиқ этилади. QALQON ихтиёрий Quad9-га асосланган per-app DNS VPN, қурилмада офлайн ишловчи FUSION-5.3 AI фишинг ҳимояси ҳамда ихтиёрий Accessibility браузер манзил сатри огоҳлантиришларини таклиф қилади. AI таҳлили ва ҳимоя қарорлари қурилмангизда қабул қилинади. Илова ҳисоб талаб қилмайди, реклама ёки аналитика SDK’ларини ўз ичига олмайди ва хабарлар, пароллар ёки маҳаллий тарихни QALQON ёки ташқи AI серверларига юбормайди.

2. Қурилмангизда қайта ишланадиган маълумотлар

QALQON қўллаб-қувватланадиган браузер ва мессенжерларни аниқлаш учун ўрнатилган пакет номлари ва Android UID боғланишларини қурилмада ўқийди. Веб-ҳимояда фақат нормаллаштирилган домен номи текширилади; тўлиқ URL йўллари ва пароллар дискка ёзилмайди.

3. Ички офлайн FUSION-5.3 AI модели

ai_model/ (FUSION-5.3) — ONNX Runtime (fusion5_3_compact_int8.ort) асосидаги тўлиқ офлайн AI фирибгарлик домени модели. У веб-ҳимояда фақат нормаллаштирилган домен номини қурилмада таҳлил қилади; текширилган доменлар сақланмайди ва ташқи AI серверларига юборилмайди. Модель фақат QALQON илова янгиланишлари орқали янгиланади.

4. Махсус имкониятлар (Accessibility) браузер ҳимояси

Ихтиёрий равишда алоҳида огоҳлантириш ойнасига розилик бериб Android Accessibility рухсатини ёқсангиз, QALQON фақат веб-ҳимоя ёқилганда қўллаб-қувватланадиган браузерлар манзил сатридан фақат асосий домен номини (йўл ва параметрларни олиб ташлаган ҳолда) ўқиб фишинг ҳақида огоҳлантиради. Саҳифа мазмуни, чатлар, хабарлар ва пароллар ўқилмайди ва қурилмадан ташқарига юборилмайди. Рухсатни исталган вақтда ўчириш мумкин.

5. Ихтиёрий Quad9 DNS VPN

Веб-ҳимоя ёқилганда QALQON фақат қўллаб-қувватланадиган браузерлар ва мессенжерлар учун илова бўйича VPN яратади, офлайн FUSION-5.3 AI модели хавфли деб топган доменларни қурилмада тўсади ва рухсат этилган DNS сўровларини шифрланган DNS-over-TLS ёки DNS-over-HTTPS орқали мустақил Quad9 резолверига (dns.quad9.net) юборади. Quad9 сиёсати: https://quad9.net/privacy/policy/. Қатъий Private DNS ёқилган бўлса, сайтлар тўхтаб қолмаслиги учун QALQON VPN’ни ўчиради.

Кенгайтирилган режимга розилик берсангиз, QALQON танланган иловалар TCP/UDP трафигини қурилмада қайта ишлаб, бевосита манзилга узатади. У уланиш эгаси, порт ва IP манзилини текширади. DNS жавобларидаги IP манзиллар тезкор хотирада беш дақиқагача туради. HTTPS очилмайди, трафик мазмуни сақланмайди.

6. GitHub рўйхатларини юклаб олиш

Автоматик янгилашда QALQON HTTPS орқали GitHub’дан (aex-3-14/QALQON-Allowlist) рухсат этилган сайт ва илова рўйхатларини юклайди. Иловалар рўйхатингиз ёки кўрилган доменлар юборилмайди. GitHub баёноти: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Диагностика ва мустақиллик

Релиз версиясида кирилган ёки рад этилган сайт доменлари дискка ёзилмайди, диагностика журналини кўриш ёки экспорт қилиш мавжуд эмас ва logcat ўчирилган. QALQON мустақил илова бўлиб, Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас.""",
        """Политика конфиденциальности QALQON — Версия 3.0

Дата вступления в силу: 24 декабря 2026 г.
Издатель: Shoxjahon (aex-3-14)

1. Область действия и основной подход

Настоящая политика распространяется на приложение защиты от фишинга QALQON для Android. QALQON предлагает дополнительную per-app DNS-защиту на базе Quad9, полностью офлайн AI-модель FUSION-5.3 для выявления фишинговых доменов и необязательные предупреждения в адресной строке браузера через Accessibility. Все решения принимаются локально на устройстве. Приложение не требует учётной записи, не содержит рекламы и аналитики и не отправляет переписки, пароли или локальную историю на сервер QALQON или внешние AI-серверы.

2. Информация, обрабатываемая на устройстве

Для определения поддерживаемых браузеров и мессенджеров QALQON считывает установленные имена пакетов и привязки UID локально. В веб-защите проверяется только нормализованное доменное имя; полные пути URL, параметры запроса и пароли не сохраняются на диск.

3. Встроенная офлайн AI-модель FUSION-5.3

ai_model/ (FUSION-5.3) — офлайн AI-модель защиты от фишинга на базе ONNX Runtime (fusion5_3_compact_int8.ort). В веб-защите модель анализирует только нормализованное доменное имя локально на устройстве (кеш в RAM до 4 096 записей); проверяемые домены не сохраняются и не отправляются в сеть. Модель обновляется только вместе с обновлениями QALQON.

4. Защита браузера через Accessibility

Только после отдельного окна-предупреждения и вашего добровольного включения службы специальных возможностей Android QALQON при активной веб-защите считывает только основное доменное имя из адресной строки поддерживаемых браузеров (отбрасывая путь, параметры и учётные данные) для предупреждения о фишинге. Содержимое страниц, окна мессенджеров, пароли и переписки не читаются; данные обрабатываются только в оперативной памяти устройства.

5. Дополнительный Quad9 DNS VPN

При включении веб-защиты QALQON создаёт VPN только для поддерживаемых браузеров и мессенджеров, локально блокирует неразрешённые домены при включённом ограничении и фишинговые домены по оценке офлайн-модели FUSION-5.3, а разрешённые DNS-запросы пересылает по шифрованному DoT/DoH независимому резолверу Quad9 (dns.quad9.net) с временным кешированием ответов в памяти. Политика Quad9: https://quad9.net/privacy/policy/. При активном строгом Private DNS Android QALQON отключает свой VPN и предупреждает пользователя, чтобы загрузка сайтов не блокировалась.

С вашего согласия продвинутый режим обрабатывает TCP/UDP выбранных приложений на устройстве и пересылает трафик по исходному адресу. QALQON проверяет владельца подключения, порт и IP-адрес. IP-адреса из ответов DNS хранятся в оперативной памяти до пяти минут. Приложение не расшифровывает HTTPS и не сохраняет содержимое трафика.

6. Загрузка списков с GitHub

При включённом автообновлении QALQON загружает списки разрешённых доменов и поддерживаемых браузеров/мессенджеров с GitHub (aex-3-14/QALQON-Allowlist) по HTTPS. QALQON никогда не передаёт список ваших приложений или посещённые домены. Заявление GitHub: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Диагностика и независимость

В релизной версии отклонённые доменные имена не записываются в журнал, просмотр или экспорт диагностических журналов отсутствует, вывод logcat отключён, а локальные записи не отправляются ни на какие серверы. QALQON — независимое приложение, не аффилированное с Microsoft / ONNX Runtime, Quad9 или GitHub.""",
        """QALQON Privacy Policy — Version 3.0

Effective date: 24 December 2026
Publisher: Shoxjahon (aex-3-14)

1. Scope and core approach

This policy covers the QALQON Android phishing-protection app. QALQON offers optional Quad9-backed per-app DNS protection, a 100% on-device offline FUSION-5.3 AI phishing shield, and optional Accessibility warnings for supported browser address bars. AI domain scoring and protection decisions run locally on your device. The app requires no account, contains no advertising or analytics SDKs, and does not send messages, passwords, or locally stored history to any QALQON-operated server or external AI service.

2. Information processed on your device

To discover supported browsers and messengers and route their DNS correctly, QALQON reads installed package names and Android UID mappings locally. Website protection inspects only normalized domain names; URL paths, query parameters, and credentials are never saved to disk.

QALQON stores app-private local data including protection-event history (most recent 100 events), preferences, app exclusions and per-messenger Quad9 selections, and downloaded allowlists.

3. Built-in offline FUSION-5.3 AI model

ai_model/ (FUSION-5.3) is a 100% offline domain phishing classifier powered by ONNX Runtime (fusion5_3_compact_int8.ort). Used by Website Protection (when unrestricted or awaiting allowlist download), it inspects only the normalized domain name on-device in RAM (with an in-memory 4,096-entry LRU cache). Domains are never saved to disk or sent to any AI server. The model is updated only through QALQON app releases.

4. Accessibility browser guard

Only after reading a prominent in-app warning disclosure and optionally enabling Android's Accessibility service, QALQON (strictly while Website Protection is active) reads only the normalized main hostname from the address bar of supported web browsers—immediately discarding URL paths, query parameters, fragments, and credentials—to display a phishing warning overlay. It never inspects webpage content, chat windows, conversations, keystrokes, or passwords, and never takes screenshots. All checks stay transiently in device RAM and you may disable Accessibility anytime.

5. Optional Quad9 DNS VPN

If you activate Website Protection and grant Android's VPN permission, QALQON creates a per-app VPN for supported browsers and messaging apps. It enforces the locally stored approved-domain list when enabled, blocks suspected phishing domains locally via the offline FUSION-5.3 AI model when unrestricted, and forwards permitted uncached DNS queries from browsers and opted-in messengers to the independent Quad9 resolver (dns.quad9.net) over encrypted DNS-over-TLS (port 853) or DNS-over-HTTPS (port 443), temporarily caching answers in memory. If Android Strict Private DNS (custom hostname mode) is active, QALQON disables its VPN and notifies you so web browsing is not blocked. Quad9 receives the domain queries sent to it and your connecting IP address under its own privacy policy: https://quad9.net/privacy/policy/.

With your consent, Advanced mode relays TCP and UDP for selected apps on your device directly to their original destinations. QALQON checks the connection owner, port and IP address. Addresses from filtered DNS answers stay in memory for up to five minutes. QALQON does not decrypt HTTPS or save packet contents.

6. GitHub allowlist downloads

When automatic updates are enabled, QALQON fetches website and protected browser/messenger allowlists (aex-3-14/QALQON-Allowlist) over HTTPS from GitHub's raw content service. GitHub receives standard network metadata (connecting IP address, request URL, and User-Agent). QALQON never sends installed-app inventories or browsing history in update requests. GitHub privacy statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Internal diagnostics, choices, and non-affiliation

The release version writes rotating internal diagnostics locally in app-private storage (error traces and aggregate counters only; denied website domain names are not written to disk in release builds), disables logcat debug output, and provides no log viewer or export feature. You may disable any feature, revoke permissions, clear history in-app, or clear app data / uninstall to remove all local data. QALQON is not affiliated with, sponsored by, or endorsed by Microsoft / ONNX Runtime, Quad9, or GitHub."""
    )

    fun terms(lang: String): String = pick(lang,
        """QALQON Foydalanuvchi kelishuvi — 3.0-versiya

Kuchga kirish sanasi: 2026-yil 24-dekabr
Nashriyotchi: Shoxjahon (aex-3-14)

1. Rozilik va maqsad

Roziman, davom etish tugmasini bosish orqali siz ushbu shartlarga, QALQON Maxfiylik siyosatiga, Uchinchi tomon xizmatlari va eslatmalariga hamda GNU General Public License v3.0 (GPL-3.0) litsenziyasiga rozilik bildirasiz. Agar rozi bo‘lmasangiz, ilovadan foydalanmang. QALQON yordamchi Android fishingdan himoya vositasi bo‘lib, mutlaq kafolat yoki umumiy maqsadli VPN emas.

2. Himoya qanday ishlaydi va cheklovlar

Oflayn FUSION-5.3 AI modeli (ONNX Runtime) Veb-himoyada domen nomlarini ehtimoliy tahlil qiladi; u yordamchi vosita bo‘lib, xavfsiz saytni xato to‘sishi yoki yangi fishing tahdidini o‘tkazib yuborishi mumkin. Brauzer manzil satri ogohlantirishlari faqat ixtiyoriy Android Accessibility ruxsati va Veb-himoya yoqilganida ishlaydi.

3. Ixtiyoriy ruxsatlar

Siz Accessibility, VPN, bildirishnomalar va batareya sozlamalarini ixtiyoriy boshqarasiz. Ilovaning ruxsatlardan foydalanish tartibi Maxfiylik siyosatida bayon etilgan.

4. DNS VPN va uchinchi tomon xizmatlari

Veb-himoya yoqilganda faqat qo‘llab-quvvatlanadigan brauzer va messenjerlarning DNS so‘rovlari oflayn FUSION-5.3 AI modeli hamda ro‘yxatlar orqali tekshirilib, brauzerlar va Quad9 yoqilgan messenjerlar uchun Quad9 (dns.quad9.net) orqali shifrlanadi. Qat’iy Private DNS yoqilgan bo‘lsa, QALQON saytlar ochilishi uchun DNS VPN’ni to‘xtatadi. QALQON Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas; uchinchi tomon xizmatlari ularning o‘z foydalanish shartlariga bo‘ysunadi.

5. Mas’uliyat

QALQON’dan faqat ruxsatingiz bo‘lgan qurilmalarda qonuniy maqsadlarda foydalaning. Ogohlantirishlarni mustaqil ko‘rib chiqing.

6. Ochiq kod litsenziyasi (GPL-3.0) va alohida ma’lumotlar sharti

QALQON ilovasining manba kodi GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html) shartlari asosida tarqatiladi (Copyright 2026 Shoxjahon / aex-3-14, manba: https://github.com/aex-3-14/QALQON-app).

Mozilla Public Suffix List (MPL-2.0), FUSION-5.3 o‘qitish to‘plamlari (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) va ONNX Runtime (MIT) o‘z litsenziyalari ostida qoladi. Ilova qonunchilik ruxsat etgan darajada «boricha» (AS IS), hech qanday kafolatsiz taqdim etiladi.""",
        """QALQON Фойдаланувчи келишуви — 3.0-версия

Кучга кириш санаси: 2026 йил 24 декабрь
Нашриётчи: Shoxjahon (aex-3-14)

1. Розилик ва мақсад

Розиман, давом этиш тугмасини босиш орқали сиз ушбу шартларга, Махфийлик сиёсатига, Учинчи томон хизматлари ва эслатмаларига ҳамда GNU GPL-3.0 лицензиясига розилик билдирасиз. QALQON ёрдамчи фишингдан ҳимоя воситаси бўлиб, мутлақ хавфсизлик кафолати ёки умумий VPN эмас.

2. Ҳимоя қандай ишлайди ва чекловлар

Офлайн FUSION-5.3 AI модели (ONNX Runtime) веб-ҳимояда доменларни эҳтимолий баҳолайди ва мутлақ кафолат бермайди. Браузер манзил сатри огоҳлантиришлари фақат ихтиёрий Accessibility ва веб-ҳимоя ёқилганида ишлайди.

3. Ихтиёрий рухсатлар

Сиз Accessibility, VPN, билдиришномалар ва батарея созламаларини ихтиёрий бошқарасиз.

4. DNS VPN ва учинчи томон хизматлари

Веб-ҳимоя ёқилганда браузер ва мессенжерларнинг DNS сўровлари офлайн FUSION-5.3 AI модели билан текширилиб, Quad9 орқали шифрланади. QALQON Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас.

5. Лицензия (GPL-3.0) ва алоҳида маълумотлар шарти

QALQON дастур коди GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html) асосида тарқатилади (Copyright 2026 Shoxjahon / aex-3-14, https://github.com/aex-3-14/QALQON-app).

FUSION-5.3 маълумотлар тўпламлари (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), Mozilla PSL (MPL-2.0) ва ONNX Runtime (MIT) ўз лицензиялари остида қолади.""",
        """Пользовательское соглашение QALQON — Версия 3.0

Дата вступления в силу: 24 декабря 2026 г.
Издатель: Shoxjahon (aex-3-14)

1. Принятие условий и назначение

Выбирая «Согласен, продолжить», вы принимаете настоящие условия, Политику конфиденциальности, Условия сторонних сервисов, Уведомления о третьих сторонах и лицензию GNU General Public License v3.0 (GPL-3.0). QALQON — вспомогательная утилита защиты от фишинга для Android, не являющаяся полной гарантией защиты или VPN общего назначения.

2. Как работает защита и ограничения

Офлайн AI-модель FUSION-5.3 (ONNX Runtime) оценивает домены в веб-защите вероятностно и не даёт абсолютной гарантии: возможны ложные срабатывания или пропуск новых фишинговых сайтов. Предупреждения в адресной строке браузера работают только при добровольном включении Accessibility и активной веб-защите.

3. Необязательные разрешения

Вы управляете разрешениями Accessibility, VPN, уведомлений и настройками батареи добровольно.

4. DNS VPN и сторонние сервисы

При включении веб-защиты DNS-запросы поддерживаемых браузеров и мессенджеров локально проверяются моделью FUSION-5.3 и списками, а для браузеров и выбранных мессенджеров шифруются и направляются в Quad9 (dns.quad9.net). При активном строгом Private DNS Android QALQON отключает свой VPN во избежание сбоя загрузки сайтов. QALQON не аффилирован с Microsoft / ONNX Runtime, Quad9 или GitHub.

5. Лицензия (GPL-3.0) и особые условия данных

Исходный код QALQON распространяется по лицензии GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html), Copyright 2026 Shoxjahon (aex-3-14), https://github.com/aex-3-14/QALQON-app.

Датасеты обучения FUSION-5.3 (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), Mozilla PSL (MPL-2.0) и ONNX Runtime (MIT) сохраняют свои лицензии. Программа предоставляется «как есть» (AS IS) без каких-либо гарантий.""",
        """QALQON User Agreement — Version 3.0

Effective date: 24 December 2026
Publisher: Shoxjahon (aex-3-14)

1. Acceptance and purpose

By selecting Agree and continue, you agree to these terms and acknowledge the QALQON Privacy Policy, Third-Party Services, Third-Party Notices, and the GNU General Public License v3.0 (GPL-3.0). QALQON is an assistive Android phishing-protection utility and is not a guarantee of device safety or a general-purpose VPN.

2. How protection works and its limits

The built-in offline FUSION-5.3 AI model (powered by ONNX Runtime) provides probabilistic domain phishing assessment in Website Protection; false positives on legitimate domains or missed novel phishing sites can occur. The optional Accessibility browser address-bar guard is best-effort and operates only while Website Protection is active.

3. Optional permissions

You choose whether to grant Accessibility, VPN, notifications, and battery settings.

4. DNS VPN and third-party services

When Website Protection is enabled, DNS queries from supported browsers and messengers are screened locally (via the approved-domain list or offline FUSION-5.3 AI shield), and permitted queries from browsers and opted-in messengers are routed to Quad9 (dns.quad9.net) over encrypted DoT/DoH. If Android Strict Private DNS is active, QALQON stops its VPN so websites keep loading. QALQON is not affiliated with, sponsored by, or endorsed by Microsoft / ONNX Runtime, Quad9, or GitHub.

5. Open-source license (GPL-3.0) and data terms

QALQON source code is licensed under the GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html), Copyright (C) 2026 Shoxjahon (aex-3-14), https://github.com/aex-3-14/QALQON-app.

Bundled FUSION-5.3 datasets (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), Mozilla PSL (MPL-2.0), and ONNX Runtime (MIT) remain subject to their respective licenses. QALQON is provided AS IS without warranty to the extent permitted by applicable law."""
    )

    fun license(lang: String): String = pick(lang,
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Asl manba: https://github.com/aex-3-14/QALQON-app

QALQON dasturiy kodi GNU General Public License 3-versiyasi (GPL-3.0) shartlari asosida erkin va ochiq kodli dastur sifatida tarqatiladi. Siz dasturni GPL-3.0 shartlariga muvofiq ishlatishingiz, o‘zgartirishingiz va tarqatishingiz mumkin. Dastur «boricha» (AS IS), hech qanday kafolatsiz taqdim etiladi.

Muhim eslatma: Mozilla Public Suffix List (MPL-2.0), FUSION-5.3 model ma’lumotlar to‘plamlari (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) hamda ONNX Runtime (MIT) o‘z litsenziyalari ostida qoladi.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Манба: https://github.com/aex-3-14/QALQON-app

QALQON дастур коди GNU General Public License 3-версияси (GPL-3.0) шартлари асосида тарқатилади. Дастур «борича» (AS IS), ҳеч қандай кафолатсиз тақдим этилади.

Эслатма: Mozilla PSL (MPL-2.0), FUSION-5.3 тўпламлари ва ONNX Runtime (MIT) ўз лицензиялари остида қолади.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Исходный код: https://github.com/aex-3-14/QALQON-app

Исходный код QALQON распространяется как свободное программное обеспечение на условиях GNU General Public License версии 3 (GPL-3.0). Программа поставляется «как есть» (AS IS) без каких-либо гарантий.

Важное примечание: Mozilla PSL (MPL-2.0), источники FUSION-5.3 (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) и ONNX Runtime (MIT) сохраняют свои лицензии.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Original source: https://github.com/aex-3-14/QALQON-app

QALQON application source code is free software licensed under the GNU General Public License version 3 (GPL-3.0). You may use, modify, and redistribute the code under the terms of the GPL-3.0. This program is distributed WITHOUT ANY WARRANTY to the extent permitted by applicable law.

Important data & library notice: Mozilla PSL (MPL-2.0), FUSION-5.3 training datasets (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), and ONNX Runtime (MIT) remain subject to their respective licenses."""
    )

    fun thirdPartyServices(lang: String): String = pick(lang,
        """Uchinchi tomon xizmatlari

QALQON mustaqil phishingdan himoya ilovasi bo‘lib, Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas, ular tomonidan homiylik qilinmaydi va ma’qullanmaydi.

Uchinchi tomon xizmatlari ularning o‘z foydalanish shartlariga bo‘ysunadi. FUSION-5.3 AI modeli ilova ichida oflayn saqlanadi va tarmoq so‘rovlarini yubormaydi.

1. Quad9 DNS (https://quad9.net)
• Maqsad: Veb-himoya yoqilganda brauzerlar va Quad9 yoqilgan messenjerlarning ruxsat etilgan DNS so‘rovlarini shifrlangan holda (dns.quad9.net) qayta ishlash.
• Maxfiylik siyosati: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Maqsad: Ruxsat etilgan saytlar va himoyalanadigan brauzer/messenjer ilovalari ro‘yxatlarini HTTPS orqali yuklab olish. Ko‘rilgan domenlar yoki ilovalar ro‘yxatingiz yuborilmaydi.
• Maxfiylik bayonoti: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Учинчи томон хизматлари

QALQON мустақил фишингдан ҳимоя иловаси бўлиб, Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас. FUSION-5.3 AI модели илова ичида офлайн сақланади ва интернетга уланмайди.

1. Quad9 DNS (https://quad9.net)
• Мақсад: Веб-ҳимоя ёқилганда браузерлар ва танланган мессенжерларнинг DNS сўровларини шифрланган ҳолда қайта ишлаш.
• Махфийлик сиёсати: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Мақсад: Рухсат этилган сайт ва илова рўйхатларини юклаб олиш.
• Махфийлик баёноти: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Сторонние сервисы

QALQON является независимым приложением защиты от фишинга и не аффилирован с Microsoft / ONNX Runtime, Quad9 или GitHub. AI-модель FUSION-5.3 встроена офлайн в приложение и не обращается к внешним серверам.

1. Quad9 DNS (https://quad9.net)
• Назначение: шифрованное разрешение разрешённых DNS-запросов браузеров и выбранных мессенджеров при включённой веб-защите.
• Политика конфиденциальности: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Назначение: загрузка списков разрешённых доменов и поддерживаемых приложений по HTTPS. Список установленных приложений и история сайтов не передаются.
• Заявление о конфиденциальности: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Third-party services

QALQON is an independent phishing-protection application and is not affiliated with, sponsored by, or endorsed by Microsoft / ONNX Runtime, Quad9, or GitHub. The FUSION-5.3 AI phishing model is bundled offline inside app releases and makes no network requests.

1. Quad9 DNS (https://quad9.net)
• Purpose: Encrypted DNS resolution (dns.quad9.net) for supported browsers and opted-in messengers when Website Protection is enabled.
• Privacy Policy: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Purpose: HTTPS delivery of website and supported-app allowlists. No installed-app lists or browsing history are uploaded.
• Privacy Statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement"""
    )

    fun thirdPartyNotices(lang: String): String = pick(lang,
        """Uchinchi tomon eslatmalari va litsenziyalar

1. Oflayn AI firibgarlik modeli (FUSION-5.3) — o‘qitish va ishga tushirish to‘plamlari
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy va Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, Phishing.Database Contributors).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

2. Ochiq kodli kutubxonalar
• Advanced VPN relay (app/libs/relay.aar) — SagerNet gVisor, Google B-tree, Go mobile (app/src/main/assets/vpn-licenses.txt).
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

3. Ilova litsenziyasi — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Учинчи томон эслатмалари ва лицензиялар

1. Офлайн AI фирибгарлик модели (FUSION-5.3) — маълумотлар тўпламлари
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy ва Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, MPL-2.0.

2. Очиқ кодли кутубхоналар
• Advanced VPN relay (app/libs/relay.aar) — SagerNet gVisor, Google B-tree, Go mobile (app/src/main/assets/vpn-licenses.txt).
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

3. Илова лицензияси — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Уведомления о третьих сторонах и лицензиях

1. Офлайн AI-модель защиты от фишинга (FUSION-5.3) — датасеты
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy и Phishing.Database Contributors (лицензия MIT; Copyright (c) 2018-2025).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), Политика использования данных CERT Polska.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), лицензия MIT.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), лицензия MIT.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

2. Библиотеки с открытым исходным кодом
• Advanced VPN relay (app/libs/relay.aar) — SagerNet gVisor, Google B-tree, Go mobile (app/src/main/assets/vpn-licenses.txt).
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

3. Лицензия приложения — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Third-Party Notices and Licenses

1. Offline AI Phishing Model (FUSION-5.3) — Training & Runtime Datasets
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy, and Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, Phishing.Database Contributors).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

2. Open-Source Libraries
• Advanced VPN relay (app/libs/relay.aar) — SagerNet gVisor, Google B-tree, Go mobile (see app/src/main/assets/vpn-licenses.txt).
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

3. Application License — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app"""
    )
}
