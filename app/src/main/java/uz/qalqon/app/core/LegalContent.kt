package uz.qalqon.app.core

/** Reader-facing release legal notices, third-party services, third-party notices, and GNU GPL-3.0 license summary. */
object LegalContent {
    private fun pick(language: String, uz: String, uzc: String, ru: String, en: String) =
        when (language) { "uzc" -> uzc; "ru" -> ru; "en" -> en; else -> uz }

    fun privacy(lang: String): String = pick(lang,
        """QALQON Maxfiylik siyosati — 2.1-versiya

Kuchga kirish sanasi: 2026-yil 2-dekabr
Nashriyotchi: Shoxjahon (aex-3-14)

1. Qo‘llanish doirasi va asosiy yondashuv

Ushbu siyosat QALQON Android xavfsizlik ilovasiga tatbiq etiladi. QALQON o‘rnatilgan ilovalar va APK fayllarni tekshiradi, ruxsat berilganida Android o‘rnatish oynalarini kuzatishi mumkin, shuningdek ixtiyoriy Quad9-ga asoslangan DNS himoyasini hamda qurilmaning o‘zida ishlaydigan oflayn FUSION-3 AI firibgarlik himoyasini taklif qiladi. Tekshiruv va himoya qarorlari qurilmangizda qabul qilinadi. Ilova QALQON hisobini talab qilmaydi va APK fayllar, suhbatlar, tekshiruv hisobotlari, fayllarning noyob raqamli kodlari (SHA-256) yoki mahalliy tarixni QALQON yoki AI serverlariga yubormaydi. Ayrim funksiyalar quyida ko‘rsatilgan tarmoq so‘rovlarini yuboradi.

2. Qurilmangizda qayta ishlanadigan ma’lumotlar

Siz bergan ruxsatlar va foydalanadigan funksiyalarga qarab, QALQON o‘rnatilgan ilova va paket nomlarini, yorliqlarini, o‘rnatish manbasi ma’lumotlarini, APK fayllarni (jumladan asosiy va split APK’larni), fayl yo‘llarini, hajmi va o‘zgartirilgan vaqtini, faylning noyob raqamli kodini (SHA-256), manifest ruxsatlarini va cheklangan statik kod ko‘rsatkichlarini o‘qishi mumkin. Rasmiy ilova do‘konlaridan (Google Play Store, Samsung Galaxy Store, Huawei AppGallery, Xiaomi GetApps, OPPO/HeyTap App Market, Vivo/iQOO V-Appstore, HONOR App Market, Palm Store, Meizu, Lenovo) o‘rnatilgan ilovalar faylning noyob raqamli kodi bo‘yicha tekshiriladi; boshqa APK’lar qo‘shimcha ruxsat va kod tekshiruvidan o‘tishi mumkin. Umumiy fayllarga ruxsat bersangiz, QALQON xotiradagi APK’larni qidirishi mumkin.

Istasangiz, QALQON ilova yoki APK faylning noyob raqamli kodini (SHA-256) qurilmangizda hisoblab ko‘rsatadi, shunda uni nusxalab o‘zingiz tanlagan ishonchli veb-saytda mustaqil tekshirishingiz mumkin. QALQON bu kodni avtomatik ravishda hech bir tashqi xizmatga yubormaydi.

QALQON ilovaning shaxsiy xotirasida xavfsizlik hodisalari tarixini (eng so‘nggi 100 ta), o‘rnatilgan ilova natijalarini (2 000 tagacha), saqlangan APK natijalarini (1 500 tagacha), so‘nggi tekshiruv xulosalarini, APK kodi va tahlil keshlarini, sozlamalarni, himoya holatini hamda yuklab olingan sayt/ilova ro‘yxatlarini saqlaydi. APK faylning o‘zi natijalar omboriga nusxalanmaydi.

3. Ichki oflayn tahdid bazalari va FUSION-3 AI modeli

QALQON zararli ilovalar va firibgarlik (fishing) domenlarini internetga ulanmasdan aniqlash uchun ilovaning o‘zida quyidagi oflayn ma’lumotlar bazalari va AI modelini olib yuradi:
• builtin_hashes.txt — GLA University Cybersecurity Lab tomonidan yaratilgan Droidware Android zararli dasturlar to‘plamidan (https://data.mendeley.com/datasets/x7sb4g2kkv/2) olingan fayl kodlari;
• apk_hashes.jsonl.gz — abuse.ch MalwareBazaar (https://bazaar.abuse.ch) ruxsati bilan taqdim etilgan siqilgan zararli APK ma’lumotlar to‘plami (rasmiy ilova relizlarida);
• ai_model/ (FUSION-5.3) — ONNX Runtime (fusion5_3_compact_int8.ort) asosidagi to‘liq oflayn AI firibgarlik domeni modeli. U Veb-himoya yoqilganda (ro‘yxat cheklovisiz rejimda) faqat normallashtirilgan domen nomini qurilmada tahlil qiladi; to‘liq URL yo‘llari yoki parollar diskka yozilmaydi va tashqi AI serverlariga yuborilmaydi.

QALQON siqilgan `.gz` faylni xotiradan kichik bo‘laklarda ochib, faqat tezkor xotirada qisqa indeks tuzadi va diska alohida ochiq fayl yozmaydi. Barcha solishtirishlar va AI hisob-kitoblari faqat qurilmangizda bajariladi; tahdid bazalari va AI modeli faqat QALQON ilova yangilanishlari orqali yangilanadi.

4. Maxsus imkoniyatlar (Accessibility) o‘rnatish va brauzer himoyasi

Ixtiyoriy ravishda va alohida ogohlantirish oynasiga rozilik berib Android Accessibility ruxsatini yoqsangiz, QALQON: (1) tanilgan paket o‘rnatuvchi oynalaridagi ko‘rinadigan matnni o‘qib xavfli o‘rnatish so‘rovlarini yopishga urinadi (o‘rnatishni bekor qilish g‘oyasi uchun APK Qo‘riqchi’ga minnatdorchilik), hamda (2) qo‘llab-quvvatlanadigan brauzerlarning manzil satridan faqat asosiy domen nomini (yo‘l, parametr va parollarni chiqarib tashlagan holda) o‘qib fishingga tekshiradi. U chat oynalarini, sahifa mazmunini yoki suhbatlarni tekshirmaydi, parollarni yozib olmaydi va skrinshot olmaydi. Barcha tekshiruv faqat qurilma tezkor xotirasida bajariladi va ruxsatni istalgan vaqtda o‘chirishingiz mumkin.

5. Ixtiyoriy Quad9 DNS VPN

Veb-himoyani yoqsangiz va Android VPN ruxsatini bersangiz, QALQON faqat qo‘llab-quvvatlanadigan brauzerlar va messenjerlar uchun ilova bo‘yicha VPN yaratadi. Ruxsat etilgan saytlar cheklovi yoqilgan bo‘lsa, ro‘yxatda yo‘q domenlarga mahalliy javob qaytaradi; oflayn FUSION-3 AI modeli xavfli deb topgan domenlarni ham qurilmada to‘sadi; ruxsat etilgan so‘rovlarni esa shifrlangan DNS-over-TLS (853-port) yoki DNS-over-HTTPS (443-port) orqali mustaqil Quad9 resolveriga (dns.quad9.net) yuboradi va javoblarni vaqtincha xotirada keshlaydi. Agar qurilmada Android Private DNS (maxsus xost nomi rejimi) yoqilgan bo‘lsa, saytlar ochilmay qolmasligi uchun QALQON DNS VPN’ni to‘xtatadi va sizni ogohlantiradi.

Quad9 unga yuborilgan domen so‘rovlarini va tarmoq IP manzilini oladi. Quad9 maxfiylik siyosati: https://quad9.net/privacy/policy/. QALQON Quad9’ga APK fayllarni yoki xabar mazmunini yubormaydi.

Kengaytirilgan rejimga rozilik bersangiz, QALQON tanlangan ilovalar TCP/UDP trafigini qurilmada qayta ishlab, bevosita manzilga uzatadi. U ulanish egasi, port va IP manzilini tekshiradi. DNS javoblaridagi IP manzillar tezkor xotirada besh daqiqagacha turadi. HTTPS ochilmaydi, trafik mazmuni saqlanmaydi.

6. GitHub ro‘yxatlarini yuklab olish

Avtomatik yangilash yoqilganida QALQON HTTPS orqali GitHub’dan (aex-3-14/QALQON-Allowlist) ruxsat etilgan sayt domenlari va himoyalanadigan brauzer/messenjer ilovalari ro‘yxatlarini yuklab oladi. GitHub IP manzil, so‘rov URL’i va User-Agent sarlavhasini ko‘rishi mumkin. QALQON hech qachon ilovalar ro‘yxatingizni, APK fayllarni yoki fayl kodlarini GitHub’ga yubormaydi. GitHub maxfiylik bayonoti: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Ichki diagnostika, tanlovlaringiz va mustaqillik

QALQON ilovaning shaxsiy xotirasiga vaqt belgili ichki texnik qaydlarni yozadi (xatolik izlari, umumiy DNS hisoblagichlari va skan xulosalari). Reliz versiyasida rad etilgan sayt domenlari diskka yozilmaydi, logcat chiqishi o‘chirilgan, jurnalni ko‘rish yoki eksport qilish funksiyasi yo‘q va qaydlar hech qanday serverga yuborilmaydi. Barcha ixtiyoriy himoya funksiyalari va ruxsatlarni istalgan vaqtda o‘chirishingiz, ilova ma’lumotlarini tozalashingiz yoki ilovani o‘chirib barcha mahalliy ma’lumotlarni olib tashlashingiz mumkin. Ilovada reklama yoki analitika SDK’lari yo‘q. QALQON mustaqil loyiha bo‘lib, abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas va ular tomonidan qo‘llab-quvvatlanmaydi.""",
        """QALQON Махфийлик сиёсати — 2.1-версия

Кучга кириш санаси: 2026 йил 2 декабрь
Нашриётчи: Shoxjahon (aex-3-14)

1. Қўлланиш доираси ва асосий ёндашув

Ушбу сиёсат QALQON Android хавфсизлик иловасига татбиқ этилади. QALQON ўрнатилган иловалар ва APK файлларни текширади, рухсат берилганида Android ўрнатиш ойналарини кузатиши мумкин, шунингдек ихтиёрий Quad9-га асосланган DNS ҳимоясини ҳамда қурилмада офлайн ишловчи FUSION-3 AI фирибгарлик ҳимоясини таклиф қилади. Текширув ва ҳимоя қарорлари қурилмангизда қабул қилинади. Илова QALQON ҳисобини талаб қилмайди ва APK файллар, суҳбатлар, текширув ҳисоботлари, файлларнинг ноёб рақамли кодлари (SHA-256) ёки маҳаллий тарихни QALQON ёки AI серверларига юбормайди.

2. Қурилмангизда қайта ишланадиган маълумотлар

Рухсатларингизга қараб QALQON ўрнатилган илова ва пакет номларини, ўрнатиш манбасини, APK файлларни, файл йўлларини, файлнинг ноёб рақамли кодини (SHA-256), манифест рухсатларини ва чекланган статик код кўрсаткичларини ўқиши мумкин. Расмий илова дўконларидан ўрнатилган иловалар файлнинг ноёб рақамли коди бўйича текширилади; бошқа APK’лар қўшимча рухсат ва код текширувидан ўтиши мумкин. QALQON илова ёки APK файлнинг ноёб рақамли кодини (SHA-256) қурилмангизда ҳисоблаб кўрсатади; хоҳласангиз, уни нусхалаб ташқи сайтда ўзингиз текширишингиз мумкин.

3. Ички офлайн таҳдид базалари ва FUSION-3 AI модели

QALQON ичида интернетсиз ишлайдиган иккита офлайн маълумотлар базаси ва AI модели жойлаштирилган:
• builtin_hashes.txt — Droidware Android зарарли дастурлар тўпламидан (GLA University Cybersecurity Lab, https://data.mendeley.com/datasets/x7sb4g2kkv/2) олинган кодлар;
• apk_hashes.jsonl.gz — abuse.ch MalwareBazaar (https://bazaar.abuse.ch) рухсати билан тақдим этилган сиқилган зарарли APK тўплами (расмий илова релизларида);
• ai_model/ (FUSION-5.3) — ONNX Runtime (fusion5_3_compact_int8.ort) асосидаги тўлиқ офлайн AI фирибгарлик домени модели. У веб-ҳимояда фақат нормаллаштирилган домен номини қурилмада таҳлил қилади; текширилган доменлар сақланмайди ва ташқи AI серверларига юборилмайди.

Сиқилган `.gz` файл дискка очилмасдан тезкор хотирада кичик бўлакларда ўқилади. Барча солиштиришлар ва AI таҳлили фақат қурилмангизда бажарилади ва базалар фақат илова янгиланишлари орқали янгиланади.

4. Махсус имкониятлар (Accessibility) ўрнатиш ва браузер ҳимояси

Ихтиёрий равишда алоҳида огоҳлантириш ойнасига розилик бериб Android Accessibility рухсатини ёқсангиз, QALQON: (1) танилган ўрнатувчи ойналаридаги матнни таҳлил қилиб хавфли ўрнатишларни ёпишга уринади (ўрнатишни бекор қилиш ғояси учун APK Qo‘riqchi’га миннатдорчилик), ҳамда (2) қўллаб-қувватланадиган браузерлар манзил сатридан фақат асосий домен номини (йўл ва параметрларни олиб ташлаган ҳолда) ўқиб фишингга текширади. Саҳифа мазмуни, чатлар, хабарлар ва пароллар ўқилмайди ва қурилмадан ташқарига юборилмайди. Рухсатни исталган вақтда ўчириш мумкин.

5. Ихтиёрий Quad9 DNS VPN

Веб-ҳимоя ёқилганда QALQON фақат қўллаб-қувватланадиган браузерлар ва мессенжерлар учун илова бўйича VPN яратади, офлайн FUSION-3 AI модели хавфли деб топган доменларни қурилмада тўсади ва рухсат этилган DNS сўровларини шифрланган DNS-over-TLS ёки DNS-over-HTTPS орқали мустақил Quad9 резолверига (dns.quad9.net) юборади. Quad9 сиёсати: https://quad9.net/privacy/policy/. Қатъий Private DNS ёқилган бўлса, сайтлар тўхтаб қолмаслиги учун QALQON VPN’ни ўчиради.

Кенгайтирилган режимга розилик берсангиз, QALQON танланган иловалар TCP/UDP трафигини қурилмада қайта ишлаб, бевосита манзилга узатади. У уланиш эгаси, порт ва IP манзилини текширади. DNS жавобларидаги IP манзиллар тезкор хотирада беш дақиқагача туради. HTTPS очилмайди, трафик мазмуни сақланмайди.

6. GitHub рўйхатларини юклаб олиш

Автоматик янгилашда QALQON HTTPS орқали GitHub’дан (aex-3-14/QALQON-Allowlist) рухсат этилган сайт ва илова рўйхатларини юклайди. Иловалар рўйхатингиз ёки файл кодларингиз юборилмайди. GitHub баёноти: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Диагностика ва мустақиллик

Релиз версиясида кирилган ёки рад этилган сайт доменлари дискка ёзилмайди, диагностика журналини кўриш ёки экспорт қилиш мавжуд эмас ва logcat ўчирилган. QALQON мустақил илова бўлиб, abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас.""",
        """Политика конфиденциальности QALQON — Версия 2.1

Дата вступления в силу: 2 декабря 2026 г.
Издатель: Shoxjahon (aex-3-14)

1. Область действия и основной подход

Настоящая политика распространяется на приложение безопасности QALQON для Android. QALQON проверяет установленные приложения и APK-файлы, при вашем разрешении отслеживает распознанные окна установки Android, а также предлагает дополнительную DNS-защиту на базе Quad9 и полностью офлайн AI-модель FUSION-3 для защиты от фишинга. Все проверки выполняются локально на устройстве. Приложение не требует учётной записи и не отправляет APK-файлы, переписки, отчёты о сканировании, уникальные цифровые коды файлов (SHA-256) или локальную историю на сервер QALQON или внешние AI-серверы.

2. Информация, обрабатываемая на устройстве

В зависимости от выданных разрешений QALQON может считывать имена пакетов, метки, сведения об источнике установки, APK-файлы (базовые и split-APK), пути к файлам, уникальные цифровые коды файлов (SHA-256), разрешения манифеста и ограниченные статические индикаторы кода. Приложения из распознанных официальных магазинов проверяются по цифровому коду файла; остальные APK могут проходить дополнительную проверку разрешений и DEX-кода. QALQON также может локально вычислять цифровой код файла (SHA-256), чтобы вы при желании скопировали его и проверили вручную на любом надёжном сайте; приложение само не отправляет этот код в сеть.

3. Встроенные офлайн-базы угроз и AI-модель FUSION-3

Для автономной работы без сети QALQON включает встроенные офлайн-базы угроз и локальную AI-модель:
• builtin_hashes.txt — коды угроз, сформированные на основе датасета Droidware (Cybersecurity Lab, GLA University, https://data.mendeley.com/datasets/x7sb4g2kkv/2);
• apk_hashes.jsonl.gz — сжатый набор данных о вредоносных APK, предоставленный с разрешения abuse.ch MalwareBazaar (https://bazaar.abuse.ch) в официальных выпусках приложения;
• ai_model/ (FUSION-5.3) — офлайн AI-модель защиты от фишинга на базе ONNX Runtime (fusion5_3_compact_int8.ort). В веб-защите модель анализирует только нормализованное доменное имя локально на устройстве; проверяемые домены не сохраняются и не отправляются в сеть.

Сжатый файл `.gz` распаковывается потоково небольшими фрагментами прямо в оперативной памяти и не извлекается на диск. Все сравнения и вычисления AI выполняются исключительно на устройстве, а базы и модель обновляются только через обновления самого приложения QALQON.

4. Защита установки и браузера через Accessibility

Только после отдельного окна-предупреждения и вашего добровольного включения службы специальных возможностей Android QALQON: (1) анализирует видимый текст распознанных окон установщика и пытается закрыть рискованные запросы установки (благодарность проекту APK Qo‘riqchi за идею отмены установки), и (2) считывает только основное доменное имя из адресной строки поддерживаемых браузеров (отбрасывая путь, параметры и учётные данные) для проверки на фишинг. Содержимое страниц, окна мессенджеров, пароли и переписки не читаются; данные обрабатываются только в оперативной памяти устройства.

5. Дополнительный Quad9 DNS VPN

При включении веб-защиты QALQON создаёт VPN только для поддерживаемых браузеров и мессенджеров, локально блокирует неразрешённые домены при включённом ограничении и фишинговые домены по оценке офлайн-модели FUSION-3, а разрешённые DNS-запросы пересылает по шифрованному DoT/DoH независимому резолверу Quad9 (dns.quad9.net) с временным кешированием ответов в памяти. Политика Quad9: https://quad9.net/privacy/policy/. При активном строгом Private DNS Android QALQON отключает свой VPN и предупреждает пользователя, чтобы загрузка сайтов не блокировалась.

С вашего согласия продвинутый режим обрабатывает TCP/UDP выбранных приложений на устройстве и пересылает трафик по исходному адресу. QALQON проверяет владельца подключения, порт и IP-адрес. IP-адреса из ответов DNS хранятся в оперативной памяти до пяти минут. Приложение не расшифровывает HTTPS и не сохраняет содержимое трафика.

6. Загрузка списков с GitHub

При включённом автообновлении QALQON загружает списки разрешённых доменов и поддерживаемых браузеров/мессенджеров с GitHub (aex-3-14/QALQON-Allowlist) по HTTPS. QALQON никогда не передаёт список ваших приложений, APK-файлы или цифровые коды файлов. Заявление GitHub: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Диагностика и независимость

В релизной версии отклонённые доменные имена не записываются в журнал, просмотр или экспорт диагностических журналов отсутствует, вывод logcat отключён, а локальные записи не отправляются ни на какие серверы. QALQON — независимое приложение, не аффилированное с abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 или GitHub.""",
        """QALQON Privacy Policy — Version 2.1

Effective date: 2 December 2026
Publisher: Shoxjahon (aex-3-14)

1. Scope and basic approach

This policy covers the QALQON Android security app. QALQON checks installed applications and APK files, can monitor recognised Android installation screens when permitted, and offers optional Quad9-backed DNS protection plus an on-device offline FUSION-3 AI phishing shield. Scanning, AI domain scoring, and protection decisions are made on your device. The app does not require a QALQON account and does not send APK files, conversations, scan reports, device file codes (SHA-256), or locally stored history to any QALQON-operated server or external AI service. Using certain network features creates requests strictly as described below.

2. Information processed on your device

Depending on the permissions you grant and the features you use, QALQON may read installed app and package names, labels, versions, installation-source information, APK files (including base and split APKs), APK file paths, sizes and modification times, unique digital file codes (SHA-256), manifest permissions, and limited static code indicators. Installs from recognised official app stores (Google Play Store, Samsung Galaxy Store, Huawei AppGallery, Xiaomi GetApps, OPPO/HeyTap App Market, Vivo/iQOO V-Appstore, HONOR App Market, Palm Store, Meizu, and Lenovo) are assessed by unique file code; other APKs may receive additional static permission and DEX code checks. If you permit access to shared files, QALQON can search for saved APKs in shared storage. A file selected through Android's file picker can also be read for scanning.

QALQON can also compute and display an app or APK file's unique digital code (SHA-256) locally so you can copy it and check it manually on a trusted online service of your choice. QALQON never automatically transmits device file codes or APK files to third-party lookup services.

QALQON stores app-private local data including security-event history (most recent 100 events), installed-app verdict metadata (up to 2,000 entries), saved-APK result metadata (up to 1,500 entries), recent scan summaries, file-code and analysis caches, settings, protection status, and downloaded allowlists. The APK itself is not copied into the result store.

3. Built-in offline threat databases and FUSION-3 AI model

QALQON includes two offline threat databases and a local AI phishing model inside the app so checks work without an internet connection:
• builtin_hashes.txt — SHA-256 indicators derived from the Droidware Android malware dataset (Cybersecurity Lab, GLA University, https://data.mendeley.com/datasets/x7sb4g2kkv/2);
• apk_hashes.jsonl.gz — a compressed APK threat dataset courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), used with permission in official QALQON app releases;
• ai_model/ (FUSION-5.3) — a 100% offline domain phishing classifier powered by ONNX Runtime (`fusion5_3_compact_int8.ort`). Used by Website Protection (when unrestricted or awaiting allowlist download), it inspects only the normalized domain name on-device in RAM (and an in-memory 4,096-entry LRU cache). URL paths and passwords are never saved to disk or sent to any AI server.

The compressed `.gz` database is never extracted to disk; QALQON reads it in small chunks in memory using `GZIPInputStream` into a compact sorted index. All comparisons and AI scoring run strictly on your device, and threat databases and the AI model are updated only through QALQON app releases.

4. Accessibility installation and browser guard

Only after reading a prominent in-app warning disclosure and optionally enabling Android's Accessibility service, QALQON: (1) reads visible text in recognised Android package-installer windows to identify risky installation prompts and attempt an Android Back action (with thanks to APK Qo‘riqchi for the installation cancellation idea), and (2) reads only the normalized main hostname from the address bar of supported web browsers (immediately discarding URL paths, query parameters, and credentials) to warn about phishing sites. It does not inspect webpage content, chat windows, read conversations, capture keystrokes or passwords, or take screenshots; all checks stay transiently in device RAM and you may disable Accessibility anytime.

5. Optional Quad9 DNS VPN

If you activate Website Protection and grant Android's VPN permission, QALQON creates a per-app VPN for supported browsers and messaging apps. It enforces the locally stored approved-domain list when enabled, blocks suspected phishing domains locally via the offline FUSION-3 AI model when unrestricted, and forwards permitted, uncached DNS queries to the independent Quad9 resolver (dns.quad9.net) over encrypted DNS-over-TLS (port 853) or DNS-over-HTTPS (port 443), temporarily caching answers in memory. If Android Strict Private DNS (custom hostname mode) is active, QALQON disables its VPN and notifies you so web browsing is not blocked. Quad9 receives the domain queries sent to it and your connecting IP address under its own privacy policy: https://quad9.net/privacy/policy/.

With your consent, Advanced mode relays TCP and UDP for selected apps on your device directly to their original destinations. QALQON checks the connection owner, port and IP address. Addresses from filtered DNS answers stay in memory for up to five minutes. QALQON does not decrypt HTTPS or save packet contents.

6. GitHub allowlist downloads

When automatic updates are enabled, QALQON fetches website and protected browser/messenger allowlists (aex-3-14/QALQON-Allowlist) over HTTPS from GitHub's raw content service. GitHub receives standard network metadata (connecting IP address, request URL, and User-Agent). QALQON never sends installed-app inventories, APK bytes, or device file codes in update requests. GitHub privacy statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement.

7. Internal diagnostics, choices, and non-affiliation

The release version writes rotating internal diagnostics locally in app-private storage (error traces and aggregate counters only; denied website domain names are not written to disk in release builds), disables logcat debug output, and provides no log viewer or export feature. You may disable any feature, revoke permissions, clear history in-app, or clear app data / uninstall to remove all local data. QALQON contains no advertising or analytics SDKs and is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9, or GitHub."""
    )

    fun terms(lang: String): String = pick(lang,
        """QALQON Foydalanuvchi kelishuvi — 2.1-versiya

Kuchga kirish sanasi: 2026-yil 2-dekabr
Nashriyotchi: Shoxjahon (aex-3-14)

1. Rozilik va maqsad

Roziman, davom etish tugmasini bosish orqali siz ushbu shartlarga, QALQON Maxfiylik siyosatiga, Uchinchi tomon xizmatlari va eslatmalariga hamda GNU General Public License v3.0 (GPL-3.0) litsenziyasiga rozilik bildirasiz. Agar rozi bo‘lmasangiz, ilovadan foydalanmang. QALQON yordamchi Android xavfsizlik vositasi bo‘lib, qurilma xavfsizligining mutlaq kafolati yoki umumiy maqsadli VPN emas.

2. Himoya qanday ishlaydi va cheklovlar

QALQON APK fayllarning noyob raqamli kodini (SHA-256) ilovaga joylashtirilgan ikkita oflayn ma’lumotlar bazasi — builtin_hashes.txt (Droidware to‘plamidan) va siqilgan apk_hashes.jsonl.gz (MalwareBazaar / abuse.ch) bilan solishtiradi. Rasmiy ilova do‘konlaridan o‘rnatilmagan ilovalar uchun ruxsatlar va cheklangan statik kod ko‘rsatkichlari ham tekshiriladi. Rasmiy do‘kon manbasi ham xavfsizlikni to‘liq isbotlamaydi. O‘rnatish va brauzer manzil satri himoyasi faqat ixtiyoriy Android Accessibility ruxsati yoqilganida ishlaydi hamda o‘rnatishni yakuniy nazorat qilmaydi; ilovalarni o‘chirish faqat Android tasdiq oynasi orqali bajariladi.

Oflayn FUSION-3 AI modeli (ONNX Runtime) Veb-himoyada domen nomlarini ehtimoliy tahlil qiladi; u yordamchi vosita bo‘lib, xavfsiz saytni xato to‘sishi yoki yangi tahdidni o‘tkazib yuborishi mumkin.

3. Ixtiyoriy ruxsatlar

Siz Accessibility, VPN, bildirishnomalar, umumiy fayl kirishi va batareya sozlamalarini ixtiyoriy boshqarasiz. Ilovaning ruxsatlardan foydalanish tartibi Maxfiylik siyosatida bayon etilgan.

4. DNS VPN va uchinchi tomon xizmatlari

Veb-himoya yoqilganda faqat qo‘llab-quvvatlanadigan brauzer va messenjerlarning DNS so‘rovlari oflayn FUSION-3 AI modeli hamda ro‘yxatlar orqali tekshirilib, Quad9 (dns.quad9.net) orqali shifrlanadi. Qat’iy Private DNS yoqilgan bo‘lsa, QALQON saytlar ochilishi uchun DNS VPN’ni to‘xtatadi. QALQON ichki fayl kodini (SHA-256) hisoblab nusxalash imkonini beradi, shunda foydalanuvchi xohlasa uni internetda mustaqil tekshirishi mumkin. QALQON abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas; uchinchi tomon xizmatlari va ma’lumotlari ularning o‘z foydalanish shartlariga bo‘ysunadi.

5. Mas’uliyat

QALQON’dan faqat ruxsatingiz bo‘lgan qurilmalar va fayllarda qonuniy maqsadlarda foydalaning. Muhim qarorlar (o‘chirish, tashqi tekshiruv) oldidan ogohlantirishlarni mustaqil ko‘rib chiqing.

6. Ochiq kod litsenziyasi (GPL-3.0) va alohida ma’lumotlar sharti

QALQON ilovasining manba kodi GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html) shartlari asosida tarqatiladi (Copyright 2026 Shoxjahon / aex-3-14, manba: https://github.com/aex-3-14/QALQON-app).

Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission. Ushbu ma’lumotlar abuse.ch foydalanish shartlariga (Terms of Use) bo‘ysunadi; ular CC0 emas va GPL-3.0 litsenziyasi ostida emas. Droidware (CC BY 4.0), Mozilla Public Suffix List (MPL-2.0), FUSION-3 o‘qitish to‘plamlari (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) va ONNX Runtime (MIT) ham o‘z litsenziyalari ostida qoladi. O‘rnatish oynasini bekor qilish g‘oyasi uchun APK Qo‘riqchi’ga alohida rahmat! Ilova qonunchilik ruxsat etgan darajada «boricha» (AS IS), hech qanday kafolatsiz taqdim etiladi.""",
        """QALQON Фойдаланувчи келишуви — 2.1-версия

Кучга кириш санаси: 2026 йил 2 декабрь
Нашриётчи: Shoxjahon (aex-3-14)

1. Розилик ва мақсад

Розиман, давом этиш тугмасини босиш орқали сиз ушбу шартларга, Махфийлик сиёсатига, Учинчи томон хизматлари ва эслатмаларига ҳамда GNU GPL-3.0 лицензиясига розилик билдирасиз. QALQON ёрдамчи хавфсизлик воситаси бўлиб, мутлақ хавфсизлик кафолати ёки умумий VPN эмас.

2. Ҳимоя қандай ишлайди ва чекловлар

QALQON APK файлларнинг ноёб рақамли кодини (SHA-256) илова ичидаги иккита офлайн база — builtin_hashes.txt (Droidware тўпламидан) ва сиқилган apk_hashes.jsonl.gz (MalwareBazaar / abuse.ch) билан солиштиради. Расмий дўконлардан ўрнатилмаган иловалар учун рухсатлар ва чекланган код кўрсаткичлари ҳам текширилади. Ўрнатиш ва браузер манзил сатри ҳимояси фақат ихтиёрий Accessibility ёқилганида ишлайди. Офлайн FUSION-3 AI модели (ONNX Runtime) веб-ҳимояда доменларни эҳтимолий баҳолайди ва мутлақ кафолат бермайди.

3. Ихтиёрий рухсатлар

Сиз Accessibility, VPN, билдиришномалар ва файл рухсатларини ихтиёрий бошқарасиз.

4. DNS VPN ва учинчи томон хизматлари

Веб-ҳимоя ёқилганда браузер ва мессенжерларнинг DNS сўровлари офлайн FUSION-3 AI модели билан текширилиб, Quad9 орқали шифрланади. QALQON файлнинг ноёб кодини қурилмада ҳисоблайди ва нусхалаш имконини беради. QALQON abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас.

5. Лицензия (GPL-3.0) ва алоҳида маълумотлар шарти

QALQON дастур коди GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html) асосида тарқатилади (Copyright 2026 Shoxjahon / aex-3-14, https://github.com/aex-3-14/QALQON-app).

Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission. Ушбу маълумотлар abuse.ch фойдаланиш шартларига бўйсунади; улар CC0 ёки GPL-3.0 остида эмас. Droidware, FUSION-3 маълумотлар тўпламлари (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), Mozilla PSL (MPL-2.0) ва ONNX Runtime (MIT) ўз лицензиялари остида қолади. Ўрнатишни бекор қилиш ғояси учун APK Qo‘riqchi’га раҳмат!""",
        """Пользовательское соглашение QALQON — Версия 2.1

Дата вступления в силу: 2 декабря 2026 г.
Издатель: Shoxjahon (aex-3-14)

1. Принятие условий и назначение

Выбирая «Согласен, продолжить», вы принимаете настоящие условия, Политику конфиденциальности, Условия сторонних сервисов, Уведомления о третьих сторонах и лицензию GNU General Public License v3.0 (GPL-3.0). QALQON — вспомогательная утилита безопасности Android, не являющаяся полной гарантией защиты или VPN общего назначения.

2. Как работает защита и ограничения

QALQON сверяет уникальные цифровые коды APK (SHA-256) со встроенными офлайн-базами угроз: builtin_hashes.txt (из датасета Droidware) и сжатым файлом apk_hashes.jsonl.gz (MalwareBazaar / abuse.ch). Для приложений не из официальных магазинов также проверяются разрешения и ограниченные паттерны кода. Официальный магазин не гарантирует абсолютную безопасность. Защита установки и адресной строки браузера работает только при добровольном включении Accessibility. Офлайн AI-модель FUSION-3 (ONNX Runtime) оценивает домены в веб-защите вероятностно и не даёт абсолютной гарантии.

3. Необязательные разрешения

Вы управляете разрешениями Accessibility, VPN, уведомлений и доступа к файлам добровольно.

4. DNS VPN и сторонние сервисы

При включении веб-защиты DNS-запросы поддерживаемых браузеров и мессенджеров локально проверяются моделью FUSION-3 и списками, а затем шифруются и направляются в Quad9 (dns.quad9.net). При активном строгом Private DNS Android QALQON отключает свой VPN во избежание сбоя загрузки сайтов. QALQON вычисляет цифровой код файла (SHA-256) локально, чтобы вы при желании могли вручную проверить его на любом внешнем ресурсе. QALQON не аффилирован с abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 или GitHub.

5. Лицензия (GPL-3.0) и особые условия данных

Исходный код QALQON распространяется по лицензии GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html), Copyright 2026 Shoxjahon (aex-3-14), https://github.com/aex-3-14/QALQON-app.

Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission. Эти данные регулируются Условиями использования abuse.ch, не являются CC0 и не покрываются GPL-3.0. Датасеты обучения FUSION-3 (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), Mozilla PSL (MPL-2.0) и ONNX Runtime (MIT) сохраняют свои лицензии. Отдельная благодарность проекту APK Qo‘riqchi за идею отмены установки! Программа предоставляется «как есть» (AS IS) без каких-либо гарантий.""",
        """QALQON User Agreement — Version 2.1

Effective date: 2 December 2026
Publisher: Shoxjahon (aex-3-14)

1. Acceptance and purpose

By selecting Agree and continue, you agree to these terms and acknowledge the QALQON Privacy Policy, Third-Party Services, Third-Party Notices, and the GNU General Public License v3.0 (GPL-3.0). QALQON is an assistive Android security utility and is not a guarantee of device safety or a general-purpose VPN.

2. How protection works and its limits

QALQON compares APK unique digital file codes (SHA-256) against two built-in offline threat databases: builtin_hashes.txt (derived from the Droidware dataset) and compressed apk_hashes.jsonl.gz (incorporating APK SHA-256 indicators courtesy of abuse.ch MalwareBazaar). For apps outside official app stores, QALQON may also check permissions and limited static code indicators. Official app store provenance does not certify safety. The installation and browser address-bar guard requires optional Accessibility permission and is best-effort; uninstall actions use Android's own confirmation prompt.

The built-in offline FUSION-3 AI model (powered by ONNX Runtime) provides probabilistic domain phishing assessment in Website Protection; neither a warning/block nor a safe result is a 100% guarantee.

3. Optional permissions

You choose whether to grant Accessibility, VPN, notifications, and optional file access.

4. DNS VPN and third-party services

When Website Protection is enabled, DNS queries from supported browsers and messengers are screened locally (via the approved-domain list or offline FUSION-3 AI shield) and permitted queries are routed to Quad9 (dns.quad9.net) over encrypted DoT/DoH. If Android Strict Private DNS is active, QALQON stops its VPN so websites keep loading. QALQON can compute a file's unique code (SHA-256) locally so you can copy and search it manually online if you wish. QALQON is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9, or GitHub.

5. Open-source license (GPL-3.0) and data terms

QALQON source code is licensed under the GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html), Copyright (C) 2026 Shoxjahon (aex-3-14), https://github.com/aex-3-14/QALQON-app.

Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission. That data remains subject to the abuse.ch Terms of Use and is NOT licensed as CC0 or covered by GPL-3.0. Bundled datasets (Droidware CC BY 4.0, Mozilla PSL MPL-2.0, FUSION-3 datasets under CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) and ONNX Runtime (MIT) remain subject to their respective licenses. Special thanks to APK Qo‘riqchi for the installation cancellation idea. QALQON is provided AS IS without warranty to the extent permitted by applicable law."""
    )

    fun license(lang: String): String = pick(lang,
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Asl manba: https://github.com/aex-3-14/QALQON-app

QALQON dasturiy kodi GNU General Public License 3-versiyasi (GPL-3.0) shartlari asosida erkin va ochiq kodli dastur sifatida tarqatiladi. Siz dasturni GPL-3.0 shartlariga muvofiq ishlatishingiz, o‘zgartirishingiz va tarqatishingiz mumkin. Dastur «boricha» (AS IS), hech qanday kafolatsiz taqdim etiladi.

Muhim eslatma: Ilova reliziga kiritilgan MalwareBazaar (abuse.ch) tahdid ma’lumotlari GPL-3.0 litsenziyasiga kirmaydi, CC0 emas va alohida abuse.ch foydalanish shartlariga bo‘ysunadi. Droidware (CC BY 4.0), Mozilla Public Suffix List (MPL-2.0), FUSION-3 model ma’lumotlar to‘plamlari (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) hamda ONNX Runtime (MIT) ham o‘z litsenziyalari ostida qoladi.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Манба: https://github.com/aex-3-14/QALQON-app

QALQON дастур коди GNU General Public License 3-версияси (GPL-3.0) шартлари асосида тарқатилади. Дастур «борича» (AS IS), ҳеч қандай кафолатсиз тақдим этилади.

Эслатма: Илова релизига киритилган MalwareBazaar (abuse.ch) маълумотлари GPL-3.0 лицензиясига кирмайди, CC0 эмас ва abuse.ch фойдаланиш шартларига бўйсунади. Droidware (CC BY 4.0), Mozilla PSL (MPL-2.0), FUSION-3 тўпламлари ва ONNX Runtime (MIT) ўз лицензиялари остида қолади.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Исходный код: https://github.com/aex-3-14/QALQON-app

Исходный код QALQON распространяется как свободное программное обеспечение на условиях GNU General Public License версии 3 (GPL-3.0). Программа поставляется «как есть» (AS IS) без каких-либо гарантий.

Важное примечание: набор данных об угрозах MalwareBazaar (abuse.ch), включённый в релизы приложения, не покрывается лицензией GPL-3.0, не является CC0 и регулируется Условиями использования abuse.ch. Датасеты Droidware (CC BY 4.0), Mozilla PSL (MPL-2.0), источники FUSION-3 (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska) и ONNX Runtime (MIT) сохраняют свои лицензии.""",
        """GNU General Public License v3.0 (GPL-3.0)
https://www.gnu.org/licenses/gpl-3.0.html

Copyright (C) 2026 Shoxjahon (aex-3-14)
Original source: https://github.com/aex-3-14/QALQON-app

QALQON application source code is free software licensed under the GNU General Public License version 3 (GPL-3.0). You may use, modify, and redistribute the code under the terms of the GPL-3.0. This program is distributed WITHOUT ANY WARRANTY to the extent permitted by applicable law.

Important data & library notice: MalwareBazaar (abuse.ch) threat hash data bundled inside app releases is NOT covered by GPL-3.0, is NOT licensed as CC0, and remains subject to the abuse.ch Terms of Use. Droidware (CC BY 4.0), Mozilla PSL (MPL-2.0), FUSION-3 training datasets (CC BY 4.0 / CC BY 3.0 / MIT / CERT Polska), and ONNX Runtime (MIT) remain subject to their respective licenses."""
    )

    fun thirdPartyServices(lang: String): String = pick(lang,
        """Uchinchi tomon xizmatlari

QALQON mustaqil xavfsizlik ilovasi bo‘lib, abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 yoki GitHub bilan bog‘liq emas, ular tomonidan homiylik qilinmaydi va ma’qullanmaydi.

Uchinchi tomon xizmatlari ularning o‘z foydalanish shartlariga bo‘ysunadi. Zararli ilova kodlari bazalari (Droidware va MalwareBazaar) hamda FUSION-3 AI modeli ilova ichida oflayn saqlanadi va tarmoq so‘rovlarini yubormaydi.

1. Quad9 DNS (https://quad9.net)
• Maqsad: Veb-himoya yoqilganda brauzer va messenjerlarning ruxsat etilgan DNS so‘rovlarini shifrlangan holda (dns.quad9.net) qayta ishlash.
• Maxfiylik siyosati: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Maqsad: Ruxsat etilgan saytlar va himoyalanadigan brauzer/messenjer ilovalari ro‘yxatlarini HTTPS orqali yuklab olish. APK fayllar yoki fayl kodlari yuborilmaydi.
• Maxfiylik bayonoti: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Учинчи томон хизматлари

QALQON мустақил хавфсизлик иловаси бўлиб, abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 ёки GitHub билан боғлиқ эмас. Зарарли илова базалари (Droidware ва MalwareBazaar) ҳамда FUSION-3 AI модели илова ичида офлайн сақланади ва интернетга уланмайди.

1. Quad9 DNS (https://quad9.net)
• Мақсад: Веб-ҳимоя ёқилганда браузер ва мессенжерларнинг DNS сўровларини шифрланган ҳолда қайта ишлаш.
• Махфийлик сиёсати: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Мақсад: Рухсат этилган сайт ва илова рўйхатларини юклаб олиш.
• Махфийлик баёноти: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Сторонние сервисы

QALQON является независимым приложением безопасности и не аффилирован с abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9 или GitHub. Базы угроз (Droidware и MalwareBazaar) и AI-модель FUSION-3 встроены офлайн в приложение и не обращаются к внешним серверам.

1. Quad9 DNS (https://quad9.net)
• Назначение: шифрованное разрешение разрешённых DNS-запросов браузеров и мессенджеров при включённой веб-защите.
• Политика конфиденциальности: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Назначение: загрузка списков разрешённых доменов и поддерживаемых приложений по HTTPS. APK-файлы и цифровые коды файлов не передаются.
• Заявление о конфиденциальности: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement""",
        """Third-party services

QALQON is an independent security application and is not affiliated with, sponsored by, or endorsed by abuse.ch, Spamhaus Technology, Microsoft / ONNX Runtime, Quad9, or GitHub. Threat hash databases (Droidware and MalwareBazaar) and the FUSION-3 AI phishing model are bundled offline inside app releases and make no network requests.

1. Quad9 DNS (https://quad9.net)
• Purpose: Encrypted DNS resolution (dns.quad9.net) for supported browsers and messengers when Website Protection is enabled.
• Privacy Policy: https://quad9.net/privacy/policy/

2. GitHub Raw Content (https://github.com/aex-3-14/QALQON-Allowlist)
• Purpose: HTTPS delivery of website and supported-app allowlists. No APK files or device file codes are uploaded.
• Privacy Statement: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement"""
    )

    fun thirdPartyNotices(lang: String): String = pick(lang,
        """Uchinchi tomon eslatmalari va litsenziyalar

1. Ichki zararli kodlar to‘plami — Droidware Android Malware Dataset (2-versiya)
• Manba: https://data.mendeley.com/datasets/x7sb4g2kkv/2
• DOI: 10.17632/x7sb4g2kkv.2 (Nashr etilgan: 2026-yil 5-may)
• Mualliflar: Arvind Prasad, Sumit Kumar (Cybersecurity Lab, GLA University)
• Litsenziya: Creative Commons Attribution 4.0 International (CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/)
• Tavsif va moslashtirish: Droidware — 265 423 ta Android ilova namunasini (140 722 ta xavfsiz va 124 701 ta zararli, 68 ta xususiyat) o‘z ichiga olgan to‘plam. QALQON’ning builtin_hashes.txt fayli ushbu to‘plamdagi zararli ilovalarning 124 685 ta noyob SHA-256 kodlaridan tuzilgan va CC BY 4.0 litsenziyasi ostida qoladi (GPL-3.0 emas).

2. Ichki siqilgan tahdidlar bazasi — MalwareBazaar (abuse.ch)
• Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.
• Eslatma: Ushbu ma’lumotlar abuse.ch foydalanish shartlariga (Terms of Use) bo‘ysunadi; ular CC0 emas va QALQON’ning GPL-3.0 litsenziyasi bilan qamrab olinmaydi. Ma’lumotlar faqat rasmiy ilova relizi ichida saqlanadi va ochiq repozitoriyda tarqatilmaydi.

3. Oflayn AI firibgarlik modeli (FUSION-3) — o‘qitish va ishga tushirish to‘plamlari
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy va Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, Phishing.Database Contributors).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

4. Alohida minnatdorchilik — APK Qo‘riqchi
• QALQON’dagi o‘rnatish oynasini bekor qilish g‘oyasi uchun APK Qo‘riqchi loyihasiga minnatdorchilik bildiriladi.

5. Ochiq kodli kutubxonalar
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

6. Ilova litsenziyasi — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Учинчи томон эслатмалари ва лицензиялар

1. Ички зарарли кодлар тўплами — Droidware Android Malware Dataset (2-версия)
• Манба: https://data.mendeley.com/datasets/x7sb4g2kkv/2
• DOI: 10.17632/x7sb4g2kkv.2 (Нашр санаси: 2026 йил 5 май)
• Муаллифлар: Arvind Prasad, Sumit Kumar (Cybersecurity Lab, GLA University)
• Лицензия: Creative Commons Attribution 4.0 International (CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/)
• Тавсиф ва мослаштириш: Droidware — 265 423 та Android илова намунасини (140 722 та хавфсиз ва 124 701 та зарарли, 68 та хусусият) ўз ичига олган тўплам. QALQON’нинг builtin_hashes.txt файли ушбу тўпламдаги зарарли иловаларнинг 124 685 та ноёб SHA-256 кодларидан тузилган ва CC BY 4.0 остида қолади (GPL-3.0 эмас).

2. Ички сиқилган таҳдидлар базаси — MalwareBazaar (abuse.ch)
• Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.
• Эслатма: Ушбу маълумотлар abuse.ch фойдаланиш шартларига бўйсунади; улар CC0 эмас ва GPL-3.0 лицензияси остида эмас.

3. Офлайн AI фирибгарлик модели (FUSION-3) — маълумотлар тўпламлари
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy ва Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, MPL-2.0.

4. Алоҳида миннатдорчилик — APK Qo‘riqchi
• Ўрнатишни бекор қилиш ғояси учун APK Qo‘riqchi лойиҳасига миннатдорчилик билдирилади.

5. Очиқ кодли кутубхоналар
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

6. Илова лицензияси — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Уведомления о третьих сторонах и лицензиях

1. Встроенный набор индикаторов — Droidware Android Malware Dataset (Версия 2)
• Источник: https://data.mendeley.com/datasets/x7sb4g2kkv/2
• DOI: 10.17632/x7sb4g2kkv.2 (Опубликован: 5 мая 2026 г.)
• Авторы: Arvind Prasad, Sumit Kumar (Cybersecurity Lab, GLA University)
• Лицензия: Creative Commons Attribution 4.0 International (CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/)
• Описание и адаптация: Droidware содержит 265 423 образца Android-приложений (140 722 безопасных и 124 701 вредоносное, 68 признаков). Встроенный файл builtin_hashes.txt содержит 124 685 уникальных SHA-256 кодов вредоносных приложений из этого датасета и регулируется лицензией CC BY 4.0 (не GPL-3.0).

2. Встроенная сжатая база угроз — MalwareBazaar (abuse.ch)
• Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.
• Примечание: эти данные регулируются Условиями использования abuse.ch, не распространяются под CC0 и не покрываются лицензией GPL-3.0. Набор данных распространяется только внутри официальных релизов приложения.

3. Офлайн AI-модель защиты от фишинга (FUSION-3) — датасеты
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy и Phishing.Database Contributors (лицензия MIT; Copyright (c) 2018-2025).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), Политика использования данных CERT Polska.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), лицензия MIT.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), лицензия MIT.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

4. Особая благодарность — APK Qo‘riqchi
• Благодарность проекту APK Qo‘riqchi за идею отмены нежелательной установки.

5. Библиотеки с открытым исходным кодом
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

6. Лицензия приложения — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app""",
        """Third-Party Notices and Licenses

1. Built-in Threat Hash Dataset — Droidware Android Malware Dataset (Version 2)
• Source: https://data.mendeley.com/datasets/x7sb4g2kkv/2
• DOI: 10.17632/x7sb4g2kkv.2 (Published: 5 May 2026)
• Contributors: Arvind Prasad, Sumit Kumar (Cybersecurity Lab, GLA University)
• License: Creative Commons Attribution 4.0 International (CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/)
• Description & adaptation: Droidware contains 265,423 Android app instances (140,722 benign and 124,701 malicious) described by 68 features and uniquely identified by SHA-256. QALQON's builtin_hashes.txt contains 124,685 unique malicious SHA-256 hashes extracted and deduplicated from Droidware V2 and remains governed by CC BY 4.0 (not GPL-3.0).

2. Built-in Compressed Threat Database — MalwareBazaar (abuse.ch)
• Malware hash data courtesy of abuse.ch MalwareBazaar (https://bazaar.abuse.ch), provided in collaboration with Spamhaus Technology. Used with permission.
• Terms notice: This data remains subject to the abuse.ch Terms of Use. It is NOT licensed as CC0 and is NOT covered by QALQON's GPL-3.0 license. It is bundled strictly inside official app releases and excluded from public source repositories.

3. Offline AI Phishing Model (FUSION-3) — Training & Runtime Datasets
• PhiUSIIL Phishing URL Dataset — Arvind Prasad & Shalini Chandra (UCI ML Repository), CC BY 4.0.
• Phishing.Database ACTIVE — Mitchell Krog, Nissar Chababy, and Phishing.Database Contributors (MIT License; Copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy, Phishing.Database Contributors).
• Majestic Million — Majestic-12 Ltd, CC BY 3.0.
• Chrome UX Report (CrUX) Top Origins — Google LLC (zakird/crux-top-lists), CC BY 4.0.
• CERT Polska Warning List — NASK / CSIRT NASK (hole.cert.pl), CERT Polska Data Usage Policy.
• anudeepND/whitelist — anudeepND (https://github.com/anudeepND/whitelist), MIT License.
• v2fly/domain-list-community — v2fly Contributors (https://github.com/v2fly/domain-list-community), MIT License.
• Mozilla Public Suffix List (psl_rules.json.gz) — Mozilla Foundation & PSL Contributors, Mozilla Public License 2.0 (MPL-2.0).

4. Special Acknowledgments — APK Qo‘riqchi
• Special thanks to APK Qo‘riqchi for the installation cancellation idea.

5. Open-Source Libraries
• AndroidX (Activity, Core, WorkManager) — Apache License 2.0
• Kotlin Standard Library — Apache License 2.0
• OkHttp (Square) — Apache License 2.0
• ONNX Runtime Android (Microsoft Corporation) — MIT License

6. Application License — GNU General Public License v3.0 (GPL-3.0)
• https://www.gnu.org/licenses/gpl-3.0.html
• Copyright (C) 2026 Shoxjahon (aex-3-14)
• Original source: https://github.com/aex-3-14/QALQON-app"""
    )
}
