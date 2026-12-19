package uz.qalqon.app.security

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import uz.qalqon.app.R
import uz.qalqon.app.ui.MainActivity

object Notifier {
    const val CHANNEL = "security_events"
    const val STATUS_ID = 3
    private const val STATUS_CHANNEL = "qalqon_protection_status"
    const val PAUSED_ID = 4
    const val THREAT_ID = 5
    const val AI_BLOCK_ID = 6
    const val UNOFFICIAL_UPDATE_ID = 7
    @Volatile private var channelsCreated = false
    @Volatile private var lastStatusSignature: String? = null
    private fun manager(c: Context) = c.getSystemService(NotificationManager::class.java)
    fun setup(c: Context) {
        if (channelsCreated) return
        val mgr = manager(c)
        mgr.createNotificationChannel(NotificationChannel(CHANNEL, "QALQON security", NotificationManager.IMPORTANCE_HIGH))
        mgr.createNotificationChannel(NotificationChannel(STATUS_CHANNEL, "QALQON protection status", NotificationManager.IMPORTANCE_LOW))
        channelsCreated = true
    }
    fun show(c: Context, title: String, message: String, id: Int, ongoing: Boolean = false, destination: String? = null) {
        if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        setup(c)
        val launch = Intent(c, MainActivity::class.java).apply {
            putExtra("qalqon_destination", destination ?: "home")
            flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val intent = PendingIntent.getActivity(c, id, launch,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = Notification.Builder(c, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title).setContentText(message)
            .setStyle(Notification.BigTextStyle().bigText(message))
            .setContentIntent(intent).setOngoing(ongoing).setAutoCancel(!ongoing).build()
        manager(c).notify(id, notification)
    }
    /** Best-effort persistent status; Android may hide or allow dismissal of non-FGS notifications. */
    fun updateStatus(c: Context) {
        if (!uz.qalqon.app.core.Prefs.accepted(c)) return
        if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) return
        setup(c)
        val paused = uz.qalqon.app.core.Prefs.pauseUntil(c) > System.currentTimeMillis()
        val live = uz.qalqon.app.core.Prefs.accepted(c) &&
            uz.qalqon.app.core.Prefs.enabled(c) && !paused && InstallGuardService.connected
        val background = uz.qalqon.app.core.Prefs.backgroundScan(c)
        val status = ProtectionStatus.inspect(c, live, live)
        val level = status.level
        val vpnWaiting = !paused &&
            uz.qalqon.app.core.Prefs.vpnAllowed(c) &&
            uz.qalqon.app.vpn.Quad9VpnService.isWaitingForNetwork
        val websiteDown = !paused && level != ShieldPolicy.Level.RED &&
            uz.qalqon.app.core.Prefs.vpnWasEnabled(c) &&
            !uz.qalqon.app.vpn.Quad9VpnService.isRunning &&
            !vpnWaiting
        val message = if (level == ShieldPolicy.Level.RED) when (uz.qalqon.app.core.Prefs.language(c)) {
            "ru" -> "Обнаружена угроза! Проверьте вредоносные приложения"
            "uzc" -> "Хавф аниқланди! Зарарли иловаларни текширинг"
            "en" -> "Threat detected! Review malicious apps"
            else -> "Xavf aniqlandi! Zararli ilovalarni tekshiring"
        } else if (paused) when (uz.qalqon.app.core.Prefs.language(c)) {
            "ru" -> "Защита временно приостановлена"
            "uzc" -> "Ҳимоя вақтинча тўхтатилган"
            "en" -> "Protection temporarily paused"
            else -> "Himoya vaqtincha to‘xtatilgan"
        } else if (websiteDown) when (uz.qalqon.app.core.Prefs.language(c)) {
            "ru" -> "Защита сайтов выключена · нажмите, чтобы включить"
            "uzc" -> "Сайт ҳимояси ўчиқ · ёқиш учун босинг"
            "en" -> "Website protection is off · tap to turn it back on"
            else -> "Sayt himoyasi o‘chiq · qayta yoqish uchun bosing"
        } else when (status.reason) {
            ProtectionStatus.Reason.ORANGE_FINDINGS -> when (uz.qalqon.app.core.Prefs.language(c)) {
                "ru" -> "Найдены подозрительные приложения · проверьте результаты"
                "uzc" -> "Шубҳали иловалар топилди · натижаларни кўринг"
                "en" -> "Suspicious apps found · review results"
                else -> "Shubhali ilovalar topildi · natijalarni ko‘ring"
            }
            ProtectionStatus.Reason.ORANGE_PENDING_INSTALL -> when (uz.qalqon.app.core.Prefs.language(c)) {
                "ru" -> "Проверяется недавно установленное приложение"
                "uzc" -> "Янги ўрнатилган илова текширилмоқда"
                "en" -> "Checking newly installed app"
                else -> "Yangi o‘rnatilgan ilova tekshirilmoqda"
            }
            ProtectionStatus.Reason.ORANGE_SCAN_NEEDED,
            ProtectionStatus.Reason.ORANGE_DB_UPDATED -> when (uz.qalqon.app.core.Prefs.language(c)) {
                "ru" -> "Требуется проверка приложений"
                "uzc" -> "Иловаларни текшириш талаб этилади"
                "en" -> "App scan needed"
                else -> "Ilovalarni tekshirish kerak"
            }
            ProtectionStatus.Reason.BLUE_PROTECTED -> when (uz.qalqon.app.core.Prefs.language(c)) {
                "ru" -> "Защита активна" + if (background) " · фоновая проверка включена" else ""
                "uzc" -> "Ҳимоя фаол" + if (background) " · фон текшируви ёқилган" else ""
                "en" -> "Protection active" + if (background) " · background scan enabled" else ""
                else -> "Himoya faol" + if (background) " · fon tekshiruvi yoqilgan" else ""
            }
            else -> when (uz.qalqon.app.core.Prefs.language(c)) {
                "ru" -> "Защита установки отключена · проверьте разрешения"
                "uzc" -> "Ўрнатиш ҳимояси ўчиқ · рухсатларни текширинг"
                "en" -> "Installation guard inactive · check permissions"
                else -> "O‘rnatish himoyasi o‘chiq · ruxsatlarni tekshiring"
            }
        }
        val lang = uz.qalqon.app.core.Prefs.language(c)
        val title = "QALQON • " + when (lang) {
            "ru" -> "Состояние защиты"
            "uzc" -> "Ҳимоя ҳолати"
            "en" -> "Protection status"
            else -> "Himoya holati"
        }
        val signature = "$lang|$websiteDown|$vpnWaiting|$title|$message"
        if (signature == lastStatusSignature) return
        val click = PendingIntent.getActivity(c, 77, Intent(c, MainActivity::class.java).apply {
            if (websiteDown) putExtra("qalqon_destination", "dns")
        },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val note = Notification.Builder(c, STATUS_CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(message)
            .setContentIntent(click)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_STATUS)
            .build()
        manager(c).notify(STATUS_ID, note)
        lastStatusSignature = signature
    }
    fun cancel(c: Context, id: Int) {
        if (id == STATUS_ID) lastStatusSignature = null
        manager(c).cancel(id)
    }
}
