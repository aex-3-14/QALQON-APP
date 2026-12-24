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
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.ui.MainActivity

object Notifier {
    const val CHANNEL = "security_events"
    const val STATUS_ID = 3
    private const val STATUS_CHANNEL = "qalqon_protection_status"
    const val PAUSED_ID = 4
    const val THREAT_ID = 5
    const val AI_BLOCK_ID = 6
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
        if (!Prefs.accepted(c)) return
        if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) return
        setup(c)
        val status = ProtectionStatus.inspect(c)
        val lang = Prefs.language(c)
        val aiEnabled = Prefs.aiPhishingProtection(c)
        val vpnWasEnabled = Prefs.vpnWasEnabled(c)
        val (message, destination) = when (status.reason) {
            ShieldPolicy.Reason.PAUSED -> when (lang) {
                "ru" -> "Защита временно приостановлена"
                "uzc" -> "Ҳимоя вақтинча тўхтатилган"
                "en" -> "Protection temporarily paused"
                else -> "Himoya vaqtincha to‘xtatilgan"
            } to "home"
            ShieldPolicy.Reason.PRIVATE_DNS_CONFLICT -> when (lang) {
                "ru" -> "Включён Private DNS · нажмите для настройки"
                "uzc" -> "Private DNS фаол · созлаш учун босинг"
                "en" -> "Private DNS active · tap to fix"
                else -> "Private DNS faol · sozlash uchun bosing"
            } to "dns"
            ShieldPolicy.Reason.VPN_WAITING -> when (lang) {
                "ru" -> "Ожидание сети · подключится автоматически"
                "uzc" -> "Интернет кутилмоқда · автоматик уланади"
                "en" -> "Waiting for internet · connects automatically"
                else -> "Internet kutilmoqda · avtomatik ulanadi"
            } to "home"
            ShieldPolicy.Reason.AI_UNAVAILABLE -> when (lang) {
                "ru" -> "Веб-защита активна · офлайн AI недоступен"
                "uzc" -> "Веб-ҳимоя фаол · офлайн AI мавжуд эмас"
                "en" -> "Website protection active · offline AI unavailable"
                else -> "Veb-himoya faol · oflayn AI mavjud emas"
            } to "dns"
            ShieldPolicy.Reason.PROTECTED -> when {
                status.browserGuardConnected -> when (lang) {
                    "ru" -> "Веб-защита активна · предупреждения в браузере вкл."
                    "uzc" -> "Веб-ҳимоя фаол · браузер огоҳлантириши ёқиқ"
                    "en" -> "Website protection active · browser guard on"
                    else -> "Veb-himoya faol · brauzer ogohlantirishi yoqiq"
                }
                aiEnabled -> when (lang) {
                    "ru" -> "Веб-защита активна · офлайн AI работает"
                    "uzc" -> "Веб-ҳимоя фаол · офлайн AI ишлаяпти"
                    "en" -> "Website protection active · offline AI active"
                    else -> "Veb-himoya faol · oflayn AI ishlayapti"
                }
                else -> when (lang) {
                    "ru" -> "Веб-защита активна"
                    "uzc" -> "Веб-ҳимоя фаол"
                    "en" -> "Website protection active"
                    else -> "Veb-himoya faol"
                }
            } to "home"
            ShieldPolicy.Reason.VPN_OFF -> if (vpnWasEnabled) {
                when (lang) {
                    "ru" -> "Защита сайтов выключена · нажмите, чтобы включить"
                    "uzc" -> "Сайт ҳимояси ўчиқ · ёқиш учун босинг"
                    "en" -> "Website protection is off · tap to turn it back on"
                    else -> "Sayt himoyasi o‘chiq · qayta yoqish uchun bosing"
                } to "dns"
            } else {
                when (lang) {
                    "ru" -> "Защита сайтов выключена"
                    "uzc" -> "Сайт ҳимояси ўчиқ"
                    "en" -> "Website protection is off"
                    else -> "Sayt himoyasi o‘chiq"
                } to "home"
            }
        }
        val title = "QALQON • " + when (lang) {
            "ru" -> "Состояние защиты"
            "uzc" -> "Ҳимоя ҳолати"
            "en" -> "Protection status"
            else -> "Himoya holati"
        }
        val signature = "$lang|${status.reason}|${status.browserGuardConnected}|$aiEnabled|$vpnWasEnabled|$title|$message"
        if (signature == lastStatusSignature) return
        val click = PendingIntent.getActivity(
            c,
            77,
            Intent(c, MainActivity::class.java).apply {
                putExtra("qalqon_destination", destination)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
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
