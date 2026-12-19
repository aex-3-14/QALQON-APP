package uz.qalqon.app.security

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.work.WorkManager
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.History
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.ThreatUpdater
import uz.qalqon.app.vpn.Quad9VpnService

/** A temporary, user-requested pause. The Android OS may delay its alarm or
 * restrict re-starting VPN foreground services from the background.
 */
object PauseControl {
    private const val LOCAL = "qalqon_pause"
    private fun p(c: Context) = c.getSharedPreferences(LOCAL, Context.MODE_PRIVATE)
    private fun alarmIntent(c: Context) = PendingIntent.getBroadcast(c, 42,
        Intent(c, ResumeReceiver::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    fun pause(c: Context, minutes: Int) {
        require(minutes == 5 || minutes == 10 || minutes == 15)
        val until = System.currentTimeMillis() + minutes * 60_000L
        // Remember user VPN intent separately; stopService does not revoke VPN consent.
        p(c).edit().putBoolean("restore_vpn", Prefs.vpnAllowed(c)).commit()
        Prefs.setPauseUntil(c, until)
        // STOP would erase the user's VPN preference. PAUSE explicitly shuts
        // the active tunnel down while preserving the intent to restore it.
        try {
            c.startService(Intent(c, Quad9VpnService::class.java)
                .setAction(Quad9VpnService.ACTION_PAUSE))
        } catch (e: Exception) {
            DebugLog.error(c, "Pause", "Explicit VPN pause command failed", e)
            c.stopService(Intent(c, Quad9VpnService::class.java))
        }
        val work = WorkManager.getInstance(c.applicationContext)
        work.cancelUniqueWork(ManualScanWorker.UNIQUE)
        work.cancelUniqueWork(PostInstallScanWorker.UNIQUE)
        work.cancelUniqueWork("qalqon_app_scan_12h")
        work.cancelUniqueWork("qalqon_app_scan_once")
        work.cancelUniqueWork(ThreatUpdater.LEGACY_WEEKLY_SYNC_WORK)
        work.cancelUniqueWork("qalqon_threat_update_24h")
        work.cancelUniqueWork("qalqon_threat_update_first")
        work.cancelUniqueWork("qalqon_threat_update_first_v062")
        work.cancelUniqueWork(ThreatUpdater.ALLOWLIST_INITIAL)
        work.cancelUniqueWork(ThreatUpdater.ALLOWLIST_PERIODIC)
        work.cancelUniqueWork(ThreatUpdater.ALLOWLIST_OFFLINE_RETRY)
        work.cancelUniqueWork(ThreatUpdater.LEGACY_ALLOWLIST_PERIODIC_24H)
        schedule(c, until)
        Notifier.show(c,
            LocalText.of(c, "QALQON vaqtincha to‘xtadi", "QALQON вақтинча тўхтади",
                "QALQON на паузе", "QALQON paused"),
            LocalText.of(c, "Tekshiruv, sayt va o‘rnatish himoyasi $minutes daqiqaga to‘xtadi.",
                "Текширув, сайт ва ўрнатиш ҳимояси $minutes дақиқага тўхтади.",
                "Все виды защиты приостановлены на $minutes мин.",
                "Scanning, website filtering and installation guard paused for $minutes minutes."),
            Notifier.PAUSED_ID, ongoing = true)
        History.append(c, "Scanning and website protection", "PAUSED", "Paused for $minutes minutes")
        Notifier.updateStatus(c)
    }

    fun schedule(c: Context, until: Long = Prefs.pauseUntil(c)) {
        if (until <= System.currentTimeMillis()) return
        val manager = c.getSystemService(AlarmManager::class.java)
        val pending = alarmIntent(c)
        try {
            if (Build.VERSION.SDK_INT < 31 || manager.canScheduleExactAlarms())
                manager.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, pending)
            else manager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, pending)
        } catch (e: SecurityException) {
            manager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, pending)
        }
    }

    fun resume(c: Context) {
        val wasPaused = Prefs.pauseUntil(c) != 0L
        Prefs.setPauseUntil(c, 0)
        c.getSystemService(AlarmManager::class.java).cancel(alarmIntent(c))
        Notifier.cancel(c, Notifier.PAUSED_ID)
        if (wasPaused) {
            BackgroundScanJob.schedule(c)
            if (PostInstallQueue.isNotEmpty(c) && Prefs.accepted(c) && Prefs.isOnboarded(c) && Prefs.backgroundScan(c)) {
                PostInstallScanWorker.enqueue(c)
            }
            ThreatUpdater.schedule(c)
            if (p(c).getBoolean("restore_vpn", false) && Prefs.vpnAllowed(c)) {
                // Only restore an already-authorized VPN. Android may deny background
                // foreground-service launch, so failure is logged and shown to the user.
                try {
                    if (VpnService.prepare(c) == null) {
                        ContextCompat.startForegroundService(c,
                            Intent(c, Quad9VpnService::class.java).setAction(Quad9VpnService.ACTION_START))
                    } else {
                        Prefs.setVpnAllowed(c, false)
                        Notifier.show(c,
                            LocalText.of(c, "QALQON VPN ruxsati kerak", "QALQON VPN рухсати керак",
                                "Требуется разрешение VPN QALQON", "QALQON VPN permission needed"),
                            LocalText.of(c, "Saytlar himoyasini qayta yoqish uchun QALQONni oching.",
                                "Сайтлар ҳимоясини қайта ёқиш учун QALQONни очинг.",
                                "Откройте QALQON, чтобы снова включить защиту сайтов.",
                                "Open QALQON to re-enable website protection."),
                            Notifier.THREAT_ID)
                    }
                } catch (e: Exception) {
                    DebugLog.error(c, "Pause", "Android restricted automatic VPN restart", e)
                    Notifier.show(c,
                        LocalText.of(c, "QALQON VPN qayta yoqilishi kerak", "QALQON VPN қайта ёқилиши керак",
                            "Нужно перезапустить VPN QALQON", "QALQON VPN restart needed"),
                        LocalText.of(c, "Quad9 saytlar himoyasini qayta yoqish uchun QALQONni oching.",
                            "Quad9 сайтлар ҳимоясини қайта ёқиш учун QALQONни очинг.",
                            "Откройте QALQON, чтобы перезапустить защиту сайтов Quad9.",
                            "Open QALQON to restart Quad9 website protection."),
                        Notifier.THREAT_ID)
                }
            }
            History.append(c, "Scanning and website protection", "RESUMED", "Temporary pause ended")
        }
        p(c).edit().remove("restore_vpn").apply()
        Notifier.updateStatus(c)
    }

    fun resumeIfExpired(c: Context) {
        val until = Prefs.pauseUntil(c)
        if (until > 0 && until <= System.currentTimeMillis()) resume(c)
    }
}

class ResumeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val remaining = Prefs.pauseUntil(context) - System.currentTimeMillis()
        // Allow a small tolerance for inexact/early AlarmManager wakeups so Doze does not
        // defer resumption by another 9-15 minutes.
        if (remaining > 5_000L) {
            PauseControl.schedule(context)
            return
        }
        if (Prefs.pauseUntil(context) > 0L) PauseControl.resume(context)
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action
        if (action !in setOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) return
        if (Prefs.isPaused(context)) {
            PauseControl.schedule(context)
            Notifier.show(context,
                LocalText.of(context, "QALQON vaqtincha to‘xtadi", "QALQON вақтинча тўхтади",
                    "QALQON на паузе", "QALQON paused"),
                LocalText.of(context, "Himoya vaqtincha to‘xtatilgan", "Ҳимоя вақтинча тўхтатилган",
                    "Защита временно приостановлена", "Protection temporarily paused"),
                Notifier.PAUSED_ID, true)
        } else {
            PauseControl.resumeIfExpired(context)
            BackgroundScanJob.schedule(context)
            if (Prefs.accepted(context) && Prefs.isOnboarded(context) &&
                !Prefs.isPaused(context) && Prefs.backgroundScan(context)) {
                PostInstallScanWorker.enqueue(context, bootReconcile = true)
            }
            ThreatUpdater.schedule(context)
            if (Prefs.accepted(context) && Prefs.vpnAllowed(context) && !Prefs.isPaused(context)) {
                try {
                    if (VpnService.prepare(context) == null) {
                        ContextCompat.startForegroundService(
                            context,
                            Intent(context, Quad9VpnService::class.java).setAction(Quad9VpnService.ACTION_START)
                        )
                        DebugLog.info(context, "Boot", "Auto-started VPN after $action")
                    } else {
                        Prefs.setVpnAllowed(context, false)
                        Notifier.show(context,
                            LocalText.of(context, "QALQON VPN ruxsati kerak", "QALQON VPN рухсати керак",
                                "Требуется разрешение VPN QALQON", "QALQON VPN permission needed"),
                            LocalText.of(context, "Saytlar himoyasini qayta yoqish uchun QALQONni oching.",
                                "Сайтлар ҳимоясини қайта ёқиш учун QALQONни очинг.",
                                "Откройте QALQON, чтобы снова включить защиту сайтов.",
                                "Open QALQON to re-enable website protection."),
                            Notifier.THREAT_ID, destination = "dns")
                    }
                } catch (e: Exception) {
                    DebugLog.error(context, "Boot", "Android restricted automatic VPN start after $action", e)
                    Notifier.show(context,
                        LocalText.of(context, "QALQON VPN qayta yoqilishi kerak", "QALQON VPN қайта ёқилиши керак",
                            "Нужно перезапустить VPN QALQON", "QALQON VPN restart needed"),
                        LocalText.of(context, "Saytlar himoyasini yoqish uchun QALQONni oching.",
                            "Сайтлар ҳимоясини ёқиш учун QALQONни очинг.",
                            "Откройте QALQON, чтобы запустить защиту сайтов.",
                            "Open QALQON to start website protection."),
                        Notifier.THREAT_ID, destination = "dns")
                }
            }
        }
        Notifier.updateStatus(context)
    }
}
