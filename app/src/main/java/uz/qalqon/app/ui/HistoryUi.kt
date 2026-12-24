package uz.qalqon.app.ui

import android.app.AlertDialog
import android.text.format.DateUtils
import android.view.Gravity
import android.widget.LinearLayout
import uz.qalqon.app.core.History
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val ALLOWED_VERDICTS = setOf(
    "STARTED", "DNS_WAITING", "DNS_DISABLED", "DNS_ERROR", "ERROR",
    "AI_BLOCKED", "UPDATED", "UPDATE_UNCHANGED", "UPDATE_FAILED",
    "PAUSED", "RESUMED"
)
private val DNS_ALERT_VERDICTS = setOf("DNS_WAITING", "DNS_DISABLED", "DNS_ERROR", "ERROR")
private val ERROR_VERDICTS = setOf("ERROR", "UPDATE_FAILED", "DNS_DISABLED", "DNS_ERROR")
private val SYNC_VERDICTS = setOf("UPDATED", "UPDATE_UNCHANGED", "RESUMED")

/** Local phishing and web-protection activity timeline screen. */
internal fun MainActivity.history(c: LinearLayout) {
    val activity = this
    add(c, l("Nimalar bo‘ldi?", "Нималар бўлди?", "Что произошло?", "What happened?"), 24f, bold = true)
    gap(c, 5)
    add(c, l("Veb-himoya hodisalarining oddiy ro‘yxati.", "Веб-ҳимоя ҳодисаларининг оддий рўйхати.",
        "Простой список событий веб-защиты.", "A simple record of website protection activity."), 13f, muted = true)
    gap(c, 16)

    val timeFormatter = SimpleDateFormat("HH:mm", Locale.getDefault())
    val dateTimeFormatter = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
    val visibleEvents = History.all(this).filter { it.optString("verdict") in ALLOWED_VERDICTS }

    if (visibleEvents.isEmpty()) {
        card(c) {
            add(it, l("Hozircha hodisalar yo‘q", "Ҳозирча ҳодисалар йўқ",
                "Пока нет событий", "No events yet"), 15f, muted = true)
        }
        return
    }

    val isDark = p.bg == 0xFF0A1024.toInt()
    for (event in visibleEvents.take(70)) {
        val kind = event.optString("verdict")
        val source = event.optString("title")
        val detail = event.optString("detail")
        val isListUpdate = kind == "UPDATED" || kind == "UPDATE_UNCHANGED" || kind == "UPDATE_FAILED"
        val isDnsAlert = kind in DNS_ALERT_VERDICTS

        val icon = when {
            kind == "AI_BLOCKED" -> "warning"
            kind in ERROR_VERDICTS || kind == "DNS_WAITING" -> "warning"
            kind in SYNC_VERDICTS -> "sync"
            kind == "STARTED" -> "globe"
            else -> "shield"
        }

        val title = when {
            source == "QALQON VPN browser allowlist" && kind == "UPDATED" -> l(
                "Brauzerlar ro‘yxati yangilandi", "Браузерлар рўйхати янгиланди",
                "Список браузеров обновлён", "Browser list updated"
            )
            source == "QALQON VPN messenger allowlist" && kind == "UPDATED" -> l(
                "Messenjerlar ro‘yxati yangilandi", "Мессенжерлар рўйхати янгиланди",
                "Список мессенджеров обновлён", "Messenger list updated"
            )
            source == "QALQON VPN app allowlist" && kind == "UPDATED" -> l(
                "Himoyalangan ilovalar ro‘yxati yangilandi", "Ҳимояланган иловалар рўйхати янгиланди",
                "Список защищённых приложений обновлён", "Protected apps list updated"
            )
            source == "QALQON DNS allowlist" && kind == "UPDATED" -> l(
                "Saytlar ro‘yxati yangilandi", "Сайтлар рўйхати янгиланди",
                "Список сайтов обновлён", "Website list updated"
            )
            kind == "UPDATED" -> l(
                "Xavfsizlik ro‘yxatlari yangilandi", "Хавфсизлик рўйхатлари янгиланди",
                "Списки безопасности обновлены", "Security lists updated"
            )
            kind == "UPDATE_UNCHANGED" -> l(
                "Yangi yangilanish yo‘q", "Янги янгиланиш йўқ",
                "Новых обновлений нет", "No updates found"
            )
            kind == "UPDATE_FAILED" -> l(
                "Ro‘yxatlarni yangilab bo‘lmadi", "Рўйхатларни янгилаб бўлмади",
                "Не удалось обновить списки", "List update failed"
            )
            kind == "PAUSED" -> l(
                "Himoya vaqtincha to‘xtatildi", "Ҳимоя вақтинча тўхтатилди",
                "Защита приостановлена", "Protection paused"
            )
            kind == "RESUMED" -> l(
                "Himoya qayta ishga tushdi", "Ҳимоя қайта ишга тушди",
                "Защита возобновлена", "Protection resumed"
            )
            kind == "STARTED" -> l(
                "Veb-himoya ishga tushdi", "Веб-ҳимоя ишга тушди",
                "Веб-защита включена", "Web protection started"
            )
            kind == "AI_BLOCKED" -> l(
                "Xavfli sayt to‘sildi", "Хавфли сайт тўсилди",
                "Опасный сайт заблокирован", "Unsafe website blocked"
            )
            kind == "DNS_WAITING" -> l(
                "Internet kutilmoqda", "Интернет кутилмоқда",
                "Ожидание сети", "Waiting for network"
            )
            kind in ERROR_VERDICTS -> l(
                "Veb-himoya holatini tekshiring", "Веб-ҳимоя ҳолатини текширинг",
                "Проверьте веб-защиту", "Check web protection status"
            )
            else -> source.ifBlank { l("Hodisa", "Ҳодиса", "Событие", "Event") }
        }

        val description = when {
            kind == "UPDATE_UNCHANGED" -> l(
                "Himoya ro‘yxatlari tekshirildi, yangi ma’lumot yo‘q.",
                "Ҳимоя рўйхатлари текширилди, янгилик йўқ.",
                "Списки проверены, обновлений нет.",
                "Protection lists are already current."
            )
            kind == "UPDATED" && source == "QALQON VPN browser allowlist" -> l(
                "Himoyalanadigan brauzerlar ro‘yxati yangilandi",
                "Ҳимояланадиган браузерлар рўйхати янгиланди",
                "Обновлён список защищаемых браузеров",
                "Protected browsers list updated"
            )
            kind == "UPDATED" && source == "QALQON VPN messenger allowlist" -> l(
                "Himoyalanadigan messenjerlar ro‘yxati yangilandi",
                "Ҳимояланадиган мессенжерлар рўйхати янгиланди",
                "Обновлён список защищаемых мессенджеров",
                "Protected messengers list updated"
            )
            kind == "UPDATED" && source == "QALQON VPN app allowlist" -> l(
                "Himoyalanadigan brauzer va messenjerlar ro‘yxati yangilandi",
                "Ҳимояланадиган браузер ва мессенжерлар рўйхати янгиланди",
                "Обновлён список защищаемых браузеров и мессенджеров",
                "Protected browsers and messengers list updated"
            )
            kind == "UPDATED" && source == "QALQON DNS allowlist" -> l(
                "Ruxsat etilgan saytlar ro‘yxati yangilandi",
                "Рухсат этилган сайтлар рўйхати янгиланди",
                "Обновлён список разрешённых сайтов",
                "Approved website list updated"
            )
            kind == "UPDATED" -> l(
                "Himoya ro‘yxatlari yangilandi", "Ҳимоя рўйхатлари янгиланди",
                "Списки защиты обновлены", "Protection lists updated"
            )
            kind == "UPDATE_FAILED" -> if (detail.contains("HTTP 404") || detail.contains("HTTP 410")) {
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
            kind == "STARTED" -> l(
                "Saytlar himoyasi yoqildi", "Сайтлар ҳимояси ёқилди",
                "Защита сайтов запущена", "Website protection started"
            )
            kind == "AI_BLOCKED" -> l(
                "Firibgarlikka o‘xshash manzil oflayn AI orqali to‘sildi",
                "Фирибгарликка ўхшаш манзил офлайн AI орқали тўсилди",
                "Подозрительный сайт заблокирован офлайн AI-защитой",
                "Suspected phishing domain blocked locally by offline AI"
            )
            kind == "DNS_WAITING" -> l(
                "Quad9 ga ulanib bo‘lmadi; tarmoq qaytganda avtomatik ulanadi",
                "Quad9 га уланиб бўлмади; тармоқ қайтганда автоматик уланади",
                "Quad9 недоступен; подключение восстановится при смене сети",
                "Quad9 unreachable; will reconnect automatically on network change"
            )
            kind == "PAUSED" -> l(
                "Sayt va brauzer himoyasi vaqtincha to‘xtatildi",
                "Сайт ва браузер ҳимояси вақтинча тўхтатилди",
                "Защита сайтов и браузера приостановлена",
                "Website and browser protection paused"
            )
            kind == "RESUMED" -> l(
                "Vaqtinchalik pauza yakunlandi", "Вақтинчалик пауза якунланди",
                "Временная пауза завершена", "Temporary pause ended"
            )
            isListUpdate -> detail.ifBlank { title }
            else -> l(
                "Himoya holati qayd etildi", "Ҳимоя ҳолати сақланди",
                "Состояние защиты сохранено", "Protection event recorded"
            )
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
            if (detail.isNotBlank() && isDnsAlert) {
                append("\n\n")
                append(detail)
            }
            if (timestamp.isNotBlank()) {
                append("\n\n")
                append(timestamp)
            }
        }

        val bg = if (isDark) 0xFF1A2541.toInt() else p.card
        val panel = UiKit.stack(this, 13).apply {
            background = UiKit.shape(bg, dp(19).toFloat(), p.border)
            isClickable = true; isFocusable = true
            contentDescription = "$title. $description. $timestamp"
            setOnClickListener {
                AlertDialog.Builder(activity).setTitle(title)
                    .setMessage(dialogMessage)
                    .setPositiveButton(l("Yopish", "Ёпиш", "Закрыть", "Close"), null)
                    .apply {
                        if (isDnsAlert) {
                            setNeutralButton(l("Veb-himoyani ochish", "Веб-ҳимояни очиш",
                                "Открыть веб-защиту", "Open website protection")) { _, _ -> show("dns") }
                        }
                    }
                    .show().also { styleDialog(it) }
            }
        }
        val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val fill = when {
            icon == "warning" -> if (isDark) 0xFF413015.toInt() else 0xFFFFF0DA.toInt()
            icon == "globe" -> if (isDark) 0xFF1B584D.toInt() else 0xFFE0F7ED.toInt()
            else -> null
        }
        val color = when {
            icon == "warning" -> if (isDark) 0xFFFFB44F.toInt() else 0xFFA66610.toInt()
            icon == "globe" -> if (isDark) 0xFF59EEC1.toInt() else 0xFF087858.toInt()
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
                render()
            }
            .setNegativeButton(l("Bekor qilish", "Бекор қилиш", "Отмена", "Cancel"), null)
            .show().also { styleDialog(it) }
    }
}
