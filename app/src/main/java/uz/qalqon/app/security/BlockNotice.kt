package uz.qalqon.app.security

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.ui.MainActivity
import uz.qalqon.app.ui.UiKit

/** Minimal installation warning overlay. Best-effort dismissal, not a verified install failure. */
class BlockNotice(private val service: AccessibilityService, private val onDismiss: () -> Unit = {}) {
    private val wm by lazy { service.getSystemService(WindowManager::class.java) }
    private var shown: View? = null
    private fun dp(n: Int) = (n * service.resources.displayMetrics.density + .5f).toInt()
    private fun localized(uz: String, uzc: String, ru: String, en: String) = when (Prefs.language(service)) {
        "uzc" -> uzc; "ru" -> ru; "en" -> en; else -> uz
    }
    private fun panelBackground() = GradientDrawable(GradientDrawable.Orientation.TL_BR,
        intArrayOf(0xFF28345B.toInt(), 0xFF101932.toInt())).apply {
        cornerRadius = dp(27).toFloat()
        setStroke(dp(1), 0xFF5D65A8.toInt())
    }
    private fun actionBackground() = RippleDrawable(ColorStateList.valueOf(0x44FFFFFF),
        GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT,
            intArrayOf(0xFF398FFF.toInt(), 0xFF7951FA.toInt())).apply {
            cornerRadius = dp(22).toFloat()
        }, null)
    fun isShowing() = shown != null
    fun show(systemWarning: Boolean): Boolean {
        hide()
        return try {
            val panel = LinearLayout(service).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(20), dp(23), dp(20), dp(18))
                background = panelBackground()
                elevation = dp(13).toFloat()
            }
            val heading = LinearLayout(service).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val symbol = UiKit.Icon(service, "shield", Color.WHITE).apply {
                background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                    intArrayOf(0xFF307CDB.toInt(), 0xFF2251B5.toInt())).apply {
                    cornerRadius = dp(17).toFloat()
                }
            }
            heading.addView(symbol, LinearLayout.LayoutParams(dp(62), dp(62)).apply {
                marginEnd = dp(14)
            })
            heading.addView(TextView(service).apply {
                text = localized("O‘rnatish oynasi yopildi", "Ўрнатиш ойнаси ёпилди",
                    "Окно установки закрыто", "Installation window dismissed")
                textSize = 21f
                setTextColor(Color.WHITE)
                setTypeface(typeface, Typeface.BOLD)
                setLineSpacing(dp(2).toFloat(), 1f)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            panel.addView(heading)
            panel.addView(TextView(service).apply {
                text = if (systemWarning) localized(
                    "Android ushbu ilova haqida xavf ogohlantirishini ko‘rsatdi. Uni qayta o‘rnatishga shoshilmang.",
                    "Android ушбу илова хавфи ҳақида огоҳлантирди. Уни қайта ўрнатишга шошилманг.",
                    "Android предупредил об опасности приложения. Не торопитесь устанавливать его снова.",
                    "Android warned that this app may be dangerous. Avoid reinstalling until you check it."
                ) else localized(
                    "Noma’lum manbadan ilova o‘rnatish oynasi yopildi. Xavfsizlik uchun ilovalarni rasmiy ilova do‘konlaridan o‘rnatish tavsiya etiladi.",
                    "Номаълум манбадан илова ўрнатиш ойнаси ёпилди. Иловаларни расмий илова дўконлари орқали ўрнатиш тавсия этилади.",
                    "Окно установки из неизвестного источника закрыто. Рекомендуется устанавливать приложения через официальные магазины приложений.",
                    "An app installation from an unknown source was dismissed. For safety, prefer apps from official app stores."
                )
                textSize = 16f
                setTextColor(0xFFC4CFE9.toInt())
                setPadding(0, dp(18), 0, dp(4))
                setLineSpacing(dp(2).toFloat(), 1f)
            })
            // Accessibility Back is not authoritative confirmation of package state.
            panel.addView(TextView(service).apply {
                text = localized("Ilova holatini telefon sozlamalarida ko‘rishingiz mumkin.",
                    "Илова ҳолатини телефон созламаларида кўришингиз мумкин.",
                    "Состояние приложения можно посмотреть в настройках телефона.",
                    "You can review the app status in phone settings.")
                textSize = 12f
                setTextColor(0xFFA5B6D9.toInt())
                setPadding(0, dp(5), 0, dp(18))
            })
            val details = TextView(service).apply {
                text = localized("Batafsil ko‘rish", "Батафсил кўриш", "Подробнее", "View details")
                textSize = 15f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(0xFFB7CEFF.toInt())
                gravity = Gravity.CENTER
                minHeight = dp(45)
                isClickable = true; isFocusable = true
                contentDescription = text
                setOnClickListener {
                    hide()
                    runCatching {
                        service.startActivity(Intent(service, MainActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP)
                            putExtra("qalqon_destination", "history")
                        })
                    }.onFailure { DebugLog.error(service, "InstallerGuard", "Unable to show history", it) }
                }
            }
            val ok = TextView(service).apply {
                text = localized("Tushunarli", "Тушунарли", "Понятно", "Got it")
                gravity = Gravity.CENTER
                textSize = 19f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(Color.WHITE)
                background = actionBackground()
                minHeight = dp(60)
                isClickable = true; isFocusable = true
                contentDescription = text
                setOnClickListener { hide() }
            }
            panel.addView(ok, LinearLayout.LayoutParams(-1, dp(60)))
            panel.addView(details, LinearLayout.LayoutParams(-1, dp(45)).apply { topMargin = dp(5) })
            val wrapper = LinearLayout(service).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(15), 0, dp(15), 0)
                addView(panel)
            }
            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_DIM_BEHIND,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.CENTER
                dimAmount = .6f
                title = "QALQON installation notice"
            }
            wm.addView(wrapper, params)
            shown = wrapper
            true
        } catch (e: Exception) {
            DebugLog.error(service, "InstallerGuard", "Unable to display warning", e)
            hide()
            false
        }
    }
    fun hide() {
        val view = shown ?: return
        shown = null
        runCatching { wm.removeViewImmediate(view) }
        onDismiss()
    }
}
