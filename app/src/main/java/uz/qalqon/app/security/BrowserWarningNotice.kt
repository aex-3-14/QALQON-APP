package uz.qalqon.app.security

import android.accessibilityservice.AccessibilityService
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.ui.UiKit

/**
 * Full-screen dimmed QALQON warning overlay displayed above a supported browser
 * when the current main domain is flagged by local policy, Quad9, or FUSION-3.
 *
 * Displays only the extracted hostname (never paths or query parameters).
 */
class BrowserWarningNotice(
    private val service: AccessibilityService,
    private val onLeaveSite: (String, String) -> Unit
) {
    private val wm by lazy { service.getSystemService(WindowManager::class.java) }
    private var shown: View? = null
    private var currentPackage: String? = null
    private var currentDomain: String? = null
    private var currentReason: BrowserUrlPolicy.BlockReason? = null
    private var domainView: TextView? = null
    private var reasonView: TextView? = null
    private var leaveButton: TextView? = null
    private var leaving: Boolean = false

    private fun dp(n: Int) = (n * service.resources.displayMetrics.density + .5f).toInt()

    private fun localized(uz: String, uzc: String, ru: String, en: String) = when (Prefs.language(service)) {
        "uzc" -> uzc
        "ru" -> ru
        "en" -> en
        else -> uz
    }

    private fun panelBackground() = GradientDrawable(
        GradientDrawable.Orientation.TL_BR,
        intArrayOf(0xFF2B2239.toInt(), 0xFF14182D.toInt())
    ).apply {
        cornerRadius = dp(26).toFloat()
        setStroke(dp(1), 0xFF9F4B62.toInt())
    }

    private fun primaryLeaveBackground() = RippleDrawable(
        ColorStateList.valueOf(0x44FFFFFF),
        GradientDrawable(
            GradientDrawable.Orientation.LEFT_RIGHT,
            intArrayOf(0xFFE53955.toInt(), 0xFFC62847.toInt())
        ).apply { cornerRadius = dp(20).toFloat() },
        null
    )

    private fun reasonText(reason: BrowserUrlPolicy.BlockReason): String = when (reason) {
        BrowserUrlPolicy.BlockReason.QUAD9 -> localized(
            "Ushbu domen xavfsizlik bazalari va himoya filtri tomonidan xavfli deb belgilangan. Parol yoki karta ma’lumotlarini kiritmang.",
            "Ушбу домен хавфсизлик базалари томонидан хавфли деб белгиланган. Пароль ёки карта маълумотларини киритманг.",
            "Этот домен отмечен как опасный службой фильтрации DNS. Не вводите пароли и данные карт.",
            "This domain was flagged as dangerous by DNS threat filtering. Avoid entering passwords or payment details."
        )
        else -> localized(
            "QALQON ushbu sayt manzilida firibgarlik (fishing) alomatlarini aniqladi va kirishni to‘xtatdi. Ma’lumotlaringiz xavfsizligi uchun saytdan chiqing.",
            "QALQON ушбу сайт манзилида фирибгарлик (фишинг) аломатларини аниқлади ва киришни тўхтатди. Маълумотларингиз хавфсизлиги учун сайтдан чиқинг.",
            "QALQON обнаружил признаки фишинга в адресе этого сайта и заблокировал доступ. Покиньте сайт для защиты ваших данных.",
            "QALQON detected phishing indicators on this domain and blocked access. Leave this site to protect your passwords and personal data."
        )
    }

    fun isShowing(): Boolean = shown != null

    fun showingDomain(): String? = currentDomain

    internal fun show(packageName: String, domain: String, reason: BrowserUrlPolicy.BlockReason): Boolean {
        if (shown != null) {
            leaving = false
            leaveButton?.isEnabled = true
            if (currentPackage == packageName && currentDomain == domain && currentReason == reason) return true
            currentPackage = packageName
            currentDomain = domain
            currentReason = reason
            domainView?.text = domain
            reasonView?.text = reasonText(reason)
            return true
        }
        return try {
            val panel = LinearLayout(service).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(22), dp(24), dp(22), dp(20))
                background = panelBackground()
                elevation = dp(16).toFloat()
                isClickable = true
            }

            val heading = LinearLayout(service).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val symbol = UiKit.Icon(service, "shield", Color.WHITE).apply {
                background = GradientDrawable(
                    GradientDrawable.Orientation.TL_BR,
                    intArrayOf(0xFFEA4762.toInt(), 0xFFB8243E.toInt())
                ).apply { cornerRadius = dp(16).toFloat() }
            }
            heading.addView(symbol, LinearLayout.LayoutParams(dp(56), dp(56)).apply {
                marginEnd = dp(14)
            })
            heading.addView(TextView(service).apply {
                text = localized(
                    "Xavfli sayt aniqlandi",
                    "Хавфли сайт аниқланди",
                    "Обнаружен опасный сайт",
                    "Unsafe website detected"
                )
                textSize = 20f
                setTextColor(Color.WHITE)
                setTypeface(typeface, Typeface.BOLD)
                setLineSpacing(dp(2).toFloat(), 1f)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            panel.addView(heading)

            val domainTextView = TextView(service).apply {
                text = domain
                textSize = 14f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(0xFFFFD5DC.toInt())
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.MIDDLE
                setPadding(dp(12), dp(8), dp(12), dp(8))
                background = GradientDrawable().apply {
                    setColor(0xFF3A1E2E.toInt())
                    cornerRadius = dp(12).toFloat()
                    setStroke(dp(1), 0xFF7D3B50.toInt())
                }
            }
            panel.addView(domainTextView, LinearLayout.LayoutParams(-1, -2).apply {
                topMargin = dp(16)
            })

            val reasonTextView = TextView(service).apply {
                text = reasonText(reason)
                textSize = 15f
                setTextColor(0xFFD2DAEE.toInt())
                setPadding(0, dp(14), 0, dp(18))
                setLineSpacing(dp(2).toFloat(), 1f)
            }
            panel.addView(reasonTextView)

            val leaveBtn = TextView(service).apply {
                text = localized("Saytdan chiqish", "Сайтдан чиқиш", "Покинуть сайт", "Leave site")
                gravity = Gravity.CENTER
                textSize = 17f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(Color.WHITE)
                background = primaryLeaveBackground()
                minHeight = dp(56)
                isClickable = true
                isFocusable = true
                contentDescription = text
                setOnClickListener {
                    if (leaving) return@setOnClickListener
                    leaving = true
                    isEnabled = false
                    onLeaveSite(currentPackage ?: packageName, currentDomain ?: domain)
                }
            }
            panel.addView(leaveBtn, LinearLayout.LayoutParams(-1, dp(56)))

            val backdrop = FrameLayout(service).apply {
                setBackgroundColor(0xAA070B18.toInt())
                setPadding(dp(18), dp(24), dp(18), dp(24))
                isClickable = true
                addView(
                    panel,
                    FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        Gravity.CENTER
                    )
                )
            }

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_DIM_BEHIND,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.CENTER
                dimAmount = 0.72f
                windowAnimations = 0
                title = "QALQON browser phishing warning"
            }

            wm.addView(backdrop, params)
            shown = backdrop
            currentPackage = packageName
            currentDomain = domain
            currentReason = reason
            domainView = domainTextView
            reasonView = reasonTextView
            leaveButton = leaveBtn
            leaving = false
            true
        } catch (e: Exception) {
            DebugLog.error(service, "BrowserGuard", "Unable to display browser warning overlay", e)
            hide()
            false
        }
    }

    fun hide() {
        currentPackage = null
        currentDomain = null
        currentReason = null
        domainView = null
        reasonView = null
        leaveButton = null
        leaving = false
        val view = shown ?: return
        shown = null
        runCatching { wm.removeViewImmediate(view) }
    }
}
