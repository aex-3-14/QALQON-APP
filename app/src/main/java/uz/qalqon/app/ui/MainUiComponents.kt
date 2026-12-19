package uz.qalqon.app.ui

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ValueAnimator
import android.app.AlertDialog
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.InsetDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.StateListDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import java.util.Locale

/** Shared native View components and dialog styling helpers for MainActivity screens. */
private val CATEGORY_COLORED_KEYS = setOf("malicious", "risky", "play")
private val DESTRUCTIVE_KEYWORDS = listOf(
    "delete", "remove", "uninstall", "turn off", "pause",
    "удал", "отключ", "выключ", "приостанов", "o‘chir", "ўчир",
    "to‘xtat", "тўхтат"
)
internal fun MainActivity.row(
    parent: LinearLayout,
    icon: String,
    title: String,
    sub: String,
    onRow: (() -> Unit)? = null
) = row(parent, icon, title, { sub }, onRow = onRow)

internal fun MainActivity.row(
    parent: LinearLayout,
    icon: String,
    title: String,
    sub: () -> String,
    checked: (() -> Boolean)? = null,
    packageName: String? = null,
    onSwitch: ((Boolean) -> Unit)? = null,
    onRow: (() -> Unit)? = null,
    subColor: (() -> Int)? = null
) {
    val line = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dp(56)
    }
    line.tag = packageName
    line.addView(if (packageName != null) AppIcons.installed(this, packageName)
        else UiKit.iconBox(this, icon, box = 46))
    val center = UiKit.stack(this).apply { setPadding(dp(12), 0, dp(5), 0) }
    add(center, title, 15f, bold = true)
    val subtitle = text(sub(), 12f, muted = true).apply {
        subColor?.let { setTextColor(it()) }
    }
    center.addView(subtitle)
    line.addView(center, LinearLayout.LayoutParams(0, -2, 1f))
    if (checked != null) {
        val isDark = p.bg == 0xFF0A1024.toInt()
        val trackStates = StateListDrawable().apply {
            setEnterFadeDuration(180)
            setExitFadeDuration(180)
            addState(intArrayOf(android.R.attr.state_checked), GradientDrawable().apply {
                setSize(dp(48), dp(28))
                cornerRadius = dp(14).toFloat()
                setColor(if (isDark) 0xFF22D38B.toInt() else 0xFF00B368.toInt())
                if (!isDark) setStroke(dp(1), 0xFF008A50.toInt())
            })
            addState(intArrayOf(), GradientDrawable().apply {
                setSize(dp(48), dp(28))
                cornerRadius = dp(14).toFloat()
                setColor(if (isDark) 0xFF566582.toInt() else 0xFFD8E1EE.toInt())
                if (!isDark) setStroke(dp(1), 0xFF8696B0.toInt())
            })
        }
        val thumb = InsetDrawable(GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setSize(dp(22), dp(22))
            setColor(Color.WHITE)
            setStroke(dp(1), if (isDark) 0x44000000 else 0xFF7F8FA8.toInt())
        }, dp(3))
        @Suppress("DEPRECATION")
        val toggle = Switch(this).apply {
            filterTouchesWhenObscured = true
            isChecked = checked()
            trackDrawable = trackStates
            thumbDrawable = thumb
            trackTintList = null
            thumbTintList = null
            switchMinWidth = dp(48)
            contentDescription = title
        }
        var binding = false
        fun bind() {
            binding = true
            val committed = checked()
            if (toggle.isChecked != committed) toggle.isChecked = committed
            val description = sub()
            if (subtitle.text != description) subtitle.text = description
            val color = subColor?.invoke() ?: p.muted
            if (subtitle.currentTextColor != color) subtitle.setTextColor(color)
            binding = false
        }
        toggle.setOnCheckedChangeListener { _, desired ->
            if (!binding && !isFinishing && !isDestroyed) {
                onSwitch?.invoke(desired)
                // Immediate actions keep the native animation. Pending dialogs
                // keep the committed value until the user confirms.
                bind()
            }
        }
        refreshProtectionViews.add(::bind)
        line.addView(toggle)
    } else if (onRow != null) {
        line.addView(UiKit.Icon(this, "chevron", p.muted),
            LinearLayout.LayoutParams(dp(18), dp(20)))
    }
    if (onRow != null) {
        line.isClickable = true; line.isFocusable = true
        line.contentDescription = title
        line.setOnClickListener { onRow() }
    }
    parent.addView(line)
}

internal fun MainActivity.sectionHeader(
    c: LinearLayout,
    name: String,
    icon: String,
    expanded: Boolean,
    toggle: () -> Unit
): LinearLayout {
    val line = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        isClickable = true; isFocusable = true
        contentDescription = name
        setOnClickListener { toggle() }
    }
    line.addView(UiKit.iconBox(this, icon, p.blue, box = 44))
    line.addView(text(name, 16f, bold = true).apply { setPadding(dp(12), 0, 0, 0) },
        LinearLayout.LayoutParams(0, -2, 1f))
    line.addView(UiKit.Icon(this, if (expanded) "chevron-up" else "chevron-down", p.muted),
        LinearLayout.LayoutParams(dp(26), dp(26)))
    c.addView(line)
    return line
}

/** Only changes the local body height. The ScrollView and its scroll position stay intact. */
internal fun MainActivity.expandable(
    c: LinearLayout,
    name: String,
    icon: String,
    initiallyOpen: Boolean,
    onChange: (Boolean) -> Unit,
    content: (LinearLayout) -> Unit
) {
    val body = UiKit.stack(this)
    var expanded = initiallyOpen
    var animation: ValueAnimator? = null
    lateinit var header: LinearLayout
    header = sectionHeader(c, name, icon, initiallyOpen) {
        animation?.cancel()
        expanded = !expanded
        onChange(expanded)
        header.removeViewAt(header.childCount - 1)
        header.addView(UiKit.Icon(this, if (expanded) "chevron-up" else "chevron-down", p.muted),
            LinearLayout.LayoutParams(dp(26), dp(26)))
        val current = if (body.visibility == View.GONE) 0 else body.height
        if (expanded) {
            body.visibility = View.VISIBLE
            val width = (c.width - c.paddingLeft - c.paddingRight).coerceAtLeast(1)
            body.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
            val target = body.measuredHeight
            if (target <= 0 || !ValueAnimator.areAnimatorsEnabled()) {
                body.layoutParams.height = ViewGroup.LayoutParams.WRAP_CONTENT
                body.requestLayout()
            } else {
                animation = ValueAnimator.ofInt(current, target).apply {
                    duration = 220
                    interpolator = DecelerateInterpolator()
                    addUpdateListener { value ->
                        body.layoutParams = body.layoutParams.apply { height = value.animatedValue as Int }
                    }
                    addListener(object : AnimatorListenerAdapter() {
                        override fun onAnimationEnd(anim: Animator) {
                            if (expanded) body.layoutParams = body.layoutParams.apply {
                                height = ViewGroup.LayoutParams.WRAP_CONTENT
                            }
                        }
                    })
                    start()
                }
            }
        } else {
            if (current == 0 || !ValueAnimator.areAnimatorsEnabled()) body.visibility = View.GONE
            else animation = ValueAnimator.ofInt(current, 0).apply {
                duration = 190
                interpolator = DecelerateInterpolator()
                addUpdateListener { value ->
                    body.layoutParams = body.layoutParams.apply { height = value.animatedValue as Int }
                }
                addListener(object : AnimatorListenerAdapter() {
                    override fun onAnimationEnd(anim: Animator) {
                        if (!expanded) body.visibility = View.GONE
                    }
                })
                start()
            }
        }
    }
    c.addView(body, LinearLayout.LayoutParams(-1,
        if (initiallyOpen) ViewGroup.LayoutParams.WRAP_CONTENT else 0))
    if (!initiallyOpen) body.visibility = View.GONE
    content(body)
}

internal fun MainActivity.info(c: LinearLayout, title: String, value: String, good: Boolean? = null) {
    c.addView(UiKit.divider(this))
    val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    row.addView(text(title, 14f, muted = true), LinearLayout.LayoutParams(0, -2, 1f))
    val label = text((if (good == true) "● " else if (good == false) "○ " else "") + value, 14f, bold = true)
    if (good != null) label.setTextColor(if (good) p.green else p.red)
    row.addView(label)
    c.addView(row)
}

/** Screenshot-style segmented selectors, with two rows for four languages. */
internal fun MainActivity.segmentedChoices(
    parent: LinearLayout,
    options: List<Pair<String, String>>,
    selected: String,
    columns: Int,
    autoSelect: Boolean = true,
    onSelect: (String) -> Unit
): (String) -> Unit {
    val container = UiKit.stack(this, 5).apply {
        background = UiKit.shape(p.tint, dp(22).toFloat(), p.border, dp(1))
    }
    parent.addView(container, LinearLayout.LayoutParams(-1, -2))
    val selections = mutableListOf<(String) -> Unit>()
    val applySelection: (String) -> Unit = { key -> selections.forEach { it(key) } }
    for (start in options.indices step columns) {
        val line = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isBaselineAligned = false
        }
        container.addView(line)
        for ((value, label) in options.drop(start).take(columns)) {
            val item = TextView(this).apply {
                text = label
                gravity = Gravity.CENTER
                textSize = if (columns >= 3) 13f else 14f
                maxLines = 2
                setPadding(dp(4), dp(6), dp(4), dp(6))
                setTypeface(typeface, Typeface.BOLD)
                val categoryColor = when (value) {
                    "malicious" -> p.red
                    "risky" -> if (p.bg == 0xFF0A1024.toInt())
                        0xFFFFB44F.toInt() else 0xFFA76100.toInt()
                    "play" -> p.green
                    else -> p.blue
                }
                minHeight = dp(53)
                isClickable = true; isFocusable = true
                contentDescription = label
                fun select(key: String) {
                    val active = key == value
                    isSelected = active
                    setTextColor(if (active || value in CATEGORY_COLORED_KEYS) categoryColor else p.muted)
                    background = RippleDrawable(ColorStateList.valueOf(0x336BA1FF),
                        UiKit.shape(if (active) p.card else Color.TRANSPARENT, dp(17).toFloat(),
                            if (active) p.border else null, dp(1)), null)
                }
                select(selected)
                selections.add(::select)
                setOnClickListener {
                    if (!isSelected) {
                        if (autoSelect) applySelection(value)
                        onSelect(value)
                    }
                }
            }
            line.addView(item, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))
        }
    }
    return applySelection
}

/** Native dialog content with an independent full-width action stack.
 *  The platform's ButtonBarLayout may re-stack/shrink translated buttons
 *  during measurement, so changing its orientation is not reliable.
 */
internal fun MainActivity.styleDialog(dialog: AlertDialog) {
    trackDialog(dialog)
    dialog.window?.protectTouches()
    dialog.window?.setBackgroundDrawable(UiKit.shape(p.card, dp(24).toFloat(), p.border))
    dialog.findViewById<TextView>(android.R.id.message)?.apply {
        setTextColor(p.text)
        textSize = 16f
        setLineSpacing(dp(3).toFloat(), 1f)
        setPadding(dp(20), dp(10), dp(20), dp(9))
    }
    val titleId = resources.getIdentifier("alertTitle", "id", "android")
    if (titleId != 0) dialog.findViewById<TextView>(titleId)?.apply {
        setTextColor(p.text)
        textSize = 20f
    }
    dialog.listView?.apply { setBackgroundColor(p.card) }
    val dialogWidth = (resources.displayMetrics.widthPixels * .91f).toInt()
    val buttons = listOf(AlertDialog.BUTTON_POSITIVE, AlertDialog.BUTTON_NEUTRAL,
        AlertDialog.BUTTON_NEGATIVE).mapNotNull { kind ->
        dialog.getButton(kind)?.takeIf { it.text.isNotBlank() }
    }
    if (buttons.isNotEmpty()) {
        val oldBar = buttons.first().parent as? ViewGroup
        val parent = oldBar?.parent as? ViewGroup
        if (oldBar != null && parent != null) {
            val index = parent.indexOfChild(oldBar)
            val actions = LinearLayout(this).apply {
                if (oldBar.id != View.NO_ID) id = oldBar.id
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(18), dp(8), dp(18), dp(18))
            }
            for (item in buttons) {
                item.filterTouchesWhenObscured = true
                val label = item.text.toString().lowercase(Locale.ROOT)
                val destructive = DESTRUCTIVE_KEYWORDS.any { it in label }
                val mainAction = item === dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                val filled = mainAction || destructive
                (item.parent as? ViewGroup)?.removeView(item)
                item.setTextColor(if (filled) Color.WHITE else p.text)
                item.background = UiKit.shape(if (destructive) p.red else if (mainAction) p.blue
                    else p.tint, dp(13).toFloat(), if (filled) null else p.border)
                item.isAllCaps = false
                item.textSize = 15f
                item.minHeight = dp(50)
                item.minWidth = 0
                item.setPadding(dp(12), dp(8), dp(12), dp(8))
                item.maxLines = 2
                actions.addView(item, LinearLayout.LayoutParams(-1, dp(52)).apply {
                    topMargin = dp(5)
                })
            }
            parent.removeView(oldBar)
            val params = if (parent is LinearLayout) LinearLayout.LayoutParams(-1, -2)
                         else ViewGroup.LayoutParams(-1, -2)
            parent.addView(actions, index, params)
            val fallbackHeight = dp(8) + dp(18) + buttons.size * (dp(52) + dp(5))
            val maxReserved = (resources.displayMetrics.heightPixels * 0.45f).toInt().coerceAtLeast(dp(52))
            actions.measure(
                View.MeasureSpec.makeMeasureSpec(dialogWidth, View.MeasureSpec.AT_MOST),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED)
            )
            val reservedHeight = actions.measuredHeight.coerceAtLeast(fallbackHeight).coerceAtMost(maxReserved)
            actions.minimumHeight = reservedHeight
            val buttonPanelId = resources.getIdentifier("buttonPanel", "id", "android")
            val buttonPanel = if (buttonPanelId != 0) dialog.findViewById<View>(buttonPanelId) else null
            if (buttonPanel != null && buttonPanel !== actions) {
                buttonPanel.minimumHeight = (reservedHeight + buttonPanel.paddingTop + buttonPanel.paddingBottom)
                    .coerceAtMost(maxReserved)
            } else if (parent is ScrollView) {
                parent.minimumHeight = (reservedHeight + parent.paddingTop + parent.paddingBottom)
                    .coerceAtMost(maxReserved)
            }
        }
    }
    dialog.window?.setLayout(dialogWidth, ViewGroup.LayoutParams.WRAP_CONTENT)
}

/** Warning stays actionable: users can inspect the actual findings before dismissing it. */
internal fun MainActivity.showThreatWarning(heading: String, detail: String, destination: String = "file_result") {
    if (isFinishing || isDestroyed) return
    val panel = UiKit.stack(this, 22).apply {
        background = UiKit.shape(p.card, dp(24).toFloat())
    }
    val icon = UiKit.Icon(this, "shield", p.red)
    panel.addView(icon, LinearLayout.LayoutParams(dp(56), dp(56)).apply { gravity = Gravity.CENTER_HORIZONTAL })
    val title = text(heading, 21f, bold = true).apply { gravity = Gravity.CENTER }
    panel.addView(title)
    gap(panel, 14)
    panel.addView(text(detail, 16f).apply { gravity = Gravity.CENTER })
    gap(panel, 18)
    val button = TextView(this).apply {
        text = l("Tushundim", "Тушундим", "Понятно", "I Understand")
        textSize = 17f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(Color.WHITE)
        gravity = Gravity.CENTER
        isClickable = true
        isFocusable = true
        background = UiKit.gradient(dp(16).toFloat())
    }
    val review = TextView(this).apply {
        text = l("Natijalarni ko‘rish", "Натижаларни кўриш", "Посмотреть результаты", "View results")
        textSize = 17f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(p.blue)
        gravity = Gravity.CENTER
        isClickable = true
        isFocusable = true
        background = UiKit.shape(p.tint, dp(16).toFloat())
    }
    panel.addView(review, LinearLayout.LayoutParams(-1, dp(55)))
    gap(panel, 9)
    panel.addView(button, LinearLayout.LayoutParams(-1, dp(55)))
    val dialog = AlertDialog.Builder(this).setView(panel).create()
    review.setOnClickListener {
        dialog.dismiss()
        if (destination == "scan") openSavedScanResults() else show(destination)
    }
    button.setOnClickListener { dialog.dismiss() }
    // Configure the window before its first frame, not in an onShow callback.
    // Resizing in onShow used to flash a tiny dialog at the upper-left.
    dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
    dialog.window?.setGravity(Gravity.CENTER)
    dialog.window?.setWindowAnimations(0)
    dialog.window?.protectTouches()
    trackDialog(dialog)
    if (isFinishing || isDestroyed) return
    dialog.show()
    dialog.window?.setLayout((resources.displayMetrics.widthPixels * .88f).toInt(),
        ViewGroup.LayoutParams.WRAP_CONTENT)
}
