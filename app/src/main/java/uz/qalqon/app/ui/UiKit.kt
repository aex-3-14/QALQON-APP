package uz.qalqon.app.ui

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.content.res.ColorStateList
import android.os.Build
import android.view.MotionEvent
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import uz.qalqon.app.core.Prefs

/** Real Android views matching the supplied dark/light design; no WebView or internet fonts. */
object UiKit {
    data class Palette(val bg: Int, val card: Int, val text: Int, val muted: Int, val border: Int,
        val blue: Int, val tint: Int, val green: Int, val red: Int)
    fun palette(a: Activity): Palette {
        val dark = when (Prefs.appearance(a)) {
            "dark" -> true; "light" -> false
            else -> (a.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        }
        return if (dark) Palette(0xFF0A1024.toInt(), 0xFF202B49.toInt(), 0xFFF8F9FF.toInt(),
            0xFFB9C5E1.toInt(), 0xFF344568.toInt(), 0xFF4B96FF.toInt(), 0xFF252F53.toInt(),
            0xFF34D399.toInt(), 0xFFFF405C.toInt())
        else Palette(0xFFF5F7FD.toInt(), Color.WHITE, 0xFF14233D.toInt(),
            0xFF526582.toInt(), 0xFFB8C7E0.toInt(), 0xFF206DE5.toInt(), 0xFFEDF2FC.toInt(),
            0xFF0E9F6E.toInt(), 0xFFD92D20.toInt())
    }
    fun dp(c: Context, n: Int) = (n * c.resources.displayMetrics.density + .5f).toInt()
    fun shape(color: Int, radius: Float, stroke: Int? = null, strokeWidth: Int = 2) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = radius
        if (stroke != null) setStroke(strokeWidth, stroke)
    }
    fun gradient(radius: Float) = GradientDrawable(GradientDrawable.Orientation.TL_BR,
        intArrayOf(0xFF398FFF.toInt(), 0xFF7951FA.toInt())).apply { cornerRadius = radius }
    fun stack(c: Context, padding: Int = 0) = LinearLayout(c).apply {
        orientation = LinearLayout.VERTICAL
        if (padding > 0) setPadding(dp(c, padding), dp(c, padding), dp(c, padding), dp(c, padding))
    }
    fun txt(a: Activity, value: String, size: Float = 16f, bold: Boolean = false, muted: Boolean = false) =
        TextView(a).apply {
            text = value; textSize = size
            setTextColor(if (muted) palette(a).muted else palette(a).text)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            setLineSpacing(dp(a, 2).toFloat(), 1f)
        }
    fun space(c: Context, size: Int) = View(c).apply { layoutParams = LinearLayout.LayoutParams(1, dp(c, size)) }
    fun card(a: Activity, parent: LinearLayout, block: (LinearLayout) -> Unit): LinearLayout {
        val v = stack(a, 16)
        val p = palette(a)
        val light = p.bg != 0xFF0A1024.toInt()
        // On light backgrounds a faint outline and shallow elevation are easier
        // to distinguish than large, muddy default Android drop shadows.
        v.background = if (light) shape(p.card, dp(a, 23).toFloat(), p.border, dp(a, 1))
            else GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF243054.toInt(), 0xFF19233E.toInt())).apply {
                cornerRadius = dp(a, 23).toFloat()
                setStroke(dp(a, 1), 0xFF414E77.toInt())
            }
        v.elevation = dp(a, if (light) 1 else 0).toFloat()
        parent.addView(v, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(a, 13) })
        block(v)
        return v
    }
    /** TextView avoids Android Theme.Material's default white Button background tint. */
    fun button(a: Activity, parent: LinearLayout, label: String, primary: Boolean = true,
               action: () -> Unit): TextView {
        val p = palette(a)
        val height = 56
        val v = TextView(a).apply {
            text = label
            textSize = 16f
            gravity = Gravity.CENTER
            maxLines = 2
            setTypeface(typeface, Typeface.BOLD)
            setPadding(dp(a, 12), dp(a, 6), dp(a, 12), dp(a, 6))
            minHeight = dp(a, height)
            setTextColor(if (primary) Color.WHITE else if (p.bg == 0xFF0A1024.toInt()) 0xFFE7EDFF.toInt() else 0xFF22456F.toInt())
            background = RippleDrawable(
                ColorStateList.valueOf(if (primary) 0x55FFFFFF else 0x33276BF1),
                if (primary) gradient(dp(a, 17).toFloat()) else shape(p.tint, dp(a, 17).toFloat(),
                    if (p.bg == 0xFF0A1024.toInt()) 0xFF566482.toInt() else 0xFFAABBD6.toInt(), dp(a, 1)),
                null)
            elevation = 0f
            isClickable = true
            isFocusable = true
            contentDescription = label
            setOnTouchListener { view, event ->
                if (android.animation.ValueAnimator.areAnimatorsEnabled()) {
                    when (event.actionMasked) {
                        MotionEvent.ACTION_DOWN -> view.animate().scaleX(.985f).scaleY(.96f).setDuration(85).start()
                        MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                            view.animate().scaleX(1f).scaleY(1f).setDuration(155).start()
                    }
                }
                false
            }
            setOnClickListener { action() }
        }
        parent.addView(v, LinearLayout.LayoutParams(-1, -2).apply {
            topMargin = dp(a, 3)
            bottomMargin = dp(a, 10)
        })
        return v
    }
    fun divider(a: Activity) = View(a).apply {
        setBackgroundColor(palette(a).border)
        layoutParams = LinearLayout.LayoutParams(-1, dp(a, 1)).apply { topMargin = dp(a, 6); bottomMargin = dp(a, 6) }
    }
    fun applySystemBarInsets(view: View) {
        ViewCompat.setOnApplyWindowInsetsListener(view) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        if (view.isAttachedToWindow) {
            ViewCompat.requestApplyInsets(view)
        } else {
            view.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
                override fun onViewAttachedToWindow(v: View) {
                    v.removeOnAttachStateChangeListener(this)
                    ViewCompat.requestApplyInsets(v)
                }
                override fun onViewDetachedFromWindow(v: View) = Unit
            })
        }
    }
    fun page(a: Activity): Pair<LinearLayout, LinearLayout> {
        val p = palette(a)
        val root = stack(a)
        root.setBackgroundColor(p.bg)
        a.setContentView(root)
        applySystemBarInsets(root)
        updateBars(a)
        // No page-level alpha flash when composing first frame.
        val scroll = ScrollView(a).apply { isFillViewport = true; clipToPadding = false; isVerticalScrollBarEnabled = false }
        val content = stack(a)
        content.setPadding(dp(a, 20), dp(a, 16), dp(a, 20), dp(a, 24))
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        return root to content
    }
    fun updateBars(a: Activity) {
        val p = palette(a)
        val light = p.bg != 0xFF0A1024.toInt()
        if (Build.VERSION.SDK_INT < 35) {
            @Suppress("DEPRECATION")
            a.window.statusBarColor = p.bg
            @Suppress("DEPRECATION")
            a.window.navigationBarColor = p.bg
        }
        WindowInsetsControllerCompat(a.window, a.window.decorView).apply {
            isAppearanceLightStatusBars = light
            isAppearanceLightNavigationBars = light
        }
    }
    /** Lightweight native radial scanner, inspired by the supplied HTML's scan dial.
     * Only invalidates a single View on progress changes; no endless animation loop.
     */
    class ProgressRing(private val a: Activity) : View(a) {
        var progress: Float = 0f
            set(value) { field = value.coerceIn(0f, 1f); invalidate() }
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = dp(a, 11).toFloat()
            strokeCap = Paint.Cap.ROUND
        }
        private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = 43f * a.resources.displayMetrics.scaledDensity
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            textAlign = Paint.Align.CENTER
        }
        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val current = palette(a)
            val radius = minOf(width, height) / 2f - dp(a, 20)
            val x = width / 2f; val y = height / 2f
            paint.color = current.tint
            canvas.drawCircle(x, y, radius, paint)
            paint.color = if (progress >= 1f) current.green else current.blue
            val rect = android.graphics.RectF(x - radius, y - radius, x + radius, y + radius)
            canvas.drawArc(rect, -90f, progress * 360f, false, paint)
            labelPaint.color = current.text
            val label = if (progress >= 1f) "✓" else "${(progress * 100).toInt()}%"
            canvas.drawText(label, x, y - (labelPaint.ascent() + labelPaint.descent()) / 2f, labelPaint)
        }
    }
    /** Custom vector icon keeps shield and status badge centered in its square on every density. */
    class Icon(c: Context, private val kind: String, private val stroke: Int = Color.WHITE) : View(c) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = stroke; style = Paint.Style.STROKE; strokeWidth = 2.2f
            strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
        }
        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val scale = minOf(width, height).toFloat() / 28f
            val save = canvas.save()
            canvas.translate((width - 24f * scale) / 2f, (height - 24f * scale) / 2f)
            canvas.scale(scale, scale)
            val path = Path()
            when (kind) {
                "shield" -> {
                    path.moveTo(12f, 2f); path.lineTo(20f, 6f); path.lineTo(20f, 12f)
                    path.cubicTo(20f, 17f, 17f, 20f, 12f, 22f)
                    path.cubicTo(7f, 20f, 4f, 17f, 4f, 12f)
                    path.lineTo(4f, 6f); path.close(); canvas.drawPath(path, paint)
                }
                "shieldcheck" -> {
                    path.moveTo(12f, 2f); path.lineTo(20f, 6f); path.lineTo(20f, 12f)
                    path.cubicTo(20f, 17f, 17f, 20f, 12f, 22f)
                    path.cubicTo(7f, 20f, 4f, 17f, 4f, 12f)
                    path.lineTo(4f, 6f); path.close(); canvas.drawPath(path, paint)
                    val tick = Path().apply { moveTo(8f, 12f); lineTo(11f, 15f); lineTo(16f, 9f) }
                    canvas.drawPath(tick, paint)
                }
                "shieldkey" -> {
                    path.moveTo(12f, 2f); path.lineTo(20f, 6f); path.lineTo(20f, 12f)
                    path.cubicTo(20f, 17f, 17f, 20f, 12f, 22f)
                    path.cubicTo(7f, 20f, 4f, 17f, 4f, 12f)
                    path.lineTo(4f, 6f); path.close(); canvas.drawPath(path, paint)
                    paint.strokeWidth = 1.9f
                    canvas.drawCircle(12f, 9.2f, 2.3f, paint)
                    canvas.drawLine(12f, 11.5f, 12f, 17.5f, paint)
                    canvas.drawLine(12f, 14.5f, 14.4f, 14.5f, paint)
                    canvas.drawLine(12f, 16.8f, 14.0f, 16.8f, paint)
                    paint.strokeWidth = 2.2f
                }
                "download" -> {
                    canvas.drawLine(12f, 3f, 12f, 16f, paint)
                    path.moveTo(7f, 11f); path.lineTo(12f, 16f); path.lineTo(17f, 11f)
                    canvas.drawPath(path, paint); canvas.drawLine(4f, 21f, 20f, 21f, paint)
                }
                "sync" -> {
                    // Standard two-arrow refresh shape, centered and joined at the heads.
                    paint.strokeWidth = 2.25f
                    path.moveTo(20f, 8f)
                    path.cubicTo(18.8f, 4.5f, 14.6f, 2.7f, 10.4f, 3.8f)
                    path.cubicTo(7.3f, 4.5f, 5f, 7.2f, 4.2f, 10.1f)
                    path.moveTo(15.3f, 8f); path.lineTo(20f, 8f); path.lineTo(20f, 3.3f)
                    path.moveTo(4f, 16f)
                    path.cubicTo(5.5f, 19.4f, 9.8f, 21.2f, 13.7f, 20.2f)
                    path.cubicTo(16.9f, 19.3f, 19f, 16.8f, 19.8f, 13.9f)
                    path.moveTo(8.7f, 16f); path.lineTo(4f, 16f); path.lineTo(4f, 20.7f)
                    canvas.drawPath(path, paint)
                }
                "chevron" -> { path.moveTo(9f, 4f); path.lineTo(17f, 12f); path.lineTo(9f, 20f); canvas.drawPath(path, paint) }
                "lock" -> {
                    canvas.drawRoundRect(4f, 10f, 20f, 22f, 2f, 2f, paint)
                    canvas.drawArc(android.graphics.RectF(8f, 3f, 16f, 14f), 180f, 180f, false, paint)
                }
                "info" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    canvas.drawLine(12f, 11f, 12f, 17f, paint)
                    canvas.drawCircle(12f, 7f, .7f, paint)
                }
                "moon" -> {
                    // One clean crescent, following the same rounded stroke as other icons.
                    paint.strokeWidth = 2.15f
                    path.moveTo(19.6f, 15.5f)
                    path.cubicTo(18.3f, 16.4f, 16.8f, 16.7f, 15.3f, 16.4f)
                    path.cubicTo(10.4f, 15.4f, 8.6f, 9.9f, 11.4f, 5.5f)
                    path.cubicTo(6.5f, 5.8f, 3.4f, 10f, 4.6f, 14.9f)
                    path.cubicTo(5.5f, 19.3f, 9.7f, 21.9f, 14.1f, 20.8f)
                    path.cubicTo(16.5f, 20.2f, 18.4f, 18.1f, 19.6f, 15.5f)
                    path.close()
                    canvas.drawPath(path, paint)
                }
                "sun" -> {
                    canvas.drawCircle(12f, 12f, 5f, paint)
                    for (i in 0 until 8) {
                        val a = i * Math.PI / 4.0
                        val cs = kotlin.math.cos(a).toFloat(); val sn = kotlin.math.sin(a).toFloat()
                        canvas.drawLine(12f+7f*cs,12f+7f*sn,12f+10f*cs,12f+10f*sn,paint)
                    }
                }
                "desktop" -> {
                    canvas.drawRoundRect(3f, 4f, 21f, 17f, 1.1f, 1.1f, paint)
                    canvas.drawLine(12f, 17f, 12f, 21f, paint)
                    canvas.drawLine(7f, 21f, 17f, 21f, paint)
                }
                "check" -> { path.moveTo(5f, 12f); path.lineTo(10f, 17f); path.lineTo(19f, 7f); canvas.drawPath(path, paint) }
                "globe" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint); canvas.drawLine(3f, 12f, 21f, 12f, paint)
                    val oval = android.graphics.RectF(8f, 3f, 16f, 21f); canvas.drawOval(oval, paint)
                }
                "file" -> {
                    path.moveTo(6f, 2f); path.lineTo(15f, 2f); path.lineTo(20f, 7f)
                    path.lineTo(20f, 22f); path.lineTo(6f, 22f); path.close(); canvas.drawPath(path, paint)
                    canvas.drawLine(15f, 2f, 15f, 7f, paint); canvas.drawLine(15f, 7f, 20f, 7f, paint)
                }
                "trash" -> {
                    canvas.drawLine(4f, 6f, 20f, 6f, paint)
                    canvas.drawLine(9f, 3f, 15f, 3f, paint)
                    path.moveTo(6f, 8f); path.lineTo(7f, 21f); path.lineTo(17f, 21f)
                    path.lineTo(18f, 8f); canvas.drawPath(path, paint)
                    canvas.drawLine(10f, 10f, 10f, 18f, paint)
                    canvas.drawLine(14f, 10f, 14f, 18f, paint)
                }
                "clock" -> { canvas.drawCircle(12f, 12f, 9f, paint); canvas.drawLine(12f, 7f, 12f, 12f, paint); canvas.drawLine(12f, 12f, 16f, 14f, paint) }
                "bell" -> {
                    // Balanced flared notification bell with a subtle separated clapper arc.
                    path.arcTo(android.graphics.RectF(6f, 2f, 18f, 14f), 180f, 180f, false)
                    path.cubicTo(18f, 12.5f, 19.41f, 13.96f, 20.74f, 15.33f)
                    path.arcTo(android.graphics.RectF(19f, 15f, 21f, 17f), -42f, 132f, false)
                    path.lineTo(4f, 17f)
                    path.arcTo(android.graphics.RectF(3f, 15f, 5f, 17f), 90f, 132f, false)
                    path.cubicTo(4.59f, 13.96f, 6f, 12.5f, 6f, 8f)
                    path.close()
                    canvas.drawPath(path, paint)
                    canvas.drawArc(android.graphics.RectF(10f, 18f, 14f, 22f), 30f, 120f, false, paint)
                }
                "help" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    path.moveTo(9f, 9f); path.cubicTo(9f, 5f, 16.5f, 5f, 16.5f, 10f)
                    path.cubicTo(16.5f, 12.5f, 12f, 12f, 12f, 15.5f)
                    canvas.drawPath(path, paint); canvas.drawCircle(12f, 19f, 1.3f, paint)
                }
                "warning" -> {
                    path.moveTo(12f, 2f); path.lineTo(22f, 20f); path.lineTo(2f, 20f)
                    path.close(); canvas.drawPath(path, paint)
                    canvas.drawLine(12f, 8f, 12f, 14f, paint)
                    canvas.drawPoint(12f, 17f, paint)
                }
                "settings" -> {
                    for (y in arrayOf(7f, 17f)) canvas.drawLine(3f, y, 21f, y, paint)
                    canvas.drawCircle(16f, 7f, 2.5f, paint); canvas.drawCircle(8f, 17f, 2.5f, paint)
                }
                "home" -> {
                    path.moveTo(3f, 11f); path.lineTo(12f, 3f); path.lineTo(21f, 11f)
                    path.lineTo(21f, 21f); path.lineTo(15f, 21f); path.lineTo(15f, 15f)
                    path.lineTo(9f, 15f); path.lineTo(9f, 21f); path.lineTo(3f, 21f); path.close()
                    canvas.drawPath(path, paint)
                }
                "scan" -> {
                    canvas.drawLine(3f, 8f, 3f, 4f, paint); canvas.drawLine(3f, 4f, 8f, 4f, paint)
                    canvas.drawLine(16f, 4f, 21f, 4f, paint); canvas.drawLine(21f, 4f, 21f, 8f, paint)
                    canvas.drawLine(3f, 16f, 3f, 20f, paint); canvas.drawLine(3f, 20f, 8f, 20f, paint)
                    canvas.drawLine(16f, 20f, 21f, 20f, paint); canvas.drawLine(21f, 20f, 21f, 16f, paint)
                    canvas.drawLine(4f, 12f, 20f, 12f, paint)
                }
                "app-status" -> {
                    // Application grid with a status mark.
                    canvas.drawRoundRect(2.5f, 3f, 9.5f, 10f, 1.3f, 1.3f, paint)
                    canvas.drawRoundRect(12.5f, 3f, 19.5f, 10f, 1.3f, 1.3f, paint)
                    canvas.drawRoundRect(2.5f, 13f, 9.5f, 20f, 1.3f, 1.3f, paint)
                    canvas.drawLine(12f, 17.5f, 15f, 20.5f, paint)
                    canvas.drawLine(15f, 20.5f, 21.5f, 13f, paint)
                }
                "app-list" -> {
                    for (y in arrayOf(5f, 12f, 19f)) {
                        canvas.drawRoundRect(3f, y - 2f, 7f, y + 2f, 1f, 1f, paint)
                        canvas.drawLine(10f, y, 21f, y, paint)
                    }
                }
                "radar" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    canvas.drawCircle(12f, 12f, 4.8f, paint)
                    canvas.drawLine(12f, 12f, 19f, 5f, paint)
                    canvas.drawCircle(19f, 5f, 1.8f, paint)
                }
                "search" -> {
                    canvas.drawCircle(10.5f, 10.5f, 6.5f, paint)
                    canvas.drawLine(15.2f, 15.2f, 21f, 21f, paint)
                }
                "deep-scan" -> {
                    canvas.drawCircle(10f, 10f, 6.5f, paint)
                    canvas.drawLine(15f, 15f, 21.5f, 21.5f, paint)
                    canvas.drawLine(7f, 10f, 10f, 13f, paint)
                    canvas.drawLine(10f, 13f, 14f, 7f, paint)
                }
                "chevron-up", "chevron-down" -> {
                    val top = if (kind == "chevron-up") 15f else 9f
                    val bottom = if (kind == "chevron-up") 9f else 15f
                    path.moveTo(5f, top); path.lineTo(12f, bottom); path.lineTo(19f, top)
                    canvas.drawPath(path, paint)
                }
                "database" -> {
                    canvas.drawOval(android.graphics.RectF(4f, 3f, 20f, 9f), paint)
                    canvas.drawArc(android.graphics.RectF(4f, 10f, 20f, 16f), 0f, 180f, false, paint)
                    canvas.drawArc(android.graphics.RectF(4f, 16f, 20f, 22f), 0f, 180f, false, paint)
                    canvas.drawLine(4f, 6f, 4f, 19f, paint); canvas.drawLine(20f, 6f, 20f, 19f, paint)
                }
                else -> canvas.drawCircle(12f, 12f, 8f, paint)
            }
            canvas.restoreToCount(save)
        }
    }
    fun iconBox(a: Activity, kind: String, color: Int? = null, fill: Int? = null, box: Int = 48): View {
        val p = palette(a)
        val dark = p.bg == 0xFF0A1024.toInt()
        val chosenFill = fill ?: if (dark) 0xFF2D528E.toInt() else 0xFFE5EFFF.toInt()
        val iconColor = color ?: if (dark) 0xFFB4D4FF.toInt() else 0xFF3171C9.toInt()
        val frame = android.widget.FrameLayout(a).apply {
            background = if (fill != null || !dark) shape(chosenFill, dp(a, 15).toFloat())
                else GradientDrawable(GradientDrawable.Orientation.TL_BR,
                    intArrayOf(0xFF345EAA.toInt(), 0xFF233963.toInt())).apply {
                    cornerRadius = dp(a, 15).toFloat()
                }
            layoutParams = LinearLayout.LayoutParams(dp(a, box), dp(a, box))
        }
        val icon = Icon(a, kind, iconColor)
        frame.addView(icon, android.widget.FrameLayout.LayoutParams(dp(a, 26), dp(a, 26), Gravity.CENTER))
        return frame
    }
}
