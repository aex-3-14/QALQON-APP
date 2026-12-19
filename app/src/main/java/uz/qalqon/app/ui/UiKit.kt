package uz.qalqon.app.ui

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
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
    private val DARK_PALETTE = Palette(0xFF0A1024.toInt(), 0xFF202B49.toInt(), 0xFFF8F9FF.toInt(),
        0xFFB9C5E1.toInt(), 0xFF344568.toInt(), 0xFF4B96FF.toInt(), 0xFF252F53.toInt(),
        0xFF34D399.toInt(), 0xFFFF405C.toInt())
    private val LIGHT_PALETTE = Palette(0xFFF5F7FD.toInt(), Color.WHITE, 0xFF14233D.toInt(),
        0xFF526582.toInt(), 0xFFB8C7E0.toInt(), 0xFF206DE5.toInt(), 0xFFEDF2FC.toInt(),
        0xFF0E9F6E.toInt(), 0xFFD92D20.toInt())
    fun palette(a: Activity): Palette {
        val dark = when (Prefs.appearance(a)) {
            "dark" -> true; "light" -> false
            else -> (a.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        }
        return if (dark) DARK_PALETTE else LIGHT_PALETTE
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
            set(value) {
                val clamped = value.coerceIn(0f, 1f)
                if (clamped == field) return
                field = clamped
                invalidate()
            }
        private val ringStrokeInset = dp(a, 20).toFloat()
        private val rect = RectF()
        private var lastPct = -1
        private var lastLabel = "0%"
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
            val radius = minOf(width, height) / 2f - ringStrokeInset
            val x = width / 2f; val y = height / 2f
            paint.color = current.tint
            canvas.drawCircle(x, y, radius, paint)
            paint.color = if (progress >= 1f) current.green else current.blue
            rect.set(x - radius, y - radius, x + radius, y + radius)
            canvas.drawArc(rect, -90f, progress * 360f, false, paint)
            labelPaint.color = current.text
            val pct = if (progress >= 1f) 100 else (progress * 100).toInt()
            if (pct != lastPct) {
                lastPct = pct
                lastLabel = if (pct >= 100) "✓" else "$pct%"
            }
            canvas.drawText(lastLabel, x, y - (labelPaint.ascent() + labelPaint.descent()) / 2f, labelPaint)
        }
    }
    /** Custom vector icon keeps shield and status badge centered in its square on every density. */
    private object IconGeometry {
        val shield = Path().apply {
            moveTo(12f, 2f); lineTo(20f, 6f); lineTo(20f, 12f)
            cubicTo(20f, 17f, 17f, 20f, 12f, 22f)
            cubicTo(7f, 20f, 4f, 17f, 4f, 12f)
            lineTo(4f, 6f); close()
        }
        val shieldTick = Path().apply { moveTo(8f, 12f); lineTo(11f, 15f); lineTo(16f, 9f) }
        val shieldLockShackle = Path().apply {
            moveTo(10f, 11.3f)
            lineTo(10f, 9.8f)
            arcTo(RectF(10f, 7.4f, 14f, 12.2f), 180f, 180f, false)
            lineTo(14f, 11.3f)
        }
        val shieldLockBody = RectF(8.6f, 11.3f, 15.4f, 16.4f)
        val download = Path().apply { moveTo(7f, 11f); lineTo(12f, 16f); lineTo(17f, 11f) }
        val sync = Path().apply {
            moveTo(20f, 8f)
            cubicTo(18.8f, 4.5f, 14.6f, 2.7f, 10.4f, 3.8f)
            cubicTo(7.3f, 4.5f, 5f, 7.2f, 4.2f, 10.1f)
            moveTo(15.3f, 8f); lineTo(20f, 8f); lineTo(20f, 3.3f)
            moveTo(4f, 16f)
            cubicTo(5.5f, 19.4f, 9.8f, 21.2f, 13.7f, 20.2f)
            cubicTo(16.9f, 19.3f, 19f, 16.8f, 19.8f, 13.9f)
            moveTo(8.7f, 16f); lineTo(4f, 16f); lineTo(4f, 20.7f)
        }
        val chevron = Path().apply { moveTo(9f, 4f); lineTo(17f, 12f); lineTo(9f, 20f) }
        val lockArc = RectF(8f, 3f, 16f, 14f)
        val moon = Path().apply {
            moveTo(19.6f, 15.5f)
            cubicTo(18.3f, 16.4f, 16.8f, 16.7f, 15.3f, 16.4f)
            cubicTo(10.4f, 15.4f, 8.6f, 9.9f, 11.4f, 5.5f)
            cubicTo(6.5f, 5.8f, 3.4f, 10f, 4.6f, 14.9f)
            cubicTo(5.5f, 19.3f, 9.7f, 21.9f, 14.1f, 20.8f)
            cubicTo(16.5f, 20.2f, 18.4f, 18.1f, 19.6f, 15.5f)
            close()
        }
        val sunRays = FloatArray(32).also { rays ->
            for (i in 0 until 8) {
                val a = i * Math.PI / 4.0
                val cs = kotlin.math.cos(a).toFloat(); val sn = kotlin.math.sin(a).toFloat()
                val off = i * 4
                rays[off] = 12f + 7f * cs; rays[off + 1] = 12f + 7f * sn
                rays[off + 2] = 12f + 10f * cs; rays[off + 3] = 12f + 10f * sn
            }
        }
        val check = Path().apply { moveTo(5f, 12f); lineTo(10f, 17f); lineTo(19f, 7f) }
        val globeOval = RectF(8f, 3f, 16f, 21f)
        val file = Path().apply {
            moveTo(6f, 2f); lineTo(15f, 2f); lineTo(20f, 7f)
            lineTo(20f, 22f); lineTo(6f, 22f); close()
        }
        val trash = Path().apply {
            moveTo(6f, 8f); lineTo(7f, 21f); lineTo(17f, 21f); lineTo(18f, 8f)
        }
        val bell = Path().apply {
            arcTo(RectF(6f, 2f, 18f, 14f), 180f, 180f, false)
            cubicTo(18f, 12.5f, 19.41f, 13.96f, 20.74f, 15.33f)
            arcTo(RectF(19f, 15f, 21f, 17f), -42f, 132f, false)
            lineTo(4f, 17f)
            arcTo(RectF(3f, 15f, 5f, 17f), 90f, 132f, false)
            cubicTo(4.59f, 13.96f, 6f, 12.5f, 6f, 8f)
            close()
        }
        val bellClapper = RectF(10f, 18f, 14f, 22f)
        val help = Path().apply {
            moveTo(9f, 9f); cubicTo(9f, 5f, 16.5f, 5f, 16.5f, 10f)
            cubicTo(16.5f, 12.5f, 12f, 12f, 12f, 15.5f)
        }
        val warning = Path().apply { moveTo(12f, 2f); lineTo(22f, 20f); lineTo(2f, 20f); close() }
        val home = Path().apply {
            moveTo(3f, 11f); lineTo(12f, 3f); lineTo(21f, 11f)
            lineTo(21f, 21f); lineTo(15f, 21f); lineTo(15f, 15f)
            lineTo(9f, 15f); lineTo(9f, 21f); lineTo(3f, 21f); close()
        }
        val chevronUp = Path().apply { moveTo(5f, 15f); lineTo(12f, 9f); lineTo(19f, 15f) }
        val chevronDown = Path().apply { moveTo(5f, 9f); lineTo(12f, 15f); lineTo(19f, 9f) }
        val dbTop = RectF(4f, 3f, 20f, 9f)
        val dbMid = RectF(4f, 10f, 20f, 16f)
        val dbBot = RectF(4f, 16f, 20f, 22f)
        val circleCheck = Path().apply { moveTo(8.5f, 12.2f); lineTo(11f, 14.7f); lineTo(16f, 9.5f) }
    }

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
            when (kind) {
                "shield" -> canvas.drawPath(IconGeometry.shield, paint)
                "shieldcheck" -> {
                    canvas.drawPath(IconGeometry.shield, paint)
                    canvas.drawPath(IconGeometry.shieldTick, paint)
                }
                "shieldalert" -> {
                    canvas.drawPath(IconGeometry.shield, paint)
                    canvas.drawLine(12f, 8f, 12f, 13.5f, paint)
                    canvas.drawPoint(12f, 16.8f, paint)
                }
                "shieldlock", "shieldkey" -> {
                    canvas.drawPath(IconGeometry.shield, paint)
                    paint.strokeWidth = 1.8f
                    canvas.drawPath(IconGeometry.shieldLockShackle, paint)
                    canvas.drawRoundRect(IconGeometry.shieldLockBody, 1.3f, 1.3f, paint)
                    paint.strokeWidth = 2.2f
                }
                "download" -> {
                    canvas.drawLine(12f, 3f, 12f, 16f, paint)
                    canvas.drawPath(IconGeometry.download, paint); canvas.drawLine(4f, 21f, 20f, 21f, paint)
                }
                "sync" -> {
                    // Standard two-arrow refresh shape, centered and joined at the heads.
                    paint.strokeWidth = 2.25f
                    canvas.drawPath(IconGeometry.sync, paint)
                }
                "chevron" -> canvas.drawPath(IconGeometry.chevron, paint)
                "lock" -> {
                    canvas.drawRoundRect(4f, 10f, 20f, 22f, 2f, 2f, paint)
                    canvas.drawArc(IconGeometry.lockArc, 180f, 180f, false, paint)
                }
                "info" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    canvas.drawLine(12f, 11f, 12f, 17f, paint)
                    canvas.drawCircle(12f, 7f, .7f, paint)
                }
                "moon" -> {
                    // One clean crescent, following the same rounded stroke as other icons.
                    paint.strokeWidth = 2.15f
                    canvas.drawPath(IconGeometry.moon, paint)
                }
                "sun" -> {
                    canvas.drawCircle(12f, 12f, 5f, paint)
                    var i = 0
                    while (i < 32) {
                        canvas.drawLine(IconGeometry.sunRays[i], IconGeometry.sunRays[i + 1], IconGeometry.sunRays[i + 2], IconGeometry.sunRays[i + 3], paint)
                        i += 4
                    }
                }
                "desktop" -> {
                    canvas.drawRoundRect(3f, 4f, 21f, 17f, 1.1f, 1.1f, paint)
                    canvas.drawLine(12f, 17f, 12f, 21f, paint)
                    canvas.drawLine(7f, 21f, 17f, 21f, paint)
                }
                "check" -> canvas.drawPath(IconGeometry.check, paint)
                "checkcircle" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    canvas.drawPath(IconGeometry.circleCheck, paint)
                }
                "globe" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint); canvas.drawLine(3f, 12f, 21f, 12f, paint)
                    canvas.drawOval(IconGeometry.globeOval, paint)
                }
                "file" -> {
                    canvas.drawPath(IconGeometry.file, paint)
                    canvas.drawLine(15f, 2f, 15f, 7f, paint); canvas.drawLine(15f, 7f, 20f, 7f, paint)
                }
                "trash" -> {
                    canvas.drawLine(4f, 6f, 20f, 6f, paint)
                    canvas.drawLine(9f, 3f, 15f, 3f, paint)
                    canvas.drawPath(IconGeometry.trash, paint)
                    canvas.drawLine(10f, 10f, 10f, 18f, paint)
                    canvas.drawLine(14f, 10f, 14f, 18f, paint)
                }
                "clock" -> { canvas.drawCircle(12f, 12f, 9f, paint); canvas.drawLine(12f, 7f, 12f, 12f, paint); canvas.drawLine(12f, 12f, 16f, 14f, paint) }
                "bell" -> {
                    // Balanced flared notification bell with a subtle separated clapper arc.
                    canvas.drawPath(IconGeometry.bell, paint)
                    canvas.drawArc(IconGeometry.bellClapper, 30f, 120f, false, paint)
                }
                "help" -> {
                    canvas.drawCircle(12f, 12f, 9f, paint)
                    canvas.drawPath(IconGeometry.help, paint); canvas.drawCircle(12f, 19f, 1.3f, paint)
                }
                "warning" -> {
                    canvas.drawPath(IconGeometry.warning, paint)
                    canvas.drawLine(12f, 8f, 12f, 14f, paint)
                    canvas.drawPoint(12f, 17f, paint)
                }
                "settings" -> {
                    canvas.drawLine(3f, 7f, 21f, 7f, paint)
                    canvas.drawLine(3f, 17f, 21f, 17f, paint)
                    canvas.drawCircle(16f, 7f, 2.5f, paint); canvas.drawCircle(8f, 17f, 2.5f, paint)
                }
                "home" -> canvas.drawPath(IconGeometry.home, paint)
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
                    for (i in 0..2) {
                        val y = 5f + i * 7f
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
                "chevron-up" -> canvas.drawPath(IconGeometry.chevronUp, paint)
                "chevron-down" -> canvas.drawPath(IconGeometry.chevronDown, paint)
                "database" -> {
                    canvas.drawOval(IconGeometry.dbTop, paint)
                    canvas.drawArc(IconGeometry.dbMid, 0f, 180f, false, paint)
                    canvas.drawArc(IconGeometry.dbBot, 0f, 180f, false, paint)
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
