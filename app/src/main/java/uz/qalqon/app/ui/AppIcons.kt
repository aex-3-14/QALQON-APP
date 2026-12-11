package uz.qalqon.app.ui

import android.app.Activity
import android.content.Context
import android.graphics.drawable.Drawable
import android.util.LruCache
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import java.io.File
import java.lang.ref.WeakReference
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Real app icons loaded outside the UI thread; bounded cache protects low-RAM phones. */
internal object AppIcons {
    // This is a count bound, not unlimited cached Bitmap retention.
    private val cache = LruCache<String, Drawable.ConstantState>(128)
    private val workerSeq = AtomicInteger(1)
    private val io = ThreadPoolExecutor(
        2,
        2,
        15L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(),
        ThreadFactory { task ->
            Thread(task, "QALQON-AppIcons-${workerSeq.getAndIncrement()}").apply {
                isDaemon = true
                priority = (Thread.NORM_PRIORITY - 1).coerceAtLeast(Thread.MIN_PRIORITY)
            }
        }
    ).apply { allowCoreThreadTimeOut(true) }

    private fun iconView(a: Activity, key: String, load: (Context) -> Drawable): View {
        val frame = FrameLayout(a).apply {
            background = UiKit.shape(UiKit.palette(a).tint, UiKit.dp(a, 14).toFloat())
            layoutParams = LinearLayout.LayoutParams(UiKit.dp(a, 46), UiKit.dp(a, 46))
        }
        val image = ImageView(a).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            // Framework placeholder is instant; PackageManager icon decoding is not.
            setImageResource(android.R.drawable.sym_def_app_icon)
            contentDescription = null
        }
        frame.addView(image, FrameLayout.LayoutParams(UiKit.dp(a, 42), UiKit.dp(a, 42), Gravity.CENTER))
        val current = synchronized(cache) { cache.get(key) }
        if (current != null) {
            image.setImageDrawable(current.newDrawable(a.resources).mutate())
        } else {
            val context = a.applicationContext
            val imageRef = WeakReference(image)
            val activityRef = WeakReference(a)
            io.execute {
                val host = activityRef.get()
                if (host == null || host.isFinishing || host.isDestroyed) return@execute
                val target = imageRef.get() ?: return@execute
                val drawable = runCatching { load(context) }.getOrNull() ?: return@execute
                drawable.constantState?.let { state -> synchronized(cache) { cache.put(key, state) } }
                target.post {
                    val act = activityRef.get()
                    if (act != null && !act.isFinishing && !act.isDestroyed) {
                        imageRef.get()?.setImageDrawable(drawable)
                    }
                }
            }
        }
        return frame
    }

    fun installed(a: Activity, pkg: String, modified: Long = 0L): View =
        iconView(a, "i:$pkg:$modified") { context -> context.packageManager.getApplicationIcon(pkg) }

    fun archive(a: Activity, path: String, size: Long = 0L, modified: Long = 0L): View {
        return iconView(a, "a:$path:$size:$modified") { context ->
            val file = File(path)
            if (!file.isFile) throw IllegalArgumentException("APK archive missing")
            @Suppress("DEPRECATION")
            val info = context.packageManager.getPackageArchiveInfo(path, 0)
                ?: throw IllegalArgumentException("Invalid APK archive")
            val application = info.applicationInfo
                ?: throw IllegalArgumentException("Missing application icon")
            application.sourceDir = path
            application.publicSourceDir = path
            application.loadIcon(context.packageManager)
        }
    }
}
