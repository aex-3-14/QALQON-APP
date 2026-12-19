package uz.qalqon.app.ui

import android.app.Activity
import android.app.ActivityManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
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

/** Real app icons downscaled off the UI thread with a byte-bounded, trimmable bitmap cache. */
internal object AppIcons {
    private const val ICON_SLOT_DP = 42
    internal const val MIN_ICON_PX = 48
    internal const val MAX_ICON_PX = 168
    private const val NORMAL_CACHE_BYTES = 4 * 1024 * 1024
    private const val LOW_RAM_CACHE_BYTES = 2 * 1024 * 1024
    private const val NEGATIVE_CACHE_MAX_ENTRIES = 256

    internal class BoundedNegativeCache(private val maxEntries: Int) {
        private val entries = object : LinkedHashMap<String, Boolean>(32, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean =
                size > maxEntries
        }

        fun contains(key: String): Boolean = entries[key] != null
        fun markMissing(key: String) {
            entries[key] = true
        }
        fun clear() = entries.clear()
        fun size(): Int = entries.size
    }

    private class PendingWaiter(
        val imageRef: WeakReference<ImageView>,
        val activityRef: WeakReference<Activity>,
        val key: String
    )

    internal fun shouldBindImage(
        activityAlive: Boolean,
        isAttached: Boolean,
        currentTag: Any?,
        expectedKey: String
    ): Boolean = activityAlive && isAttached && currentTag == expectedKey

    private val cacheLock = Any()
    @Volatile private var ramChecked = false
    @Volatile private var maxBytes = NORMAL_CACHE_BYTES
    @Volatile private var cache: LruCache<String, Bitmap>? = null
    private val negativeCache = BoundedNegativeCache(NEGATIVE_CACHE_MAX_ENTRIES)
    private val inFlight = HashMap<String, MutableList<PendingWaiter>>()
    private val cacheGeneration = AtomicInteger(0)

    // Never recycle evicted bitmaps manually: an attached ImageView may still draw one.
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

    internal fun scaledDimensions(
        intrinsicW: Int,
        intrinsicH: Int,
        targetPx: Int,
        allowUpscale: Boolean
    ): Pair<Int, Int> {
        val maxSize = targetPx.coerceIn(MIN_ICON_PX, MAX_ICON_PX)
        if (intrinsicW <= 0 || intrinsicH <= 0) return maxSize to maxSize
        val rawScale = minOf(maxSize.toFloat() / intrinsicW, maxSize.toFloat() / intrinsicH)
        val scale = if (allowUpscale) rawScale else minOf(1f, rawScale)
        val w = (intrinsicW * scale).toInt().coerceIn(1, maxSize)
        val h = (intrinsicH * scale).toInt().coerceIn(1, maxSize)
        return w to h
    }

    private fun ensureBudget(context: Context) {
        if (ramChecked) return
        val lowRam = runCatching {
            context.getSystemService(ActivityManager::class.java)?.isLowRamDevice == true
        }.getOrDefault(false)
        synchronized(cacheLock) {
            if (ramChecked) return
            ramChecked = true
            if (lowRam) {
                maxBytes = LOW_RAM_CACHE_BYTES
                cache?.resize(LOW_RAM_CACHE_BYTES)
            }
        }
    }

    private fun renderScaledBitmap(raw: Drawable, targetPx: Int): Bitmap? = runCatching {
        val drawable = raw.mutate()
        val allowUpscale = drawable !is BitmapDrawable
        val (outW, outH) = scaledDimensions(
            drawable.intrinsicWidth,
            drawable.intrinsicHeight,
            targetPx,
            allowUpscale
        )
        val bitmap = Bitmap.createBitmap(outW, outH, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, outW, outH)
        drawable.draw(canvas)
        bitmap
    }.getOrNull()

    fun evictAll() {
        cacheGeneration.incrementAndGet()
        synchronized(cacheLock) {
            cache?.evictAll()
            negativeCache.clear()
        }
    }

    @Suppress("DEPRECATION")
    fun onTrimMemory(level: Int) {
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW) {
            evictAll()
        } else if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_MODERATE) {
            synchronized(cacheLock) { cache?.trimToSize(maxBytes / 2) }
        }
    }

    private fun iconView(
        a: Activity,
        key: String,
        negativeCacheable: Boolean = false,
        load: (Context) -> Drawable?
    ): View {
        val context = a.applicationContext
        ensureBudget(context)
        val targetPx = UiKit.dp(a, ICON_SLOT_DP).coerceIn(MIN_ICON_PX, MAX_ICON_PX)
        val frame = FrameLayout(a).apply {
            background = UiKit.shape(UiKit.palette(a).tint, UiKit.dp(a, 14).toFloat())
            layoutParams = LinearLayout.LayoutParams(UiKit.dp(a, 46), UiKit.dp(a, 46))
        }
        val image = ImageView(a).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            tag = key
            // Framework placeholder is instant; PackageManager icon decoding is not.
            setImageResource(android.R.drawable.sym_def_app_icon)
            contentDescription = null
        }
        frame.addView(image, FrameLayout.LayoutParams(UiKit.dp(a, ICON_SLOT_DP), UiKit.dp(a, ICON_SLOT_DP), Gravity.CENTER))
        val waiter = PendingWaiter(WeakReference(image), WeakReference(a), key)
        var cached: Bitmap? = null
        var knownMissing = false
        var shouldStart = false
        synchronized(cacheLock) {
            cached = cache?.get(key)
            if (cached == null) {
                if (negativeCacheable && negativeCache.contains(key)) {
                    knownMissing = true
                } else {
                    val existing = inFlight[key]
                    if (existing != null) {
                        existing.add(waiter)
                    } else {
                        inFlight[key] = ArrayList<PendingWaiter>(2).apply { add(waiter) }
                        shouldStart = true
                    }
                }
            }
        }
        if (cached != null) {
            image.setImageBitmap(cached)
            return frame
        }
        if (knownMissing || !shouldStart) return frame

        val gen = cacheGeneration.get()
        try {
            io.execute {
                var bitmap: Bitmap? = null
                var attempted = false
                try {
                    val hasLiveWaiter = synchronized(cacheLock) {
                        inFlight[key]?.any { w ->
                            val host = w.activityRef.get()
                            host != null && !host.isFinishing && !host.isDestroyed && w.imageRef.get() != null
                        } == true
                    }
                    if (hasLiveWaiter) {
                        attempted = true
                        val drawable = try {
                            load(context)
                        } catch (_: Exception) {
                            null
                        }
                        if (drawable != null) {
                            bitmap = renderScaledBitmap(drawable, targetPx)
                        }
                    }
                } finally {
                    val waiters = synchronized(cacheLock) {
                        if (cacheGeneration.get() == gen) {
                            if (bitmap != null) {
                                val c = cache ?: object : LruCache<String, Bitmap>(maxBytes) {
                                    override fun sizeOf(k: String, value: Bitmap): Int =
                                        value.allocationByteCount.coerceAtLeast(1)
                                }.also { cache = it }
                                c.put(key, bitmap)
                            } else if (negativeCacheable && attempted) {
                                negativeCache.markMissing(key)
                            }
                        }
                        inFlight.remove(key).orEmpty()
                    }
                    val resolved = bitmap
                    if (resolved != null) {
                        for (w in waiters) {
                            val target = w.imageRef.get() ?: continue
                            val act = w.activityRef.get() ?: continue
                            if (act.isFinishing || act.isDestroyed) continue
                            val imageRef = w.imageRef
                            val actRef = w.activityRef
                            val expectedKey = w.key
                            target.post {
                                val currentAct = actRef.get()
                                val bound = imageRef.get() ?: return@post
                                val alive = currentAct != null && !currentAct.isFinishing && !currentAct.isDestroyed
                                if (shouldBindImage(alive, bound.isAttachedToWindow, bound.tag, expectedKey)) {
                                    bound.setImageBitmap(resolved)
                                }
                            }
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            synchronized(cacheLock) { inFlight.remove(key) }
            throw t
        }
        return frame
    }

    fun installed(a: Activity, pkg: String, modified: Long = 0L): View =
        iconView(a, "i:$pkg:$modified") { context -> context.packageManager.getApplicationIcon(pkg) }

    fun archive(a: Activity, path: String, size: Long = 0L, modified: Long = 0L): View {
        return iconView(a, "a:$path:$size:$modified", negativeCacheable = true) { context ->
            val file = File(path)
            if (!file.isFile) return@iconView null
            @Suppress("DEPRECATION")
            val info = context.packageManager.getPackageArchiveInfo(path, 0) ?: return@iconView null
            val application = info.applicationInfo ?: return@iconView null
            application.sourceDir = path
            application.publicSourceDir = path
            application.loadIcon(context.packageManager)
        }
    }
}
