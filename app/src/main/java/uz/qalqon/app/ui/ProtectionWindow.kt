package uz.qalqon.app.ui

import android.os.Build
import android.view.MotionEvent
import android.view.Window

/** Reject the rest of a gesture even when an overlay disappears before UP. */
internal class ObscuredTouchFilter {
    private var blocked = false

    fun blocks(action: Int, flags: Int, cancel: () -> Unit): Boolean {
        if (action == MotionEvent.ACTION_DOWN) blocked = false
        val obscured = flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or
            MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        if (obscured && !blocked) {
            blocked = true
            if (action != MotionEvent.ACTION_DOWN) cancel()
        }
        return blocked
    }
}

internal fun Window.protectTouches() {
    if (Build.VERSION.SDK_INT >= 31) setHideOverlayWindows(true)
    decorView.filterTouchesWhenObscured = true
    val original = callback
    callback = object : Window.Callback by original {
        private val filter = ObscuredTouchFilter()

        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            val blocked = filter.blocks(event.actionMasked, event.flags) {
                val cancel = MotionEvent.obtain(event.downTime, event.eventTime,
                    MotionEvent.ACTION_CANCEL, event.x, event.y, 0)
                try { original.dispatchTouchEvent(cancel) } finally { cancel.recycle() }
            }
            return blocked || original.dispatchTouchEvent(event)
        }
    }
}
