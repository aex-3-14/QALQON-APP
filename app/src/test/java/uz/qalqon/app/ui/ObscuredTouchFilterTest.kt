package uz.qalqon.app.ui

import android.view.MotionEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ObscuredTouchFilterTest {
    @Test fun eitherOverlayFlagSuppressesTheEntireTouch() {
        for (flag in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            val filter = ObscuredTouchFilter()
            val noCancel: () -> Unit = { error("No touch was delivered to the button") }
            assertTrue(filter.blocks(MotionEvent.ACTION_DOWN, flag, noCancel))
            assertTrue(filter.blocks(MotionEvent.ACTION_UP, 0, noCancel))
            assertFalse(filter.blocks(MotionEvent.ACTION_DOWN, 0, noCancel))
            assertFalse(filter.blocks(MotionEvent.ACTION_UP, 0, noCancel))
        }
    }

    @Test fun overlayAppearingDuringPressCancelsButtonBeforeRelease() {
        val filter = ObscuredTouchFilter()
        var cancels = 0
        val cancel = { cancels += 1 }
        assertFalse(filter.blocks(MotionEvent.ACTION_DOWN, 0, cancel))
        assertTrue(filter.blocks(MotionEvent.ACTION_MOVE, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED, cancel))
        assertTrue(filter.blocks(MotionEvent.ACTION_MOVE, MotionEvent.FLAG_WINDOW_IS_OBSCURED, cancel))
        assertTrue(filter.blocks(MotionEvent.ACTION_UP, 0, cancel))
        assertEquals(1, cancels)
    }
}
