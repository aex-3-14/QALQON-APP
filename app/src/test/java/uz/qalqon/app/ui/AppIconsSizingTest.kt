package uz.qalqon.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppIconsSizingTest {

    @Test
    fun downscalesOversizedIconsPreservingAspectRatio() {
        assertEquals(84 to 84, AppIcons.scaledDimensions(512, 512, targetPx = 84, allowUpscale = false))
        assertEquals(126 to 63, AppIcons.scaledDimensions(1024, 512, targetPx = 126, allowUpscale = false))
        assertEquals(63 to 126, AppIcons.scaledDimensions(256, 512, targetPx = 126, allowUpscale = false))
    }

    @Test
    fun avoidsUpscalingSmallBitmapDrawablesButAllowsVectorUpscale() {
        assertEquals(48 to 48, AppIcons.scaledDimensions(48, 48, targetPx = 126, allowUpscale = false))
        assertEquals(126 to 126, AppIcons.scaledDimensions(48, 48, targetPx = 126, allowUpscale = true))
    }

    @Test
    fun clampsTargetBoundsAndHandlesUnknownIntrinsicSizes() {
        assertEquals(
            AppIcons.MAX_ICON_PX to AppIcons.MAX_ICON_PX,
            AppIcons.scaledDimensions(1024, 1024, targetPx = 500, allowUpscale = false)
        )
        assertEquals(
            AppIcons.MIN_ICON_PX to AppIcons.MIN_ICON_PX,
            AppIcons.scaledDimensions(-1, -1, targetPx = 16, allowUpscale = true)
        )
    }

    @Test
    fun boundedNegativeCacheEvictsOldestEntriesAndClears() {
        val cache = AppIcons.BoundedNegativeCache(maxEntries = 2)
        cache.markMissing("a:/1.zip:10:1")
        cache.markMissing("a:/2.xapk:20:2")
        assertTrue(cache.contains("a:/1.zip:10:1"))
        cache.markMissing("a:/3.apks:30:3")
        assertEquals(2, cache.size())
        assertTrue(cache.contains("a:/1.zip:10:1"))
        assertFalse(cache.contains("a:/2.xapk:20:2"))
        assertTrue(cache.contains("a:/3.apks:30:3"))
        cache.clear()
        assertEquals(0, cache.size())
        assertFalse(cache.contains("a:/1.zip:10:1"))
    }

    @Test
    fun shouldBindImageRequiresAliveActivityAttachedViewAndMatchingTag() {
        assertTrue(AppIcons.shouldBindImage(activityAlive = true, isAttached = true, currentTag = "k1", expectedKey = "k1"))
        assertFalse(AppIcons.shouldBindImage(activityAlive = false, isAttached = true, currentTag = "k1", expectedKey = "k1"))
        assertFalse(AppIcons.shouldBindImage(activityAlive = true, isAttached = false, currentTag = "k1", expectedKey = "k1"))
        assertFalse(AppIcons.shouldBindImage(activityAlive = true, isAttached = true, currentTag = "k2", expectedKey = "k1"))
        assertFalse(AppIcons.shouldBindImage(activityAlive = true, isAttached = true, currentTag = null, expectedKey = "k1"))
    }
}
