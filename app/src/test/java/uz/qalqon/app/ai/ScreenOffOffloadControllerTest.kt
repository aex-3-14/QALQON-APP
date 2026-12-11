package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Test

class ScreenOffOffloadControllerTest {

    @Test
    fun screenOffDelayConstantIsThirtySeconds() {
        assertEquals(30_000L, AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)
    }

    @Test
    fun screenOffDelaysAndOffloadsWhenStillNonInteractive() {
        val scheduled = mutableListOf<Triple<Long, () -> Unit, BooleanArray>>()
        var interactive = false
        var offloadCount = 0

        val controller = ScreenOffOffloadController(
            scheduleTask = { delayMs, task ->
                val cancelled = booleanArrayOf(false)
                scheduled += Triple(delayMs, task, cancelled)
                val cancelFn: () -> Unit = { cancelled[0] = true }
                cancelFn
            },
            isScreenInteractive = { interactive },
            performOffload = { offloadCount++ }
        )

        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)

        assertEquals(1, scheduled.size)
        assertEquals(30_000L, scheduled[0].first)
        assertEquals(0, offloadCount)

        scheduled[0].second.invoke()
        assertEquals(1, offloadCount)
    }

    @Test
    fun screenOffSkipsOffloadWhenDeviceIsInteractiveAtFireTime() {
        val tasks = mutableListOf<() -> Unit>()
        var interactive = true
        var offloadCount = 0

        val controller = ScreenOffOffloadController(
            scheduleTask = { _, task ->
                tasks += task
                null
            },
            isScreenInteractive = { interactive },
            performOffload = { offloadCount++ }
        )

        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)
        assertEquals(1, tasks.size)

        tasks[0].invoke()
        assertEquals(0, offloadCount)
    }

    @Test
    fun screenOnCancelsPendingOffload() {
        val scheduled = mutableListOf<Pair<() -> Unit, BooleanArray>>()
        var offloadCount = 0

        val controller = ScreenOffOffloadController(
            scheduleTask = { _, task ->
                val cancelled = booleanArrayOf(false)
                scheduled += task to cancelled
                { cancelled[0] = true }
            },
            isScreenInteractive = { false },
            performOffload = { offloadCount++ }
        )

        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)
        controller.onScreenOn()

        assertEquals(true, scheduled[0].second[0])
        // Even if a stale queued runnable still fires after cancellation, it must be a no-op.
        scheduled[0].first.invoke()
        assertEquals(0, offloadCount)
    }

    @Test
    fun cancelCancelsPendingOffload() {
        val scheduled = mutableListOf<Pair<() -> Unit, BooleanArray>>()
        var offloadCount = 0

        val controller = ScreenOffOffloadController(
            scheduleTask = { _, task ->
                val cancelled = booleanArrayOf(false)
                scheduled += task to cancelled
                { cancelled[0] = true }
            },
            isScreenInteractive = { false },
            performOffload = { offloadCount++ }
        )

        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)
        controller.cancel()

        assertEquals(true, scheduled[0].second[0])
        scheduled[0].first.invoke()
        assertEquals(0, offloadCount)
    }

    @Test
    fun repeatedScreenOffSupersedesPriorTimer() {
        val scheduled = mutableListOf<Pair<() -> Unit, BooleanArray>>()
        var offloadCount = 0

        val controller = ScreenOffOffloadController(
            scheduleTask = { _, task ->
                val cancelled = booleanArrayOf(false)
                scheduled += task to cancelled
                { cancelled[0] = true }
            },
            isScreenInteractive = { false },
            performOffload = { offloadCount++ }
        )

        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)
        controller.onScreenOff(AiPhishingStore.SCREEN_OFF_OFFLOAD_MS)

        assertEquals(2, scheduled.size)
        assertEquals(true, scheduled[0].second[0])
        assertEquals(false, scheduled[1].second[0])

        scheduled[0].first.invoke()
        assertEquals(0, offloadCount)

        scheduled[1].first.invoke()
        assertEquals(1, offloadCount)
    }
}
