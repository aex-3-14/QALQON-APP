package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IdleOffloadControllerTest {

    @Test
    fun armsTimerAndAlarmAndAlarmWakeOffloadsWhileIgnoringFrozenTimerFire() {
        val timers = mutableListOf<Triple<Long, () -> Unit, BooleanArray>>()
        val alarms = mutableListOf<Triple<Long, () -> Unit, BooleanArray>>()
        var loaded = true
        var idleExpired = true
        var offloadCalls = 0

        val controller = IdleOffloadController(
            scheduleTimer = { delayMs, task ->
                val cancelled = booleanArrayOf(false)
                timers += Triple(delayMs, task, cancelled)
                val cancelFn: () -> Unit = { cancelled[0] = true }
                cancelFn
            },
            scheduleAlarm = { delayMs, task ->
                val cancelled = booleanArrayOf(false)
                alarms += Triple(delayMs, task, cancelled)
                val cancelFn: () -> Unit = { cancelled[0] = true }
                cancelFn
            },
            tryOffloadIfIdle = {
                if (loaded && idleExpired) {
                    loaded = false
                    offloadCalls++
                    true
                } else false
            },
            isWeightsLoaded = { loaded },
            remainingIdleMs = { 10_000L }
        )

        controller.schedule(AiPhishingStore.DEFAULT_IDLE_OFFLOAD_MS)
        assertTrue(controller.isArmed())
        assertEquals(1, timers.size)
        assertEquals(1, alarms.size)
        assertEquals(360_000L, timers[0].first)
        assertEquals(360_000L, alarms[0].first)

        // Simulate CPU waking from Deep Sleep: AlarmManager fires while frozen timer had not fired.
        alarms[0].second.invoke()
        assertEquals(1, offloadCalls)
        assertFalse(controller.isArmed())
        assertTrue(timers[0].third[0])

        // Late timer fire from the same ticket must be a no-op.
        timers[0].second.invoke()
        assertEquals(1, offloadCalls)
    }

    @Test
    fun earlyFireWhenStillActiveReschedulesBothTimerAndAlarm() {
        val timers = mutableListOf<Triple<Long, () -> Unit, BooleanArray>>()
        val alarms = mutableListOf<Triple<Long, () -> Unit, BooleanArray>>()
        var loaded = true
        var idleExpired = false
        var remainingMs = 120_000L
        var offloadCalls = 0

        val controller = IdleOffloadController(
            scheduleTimer = { delayMs, task ->
                val cancelled = booleanArrayOf(false)
                timers += Triple(delayMs, task, cancelled)
                val cancelFn: () -> Unit = { cancelled[0] = true }
                cancelFn
            },
            scheduleAlarm = { delayMs, task ->
                val cancelled = booleanArrayOf(false)
                alarms += Triple(delayMs, task, cancelled)
                val cancelFn: () -> Unit = { cancelled[0] = true }
                cancelFn
            },
            tryOffloadIfIdle = {
                if (loaded && idleExpired) {
                    loaded = false
                    offloadCalls++
                    true
                } else false
            },
            isWeightsLoaded = { loaded },
            remainingIdleMs = { remainingMs }
        )

        controller.schedule(AiPhishingStore.DEFAULT_IDLE_OFFLOAD_MS)
        timers[0].second.invoke()

        assertEquals(0, offloadCalls)
        assertTrue(controller.isArmed())
        assertTrue(alarms[0].third[0])
        assertEquals(2, timers.size)
        assertEquals(2, alarms.size)
        assertEquals(120_000L, timers[1].first)
        assertEquals(120_000L, alarms[1].first)

        idleExpired = true
        alarms[1].second.invoke()
        assertEquals(1, offloadCalls)
        assertFalse(controller.isArmed())
        assertTrue(timers[1].third[0])
    }

    @Test
    fun cancelCancelsBothAndSuppressesStaleCallbacks() {
        val timers = mutableListOf<Pair<() -> Unit, BooleanArray>>()
        val alarms = mutableListOf<Pair<() -> Unit, BooleanArray>>()
        var offloadCalls = 0

        val controller = IdleOffloadController(
            scheduleTimer = { _, task ->
                val cancelled = booleanArrayOf(false)
                timers += task to cancelled
                { cancelled[0] = true }
            },
            scheduleAlarm = { _, task ->
                val cancelled = booleanArrayOf(false)
                alarms += task to cancelled
                { cancelled[0] = true }
            },
            tryOffloadIfIdle = {
                offloadCalls++
                true
            },
            isWeightsLoaded = { true },
            remainingIdleMs = { 5_000L }
        )

        controller.schedule(AiPhishingStore.DEFAULT_IDLE_OFFLOAD_MS)
        controller.cancel()

        assertFalse(controller.isArmed())
        assertTrue(timers[0].second[0])
        assertTrue(alarms[0].second[0])

        timers[0].first.invoke()
        alarms[0].first.invoke()
        assertEquals(0, offloadCalls)
    }
}
