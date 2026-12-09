package uz.qalqon.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class DebugLogCoreTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun appendLockedNormalizesNewlinesAndPreservesOrder() {
        val dir = tempFolder.newFolder("append_core")
        DebugLog.appendLocked(dir, "2026-12-07 10:00:00.000 [INFO] [App] first-without-newline")
        DebugLog.appendLocked(dir, "2026-12-07 10:00:01.000 [INFO] [VPN] second-with-newline\n")

        val current = File(dir, DebugLog.CURRENT_FILE_NAME)
        assertTrue(current.isFile)
        assertEquals(
            "2026-12-07 10:00:00.000 [INFO] [App] first-without-newline\n" +
                "2026-12-07 10:00:01.000 [INFO] [VPN] second-with-newline\n",
            current.readText(Charsets.UTF_8)
        )
    }

    @Test
    fun appendLockedTruncatesOversizedEntriesAndRotates() {
        val dir = tempFolder.newFolder("rotate_core")
        val oversized = "X".repeat(20_000)
        DebugLog.appendLocked(dir, oversized, maxFileBytes = 20_000L)

        val current = File(dir, DebugLog.CURRENT_FILE_NAME)
        val firstContent = current.readText(Charsets.UTF_8)
        assertEquals(16 * 1024, firstContent.length)
        assertTrue(firstContent.endsWith('\n'))

        DebugLog.appendLocked(dir, "Y".repeat(5_000), maxFileBytes = 20_000L)
        val backup = File(dir, DebugLog.PREVIOUS_FILE_NAME)
        assertTrue(backup.isFile)
        assertEquals(firstContent, backup.readText(Charsets.UTF_8))
        assertTrue(current.readText(Charsets.UTF_8).startsWith("YYYY"))
    }

    @Test
    fun concurrentAppendLockedCallsRemainConsistent() {
        val dir = tempFolder.newFolder("concurrent_core")
        val workers = 4
        val perWorker = 100
        val latch = CountDownLatch(workers)
        val errors = mutableListOf<Throwable>()

        repeat(workers) { workerIdx ->
            Thread {
                runCatching {
                    for (i in 1..perWorker) {
                        DebugLog.appendLocked(dir, "w$workerIdx-$i\n", maxFileBytes = 1024L * 1024L)
                    }
                }.onFailure { synchronized(errors) { errors.add(it) } }
                latch.countDown()
            }.start()
        }

        assertTrue(latch.await(15, TimeUnit.SECONDS))
        assertTrue("Unexpected concurrency error: $errors", errors.isEmpty())
        val current = File(dir, DebugLog.CURRENT_FILE_NAME)
        assertFalse(File(dir, DebugLog.PREVIOUS_FILE_NAME).exists())
        val lines = current.readText(Charsets.UTF_8).trimEnd('\n').split('\n')
        assertEquals(workers * perWorker, lines.size)
    }
}
