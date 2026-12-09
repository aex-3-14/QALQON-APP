package uz.qalqon.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uz.qalqon.app.ui.suggestedDebugLogFilename
import uz.qalqon.app.ui.writeDebugSnapshot
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class DebugLogTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun emptyLogReturnsEmptySnapshotAndEmptyPreview() {
        val dir = tempFolder.newFolder("empty")
        val snapshot = DebugLog.readSnapshotFromDir(dir)
        assertEquals("", snapshot)

        val preview = DebugLog.latestLines(snapshot)
        assertEquals("", preview.text)
        assertEquals(0, preview.shownLines)
        assertEquals(0, preview.totalLines)
        assertFalse(preview.truncated)
    }

    @Test
    fun currentLogOnlyReturnsChronologicalLines() {
        val dir = tempFolder.newFolder("current")
        DebugLog.appendLocked(dir, "2026-12-03 14:30:00.000 [INFO] [App] line-1\n")
        DebugLog.appendLocked(dir, "2026-12-03 14:30:01.000 [INFO] [VPN] line-2\n")

        val snapshot = DebugLog.readSnapshotFromDir(dir)
        assertEquals(
            "2026-12-03 14:30:00.000 [INFO] [App] line-1\n" +
                "2026-12-03 14:30:01.000 [INFO] [VPN] line-2\n",
            snapshot
        )

        val preview = DebugLog.latestLines(snapshot)
        assertEquals(2, preview.shownLines)
        assertEquals(2, preview.totalLines)
        assertFalse(preview.truncated)
    }

    @Test
    fun rotatedPairReadsBackupFirstAndCurrentSecondWithFullExportBeyondPreviewLimit() {
        val dir = tempFolder.newFolder("rotated")
        // Use a small rotation threshold so 1500 entries span backup + current files.
        val maxBytes = 40 * 1024L
        for (i in 1..1500) {
            DebugLog.appendLocked(
                dir,
                "2026-12-03 14:30:00.000 [INFO] [Test] entry-${i.toString().padStart(4, '0')}\n",
                maxFileBytes = maxBytes
            )
        }

        val backup = File(dir, DebugLog.PREVIOUS_FILE_NAME)
        val current = File(dir, DebugLog.CURRENT_FILE_NAME)
        assertTrue("Expected rotated backup file to exist", backup.isFile && backup.length() > 0L)
        assertTrue("Expected current log file to exist", current.isFile && current.length() > 0L)

        val snapshot = DebugLog.readSnapshotFromDir(dir)
        val snapshotLines = snapshot.trimEnd('\n').split('\n')
        assertTrue(
            "Export snapshot must retain lines from backup older than 1000-line preview",
            snapshotLines.size > DebugLog.PREVIEW_MAX_LINES
        )
        assertEquals("entry-1500", snapshotLines.last().substringAfter("[Test] "))

        // Verify strict chronological order across the backup -> current boundary.
        val numbers = snapshotLines.map { it.substringAfter("entry-").toInt() }
        for (idx in 1 until numbers.size) {
            assertEquals(numbers[idx - 1] + 1, numbers[idx])
        }

        val preview = DebugLog.latestLines(snapshot)
        assertTrue(preview.truncated)
        assertEquals(DebugLog.PREVIEW_MAX_LINES, preview.shownLines)
        assertEquals(snapshotLines.size, preview.totalLines)
        val previewLines = preview.text.split('\n')
        assertEquals(DebugLog.PREVIEW_MAX_LINES, previewLines.size)
        assertEquals(snapshotLines[snapshotLines.size - DebugLog.PREVIEW_MAX_LINES], previewLines.first())
        assertEquals(snapshotLines.last(), previewLines.last())
    }

    @Test
    fun backupWithoutTrailingNewlineStillSeparatesFromCurrent() {
        val dir = tempFolder.newFolder("boundary")
        File(dir, DebugLog.PREVIOUS_FILE_NAME).writeText("older-line", Charsets.UTF_8)
        File(dir, DebugLog.CURRENT_FILE_NAME).writeText("newer-line\n", Charsets.UTF_8)

        assertEquals("older-line\nnewer-line\n", DebugLog.readSnapshotFromDir(dir))
    }

    @Test
    fun concurrentAppendsAndSnapshotReadsRemainConsistent() {
        val dir = tempFolder.newFolder("concurrent")
        val done = CountDownLatch(2)
        val errors = mutableListOf<Throwable>()

        Thread {
            runCatching {
                for (i in 1..400) {
                    DebugLog.appendLocked(dir, "line-$i\n", maxFileBytes = 2048L)
                }
            }.onFailure { synchronized(errors) { errors.add(it) } }
            done.countDown()
        }.start()

        Thread {
            runCatching {
                for (i in 1..200) {
                    val snap = DebugLog.readSnapshotFromDir(dir)
                    if (snap.isNotEmpty()) {
                        val nums = snap.trimEnd('\n').split('\n').map { it.removePrefix("line-").toInt() }
                        for (j in 1 until nums.size) {
                            assertEquals(nums[j - 1] + 1, nums[j])
                        }
                    }
                }
            }.onFailure { synchronized(errors) { errors.add(it) } }
            done.countDown()
        }.start()

        assertTrue(done.await(15, TimeUnit.SECONDS))
        assertTrue("Unexpected concurrency error: $errors", errors.isEmpty())
    }

    @Test
    fun suggestedFilenameHasExpectedPatternAndLogExtension() {
        val name = suggestedDebugLogFilename(1796290215000L)
        assertTrue(name.startsWith("qalqon-debug-"))
        assertTrue(name.endsWith(".log"))
        assertTrue(Regex("""^qalqon-debug-\d{8}-\d{6}\.log$""").matches(name))
    }

    @Test
    fun writeDebugSnapshotWritesUtf8AndClosesBeforeReturning() {
        var closed = false
        val buffer = ByteArrayOutputStream()
        val trackedStream = object : OutputStream() {
            override fun write(b: Int) { buffer.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) { buffer.write(b, off, len) }
            override fun flush() { buffer.flush() }
            override fun close() {
                closed = true
                buffer.close()
            }
        }
        val content = "2026-12-03 [INFO] [UI] O‘zbekcha · Ўзбекча · Русский · English\n"
        writeDebugSnapshot(trackedStream, content)
        assertTrue("Stream must be closed before reporting success", closed)
        assertEquals(content, buffer.toString(Charsets.UTF_8.name()))
    }

    @Test(expected = IOException::class)
    fun writeDebugSnapshotPropagatesWriteFailure() {
        val failingStream = object : OutputStream() {
            override fun write(b: Int): Unit = throw IOException("Simulated disk full")
        }
        writeDebugSnapshot(failingStream, "log line\n")
    }

    @Test
    fun clearDirDeletesCurrentAndBackupLogsAndAllowsCleanSubsequentWrites() {
        val dir = tempFolder.newFolder("clear")
        val maxBytes = 2048L
        for (i in 1..200) {
            DebugLog.appendLocked(dir, "2026-12-05 19:00:00.000 [INFO] [VPN] line-$i\n", maxFileBytes = maxBytes)
        }
        val current = File(dir, DebugLog.CURRENT_FILE_NAME)
        val backup = File(dir, DebugLog.PREVIOUS_FILE_NAME)
        assertTrue(current.isFile)
        assertTrue(backup.isFile)

        assertTrue(DebugLog.clearDir(dir))
        assertFalse(current.exists())
        assertFalse(backup.exists())
        assertEquals("", DebugLog.readSnapshotFromDir(dir))
        val emptyPreview = DebugLog.latestLines(DebugLog.readSnapshotFromDir(dir))
        assertEquals(0, emptyPreview.totalLines)

        DebugLog.appendLocked(dir, "2026-12-05 19:01:00.000 [INFO] [VPN] fresh-line\n")
        assertEquals("2026-12-05 19:01:00.000 [INFO] [VPN] fresh-line\n", DebugLog.readSnapshotFromDir(dir))
    }
}
