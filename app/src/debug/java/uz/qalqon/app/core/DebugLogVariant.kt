package uz.qalqon.app.core

import android.content.Context
import android.util.Log
import java.io.File

internal object DebugLogVariant {
    fun logcat(tag: String, level: String, area: String, message: String, cause: Throwable?) {
        if (level == "ERROR") Log.e(tag, "[$area] $message", cause)
        else Log.i(tag, "[$area] $message")
    }
}

internal val DebugLog.PREVIEW_MAX_LINES: Int
    get() = 1000

internal data class DebugLogPreview(
    val text: String,
    val shownLines: Int,
    val totalLines: Int,
    val truncated: Boolean
)

/**
 * Reads the retained diagnostic logs (rotated backup first, current file second) under the
 * same lock used by rotation and append, then releases the lock before returning.
 * Callers must invoke this off the UI thread; it never goes through [DebugLog]'s writer so
 * exports cannot be dropped under load.
 */
internal fun DebugLog.snapshot(context: Context): String = runCatching {
    readSnapshotFromDir(context.applicationContext.filesDir)
}.getOrDefault("")

/** Deletes current and rotated diagnostic log files and discards queued pending writes. */
internal fun DebugLog.clear(context: Context): Boolean = runCatching {
    clearPendingWrites()
    clearDir(context.applicationContext.filesDir)
}.getOrDefault(false)

internal fun DebugLog.clearDir(dir: File): Boolean = withFileLock {
    val current = File(dir, CURRENT_FILE_NAME)
    val previous = File(dir, PREVIOUS_FILE_NAME)
    val currOk = !current.exists() || current.delete()
    val prevOk = !previous.exists() || previous.delete()
    currOk && prevOk
}

internal fun DebugLog.readSnapshotFromDir(dir: File): String = withFileLock {
    val previous = File(dir, PREVIOUS_FILE_NAME)
    val current = File(dir, CURRENT_FILE_NAME)
    val prevText = if (previous.isFile) previous.readText(Charsets.UTF_8) else ""
    val currText = if (current.isFile) current.readText(Charsets.UTF_8) else ""
    when {
        prevText.isEmpty() -> currText
        currText.isEmpty() -> prevText
        prevText.endsWith('\n') -> prevText + currText
        else -> prevText + "\n" + currText
    }
}

internal fun DebugLog.latestLines(snapshot: String, maxLines: Int = PREVIEW_MAX_LINES): DebugLogPreview {
    if (snapshot.isEmpty() || maxLines <= 0) {
        return DebugLogPreview(text = "", shownLines = 0, totalLines = 0, truncated = false)
    }
    val split = snapshot.split('\n')
    val lines = if (split.isNotEmpty() && split.last().isEmpty()) split.dropLast(1) else split
    if (lines.isEmpty()) {
        return DebugLogPreview(text = "", shownLines = 0, totalLines = 0, truncated = false)
    }
    val total = lines.size
    val truncated = total > maxLines
    val slice = if (truncated) lines.subList(total - maxLines, total) else lines
    return DebugLogPreview(
        text = slice.joinToString("\n"),
        shownLines = slice.size,
        totalLines = total,
        truncated = truncated
    )
}
