package uz.qalqon.app.core

import android.content.Context
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Rotating diagnostic trail stored in app-private storage.
 * Never write full DNS traffic, message contents, credentials or APK bytes here.
 * Release builds do not record denied domain names on disk, disable logcat debug
 * output, and expose no diagnostic log viewer or export.
 */
object DebugLog {
    private const val TAG = "QALQON-DIAG"
    internal const val MAX_FILE_BYTES = 256 * 1024L
    internal const val CURRENT_FILE_NAME = "qalqon-diagnostics.log"
    internal const val PREVIOUS_FILE_NAME = "qalqon-diagnostics.previous.log"

    private val fileLock = Any()
    private val writer = ThreadPoolExecutor(
        1, 1, 30L, TimeUnit.SECONDS,
        ArrayBlockingQueue(256),
        { task -> Thread(task, "QALQON-DiagLog").apply { isDaemon = true; priority = Thread.MIN_PRIORITY } },
        ThreadPoolExecutor.DiscardOldestPolicy()
    ).apply { allowCoreThreadTimeOut(true) }

    fun info(context: Context, area: String, message: String) = write(context, "INFO", area, message, null)
    fun error(context: Context, area: String, message: String, cause: Throwable? = null) =
        write(context, "ERROR", area, message, cause)

    internal inline fun <T> withFileLock(block: () -> T): T = synchronized(fileLock, block)

    internal fun clearPendingWrites() {
        writer.queue.clear()
    }

    internal fun appendLocked(dir: File, entry: String, maxFileBytes: Long = MAX_FILE_BYTES) {
        val normalized = if (entry.length > 16 * 1024) {
            entry.take(16 * 1024 - 1) + "\n"
        } else if (entry.endsWith('\n')) {
            entry
        } else {
            entry + "\n"
        }
        val entrySize = normalized.toByteArray(Charsets.UTF_8).size
        synchronized(fileLock) {
            val file = File(dir, CURRENT_FILE_NAME)
            val previous = File(dir, PREVIOUS_FILE_NAME)
            if (file.length() > 0L && file.length() + entrySize > maxFileBytes) {
                previous.delete()
                if (!file.renameTo(previous)) file.delete()
            }
            file.appendText(normalized, Charsets.UTF_8)
        }
    }

    private fun write(context: Context, level: String, area: String, message: String, cause: Throwable?) {
        // Even a logging failure must never interrupt VPN traffic, UI frames, or scanning.
        runCatching {
            val appCtx = context.applicationContext
            DebugLogVariant.logcat(TAG, level, area, message, cause)
            val now = System.currentTimeMillis()
            val details = cause?.let { "\n" + Log.getStackTraceString(it) }.orEmpty()
            writer.execute {
                runCatching {
                    val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date(now))
                    val entry = "$stamp [$level] [$area] $message$details\n"
                    appendLocked(appCtx.filesDir, entry)
                }
            }
        }
    }
}
