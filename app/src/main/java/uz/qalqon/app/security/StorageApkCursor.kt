package uz.qalqon.app.security

import android.content.Context
import android.os.Environment
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.ArrayDeque
import java.util.Locale
import java.util.PriorityQueue
import java.util.concurrent.atomic.AtomicBoolean

/** Persistent, incremental shared-storage cursor, bounded by *200 candidates* per batch.
 * A directory with >500 APKs is traversed across multiple runs, not truncated.
 * Traverses dot-prefixed subdirectories up to [MAX_HIDDEN_DEPTH] while skipping
 * Android private data, .thumbnails, and .Trash.
 */
internal object StorageApkCursor {
    private const val BATCH = 200
    private const val MAX_PENDING = 30_000
    private const val MAX_DIRS = 90
    internal const val MAX_DEPTH = 12
    internal const val MAX_HIDDEN_DEPTH = 4
    private val mutex = Any()
    private data class Folder(
        val path: String,
        val depth: Int,
        val after: String = "",
        val hiddenDepth: Int = 0
    )
    data class Batch(val files: List<File>, val unfinished: Boolean,
                     val inaccessible: Int, val error: String = "")
    private fun checkpoint(c: Context) = AtomicFile(File(c.filesDir, "apk-storage-checkpoint.json"))
    private fun fresh() = JSONObject().put("directories", JSONArray().put(
        JSONObject().put("path", Environment.getExternalStorageDirectory().absolutePath)
            .put("depth", 0).put("after", "").put("hiddenDepth", 0)))
        .put("files", JSONArray()).put("inaccessible", 0).put("error", "")
    private fun load(c: Context): JSONObject = runCatching {
        JSONObject(checkpoint(c).openRead().bufferedReader().use { it.readText() })
    }.getOrElse { fresh() }
    private fun save(c: Context, state: JSONObject) {
        val file = checkpoint(c)
        val out = file.startWrite()
        try { out.write(state.toString().toByteArray(Charsets.UTF_8)); file.finishWrite(out) }
        catch (e: Exception) { file.failWrite(out); throw e }
    }

    internal fun nextHiddenDepth(dirName: String, currentHiddenDepth: Int): Int = when {
        currentHiddenDepth > 0 -> currentHiddenDepth + 1
        dirName.startsWith(".") -> 1
        else -> 0
    }

    internal fun shouldSkipDirectory(name: String, depth: Int, hiddenDepth: Int): Boolean {
        if (depth >= MAX_DEPTH) return true
        if (depth == 0 && name.equals("Android", ignoreCase = true)) return true
        val lower = name.lowercase(Locale.ROOT)
        if (lower == ".thumbnails" || lower == ".trash" || lower.startsWith(".trash-")) return true
        if (nextHiddenDepth(name, hiddenDepth) > MAX_HIDDEN_DEPTH) return true
        return false
    }

    internal fun isEligibleFileName(name: String): Boolean =
        SplitArchiveScanner.classifyFileName(name) != null

    internal data class DirectoryScanResult(
        val selected: List<File>,
        val totalEligible: Int
    )

    internal fun listEligibleInDirectory(
        folder: File,
        depth: Int,
        hiddenDepth: Int,
        after: String = "",
        limit: Int = BATCH
    ): DirectoryScanResult {
        val first = PriorityQueue<File>(limit + 1, compareByDescending { it.name })
        var eligible = 0
        Files.newDirectoryStream(folder.toPath()).use { stream ->
            for (path in stream) {
                val item = path.toFile()
                if (item.name <= after) continue
                if (Files.isSymbolicLink(path)) continue // no symlink traversal cycles
                val directory = Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
                if (directory) {
                    if (shouldSkipDirectory(item.name, depth, hiddenDepth)) continue
                } else {
                    // Filter by extension before opening or inspecting the file.
                    if (!isEligibleFileName(item.name)) continue
                    if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) continue
                }
                eligible++
                if (first.size < limit) first.add(item)
                else {
                    val tail = first.peek()
                    if (tail != null && item.name < tail.name) {
                        first.remove()
                        first.add(item)
                    }
                }
            }
        }
        return DirectoryScanResult(first.toList().sortedBy { it.name }, eligible)
    }

    /** Pure traversal helper for JVM unit tests (same filtering/depth rules as [next]). */
    internal fun collectScannableFiles(
        root: File,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): List<File> {
        val results = ArrayList<File>()
        val dirs = ArrayDeque<Folder>()
        dirs.add(Folder(root.absolutePath, depth = 0, after = "", hiddenDepth = 0))
        while (!cancel.get() && dirs.isNotEmpty()) {
            val cursor = dirs.removeFirst()
            val scan = runCatching {
                listEligibleInDirectory(File(cursor.path), cursor.depth, cursor.hiddenDepth, cursor.after, BATCH)
            }.getOrNull() ?: continue
            if (scan.totalEligible > scan.selected.size && scan.selected.isNotEmpty()) {
                dirs.addFirst(cursor.copy(after = scan.selected.last().name))
            }
            for (item in scan.selected) {
                if (Files.isDirectory(item.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                    dirs.addLast(
                        Folder(
                            path = item.absolutePath,
                            depth = cursor.depth + 1,
                            hiddenDepth = nextHiddenDepth(item.name, cursor.hiddenDepth)
                        )
                    )
                } else {
                    results.add(item)
                }
            }
        }
        return results
    }

    fun next(c: Context, cancel: AtomicBoolean): Batch = synchronized(mutex) {
        val state = load(c)
        val dirs = ArrayDeque<Folder>()
        val pendingFiles = ArrayDeque<String>()
        val dirsJson = state.optJSONArray("directories") ?: JSONArray()
        val filesJson = state.optJSONArray("files") ?: JSONArray()
        for (i in 0 until dirsJson.length()) {
            val entry = dirsJson.optJSONObject(i) ?: continue
            dirs.add(
                Folder(
                    path = entry.optString("path"),
                    depth = entry.optInt("depth"),
                    after = entry.optString("after"),
                    hiddenDepth = entry.optInt("hiddenDepth", 0)
                )
            )
        }
        for (i in 0 until filesJson.length()) pendingFiles.add(filesJson.optString(i))
        var inaccessible = state.optInt("inaccessible")
        if (dirs.isEmpty() && pendingFiles.isEmpty()) {
            // Starting a fresh storage traversal resets the prior scan's inaccessible counter.
            dirs.add(Folder(Environment.getExternalStorageDirectory().absolutePath, 0, hiddenDepth = 0))
            inaccessible = 0
        }
        var error = ""
        var visited = 0
        while (!cancel.get() && dirs.isNotEmpty() && pendingFiles.size < BATCH && visited < MAX_DIRS) {
            if (dirs.size + pendingFiles.size >= MAX_PENDING) {
                error = "Too many pending folders; scan paused at resource budget"
                break
            }
            val cursor = dirs.removeFirst()
            val folder = File(cursor.path)
            val scan = try {
                listEligibleInDirectory(folder, cursor.depth, cursor.hiddenDepth, cursor.after, BATCH)
            } catch (e: Exception) {
                inaccessible++
                visited++
                continue
            }
            val selected = scan.selected
            // A cursor with the last emitted name can resume even if the directory
            // is bigger than the checkpoint limit; no 500-file terminal cutoff.
            if (scan.totalEligible > selected.size && selected.isNotEmpty()) {
                dirs.addFirst(cursor.copy(after = selected.last().name))
            }
            for (item in selected) {
                if (Files.isDirectory(item.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                    dirs.addLast(
                        Folder(
                            path = item.absolutePath,
                            depth = cursor.depth + 1,
                            hiddenDepth = nextHiddenDepth(item.name, cursor.hiddenDepth)
                        )
                    )
                } else {
                    pendingFiles.addLast(item.absolutePath)
                }
            }
            visited++
        }
        val batchFiles = pendingFiles.take(BATCH).map(::File)
        save(c, JSONObject().put("directories", JSONArray().apply {
            dirs.forEach {
                put(JSONObject().put("path", it.path).put("depth", it.depth)
                    .put("after", it.after).put("hiddenDepth", it.hiddenDepth))
            }
        }).put("files", JSONArray(pendingFiles.toList()))
            .put("inaccessible", inaccessible).put("error", error))
        Batch(batchFiles, dirs.isNotEmpty() || pendingFiles.size > batchFiles.size || error.isNotEmpty(),
            inaccessible, error)
    }
    /** Exactly-once-in-the-checkpoint acknowledgement after actual inspection. */
    fun acknowledge(c: Context, processed: List<File>) = synchronized(mutex) {
        if (processed.isEmpty()) return@synchronized
        val state = load(c)
        val consumed = processed.map { it.absolutePath }.toSet()
        val items = state.optJSONArray("files") ?: JSONArray()
        state.put("files", JSONArray().apply {
            for (i in 0 until items.length()) if (items.optString(i) !in consumed) put(items.optString(i))
        })
        save(c, state)
    }
}
