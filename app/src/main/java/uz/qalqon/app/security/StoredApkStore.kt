package uz.qalqon.app.security

import android.content.Context
import android.os.Environment
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Findings for APK archives in shared storage, not installed applications.
 * Entries are updated in bounded batches and kept across resumable scans.
 * The full APK and its SHA-256 are never copied into preferences.
 */
object StoredApkStore {
    private const val PREFS = "stored_apk_results"
    private const val MAX_ENTRIES = 1500
    data class Entry(val path: String, val packageName: String, val verdict: Verdict,
                     val reason: String, val size: Long, val modified: Long) {
        val filename: String get() = File(path).name
    }
    private fun prefs(c: Context) = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Do not accidentally manage system/private APKs or files outside shared storage. */
    fun isSharedApk(file: File): Boolean = runCatching {
        val root = Environment.getExternalStorageDirectory().canonicalFile
        val f = file.canonicalFile
        val rootPrefix = if (root.path.endsWith(File.separator)) root.path else root.path + File.separator
        if (!f.path.startsWith(rootPrefix)) return@runCatching false
        val relative = f.relativeTo(root).invariantSeparatorsPath
        f.isFile && SplitArchiveScanner.classifyFileName(f.name) != null &&
            relative.isNotBlank() && relative != "." &&
            relative.split('/').none { it == ".." } &&
            !relative.substringBefore('/').equals("Android", ignoreCase = true)
    }.getOrDefault(false)

    @Synchronized fun load(c: Context): List<Entry> = runCatching {
        val array = JSONArray(prefs(c).getString("entries", "[]"))
        (0 until minOf(array.length(), MAX_ENTRIES)).mapNotNull { i ->
            runCatching {
                val o = array.getJSONObject(i)
                Entry(o.getString("path"), o.optString("package"),
                    Verdict.valueOf(o.getString("verdict")), o.optString("reason"),
                    o.getLong("size"), o.getLong("modified"))
            }.getOrNull()
        }.filter { isSharedApk(File(it.path)) }
    }.getOrDefault(emptyList())

    @Synchronized fun add(c: Context, batch: List<Entry>) {
        if (batch.isEmpty()) return
        val merged = LinkedHashMap<String, Entry>()
        for (entry in load(c)) merged[entry.path] = entry
        for (entry in batch) if (isSharedApk(File(entry.path))) merged[entry.path] = entry
        val data = JSONArray()
        merged.values.asSequence().sortedWith(
            compareBy<Entry> { entry ->
                when {
                    entry.verdict == Verdict.MALICIOUS -> 0
                    entry.verdict == Verdict.SUSPICIOUS -> 1
                    entry.reason.startsWith("Overlay permission requested") -> 2
                    else -> 3
                }
            }.thenByDescending { it.modified }.thenBy { it.path }
        )
            .take(MAX_ENTRIES).forEach { entry ->
                data.put(JSONObject().put("path", entry.path).put("package", entry.packageName)
                    .put("verdict", entry.verdict.name).put("reason", entry.reason.take(240))
                    .put("size", entry.size).put("modified", entry.modified))
            }
        prefs(c).edit().putString("entries", data.toString()).apply()
    }

    @Synchronized fun remove(c: Context, path: String) {
        val data = JSONArray()
        for (entry in load(c).filter { it.path != path })
            data.put(JSONObject().put("path", entry.path).put("package", entry.packageName)
                .put("verdict", entry.verdict.name).put("reason", entry.reason)
                .put("size", entry.size).put("modified", entry.modified))
        prefs(c).edit().putString("entries", data.toString()).apply()
    }
}
