package uz.qalqon.app.security

import android.content.Context

/**
 * Durable post-install scan queue keyed by exact full packageName (never hash-modulo job IDs),
 * plus pure boot-time version diff reconciliation.
 */
data class PendingScanItem(
    val packageName: String,
    val isUpdate: Boolean,
    val enqueuedAt: Long
)

interface QueueStorage {
    fun read(): String?
    fun write(data: String): Boolean
}

class PersistentScanQueue(private val storage: QueueStorage) {
    private var loaded = false
    private val items = LinkedHashMap<String, PendingScanItem>()

    private fun ensureLoaded() {
        if (loaded) return
        loaded = true
        val raw = storage.read() ?: return
        for (line in raw.lineSequence()) {
            if (line.isBlank()) continue
            val parts = line.split('\t')
            if (parts.size < 3) continue
            val pkg = parts[0].trim()
            if (pkg.isEmpty()) continue
            val isUpdate = parts[1] == "1" || parts[1].equals("true", ignoreCase = true)
            val at = parts[2].toLongOrNull() ?: 0L
            items[pkg] = PendingScanItem(pkg, isUpdate, at)
        }
    }

    private fun persist(): Boolean {
        val serialized = items.values.joinToString("\n") { item ->
            val cleanPkg = item.packageName.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
            "$cleanPkg\t${if (item.isUpdate) 1 else 0}\t${item.enqueuedAt}"
        }
        return storage.write(serialized)
    }

    @Synchronized
    fun enqueue(packageName: String, isUpdate: Boolean, nowMs: Long = System.currentTimeMillis()): Boolean {
        val pkg = packageName.trim().replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
        if (pkg.isEmpty()) return false
        ensureLoaded()
        val prev = items[pkg]
        val next = if (prev != null) {
            PendingScanItem(pkg, prev.isUpdate || isUpdate, minOf(prev.enqueuedAt, nowMs))
        } else {
            PendingScanItem(pkg, isUpdate, nowMs)
        }
        items[pkg] = next
        if (!persist()) {
            if (prev != null) items[pkg] = prev else items.remove(pkg)
            return false
        }
        return true
    }

    @Synchronized
    fun enqueueAll(entries: List<Pair<String, Boolean>>, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (entries.isEmpty()) return true
        ensureLoaded()
        val snapshot = LinkedHashMap(items)
        var changed = false
        for ((rawPkg, isUpdate) in entries) {
            val pkg = rawPkg.trim().replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
            if (pkg.isEmpty()) continue
            val prev = items[pkg]
            val next = if (prev != null) {
                PendingScanItem(pkg, prev.isUpdate || isUpdate, minOf(prev.enqueuedAt, nowMs))
            } else {
                PendingScanItem(pkg, isUpdate, nowMs)
            }
            if (prev != next) {
                items[pkg] = next
                changed = true
            }
        }
        if (!changed) return true
        if (!persist()) {
            items.clear()
            items.putAll(snapshot)
            return false
        }
        return true
    }

    @Synchronized
    fun peekAll(): List<PendingScanItem> {
        ensureLoaded()
        return items.values.toList()
    }

    @Synchronized
    fun peekNext(): PendingScanItem? {
        ensureLoaded()
        return items.values.firstOrNull()
    }

    @Synchronized
    fun remove(packageName: String): Boolean {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return false
        ensureLoaded()
        val prev = items.remove(pkg) ?: return true
        if (!persist()) {
            items[pkg] = prev
            return false
        }
        return true
    }

    @Synchronized
    fun contains(packageName: String): Boolean {
        ensureLoaded()
        return packageName.trim() in items
    }

    @Synchronized
    fun size(): Int {
        ensureLoaded()
        return items.size
    }

    @Synchronized
    fun isEmpty(): Boolean {
        ensureLoaded()
        return items.isEmpty()
    }
}

object PostInstallQueue {
    private const val PREFS = "qalqon_post_install_queue"
    private const val KEY = "pending_items"
    @Volatile
    private var instance: PersistentScanQueue? = null

    private fun queue(c: Context): PersistentScanQueue {
        instance?.let { return it }
        synchronized(this) {
            instance?.let { return it }
            val appCtx = c.applicationContext
            val storage = object : QueueStorage {
                override fun read(): String? =
                    appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null)

                override fun write(data: String): Boolean =
                    appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .edit().putString(KEY, data).commit()
            }
            return PersistentScanQueue(storage).also { instance = it }
        }
    }

    fun enqueue(c: Context, packageName: String, isUpdate: Boolean): Boolean =
        queue(c).enqueue(packageName, isUpdate)

    fun enqueueAll(c: Context, entries: List<Pair<String, Boolean>>): Boolean =
        queue(c).enqueueAll(entries)

    fun peekNext(c: Context): PendingScanItem? = queue(c).peekNext()

    fun peekAll(c: Context): List<PendingScanItem> = queue(c).peekAll()

    fun remove(c: Context, packageName: String): Boolean = queue(c).remove(packageName)

    fun size(c: Context): Int = queue(c).size()

    fun isNotEmpty(c: Context): Boolean = !queue(c).isEmpty()
}

object RebootVersionReconciler {
    data class InstalledVersion(
        val packageName: String,
        val versionCode: Long,
        val lastUpdateTime: Long,
        val systemApp: Boolean
    )

    data class SavedVersion(
        val packageName: String,
        val versionCode: Long,
        val lastUpdateTime: Long,
        val systemApp: Boolean,
        val inspected: Boolean
    )

    data class DiffResult(
        val toEnqueue: List<Pair<String, Boolean>>,
        val uninstalled: List<String>
    )

    fun shouldReconcile(baselineCompletedAt: Long): Boolean = baselineCompletedAt > 0L

    fun computeDiff(
        installed: List<InstalledVersion>,
        saved: List<SavedVersion>,
        selfPackageName: String
    ): DiffResult {
        val installedByPkg = installed.associateBy { it.packageName }
        val savedByPkg = saved.associateBy { it.packageName }
        val uninstalled = saved
            .filter { it.packageName != selfPackageName && it.packageName !in installedByPkg }
            .map { it.packageName }
        val toEnqueue = ArrayList<Pair<String, Boolean>>()
        for (app in installed) {
            if (app.packageName == selfPackageName) continue
            val prev = savedByPkg[app.packageName]
            if (prev == null) {
                if (!app.systemApp) {
                    toEnqueue += app.packageName to false
                }
            } else {
                val versionChanged =
                    (prev.versionCode >= 0L && app.versionCode >= 0L && prev.versionCode != app.versionCode) ||
                        prev.lastUpdateTime != app.lastUpdateTime ||
                        prev.systemApp != app.systemApp
                if (versionChanged) {
                    toEnqueue += app.packageName to true
                } else if (!prev.inspected && !app.systemApp) {
                    toEnqueue += app.packageName to false
                }
            }
        }
        return DiffResult(toEnqueue, uninstalled)
    }
}

/**
 * Pure, unit-testable tracker of the last post-install scanned (versionCode, dbRevision)
 * per packageName so each app version is scanned at most once per threat-DB revision.
 */
class PostInstallVersionTracker(private val storage: QueueStorage) {
    private var loaded = false
    private val scanned = LinkedHashMap<String, Pair<Long, Long>>()

    private fun ensureLoaded() {
        if (loaded) return
        loaded = true
        val raw = storage.read() ?: return
        for (line in raw.lineSequence()) {
            if (line.isBlank()) continue
            val parts = line.split('\t')
            if (parts.size < 3) continue
            val pkg = parts[0].trim()
            val ver = parts[1].toLongOrNull() ?: continue
            val rev = parts[2].toLongOrNull() ?: continue
            if (pkg.isNotEmpty() && ver >= 0L) {
                scanned[pkg] = ver to rev
            }
        }
    }

    private fun persist(): Boolean {
        val entries = scanned.entries.toList().takeLast(2000)
        val serialized = entries.joinToString("\n") { (pkg, pair) ->
            val cleanPkg = pkg.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
            "$cleanPkg\t${pair.first}\t${pair.second}"
        }
        return storage.write(serialized)
    }

    @Synchronized
    fun hasScanned(packageName: String, versionCode: Long, dbRevision: Long): Boolean {
        if (versionCode < 0L) return false
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return false
        ensureLoaded()
        return scanned[pkg] == (versionCode to dbRevision)
    }

    @Synchronized
    fun markScanned(packageName: String, versionCode: Long, dbRevision: Long): Boolean {
        if (versionCode < 0L) return false
        val pkg = packageName.trim().replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
        if (pkg.isEmpty()) return false
        ensureLoaded()
        val prev = scanned[pkg]
        scanned[pkg] = versionCode to dbRevision
        if (!persist()) {
            if (prev != null) scanned[pkg] = prev else scanned.remove(pkg)
            return false
        }
        return true
    }

    @Synchronized
    fun remove(packageName: String): Boolean {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return false
        ensureLoaded()
        val prev = scanned.remove(pkg) ?: return true
        if (!persist()) {
            scanned[pkg] = prev
            return false
        }
        return true
    }
}

object PostInstallVersionStore {
    private const val PREFS = "qalqon_post_install_versions"
    private const val KEY = "scanned_versions"
    @Volatile
    private var instance: PostInstallVersionTracker? = null

    private fun tracker(c: Context): PostInstallVersionTracker {
        instance?.let { return it }
        synchronized(this) {
            instance?.let { return it }
            val appCtx = c.applicationContext
            val storage = object : QueueStorage {
                override fun read(): String? =
                    appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null)

                override fun write(data: String): Boolean =
                    appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .edit().putString(KEY, data).commit()
            }
            return PostInstallVersionTracker(storage).also { instance = it }
        }
    }

    fun hasScanned(c: Context, packageName: String, versionCode: Long, dbRevision: Long): Boolean =
        tracker(c).hasScanned(packageName, versionCode, dbRevision)

    fun markScanned(c: Context, packageName: String, versionCode: Long, dbRevision: Long): Boolean =
        tracker(c).markScanned(packageName, versionCode, dbRevision)

    fun remove(c: Context, packageName: String): Boolean = tracker(c).remove(packageName)
}

/**
 * Pure post-install scan gating policy for API < 30 vs API 30+.
 */
object PostInstallScanPolicy {
    data class Decision(
        val shouldScan: Boolean,
        val skipHeuristicsAndDex: Boolean
    )

    fun evaluate(
        sdkInt: Int,
        isSystemApp: Boolean,
        alreadyScannedSameVersion: Boolean,
        installingPackageName: String?,
        initiatingPackageName: String?,
        isVerifiedSystemPackage: (String) -> Boolean
    ): Decision {
        if (sdkInt < 30 && isSystemApp) {
            return Decision(shouldScan = false, skipHeuristicsAndDex = true)
        }
        if (alreadyScannedSameVersion) {
            return Decision(shouldScan = false, skipHeuristicsAndDex = true)
        }
        val canSkipHeuristics = OfficialAppStores.canSkipPostInstallScan(
            sdkInt = sdkInt,
            installingPackageName = installingPackageName,
            initiatingPackageName = initiatingPackageName,
            isVerifiedSystemPackage = isVerifiedSystemPackage
        )
        return Decision(shouldScan = true, skipHeuristicsAndDex = canSkipHeuristics)
    }
}
