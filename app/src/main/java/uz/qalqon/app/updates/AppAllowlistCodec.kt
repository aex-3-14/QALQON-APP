package uz.qalqon.app.updates

import uz.qalqon.app.vpn.packageKey

/** Pure, strict parser and deduplicator for QALQON's updatable VPN protected-app list.
 * Additive to the built-in BrowserPackages and MessengerPackages sets.
 */
internal object AppAllowlistCodec {
    private const val MAX_ENTRIES = 2_000
    private const val MAX_LINES = 5_000
    private val segment = Regex("[A-Za-z][A-Za-z0-9_]*")
    private val forbidden = setOf(
        "uz.qalqon.security", "uz.qalqon.app", "android",
        "com.android.systemui", "com.android.phone", "com.android.settings",
        "com.android.packageinstaller", "com.google.android.packageinstaller",
        "com.android.vending", "com.google.android.gms", "com.google.android.gsf",
        "com.android.providers.downloads"
    )

    fun parse(raw: String): Set<String> {
        val result = LinkedHashSet<String>()
        var lines = 0
        for (line in raw.removePrefix("\uFEFF").lineSequence()) {
            require(++lines <= MAX_LINES) { "Too many app allowlist lines" }
            val item = line.substringBefore('#').trim()
            if (item.isEmpty()) continue
            require(item.length in 3..150 && item.all { it.code in 33..126 } &&
                item.contains('.')) { "Invalid package name: ${item.take(40)}" }
            val parts = item.split('.')
            require(parts.size >= 2 && parts.all { segment.matches(it) }) {
                "Invalid package name: ${item.take(40)}"
            }
            val key = packageKey(item)
            require(key !in forbidden) { "Protected system package not allowed: $item" }
            // Duplicate lines in the remote feed are benign; keep one normalized key per package.
            result.add(key)
            require(result.size <= MAX_ENTRIES) { "Too many app allowlist entries" }
        }
        return result
    }
}
