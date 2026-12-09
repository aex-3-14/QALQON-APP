package uz.qalqon.app.updates

import java.util.Locale

/** Pure, strict parser for QALQON's TXT feed, with no wildcard or URL syntax. */
internal object AllowlistCodec {
    private const val MIN_ENTRIES = 20
    private const val MAX_ENTRIES = 12_000
    private const val MAX_LINES = 30_000
    fun parse(raw: String): Set<String> {
        val result = LinkedHashSet<String>()
        var lines = 0
        for (line in raw.removePrefix("\uFEFF").lineSequence()) {
            require(++lines <= MAX_LINES) { "Too many allowlist lines" }
            val item = line.trim()
            if (item.isEmpty() || item.startsWith('#')) continue
            require(item.length <= 253 && item == item.lowercase(Locale.ROOT) &&
                item.all { it.code in 33..126 } && item.contains('.') &&
                !item.startsWith('.') && !item.endsWith('.') &&
                item.split('.').all { label ->
                    label.length in 1..63 && label.first().isLetterOrDigit() &&
                        label.last().isLetterOrDigit() &&
                        label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
                }) { "Invalid domain: ${item.take(40)}" }
            // Duplicate entries from GitHub are benign; store each valid domain once.
            result.add(item)
            require(result.size <= MAX_ENTRIES) { "Too many allowlist domains" }
        }
        require(result.size >= MIN_ENTRIES) { "Allowlist is missing or unexpectedly small" }
        return result
    }
    fun matches(domains: Set<String>, domain: String): Boolean {
        var candidate = domain.lowercase(Locale.ROOT).trimEnd('.')
        if (candidate in domains) return true
        while (candidate.contains('.')) {
            candidate = candidate.substringAfter('.')
            if (candidate in domains) return true
        }
        return false
    }
}
