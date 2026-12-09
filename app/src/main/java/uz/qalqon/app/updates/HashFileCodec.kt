package uz.qalqon.app.updates

/** Hash string validation helpers (pure JVM, no Android dependency). */
object HashFileCodec {
    fun isHash(h: String): Boolean = h.length == 64 && h.all { it in '0'..'9' || it in 'a'..'f' }

    fun parseLine(line: String): String? {
        val trimmed = line.trim()
        if (trimmed.length != 64) return null
        val lower = trimmed.lowercase(java.util.Locale.ROOT)
        return if (isHash(lower)) lower else null
    }
}
