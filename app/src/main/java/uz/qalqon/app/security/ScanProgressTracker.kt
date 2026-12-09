package uz.qalqon.app.security

/** Visual progress for a scan with a dynamically discovered storage phase.
 * Only the full completion result reaches 100% (the Worker changes the screen then).
 * This does not change the actual number of APKs inspected or the scan verdicts.
 */
internal class ScanProgressTracker(private val deep: Boolean, private val fileOnly: Boolean) {
    private var installedTotal = 0
    private var shownPercent = 0

    fun update(checked: Int, total: Int, phase: String): Int {
        val proposed = if (deep || fileOnly) {
            if (phase == "apps") {
                installedTotal = total
                if (total <= 0) 0 else (65L * checked.coerceAtLeast(0) / total).toInt()
            } else {
                // Every processed file advances this estimate, even if the
                // directory walker discovers another batch later.
                val doneFiles = (checked - installedTotal).coerceAtLeast(0)
                val base = if (deep) 65 else 0
                val range = if (deep) 34 else 99
                base + (range.toLong() * doneFiles / (doneFiles + 40L)).toInt()
            }
        } else if (total > 0) {
            (99L * checked.coerceAtLeast(0) / total).toInt()
        } else 0
        shownPercent = maxOf(shownPercent, proposed.coerceIn(0, 99))
        return shownPercent
    }
}
