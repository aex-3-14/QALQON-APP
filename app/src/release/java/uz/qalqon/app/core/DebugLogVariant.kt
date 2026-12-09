package uz.qalqon.app.core

/** Release diagnostic log variant: disables logcat output and excludes viewer/export helpers. */
internal object DebugLogVariant {
    fun logcat(
        @Suppress("UNUSED_PARAMETER") tag: String,
        @Suppress("UNUSED_PARAMETER") level: String,
        @Suppress("UNUSED_PARAMETER") area: String,
        @Suppress("UNUSED_PARAMETER") message: String,
        @Suppress("UNUSED_PARAMETER") cause: Throwable?
    ) {}
}
