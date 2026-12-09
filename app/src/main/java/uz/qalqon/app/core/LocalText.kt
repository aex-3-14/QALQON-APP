package uz.qalqon.app.core

import android.content.Context

/** Small shared translator for foreground notifications outside MainActivity. */
internal object LocalText {
    fun of(c: Context, uz: String, uzc: String, ru: String, en: String): String =
        when (Prefs.language(c)) {
            "uzc" -> uzc
            "ru" -> ru
            "en" -> en
            else -> uz
        }
}
