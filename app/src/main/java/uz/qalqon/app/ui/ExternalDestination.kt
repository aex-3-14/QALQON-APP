package uz.qalqon.app.ui

/** External launches may select a page only after the user completes setup. */
internal fun externalDestination(value: String?, onboarded: Boolean): String? =
    value?.takeIf { onboarded && it in setOf("home", "history", "dns", "web_home", "advanced_details") }
