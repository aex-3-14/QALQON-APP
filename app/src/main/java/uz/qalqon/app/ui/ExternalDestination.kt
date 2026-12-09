package uz.qalqon.app.ui

/** External launches may select a page only after the user completes setup. */
internal fun externalDestination(value: String?, onboarded: Boolean): String? =
    value?.takeIf { onboarded && it in setOf("home", "apps", "history", "scan", "dns", "advanced_details") }
