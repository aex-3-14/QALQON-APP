package uz.qalqon.app.vpn

/** Browsers plus messenger packages whose embedded web views are to be DNS filtered.
 * Combines the built-in catalogs with the optional online app-allowlist feed without duplicates.
 * Pure Kotlin (no Android runtime dependency) so standalone policy tests compile directly.
 * Must use exact package names, never package-name substring checks.
 */
internal object ProtectedPackages {
    val supported: Set<String> = BrowserPackages.supported + MessengerPackages.supported
    fun supported(online: Set<String>): Set<String> =
        if (online.isEmpty()) supported
        else LinkedHashSet<String>(supported.size + online.size).apply {
            addAll(supported)
            addAll(online)
        }
    fun installed(packages: Collection<String>): Set<String> =
        packages.filterTo(LinkedHashSet()) { it in supported }
    fun installed(packages: Collection<String>, online: Set<String>): Set<String> {
        val allowed = supported(online)
        return packages.filterTo(LinkedHashSet()) { it in allowed }
    }
    fun isExcludedByPolicy(
        packageName: String,
        excluded: Set<String>,
        includedMessengers: Set<String> = emptySet(),
        quad9ForAllMessengers: Boolean = false,
        canAttributePerUid: Boolean = true
    ): Boolean {
        if (packageName in excluded) return true
        if (!canAttributePerUid && packageName in MessengerPackages.supported) {
            return !quad9ForAllMessengers && packageName !in includedMessengers
        }
        return false
    }

    fun isQuad9EnabledForMessenger(
        packageName: String,
        quad9ForAllMessengers: Boolean,
        includedMessengers: Set<String>
    ): Boolean =
        packageName in MessengerPackages.supported &&
            (quad9ForAllMessengers || packageName in includedMessengers)

    fun effective(
        installed: Collection<String>,
        online: Set<String>,
        excluded: Set<String>,
        selfPackage: String? = null,
        includedMessengers: Set<String> = emptySet(),
        quad9ForAllMessengers: Boolean = false,
        canAttributePerUid: Boolean = true
    ): Set<String> {
        val allowed = supported(online)
        return installed.filterTo(LinkedHashSet()) {
            it in allowed &&
                !isExcludedByPolicy(
                    packageName = it,
                    excluded = excluded,
                    includedMessengers = includedMessengers,
                    quad9ForAllMessengers = quad9ForAllMessengers,
                    canAttributePerUid = canAttributePerUid
                ) &&
                it != selfPackage
        }
    }
}
