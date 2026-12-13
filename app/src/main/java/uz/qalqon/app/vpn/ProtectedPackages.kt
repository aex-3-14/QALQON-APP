package uz.qalqon.app.vpn

import java.util.Locale

/** Comparison key only. Android APIs must receive PackageManager's original spelling. */
internal fun packageKey(name: String): String = name.trim().lowercase(Locale.ROOT)

internal enum class AppCategory {
    BROWSER, MESSENGER;

    fun isQuad9EnabledForMessenger(
        packageName: String,
        quad9ForAllMessengers: Boolean,
        includedMessengers: Set<String>
    ): Boolean = this == MESSENGER &&
        (quad9ForAllMessengers || packageKey(packageName) in includedMessengers)

    fun isExcludedByPolicy(
        packageName: String,
        excluded: Set<String>,
        includedMessengers: Set<String> = emptySet(),
        quad9ForAllMessengers: Boolean = false,
        canAttributePerUid: Boolean = true
    ): Boolean = packageKey(packageName) in excluded ||
        (!canAttributePerUid && this == MESSENGER &&
            !isQuad9EnabledForMessenger(packageName, quad9ForAllMessengers, includedMessengers))
}

/** Built-ins keep their policy. A new package in both feeds gets browser protection. */
internal class ProtectedPackages(
    onlineBrowsers: Set<String> = emptySet(),
    onlineMessengers: Set<String> = emptySet()
) {
    private companion object {
        fun MutableMap<String, AppCategory>.add(names: Set<String>, category: AppCategory) {
            for (name in names) {
                val key = packageKey(name)
                if (key.isNotEmpty()) putIfAbsent(key, category)
            }
        }

        val defaults = buildMap<String, AppCategory> {
            add(BrowserPackages.supported, AppCategory.BROWSER)
            add(MessengerPackages.supported, AppCategory.MESSENGER)
        }
    }

    private val categories = buildMap<String, AppCategory> {
        putAll(defaults)
        add(onlineBrowsers, AppCategory.BROWSER)
        add(onlineMessengers, AppCategory.MESSENGER)
    }

    val size get() = categories.size
    val additionalCount get() = size - defaults.size

    fun category(name: String): AppCategory? = categories[packageKey(name)]

    /** Both settings screens and the VPN consume this same de-duplicated, installed-only snapshot. */
    fun installed(packages: Collection<String>, selfPackage: String? = null): Map<String, AppCategory> {
        val seen = HashSet<String>()
        val self = selfPackage?.let(::packageKey)
        return buildMap {
            for (name in packages) {
                val key = packageKey(name)
                val category = categories[key] ?: continue
                if (key != self && seen.add(key)) put(name.trim(), category)
            }
        }
    }

    fun effective(
        installed: Collection<String>,
        excluded: Set<String>,
        selfPackage: String? = null,
        includedMessengers: Set<String> = emptySet(),
        quad9ForAllMessengers: Boolean = false,
        canAttributePerUid: Boolean = true
    ): Set<String> = installed(installed, selfPackage).filterNot { (name, category) ->
        category.isExcludedByPolicy(name, excluded, includedMessengers, quad9ForAllMessengers, canAttributePerUid)
    }.keys
}
