package uz.qalqon.app.core

import android.content.Context
import android.content.SharedPreferences
import uz.qalqon.app.vpn.packageKey

object Prefs {
    private const val FILE = "qalqon_preferences"
    private val PACKAGE_NAME_REGEX = Regex("[a-zA-Z0-9_.]{3,150}")
    private fun p(c: Context) = c.getSharedPreferences(FILE, Context.MODE_PRIVATE)
    fun accepted(c: Context) = p(c).getBoolean("accepted", false) && p(c).getInt("legal_version", 0) >= 5
    fun accept(c: Context) = p(c).edit().putBoolean("accepted", true).putInt("legal_version", 5).apply()
    fun enabled(c: Context) = p(c).getBoolean("enabled", true)
    fun setEnabled(c: Context, yes: Boolean) = p(c).edit().putBoolean("enabled", yes).apply()
    fun strict(c: Context) = p(c).getBoolean("strict", true)
    fun pauseUntil(c: Context) = p(c).getLong("pause_until", 0)
    fun setPauseUntil(c: Context, until: Long) = p(c).edit().putLong("pause_until", until).apply()
    fun effective(c: Context) = accepted(c) && enabled(c) && System.currentTimeMillis() >= pauseUntil(c)
    fun language(c: Context) = p(c).getString("language", "uz") ?: "uz"
    fun setLanguage(c: Context, lang: String) = p(c).edit().putString("language", lang).apply()
    fun appearance(c: Context) = p(c).getString("appearance", "system") ?: "system"
    fun setAppearance(c: Context, mode: String) = p(c).edit().putString("appearance", mode).apply()
    fun advancedVpn(c: Context) = p(c).getBoolean("vpn_advanced", false)
    fun setAdvancedVpn(c: Context, enabled: Boolean) = p(c).edit().putBoolean("vpn_advanced", enabled).apply()
    fun vpnAllowed(c: Context) = p(c).getBoolean("vpn_allowed", false)
    fun setVpnAllowed(c: Context, yes: Boolean) = p(c).edit()
        .putBoolean("vpn_allowed", yes)
        .also { if (yes) it.putBoolean("vpn_ever_enabled", true) }.apply()
    fun vpnWasEnabled(c: Context) = p(c).getBoolean("vpn_ever_enabled", false)
    /** Oversized downloaded archives (>150 MB) are labelled Not scanned unless explicitly enabled. */
    fun scanLargeFiles(c: Context) = p(c).getBoolean("scan_large_files", false)
    fun setScanLargeFiles(c: Context, yes: Boolean) = p(c).edit().putBoolean("scan_large_files", yes).apply()
    fun backgroundScan(c: Context) = p(c).getBoolean("background_scan", true)
    fun setBackgroundScan(c: Context, yes: Boolean) = p(c).edit().putBoolean("background_scan", yes).apply()
    internal fun readBrowserAllowlist(prefs: SharedPreferences) = prefs.getBoolean("browser_allowlist", false)
    fun browserAllowlist(c: Context) = readBrowserAllowlist(p(c))
    fun setBrowserAllowlist(c: Context, enabled: Boolean) = p(c).edit().putBoolean("browser_allowlist", enabled).apply()
    internal fun readAiPhishingProtection(prefs: SharedPreferences) = prefs.getBoolean("ai_phishing_protection", true)
    fun aiPhishingProtection(c: Context) = readAiPhishingProtection(p(c))
    fun setAiPhishingProtection(c: Context, enabled: Boolean) = p(c).edit().putBoolean("ai_phishing_protection", enabled).apply()
    fun aiSensitivityProfile(c: Context): String = p(c).getString("ai_sensitivity_profile", "balanced") ?: "balanced"
    fun setAiSensitivityProfile(c: Context, profile: String) = p(c).edit().putString("ai_sensitivity_profile", profile).apply()
    fun isPaused(c: Context) = System.currentTimeMillis() < pauseUntil(c)
    fun autoUpdates(c: Context) = p(c).getBoolean("auto_updates", true)
    fun setAutoUpdates(c: Context, yes: Boolean) = p(c).edit().putBoolean("auto_updates", yes).apply()
    private class PackageSetCache(@Volatile var raw: String = "", @Volatile var parsed: Set<String> = emptySet())
    private val excludedAppsCache = PackageSetCache()
    private val includedMessengersCache = PackageSetCache()

    private fun parsePackageSet(raw: String): Set<String> {
        if (raw.isEmpty()) return emptySet()
        return raw.split(',').map(::packageKey).filter { PACKAGE_NAME_REGEX.matches(it) }.toSet()
    }

    private fun readPackageSet(prefs: SharedPreferences, key: String, cache: PackageSetCache? = null): Set<String> {
        val raw = prefs.getString(key, "").orEmpty()
        if (raw.isEmpty()) return emptySet()
        if (cache != null && cache.raw == raw) return cache.parsed
        val parsed = parsePackageSet(raw)
        if (cache != null) {
            cache.raw = raw
            cache.parsed = parsed
        }
        return parsed
    }

    internal fun readQuad9ForMessengers(prefs: SharedPreferences): Boolean =
        prefs.getBoolean("vpn_quad9_messengers", false)

    fun quad9ForMessengers(c: Context): Boolean = readQuad9ForMessengers(p(c))

    fun setQuad9ForMessengers(c: Context, enabled: Boolean) {
        // The global override must not erase individual choices.
        p(c).edit().putBoolean("vpn_quad9_messengers", enabled).apply()
    }

    internal fun readVpnExcludedApps(prefs: SharedPreferences): Set<String> =
        readPackageSet(prefs, "vpn_exclusions", excludedAppsCache)

    internal fun readVpnIncludedMessengers(prefs: SharedPreferences): Set<String> =
        readPackageSet(prefs, "vpn_included_messengers", includedMessengersCache)

    fun vpnExcludedApps(c: Context): Set<String> = readVpnExcludedApps(p(c))

    fun addVpnExcluded(c: Context, packageName: String) {
        if (!PACKAGE_NAME_REGEX.matches(packageKey(packageName))) return
        val next = (vpnExcludedApps(c) + packageKey(packageName)).joinToString(",")
        p(c).edit().putString("vpn_exclusions", next).apply()
    }

    fun removeVpnExcluded(c: Context, packageName: String) =
        p(c).edit().putString("vpn_exclusions", (vpnExcludedApps(c) - packageKey(packageName)).joinToString(",")).apply()

    fun vpnIncludedMessengers(c: Context): Set<String> = readVpnIncludedMessengers(p(c))

    fun addVpnIncludedMessenger(c: Context, packageName: String) {
        if (!PACKAGE_NAME_REGEX.matches(packageKey(packageName))) return
        val nextIncluded = (vpnIncludedMessengers(c) + packageKey(packageName)).joinToString(",")
        val nextExcluded = (vpnExcludedApps(c) - packageKey(packageName)).joinToString(",")
        p(c).edit()
            .putString("vpn_included_messengers", nextIncluded)
            .putString("vpn_exclusions", nextExcluded)
            .apply()
    }

    fun removeVpnIncludedMessenger(c: Context, packageName: String) =
        p(c).edit()
            .putString("vpn_included_messengers", (vpnIncludedMessengers(c) - packageKey(packageName)).joinToString(","))
            .apply()

    fun setIndividualQuad9Choices(c: Context, packages: Collection<String>) {
        val cleaned = packages.asSequence()
            .map(::packageKey)
            .filter { PACKAGE_NAME_REGEX.matches(it) }
            .distinct()
            .joinToString(",")
        p(c).edit()
            .putBoolean("vpn_quad9_messengers", false)
            .putString("vpn_included_messengers", cleaned)
            .apply()
    }

    fun setVpnAppExcluded(c: Context, packageName: String, exclude: Boolean) {
        if (!PACKAGE_NAME_REGEX.matches(packageKey(packageName))) return
        if (exclude) addVpnExcluded(c, packageName)
        else removeVpnExcluded(c, packageName)
    }
    fun isOnboarded(c: Context) = p(c).getBoolean("onboarded", false)
    fun setOnboarded(c: Context) = p(c).edit().putBoolean("onboarded", true).apply()
}
