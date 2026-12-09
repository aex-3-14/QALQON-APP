package uz.qalqon.app.security

/**
 * Verified official Android app store installer package identifiers and display names.
 * Official store trust requires a preinstalled system store (FLAG_SYSTEM or
 * FLAG_UPDATED_SYSTEM_APP) and verified install-source metadata (no signing
 * certificate verification).
 */
object OfficialAppStores {
    val stores: Map<String, String> = mapOf(
        "com.android.vending" to "Google Play Store",
        "com.sec.android.app.samsungapps" to "Samsung Galaxy Store",
        "com.huawei.appmarket" to "Huawei AppGallery",
        "com.xiaomi.mipicks" to "Xiaomi GetApps",
        "com.xiaomi.market" to "Xiaomi App Store",
        "com.oppo.market" to "OPPO App Market",
        "com.heytap.market" to "HeyTap App Market",
        "com.bbk.appstore" to "Vivo / iQOO V-Appstore",
        "com.vivo.appstore" to "Vivo / iQOO V-Appstore",
        "com.hihonor.appmarket" to "HONOR App Market",
        "com.transsnet.store" to "TECNO / Infinix / itel Palm Store",
        "com.meizu.mstore" to "Meizu App Store",
        "com.lenovo.leos.appstore" to "Lenovo App Store"
    )

    fun storeName(packageName: String?): String? {
        val key = packageName?.trim()?.lowercase() ?: return null
        return stores[key]
    }

    fun exactStoreName(packageName: String?): String? {
        val key = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return stores[key]
    }

    fun isOfficial(packageName: String?): Boolean = storeName(packageName) != null

    fun isUnverifiedStoreApp(packageName: String?, isSystemApp: Boolean): Boolean =
        !isSystemApp && isOfficial(packageName)

    private val sideloadInstallers = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.miui.packageinstaller",
        "com.oplus.appdetail",
        "com.coloros.appdetail",
        "com.vivo.appinstaller",
        "com.huawei.appinstaller",
        "com.android.shell"
    )

    fun isUnofficialStoreUpdate(
        isUpdate: Boolean,
        isSystemApp: Boolean,
        installingPackageName: String?,
        initiatingPackageName: String? = null,
        originatingPackageName: String? = null,
        wasPreviouslyOfficialStore: Boolean = false,
        isVerifiedSystemPackage: (String) -> Boolean
    ): Boolean {
        if (!isUpdate || isSystemApp) return false
        if (resolveVerified(installingPackageName, initiatingPackageName, isVerifiedSystemPackage) != null) {
            return false
        }
        val installing = installingPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val initiating = initiatingPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val originating = originatingPackageName?.trim()?.takeIf { it.isNotEmpty() }
        if (installing == null && initiating == null && originating == null) {
            return wasPreviouslyOfficialStore
        }
        if (initiating?.lowercase() in sideloadInstallers || installing?.lowercase() in sideloadInstallers) {
            return true
        }
        if (initiating != null && !isVerifiedSystemPackage(initiating)) return true
        if (installing != null && !isVerifiedSystemPackage(installing)) return true
        if (originating != null && !isVerifiedSystemPackage(originating) && exactStoreName(originating) == null) {
            return true
        }
        return false
    }

    fun resolveVerified(
        installingPackageName: String?,
        initiatingPackageName: String? = null,
        isVerifiedSystemPackage: (String) -> Boolean
    ): String? {
        val installing = installingPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val initiating = initiatingPackageName?.trim()?.takeIf { it.isNotEmpty() }

        val verifiedInitiating = initiating?.let { pkg ->
            exactStoreName(pkg)?.takeIf { isVerifiedSystemPackage(pkg) }
        }
        // On Android 11+, when initiatingPackageName is present, it must itself be a verified
        // preinstalled official system store (rejects adb -i / com.android.shell / droppers).
        if (initiating != null && verifiedInitiating == null) return null

        val verifiedInstalling = installing?.let { pkg ->
            exactStoreName(pkg)?.takeIf { isVerifiedSystemPackage(pkg) }
        }
        if (installing != null && verifiedInstalling == null) return null

        return verifiedInstalling ?: verifiedInitiating
    }

    /**
     * On API 30+, verified official-store installs via InstallSourceInfo may skip
     * sideload heuristics and DEX checks in post-install scans. On Android 8-10 (API < 30),
     * getInstallerPackageName() is not sufficient to skip post-install scanning.
     */
    fun canSkipPostInstallScan(
        sdkInt: Int,
        installingPackageName: String?,
        initiatingPackageName: String? = null,
        isVerifiedSystemPackage: (String) -> Boolean
    ): Boolean {
        if (sdkInt < 30) return false
        return resolveVerified(installingPackageName, initiatingPackageName, isVerifiedSystemPackage) != null
    }
}
