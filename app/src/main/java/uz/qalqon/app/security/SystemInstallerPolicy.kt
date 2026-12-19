package uz.qalqon.app.security

/**
 * Pure policy for verifying that an accessibility event source belongs to a genuine
 * system package installer rather than a spoofed package name or unrelated system app.
 */
internal object SystemInstallerPolicy {
    data class PackageIdentity(
        val packageName: String,
        val isSystemApp: Boolean,
        val hasInstallPackagesPermission: Boolean,
        val signedWithPlatformKey: Boolean,
        val signingCertSha256: Set<String>,
        val handlesSystemInstallIntent: Boolean
    )

    val knownSystemInstallerPackages: Set<String> = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.samsung.android.packageinstaller.ui",
        "com.miui.packageinstaller",
        "com.miui.securitycenter",
        "com.oplus.packageinstaller",
        "com.oplus.appdetail",
        "com.coloros.appdetail",
        "com.coloros.safecenter",
        "com.huawei.android.packageinstaller",
        "com.huawei.systemmanager",
        "com.vivo.packageinstaller",
        "com.iqoo.secure",
        "com.transsion.packageinstaller"
    )

    private val excludedPackages: Set<String> = setOf(
        "android",
        "com.android.settings",
        "com.android.systemui",
        "com.android.vending",
        "com.google.android.gms",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.oplus.securitypermission",
        "com.vivo.permissionmanager",
        "uz.qalqon.security",
        "uz.qalqon.app"
    )

    fun isExcludedPackage(packageName: String): Boolean =
        packageName in excludedPackages || OfficialAppStores.isOfficial(packageName)

    fun isVerifiedSystemInstaller(
        identity: PackageIdentity,
        resolvedInstallerCertSha256: Set<String> = emptySet()
    ): Boolean {
        val pkg = identity.packageName
        if (pkg.isEmpty() || pkg != pkg.trim()) return false
        if (isExcludedPackage(pkg)) return false
        if (!identity.isSystemApp) return false
        if (identity.signingCertSha256.isEmpty()) return false

        val sharesResolvedInstallerCert = resolvedInstallerCertSha256.isNotEmpty() &&
            identity.signingCertSha256.any { it in resolvedInstallerCertSha256 }
        val hasVerifiedAuthority = identity.hasInstallPackagesPermission ||
            identity.signedWithPlatformKey ||
            sharesResolvedInstallerCert
        if (!hasVerifiedAuthority) return false

        return identity.handlesSystemInstallIntent || pkg in knownSystemInstallerPackages
    }
}
