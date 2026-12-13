package uz.qalqon.app.security

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

/**
 * Fallback manifest permission extractor using Android's system PackageManager parser
 * (`libziparchive` / `ApkAssets`), which parses valid APKs even when ZIP entries set
 * fake encryption bit 0 (`0x0001`).
 */
internal object ApkManifestFallback {

    internal data class ArchivePackageMetadata(
        val packageName: String?,
        val requestedPermissions: List<String>
    )

    fun extract(packageManager: PackageManager, apkFile: File): ScanEngine.ApkManifestInfo? =
        extractWithSdk(packageManager, apkFile, Build.VERSION.SDK_INT)

    internal fun extractWithSdk(
        packageManager: PackageManager,
        apkFile: File,
        sdkInt: Int
    ): ScanEngine.ApkManifestInfo? =
        extractWithFetcher(
            apkFile = apkFile,
            sdkInt = sdkInt,
            legacyFetch = { path, flags ->
                @Suppress("DEPRECATION")
                packageManager.getPackageArchiveInfo(path, flags)?.toArchiveMetadata()
            },
            api33Fetch = { path, flags ->
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    packageManager.getPackageArchiveInfo(
                        path,
                        PackageManager.PackageInfoFlags.of(flags)
                    )?.toArchiveMetadata()
                } else {
                    @Suppress("DEPRECATION")
                    packageManager.getPackageArchiveInfo(path, flags.toInt())?.toArchiveMetadata()
                }
            }
        )

    internal fun extractWithFetcher(
        apkFile: File,
        sdkInt: Int = Build.VERSION.SDK_INT,
        legacyFetch: (String, Int) -> ArchivePackageMetadata?,
        api33Fetch: (String, Long) -> ArchivePackageMetadata?
    ): ScanEngine.ApkManifestInfo? {
        if (!apkFile.isFile || !apkFile.canRead()) return null
        return try {
            val path = apkFile.absolutePath
            val meta = if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
                api33Fetch(path, PackageManager.GET_PERMISSIONS.toLong())
            } else {
                legacyFetch(path, PackageManager.GET_PERMISSIONS)
            } ?: return null

            val permissions = meta.requestedPermissions
                .asSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .toCollection(LinkedHashSet())

            ScanEngine.ApkManifestInfo(
                packageName = meta.packageName?.trim()?.takeIf { it.isNotEmpty() },
                requestedPermissions = permissions,
                hasAccessibilityService = false
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun PackageInfo.toArchiveMetadata(): ArchivePackageMetadata =
        ArchivePackageMetadata(
            packageName = packageName,
            requestedPermissions = requestedPermissions?.toList().orEmpty()
        )
}
