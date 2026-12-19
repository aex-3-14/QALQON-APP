package uz.qalqon.app.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemInstallerPolicyTest {

    private val googleCert = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000"
    private val samsungCert = "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777888899990000"
    private val xiaomiCert = "2222bbbb3333cccc4444dddd5555eeee6666ffff77778888999900001111aaaa"
    private val attackerCert = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

    @Test
    fun genuineSystemInstallersAreVerified() {
        val googleInstaller = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.google.android.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = true,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(googleCert),
            handlesSystemInstallIntent = true
        )
        assertTrue(SystemInstallerPolicy.isVerifiedSystemInstaller(googleInstaller, setOf(googleCert)))

        val aospInstaller = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.android.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = true,
            signingCertSha256 = setOf(googleCert),
            handlesSystemInstallIntent = true
        )
        assertTrue(SystemInstallerPolicy.isVerifiedSystemInstaller(aospInstaller))

        // Samsung split UI process sharing the resolved Samsung installer signing cert
        val samsungSplitUi = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.samsung.android.packageinstaller.ui",
            isSystemApp = true,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(samsungCert),
            handlesSystemInstallIntent = false
        )
        assertTrue(SystemInstallerPolicy.isVerifiedSystemInstaller(samsungSplitUi, setOf(samsungCert)))

        val xiaomiInstaller = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.miui.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = true,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(xiaomiCert),
            handlesSystemInstallIntent = true
        )
        assertTrue(SystemInstallerPolicy.isVerifiedSystemInstaller(xiaomiInstaller, setOf(xiaomiCert)))

        // Unlisted OEM system installer resolved directly by PackageManager.queryIntentActivities(MATCH_SYSTEM_ONLY)
        val oemResolved = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.oem.custom.installer",
            isSystemApp = true,
            hasInstallPackagesPermission = true,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(samsungCert),
            handlesSystemInstallIntent = true
        )
        assertTrue(SystemInstallerPolicy.isVerifiedSystemInstaller(oemResolved, setOf(samsungCert)))
    }

    @Test
    fun spoofedAndUnverifiedInstallerPackagesAreRejected() {
        // User-installed app impersonating ".packageinstaller" suffix
        val suffixSpoof = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.evil.packageinstaller",
            isSystemApp = false,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(attackerCert),
            handlesSystemInstallIntent = false
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(suffixSpoof, setOf(googleCert)))

        // Preinstalled bloatware with ".packageinstaller" suffix but no install permission or intent resolution
        val bloatwareSystem = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.bloat.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(attackerCert),
            handlesSystemInstallIntent = false
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(bloatwareSystem, setOf(googleCert)))

        // Sideloaded app reusing a known OEM installer package name (not FLAG_SYSTEM)
        val sideloadedImpostor = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.miui.packageinstaller",
            isSystemApp = false,
            hasInstallPackagesPermission = true,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(attackerCert),
            handlesSystemInstallIntent = true
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(sideloadedImpostor, setOf(xiaomiCert)))

        // Case-variant spoofed package name
        val caseSpoof = SystemInstallerPolicy.PackageIdentity(
            packageName = "Com.Google.Android.PackageInstaller",
            isSystemApp = false,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(attackerCert),
            handlesSystemInstallIntent = false
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(caseSpoof, setOf(googleCert)))

        // Missing signing certificates
        val unsigned = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.google.android.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = true,
            signedWithPlatformKey = true,
            signingCertSha256 = emptySet(),
            handlesSystemInstallIntent = true
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(unsigned, setOf(googleCert)))

        // Known system package name on system image without INSTALL_PACKAGES, platform key, or shared resolved cert
        val unprivilegedKnownName = SystemInstallerPolicy.PackageIdentity(
            packageName = "com.transsion.packageinstaller",
            isSystemApp = true,
            hasInstallPackagesPermission = false,
            signedWithPlatformKey = false,
            signingCertSha256 = setOf(attackerCert),
            handlesSystemInstallIntent = false
        )
        assertFalse(SystemInstallerPolicy.isVerifiedSystemInstaller(unprivilegedKnownName, setOf(googleCert)))
    }

    @Test
    fun playProtectStoresPermissionControllersAndSelfAreAlwaysExcluded() {
        val excluded = listOf(
            "com.android.vending",
            "com.google.android.gms",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.sec.android.app.samsungapps",
            "com.android.settings",
            "uz.qalqon.security"
        )
        for (pkg in excluded) {
            val identity = SystemInstallerPolicy.PackageIdentity(
                packageName = pkg,
                isSystemApp = true,
                hasInstallPackagesPermission = true,
                signedWithPlatformKey = true,
                signingCertSha256 = setOf(googleCert),
                handlesSystemInstallIntent = true
            )
            assertFalse("Excluded package $pkg must not be treated as a dismissible installer",
                SystemInstallerPolicy.isVerifiedSystemInstaller(identity, setOf(googleCert)))
        }
    }

    @Test
    fun oemAppDetailSideloadersAreRecognizedWhenVerified() {
        val oemSideloaders = listOf(
            "com.oplus.appdetail",
            "com.coloros.appdetail"
        )
        for (pkg in oemSideloaders) {
            assertTrue("$pkg must be in knownSystemInstallerPackages",
                pkg in SystemInstallerPolicy.knownSystemInstallerPackages)

            val genuine = SystemInstallerPolicy.PackageIdentity(
                packageName = pkg,
                isSystemApp = true,
                hasInstallPackagesPermission = true,
                signedWithPlatformKey = false,
                signingCertSha256 = setOf(samsungCert),
                handlesSystemInstallIntent = false
            )
            assertTrue("Verified system OEM sideloader $pkg should be trusted",
                SystemInstallerPolicy.isVerifiedSystemInstaller(genuine, setOf(samsungCert)))

            val spoofedUserApp = genuine.copy(isSystemApp = false, signingCertSha256 = setOf(attackerCert))
            assertFalse("User-installed impostor for $pkg must be rejected",
                SystemInstallerPolicy.isVerifiedSystemInstaller(spoofedUserApp, setOf(samsungCert)))
        }

        for (unconfirmed in listOf("com.vivo.appinstaller", "com.huawei.appinstaller")) {
            assertFalse("$unconfirmed must not be in knownSystemInstallerPackages",
                unconfirmed in SystemInstallerPolicy.knownSystemInstallerPackages)
        }
    }
}
