package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OfficialAppStoresTest {

    @Test
    fun userInstallableAmazonStoreIsExcluded() {
        assertFalse(OfficialAppStores.isOfficial("com.amazon.venezia"))
        assertNull(OfficialAppStores.storeName("com.amazon.venezia"))
        assertNull(OfficialAppStores.exactStoreName("com.amazon.venezia"))
        assertNull(
            OfficialAppStores.resolveVerified("com.amazon.venezia", "com.amazon.venezia") { true }
        )
    }

    @Test
    fun verifiedSystemStoreResolvesWhenInstallingAndInitiatingMatchSystemStores() {
        val verified = setOf("com.android.vending")
        val resolved = OfficialAppStores.resolveVerified(
            installingPackageName = "com.android.vending",
            initiatingPackageName = "com.android.vending",
            isVerifiedSystemPackage = { it in verified }
        )
        assertEquals("Google Play Store", resolved)
    }

    @Test
    fun adbSpoofedInstallerWithShellInitiatorIsRejected() {
        val verified = setOf("com.android.vending")
        val resolved = OfficialAppStores.resolveVerified(
            installingPackageName = "com.android.vending",
            initiatingPackageName = "com.android.shell",
            isVerifiedSystemPackage = { it in verified }
        )
        assertNull(resolved)
    }

    @Test
    fun unknownInitiatorWithSpoofedInstallingPackageIsRejected() {
        val verified = setOf("com.android.vending")
        val resolved = OfficialAppStores.resolveVerified(
            installingPackageName = "com.android.vending",
            initiatingPackageName = "com.example.dropper",
            isVerifiedSystemPackage = { it in verified }
        )
        assertNull(resolved)
    }

    @Test
    fun nonSystemFakeStoreIsRejectedEvenWhenBothFieldsMatchStoreId() {
        val resolved = OfficialAppStores.resolveVerified(
            installingPackageName = "com.meizu.mstore",
            initiatingPackageName = "com.meizu.mstore",
            isVerifiedSystemPackage = { false }
        )
        assertNull(resolved)
    }

    @Test
    fun caseVariantImpostorIsNeverTrustedAndIsFlaggedAsUnverifiedStore() {
        val verified = setOf("com.android.vending")
        val resolved = OfficialAppStores.resolveVerified(
            installingPackageName = "Com.Android.Vending",
            initiatingPackageName = "Com.Android.Vending",
            isVerifiedSystemPackage = { it in verified }
        )
        assertNull(resolved)
        assertTrue(OfficialAppStores.isUnverifiedStoreApp("Com.Android.Vending", isSystemApp = false))
    }

    @Test
    fun preApi30WithoutInitiatorResolvesOnlyWhenInstallingIsVerifiedSystemStore() {
        val verified = setOf("com.sec.android.app.samsungapps")
        assertEquals(
            "Samsung Galaxy Store",
            OfficialAppStores.resolveVerified("com.sec.android.app.samsungapps", null) { it in verified }
        )
        assertNull(
            OfficialAppStores.resolveVerified("com.sec.android.app.samsungapps", null) { false }
        )
    }

    @Test
    fun unverifiedStoreAppDetectionRequiresNonSystemOfficialStorePackage() {
        assertTrue(OfficialAppStores.isUnverifiedStoreApp("com.huawei.appmarket", isSystemApp = false))
        assertFalse(OfficialAppStores.isUnverifiedStoreApp("com.huawei.appmarket", isSystemApp = true))
        assertFalse(OfficialAppStores.isUnverifiedStoreApp("com.example.normalapp", isSystemApp = false))
    }

    @Test
    fun dangerousUnverifiedStoreEscalatesOnSmsOrAccessibilityOnly() {
        val sms = setOf("android.permission.READ_SMS")
        val internetOnly = setOf("android.permission.INTERNET")

        assertTrue(HeuristicPolicy.dangerousUnverifiedStore(true, false, sms))
        assertTrue(HeuristicPolicy.dangerousUnverifiedStore(true, true, internetOnly))
        assertTrue(HeuristicPolicy.dangerousUnverifiedStore(true, true, sms))

        assertFalse(HeuristicPolicy.dangerousUnverifiedStore(true, false, internetOnly))
        assertFalse(HeuristicPolicy.dangerousUnverifiedStore(false, true, sms))
    }
}
