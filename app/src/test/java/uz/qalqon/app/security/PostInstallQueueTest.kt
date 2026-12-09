package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PostInstallQueueTest {

    private class InMemoryQueueStorage(var data: String? = null, var allowWrites: Boolean = true) : QueueStorage {
        override fun read(): String? = data
        override fun write(data: String): Boolean {
            if (!allowWrites) return false
            this.data = data
            return true
        }
    }

    @Test
    fun collidingPackageHashCodesDoNotOverwriteEachOtherInPersistentQueue() {
        val pkgA = "com.example.Aa"
        val pkgB = "com.example.BB"
        // Confirm these two distinct package names collided under the old JobScheduler ID scheme.
        val legacyJobIdA = 100_000 + ((pkgA.hashCode() and 0x7fffffff) % 900_000)
        val legacyJobIdB = 100_000 + ((pkgB.hashCode() and 0x7fffffff) % 900_000)
        assertEquals(legacyJobIdA, legacyJobIdB)

        val storage = InMemoryQueueStorage()
        val queue = PersistentScanQueue(storage)
        assertTrue(queue.enqueue(pkgA, isUpdate = false, nowMs = 100L))
        assertTrue(queue.enqueue(pkgB, isUpdate = true, nowMs = 200L))

        assertEquals(2, queue.size())
        assertTrue(queue.contains(pkgA))
        assertTrue(queue.contains(pkgB))

        // Reloading from durable storage preserves both colliding entries.
        val reloaded = PersistentScanQueue(storage)
        assertEquals(2, reloaded.size())
        assertEquals(pkgA, reloaded.peekNext()?.packageName)

        // Removing one leaves the colliding partner intact.
        assertTrue(reloaded.remove(pkgA))
        assertFalse(reloaded.contains(pkgA))
        assertTrue(reloaded.contains(pkgB))
        assertEquals(1, reloaded.size())
        assertEquals(pkgB, reloaded.peekNext()?.packageName)
        assertTrue(reloaded.peekNext()!!.isUpdate)
    }

    @Test
    fun failedPersistenceDoesNotDropQueueItems() {
        val storage = InMemoryQueueStorage()
        val queue = PersistentScanQueue(storage)
        assertTrue(queue.enqueue("com.example.app", isUpdate = false, nowMs = 10L))

        storage.allowWrites = false
        assertFalse(queue.remove("com.example.app"))
        assertTrue("Item must remain queued if durable write fails", queue.contains("com.example.app"))
        assertNotNull(queue.peekNext())
    }

    @Test
    fun rebootVersionReconcilerEnqueuesMissingChangedAndUninspectedAppsOnly() {
        val installed = listOf(
            RebootVersionReconciler.InstalledVersion("uz.qalqon.security", 100L, 1000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.android.systemui", 34L, 1000L, systemApp = true),
            RebootVersionReconciler.InstalledVersion("com.example.unchanged", 10L, 2000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.example.versionup", 12L, 2000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.example.timechanged", 5L, 3000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.example.missedinstall", 1L, 4000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.example.uninspected", 2L, 5000L, systemApp = false),
            RebootVersionReconciler.InstalledVersion("com.android.sysupdated", 51L, 6000L, systemApp = true)
        )
        val saved = listOf(
            RebootVersionReconciler.SavedVersion("com.example.unchanged", 10L, 2000L, systemApp = false, inspected = true),
            RebootVersionReconciler.SavedVersion("com.example.versionup", 11L, 2000L, systemApp = false, inspected = true),
            RebootVersionReconciler.SavedVersion("com.example.timechanged", 5L, 2500L, systemApp = false, inspected = true),
            RebootVersionReconciler.SavedVersion("com.example.uninspected", 2L, 5000L, systemApp = false, inspected = false),
            RebootVersionReconciler.SavedVersion("com.android.sysupdated", 50L, 5000L, systemApp = true, inspected = true),
            RebootVersionReconciler.SavedVersion("com.example.removed", 3L, 1000L, systemApp = false, inspected = true)
        )

        val diff = RebootVersionReconciler.computeDiff(installed, saved, selfPackageName = "uz.qalqon.security")
        val enqueuedMap = diff.toEnqueue.toMap()

        assertEquals(listOf("com.example.removed"), diff.uninstalled)
        assertFalse("Self app must be skipped", "uz.qalqon.security" in enqueuedMap)
        assertFalse("Untouched preinstalled system app must be skipped", "com.android.systemui" in enqueuedMap)
        assertFalse("Unchanged inspected app must be skipped", "com.example.unchanged" in enqueuedMap)

        assertEquals(true, enqueuedMap["com.example.versionup"])
        assertEquals(true, enqueuedMap["com.example.timechanged"])
        assertEquals(true, enqueuedMap["com.android.sysupdated"])
        assertEquals(false, enqueuedMap["com.example.missedinstall"])
        assertEquals(false, enqueuedMap["com.example.uninspected"])
    }

    @Test
    fun rebootVersionReconcilerSkipsReconciliationBeforeFirstBaselineScanCompletes() {
        assertFalse(RebootVersionReconciler.shouldReconcile(0L))
        assertTrue(RebootVersionReconciler.shouldReconcile(1_700_000_000_000L))
    }

    @Test
    fun unofficialStoreUpdateCheckDetectsSideloadsWithoutFalsePositivesOnSystemOrOfficialUpdates() {
        val verifiedStores = setOf("com.android.vending", "com.sec.android.app.samsungapps")
        val systemHelpers = setOf("com.android.vending", "com.sec.android.app.samsungapps", "com.google.android.gms", "com.android.backupconfirm")

        // System app updates never trigger unofficial-store warnings.
        assertFalse(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = true,
                installingPackageName = "com.android.packageinstaller",
                initiatingPackageName = "com.android.packageinstaller",
                isVerifiedSystemPackage = { it in systemHelpers }
            )
        )

        // Verified official store update does not trigger.
        assertFalse(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = "com.android.vending",
                initiatingPackageName = "com.android.vending",
                isVerifiedSystemPackage = { it in verifiedStores }
            )
        )

        // All-null installer metadata on non-official OS/restore update does not false-positive.
        assertFalse(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = null,
                initiatingPackageName = null,
                originatingPackageName = null,
                wasPreviouslyOfficialStore = false,
                isVerifiedSystemPackage = { it in systemHelpers }
            )
        )

        // Privileged system updater / backup restore does not false-positive.
        assertFalse(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = "com.android.backupconfirm",
                initiatingPackageName = "com.android.backupconfirm",
                isVerifiedSystemPackage = { it in systemHelpers }
            )
        )

        // Third-party unofficial store / APK installer / adb shell updates MUST notify.
        assertTrue(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = "com.aurora.store",
                initiatingPackageName = "com.aurora.store",
                isVerifiedSystemPackage = { it in verifiedStores }
            )
        )
        assertTrue(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = "com.android.packageinstaller",
                initiatingPackageName = "com.android.packageinstaller",
                isVerifiedSystemPackage = { it in systemHelpers }
            )
        )
        assertTrue(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = "com.android.vending",
                initiatingPackageName = "com.android.shell",
                isVerifiedSystemPackage = { it in verifiedStores }
            )
        )
        assertTrue(
            OfficialAppStores.isUnofficialStoreUpdate(
                isUpdate = true,
                isSystemApp = false,
                installingPackageName = null,
                initiatingPackageName = null,
                originatingPackageName = null,
                wasPreviouslyOfficialStore = true,
                isVerifiedSystemPackage = { it in systemHelpers }
            )
        )
    }
}
