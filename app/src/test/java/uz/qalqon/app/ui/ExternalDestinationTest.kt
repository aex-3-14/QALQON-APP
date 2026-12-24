package uz.qalqon.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExternalDestinationTest {
    @Test fun notificationsAndTileCanOnlySelectPagesAfterSetup() {
        for (page in listOf("home", "dns", "web_home", "advanced_details", "history")) {
            assertNull(externalDestination(page, onboarded = false))
            assertEquals(page, externalDestination(page, onboarded = true))
        }
    }

    @Test fun protectionCommandsAndRemovedPagesCannotBeDispatchedAsDestinations() {
        for (value in listOf(null, "setup", "toggle", "pause", "disable_guard",
                "link_check", "apps", "scan", "stored_apks", "uz.qalqon.security.vpn.STOP", "dns?enabled=false")) {
            assertNull(externalDestination(value, onboarded = true))
        }
    }

    @Test fun removedComponentsAreAbsentFromClasspath() {
        val removed = listOf(
            "uz.qalqon.app.ui.LinkCheckUiKt",
            "uz.qalqon.app.ui.AppsUiKt",
            "uz.qalqon.app.ui.ScanUiKt",
            "uz.qalqon.app.security.InstallGuardService",
            "uz.qalqon.app.security.ScanEngine",
            "uz.qalqon.app.security.DeviceScanner",
            "uz.qalqon.app.updates.ThreatStore"
        )
        for (fqcn in removed) {
            val missing = try {
                Class.forName(fqcn)
                false
            } catch (_: ClassNotFoundException) {
                true
            }
            assertTrue("$fqcn must be removed", missing)
        }
    }
}
