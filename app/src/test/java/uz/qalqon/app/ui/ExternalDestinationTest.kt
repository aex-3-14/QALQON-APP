package uz.qalqon.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ExternalDestinationTest {
    @Test fun notificationsAndTileCanOnlySelectPagesAfterSetup() {
        for (page in listOf("home", "dns", "advanced_details", "scan", "apps", "history")) {
            assertNull(externalDestination(page, onboarded = false))
            assertEquals(page, externalDestination(page, onboarded = true))
        }
    }

    @Test fun protectionCommandsCannotBeDispatchedAsDestinations() {
        for (value in listOf(null, "setup", "toggle", "pause", "disable_guard",
                "link_check", "uz.qalqon.security.vpn.STOP", "dns?enabled=false")) {
            assertNull(externalDestination(value, onboarded = true))
        }
    }

    @Test fun linkCheckUiIsRemovedFromClasspath() {
        val missing = try {
            Class.forName("uz.qalqon.app.ui.LinkCheckUiKt")
            false
        } catch (_: ClassNotFoundException) {
            true
        }
        org.junit.Assert.assertTrue("LinkCheckUiKt must be removed", missing)
    }
}
