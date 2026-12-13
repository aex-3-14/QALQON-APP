package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.AppAllowlistCodec

class CategorizedAppsTest {
    private val browser = "net.Example.Browser"
    private val messenger = "org.Example.Chat"
    private val catalog = ProtectedPackages(
        onlineBrowsers = setOf(" NET.example.Browser ", "net.example.browser", "com.whatsapp", " "),
        onlineMessengers = setOf("org.example.chat", "COM.ANDROID.CHROME", "com.ime.android", browser)
    )

    @Test
    fun feedsAcceptEmptyFilesAndNormalizeBeforeDeduplicationAndDenyChecks() {
        assertTrue(AppAllowlistCodec.parse(" \n\n# comment\r\n").isEmpty())
        val raw = "\uFEFF  $messenger # first\r\n  org.EXAMPLE.chat  \n\norg.example.CHAT"
        assertEquals(setOf("org.example.chat"), AppAllowlistCodec.parse(raw))
        for (bad in listOf("COM.ANDROID.SYSTEMUI", "UZ.QALQON.SECURITY", "bad..id", "x.*", "a.b/c")) {
            assertThrows(IllegalArgumentException::class.java) { AppAllowlistCodec.parse("$messenger\n$bad") }
        }
    }

    @Test
    fun builtInRolesWinAndInstalledRowsKeepDeviceSpelling() {
        assertEquals(2, catalog.additionalCount)
        assertEquals(AppCategory.BROWSER, catalog.category(" com.android.chrome "))
        assertEquals(AppCategory.MESSENGER, catalog.category("COM.WHATSAPP"))
        assertEquals(AppCategory.BROWSER, catalog.category(browser))
        val apps = catalog.installed(listOf(
            messenger, browser, messenger.lowercase(), " $browser ", "org.other.app", "",
            "com.iMe.android", "com.ime.android", "org.mozilla.firefox"
        ))
        assertEquals(setOf(messenger, browser, "com.iMe.android", "org.mozilla.firefox"), apps.keys)
        assertEquals(setOf(messenger, "com.iMe.android"), apps.filterValues { it == AppCategory.MESSENGER }.keys)
        assertTrue(catalog.installed(listOf(browser), browser.lowercase()).isEmpty())
    }

    @Test
    fun changingOnlyCategoryChangesInstalledSnapshotAndReconfiguresPolicy() {
        val app = setOf(messenger)
        assertNotEquals(catalog.installed(app), ProtectedPackages(onlineBrowsers = app).installed(app))
        assertTrue(ProtectedPackages().installed(app).isEmpty())
    }

    @Test
    fun onlineMessengersFollowDefaultGlobalIndividualAndExclusionRules() {
        val apps = listOf(browser, messenger, "other.app")
        val optedIn = setOf(packageKey(messenger))
        assertEquals(setOf(browser, messenger), catalog.effective(apps, emptySet()))
        assertEquals(setOf(browser), catalog.effective(apps, emptySet(), canAttributePerUid = false))
        assertEquals(setOf(browser, messenger), catalog.effective(
            apps, emptySet(), includedMessengers = optedIn, canAttributePerUid = false))
        assertEquals(setOf(browser, messenger), catalog.effective(
            apps, emptySet(), quad9ForAllMessengers = true, canAttributePerUid = false))
        assertEquals(setOf(browser), catalog.effective(
            apps, optedIn, includedMessengers = optedIn, quad9ForAllMessengers = true))
        assertEquals(setOf(messenger), catalog.effective(apps, setOf(packageKey(browser))))
    }

    @Test
    fun uidRoutingUsesBothFeedsButDoesNotGrantRemoteAppsTrustedServiceExceptions() {
        val apps = mapOf(1 to setOf(browser), 2 to setOf(messenger),
            3 to setOf(messenger, browser), 4 to setOf(messenger, "org.unknown"))
        assertEquals(setOf(1), BrowserFlowPolicy.browserUids(apps, setOf(browser, messenger), catalog))
        val uids = TrustedMessengerDns.buildVerifiedUidMap(apps, emptySet(), catalog)
        assertEquals(setOf(2), uids.keys)
        val caller = TrustedMessengerDns.verifiedPackagesForUid(2, uids)
        assertEquals(setOf(messenger), caller)
        assertFalse(TrustedMessengerDns.allowedForPackages(caller, "api.telegram.org"))
        assertFalse(TrustedMessengerDns.allowedForPackages(caller + "com.whatsapp", "wa.me"))
        assertEquals(BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS, BrowserDnsPolicy.selectUpstream(caller, false, emptySet()))
        assertEquals(BrowserDnsPolicy.UpstreamMode.QUAD9, BrowserDnsPolicy.selectUpstream(caller, false, setOf(packageKey(messenger))))
        assertEquals(BrowserDnsPolicy.UpstreamMode.QUAD9, BrowserDnsPolicy.selectUpstream(caller, true, emptySet()))
        assertTrue(TrustedMessengerDns.buildVerifiedUidMap(apps, setOf(packageKey(messenger)), catalog).isEmpty())
    }
}
