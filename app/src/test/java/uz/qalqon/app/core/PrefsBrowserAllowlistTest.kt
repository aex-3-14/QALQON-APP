package uz.qalqon.app.core

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

class PrefsBrowserAllowlistTest {

    @Test
    fun legacyMixedCaseSelectionsSurviveFeedChangesAndDeduplicate() {
        val choices = (1..120).map { "net.chat.app$it" }
        val saved = fakePrefs(mapOf(
            "vpn_included_messengers" to (choices + " NET.CHAT.APP1 " + " com.iMe.android ").joinToString(","),
            "vpn_exclusions" to " org.Firefox.Test, ORG.firefox.test , , com.exteragram.messenger.FOSS "
        ))
        assertEquals(choices.toSet() + "com.ime.android", Prefs.readVpnIncludedMessengers(saved))
        assertEquals(setOf("org.firefox.test", "com.exteragram.messenger.foss"), Prefs.readVpnExcludedApps(saved))
    }


    private fun fakePrefs(initial: Map<String, Any?> = emptyMap()): SharedPreferences {
        val data = HashMap(initial)
        return Proxy.newProxyInstance(
            SharedPreferences::class.java.classLoader,
            arrayOf(SharedPreferences::class.java)
        ) { _, method, args ->
            when (method.name) {
                "getBoolean" -> {
                    val key = args[0] as String
                    val def = args[1] as Boolean
                    (data[key] as? Boolean) ?: def
                }
                "getString" -> {
                    val key = args[0] as String
                    val def = args[1] as String?
                    (data[key] as? String) ?: def
                }
                "contains" -> data.containsKey(args[0] as String)
                "getAll" -> HashMap(data)
                else -> null
            }
        } as SharedPreferences
    }

    @Test
    fun freshInstallAndUpgradeWithoutKeyDefaultBrowserAllowlistToOff() {
        val fresh = fakePrefs()
        assertFalse(Prefs.readBrowserAllowlist(fresh))
        // AI phishing protection keeps its independent true default.
        assertTrue(Prefs.readAiPhishingProtection(fresh))

        val upgradedWithoutKey = fakePrefs(
            mapOf("accepted" to true, "legal_version" to 5, "vpn_allowed" to true)
        )
        assertFalse(Prefs.readBrowserAllowlist(upgradedWithoutKey))
        assertTrue(Prefs.readAiPhishingProtection(upgradedWithoutKey))
    }

    @Test
    fun explicitSavedTrueAndFalseValuesArePreservedAcrossUpgrades() {
        val explicitOn = fakePrefs(
            mapOf("browser_allowlist" to true, "ai_phishing_protection" to false)
        )
        assertTrue(Prefs.readBrowserAllowlist(explicitOn))
        assertFalse(Prefs.readAiPhishingProtection(explicitOn))

        val explicitOff = fakePrefs(
            mapOf("browser_allowlist" to false, "ai_phishing_protection" to true)
        )
        assertFalse(Prefs.readBrowserAllowlist(explicitOff))
        assertTrue(Prefs.readAiPhishingProtection(explicitOff))
    }

    @Test
    fun includedMessengersDefaultEmptyOnFreshAndUpgradeAndValidateEntries() {
        val fresh = fakePrefs()
        assertEquals(emptySet<String>(), Prefs.readVpnIncludedMessengers(fresh))

        val upgraded = fakePrefs(mapOf("accepted" to true, "vpn_allowed" to true))
        assertEquals(emptySet<String>(), Prefs.readVpnIncludedMessengers(upgraded))

        val saved = fakePrefs(
            mapOf(
                "vpn_included_messengers" to " org.telegram.messenger , com.whatsapp, bad/pkg, a, org.telegram.messenger "
            )
        )
        assertEquals(
            setOf("org.telegram.messenger", "com.whatsapp"),
            Prefs.readVpnIncludedMessengers(saved)
        )
    }

    @Test
    fun quad9ForMessengersDefaultsFalseAndPreservesSavedPreference() {
        val fresh = fakePrefs()
        assertFalse(Prefs.readQuad9ForMessengers(fresh))

        val upgraded = fakePrefs(mapOf("accepted" to true, "vpn_allowed" to true))
        assertFalse(Prefs.readQuad9ForMessengers(upgraded))

        val enabled = fakePrefs(mapOf("vpn_quad9_messengers" to true))
        assertTrue(Prefs.readQuad9ForMessengers(enabled))

        val disabled = fakePrefs(mapOf("vpn_quad9_messengers" to false))
        assertFalse(Prefs.readQuad9ForMessengers(disabled))
    }
}
