package uz.qalqon.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.ai.AiReloadProfilerHooks
import uz.qalqon.app.ai.PhishingDomainClassifier
import uz.qalqon.app.ai.RiskVerdict
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.DebugLogVariant
import uz.qalqon.app.ui.DebugMenuBridge
import uz.qalqon.app.vpn.VpnDenialLogger
import java.io.File
import java.io.FileInputStream

class ReleaseDebugExclusionTest {

    private fun locateAssetDir(): File {
        val candidates = listOf(
            File("src/main/assets/ai_model"),
            File("app/src/main/assets/ai_model")
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate assets/ai_model from ${File("").absolutePath}")
    }

    private fun assertClassMissing(fqcn: String) {
        val missing = try {
            Class.forName(fqcn)
            false
        } catch (_: ClassNotFoundException) {
            true
        }
        assertTrue("Debug-only class $fqcn must not exist in release builds", missing)
    }

    @Test
    fun debugOnlyClassesAreExcludedFromReleaseClasspath() {
        assertClassMissing("uz.qalqon.app.ui.DebugMenuUiKt")
        assertClassMissing("uz.qalqon.app.ui.DebugUiState")
        assertClassMissing("uz.qalqon.app.core.DebugDiagnosticsRunner")
        assertClassMissing("uz.qalqon.app.ai.AiReloadProfiler")
    }

    @Test
    fun debugLogExcludesViewerAndExportMethodsInRelease() {
        val methodNames = DebugLog::class.java.declaredMethods.map { it.name }.toSet()
        assertFalse(methodNames.contains("snapshot"))
        assertFalse(methodNames.contains("clear"))
        assertFalse(methodNames.contains("clearDir"))
        assertFalse(methodNames.contains("readSnapshotFromDir"))
        assertFalse(methodNames.contains("latestLines"))

        // Release logcat hook must be a safe no-op (does not invoke android.util.Log).
        DebugLogVariant.logcat("QALQON-DIAG", "ERROR", "Test", "no-op", RuntimeException("ignored"))
    }

    @Test
    fun releaseBridgeAndDenialLoggerContainNoDebugState() {
        assertEquals(0, DebugMenuBridge::class.java.declaredFields.size)
        val vpnFields = VpnDenialLogger::class.java.declaredFields.map { it.name }.toSet()
        assertFalse(vpnFields.contains("debugDenialDedup"))
        assertFalse(vpnFields.contains("denialLogLock"))
        VpnDenialLogger().reset()
    }

    @Test
    fun aiProfilerHooksAreNoOpAndClassifierWorksInRelease() {
        val assetDir = locateAssetDir()
        val classifier = PhishingDomainClassifier.load(lazyLoad = true) { name ->
            FileInputStream(File(assetDir, name))
        }
        try {
            assertNull(AiReloadProfilerHooks.beginReload(classifier))
            assertNull(AiReloadProfilerHooks.beginOffload(classifier))
            val safe = classifier.assess("wikipedia.org", SensitivityProfile.BALANCED)
            val phish = classifier.assess("payme-uz-verify.top", SensitivityProfile.BALANCED)
            assertEquals(RiskVerdict.SAFE, safe?.verdict)
            assertEquals(RiskVerdict.PHISHING, phish?.verdict)
        } finally {
            classifier.offload()
        }
    }
}
