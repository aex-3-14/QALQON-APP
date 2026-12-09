package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class PhishingDnsSignalGateTest {

    private fun buildTestPsl(): PslParser {
        val json = """
            {
              "icann_exact": ["click", "club", "uz", "com"],
              "icann_wildcards": [],
              "icann_exceptions": [],
              "private_exact": [],
              "private_wildcards": [],
              "private_exceptions": []
            }
        """.trimIndent()
        return PslParser.load(ByteArrayInputStream(json.toByteArray(Charsets.UTF_8)))
    }

    private fun buildEmptyBrands(): BrandAndLureAnalyzer {
        val json = """
            {
              "uzbekistan_brands": [],
              "global_brands": []
            }
        """.trimIndent()
        return BrandAndLureAnalyzer.load(ByteArrayInputStream(json.toByteArray(Charsets.UTF_8)))
    }

    private fun evaluateSignals(
        domain: String,
        psl: PslParser,
        brands: BrandAndLureAnalyzer
    ): Pair<FloatArray, List<String>> {
        val norm = BrandAndLureAnalyzer.normalizeDomain(domain)
        assertTrue("Expected valid normalized domain for $domain", norm.isValid)
        val parsed = psl.parse(norm.asciiFqdn)
        val bl = brands.analyze(norm, parsed, isCommonGtld = 0.0)
        val f = FloatArray(PhishingDomainClassifier.FEATURE_COUNT)
        f[69] = parsed.sld.count { it == '-' }.toFloat()
        for (i in 0 until 20) f[98 + i] = bl.brandFeatures[i].toFloat()
        for (i in 0 until 23) f[118 + i] = bl.multilingualFeatures[i].toFloat()
        val signals = PhishingDomainClassifier.buildSignals(f, parsed, bl, isOfficial = false)
        return f to signals
    }

    @Test
    fun nonUzGeoTokenEmitsSuspiciousStructureAndPassesDnsGateWhenAboveThreshold() {
        val psl = buildTestPsl()
        val brands = buildEmptyBrands()

        val (phishFeatures, phishSignals) = evaluateSignals("premass-uz.click", psl, brands)
        assertTrue("Expected uzLureNonUzTld (f[128]) > 0", phishFeatures[128] > 0.0f)
        assertTrue(
            "Expected SUSPICIOUS_STRUCTURE signal for premass-uz.click",
            SignalCode.SUSPICIOUS_STRUCTURE in phishSignals
        )
        assertTrue(
            "Expected DNS gate to block premass-uz.click at p=1.0",
            PhishingDomainClassifier.shouldBlockDnsGate(
                probability = 1.0,
                effectiveThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD,
                isOfficialBrand = false,
                signals = phishSignals,
                hasStrongRandomToken = false
            )
        )
        assertFalse(
            "Expected DNS gate not to block premass-uz.click below threshold",
            PhishingDomainClassifier.shouldBlockDnsGate(
                probability = 0.50,
                effectiveThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD,
                isOfficialBrand = false,
                signals = phishSignals,
                hasStrongRandomToken = false
            )
        )
    }

    @Test
    fun ordinaryDomainAndUzTldDomainDoNotTriggerNonUzGeoStructureSignal() {
        val psl = buildTestPsl()
        val brands = buildEmptyBrands()

        val (clubFeatures, clubSignals) = evaluateSignals("uzmovi.club", psl, brands)
        assertEquals(0.0f, clubFeatures[128], 0.0f)
        assertFalse(SignalCode.SUSPICIOUS_STRUCTURE in clubSignals)
        assertFalse(
            "Expected uzmovi.club not to pass DNS gate without semantic/DGA signals",
            PhishingDomainClassifier.shouldBlockDnsGate(
                probability = 0.95,
                effectiveThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD,
                isOfficialBrand = false,
                signals = clubSignals,
                hasStrongRandomToken = false
            )
        )

        val (uzFeatures, uzSignals) = evaluateSignals("premass-uz.uz", psl, brands)
        assertEquals(0.0f, uzFeatures[128], 0.0f)
        assertFalse(SignalCode.SUSPICIOUS_STRUCTURE in uzSignals)
    }
}
