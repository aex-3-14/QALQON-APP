package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.nio.channels.FileChannel

class Fusion3ParityTest {

    private data class ParitySample(
        val domain: String,
        val normalizedFqdn: String,
        val category: String,
        val label: Int,
        val infraFeatures: FloatArray,
        val structure141: FloatArray,
        val f3OrtScore: Double,
        val f3OrtSingleScore: Double,
        val f3Action: String
    )

    companion object {
        private lateinit var assetDir: File
        private lateinit var fixtureFile: File
        private lateinit var classifier: PhishingDomainClassifier
        private lateinit var extractor: DomainFeatureExtractor

        private fun locateDir(vararg candidates: String): File =
            candidates.map(::File).firstOrNull { it.isDirectory }
                ?: error("Could not locate directory from ${File("").absolutePath}: ${candidates.toList()}")

        private fun locateFile(vararg candidates: String): File =
            candidates.map(::File).firstOrNull { it.isFile }
                ?: error("Could not locate file from ${File("").absolutePath}: ${candidates.toList()}")

        @JvmStatic
        @BeforeClass
        fun setUp() {
            assetDir = locateDir("src/main/assets/ai_model", "app/src/main/assets/ai_model")
            fixtureFile = locateFile(
                "../tests/fixtures/fusion3_android_parity_test.json",
                "tests/fixtures/fusion3_android_parity_test.json"
            )
            classifier = PhishingDomainClassifier.load { name ->
                FileInputStream(File(assetDir, name))
            }

            val psl = FileInputStream(File(assetDir, "psl_rules.json.gz")).use { PslParser.load(it) }
            val brands = FileInputStream(File(assetDir, "brands.json")).use { BrandAndLureAnalyzer.load(it) }
            val markovFile = File(assetDir, MarkovBinaryIndex.ASSET_FILE_NAME)
            val markovBuf = FileInputStream(markovFile).use { fis ->
                fis.channel.map(FileChannel.MapMode.READ_ONLY, 0L, markovFile.length())
            }
            val markovIndex = MarkovBinaryIndex.open(markovBuf)
            val suffixPriors = FileInputStream(File(assetDir, "suffix_priors.json.gz")).use {
                DomainFeatureExtractor.SuffixPriorTable.load(it)
            }
            val tokenPriors = FileInputStream(File(assetDir, "token_priors.json.gz")).use {
                DomainFeatureExtractor.TokenPriorTable.load(it)
            }
            val infraExtractor = FileInputStream(File(assetDir, InfraFeatureExtractor.ASSET_FILE_NAME)).use {
                InfraFeatureExtractor.load(it)
            }
            extractor = DomainFeatureExtractor(
                psl = psl,
                benignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_BENIGN),
                phishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_PHISH),
                mainstreamBenignMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_BENIGN),
                mainstreamPhishMarkov = markovIndex.table(MarkovBinaryIndex.TABLE_MAINSTREAM_PHISH),
                suffixPriors = suffixPriors,
                tokenPriors = tokenPriors,
                brandAndLure = brands,
                infraExtractor = infraExtractor
            )
        }

        private fun loadParitySamples(): List<ParitySample> {
            val samples = ArrayList<ParitySample>(200)
            FileInputStream(fixtureFile).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { topKey ->
                    if (topKey == "samples") {
                        reader.readArray {
                            var domain = ""
                            var normalizedFqdn = ""
                            var category = ""
                            var label = 0
                            var infra = FloatArray(0)
                            var struct = FloatArray(0)
                            var f3Score = 0.0
                            var f3SingleScore = 0.0
                            var f3Action = ""

                            reader.readObject { sampleKey ->
                                when (sampleKey) {
                                    "domain" -> domain = reader.readString()
                                    "normalized_fqdn" -> normalizedFqdn = reader.readString()
                                    "category" -> category = reader.readString()
                                    "label" -> label = reader.readLong().toInt()
                                    "infra_features" -> {
                                        val vals = ArrayList<Float>(22)
                                        reader.readArray { vals.add(reader.readDouble().toFloat()) }
                                        infra = vals.toFloatArray()
                                    }
                                    "structure_141" -> {
                                        val vals = ArrayList<Float>(141)
                                        reader.readArray { vals.add(reader.readDouble().toFloat()) }
                                        struct = vals.toFloatArray()
                                    }
                                    "f3_ort_score" -> f3Score = reader.readDouble()
                                    "f3_ort_single_score" -> f3SingleScore = reader.readDouble()
                                    "f3_action" -> f3Action = reader.readString()
                                    else -> reader.skipValue()
                                }
                            }
                            samples.add(
                                ParitySample(
                                    domain = domain,
                                    normalizedFqdn = normalizedFqdn,
                                    category = category,
                                    label = label,
                                    infraFeatures = infra,
                                    structure141 = struct,
                                    f3OrtScore = f3Score,
                                    f3OrtSingleScore = f3SingleScore,
                                    f3Action = f3Action
                                )
                            )
                        }
                    } else {
                        reader.skipValue()
                    }
                }
            }
            return samples
        }
    }

    @Test
    fun all200SamplesMatchPythonInfraFeaturesAndOrtScoreWithinTolerance() {
        val samples = loadParitySamples()
        assertEquals(200, samples.size)

        val tLow = classifier.thresholds.tLow
        val tHigh = classifier.thresholds.tHigh

        for ((idx, sample) in samples.withIndex()) {
            val norm = BrandAndLureAnalyzer.normalizeDomain(sample.domain)
            assertTrue("Expected valid domain at index $idx: ${sample.domain}", norm.isValid)
            assertEquals("Normalized FQDN mismatch for ${sample.domain}", sample.normalizedFqdn, norm.asciiFqdn)

            val extracted = extractor.extract(norm)
            assertEquals(22, extracted.infraFeatures.size)
            assertEquals(22, sample.infraFeatures.size)

            for (j in 0 until 22) {
                assertEquals(
                    "infra_features[$j] mismatch at sample #$idx (${sample.domain}, cat=${sample.category})",
                    sample.infraFeatures[j],
                    extracted.infraFeatures[j],
                    1e-5f
                )
            }

            if (!classifier.isLocalBlocklisted(norm.asciiFqdn)) {
                val assessment = classifier.assess(sample.domain, SensitivityProfile.BALANCED)
                assertNotNull("Null assessment for ${sample.domain}", assessment)
                val prob = assessment!!.probability
                assertEquals(
                    "f3_ort_single_score mismatch at sample #$idx (${sample.domain}, cat=${sample.category})",
                    sample.f3OrtSingleScore,
                    prob,
                    1e-4
                )
                val expectedSingleAction = when {
                    sample.f3OrtSingleScore >= tHigh -> "BLOCK"
                    sample.f3OrtSingleScore >= tLow -> "WARN"
                    else -> "ALLOW"
                }
                val action = when {
                    prob >= tHigh -> "BLOCK"
                    prob >= tLow -> "WARN"
                    else -> "ALLOW"
                }
                assertEquals(
                    "action mismatch at sample #$idx (${sample.domain}, prob=$prob)",
                    expectedSingleAction,
                    action
                )
            }
        }
    }

    @Test
    fun pureTransitCdnsAndServiceInfraAreSafeWhileAbusedPaasPhishingRemainsBlocked() {
        val benignInfra = listOf(
            "e12345.dscx.akamaiedge.net",
            "steamcdn-a.akamaihd.net",
            "download.windowsupdate.com",
            "api.github.com",
            "telemetry.mozilla.org",
            "ws.pusherapp.com",
            "auth.docker.io"
        )
        for (domain in benignInfra) {
            val assessment = classifier.assess(domain, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $domain", assessment)
            assertEquals("Expected SAFE for $domain (p=${assessment!!.probability})", RiskVerdict.SAFE, assessment.verdict)
            assertFalse("Expected unblocked on DEFAULT for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.DEFAULT))
            assertFalse("Expected unblocked on BALANCED for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED))
            assertFalse("Expected unblocked on STRICT for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.STRICT))
        }

        val paasPhish = listOf(
            "mygov24.vercel.app",
            "login-click-uz-2026.workers.dev"
        )
        for (domain in paasPhish) {
            val assessment = classifier.assess(domain, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $domain", assessment)
            assertEquals("Expected PHISHING for $domain (p=${assessment!!.probability})", RiskVerdict.PHISHING, assessment.verdict)
            assertTrue("Expected DNS block on BALANCED for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED))
        }
    }

    @Test
    fun infraFeatureExtractorHandlesInvalidDomainsAndRejectsEmptyTaxonomy() {
        val psl = FileInputStream(File(assetDir, "psl_rules.json.gz")).use { PslParser.load(it) }
        val infraExtractor = FileInputStream(File(assetDir, InfraFeatureExtractor.ASSET_FILE_NAME)).use {
            InfraFeatureExtractor.load(it)
        }
        val invalidNorm = BrandAndLureAnalyzer.normalizeDomain("not a domain")
        assertFalse(invalidNorm.isValid)
        val emptyParsed = psl.parse("")
        val zeros = infraExtractor.extract(invalidNorm, emptyParsed, FloatArray(PhishingDomainClassifier.FEATURE_COUNT))
        assertEquals(22, zeros.size)
        for (v in zeros) {
            assertEquals(0.0f, v, 0.0f)
        }

        val emptyTax = """
            {
              "pure_transit_cdn_suffixes": [],
              "abused_multitenant_paas_suffixes": [],
              "exact_service_roles": [],
              "disguised_infra_prefixes": [],
              "tech_infra_tokens": [],
              "strong_phish_lure_tokens": [],
              "high_abuse_tlds": [],
              "infra_excluded_tlds": []
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)
        val err = runCatching {
            InfraFeatureExtractor.load(ByteArrayInputStream(emptyTax))
        }.exceptionOrNull()
        assertTrue("Expected IllegalStateException on empty taxonomy, got $err", err is IllegalStateException)
    }
}
