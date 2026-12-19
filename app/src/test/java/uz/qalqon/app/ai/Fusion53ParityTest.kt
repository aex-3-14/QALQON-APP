package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import kotlin.math.abs

class Fusion53ParityTest {

    private data class ModeExpectation(
        val action: Fusion53Policy.Action,
        val blockThreshold: Double,
        val reason: String
    )

    private data class ParityEntry(
        val domain: String,
        val score: Double,
        val tier: String,
        val matchedSuffix: String,
        val isPaasGate: Boolean,
        val explicitBrandOrGovFlag: Boolean,
        val modes: Map<String, ModeExpectation>
    )

    companion object {
        private lateinit var assetDir: File
        private lateinit var fixtureFile: File
        private lateinit var classifier: PhishingDomainClassifier
        private lateinit var entries: List<ParityEntry>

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
                "../tests/fixtures/fusion5_3_android_parity_test.json",
                "tests/fixtures/fusion5_3_android_parity_test.json"
            )
            classifier = PhishingDomainClassifier.load { fileName ->
                FileInputStream(File(assetDir, fileName))
            }
            entries = loadFixture(fixtureFile)
        }

        private fun loadFixture(file: File): List<ParityEntry> {
            val out = ArrayList<ParityEntry>(70)
            FileInputStream(file).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    if (key == "domains") {
                        reader.readArray {
                            var domain = ""
                            var score = 0.0
                            var tier = ""
                            var matchedSuffix = ""
                            var isPaasGate = false
                            var explicitFlag = false
                            val modes = HashMap<String, ModeExpectation>(3)

                            reader.readObject { field ->
                                when (field) {
                                    "domain" -> domain = reader.readString()
                                    "score" -> score = reader.readDouble()
                                    "tier" -> tier = reader.readString()
                                    "matched_suffix" -> matchedSuffix = reader.readString()
                                    "is_paas_gate" -> isPaasGate = reader.readBoolean()
                                    "explicit_brand_or_gov_flag" -> explicitFlag = reader.readBoolean()
                                    "modes" -> reader.readObject { modeName ->
                                        var action = Fusion53Policy.Action.ALLOW
                                        var blockThr = 0.0
                                        var reason = ""
                                        reader.readObject { mField ->
                                            when (mField) {
                                                "action" -> action = Fusion53Policy.Action.valueOf(reader.readString())
                                                "block_threshold" -> blockThr = reader.readDouble()
                                                "reason" -> reason = reader.readString()
                                                else -> reader.skipValue()
                                            }
                                        }
                                        modes[modeName] = ModeExpectation(action, blockThr, reason)
                                    }
                                    else -> reader.skipValue()
                                }
                            }
                            out.add(
                                ParityEntry(
                                    domain = domain,
                                    score = score,
                                    tier = tier,
                                    matchedSuffix = matchedSuffix,
                                    isPaasGate = isPaasGate,
                                    explicitBrandOrGovFlag = explicitFlag,
                                    modes = modes
                                )
                            )
                        }
                    } else {
                        reader.skipValue()
                    }
                }
            }
            return out
        }
    }

    @Test
    fun fullSmokeSetMatchesPythonFusion53InferenceAndPolicyWithinTolerance() {
        assertEquals(64, entries.size)

        val profilesByMode = mapOf(
            "balance" to SensitivityProfile.BALANCED,
            "strict" to SensitivityProfile.DEFAULT,
            "minimal" to SensitivityProfile.STRICT
        )

        val failures = ArrayList<String>()
        for (entry in entries) {
            val resolved = classifier.policy.resolveTier(entry.domain)
            if (resolved.first != entry.tier) {
                failures.add("${entry.domain}: tier expected=${entry.tier} got=${resolved.first}")
            }
            if (resolved.second != entry.matchedSuffix) {
                failures.add("${entry.domain}: matchedSuffix expected=${entry.matchedSuffix} got=${resolved.second}")
            }
            if (classifier.policy.isPaasGateActive(resolved.first) != entry.isPaasGate) {
                failures.add("${entry.domain}: isPaasGate expected=${entry.isPaasGate} got=${classifier.policy.isPaasGateActive(resolved.first)}")
            }

            for ((modeKey, profile) in profilesByMode) {
                val expected = entry.modes[modeKey] ?: error("Missing mode=$modeKey for ${entry.domain}")
                val decision = classifier.evaluatePolicy(entry.domain, profile)
                if (decision == null) {
                    failures.add("${entry.domain} ($modeKey): null policy decision")
                    continue
                }
                if (abs(decision.score - entry.score) > 1e-4) {
                    failures.add("${entry.domain} ($modeKey): score expected=${entry.score} got=${decision.score}")
                }
                if (decision.explicitBrandOrGovFlag != entry.explicitBrandOrGovFlag) {
                    failures.add("${entry.domain} ($modeKey): explicitBrandOrGovFlag expected=${entry.explicitBrandOrGovFlag} got=${decision.explicitBrandOrGovFlag}")
                }
                if (decision.action != expected.action) {
                    failures.add("${entry.domain} ($modeKey): action expected=${expected.action} got=${decision.action}")
                }
                if (decision.reason != expected.reason) {
                    failures.add("${entry.domain} ($modeKey): reason expected=${expected.reason} got=${decision.reason}")
                }
                if (abs(decision.blockThreshold - expected.blockThreshold) > 1e-6) {
                    failures.add("${entry.domain} ($modeKey): blockThreshold expected=${expected.blockThreshold} got=${decision.blockThreshold}")
                }
            }
        }
        assertTrue("Parity mismatches (${failures.size}):\n${failures.joinToString("\n")}", failures.isEmpty())
    }

    @Test
    fun androidSharedHostingOverridesRemainSafeAndNonOfficial() {
        val docs = classifier.assess("docs.google.com", SensitivityProfile.BALANCED)!!
        assertFalse(docs.isOfficialBrand)
        assertEquals(RiskVerdict.SAFE, docs.verdict)
        assertEquals(0.082758, docs.probability, 1e-4)
        assertFalse(classifier.shouldBlockDns("docs.google.com", SensitivityProfile.BALANCED))

        val drive = classifier.assess("drive.google.com", SensitivityProfile.BALANCED)!!
        assertFalse(drive.isOfficialBrand)
        assertEquals(RiskVerdict.SAFE, drive.verdict)
        assertFalse(classifier.shouldBlockDns("drive.google.com", SensitivityProfile.BALANCED))

        val sites = classifier.assess("sites.google.com", SensitivityProfile.BALANCED)!!
        assertFalse(sites.isOfficialBrand)
        assertEquals(RiskVerdict.SAFE, sites.verdict)
        assertEquals(0.007088, sites.probability, 1e-4)
        assertFalse(classifier.shouldBlockDns("sites.google.com", SensitivityProfile.BALANCED))

        val sitesDecision = classifier.evaluatePolicy("sites.google.com", SensitivityProfile.BALANCED)!!
        assertEquals("paas_low_abuse", sitesDecision.tier)
        assertEquals(Fusion53Policy.Action.ALLOW, sitesDecision.action)
        assertEquals("paas_low_score_allow", sitesDecision.reason)
    }

    @Test
    fun verifiedOnelinkAllowlistContainsExactlyNineHostsAndExcludesPaymeAndHambi() {
        val allowFile = File(assetDir, "onelink_allowlist_v5_3.json")
        assertTrue("Missing onelink_allowlist_v5_3.json", allowFile.isFile)
        val hosts = ArrayList<String>(16)
        FileInputStream(allowFile).use { stream ->
            val reader = ModelJsonReader(stream)
            reader.readObject { key ->
                if (key == "hosts") {
                    reader.readArray {
                        var host = ""
                        reader.readObject { field ->
                            if (field == "host") host = reader.readString().trim().lowercase()
                            else reader.skipValue()
                        }
                        if (host.isNotEmpty()) hosts.add(host)
                    }
                } else {
                    reader.skipValue()
                }
            }
        }
        assertEquals(9, hosts.size)
        assertEquals(9, classifier.policy.verifiedOnelinkCount)
        assertFalse("payme.onelink.me must NOT be allowlisted", "payme.onelink.me" in hosts)
        assertFalse("hambi.onelink.me must NOT be allowlisted", "hambi.onelink.me" in hosts)
        assertTrue("uzum.onelink.me" in hosts)
        assertTrue("bybit.onelink.me" in hosts)

        // Verified allowlist allows uzum.onelink.me unless reputation is MALICIOUS
        val uzum = classifier.assess("uzum.onelink.me", SensitivityProfile.BALANCED)!!
        assertEquals(RiskVerdict.SAFE, uzum.verdict)
        assertFalse(classifier.shouldBlockDns("uzum.onelink.me", SensitivityProfile.BALANCED))
        val uzumMal = classifier.evaluatePolicy("uzum.onelink.me", SensitivityProfile.BALANCED, reputationState = "MALICIOUS")!!
        assertEquals(Fusion53Policy.Action.BLOCK, uzumMal.action)
        assertEquals("reputation_malicious", uzumMal.reason)

        // Unverified payme.onelink.me and hambi.onelink.me stay on paas_high_abuse (not verified_onelink)
        for (unverified in listOf("payme.onelink.me", "hambi.onelink.me")) {
            val d = classifier.evaluatePolicy(unverified, SensitivityProfile.BALANCED)!!
            assertEquals("paas_high_abuse", d.tier)
            assertNotEquals(Fusion53Policy.Action.ALLOW, d.action)
        }
    }

    @Test
    fun policyCoversIshonchR1VotingR2ScamBotR3TgPremiumR4AndBenignDevGuard() {
        // Rule R1 with ishonch from uzbekistan_brands_v5_3.yaml
        val r1 = classifier.evaluatePolicy("pay.ishonch-bonus.com", SensitivityProfile.BALANCED)!!
        assertEquals(Fusion53Policy.Action.BLOCK, r1.action)
        assertEquals("uz_brand_exact_sensitive_sub_block", r1.reason)
        assertEquals(RiskVerdict.PHISHING, classifier.assess("pay.ishonch-bonus.com", SensitivityProfile.BALANCED)!!.verdict)
        assertTrue(classifier.shouldBlockDns("pay.ishonch-bonus.com", SensitivityProfile.BALANCED))

        // Rule R4: fake Telegram Premium on PaaS
        val r4 = classifier.evaluatePolicy("tg-premium-free.vercel.app", SensitivityProfile.BALANCED)!!
        assertEquals(Fusion53Policy.Action.BLOCK, r4.action)
        assertEquals("ml_threshold", r4.reason)
        assertTrue(classifier.shouldBlockDns("tg-premium-free.vercel.app", SensitivityProfile.BALANCED))

        val demoBot = classifier.evaluatePolicy("demo-support-bot.onrender.com", SensitivityProfile.BALANCED)!!
        assertEquals("Expected ml_threshold BLOCK for demo-support-bot.onrender.com", Fusion53Policy.Action.BLOCK, demoBot.action)
        assertEquals("ml_threshold", demoBot.reason)

        val avazPortfolio = classifier.evaluatePolicy("avaz-portfolio.vercel.app", SensitivityProfile.BALANCED)!!
        assertEquals(Fusion53Policy.Action.WARN, avazPortfolio.action)
        assertEquals("paas_warn_floor", avazPortfolio.reason)

        val r2HighPrecisionVoting = classifier.policy.evaluate("demo-golosuy-qizim.vercel.app", 0.35, mode = "balance")
        assertEquals(Fusion53Policy.Action.BLOCK, r2HighPrecisionVoting.action)
        assertEquals("paas_voting_scam_block", r2HighPrecisionVoting.reason)

        val r3Guarded = classifier.policy.evaluate("demo-promo-bot.onrender.com", 0.50, mode = "balance")
        assertEquals(Fusion53Policy.Action.WARN, r3Guarded.action)
        assertEquals("paas_warn_floor", r3Guarded.reason)

        val r4Guarded = classifier.policy.evaluate("demo-tg-premium-free.vercel.app", 0.35, mode = "balance")
        assertEquals(Fusion53Policy.Action.WARN, r4Guarded.action)
        assertEquals("paas_warn_floor", r4Guarded.reason)
    }

    @Test
    fun singleRequestInferenceIsDeterministicAfterCacheClear() {
        val probes = listOf("avaz-portfolio.vercel.app", "uzum.onelink.me", "pay.ishonch-bonus.com")
        val first = probes.map { classifier.assess(it, SensitivityProfile.BALANCED)!!.probability }
        classifier.clearCache()
        val second = probes.map { classifier.assess(it, SensitivityProfile.BALANCED)!!.probability }
        for (i in probes.indices) {
            assertEquals(first[i], second[i], 0.0)
        }
    }
}
