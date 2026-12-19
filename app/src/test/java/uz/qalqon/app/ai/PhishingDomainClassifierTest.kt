package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import uz.qalqon.app.core.HistoryEventPolicy
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream

class PhishingDomainClassifierTest {

    companion object {
        private lateinit var assetDir: File
        private lateinit var classifier: PhishingDomainClassifier

        private fun locateAssetDir(): File {
            val candidates = listOf(
                File("src/main/assets/ai_model"),
                File("app/src/main/assets/ai_model"),
                File("QALQON_BUG_FIX/app/src/main/assets/ai_model")
            )
            return candidates.firstOrNull { it.isDirectory }
                ?: error("Could not locate assets/ai_model from ${File("").absolutePath}")
        }

        @JvmStatic
        @BeforeClass
        fun setUpClassifier() {
            assetDir = locateAssetDir()
            classifier = PhishingDomainClassifier.load { fileName ->
                FileInputStream(File(assetDir, fileName))
            }
        }
    }

    @Test
    fun loadsAllBundledModelAssetsAndMatchesMetadata() {
        assertEquals("FUSION-5.3", classifier.bundleVersion)
        assertEquals("1.20.0", classifier.ortVersion)
        assertEquals(141, classifier.featureCount)
        assertEquals(22, PhishingDomainClassifier.INFRA_FEATURE_COUNT)

        val thresholds = classifier.thresholds
        assertEquals(0.6815175414085388, thresholds.tLow, 1e-6)
        val tStrict = thresholds.thresholdFor(SensitivityProfile.STRICT)
        val tBalanced = thresholds.thresholdFor(SensitivityProfile.BALANCED)
        val tDefault = thresholds.thresholdFor(SensitivityProfile.DEFAULT)

        assertTrue(tStrict > tBalanced)
        assertTrue(tBalanced > tDefault)
        assertTrue(tDefault > thresholds.tLow)
        assertEquals(0.8774009943008423, tStrict, 1e-6)
        assertEquals(0.82, tBalanced, 1e-6)
        assertEquals(0.7729397416114807, tDefault, 1e-6)
    }

    @Test
    fun readsBundledVersionWithoutLoadingHeavyWeights() {
        val version = FileInputStream(File(assetDir, "metadata.json")).use {
            PhishingDomainClassifier.readBundleVersion(it)
        }
        assertEquals("FUSION-5.3", version)

        val missing = PhishingDomainClassifier.readBundleVersion(
            ByteArrayInputStream("""{"ort_version":"1.20.0"}""".toByteArray(Charsets.UTF_8))
        )
        assertEquals("", missing)
    }

    @Test
    fun matchesPythonFusion53OrtProbabilitiesWithinTolerance() {
        val golden = listOf(
            "my.gov.uz" to 0.067438,
            "wikipedia.org" to 0.121046,
            "pul.com" to 0.967749,
            "payme-uz-verify.top" to 0.999974,
            "click-uz-login-secure.com" to 0.979298,
            "a1b2c3d4e5f6g7h8.xyz" to 0.985767,
            "uzum-pul.com" to 0.999824,
            "g0v-priz.com" to 0.981747,
            "mygov24.vercel.app" to 0.922122,
            "xn--80ak6aa92e.com" to 0.262212,
            "very-long-subdomain-part-one.another-long-sub-part-two.third-sub-label-here.verify-payme-account.co.uk" to 0.953087,
            "evil.blogspot.com" to 0.069229,
            "login-click-uz-2026.workers.dev" to 0.998338,
            "kompensatsiya-yordam.site" to 0.999964,
            "e12345.dscx.akamaiedge.net" to 0.107610,
            "steamcdn-a.akamaihd.net" to 0.014834,
            "download.windowsupdate.com" to 0.082768,
            "telemetry.mozilla.org" to 0.158988,
            "ws.pusherapp.com" to 0.242340,
            "auth.docker.io" to 0.118432
        )
        for ((domain, expectedProb) in golden) {
            val assessment = classifier.assess(domain, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $domain", assessment)
            assertEquals(
                "Python FUSION-5.3 ORT parity mismatch for $domain",
                expectedProb,
                assessment!!.probability,
                1e-4
            )
        }
    }

    @Test
    fun pslParserHandlesIcannWildcardExceptionAndPrivateSuffixes() {
        val psl = FileInputStream(File(assetDir, "psl_rules.json.gz")).use { PslParser.load(it) }

        val comUz = psl.parse("foo.com.uz")
        assertEquals("com.uz", comUz.suffix)
        assertEquals("foo", comUz.sld)
        assertFalse(comUz.isPrivateSuffix)

        val gov = psl.parse("my.gov.uz")
        assertEquals("uz", gov.suffix)
        assertEquals("gov", gov.sld)
        assertEquals("my", gov.sub)
        assertFalse(gov.isPrivateSuffix)

        val priv = psl.parse("evil.blogspot.com")
        assertEquals("blogspot.com", priv.suffix)
        assertEquals("evil", priv.sld)
        assertTrue(priv.isPrivateSuffix)

        val exc = psl.parse("foo.city.kawasaki.jp")
        assertEquals("kawasaki.jp", exc.suffix)
        assertEquals("city", exc.sld)
        assertEquals("foo", exc.sub)

        val wild = psl.parse("foo.bar.kawasaki.jp")
        assertEquals("bar.kawasaki.jp", wild.suffix)
        assertEquals("foo", wild.sld)
    }

    @Test
    fun officialUzbekAndGlobalDomainsAreSafeAndNeverBlocked() {
        val benign = listOf(
            "my.gov.uz",
            "payme.uz",
            "click.uz",
            "uzum.uz",
            "soliq.uz",
            "google.com",
            "github.com",
            "wikipedia.org",
            "telegram.org"
        )
        for (domain in benign) {
            val assessment = classifier.assess(domain, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $domain", assessment)
            assertEquals("Expected SAFE for $domain (p=${assessment!!.probability})", RiskVerdict.SAFE, assessment.verdict)
            assertFalse(classifier.shouldBlockDns(domain, SensitivityProfile.DEFAULT))
            assertFalse(classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED))
            assertFalse(classifier.shouldBlockDns(domain, SensitivityProfile.STRICT))
        }
    }

    @Test
    fun phishingAndBrandImpersonationDomainsAreDetectedAndBlocked() {
        val phishing = listOf(
            "payme-uz-verify.top",
            "click-uz-login-secure.com",
            "login-paypal-account-verify.tk",
            "secure-soliq-uz.icu",
            "apple-id-verify-account.top",
            "bank-uzcard-confirm.vip",
            "payme.uz.verify-login.xyz",
            "a1b2c3d4e5f6g7h8.xyz",
            "uzum-pul.com",
            "g0v-priz.com",
            "amountask.com",
            "mygov24.vercel.app"
        )
        for (domain in phishing) {
            val assessment = classifier.assess(domain, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $domain", assessment)
            assertEquals("Expected PHISHING for $domain (p=${assessment!!.probability})", RiskVerdict.PHISHING, assessment.verdict)
            if (domain == "a1b2c3d4e5f6g7h8.xyz") {
                // FUSION-5.3 scores a1b2c3d4e5f6g7h8.xyz at 0.9858 (< DGA_AUTO_BLOCK_THRESHOLD 0.99) without semantic signals.
                assertFalse("Expected DNS gate not to auto-block below 0.99 DGA cutoff for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED))
            } else {
                assertTrue("Expected DNS block for $domain", classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED))
            }
        }
    }

    @Test
    fun normalizesUrlsAndRejectsIpsAndLocalDnsSuffixes() {
        val normalized = classifier.assess("https://User:Pass@Payme.UZ:8443/login?next=1#frag", SensitivityProfile.BALANCED)
        assertNotNull(normalized)
        assertEquals("payme.uz", normalized!!.normalizedDomain)
        assertTrue(normalized.isOfficialBrand)
        assertEquals(RiskVerdict.SAFE, normalized.verdict)

        assertNull(classifier.assess("192.168.1.1"))
        assertNull(classifier.assess("not a url"))
        assertNull(classifier.assess("localhost"))

        assertFalse(classifier.shouldBlockDns("router.local"))
        assertFalse(classifier.shouldBlockDns("printer.lan"))
        assertFalse(classifier.shouldBlockDns("intranet"))
    }

    @Test
    fun gunzipSnifferHandlesPlaintextJsonAfterAgpExtensionStripping() {
        val plainPslBytes = GZIPInputStream(FileInputStream(File(assetDir, "psl_rules.json.gz"))).use { it.readBytes() }
        val psl = PslParser.load(ByteArrayInputStream(plainPslBytes))
        val parsed = psl.parse("foo.com.uz")
        assertEquals("com.uz", parsed.suffix)
        assertEquals("foo", parsed.sld)
    }

    @Test
    fun historyEventPolicyTreatsAiBlockedAsNonAppWebEvent() {
        val resolved = HistoryEventPolicy.resolve(
            source = "AI Phishing Shield",
            rawVerdict = "AI_BLOCKED",
            detail = "Blocked suspected phishing website locally on-device"
        )
        assertEquals(HistoryEventPolicy.ResolvedKind.OTHER, resolved.kind)
    }

    @Test
    fun swiftOffloadAndReloadPreservesCacheBlocklistAndParity() {
        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            FileInputStream(File(assetDir, fileName))
        }
        assertFalse(lazy.isWeightsLoaded)
        assertEquals("FUSION-5.3", lazy.bundleVersion)

        // Local exact-host blocklist works while offloaded without waking ML weights
        assertEquals(true, lazy.quickCheckDns("amountask.com"))
        val blocked = lazy.assess("amountask.com")
        assertNotNull(blocked)
        assertEquals(RiskVerdict.PHISHING, blocked!!.verdict)
        assertFalse(lazy.isWeightsLoaded)

        // Uncached, non-blocklisted domain returns null in quickCheckDns while offloaded
        assertNull(lazy.quickCheckDns("uzum-pul.com"))

        // Full assess wakes weights on demand
        val firstUzum = lazy.assess("uzum-pul.com")
        assertNotNull(firstUzum)
        assertTrue(lazy.isWeightsLoaded)
        assertEquals(1, lazy.loadCount)
        assertEquals(RiskVerdict.PHISHING, firstUzum!!.verdict)

        // Offload frees weights while keeping LRU cache intact
        lazy.offload()
        assertFalse(lazy.isWeightsLoaded)
        assertEquals(1, lazy.offloadCount)

        // Cached domain still resolves while offloaded without waking weights
        assertEquals(true, lazy.quickCheckDns("uzum-pul.com"))
        val cachedUzum = lazy.assess("uzum-pul.com")
        assertNotNull(cachedUzum)
        assertFalse(lazy.isWeightsLoaded)
        assertEquals(RiskVerdict.PHISHING, cachedUzum!!.verdict)
        assertEquals(firstUzum.probability, cachedUzum.probability, 1e-12)

        // Uncached domain reloads weights cleanly with exact parity
        val reloadedProbe = lazy.assess("g0v-priz.com")
        assertNotNull(reloadedProbe)
        assertTrue(lazy.isWeightsLoaded)
        assertEquals(2, lazy.loadCount)
        assertEquals(RiskVerdict.PHISHING, reloadedProbe!!.verdict)
        val refProbe = classifier.assess("g0v-priz.com")!!
        assertEquals(refProbe.probability, reloadedProbe.probability, 1e-9)
    }

    @Test
    fun unicodeLinkCheckDoesNotSupplyTheScoreForAsciiDnsInput() {
        val wire = "xn--bcher-kva.com"
        val unicode = "bücher.com"
        val local = PhishingDomainClassifier.load { fileName -> File(assetDir, fileName).inputStream() }
        try {
            val directWireScore = local.assess(wire)!!.probability
            local.clearCache()
            val unicodeScore = local.assess(unicode)!!
            assertEquals(wire, unicodeScore.normalizedDomain)
            local.offload()
            assertNull(local.quickCheckDns(wire))
            assertEquals(directWireScore, local.assess(wire)!!.probability, 1e-9)
            assertEquals(2, local.cacheSize)
        } finally {
            local.offload()
        }
    }

    @Test
    fun rejectsThresholdFileFromDifferentOrtExport() {
        val thresholdFile = File(assetDir, "thresholds.json").readText()
        val wrongModel = Regex("(?<=\"model_sha256\": \")[a-f0-9]{64}")
        val mismatched = wrongModel.replace(thresholdFile, "0".repeat(64))
        assertFalse(thresholdFile == mismatched)
        val result = runCatching {
            PhishingDomainClassifier.load(lazyLoad = true) { name ->
                if (name == "thresholds.json") mismatched.byteInputStream()
                else File(assetDir, name).inputStream()
            }
        }
        assertTrue(result.exceptionOrNull() is IllegalStateException)
    }

    @Test
    fun idleOffloadTriggersOnlyAfterTimeout() {
        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            FileInputStream(File(assetDir, fileName))
        }
        lazy.loadWeights()
        assertTrue(lazy.isWeightsLoaded)

        val tAccess = lazy.lastAccessMs
        assertFalse(lazy.maybeOffloadIfIdle(10_000L, tAccess + 5_000L))
        assertTrue(lazy.isWeightsLoaded)

        assertTrue(lazy.maybeOffloadIfIdle(10_000L, tAccess + 10_000L))
        assertFalse(lazy.isWeightsLoaded)
    }

    @Test
    fun modelLoadVerifiesSha256AndRunsWarmup() {
        assertTrue(classifier.isModelVerified)
        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            FileInputStream(File(assetDir, fileName))
        }
        assertFalse(lazy.isModelVerified)
        assertFalse(lazy.isWeightsLoaded)
        lazy.loadWeights()
        assertTrue(lazy.isModelVerified)
        assertTrue(lazy.isWeightsLoaded)
    }

    @Test
    fun rejectsModelHashMismatch() {
        val originalBytes = File(assetDir, "fusion5_3_compact_int8.ort").readBytes()
        val tampered = originalBytes.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2].toInt() xor 0xFF).toByte()

        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            if (fileName == "fusion5_3_compact_int8.ort") ByteArrayInputStream(tampered)
            else FileInputStream(File(assetDir, fileName))
        }
        var threwSecurity = false
        try {
            lazy.loadWeights()
        } catch (_: SecurityException) {
            threwSecurity = true
        }
        assertTrue("Expected SecurityException on tampered model bytes", threwSecurity)
        assertFalse(lazy.isWeightsLoaded)
        assertFalse(lazy.isModelVerified)
    }

    @Test
    fun rejectsModelSizeCapViolation() {
        val oversizedStream = object : InputStream() {
            private var remaining = PhishingDomainClassifier.MAX_MODEL_BYTES.toLong() + 4096L
            override fun read(): Int {
                if (remaining <= 0L) return -1
                remaining--
                return 0
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (remaining <= 0L) return -1
                val n = minOf(len.toLong(), remaining).toInt()
                remaining -= n.toLong()
                return n
            }
        }

        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            if (fileName == "fusion5_3_compact_int8.ort") oversizedStream
            else FileInputStream(File(assetDir, fileName))
        }
        var threwSizeError = false
        try {
            lazy.loadWeights()
        } catch (_: IllegalStateException) {
            threwSizeError = true
        }
        assertTrue("Expected IllegalStateException on oversized model stream", threwSizeError)
        assertFalse(lazy.isWeightsLoaded)
        assertFalse(lazy.isModelVerified)
    }

    @Test
    fun rejectsMissingOrInvalidMetadataHash() {
        val badMeta = """
            {
              "bundle_version": "FUSION-5.3",
              "ort_version": "1.20.0",
              "model_file": "fusion5_3_compact_int8.ort"
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)

        var threw = false
        try {
            PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
                if (fileName == "metadata.json") ByteArrayInputStream(badMeta)
                else FileInputStream(File(assetDir, fileName))
            }
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue("Expected IllegalStateException when model_sha256 is missing", threw)
    }

    @Test
    fun sharedHostingDomainsAreNeverTrustedAsOfficial() {
        val sharedHosts = listOf(
            "sites.google.com",
            "phish.sites.google.com",
            "storage.googleapis.com",
            "bucket.storage.googleapis.com",
            "evil.github.io",
            "github.io",
            "evil.googleusercontent.com",
            "evil.amazonaws.com",
            "evil.cloudfront.net",
            "evil.sharepoint.com",
            "evil.windows.net"
        )
        for (host in sharedHosts) {
            val assessment = classifier.assess(host, SensitivityProfile.BALANCED)
            assertNotNull("Expected valid assessment for $host", assessment)
            assertFalse("Shared hosting domain $host must not be marked official", assessment!!.isOfficialBrand)
            assertFalse(
                "Shared hosting domain $host must not carry OFFICIAL_BRAND signal",
                SignalCode.OFFICIAL_BRAND in assessment.signals
            )
        }

        for (official in listOf("google.com", "github.com")) {
            val assessment = classifier.assess(official, SensitivityProfile.BALANCED)
            assertNotNull(assessment)
            assertTrue("Expected $official to remain official", assessment!!.isOfficialBrand)
            assertEquals(RiskVerdict.SAFE, assessment.verdict)
        }
    }

    @Test
    fun nonPhishingHighEntropyDomainsAreNotFalseBlockedWhileDgaRemainsBlocked() {
        for (benign in listOf("uzmovi.club", "analytics.uzmovi.club", "static.uzmovi.club")) {
            assertFalse(
                "Ordinary domain $benign must not be blocked on BALANCED DNS policy",
                classifier.shouldBlockDns(benign, SensitivityProfile.BALANCED)
            )
            assertFalse(
                "Ordinary domain $benign must not be blocked on STRICT DNS policy",
                classifier.shouldBlockDns(benign, SensitivityProfile.STRICT)
            )
        }
        assertFalse(
            "DGA hex domain below 0.99 auto-block cutoff must stay unblocked on DNS without semantic signals",
            classifier.shouldBlockDns("a1b2c3d4e5f6g7h8.xyz", SensitivityProfile.BALANCED)
        )
        assertTrue(
            "High-confidence DGA-like semantic phishing domain must be blocked on BALANCED",
            classifier.shouldBlockDns("payme-uz-verify.top", SensitivityProfile.BALANCED)
        )
    }

    @Test
    fun cnameDnsCheckUsesStrictSemanticRulesWhileBlockingPhishingTargets() {
        assertFalse(classifier.shouldBlockCnameDns("cdn.adfinity.pro"))
        assertFalse(classifier.shouldBlockCnameDns("uzmovi.club"))
        assertTrue(classifier.shouldBlockCnameDns("payme-uz-verify.top"))
        assertTrue(classifier.shouldBlockCnameDns("secure-login-update-account.xyz"))
        assertTrue(classifier.shouldBlockCnameDns("amountask.com"))
    }

    @Test
    fun loadWeightsDetailedReportsLoadedNowOnceUnderConcurrencyAndTracksIdleAccess() {
        val lazy = PhishingDomainClassifier.load(lazyLoad = true) { fileName ->
            FileInputStream(File(assetDir, fileName))
        }
        try {
            val startGate = CountDownLatch(1)
            val done = CountDownLatch(4)
            val results = Collections.synchronizedList(mutableListOf<PhishingDomainClassifier.LoadResult>())
            repeat(4) {
                Thread {
                    startGate.await(5, TimeUnit.SECONDS)
                    results.add(lazy.loadWeightsDetailed())
                    done.countDown()
                }.start()
            }
            startGate.countDown()
            assertTrue(done.await(15, TimeUnit.SECONDS))
            assertEquals(4, results.size)
            assertEquals(1, results.count { it.loadedNow })
            assertEquals(3, results.count { !it.loadedNow && it.elapsedMs == 0L })
            assertTrue(results.all { it.loadNumber == 1 })

            val baseAccess = lazy.lastAccessMs
            assertTrue(lazy.remainingIdleMs(10_000L, baseAccess + 4_000L) == 6_000L)
            lazy.touchAccess()
            assertTrue(lazy.lastAccessMs >= baseAccess)
        } finally {
            lazy.offload()
        }
    }

    @Test
    fun extremeVpnThresholdFloorsDnsBlockingWithoutChangingPrimaryOperatingThreshold() {
        assertEquals(0.76, PhishingDomainClassifier.VPN_EXTREME_THRESHOLD, 1e-9)
        // High-confidence phishing >= 0.76 is blocked at extreme VPN threshold as well as operating threshold.
        assertTrue(
            classifier.shouldBlockDns(
                "payme-uz-verify.top",
                SensitivityProfile.BALANCED,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
        // Domain between operating threshold (0.593) and extreme threshold (0.76) or below 0.76 is NOT blocked by VPN extreme filter.
        assertFalse(
            classifier.shouldBlockDns(
                "evil.blogspot.com",
                SensitivityProfile.DEFAULT,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
        // Local blocklist subdomain matching works via quickCheckDns even while offloaded.
        assertTrue(classifier.isLocalBlocklisted("sub.amountask.com"))
    }

    @Test
    fun nonUzTldGeoPhishingIsBlockedAtDnsLevelWhileOrdinaryDomainsPass() {
        val assessment = classifier.assess("premass-uz.click", SensitivityProfile.BALANCED)
        assertNotNull(assessment)
        assertEquals(RiskVerdict.PHISHING, assessment!!.verdict)
        assertTrue(
            "Expected SUSPICIOUS_STRUCTURE signal for premass-uz.click, got ${assessment.signals}",
            SignalCode.SUSPICIOUS_STRUCTURE in assessment.signals
        )
        assertTrue(
            "Expected DNS block on BALANCED at VPN_EXTREME_THRESHOLD for premass-uz.click",
            classifier.shouldBlockDns(
                "premass-uz.click",
                SensitivityProfile.BALANCED,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
        assertTrue(
            "Expected DNS block on STRICT at VPN_EXTREME_THRESHOLD for premass-uz.click",
            classifier.shouldBlockDns(
                "premass-uz.click",
                SensitivityProfile.STRICT,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
        assertFalse(
            "Ordinary domain uzmovi.club must not be blocked on BALANCED",
            classifier.shouldBlockDns(
                "uzmovi.club",
                SensitivityProfile.BALANCED,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
        assertFalse(
            "Ordinary domain uzmovi.club must not be blocked on STRICT",
            classifier.shouldBlockDns(
                "uzmovi.club",
                SensitivityProfile.STRICT,
                minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
            )
        )
    }

    @Test
    fun injectableClockControlsIdleTrackingAndOffloadWithoutExplicitCurrentMs() {
        var nowMs = 1_000_000L
        val lazy = PhishingDomainClassifier.load(
            lazyLoad = true,
            clockMs = { nowMs }
        ) { fileName ->
            FileInputStream(File(assetDir, fileName))
        }
        try {
            lazy.loadWeights()
            assertEquals(1_000_000L, lazy.lastAccessMs)
            assertEquals(360_000L, lazy.remainingIdleMs(360_000L))

            nowMs += 200_000L
            assertEquals(160_000L, lazy.remainingIdleMs(360_000L))
            assertFalse(lazy.maybeOffloadIfIdle(360_000L))
            assertTrue(lazy.isWeightsLoaded)

            nowMs += 160_000L
            assertEquals(0L, lazy.remainingIdleMs(360_000L))
            assertTrue(lazy.maybeOffloadIfIdle(360_000L))
            assertFalse(lazy.isWeightsLoaded)
        } finally {
            lazy.offload()
        }
    }
}
