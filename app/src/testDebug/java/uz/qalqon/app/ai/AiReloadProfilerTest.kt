package uz.qalqon.app.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileInputStream

class AiReloadProfilerTest {

    private fun locateAssetDir(): File {
        val candidates = listOf(
            File("src/main/assets/ai_model"),
            File("app/src/main/assets/ai_model"),
            File("QALQON_BUG_FIX/app/src/main/assets/ai_model")
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate assets/ai_model from ${File("").absolutePath}")
    }

    @Test
    fun percentileAndShareStatsComputeExpectedValues() {
        val samplesNs = (1..30).map { it * 1_000_000L } // 1ms .. 30ms
        val sumNs = samplesNs.sum()
        val stats = AiReloadProfiler.computeStats("TestPhase", samplesNs, shareDenominatorSumNs = sumNs * 2L)

        assertEquals("TestPhase", stats.label)
        assertEquals(1.0, stats.minMs, 1e-6)
        assertEquals(15.5, stats.p50Ms, 1e-6)
        assertEquals(28.55, stats.p95Ms, 1e-6)
        assertEquals(30.0, stats.maxMs, 1e-6)
        assertNotNull(stats.sharePct)
        assertEquals(50.0, stats.sharePct!!, 1e-6)
    }

    @Test
    fun zeroOverheadDefaultPathPreservesClassifierBehavior() {
        assertFalse(AiReloadProfiler.hasActiveSink())
        val assetDir = locateAssetDir()
        val classifier = PhishingDomainClassifier.load(lazyLoad = false) { name ->
            FileInputStream(File(assetDir, name))
        }
        try {
            assertNull(AiReloadProfiler.currentSinkFor(classifier))
            val safe = classifier.assess("wikipedia.org", SensitivityProfile.BALANCED)
            val phish = classifier.assess("payme-uz-verify.top", SensitivityProfile.BALANCED)
            assertNotNull(safe)
            assertNotNull(phish)
            assertEquals(RiskVerdict.SAFE, safe!!.verdict)
            assertEquals(RiskVerdict.PHISHING, phish!!.verdict)
        } finally {
            classifier.offload()
        }
    }

    @Test
    fun profilerCapturesAllReloadPhasesAndOffloadAndIsolatesByClassifier() {
        val assetDir = locateAssetDir()
        val target = PhishingDomainClassifier.load(lazyLoad = true) { name ->
            FileInputStream(File(assetDir, name))
        }
        val other = PhishingDomainClassifier.load(lazyLoad = true) { name ->
            FileInputStream(File(assetDir, name))
        }
        val sink = AiReloadProfiler.Sink(targetClassifier = target, clockNs = System::nanoTime, captureMemory = true)
        AiReloadProfiler.attach(sink)
        try {
            // Unrelated classifier instance must not emit samples to target's sink.
            other.loadWeights()
            assertNull(sink.takeLastReload())
            other.offload()
            assertNull(sink.takeLastOffload())

            target.loadWeights()
            val reload = sink.takeLastReload()
            assertNotNull("Expected reload sample for target classifier", reload)
            reload!!
            assertTrue(reload.benignMarkovNs >= 0L)
            assertTrue(reload.phishMarkovNs >= 0L)
            assertTrue(reload.mainstreamBenignMarkovNs >= 0L)
            assertTrue(reload.mainstreamPhishMarkovNs >= 0L)
            assertTrue(reload.markovTotalNs > 0L)
            assertEquals(
                reload.benignMarkovNs + reload.phishMarkovNs +
                    reload.mainstreamBenignMarkovNs + reload.mainstreamPhishMarkovNs,
                reload.markovTotalNs
            )
            assertTrue(reload.remainingFeatureAssetsNs > 0L)
            assertTrue(reload.modelReadNs > 0L)
            assertTrue(reload.sha256CheckNs > 0L)
            assertTrue(reload.ortSessionCreateNs > 0L)
            assertTrue(reload.warmupNs > 0L)
            assertTrue(reload.totalReloadNs >= reload.markovTotalNs)
            assertTrue(reload.heapBeforeBytes >= 0L && reload.heapAfterBytes >= 0L)

            target.offload()
            val offload = sink.takeLastOffload()
            assertNotNull("Expected offload sample for target classifier", offload)
            assertTrue(offload!!.offloadNs > 0L)
        } finally {
            AiReloadProfiler.detach(sink)
            target.offload()
            other.offload()
        }
        assertFalse(AiReloadProfiler.hasActiveSink())
    }

    @Test
    fun runBenchmarkCompletesCyclesAndFormatsCompleteReport() {
        val assetDir = locateAssetDir()
        val progressCalls = ArrayList<Pair<Int, Int>>()
        val summary = AiReloadProfiler.runBenchmark(
            cycles = 3,
            clockNs = System::nanoTime,
            openAsset = { name -> FileInputStream(File(assetDir, name)) },
            onProgress = { done, total -> progressCalls.add(done to total) }
        )

        assertFalse("Profiler sink must be detached after benchmark", AiReloadProfiler.hasActiveSink())
        assertEquals(3, summary.cycles)
        assertEquals(listOf(1 to 3, 2 to 3, 3 to 3), progressCalls)

        val statsToCheck = summary.reloadPhases + listOf(
            summary.totalReload,
            summary.timeToFirstVerdict,
            summary.warmScore,
            summary.offload
        )
        for (stat in statsToCheck) {
            assertTrue("min <= p50 failed for ${stat.label}", stat.minMs <= stat.p50Ms)
            assertTrue("p50 <= p95 failed for ${stat.label}", stat.p50Ms <= stat.p95Ms)
            assertTrue("p95 <= max failed for ${stat.label}", stat.p95Ms <= stat.maxMs)
        }

        val shareSum = summary.reloadPhases
            .filter {
                !it.label.startsWith("Markov:") && !it.label.startsWith("Feature:")
            }
            .sumOf { it.sharePct ?: 0.0 }
        assertTrue("Expected phase shares to sum near 100%, was $shareSum", shareSum in 95.0..101.0)

        val report = AiReloadProfiler.formatBenchmarkReport(summary)
        assertTrue(report.contains("Markov: benign"))
        assertTrue(report.contains("Markov: phish"))
        assertTrue(report.contains("Markov: mainstream_benign"))
        assertTrue(report.contains("Markov: mainstream_phish"))
        assertTrue(report.contains("Markov 4 tables (total)"))
        assertTrue(report.contains("Remaining feature assets"))
        assertTrue(report.contains("Model read"))
        assertTrue(report.contains("SHA-256 check"))
        assertTrue(report.contains("ORT session create"))
        assertTrue(report.contains("Warmup"))
        assertTrue(report.contains("Total reload"))
        assertTrue(report.contains("Time to first verdict"))
        assertTrue(report.contains("Warm score (uncached)"))
        assertTrue(report.contains("Offload"))
        assertEquals(3, summary.sha256MeasuredCycles)
        assertNotNull(summary.baselineHeapMb)
        assertNotNull(summary.finalHeapMb)
        assertNotNull(summary.netHeapDeltaMb)
        assertTrue(report.contains("SHA-256 measured cycles: 3/3"))
        assertTrue(report.contains("Post-GC Retention (3 cycles, offloaded + cache cleared):"))
    }
}
