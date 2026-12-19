package uz.qalqon.app.core

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Debug
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityManager
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import uz.qalqon.app.BuildConfig
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.AiReloadProfiler
import uz.qalqon.app.ai.RiskVerdict
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.security.InstallGuardService
import uz.qalqon.app.security.ProtectionStatus
import uz.qalqon.app.updates.AllowlistCodec
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.updates.ThreatStore
import uz.qalqon.app.vpn.PacketCodec
import uz.qalqon.app.vpn.PrivateDnsStatus
import uz.qalqon.app.vpn.Quad9VpnService
import uz.qalqon.app.vpn.UnderlyingNetwork
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Debug-only on-device benchmark and non-destructive core smoke test runner.
 * Strictly gated by [BuildConfig.DEBUG] and isolated from live VPN/guard state.
 */
internal object DebugDiagnosticsRunner {
    private const val LOGCAT_TAG = "QALQON-DIAG"
    private const val BENCHMARK_CYCLES = 30
    private const val SMOKE_TEST_COUNT = 3
    private const val TOTAL_STEPS = BENCHMARK_CYCLES + SMOKE_TEST_COUNT

    data class SmokeOutcome(
        val name: String,
        val status: String, // PASS, FAIL, SKIP
        val details: List<String>
    )

    data class DiagnosticResult(
        val report: String,
        val passedSmoke: Int,
        val totalSmoke: Int,
        val error: String? = null
    )

    fun collectPerfAndRamSnapshot(context: Context): String {
        if (!BuildConfig.DEBUG) return ""
        val appCtx = context.applicationContext
        val rt = Runtime.getRuntime()
        val mib = 1024.0 * 1024.0
        val jvmUsed = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L) / mib
        val jvmTotal = rt.totalMemory().coerceAtLeast(0L) / mib
        val jvmMax = rt.maxMemory().coerceAtLeast(0L) / mib
        val nativeAlloc = Debug.getNativeHeapAllocatedSize().coerceAtLeast(0L) / mib
        val nativeSize = Debug.getNativeHeapSize().coerceAtLeast(0L) / mib
        val pssMb = runCatching {
            val info = Debug.MemoryInfo()
            Debug.getMemoryInfo(info)
            info.totalPss / 1024.0
        }.getOrDefault(-1.0)
        val rssKb = AiReloadProfiler.sampleMemory().rssKb
        val rssMb = if (rssKb >= 0L) rssKb / 1024.0 else -1.0
        val am = runCatching { appCtx.getSystemService(ActivityManager::class.java) }.getOrNull()
        val sysMi = ActivityManager.MemoryInfo()
        val hasSys = am != null && runCatching { am.getMemoryInfo(sysMi); true }.getOrDefault(false)
        val cpuMs = runCatching { Process.getElapsedCpuTime() }.getOrDefault(-1L)
        val threads = Thread.activeCount()
        val ai = AiPhishingStore.getIfLoaded()
        val aiStatus = AiPhishingStore.status()
        val aiEnabled = Prefs.aiPhishingProtection(appCtx)
        val vpnMode = when {
            !Quad9VpnService.isRunning -> "off"
            Quad9VpnService.advancedActive -> "Advanced"
            else -> "Regular"
        }
        val sb = StringBuilder(512)
        sb.appendLine(String.format(Locale.US, "JVM heap:     %.2f / %.2f MiB (max %.2f)", jvmUsed, jvmTotal, jvmMax))
        sb.appendLine(String.format(Locale.US, "Native heap:  %.2f / %.2f MiB", nativeAlloc, nativeSize))
        sb.appendLine(
            "Process RAM:  RSS=${if (rssMb >= 0.0) String.format(Locale.US, "%.2f MiB", rssMb) else "n/a"}, " +
                "PSS=${if (pssMb >= 0.0) String.format(Locale.US, "%.2f MiB", pssMb) else "n/a"}"
        )
        if (hasSys) {
            sb.appendLine(
                String.format(
                    Locale.US,
                    "System RAM:   %.0f / %.0f MiB free (low=%s)",
                    sysMi.availMem / mib, sysMi.totalMem / mib, sysMi.lowMemory
                )
            )
        }
        sb.appendLine("CPU / Tasks:  cpu=${cpuMs}ms, threads=$threads, lowRam=${am?.isLowRamDevice == true}")
        sb.appendLine(
            "AI Model:     enabled=$aiEnabled, status=$aiStatus, weights=${ai?.isWeightsLoaded == true}, " +
                "verified=${ai?.isModelVerified == true}, load#${ai?.loadCount ?: 0}, offload#${ai?.offloadCount ?: 0}, cache=${ai?.cacheSize ?: 0}"
        )
        sb.appendLine(
            "Subsystems:   vpn=$vpnMode, guard=${InstallGuardService.connected}, " +
                "threatDb=${ThreatStore.isLoaded()}(${ThreatStore.totalBundledCount(appCtx)})"
        )
        return sb.toString().trimEnd()
    }

    fun runAll(
        context: Context,
        onProgress: (completed: Int, total: Int, statusText: String) -> Unit
    ): DiagnosticResult {
        if (!BuildConfig.DEBUG) {
            return DiagnosticResult(report = "", passedSmoke = 0, totalSmoke = 0, error = "Debug builds only")
        }
        val appCtx = context.applicationContext
        val sb = StringBuilder(4096)
        val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        sb.appendLine("QALQON On-Device Diagnostic Report ($stamp)")
        sb.appendLine("Version: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) | SDK ${Build.VERSION.SDK_INT} | ${Build.MANUFACTURER} ${Build.MODEL}")
        sb.appendLine()

        var benchError: String? = null
        try {
            onProgress(0, TOTAL_STEPS, "Benchmarking AI reload (0/$BENCHMARK_CYCLES)…")
            val summary = AiReloadProfiler.runBenchmark(
                cycles = BENCHMARK_CYCLES,
                clockNs = SystemClock::elapsedRealtimeNanos,
                openAsset = { fileName -> AiPhishingStore.openBundledAsset(appCtx, fileName) },
                openMappedAsset = { fileName -> AiPhishingStore.openMappedBundledAsset(appCtx, fileName) }
            ) { done, total ->
                onProgress(done, TOTAL_STEPS, "Benchmarking AI reload ($done/$total)…")
            }
            sb.appendLine(AiReloadProfiler.formatBenchmarkReport(summary))
        } catch (t: Throwable) {
            benchError = "${t.javaClass.simpleName}: ${t.message.orEmpty()}"
            sb.appendLine("=== AI Reload / Offload Benchmark FAILED ===")
            sb.appendLine("Error: $benchError")
        }

        sb.appendLine()
        sb.appendLine("=== Core Smoke Tests ===")

        val outcomes = ArrayList<SmokeOutcome>(SMOKE_TEST_COUNT)

        onProgress(BENCHMARK_CYCLES, TOTAL_STEPS, "Running AI inference sanity check…")
        outcomes.add(runAiSmokeTest(appCtx))

        onProgress(BENCHMARK_CYCLES + 1, TOTAL_STEPS, "Checking VPN/DNS & Quad9 upstream…")
        outcomes.add(runVpnAndUpstreamSmokeTest(appCtx))

        onProgress(BENCHMARK_CYCLES + 2, TOTAL_STEPS, "Checking allowlist & install guard…")
        outcomes.add(runAllowlistAndGuardSmokeTest(appCtx))

        onProgress(TOTAL_STEPS, TOTAL_STEPS, "Formatting diagnostic report…")

        for (outcome in outcomes) {
            sb.appendLine("[${outcome.status}] ${outcome.name}")
            for (line in outcome.details) {
                sb.appendLine("  - $line")
            }
        }

        sb.appendLine()
        sb.appendLine("=== Performance & RAM Snapshot ===")
        sb.appendLine(collectPerfAndRamSnapshot(appCtx))

        val passed = outcomes.count { it.status == "PASS" }
        val report = sb.toString().trimEnd()
        printReportToLogcat(report)
        DebugLog.info(
            appCtx,
            "DebugTests",
            "On-device diagnostics finished: smoke=$passed/$SMOKE_TEST_COUNT, benchOk=${benchError == null}"
        )
        return DiagnosticResult(
            report = report,
            passedSmoke = passed,
            totalSmoke = SMOKE_TEST_COUNT,
            error = benchError
        )
    }

    private fun runAiSmokeTest(appCtx: Context): SmokeOutcome {
        val details = ArrayList<String>()
        val wasLoaded = AiPhishingStore.isWeightsLoaded()
        return try {
            val classifier = AiPhishingStore.ensureLoaded(appCtx)
                ?: return SmokeOutcome(
                    "AI Inference Sanity",
                    "FAIL",
                    listOf("AiPhishingStore.ensureLoaded returned null (status=${AiPhishingStore.status()}, reason=${AiPhishingStore.failureReason()})")
                )
            details.add("bundle=${classifier.bundleVersion}, ort=${classifier.ortVersion}, features=${classifier.featureCount}, verified=${classifier.isModelVerified}")
            check(classifier.isModelVerified && classifier.featureCount == 141) {
                "Unexpected model state: verified=${classifier.isModelVerified}, features=${classifier.featureCount}"
            }

            val safeDomains = listOf("wikipedia.org", "my.gov.uz")
            for (domain in safeDomains) {
                val res = AiPhishingStore.assess(appCtx, domain, SensitivityProfile.BALANCED)
                    ?: error("Null assessment for $domain")
                val dnsBlocked = classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED)
                details.add("$domain -> ${res.verdict} (p=${String.format(Locale.US, "%.4f", res.probability)}, dnsBlock=$dnsBlocked)")
                check(res.verdict == RiskVerdict.SAFE && !dnsBlocked) {
                    "Expected SAFE/unblocked for $domain, got ${res.verdict}/$dnsBlocked"
                }
            }

            val phishDomains = listOf("payme-uz-verify.top", "click-uz-login-secure.com")
            for (domain in phishDomains) {
                val res = AiPhishingStore.assess(appCtx, domain, SensitivityProfile.BALANCED)
                    ?: error("Null assessment for $domain")
                val dnsBlocked = classifier.shouldBlockDns(domain, SensitivityProfile.BALANCED)
                details.add("$domain -> ${res.verdict} (p=${String.format(Locale.US, "%.4f", res.probability)}, dnsBlock=$dnsBlocked)")
                check(res.verdict == RiskVerdict.PHISHING && dnsBlocked) {
                    "Expected PHISHING/blocked for $domain, got ${res.verdict}/$dnsBlocked"
                }
            }

            SmokeOutcome("AI Inference Sanity", "PASS", details)
        } catch (t: Throwable) {
            details.add("Error: ${t.javaClass.simpleName}: ${t.message.orEmpty()}")
            SmokeOutcome("AI Inference Sanity", "FAIL", details)
        } finally {
            // Restore RAM state if weights were offloaded before the smoke test ran.
            if (!wasLoaded && AiPhishingStore.isWeightsLoaded()) {
                AiPhishingStore.offload(appCtx, reason = "diag_restore")
            }
        }
    }

    private fun runVpnAndUpstreamSmokeTest(appCtx: Context): SmokeOutcome {
        val details = ArrayList<String>()
        return try {
            val vpnRunning = Quad9VpnService.isRunning
            val vpnStarting = Quad9VpnService.isStarting
            val vpnAllowed = Prefs.vpnAllowed(appCtx)
            val paused = Prefs.isPaused(appCtx)
            val vpnPermitted = runCatching { VpnService.prepare(appCtx) == null }.getOrDefault(false)
            val privateDns = PrivateDnsStatus.strictHostname(appCtx)
            val cm = appCtx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val physical = cm?.let { UnderlyingNetwork.selectedNetwork(it) }
            val hasIpv6 = UnderlyingNetwork.hasRoutableIpv6(appCtx)

            details.add("VPN service: running=$vpnRunning, starting=$vpnStarting, allowed=$vpnAllowed, paused=$paused, consent=$vpnPermitted")
            details.add("Network: physical=${physical != null}, ipv6Routable=$hasIpv6, strictPrivateDns=${privateDns ?: "none"}")

            // In-memory PacketCodec roundtrip check (never touches live TUN).
            val dnsQuery = buildExampleComQuery()
            val ipv4Packet = buildIpv4UdpDnsPacket(dnsQuery)
            check(PacketCodec.isVirtualDnsDestination(ipv4Packet, ipv4Packet.size)) {
                "PacketCodec.isVirtualDnsDestination returned false"
            }
            val parsed = PacketCodec.parse(ipv4Packet, ipv4Packet.size)
                ?: error("PacketCodec.parse returned null")
            val parsedDomain = PacketCodec.domain(parsed.request)
            check(parsedDomain == "example.com") { "Expected example.com, got $parsedDomain" }
            val servfail = PacketCodec.servfail(parsed.request)
            check(PacketCodec.rcode(servfail) == 2 && PacketCodec.idMatch(parsed.request, servfail)) {
                "PacketCodec.servfail validation failed"
            }
            val replyPacket = PacketCodec.reply(parsed, servfail)
            check(replyPacket.size == 28 + servfail.size) { "Unexpected PacketCodec.reply size" }
            details.add("PacketCodec roundtrip: OK (domain=$parsedDomain, replyBytes=${replyPacket.size})")

            if (physical == null) {
                details.add("Upstream Quad9 probe: SKIP (no active non-VPN physical network)")
                return SmokeOutcome("VPN/DNS Tunnel & Upstream", "PASS", details)
            }

            val dotResult = runCatching { probeQuad9Dot(physical, dnsQuery) }
            if (dotResult.isSuccess) {
                val (ip, rttMs, answerLen) = dotResult.getOrThrow()
                details.add(
                    String.format(
                        Locale.US,
                        "Upstream Quad9 DoT (%s:853): OK in %.1f ms (%d bytes)",
                        ip, rttMs, answerLen
                    )
                )
                return SmokeOutcome("VPN/DNS Tunnel & Upstream", "PASS", details)
            }

            val dotErr = dotResult.exceptionOrNull()?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty()}" }
            details.add("Upstream Quad9 DoT failed ($dotErr); probing DoH fallback…")

            val (dohRttMs, dohAnswerLen) = probeQuad9Doh(physical, dnsQuery)
            details.add(
                String.format(
                    Locale.US,
                    "Upstream Quad9 DoH (dns.quad9.net): OK in %.1f ms (%d bytes)",
                    dohRttMs, dohAnswerLen
                )
            )
            SmokeOutcome("VPN/DNS Tunnel & Upstream", "PASS", details)
        } catch (t: Throwable) {
            details.add("Error: ${t.javaClass.simpleName}: ${t.message.orEmpty()}")
            SmokeOutcome("VPN/DNS Tunnel & Upstream", "FAIL", details)
        }
    }

    private fun runAllowlistAndGuardSmokeTest(appCtx: Context): SmokeOutcome {
        val details = ArrayList<String>()
        return try {
            val browserAllowlistEnabled = Prefs.browserAllowlist(appCtx)
            val dnsAllowlistValid = AllowlistUpdater.hasValidSnapshot(appCtx)
            val dnsAllowlistCount = AllowlistUpdater.count(appCtx)
            val appAllowlistValid = AppAllowlistUpdater.hasValidSnapshot(appCtx)
            val appAllowlistCount = AppAllowlistUpdater.count(appCtx)
            details.add("Allowlists: browserEnabled=$browserAllowlistEnabled, dnsSnapshot=$dnsAllowlistValid ($dnsAllowlistCount domains), appSnapshot=$appAllowlistValid ($appAllowlistCount pkgs)")

            // In-memory AllowlistCodec check using 20 valid synthetic entries (MIN_ENTRIES = 20).
            val syntheticRaw = (1..20).joinToString("\n") { i -> "safe-domain-$i.uz" }
            val parsedSet = AllowlistCodec.parse(syntheticRaw)
            check(
                AllowlistCodec.matches(parsedSet, "safe-domain-1.uz") &&
                    AllowlistCodec.matches(parsedSet, "sub.safe-domain-1.uz") &&
                    !AllowlistCodec.matches(parsedSet, "evil-safe-domain-1.uz")
            ) {
                "AllowlistCodec matching sanity check failed"
            }
            details.add("AllowlistCodec in-memory check: OK (${parsedSet.size} entries)")

            val accepted = Prefs.accepted(appCtx)
            val enabled = Prefs.enabled(appCtx)
            val paused = Prefs.isPaused(appCtx)
            val accessibilityGranted = isAccessibilityGranted(appCtx)
            val guardConnected = InstallGuardService.connected
            val guardActive = Prefs.effective(appCtx) && accessibilityGranted && guardConnected
            val status = ProtectionStatus.inspect(appCtx, guardActive, accessibilityGranted)
            val threatLoaded = ThreatStore.isLoaded()
            val threatCount = ThreatStore.totalBundledCount(appCtx)
            details.add("InstallGuard: accepted=$accepted, enabled=$enabled, paused=$paused, accessGranted=$accessibilityGranted, connected=$guardConnected")
            details.add("Shield: level=${status.level}, reason=${status.reason}, severity=${status.severity}, threatDbLoaded=$threatLoaded ($threatCount hashes)")

            SmokeOutcome("Allowlist & Guard Status", "PASS", details)
        } catch (t: Throwable) {
            details.add("Error: ${t.javaClass.simpleName}: ${t.message.orEmpty()}")
            SmokeOutcome("Allowlist & Guard Status", "FAIL", details)
        }
    }

    private fun isAccessibilityGranted(appCtx: Context): Boolean {
        val managerEnabled = runCatching {
            val manager = appCtx.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
            manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .any {
                    it.resolveInfo.serviceInfo.packageName == appCtx.packageName &&
                        it.resolveInfo.serviceInfo.name == InstallGuardService::class.java.name
                }
        }.getOrDefault(false)
        val settingsEnabled = runCatching {
            Settings.Secure.getString(appCtx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
                .orEmpty().split(':').mapNotNull { ComponentName.unflattenFromString(it) }
                .any {
                    it.packageName == appCtx.packageName &&
                        it.className == InstallGuardService::class.java.name
                }
        }.getOrDefault(false)
        return managerEnabled || settingsEnabled
    }

    private fun buildExampleComQuery(): ByteArray = byteArrayOf(
        0x41, 0x27, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01
    )

    private fun buildIpv4UdpDnsPacket(dnsPayload: ByteArray): ByteArray {
        val udpLen = 8 + dnsPayload.size
        val ipLen = 20 + udpLen
        val pkt = ByteArray(ipLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = (ipLen ushr 8).toByte(); pkt[3] = ipLen.toByte()
        pkt[6] = 0x40.toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        // src: 10.88.0.2 -> dst: 10.88.0.1
        pkt[12] = 10; pkt[13] = 88; pkt[14] = 0; pkt[15] = 2
        pkt[16] = 10; pkt[17] = 88; pkt[18] = 0; pkt[19] = 1
        // srcPort: 54321, dstPort: 53
        pkt[20] = (54321 ushr 8).toByte(); pkt[21] = (54321 and 0xff).toByte()
        pkt[22] = 0; pkt[23] = 53
        pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = udpLen.toByte()
        dnsPayload.copyInto(pkt, 28)
        return pkt
    }

    private fun validateDnsResponse(query: ByteArray, response: ByteArray) {
        check(response.size >= 12) { "DNS response too short (${response.size} bytes)" }
        check(PacketCodec.idMatch(query, response)) { "DNS TXID mismatch" }
        check((response[2].toInt() and 0x80) != 0) { "DNS QR bit not set" }
        val rcode = PacketCodec.rcode(response)
        check(rcode == 0) { "Unexpected DNS RCODE=$rcode" }
        val anCount = ((response[6].toInt() and 0xff) shl 8) or (response[7].toInt() and 0xff)
        check(anCount >= 1) { "Expected >= 1 answer record, got $anCount" }
    }

    private fun probeQuad9Dot(physical: Network, query: ByteArray): Triple<String, Double, Int> {
        val ips = listOf("9.9.9.9", "149.112.112.112")
        var lastError: Throwable? = null
        for (ip in ips) {
            val startNs = SystemClock.elapsedRealtimeNanos()
            val raw = Socket()
            var tls: SSLSocket? = null
            try {
                raw.bind(InetSocketAddress(0))
                physical.bindSocket(raw)
                raw.connect(InetSocketAddress(ip, 853), 2500)
                tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, "dns.quad9.net", 853, true) as SSLSocket
                tls.enabledProtocols = tls.supportedProtocols.filter {
                    it == "TLSv1.3" || it == "TLSv1.2"
                }.toTypedArray()
                val params = tls.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.serverNames = listOf(SNIHostName("dns.quad9.net"))
                tls.sslParameters = params
                tls.soTimeout = 3500
                tls.startHandshake()

                val out = DataOutputStream(tls.outputStream)
                out.writeShort(query.size)
                out.write(query)
                out.flush()

                val input = DataInputStream(tls.inputStream)
                val len = input.readUnsignedShort()
                check(len in 12..8192) { "Invalid DoT response length: $len" }
                val resp = ByteArray(len)
                input.readFully(resp)
                validateDnsResponse(query, resp)
                val elapsedMs = (SystemClock.elapsedRealtimeNanos() - startNs).coerceAtLeast(0L) / 1_000_000.0
                return Triple(ip, elapsedMs, resp.size)
            } catch (t: Throwable) {
                lastError = t
            } finally {
                runCatching { tls?.close() }
                runCatching { raw.close() }
            }
        }
        throw lastError ?: IllegalStateException("Quad9 DoT probe failed")
    }

    private fun probeQuad9Doh(physical: Network, query: ByteArray): Pair<Double, Int> {
        val socketFactory = object : SocketFactory() {
            override fun createSocket(): Socket = Socket().apply {
                bind(InetSocketAddress(0))
                physical.bindSocket(this)
                tcpNoDelay = true
            }
            override fun createSocket(host: String, port: Int): Socket = createSocket().apply {
                try {
                    connect(InetSocketAddress(host, port), 2500)
                } catch (e: Throwable) {
                    runCatching { close() }
                    throw e
                }
            }
            override fun createSocket(host: InetAddress, port: Int): Socket = createSocket().apply {
                try {
                    connect(InetSocketAddress(host, port), 2500)
                } catch (e: Throwable) {
                    runCatching { close() }
                    throw e
                }
            }
            override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
                createSocket(host, port)
            override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket =
                createSocket(host, port)
        }
        val client = OkHttpClient.Builder()
            .socketFactory(socketFactory)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    require(hostname == "dns.quad9.net") { "Unapproved upstream host" }
                    return listOf(
                        InetAddress.getByName("9.9.9.9"),
                        InetAddress.getByName("149.112.112.112")
                    )
                }
            })
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false)
            .followSslRedirects(false)
            .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
            .connectTimeout(2500, TimeUnit.MILLISECONDS)
            .readTimeout(4000, TimeUnit.MILLISECONDS)
            .writeTimeout(4000, TimeUnit.MILLISECONDS)
            .callTimeout(7000, TimeUnit.MILLISECONDS)
            .build()
        try {
            val startNs = SystemClock.elapsedRealtimeNanos()
            val req = Request.Builder()
                .url("https://dns.quad9.net/dns-query")
                .header("Accept", "application/dns-message")
                .post(query.toRequestBody("application/dns-message".toMediaType()))
                .build()
            client.newCall(req).execute().use { resp ->
                check(resp.isSuccessful) { "Quad9 DoH HTTP ${resp.code}" }
                val body = resp.body?.bytes() ?: error("Empty Quad9 DoH response")
                validateDnsResponse(query, body)
                val elapsedMs = (SystemClock.elapsedRealtimeNanos() - startNs).coerceAtLeast(0L) / 1_000_000.0
                return elapsedMs to body.size
            }
        } finally {
            runCatching { client.connectionPool.evictAll() }
            runCatching { client.dispatcher.executorService.shutdown() }
        }
    }

    private fun printReportToLogcat(report: String) {
        val maxChunk = 3500
        val current = StringBuilder(maxChunk)
        for (line in report.lineSequence()) {
            if (current.isNotEmpty() && current.length + line.length + 1 > maxChunk) {
                Log.i(LOGCAT_TAG, current.toString())
                current.setLength(0)
            }
            if (line.length > maxChunk) {
                if (current.isNotEmpty()) {
                    Log.i(LOGCAT_TAG, current.toString())
                    current.setLength(0)
                }
                var idx = 0
                while (idx < line.length) {
                    val end = minOf(idx + maxChunk, line.length)
                    Log.i(LOGCAT_TAG, line.substring(idx, end))
                    idx = end
                }
            } else {
                if (current.isNotEmpty()) current.append('\n')
                current.append(line)
            }
        }
        if (current.isNotEmpty()) {
            Log.i(LOGCAT_TAG, current.toString())
        }
    }
}
