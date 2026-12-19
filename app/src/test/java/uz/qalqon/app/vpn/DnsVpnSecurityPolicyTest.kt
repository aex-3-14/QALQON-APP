package uz.qalqon.app.vpn

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException

class DnsVpnSecurityPolicyTest {

    @Before
    fun setUp() {
        Quad9Endpoints.resetForTest()
    }

    @After
    fun tearDown() {
        Quad9Endpoints.resetForTest()
    }

    private fun encodeName(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun buildResponseHeader(txHi: Int, txLo: Int, anCount: Int): ByteArray = byteArrayOf(
        txHi.toByte(), txLo.toByte(),
        0x81.toByte(), 0x80.toByte(),
        0x00, 0x01,
        ((anCount ushr 8) and 0xff).toByte(), (anCount and 0xff).toByte(),
        0x00, 0x00,
        0x00, 0x00
    )

    private fun buildRr(
        ownerPtrOffset: Int,
        type: Int,
        ttl: Int,
        rdata: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0xc0 or ((ownerPtrOffset ushr 8) and 0x3f))
        out.write(ownerPtrOffset and 0xff)
        out.write((type ushr 8) and 0xff)
        out.write(type and 0xff)
        out.write(0x00)
        out.write(0x01) // IN
        out.write((ttl ushr 24) and 0xff)
        out.write((ttl ushr 16) and 0xff)
        out.write((ttl ushr 8) and 0xff)
        out.write(ttl and 0xff)
        out.write((rdata.size ushr 8) and 0xff)
        out.write(rdata.size and 0xff)
        out.write(rdata)
        return out.toByteArray()
    }

    private fun buildQuestion(domain: String): ByteArray =
        encodeName(domain) + byteArrayOf(0x00, 0x01, 0x00, 0x01)

    @Test
    fun unknownAndUnattributedCallersFailClosedForMessengerExceptions() {
        val uidMap = TrustedMessengerDns.buildVerifiedUidMap(
            installedUidToPackages = mapOf(
                1001 to setOf("org.telegram.messenger"),
                1002 to setOf("com.whatsapp"),
                1003 to setOf("com.android.chrome"),
                1004 to setOf("org.telegram.messenger", "com.example.untrusted"),
                1005 to setOf("com.viber.voip"),
                -1 to setOf("org.telegram.messenger"),
                0 to setOf("org.telegram.messenger")
            ),
            excludedPackages = setOf("com.viber.voip")
        )

        assertTrue(1001 in uidMap)
        assertTrue(1002 in uidMap)
        assertFalse(1003 in uidMap)
        assertFalse(1004 in uidMap)
        assertFalse(1005 in uidMap)
        assertFalse(-1 in uidMap)
        assertFalse(0 in uidMap)

        assertTrue(TrustedMessengerDns.verifiedPackagesForUid(null, uidMap).isEmpty())
        assertTrue(TrustedMessengerDns.verifiedPackagesForUid(-1, uidMap).isEmpty())
        assertTrue(TrustedMessengerDns.verifiedPackagesForUid(0, uidMap).isEmpty())
        assertTrue(TrustedMessengerDns.verifiedPackagesForUid(99999, uidMap).isEmpty())
        assertEquals(setOf("org.telegram.messenger"), TrustedMessengerDns.verifiedPackagesForUid(1001, uidMap))

        assertFalse(TrustedMessengerDns.allowedForPackage(null, "api.telegram.org"))
        assertFalse(TrustedMessengerDns.allowedForPackage("", "api.telegram.org"))
        assertFalse(TrustedMessengerDns.allowedForPackages(emptySet(), "api.telegram.org"))
        assertFalse(TrustedMessengerDns.allowedForPackages(emptySet(), "g.whatsapp.net"))
        assertFalse(TrustedMessengerDns.allowedForPackages(emptySet(), "mtalk.google.com"))

        // Unknown caller fails closed even for messenger service hosts under allowlist mode.
        val unknownDecision = BrowserDnsPolicy.decideDomain(
            domain = "api.telegram.org",
            callingMessengerPackages = emptySet(),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED, unknownDecision)

        // Verified Telegram caller gets Telegram + push hosts, NOT WhatsApp or arbitrary sites.
        val tgAllowed = BrowserDnsPolicy.decideDomain(
            domain = "api.telegram.org",
            callingMessengerPackages = setOf("org.telegram.messenger"),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.ALLOWED, tgAllowed)

        val tgCrossFamilyBlocked = BrowserDnsPolicy.decideDomain(
            domain = "g.whatsapp.net",
            callingMessengerPackages = setOf("org.telegram.messenger"),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED, tgCrossFamilyBlocked)

        val tgPhishBlocked = BrowserDnsPolicy.decideDomain(
            domain = "login-verify-prize.example",
            callingMessengerPackages = setOf("org.telegram.messenger"),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED, tgPhishBlocked)

        // Verified WhatsApp caller gets WhatsApp hosts, NOT Telegram hosts.
        assertTrue(TrustedMessengerDns.allowedForPackage("com.whatsapp", "g.whatsapp.net"))
        assertFalse(TrustedMessengerDns.allowedForPackage("com.whatsapp", "api.telegram.org"))
    }

    @Test
    fun cnameTargetsParsesUncompressedCompressedAndChainedRecordsSafely() {
        val header = buildResponseHeader(0x12, 0x34, anCount = 3)
        val question = buildQuestion("alias.example.org")
        val firstCnameOffset = header.size + question.size + 12 // 12 = ptr(2)+type(2)+class(2)+ttl(4)+rdlen(2)
        val rr1 = buildRr(12, type = 5, ttl = 60, rdata = encodeName("Hop1.Evil-Cdn.NET"))
        // Second CNAME uses compression pointer back to "evil-cdn.net" inside rr1 (firstCnameOffset + 5).
        val compressedTarget = byteArrayOf(3, 'w'.code.toByte(), 'w'.code.toByte(), 'w'.code.toByte(),
            0xc0.toByte(), (firstCnameOffset + 5).toByte())
        val rr2 = buildRr(firstCnameOffset, type = 5, ttl = 60, rdata = compressedTarget)
        val rr3 = buildRr(12, type = 1, ttl = 60, rdata = byteArrayOf(93, 184.toByte(), 216.toByte(), 34))
        val response = header + question + rr1 + rr2 + rr3

        val cnames = PacketCodec.cnameTargets(response)
        assertEquals(listOf("hop1.evil-cdn.net", "www.evil-cdn.net"), cnames)
    }

    @Test
    fun cnameTargetsRejectsCompressionPointerLoopsWithoutHanging() {
        val header = buildResponseHeader(0x22, 0x33, anCount = 1)
        val question = buildQuestion("loop.example.org")
        val rdataStart = header.size + question.size + 12
        val selfLoopRdata = byteArrayOf(
            0xc0.toByte(),
            rdataStart.toByte()
        )
        val rr = buildRr(12, type = 5, ttl = 60, rdata = selfLoopRdata)
        val response = header + question + rr

        val cnames = PacketCodec.cnameTargets(response)
        assertTrue("Pointer loop must safely yield empty list", cnames.isEmpty())
    }

    @Test
    fun cnamePolicyBlocksBlocklistedTargetsWhileRespectingAllowlistAndLegitCdns() {
        val allowlist = setOf("bank.uz", "trusted-cdn.net")
        val blocklist = setOf("cloak-phish.bad")

        // Blocklisted CNAME target must be blocked even when queried domain was initially permitted.
        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_AI,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("cdn.cloak-phish.bad"),
                queryAllowlisted = false,
                isAllowlisted = { d -> d in allowlist },
                isBlocklisted = { d -> d in blocklist || d.endsWith(".cloak-phish.bad") },
                isAiBlocked = { false }
            )
        )

        // Allowlisted CNAME target must not be blocked even if blocklist/AI heuristic would match.
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("trusted-cdn.net"),
                queryAllowlisted = false,
                isAllowlisted = { d -> d in allowlist },
                isBlocklisted = { d -> d in allowlist },
                isAiBlocked = { true }
            )
        )

        // Legitimate bank/allowlisted site using a non-allowlisted CDN CNAME must NOT be broken by AI.
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("edge123.fast-delivery-network.net"),
                queryAllowlisted = true,
                isAllowlisted = { d -> d in allowlist },
                isBlocklisted = { d -> d in blocklist },
                isAiBlocked = { true }
            )
        )

        // Unallowlisted query cloaking into an AI-flagged CNAME is blocked.
        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_AI,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("secure-login-update-account.xyz"),
                queryAllowlisted = false,
                isAllowlisted = { d -> d in allowlist },
                isBlocklisted = { false },
                isAiBlocked = { d -> d == "secure-login-update-account.xyz" }
            )
        )
    }

    @Test
    fun cachedAliasWithUnloadedScoreIsDeferredForWorkerEvaluation() {
        val alias = listOf("edge.example.org")
        assertEquals(
            BrowserDnsPolicy.Decision.NEEDS_AI_LOAD,
            BrowserDnsPolicy.decideCnames(alias, false, { false }, { false }, { null })
        )
        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_AI,
            BrowserDnsPolicy.decideCnames(alias, false, { false }, { false }, { true })
        )
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideCnames(alias, true, { false }, { false }, { error("Allowlisted query") })
        )
    }

    @Test
    fun ipv4OnlyAndIpv6TimeoutFallbackUsesIpv4Safely() {
        assertEquals(
            listOf("2620:fe::fe", "2620:fe::9", "9.9.9.9", "149.112.112.112"),
            Quad9Endpoints.candidates()
        )

        Quad9Endpoints.setNetworkIpv6Available(false)
        assertTrue(Quad9Endpoints.ipv6TemporarilyUnavailable())
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), Quad9Endpoints.candidates())

        Quad9Endpoints.onNetworkChanged(hasIpv6 = true)
        assertFalse(Quad9Endpoints.ipv6TemporarilyUnavailable())
        assertTrue("2620:fe::fe" in Quad9Endpoints.candidates())

        Quad9Endpoints.noteFailure("2620:fe::fe", SocketTimeoutException("connect timed out"))
        assertTrue(Quad9Endpoints.ipv6TemporarilyUnavailable())
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), Quad9Endpoints.candidates())

        Quad9Endpoints.resetForTest()
        Quad9Endpoints.noteFailure("2620:fe::9", NoRouteToHostException("No route to host"))
        assertTrue(Quad9Endpoints.ipv6TemporarilyUnavailable())
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), Quad9Endpoints.candidates())

        // Verify IPv6 DNS TUN request/reply roundtrip.
        val dnsQuery = byteArrayOf(0x31, 0x41, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + buildQuestion("example.org")
        val ipv6Client = byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)
        val ipv6Dns = byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
        val udpLen = 8 + dnsQuery.size
        val pkt = ByteArray(40 + udpLen)
        pkt[0] = 0x60.toByte()
        pkt[4] = (udpLen ushr 8).toByte(); pkt[5] = udpLen.toByte()
        pkt[6] = 17; pkt[7] = 64
        ipv6Client.copyInto(pkt, 8)
        ipv6Dns.copyInto(pkt, 24)
        pkt[40] = 0x13; pkt[41] = 0x88.toByte()
        pkt[42] = 0; pkt[43] = 53
        pkt[44] = (udpLen ushr 8).toByte(); pkt[45] = udpLen.toByte()
        dnsQuery.copyInto(pkt, 48)

        val parsed = PacketCodec.parse(pkt, pkt.size)
        assertNotNull(parsed)
        assertTrue(parsed!!.ipv6)
        val reply = PacketCodec.reply(parsed, PacketCodec.nxdomain(parsed.request))
        assertEquals(0x60.toByte(), reply[0])
        assertEquals(3, PacketCodec.rcode(reply.copyOfRange(48, reply.size)))
    }

    @Test
    fun protectedPackagesEffectiveExcludesMessengersByDefaultAndSupportsOptIn() {
        val installed = listOf(
            "com.android.chrome",
            "org.telegram.messenger",
            "com.whatsapp",
            "uz.qalqon.security",
            "com.example.bank"
        )
        // API 29+ default: messengers enter TUN for Offline AI, with Quad9 disabled by default.
        val catalog = ProtectedPackages(onlineMessengers = setOf("org.telegram.messenger", "com.whatsapp"))
        val api29Default = catalog.effective(
            installed = installed,
            excluded = emptySet(),
            selfPackage = "uz.qalqon.security",
            canAttributePerUid = true
        )
        assertEquals(
            setOf("com.android.chrome", "org.telegram.messenger", "com.whatsapp"),
            api29Default
        )
        assertFalse(
            AppCategory.MESSENGER.isQuad9EnabledForMessenger(
                "org.telegram.messenger",
                quad9ForAllMessengers = false,
                includedMessengers = emptySet()
            )
        )
        assertTrue(
            AppCategory.MESSENGER.isQuad9EnabledForMessenger(
                "org.telegram.messenger",
                quad9ForAllMessengers = false,
                includedMessengers = setOf("org.telegram.messenger")
            )
        )
        assertTrue(
            AppCategory.MESSENGER.isQuad9EnabledForMessenger(
                "com.whatsapp",
                quad9ForAllMessengers = true,
                includedMessengers = emptySet()
            )
        )

        // Pre-API 29 default: messengers are excluded from VPN routing unless Quad9 is enabled.
        val legacyDefault = catalog.effective(
            installed = installed,
            excluded = emptySet(),
            selfPackage = "uz.qalqon.security",
            canAttributePerUid = false
        )
        assertEquals(setOf("com.android.chrome"), legacyDefault)

        // Pre-API 29 opt-in: only explicitly opted-in messengers join browsers.
        val legacyWithTelegramOptIn = catalog.effective(
            installed = installed,
            excluded = emptySet(),
            selfPackage = "uz.qalqon.security",
            includedMessengers = setOf("org.telegram.messenger"),
            canAttributePerUid = false
        )
        assertEquals(setOf("com.android.chrome", "org.telegram.messenger"), legacyWithTelegramOptIn)

        // Pre-API 29 global messenger Quad9 opt-in includes all installed messengers.
        val legacyWithGlobalOptIn = catalog.effective(
            installed = installed,
            excluded = emptySet(),
            selfPackage = "uz.qalqon.security",
            quad9ForAllMessengers = true,
            canAttributePerUid = false
        )
        assertEquals(
            setOf("com.android.chrome", "org.telegram.messenger", "com.whatsapp"),
            legacyWithGlobalOptIn
        )

        // Browser exclusion + messenger opt-in.
        val withBrowserExcluded = catalog.effective(
            installed = installed,
            excluded = setOf("com.android.chrome"),
            selfPackage = "uz.qalqon.security",
            includedMessengers = setOf("org.telegram.messenger")
        )
        assertEquals(setOf("org.telegram.messenger", "com.whatsapp"), withBrowserExcluded)

        // Explicit exclusion overrides opt-in on both API 29+ and pre-API 29.
        val exclusionWins = catalog.effective(
            installed = installed,
            excluded = setOf("org.telegram.messenger"),
            selfPackage = "uz.qalqon.security",
            includedMessengers = setOf("org.telegram.messenger"),
            quad9ForAllMessengers = true,
            canAttributePerUid = false
        )
        assertEquals(setOf("com.android.chrome", "com.whatsapp"), exclusionWins)

        // Settings UI catalog still discovers installed browsers and messengers for opt-in.
        assertEquals(
            setOf("com.android.chrome", "org.telegram.messenger", "com.whatsapp"),
            catalog.installed(installed).keys
        )

        // Verified UID map excludes non-opted-in messengers when excluded, and includes active ones.
        val uidToPackages = mapOf(
            1001 to setOf("org.telegram.messenger"),
            1002 to setOf("com.whatsapp")
        )
        assertTrue(
            TrustedMessengerDns.buildVerifiedUidMap(
                uidToPackages,
                MessengerPackages.supported - emptySet()
            ).isEmpty()
        )
        assertEquals(
            mapOf(1001 to setOf("org.telegram.messenger")),
            TrustedMessengerDns.buildVerifiedUidMap(
                uidToPackages,
                MessengerPackages.supported - setOf("org.telegram.messenger")
            )
        )
    }

    @Test
    fun unlistedBenignDomainAllowedWhenRestrictionOffAndBlockedWhenOn() {
        val allowlist = setOf("gov.uz", "bank.uz")
        val unlistedBenign = "example.org"

        val unrestrictedDecision = BrowserDnsPolicy.decideDomain(
            domain = unlistedBenign,
            callingMessengerPackages = emptySet(),
            allowlistEnabled = false,
            aiEnabled = true,
            isAllowlisted = { it in allowlist },
            quickAiCheck = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.ALLOWED, unrestrictedDecision)

        val restrictedDecision = BrowserDnsPolicy.decideDomain(
            domain = unlistedBenign,
            callingMessengerPackages = emptySet(),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { it in allowlist },
            quickAiCheck = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED, restrictedDecision)

        val allowlistedDecision = BrowserDnsPolicy.decideDomain(
            domain = "gov.uz",
            callingMessengerPackages = emptySet(),
            allowlistEnabled = true,
            aiEnabled = true,
            isAllowlisted = { it in allowlist },
            quickAiCheck = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.ALLOWED, allowlistedDecision)
    }

    @Test
    fun cnamePolicySkipsSameBaseDomainAndKnownCdnsWhileBlockingBlocklistedAndCrossDomainPhishing() {
        val allowlist = setOf("bank.uz")
        val blocklist = setOf("bad-cdn.cloudfront.net")

        // Same-base-domain CNAME skips AI scoring.
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("cdn.adfinity.pro"),
                queryAllowlisted = false,
                isAllowlisted = { it in allowlist },
                isBlocklisted = { false },
                isAiBlocked = { error("Same-base-domain CNAME should skip AI") },
                queryDomain = "www.adfinity.pro"
            )
        )

        // Known CDN CNAME suffix skips AI scoring.
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("d123abc456def.cloudfront.net"),
                queryAllowlisted = false,
                isAllowlisted = { it in allowlist },
                isBlocklisted = { false },
                isAiBlocked = { error("Known CDN CNAME should skip AI") },
                queryDomain = "example.org"
            )
        )

        // Blocklisted target wins even if it is a known CDN or same base domain.
        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_AI,
            BrowserDnsPolicy.decideCnames(
                cnames = listOf("bad-cdn.cloudfront.net"),
                queryAllowlisted = false,
                isAllowlisted = { it in allowlist },
                isBlocklisted = { it in blocklist },
                isAiBlocked = { false },
                queryDomain = "example.org"
            )
        )

        // Cross-domain non-CDN phishing CNAME is blocked and reports matchedCname.
        val detailed = BrowserDnsPolicy.decideCnamesDetailed(
            cnames = listOf("d123.fastly.net", "secure-login-verify.xyz"),
            queryAllowlisted = false,
            isAllowlisted = { it in allowlist },
            isBlocklisted = { false },
            isAiBlocked = { it == "secure-login-verify.xyz" },
            queryDomain = "example.org"
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED_AI, detailed.decision)
        assertEquals("secure-login-verify.xyz", detailed.matchedCname)
    }

    @Test
    fun resolverBypassCanaryDomainsAreDetectedAndNormalDomainsAreNot() {
        assertTrue(ResolverBypassRoutes.isBypassCanaryDomain("use-application-dns.net"))
        assertTrue(ResolverBypassRoutes.isBypassCanaryDomain(" _DNS.RESOLVER.ARPA. "))
        assertTrue(ResolverBypassRoutes.isBypassCanaryDomain("mask.icloud.com"))
        assertTrue(ResolverBypassRoutes.isBypassCanaryDomain("mask-h2.icloud.com"))
        assertFalse(ResolverBypassRoutes.isBypassCanaryDomain("example.org"))
        assertFalse(ResolverBypassRoutes.isBypassCanaryDomain(null))
    }

    private fun ipv4TcpPacket(dst: ByteArray, dstPort: Int = 443): ByteArray = ByteArray(40).apply {
        this[0] = 0x45
        this[2] = 0; this[3] = 40
        this[9] = 6
        byteArrayOf(10, 88, 0, 2).copyInto(this, 12)
        dst.copyInto(this, 16)
        this[20] = 0x30; this[21] = 0x39
        this[22] = (dstPort ushr 8).toByte(); this[23] = dstPort.toByte()
        this[32] = 0x50; this[33] = 2
    }

    private fun ipv6TcpPacket(dstIp: String, dstPort: Int = 443): ByteArray = ByteArray(60).apply {
        this[0] = 0x60
        this[4] = 0; this[5] = 20
        this[6] = 6; this[7] = 64
        byteArrayOf(0xfd.toByte(), 0x88.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2).copyInto(this, 8)
        java.net.InetAddress.getByName(dstIp).address.copyInto(this, 24)
        this[40] = 0x30; this[41] = 0x39
        this[42] = (dstPort ushr 8).toByte(); this[43] = dstPort.toByte()
        this[52] = 0x50; this[53] = 2
    }

    @Test
    fun resolverBypassRoutesAllowGoogleAndCloudflareFallbackWhileBlockingOtherDedicatedResolvers() {
        val allowedFallbackIpv4 = listOf("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1")
        val allowedFallbackIpv6 = listOf(
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001"
        )
        for (ip in allowedFallbackIpv4) {
            assertFalse("$ip must not be in ResolverBypassRoutes.ipv4", ip in ResolverBypassRoutes.ipv4)
            val bytes = java.net.InetAddress.getByName(ip).address
            assertFalse(ResolverBypassRoutes.isBlockedDestination(ipv4TcpPacket(bytes), 40))
        }
        for (ip in allowedFallbackIpv6) {
            assertFalse("$ip must not be in ResolverBypassRoutes.ipv6", ip in ResolverBypassRoutes.ipv6)
            assertFalse(ResolverBypassRoutes.isBlockedDestination(ipv6TcpPacket(ip), 60))
        }

        val blockedIpv4 = listOf("9.9.9.9", "94.140.14.14", "208.67.222.222", "45.90.28.0")
        val blockedIpv6 = listOf("2620:fe::fe", "2a10:50c0::ad1:ff")
        for (ip in blockedIpv4) {
            assertTrue("$ip must remain in ResolverBypassRoutes.ipv4", ip in ResolverBypassRoutes.ipv4)
            val bytes = java.net.InetAddress.getByName(ip).address
            assertTrue(ResolverBypassRoutes.isBlockedDestination(ipv4TcpPacket(bytes), 40))
        }
        for (ip in blockedIpv6) {
            assertTrue("$ip must remain in ResolverBypassRoutes.ipv6", ip in ResolverBypassRoutes.ipv6)
            assertTrue(ResolverBypassRoutes.isBlockedDestination(ipv6TcpPacket(ip), 60))
        }
    }

    @Test
    fun telegramCoreAndFallbackDomainsAllowedForVerifiedTelegramOnlyAndUgcPhishHostsBlocked() {
        val telegramAllowed = listOf(
            "telegram.org", "api.telegram.org", "t.me", "tx.me",
            "telegram.me", "telegram.dog", "cdn4.telegram-cdn.org",
            "cdn4.cdn-telegram.org", "cdn.telegram.space", "cdn4.telesco.pe",
            "stel.com", "apv3.stel.com", "tdesktop.com", "updates.tdesktop.com",
            "tg.dev", "oauth.tg.dev",
            "dns.google", "dns.google.com", "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com", "one.one.one.one"
        )
        for (pkg in listOf("org.telegram.messenger", "org.telegram.messenger.web")) {
            for (domain in telegramAllowed) {
                assertEquals(
                    "$domain must be ALLOWED for $pkg in allowlist mode",
                    BrowserDnsPolicy.Decision.ALLOWED,
                    BrowserDnsPolicy.decideDomain(
                        domain = domain,
                        callingMessengerPackages = setOf(pkg),
                        allowlistEnabled = true,
                        aiEnabled = true,
                        isAllowlisted = { false }
                    )
                )
            }
        }

        // User-generated content hosts abused for phishing and lookalike domains stay blocked.
        val telegramBlocked = listOf(
            "telegra.ph", "sub.telegra.ph", "graph.org",
            "mytelegram.org", "telegram.org.phish.test",
            "dns.google.evil.test", "cloudflare-dns.com.evil.test",
            "notstel.com", "badtx.me"
        )
        for (domain in telegramBlocked) {
            assertFalse("$domain must not be in TrustedMessengerDns", TrustedMessengerDns.allowed(domain))
            assertEquals(
                "$domain must be BLOCKED even for verified Telegram caller",
                BrowserDnsPolicy.Decision.BLOCKED,
                BrowserDnsPolicy.decideDomain(
                    domain = domain,
                    callingMessengerPackages = setOf("org.telegram.messenger"),
                    allowlistEnabled = true,
                    aiEnabled = true,
                    isAllowlisted = { false }
                )
            )
        }

        // Fallback DNS & Telegram core domains remain strictly scoped to Telegram callers.
        val scopedOnlyToTelegram = listOf(
            "dns.google", "dns.google.com", "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com", "one.one.one.one",
            "apv3.stel.com", "tx.me", "tdesktop.com", "tg.dev"
        )
        for (domain in scopedOnlyToTelegram) {
            assertEquals(
                "$domain must be BLOCKED for unattributed/browser callers",
                BrowserDnsPolicy.Decision.BLOCKED,
                BrowserDnsPolicy.decideDomain(
                    domain = domain,
                    callingMessengerPackages = emptySet(),
                    allowlistEnabled = true,
                    aiEnabled = true,
                    isAllowlisted = { false }
                )
            )
            assertEquals(
                "$domain must be BLOCKED for non-Telegram messengers",
                BrowserDnsPolicy.Decision.BLOCKED,
                BrowserDnsPolicy.decideDomain(
                    domain = domain,
                    callingMessengerPackages = setOf("com.whatsapp"),
                    allowlistEnabled = true,
                    aiEnabled = true,
                    isAllowlisted = { false }
                )
            )
        }
    }

    @Test
    fun selectUpstreamDisablesQuad9ForMessengersByDefaultAndRespectsOptIn() {
        // Browsers and unknown callers fail closed to Quad9.
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.QUAD9,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = emptySet(),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = emptySet()
            )
        )
        // Telegram defaults to System DNS (Offline AI only) when Quad9 for messengers is off.
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("org.telegram.messenger"),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = emptySet()
            )
        )
        // Per-messenger opt-in switches only that messenger to Quad9.
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.QUAD9,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("org.telegram.messenger"),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = setOf("org.telegram.messenger")
            )
        )
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("com.whatsapp"),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = setOf("org.telegram.messenger")
            )
        )
        // Global toggle routes all messengers through Quad9.
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.QUAD9,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("com.whatsapp"),
                quad9ForAllMessengers = true,
                quad9EnabledMessengers = emptySet()
            )
        )
        // Shared UID where any package enabled Quad9 fails closed to Quad9.
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.QUAD9,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("org.telegram.messenger", "org.telegram.plus"),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = setOf("org.telegram.plus")
            )
        )
    }

    @Test
    fun messengerOfflineAiBlocksPhishingWhileAllowingLegitimateLinksWhenQuad9Disabled() {
        val phishingDecision = BrowserDnsPolicy.decideDomain(
            domain = "payme-uz-verify.top",
            callingMessengerPackages = setOf("org.telegram.messenger"),
            allowlistEnabled = false,
            aiEnabled = true,
            isAllowlisted = { false },
            quickAiCheck = { d -> d == "payme-uz-verify.top" }
        )
        assertEquals(BrowserDnsPolicy.Decision.BLOCKED_AI, phishingDecision)

        val safeDecision = BrowserDnsPolicy.decideDomain(
            domain = "example.org",
            callingMessengerPackages = setOf("org.telegram.messenger"),
            allowlistEnabled = false,
            aiEnabled = true,
            isAllowlisted = { false },
            quickAiCheck = { false }
        )
        assertEquals(BrowserDnsPolicy.Decision.ALLOWED, safeDecision)
        assertEquals(
            BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS,
            BrowserDnsPolicy.selectUpstream(
                callingMessengerPackages = setOf("org.telegram.messenger"),
                quad9ForAllMessengers = false,
                quad9EnabledMessengers = emptySet()
            )
        )
    }

    @Test
    fun systemDnsResolverFiltersTunLoopbackDuplicatesAndValidatesResponses() {
        val rawServers = listOf(
            java.net.InetAddress.getByName("10.88.0.1"),
            java.net.InetAddress.getByName("127.0.0.1"),
            java.net.InetAddress.getByName("fd88::1"),
            java.net.InetAddress.getByName("2001:4860:4860::8888"),
            java.net.InetAddress.getByName("192.168.1.1"),
            java.net.InetAddress.getByName("192.168.1.1"),
            java.net.InetAddress.getByName("8.8.4.4"),
            java.net.InetAddress.getByName("1.1.1.1"),
            java.net.InetAddress.getByName("9.9.9.10"),
            java.net.InetAddress.getByName("224.0.0.1")
        )
        val ipv4Only = SystemDnsResolver.selectServers(rawServers, hasIpv6 = false)
        assertEquals(
            listOf("192.168.1.1", "8.8.4.4", "1.1.1.1", "9.9.9.10"),
            ipv4Only.map { it.hostAddress }
        )

        val withIpv6 = SystemDnsResolver.selectServers(rawServers, hasIpv6 = true)
        assertEquals(
            listOf(
                java.net.InetAddress.getByName("2001:4860:4860::8888"),
                java.net.InetAddress.getByName("192.168.1.1"),
                java.net.InetAddress.getByName("8.8.4.4"),
                java.net.InetAddress.getByName("1.1.1.1")
            ),
            withIpv6
        )

        val query = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00) +
            buildQuestion("example.org")
        val validResponse = buildResponseHeader(0x12, 0x34, 1) + buildQuestion("example.org") +
            buildRr(12, type = 1, ttl = 60, rdata = byteArrayOf(93, 184.toByte(), 216.toByte(), 34))
        assertTrue(SystemDnsResolver.isValidDnsResponse(query, validResponse))
        assertFalse(SystemDnsResolver.isTruncated(validResponse))

        // Rejects transaction ID mismatch and non-response (QR=0) packets.
        val wrongTxId = validResponse.clone().apply { this[0] = 0x99.toByte() }
        assertFalse(SystemDnsResolver.isValidDnsResponse(query, wrongTxId))
        val queryNotResponse = validResponse.clone().apply { this[2] = 0x01 }
        assertFalse(SystemDnsResolver.isValidDnsResponse(query, queryNotResponse))
        assertFalse(SystemDnsResolver.isValidDnsResponse(query, ByteArray(11)))

        val truncated = validResponse.clone().apply { this[2] = (this[2].toInt() or 0x02).toByte() }
        assertTrue(SystemDnsResolver.isTruncated(truncated))

        // Separate caches keep System DNS responses isolated from Quad9 browser cache.
        val quad9Cache = DnsResponseCache()
        val systemCache = DnsResponseCache()
        systemCache.put(query, validResponse)
        assertNotNull(systemCache.get(query))
        assertEquals(null, quad9Cache.get(query))
    }

    @Test
    fun vpnFilterEnforcesAllowlistSessionBlocklistLocalBlocklistAndBypassOrder() {
        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideDomain(
                domain = "gov.uz",
                callingMessengerPackages = emptySet(),
                allowlistEnabled = false,
                aiEnabled = true,
                isAllowlisted = { it == "gov.uz" },
                isLocalBlocklisted = { error("Allowlist must precede local blocklist") },
                isSessionBlocked = { error("Allowlist must precede session blocklist") },
                quickAiCheck = { error("Allowlist must precede AI") }
            )
        )

        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_SESSION,
            BrowserDnsPolicy.decideDomain(
                domain = "left-site.example",
                callingMessengerPackages = emptySet(),
                allowlistEnabled = false,
                aiEnabled = false,
                isAllowlisted = { false },
                isSessionBlocked = { it == "left-site.example" },
                quickAiCheck = { error("Session block must precede AI") }
            )
        )

        assertEquals(
            BrowserDnsPolicy.Decision.BLOCKED_AI,
            BrowserDnsPolicy.decideDomain(
                domain = "known-phish.example",
                callingMessengerPackages = emptySet(),
                allowlistEnabled = false,
                aiEnabled = false,
                isAllowlisted = { false },
                isLocalBlocklisted = { it == "known-phish.example" },
                isSessionBlocked = { false },
                quickAiCheck = { error("Local blocklist must precede AI") }
            )
        )

        assertEquals(
            BrowserDnsPolicy.Decision.ALLOWED,
            BrowserDnsPolicy.decideDomain(
                domain = "bypassed.example",
                callingMessengerPackages = emptySet(),
                allowlistEnabled = false,
                aiEnabled = true,
                isAllowlisted = { false },
                isLocalBlocklisted = { true },
                isSessionBlocked = { false },
                isTemporarilyBypassed = { true },
                quickAiCheck = { error("Temporary bypass must skip AI") }
            )
        )
    }

    @Test
    fun hardNetworkUnreachableExcludesTimeoutsWhileIsNetworkUnreachableIncludesBoth() {
        assertTrue(Quad9Endpoints.isHardNetworkUnreachable(SocketException("sendto failed: ENETUNREACH (Network is unreachable)")))
        assertTrue(Quad9Endpoints.isHardNetworkUnreachable(SocketException("ENETDOWN")))
        assertTrue(Quad9Endpoints.isHardNetworkUnreachable(NoRouteToHostException("No route to host")))
        assertTrue(Quad9Endpoints.isHardNetworkUnreachable(ConnectException("Network is unreachable")))
        assertFalse(Quad9Endpoints.isHardNetworkUnreachable(SocketTimeoutException("connect timed out")))
        assertFalse(Quad9Endpoints.isHardNetworkUnreachable(SocketException("Operation timed out")))

        assertTrue(Quad9Endpoints.isNetworkUnreachable(SocketException("ENETUNREACH")))
        assertTrue(Quad9Endpoints.isNetworkUnreachable(SocketTimeoutException("connect timed out")))
        assertTrue(Quad9Endpoints.isNetworkUnreachable(SocketException("Operation timed out")))
    }
}
