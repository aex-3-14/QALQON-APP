package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.vpn.BrowserDnsPolicy
import uz.qalqon.app.vpn.DomainSessionPolicy
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class BrowserUrlPolicyTest {

    @Test
    fun firefoxComposeAndNativeAddressBarsProduceTheSameBlockedHost() {
        for (pkg in listOf("org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.torproject.torbrowser")) {
            assertTrue(BrowserUrlPolicy.usesComposeToolbar(pkg))
            assertTrue("$pkg:id/mozac_browser_toolbar_url_view" in BrowserUrlPolicy.urlBarViewIds(pkg))
        }
        val host = "bad.example.org"
        val url = "https://$host/path?secret=1"
        val inputs = listOf(
            Triple("com.android.chrome:id/url_bar", url, null),
            Triple("org.mozilla.firefox:id/mozac_browser_toolbar_url_view", null, url),
            Triple("ADDRESSBAR_URL", url, null),
            Triple("ADDRESSBAR_URL_BOX", null, " $url. Search or enter address"),
            Triple("ADDRESSBAR_URL_BOX", null, "Title safe.example.net $host. Поиск или ввод адреса"),
            Triple("MINIMAL_ADDRESS_BAR", null, "Entering text in $host. Double tap to stop")
        )
        for ((id, text, description) in inputs) {
            val observation = BrowserUrlPolicy.classifyAddressBar(id, text, description, true, false, false)
            assertTrue("$id should expose the host", observation is BrowserUrlPolicy.UrlBarObservation.Host)
            val extracted = (observation as BrowserUrlPolicy.UrlBarObservation.Host).extracted
            assertEquals(host, extracted.asciiHost)
            val decision = BrowserUrlPolicy.evaluateDomain(
                extracted, "balanced", true, false, BrowserUrlPolicy.DecisionCache(),
                { false }, { false }, { false }, { false }, { it == host }, { false }
            )
            assertTrue(decision.shouldWarn)
            assertEquals(BrowserUrlPolicy.BlockReason.QUAD9, decision.reason)
        }
    }

    @Test
    fun toolbarFallbackSkipsSearchEditorsTitlesHiddenAndUnverifiedApps() {
        assertTrue(BrowserUrlPolicy.isComposeUrlTag("ADDRESSBAR_URL_BOX"))
        assertTrue(BrowserUrlPolicy.isComposeUrlTag("ADDRESSBAR_URL"))
        for (id in listOf("ADDRESSBAR_TITLE", "ADDRESSBAR_SEARCH_BOX", "ADDRESSBAR_EDIT_MODE", "text", null)) {
            assertFalse(BrowserUrlPolicy.isComposeUrlTag(id))
        }
        val pkg = "com.example.browser"
        assertTrue(BrowserUrlPolicy.urlBarViewIds(pkg).isEmpty())
        assertFalse(BrowserUrlPolicy.usesComposeToolbar(pkg))
        assertTrue("$pkg:id/url_bar" in BrowserUrlPolicy.urlBarViewIds(pkg, verifiedBrowser = true))
        assertFalse(BrowserUrlPolicy.shouldResetOnOtherPackage("android", pkg, "self", setOf(pkg)))
        val id = "ADDRESSBAR_URL_BOX"
        for ((visible, editing, hint) in listOf(Triple(false, false, false), Triple(true, true, false), Triple(true, false, true))) {
            assertFalse(BrowserUrlPolicy.classifyAddressBar(
                id, null, "unsafe.example.org. Search", visible, editing, hint
            ) is BrowserUrlPolicy.UrlBarObservation.Host)
        }
        assertFalse(BrowserUrlPolicy.classifyAddressBar(
            id, null, "Search or enter address", true, false, false
        ) is BrowserUrlPolicy.UrlBarObservation.Host)
    }

    @Test
    fun lateQuad9BlockEvictsEarlierSafeSubdomainAndUnregisters() {
        val cache = BrowserUrlPolicy.DecisionCache()
        val host = "login.example.org"
        val safe = BrowserUrlPolicy.EvaluationResult(host, false, BrowserUrlPolicy.BlockReason.NONE)
        cache.put(host, "balanced", true, safe)
        val listener: (String) -> Unit = { cache.evict(it) }
        DomainSessionPolicy.resetForTest()
        try {
            DomainSessionPolicy.registerQuad9Listener(listener)
            DomainSessionPolicy.recordQuad9Block("example.org")
            assertNull(cache.get(host, "balanced", true))
            assertTrue(DomainSessionPolicy.isQuad9Blocked(host))
            DomainSessionPolicy.unregisterQuad9Listener(listener)
            cache.put(host, "balanced", true, safe)
            DomainSessionPolicy.recordQuad9Block(host)
            assertNotNull(cache.get(host, "balanced", true))
        } finally {
            DomainSessionPolicy.resetForTest()
        }
    }

    @Test
    fun onlyLimitedSupportedBrowsersAreAllowedInAccessibilityZone() {
        val expectedSupported = listOf(
            "com.android.chrome",
            "com.brave.browser",
            "com.microsoft.emmx",
            "org.mozilla.firefox",
            "org.mozilla.fenix",
            "com.sec.android.app.sbrowser",
            "com.yandex.browser",
            "com.opera.browser",
            "com.duckduckgo.mobile.android",
            "com.vivaldi.browser",
            "com.kiwibrowser.browser",
            "org.torproject.torbrowser",
            "mark.via.gp"
        )
        for (pkg in expectedSupported) {
            assertTrue("$pkg should be supported", BrowserUrlPolicy.isSupportedBrowser(pkg))
            assertTrue("$pkg should have URL bar IDs", BrowserUrlPolicy.urlBarViewIds(pkg).isNotEmpty())
        }

        val excludedApps = listOf(
            "org.telegram.messenger",
            "com.whatsapp",
            "com.android.vending",
            "com.google.android.packageinstaller",
            "com.example.banking",
            "",
            null
        )
        for (pkg in excludedApps) {
            assertFalse("$pkg must NOT be in browser Accessibility zone", BrowserUrlPolicy.isSupportedBrowser(pkg))
        }
    }

    @Test
    fun extractsMainHostnameOnlyAndRejectsPathsParamsQueriesSchemesAndIps() {
        val full = BrowserUrlPolicy.extractHostname("https://user:secret@Payme-UZ-Verify.top:8443/login/auth?card=1234&pin=9999#step2")
        assertNotNull(full)
        assertEquals("payme-uz-verify.top", full!!.asciiHost)
        assertEquals("payme-uz-verify.top", full.scoringHost)

        val schemeless = BrowserUrlPolicy.extractHostname("example.org/account/profile?id=42")
        assertNotNull(schemeless)
        assertEquals("example.org", schemeless!!.asciiHost)

        val unicode = BrowserUrlPolicy.extractHostname("https://bücher.com/shop?q=1")
        assertNotNull(unicode)
        assertEquals("xn--bcher-kva.com", unicode!!.asciiHost)
        assertEquals("bücher.com", unicode.scoringHost)

        val rejected = listOf(
            null,
            "",
            "   ",
            "Search or type web address",
            "how to reset password",
            "chrome://settings/privacy",
            "about:blank",
            "edge://flags",
            "file:///sdcard/Download/evil.html",
            "content://com.android.provider/1",
            "data:text/html,hello",
            "javascript:alert(1)",
            "192.168.1.1/admin",
            "http://127.0.0.1:8080/login",
            "http://[::1]/test",
            "localhost/app",
            "printer.local/status"
        )
        for (raw in rejected) {
            assertNull("Expected null hostname for '$raw'", BrowserUrlPolicy.extractHostname(raw))
        }
    }

    @Test
    fun evaluatesBrowserDomainInStrictCheckOrderAndUsesRamCache() {
        val nowMs = AtomicLong(5_000L)
        val cache = BrowserUrlPolicy.DecisionCache(clockMs = { nowMs.get() })
        val host = BrowserUrlPolicy.extractHostname("https://suspicious-login.top/steal?x=1")!!

        // 1. FUSION-2 operating threshold flags uncached, non-allowlisted domain and caches it.
        val fusionCalls = AtomicInteger(0)
        val first = BrowserUrlPolicy.evaluateDomain(
            extracted = host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { false },
            isFusion2Phishing = {
                fusionCalls.incrementAndGet()
                true
            }
        )
        assertTrue(first.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.FUSION2, first.reason)
        assertFalse(first.fromCache)
        assertEquals(1, fusionCalls.get())

        // 2. Second evaluation hits cache without re-running allowlist/blocklist/Quad9/FUSION-2.
        val cachedHit = BrowserUrlPolicy.evaluateDomain(
            extracted = host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { error("Cache must short-circuit allowlist") },
            isLocalBlocklisted = { error("Cache must short-circuit local blocklist") },
            isSessionBlocked = { error("Cache must short-circuit session blocklist") },
            isQuad9Blocked = { error("Cache must short-circuit Quad9") },
            isFusion2Phishing = { error("Cache must short-circuit FUSION-2") }
        )
        assertTrue(cachedHit.shouldWarn)
        assertTrue(cachedHit.fromCache)
        assertEquals(BrowserUrlPolicy.BlockReason.FUSION2, cachedHit.reason)

        // 3. RAM temporary bypass suppresses even cached warning (Continue at your own risk).
        val bypassed = BrowserUrlPolicy.evaluateDomain(
            extracted = host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { true },
            isAllowlisted = { error("Bypass must short-circuit") },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { false },
            isFusion2Phishing = { true }
        )
        assertFalse(bypassed.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.NONE, bypassed.reason)

        // 4. Compact allowlist short-circuits before local blocklist, Quad9, and FUSION-2.
        val allowHost = BrowserUrlPolicy.extractHostname("https://gov.uz/news")!!
        val allowed = BrowserUrlPolicy.evaluateDomain(
            extracted = allowHost,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { true },
            isLocalBlocklisted = { error("Allowlist must short-circuit local blocklist") },
            isSessionBlocked = { false },
            isQuad9Blocked = { error("Allowlist must short-circuit Quad9") },
            isFusion2Phishing = { error("Allowlist must short-circuit FUSION-2") }
        )
        assertFalse(allowed.shouldWarn)

        // 5. Local blocklist runs before Quad9 and FUSION-2.
        val localHost = BrowserUrlPolicy.extractHostname("https://local-bad.com/a")!!
        val localBlocked = BrowserUrlPolicy.evaluateDomain(
            extracted = localHost,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { true },
            isSessionBlocked = { false },
            isQuad9Blocked = { error("Local blocklist must short-circuit Quad9") },
            isFusion2Phishing = { error("Local blocklist must short-circuit FUSION-2") }
        )
        assertTrue(localBlocked.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.LOCAL_BLOCKLIST, localBlocked.reason)

        // 6. Quad9 runs only when enabled and short-circuits before FUSION-2.
        val quad9Host = BrowserUrlPolicy.extractHostname("https://quad9-bad.com")!!
        val quad9DisabledRes = BrowserUrlPolicy.evaluateDomain(
            extracted = quad9Host,
            profileKey = "balanced",
            quad9Enabled = false,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { error("Quad9 must not be consulted when disabled") },
            isFusion2Phishing = { false }
        )
        assertFalse(quad9DisabledRes.shouldWarn)

        val quad9EnabledRes = BrowserUrlPolicy.evaluateDomain(
            extracted = quad9Host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { true },
            isFusion2Phishing = { error("Quad9 block must short-circuit FUSION-2") }
        )
        assertTrue(quad9EnabledRes.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.QUAD9, quad9EnabledRes.reason)
    }

    @Test
    fun urlBarClassificationDistinguishesUnavailableFromNonWebPage() {
        val hostObs = BrowserUrlPolicy.classifyUrlBarText("https://bad-phish.uz/login", nodeVisible = true, nodeFocused = false)
        assertTrue(hostObs is BrowserUrlPolicy.UrlBarObservation.Host)
        assertEquals("bad-phish.uz", (hostObs as BrowserUrlPolicy.UrlBarObservation.Host).extracted.asciiHost)

        // Hidden, focused, or blank URL bar must be treated as Unavailable so transient UI changes don't hide the overlay.
        assertEquals(
            BrowserUrlPolicy.UrlBarObservation.Unavailable,
            BrowserUrlPolicy.classifyUrlBarText("https://bad-phish.uz", nodeVisible = false, nodeFocused = false)
        )
        assertEquals(
            BrowserUrlPolicy.UrlBarObservation.Unavailable,
            BrowserUrlPolicy.classifyUrlBarText("https://bad-phish.uz", nodeVisible = true, nodeFocused = true)
        )
        assertEquals(
            BrowserUrlPolicy.UrlBarObservation.Unavailable,
            BrowserUrlPolicy.classifyUrlBarText("   ", nodeVisible = true, nodeFocused = false)
        )

        // Internal browser pages or search text are explicit NonWebPage observations.
        assertEquals(
            BrowserUrlPolicy.UrlBarObservation.NonWebPage,
            BrowserUrlPolicy.classifyUrlBarText("chrome://newtab", nodeVisible = true, nodeFocused = false)
        )
        assertEquals(
            BrowserUrlPolicy.UrlBarObservation.NonWebPage,
            BrowserUrlPolicy.classifyUrlBarText("Search or type web address", nodeVisible = true, nodeFocused = false)
        )
    }

    @Test
    fun shouldResetOnOtherPackageIgnoresSystemUiAndTransientNullActiveWindow() {
        val self = "uz.qalqon.security"
        assertFalse(BrowserUrlPolicy.shouldResetOnOtherPackage("com.android.systemui", "com.android.chrome", self))
        assertFalse(BrowserUrlPolicy.shouldResetOnOtherPackage("com.android.systemui", "", self))
        assertFalse(BrowserUrlPolicy.shouldResetOnOtherPackage("com.android.systemui", self, self))
        assertTrue(BrowserUrlPolicy.shouldResetOnOtherPackage("com.google.android.apps.nexuslauncher", "com.google.android.apps.nexuslauncher", self))
    }

    @Test
    fun leaveSiteSuppressesBrieflyThenRewarnsOnResetOrReopenAfterTtl() {
        val chrome = "com.android.chrome"
        val launcher = "com.google.android.apps.nexuslauncher"
        val self = "uz.qalqon.security"
        val nowMs = AtomicLong(1_000L)
        val suppressor = BrowserUrlPolicy.LeaveSuppressor(
            ttlMs = BrowserUrlPolicy.LeaveSuppressor.DEFAULT_SUPPRESS_TTL_MS,
            clockMs = { nowMs.get() }
        )
        val blockedObs = BrowserUrlPolicy.classifyUrlBarText(
            "https://evil-phish.uz/login?id=1",
            nodeVisible = true,
            nodeFocused = false
        ) as BrowserUrlPolicy.UrlBarObservation.Host
        val wwwObs = BrowserUrlPolicy.classifyUrlBarText(
            "https://www.evil-phish.uz/",
            nodeVisible = true,
            nodeFocused = false
        ) as BrowserUrlPolicy.UrlBarObservation.Host

        suppressor.recordLeave(chrome, blockedObs.extracted.asciiHost)

        // During the Back transition window, repeated events on the same host remain suppressed.
        assertTrue(suppressor.hasAny())
        assertTrue(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertTrue(suppressor.onBrowserObservation(chrome, blockedObs))
        assertTrue(suppressor.onBrowserObservation(chrome, wwwObs))
        assertFalse(suppressor.onBrowserObservation(chrome, BrowserUrlPolicy.UrlBarObservation.Unavailable))
        assertTrue(suppressor.isSuppressed(chrome, "evil-phish.uz"))

        // Switching to the launcher triggers resetBrowserGuardState(clearDismissedHosts = true),
        // clearing suppression so reopening the same phishing tab warns again immediately.
        assertTrue(BrowserUrlPolicy.shouldResetOnOtherPackage(launcher, launcher, self))
        suppressor.clear()
        assertFalse(suppressor.hasAny())
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertFalse(suppressor.onBrowserObservation(chrome, blockedObs))

        // Even if no launcher event arrives (e.g. scope narrowed after overlay hide), TTL expiry
        // prevents permanent suppression when returning to or reopening the same phishing tab.
        suppressor.recordLeave(chrome, blockedObs.extracted.asciiHost)
        nowMs.addAndGet(BrowserUrlPolicy.LeaveSuppressor.DEFAULT_SUPPRESS_TTL_MS - 1L)
        assertTrue(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        nowMs.addAndGet(1L)
        assertFalse(suppressor.hasAny())
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertFalse(suppressor.onBrowserObservation(chrome, blockedObs))
    }

    private class HierarchyNode(
        val className: String?,
        val password: Boolean = false,
        val parent: HierarchyNode? = null,
        val throwOnParent: Boolean = false
    ) {
        var recycledCount = 0
    }

    @Test
    fun probeHierarchyRejectsWebViewGeckoViewPasswordDeepAndFailingAncestors() {
        fun check(node: HierarchyNode, maxDepth: Int = BrowserUrlPolicy.MAX_URL_BAR_ANCESTOR_DEPTH): Boolean =
            BrowserUrlPolicy.isInsideWebOrPasswordHierarchy(
                node = node,
                classNameOf = { it.className },
                isPasswordOf = { it.password },
                parentOf = {
                    if (it.throwOnParent) throw SecurityException("stale") else it.parent
                },
                recycle = { it.recycledCount++ },
                maxDepth = maxDepth
            )

        // Real native toolbar node outside any WebView is accepted and ancestors are recycled once.
        val decor = HierarchyNode("com.android.internal.policy.DecorView")
        val frame = HierarchyNode("android.widget.FrameLayout", parent = decor)
        val toolbar = HierarchyNode("org.chromium.chrome.browser.toolbar.top.ToolbarPhone", parent = frame)
        val urlBar = HierarchyNode("android.widget.EditText", parent = toolbar)
        assertFalse(check(urlBar))
        assertEquals(0, urlBar.recycledCount)
        assertEquals(1, toolbar.recycledCount)
        assertEquals(1, frame.recycledCount)
        assertEquals(1, decor.recycledCount)

        // Spoofed DOM node with id="...:id/url_bar" inside WebView is rejected.
        val webView = HierarchyNode("android.webkit.WebView", parent = frame)
        val domDiv = HierarchyNode("android.view.View", parent = webView)
        val spoofedUrlBar = HierarchyNode("android.widget.TextView", parent = domDiv)
        assertTrue(check(spoofedUrlBar))
        assertEquals(0, spoofedUrlBar.recycledCount)
        assertEquals(1, domDiv.recycledCount)
        assertEquals(1, webView.recycledCount)

        // Case-insensitive WebView / GeckoView and direct WebView nodes are rejected.
        assertTrue(check(HierarchyNode("org.chromium.webview.Container")))
        assertTrue(check(HierarchyNode("android.widget.TextView", parent = HierarchyNode("org.mozilla.geckoview.GeckoView"))))

        // Nodes inside a password hierarchy are rejected.
        assertTrue(check(HierarchyNode("android.widget.TextView", parent = HierarchyNode("android.widget.EditText", password = true))))
        assertTrue(check(HierarchyNode("android.widget.EditText", password = true)))

        // Deep DOM nesting exceeding maxDepth fails closed.
        var deepNode = HierarchyNode("android.widget.FrameLayout")
        repeat(BrowserUrlPolicy.MAX_URL_BAR_ANCESTOR_DEPTH + 2) {
            deepNode = HierarchyNode("android.view.View", parent = deepNode)
        }
        assertTrue(check(deepNode))

        // Parent lookup failure fails closed.
        assertTrue(check(HierarchyNode("android.widget.TextView", throwOnParent = true)))
    }

    @Test
    fun navigatingToAnotherHostNewTabOrNonPageScreenResetsSuppression() {
        val chrome = "com.android.chrome"
        val suppressor = BrowserUrlPolicy.LeaveSuppressor()
        val blockedObs = BrowserUrlPolicy.classifyUrlBarText(
            "https://evil-phish.uz/login",
            nodeVisible = true,
            nodeFocused = false
        ) as BrowserUrlPolicy.UrlBarObservation.Host
        val safeObs = BrowserUrlPolicy.classifyUrlBarText(
            "https://safe-site.uz/home",
            nodeVisible = true,
            nodeFocused = false
        ) as BrowserUrlPolicy.UrlBarObservation.Host

        // 1. Navigating to another valid host clears suppression so revisiting warns again.
        suppressor.recordLeave(chrome, "evil-phish.uz")
        assertTrue(suppressor.onBrowserObservation(chrome, blockedObs))
        assertFalse(suppressor.onBrowserObservation(chrome, safeObs))
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertFalse(suppressor.onBrowserObservation(chrome, blockedObs))

        // 2. Clearing to a New Tab (non-page URL text or hint-only empty URL bar) resets suppression.
        suppressor.recordLeave(chrome, "evil-phish.uz")
        val newTabTextObs = BrowserUrlPolicy.classifyUrlBarText(
            "Search or type web address",
            nodeVisible = true,
            nodeFocused = false
        )
        assertEquals(BrowserUrlPolicy.UrlBarObservation.NonWebPage, newTabTextObs)
        assertFalse(suppressor.onBrowserObservation(chrome, newTabTextObs))
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertFalse(suppressor.onBrowserObservation(chrome, blockedObs))

        suppressor.recordLeave(chrome, "evil-phish.uz")
        val emptyHintObs = BrowserUrlPolicy.classifyUrlBarText(
            "",
            nodeVisible = true,
            nodeFocused = false,
            showingHintText = true
        )
        assertEquals(BrowserUrlPolicy.UrlBarObservation.NonWebPage, emptyHintObs)
        assertFalse(suppressor.onBrowserObservation(chrome, emptyHintObs))
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))

        // 3. Navigating to a non-page browser screen clears suppression, while main browser activities do not.
        assertTrue(BrowserUrlPolicy.isNonPageBrowserScreen("org.chromium.chrome.browser.settings.SettingsActivity"))
        assertTrue(BrowserUrlPolicy.isNonPageBrowserScreen("org.chromium.chrome.browser.history.HistoryActivity"))
        assertFalse(BrowserUrlPolicy.isNonPageBrowserScreen("org.chromium.chrome.browser.ChromeTabbedActivity"))
        assertFalse(BrowserUrlPolicy.isNonPageBrowserScreen("org.mozilla.fenix.HomeActivity"))
        assertFalse(BrowserUrlPolicy.isNonPageBrowserScreen("android.widget.FrameLayout"))

        suppressor.recordLeave(chrome, "evil-phish.uz")
        suppressor.clearPackage(chrome)
        assertFalse(suppressor.isSuppressed(chrome, "evil-phish.uz"))
        assertFalse(suppressor.onBrowserObservation(chrome, blockedObs))
    }

    @Test
    fun leaveSuppressionIsIsolatedPerPackageAndDoesNotGrantDnsBypass() {
        DomainSessionPolicy.resetForTest()
        try {
            val chrome = "com.android.chrome"
            val firefox = "org.mozilla.firefox"
            val suppressor = BrowserUrlPolicy.LeaveSuppressor()
            val blockedObs = BrowserUrlPolicy.classifyUrlBarText(
                "https://evil-phish.uz/",
                nodeVisible = true,
                nodeFocused = false
            ) as BrowserUrlPolicy.UrlBarObservation.Host

            suppressor.recordLeave(chrome, "evil-phish.uz")
            DomainSessionPolicy.blockDomain("evil-phish.uz")

            assertTrue(suppressor.isSuppressed(chrome, "evil-phish.uz"))
            assertFalse(suppressor.isSuppressed(firefox, "evil-phish.uz"))
            assertFalse(suppressor.onBrowserObservation(firefox, blockedObs))

            // Navigating away / clearing in Firefox does not clear Chrome's suppression.
            assertFalse(suppressor.onBrowserObservation(firefox, BrowserUrlPolicy.UrlBarObservation.NonWebPage))
            assertTrue(suppressor.isSuppressed(chrome, "evil-phish.uz"))

            // DNS blocking (NXDOMAIN via session block) stays enforced without any bypass.
            assertTrue(DomainSessionPolicy.isSessionBlocked("evil-phish.uz"))
            assertFalse(DomainSessionPolicy.isTemporarilyBypassed("evil-phish.uz"))
            assertEquals(
                BrowserDnsPolicy.Decision.BLOCKED_SESSION,
                BrowserDnsPolicy.decideDomain(
                    domain = "evil-phish.uz",
                    callingMessengerPackages = emptySet(),
                    allowlistEnabled = false,
                    aiEnabled = true,
                    isAllowlisted = { false },
                    isSessionBlocked = { DomainSessionPolicy.isSessionBlocked(it) },
                    isTemporarilyBypassed = { DomainSessionPolicy.isTemporarilyBypassed(it) }
                )
            )
        } finally {
            DomainSessionPolicy.resetForTest()
        }
    }

    @Test
    fun browserGuardIsInactiveWheneverWebProtectionOrVpnIsOff() {
        assertTrue(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = false,
                webProtectionEnabled = true,
                vpnRunning = true,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = false,
                webProtectionEnabled = false,
                vpnRunning = true,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = false,
                webProtectionEnabled = true,
                vpnRunning = false,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = false,
                webProtectionEnabled = false,
                vpnRunning = false,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = false,
                paused = false,
                webProtectionEnabled = true,
                vpnRunning = true,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = true,
                webProtectionEnabled = true,
                vpnRunning = true,
                excludedApp = false
            )
        )
        assertFalse(
            BrowserUrlPolicy.isBrowserGuardActive(
                accepted = true,
                guardEnabled = true,
                paused = false,
                webProtectionEnabled = true,
                vpnRunning = true,
                excludedApp = true
            )
        )
    }

    @Test
    fun decisionCacheIsolatesAiEnabledToggleState() {
        val nowMs = AtomicLong(10_000L)
        val cache = BrowserUrlPolicy.DecisionCache(clockMs = { nowMs.get() })
        val host = BrowserUrlPolicy.extractHostname("https://ai-only-phish.top/login")!!

        val withAi = BrowserUrlPolicy.evaluateDomain(
            extracted = host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = true,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { false },
            isFusion2Phishing = { true }
        )
        assertTrue(withAi.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.FUSION2, withAi.reason)

        val withoutAi = BrowserUrlPolicy.evaluateDomain(
            extracted = host,
            profileKey = "balanced",
            quad9Enabled = true,
            aiEnabled = false,
            cache = cache,
            isTemporarilyBypassed = { false },
            isAllowlisted = { false },
            isLocalBlocklisted = { false },
            isSessionBlocked = { false },
            isQuad9Blocked = { false },
            isFusion2Phishing = { error("FUSION-2 must not run when aiEnabled is false") }
        )
        assertFalse(withoutAi.shouldWarn)
        assertEquals(BrowserUrlPolicy.BlockReason.NONE, withoutAi.reason)
        assertFalse(withoutAi.fromCache)
    }

    @Test
    fun updatableVerifiedBrowsersReceiveExtendedUrlBarIdsAndStrictIntentFiltering() {
        val pkg = "org.cromite.cromite"
        val ids = BrowserUrlPolicy.urlBarViewIds(pkg, verifiedBrowser = true)
        for (expected in listOf(
            "url_bar", "url_bar_title", "mozac_browser_toolbar_url_view",
            "location_bar_edit_text", "location_bar_url",
            "bro_omnibar_address_title_text", "bro_omnibar_address_edit_text",
            "url_field", "address_bar_edit_text", "omnibarTextInput"
        )) {
            assertTrue("Missing $expected for updatable browser", "$pkg:id/$expected" in ids)
        }
        assertTrue(BrowserUrlPolicy.usesComposeToolbar(pkg, verifiedBrowser = true))

        assertTrue(BrowserUrlPolicy.shouldAcceptBrowserIntent(true, 0, 0, true))
        assertFalse(BrowserUrlPolicy.shouldAcceptBrowserIntent(false, 0, 0, true))
        assertFalse(BrowserUrlPolicy.shouldAcceptBrowserIntent(true, 1, 0, true))
        assertFalse(BrowserUrlPolicy.shouldAcceptBrowserIntent(true, 0, 1, true))
        assertFalse(BrowserUrlPolicy.shouldAcceptBrowserIntent(true, 0, 0, false))
    }

    @Test
    fun leaveNavigationPolicyAvoidsPrematureHomeAndRetriesBackBeforeFallback() {
        val policy = BrowserUrlPolicy.LeaveNavigationPolicy

        assertTrue(policy.isSameHost("evil-phish.uz", "WWW.evil-phish.uz."))
        assertFalse(policy.isSameHost("evil-phish.uz", "safe-site.uz"))

        // Successful first Back waits for recheck instead of jumping Home prematurely.
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.WAIT_RECHECK,
            policy.afterBackAction(backSucceeded = true, attemptNumber = 1)
        )
        assertEquals(800L, policy.RECHECK_DELAY_MS)

        // Failed first Back retries Back before ever falling back to Home.
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.RETRY_BACK,
            policy.afterBackAction(backSucceeded = false, attemptNumber = 1)
        )
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.FALLBACK_HOME,
            policy.afterBackAction(backSucceeded = false, attemptNumber = 2)
        )

        // Recheck outcomes.
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.DONE,
            policy.afterRecheck(stillOnSameDomain = false, attemptNumber = 1)
        )
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.RETRY_BACK,
            policy.afterRecheck(stillOnSameDomain = true, attemptNumber = 1)
        )
        assertEquals(
            BrowserUrlPolicy.LeaveNavigationPolicy.Action.FALLBACK_HOME,
            policy.afterRecheck(stillOnSameDomain = true, attemptNumber = 2)
        )
    }

    @Test
    fun fallbackProbeBackoffRateLimitsContentMissesButAlwaysRunsOnStateChangeOrSwitch() {
        val backoff = BrowserUrlPolicy.FallbackProbeBackoff(baseCooldownMs = 1_500L, maxCooldownMs = 3_000L)
        val browserA = "com.custom.browser"
        val browserB = "org.mozilla.firefox"

        // First check runs immediately.
        assertTrue(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 10_000L))
        backoff.recordOutcome(browserA, foundUrlBar = false, nowMs = 10_000L)

        // Rapid content/scroll events skip fallback until baseCooldownMs (1500ms).
        assertFalse(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 10_500L))
        assertTrue(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 11_500L))

        // Second consecutive miss escalates cooldown to maxCooldownMs (3000ms).
        backoff.recordOutcome(browserA, foundUrlBar = false, nowMs = 11_500L)
        assertFalse(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 13_500L))
        assertTrue(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 14_500L))

        // Window state change bypasses cooldown immediately and resets it.
        assertTrue(backoff.shouldRunFallback(browserA, isStateChange = true, nowMs = 14_600L))
        backoff.recordOutcome(browserA, foundUrlBar = false, nowMs = 14_600L)
        assertFalse(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 15_000L))

        // Hit resets cooldown immediately.
        backoff.recordOutcome(browserA, foundUrlBar = true, nowMs = 15_100L)
        assertTrue(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 15_200L))

        // Switching browser package also runs immediately.
        backoff.recordOutcome(browserA, foundUrlBar = false, nowMs = 15_200L)
        assertFalse(backoff.shouldRunFallback(browserA, isStateChange = false, nowMs = 15_400L))
        assertTrue(backoff.shouldRunFallback(browserB, isStateChange = false, nowMs = 15_400L))
    }
}
