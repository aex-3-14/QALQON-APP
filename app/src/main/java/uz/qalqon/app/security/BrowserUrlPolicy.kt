package uz.qalqon.app.security

import uz.qalqon.app.ai.BrandAndLureAnalyzer
import uz.qalqon.app.vpn.BrowserPackages
import java.util.LinkedHashMap
import java.util.Locale

/**
 * Browser Accessibility FUSION-3 operating-zone policy (main domain only).
 *
 * Pure Kotlin (no Android dependencies) so extraction, ordering, caching,
 * and privacy guarantees are directly unit-testable.
 *
 * Privacy contract:
 * - Only inspects the address bar of a limited set of supported browsers.
 * - Immediately extracts only the hostname, discarding path, query parameters,
 *   credentials, and fragments.
 * - Persists nothing to disk and sends nothing externally.
 */
internal object BrowserUrlPolicy {
    private const val MAX_URL_BAR_CHARS = 2048

    private val IGNORED_LOCAL_SUFFIXES = arrayOf(
        ".local", ".lan", ".home", ".arpa", ".internal", ".localhost", ".localdomain", ".corp", ".intranet"
    )

    private val mozillaBrowsers = setOf(
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.torproject.torbrowser"
    )
    // Mozilla Android Components BrowserToolbarTestTags. These are virtual node IDs,
    // not Android resource names. Never inspect ADDRESSBAR_TITLE or the search editor.
    private val composeUrlTags = setOf("ADDRESSBAR_URL", "ADDRESSBAR_URL_BOX", "MINIMAL_ADDRESS_BAR")

    private val URL_BAR_VIEW_IDS: Map<String, List<String>> = buildMap {
        val chromiumUrlBarBrowsers = listOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.chrome.canary",
            "com.brave.browser",
            "com.brave.browser_beta",
            "com.microsoft.emmx",
            "com.vivaldi.browser",
            "com.kiwibrowser.browser"
        )
        for (pkg in chromiumUrlBarBrowsers) {
            put(pkg, listOf("$pkg:id/url_bar"))
        }

        for (pkg in mozillaBrowsers) {
            put(pkg, listOf("$pkg:id/mozac_browser_toolbar_url_view", "$pkg:id/url_bar_title"))
        }

        for (pkg in listOf("com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta")) {
            put(pkg, listOf("$pkg:id/location_bar_edit_text", "$pkg:id/location_bar_url", "$pkg:id/url_bar"))
        }

        put(
            "com.yandex.browser",
            listOf(
                "com.yandex.browser:id/bro_omnibar_address_title_text",
                "com.yandex.browser:id/bro_omnibar_address_edit_text",
                "com.yandex.browser:id/url_bar"
            )
        )

        for (pkg in listOf("com.opera.browser", "com.opera.mini.native", "com.opera.touch")) {
            put(pkg, listOf("$pkg:id/url_field", "$pkg:id/address_bar_edit_text", "$pkg:id/url_bar"))
        }

        put("com.duckduckgo.mobile.android", listOf("com.duckduckgo.mobile.android:id/omnibarTextInput"))
        put("mark.via.gp", listOf("mark.via.gp:id/url_bar", "mark.via.gp:id/aw"))
    }

    fun isSupportedBrowser(packageName: String?): Boolean =
        !packageName.isNullOrEmpty() && packageName in BrowserPackages.supported && packageName in URL_BAR_VIEW_IDS

    fun isBrowserGuardActive(
        accepted: Boolean,
        guardEnabled: Boolean,
        paused: Boolean,
        webProtectionEnabled: Boolean,
        vpnRunning: Boolean,
        excludedApp: Boolean
    ): Boolean =
        accepted && guardEnabled && !paused && webProtectionEnabled && vpnRunning && !excludedApp

    private val VERIFIED_BROWSER_FALLBACK_IDS: List<String> = listOf(
        "url_bar",
        "url_bar_title",
        "mozac_browser_toolbar_url_view",
        "location_bar_edit_text",
        "location_bar_url",
        "location_bar_text",
        "bro_omnibar_address_title_text",
        "bro_omnibar_address_edit_text",
        "url_field",
        "address_bar_edit_text",
        "address_bar",
        "address_bar_text",
        "addressbar_url",
        "omnibarTextInput",
        "omnibar_text",
        "omnibar_url",
        "toolbar_url",
        "browser_url_bar",
        "url_text",
        "url_input",
        "url_view",
        "et_url",
        "tv_url"
    )

    fun urlBarViewIds(packageName: String, verifiedBrowser: Boolean = false): List<String> =
        URL_BAR_VIEW_IDS[packageName] ?: if (verifiedBrowser) {
            VERIFIED_BROWSER_FALLBACK_IDS.map { "$packageName:id/$it" }
        } else emptyList()

    fun shouldAcceptBrowserIntent(
        hasBrowsableCategory: Boolean,
        authorityCount: Int,
        pathCount: Int,
        handlesHttpOrHttps: Boolean
    ): Boolean = hasBrowsableCategory && authorityCount == 0 && pathCount == 0 && handlesHttpOrHttps

    fun usesComposeToolbar(packageName: String, verifiedBrowser: Boolean = false): Boolean =
        packageName in mozillaBrowsers || (verifiedBrowser && packageName !in URL_BAR_VIEW_IDS)

    internal const val MAX_URL_BAR_ANCESTOR_DEPTH = 64

    fun isWebContentClass(className: String?): Boolean {
        if (className.isNullOrEmpty()) return false
        return className.contains("WebView", ignoreCase = true) ||
            className.contains("GeckoView", ignoreCase = true)
    }

    /**
     * Rejects any candidate URL bar node that is a password field, a WebView/GeckoView
     * node, or nested beneath one. Fails closed if ancestor traversal exceeds [maxDepth]
     * or throws. Always recycles every obtained ancestor node and never recycles [node].
     */
    fun <T> isInsideWebOrPasswordHierarchy(
        node: T,
        classNameOf: (T) -> String?,
        isPasswordOf: (T) -> Boolean,
        parentOf: (T) -> T?,
        recycle: (T) -> Unit,
        maxDepth: Int = MAX_URL_BAR_ANCESTOR_DEPTH
    ): Boolean {
        val selfRejected = try {
            isPasswordOf(node) || isWebContentClass(classNameOf(node))
        } catch (_: Throwable) {
            true
        }
        if (selfRejected) return true
        var depth = 0
        var current = try {
            parentOf(node)
        } catch (_: Throwable) {
            return true
        } ?: return false
        while (true) {
            var failed = false
            val rejected: Boolean
            val next: T?
            try {
                rejected = try {
                    depth >= maxDepth ||
                        isPasswordOf(current) ||
                        isWebContentClass(classNameOf(current))
                } catch (_: Throwable) {
                    true
                }
                next = if (rejected) null else try {
                    parentOf(current)
                } catch (_: Throwable) {
                    failed = true
                    null
                }
            } finally {
                recycle(current)
            }
            if (rejected || failed) return true
            if (next == null) return false
            current = next
            depth++
        }
    }

    fun isComposeUrlTag(id: String?): Boolean = id in composeUrlTags

    /**
     * Rate-limits expensive 23-ID fallback lookups and 96-node Compose tree walks
     * during rapid content/scroll events while keeping window transitions immediate.
     */
    class FallbackProbeBackoff(
        private val baseCooldownMs: Long = 1_500L,
        private val maxCooldownMs: Long = 3_000L
    ) {
        private var lastMissAtMs: Long = -1L
        private var consecutiveMisses: Int = 0
        private var lastPkg: String = ""

        fun shouldRunFallback(pkg: String, isStateChange: Boolean, nowMs: Long): Boolean {
            if (isStateChange || pkg != lastPkg) {
                lastPkg = pkg
                lastMissAtMs = -1L
                consecutiveMisses = 0
                return true
            }
            if (lastMissAtMs < 0L) return true
            val cooldown = if (consecutiveMisses >= 2) maxCooldownMs else baseCooldownMs
            return nowMs < lastMissAtMs || (nowMs - lastMissAtMs) >= cooldown
        }

        fun recordOutcome(pkg: String, foundUrlBar: Boolean, nowMs: Long) {
            if (foundUrlBar) {
                if (pkg == lastPkg) {
                    lastMissAtMs = -1L
                    consecutiveMisses = 0
                }
                return
            }
            lastPkg = pkg
            lastMissAtMs = nowMs
            consecutiveMisses = (consecutiveMisses + 1).coerceAtMost(10)
        }

        fun reset() {
            lastMissAtMs = -1L
            consecutiveMisses = 0
            lastPkg = ""
        }
    }

    data class ExtractedHost(
        val asciiHost: String,
        val scoringHost: String
    )

    /**
     * Immediately extracts ONLY the hostname from a browser URL bar string, discarding
     * scheme, userinfo, port, path, query parameters, and fragment.
     * Returns null for blank text, search queries (whitespace), internal browser pages,
     * non-HTTP(S) schemes, IP addresses, or single-label/local hosts.
     */
    fun extractHostname(rawBarText: String?): ExtractedHost? {
        if (rawBarText.isNullOrBlank() || rawBarText.length > MAX_URL_BAR_CHARS) return null
        val trimmed = rawBarText.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return null

        val afterScheme: String
        val schemeSep = trimmed.indexOf("://")
        if (schemeSep >= 0) {
            val scheme = trimmed.substring(0, schemeSep).lowercase(Locale.ROOT)
            if (scheme != "http" && scheme != "https") return null
            afterScheme = trimmed.substring(schemeSep + 3)
        } else {
            val colonIdx = trimmed.indexOf(':')
            val slashIdx = trimmed.indexOf('/')
            val hasNonHttpScheme = colonIdx > 0 && (slashIdx < 0 || colonIdx < slashIdx) &&
                trimmed.substring(0, colonIdx).all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' } &&
                trimmed.substring(colonIdx + 1).let { rest ->
                    rest.isEmpty() || !rest.takeWhile { it != '/' && it != '?' && it != '#' }.all { it in '0'..'9' }
                }
            if (hasNonHttpScheme) return null
            afterScheme = if (trimmed.startsWith("//")) trimmed.substring(2) else trimmed
        }

        // Discard path, query parameters, and fragment immediately.
        var authority = afterScheme
        for (i in authority.indices) {
            val ch = authority[i]
            if (ch == '/' || ch == '?' || ch == '#' || ch == '\\') {
                authority = authority.substring(0, i)
                break
            }
        }
        val atIdx = authority.lastIndexOf('@')
        if (atIdx >= 0) {
            authority = authority.substring(atIdx + 1)
        }
        if (authority.startsWith("[")) return null
        val portColon = authority.indexOf(':')
        if (portColon >= 0) {
            authority = authority.substring(0, portColon)
        }
        val bareHost = authority.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (bareHost.isEmpty() || '.' !in bareHost) return null
        for (suffix in IGNORED_LOCAL_SUFFIXES) {
            if (bareHost == suffix.removePrefix(".") || bareHost.endsWith(suffix)) return null
        }

        val norm = BrandAndLureAnalyzer.normalizeDomain(bareHost, stripWww = false)
        if (!norm.isValid) return null
        return ExtractedHost(asciiHost = norm.asciiFqdn, scoringHost = bareHost)
    }

    enum class BlockReason { NONE, LOCAL_BLOCKLIST, SESSION_BLOCKED, QUAD9, FUSION2 }

    data class EvaluationResult(
        val host: String,
        val shouldWarn: Boolean,
        val reason: BlockReason,
        val fromCache: Boolean = false
    )

    internal class DecisionCache(
        private val maxEntries: Int = 256,
        private val ttlMs: Long = 5L * 60 * 1000L,
        private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }
    ) {
        private data class CacheKey(
            val host: String,
            val profileKey: String,
            val quad9Enabled: Boolean,
            val aiEnabled: Boolean
        )
        private data class Entry(val result: EvaluationResult, val storedAtMs: Long)

        private val lock = Any()
        private val entries = object : LinkedHashMap<CacheKey, Entry>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, Entry>?): Boolean =
                size > maxEntries
        }

        fun get(host: String, profileKey: String, quad9Enabled: Boolean, aiEnabled: Boolean = true): EvaluationResult? {
            val key = CacheKey(host, profileKey, quad9Enabled, aiEnabled)
            val now = clockMs()
            return synchronized(lock) {
                val entry = entries[key] ?: return@synchronized null
                if (now - entry.storedAtMs !in 0L until ttlMs) {
                    entries.remove(key)
                    return@synchronized null
                }
                entry.result.copy(fromCache = true)
            }
        }

        fun put(
            host: String,
            profileKey: String,
            quad9Enabled: Boolean,
            result: EvaluationResult,
            aiEnabled: Boolean = true
        ) {
            val key = CacheKey(host, profileKey, quad9Enabled, aiEnabled)
            val now = clockMs()
            synchronized(lock) {
                entries[key] = Entry(result.copy(fromCache = false), now)
            }
        }

        fun evict(host: String) {
            val norm = host.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (norm.isEmpty()) return
            synchronized(lock) {
                val iter = entries.keys.iterator()
                while (iter.hasNext()) {
                    val keyHost = iter.next().host
                    if (keyHost == norm || keyHost.endsWith(".$norm")) {
                        iter.remove()
                    }
                }
            }
        }

        fun clear() {
            synchronized(lock) { entries.clear() }
        }
    }

    /**
     * Evaluates a single extracted browser domain in strict order:
     * RAM Bypass -> Cache -> Compact Allowlist -> Local Blocklist & Session Blocklist ->
     * Quad9 (if enabled) -> FUSION-3 (operating threshold).
     */
    fun evaluateDomain(
        extracted: ExtractedHost,
        profileKey: String,
        quad9Enabled: Boolean,
        aiEnabled: Boolean,
        cache: DecisionCache,
        isTemporarilyBypassed: (String) -> Boolean,
        isAllowlisted: (String) -> Boolean,
        isLocalBlocklisted: (String) -> Boolean,
        isSessionBlocked: (String) -> Boolean,
        isQuad9Blocked: (String) -> Boolean,
        isFusion2Phishing: (String) -> Boolean
    ): EvaluationResult {
        val host = extracted.asciiHost
        if (isTemporarilyBypassed(host)) {
            return EvaluationResult(host, shouldWarn = false, reason = BlockReason.NONE)
        }
        cache.get(host, profileKey, quad9Enabled, aiEnabled)?.let { return it }

        if (isAllowlisted(host)) {
            val safe = EvaluationResult(host, shouldWarn = false, reason = BlockReason.NONE)
            cache.put(host, profileKey, quad9Enabled, safe, aiEnabled)
            return safe
        }
        if (isLocalBlocklisted(host)) {
            val blocked = EvaluationResult(host, shouldWarn = true, reason = BlockReason.LOCAL_BLOCKLIST)
            cache.put(host, profileKey, quad9Enabled, blocked, aiEnabled)
            return blocked
        }
        if (isSessionBlocked(host)) {
            return EvaluationResult(host, shouldWarn = true, reason = BlockReason.SESSION_BLOCKED)
        }
        if (quad9Enabled && isQuad9Blocked(host)) {
            val blocked = EvaluationResult(host, shouldWarn = true, reason = BlockReason.QUAD9)
            cache.put(host, profileKey, quad9Enabled, blocked, aiEnabled)
            return blocked
        }
        if (aiEnabled && isFusion2Phishing(extracted.scoringHost)) {
            val blocked = EvaluationResult(host, shouldWarn = true, reason = BlockReason.FUSION2)
            cache.put(host, profileKey, quad9Enabled, blocked, aiEnabled)
            return blocked
        }
        val safe = EvaluationResult(host, shouldWarn = false, reason = BlockReason.NONE)
        cache.put(host, profileKey, quad9Enabled, safe, aiEnabled)
        return safe
    }

    sealed class UrlBarObservation {
        data class Host(val extracted: ExtractedHost) : UrlBarObservation()
        object NonWebPage : UrlBarObservation()
        object Unavailable : UrlBarObservation()
    }

    fun classifyUrlBarText(
        rawBarText: String?,
        nodeVisible: Boolean,
        nodeFocused: Boolean,
        showingHintText: Boolean = false
    ): UrlBarObservation {
        if (!nodeVisible || nodeFocused) {
            return UrlBarObservation.Unavailable
        }
        if (showingHintText) {
            return UrlBarObservation.NonWebPage
        }
        if (rawBarText.isNullOrBlank()) {
            return UrlBarObservation.Unavailable
        }
        extractHostname(rawBarText)?.let { return UrlBarObservation.Host(it) }
        return UrlBarObservation.NonWebPage
    }

    /** Only called for an exact, package-scoped toolbar ID. Firefox Origin clears its
     * child semantics and exposes "[title] URL. localized hint" on the display box. */
    fun classifyAddressBar(
        viewId: String,
        text: String?,
        description: String?,
        visible: Boolean,
        editing: Boolean,
        hint: Boolean
    ): UrlBarObservation {
        val direct = classifyUrlBarText(text, visible, editing, hint)
        if (!visible || editing || hint || direct is UrlBarObservation.Host ||
            description.isNullOrBlank() || description.length > MAX_URL_BAR_CHARS
        ) return direct

        val value = description.trim()
        val address = when (viewId) {
            "ADDRESSBAR_URL_BOX" -> if (". " in value) {
                value.substringBeforeLast(". ").substringAfterLast(' ')
            } else value
            // The minimal toolbar interpolates a single registrable domain into a localized label.
            "MINIMAL_ADDRESS_BAR" -> value.split(' ').singleOrNull { extractHostname(it) != null }
            else -> if (text.isNullOrBlank()) value else null
        }
        return address?.let { classifyUrlBarText(it, true, false) } ?: direct
    }

    fun isNonPageBrowserScreen(className: String?): Boolean {
        val raw = className?.trim().orEmpty()
        if (raw.isEmpty()) return false
        if (raw.startsWith("android.") || raw.startsWith("androidx.")) return false
        val simple = raw.substringAfterLast('.').lowercase(Locale.ROOT)
        if (simple.isEmpty()) return false
        if ("dialog" in simple || "popup" in simple || "toast" in simple || "menu" in simple) {
            return false
        }
        return "settings" in simple ||
            "history" in simple ||
            "bookmark" in simple ||
            "download" in simple ||
            "preference" in simple ||
            "tabswitcher" in simple ||
            "tabtray" in simple ||
            "tabsactivity" in simple
    }

    fun shouldResetOnOtherPackage(
        sourcePkg: String, activePkg: String, selfPkg: String,
        browsers: Set<String> = BrowserPackages.supported
    ): Boolean = activePkg.isNotEmpty() && activePkg != selfPkg && activePkg !in browsers

    internal class LeaveSuppressor(
        private val ttlMs: Long = DEFAULT_SUPPRESS_TTL_MS,
        private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L }
    ) {
        companion object {
            const val DEFAULT_SUPPRESS_TTL_MS = 5_000L
        }

        private data class Entry(val host: String, val recordedAtMs: Long)

        private val lock = Any()
        private val dismissedHostByPackage: MutableMap<String, Entry> = HashMap()

        private fun normalizePackage(raw: String?): String =
            raw?.trim().orEmpty()

        private fun normalizeHost(raw: String?): String =
            raw?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT).orEmpty()

        private fun stripWww(host: String): String =
            if (host.startsWith("www.") && host.count { it == '.' } >= 2) {
                host.removePrefix("www.")
            } else {
                host
            }

        private fun matchesHost(a: String, b: String): Boolean {
            if (a.isEmpty() || b.isEmpty()) return false
            if (a == b) return true
            val aBare = stripWww(a)
            val bBare = stripWww(b)
            return aBare.isNotEmpty() && aBare == bBare
        }

        private fun activeHostLocked(pkg: String, nowMs: Long = clockMs()): String? {
            val entry = dismissedHostByPackage[pkg] ?: return null
            if (nowMs - entry.recordedAtMs !in 0L until ttlMs) {
                dismissedHostByPackage.remove(pkg)
                return null
            }
            return entry.host
        }

        fun recordLeave(packageName: String, domain: String) {
            val pkg = normalizePackage(packageName)
            val host = normalizeHost(domain)
            if (pkg.isEmpty() || host.isEmpty()) return
            synchronized(lock) {
                dismissedHostByPackage[pkg] = Entry(host, clockMs())
            }
        }

        fun hasAny(): Boolean = synchronized(lock) {
            if (dismissedHostByPackage.isEmpty()) return@synchronized false
            val nowMs = clockMs()
            val iter = dismissedHostByPackage.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next().value
                if (nowMs - entry.recordedAtMs !in 0L until ttlMs) {
                    iter.remove()
                }
            }
            dismissedHostByPackage.isNotEmpty()
        }

        fun isSuppressed(packageName: String?, domain: String?): Boolean {
            val pkg = normalizePackage(packageName)
            val host = normalizeHost(domain)
            if (pkg.isEmpty() || host.isEmpty()) return false
            val dismissed = synchronized(lock) { activeHostLocked(pkg) } ?: return false
            return matchesHost(host, dismissed)
        }

        fun onBrowserObservation(packageName: String?, observation: UrlBarObservation): Boolean {
            val pkg = normalizePackage(packageName)
            if (pkg.isEmpty()) return false
            return synchronized(lock) {
                when (observation) {
                    is UrlBarObservation.Host -> {
                        val dismissed = activeHostLocked(pkg) ?: return@synchronized false
                        if (matchesHost(normalizeHost(observation.extracted.asciiHost), dismissed)) {
                            true
                        } else {
                            dismissedHostByPackage.remove(pkg)
                            false
                        }
                    }
                    UrlBarObservation.NonWebPage -> {
                        dismissedHostByPackage.remove(pkg)
                        false
                    }
                    UrlBarObservation.Unavailable -> false
                }
            }
        }

        fun clearPackage(packageName: String?) {
            val pkg = normalizePackage(packageName)
            if (pkg.isEmpty()) return
            synchronized(lock) {
                dismissedHostByPackage.remove(pkg)
            }
        }

        fun clear() {
            synchronized(lock) {
                dismissedHostByPackage.clear()
            }
        }
    }

    /**
     * Prevents premature GLOBAL_ACTION_HOME jumps when leaving a flagged website.
     * Waits long enough for browser back animations/redirects, retries Back once if
     * still stuck on the same domain, and only falls back to Home if both Back attempts
     * leave the user trapped on that exact domain.
     */
    internal object LeaveNavigationPolicy {
        const val RECHECK_DELAY_MS = 800L
        const val BACK_FAILED_RETRY_DELAY_MS = 250L
        const val MAX_BACK_ATTEMPTS = 2

        enum class Action { WAIT_RECHECK, RETRY_BACK, FALLBACK_HOME, DONE }

        private fun normalizeHost(raw: String?): String =
            raw?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT).orEmpty()

        private fun stripWww(host: String): String =
            if (host.startsWith("www.") && host.count { it == '.' } >= 2) {
                host.removePrefix("www.")
            } else {
                host
            }

        fun isSameHost(a: String?, b: String?): Boolean {
            val normA = normalizeHost(a)
            val normB = normalizeHost(b)
            if (normA.isEmpty() || normB.isEmpty()) return false
            if (normA == normB) return true
            val bareA = stripWww(normA)
            val bareB = stripWww(normB)
            return bareA.isNotEmpty() && bareA == bareB
        }

        fun afterBackAction(backSucceeded: Boolean, attemptNumber: Int): Action = when {
            backSucceeded -> Action.WAIT_RECHECK
            attemptNumber < MAX_BACK_ATTEMPTS -> Action.RETRY_BACK
            else -> Action.FALLBACK_HOME
        }

        fun afterRecheck(stillOnSameDomain: Boolean, attemptNumber: Int): Action = when {
            !stillOnSameDomain -> Action.DONE
            attemptNumber < MAX_BACK_ATTEMPTS -> Action.RETRY_BACK
            else -> Action.FALLBACK_HOME
        }
    }
}
