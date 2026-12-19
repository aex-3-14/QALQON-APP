package uz.qalqon.app.vpn

import android.content.Context
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.ai.PhishingDomainClassifier
import uz.qalqon.app.ai.SensitivityProfile
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.updates.AllowlistUpdater
import java.util.Locale

/** Called only for the browser/messenger list permitted into the VPN by Android. */
internal object BrowserDnsPolicy {
    enum class Decision { ALLOWED, BLOCKED, BLOCKED_AI, BLOCKED_SESSION, NEEDS_AI_LOAD, INACTIVE, INVALID }
    enum class UpstreamMode { QUAD9, SYSTEM_DNS }

    internal fun selectUpstream(
        callingMessengerPackages: Set<String>,
        quad9ForAllMessengers: Boolean,
        quad9EnabledMessengers: Set<String>
    ): UpstreamMode {
        if (callingMessengerPackages.isEmpty()) return UpstreamMode.QUAD9
        if (quad9ForAllMessengers) return UpstreamMode.QUAD9
        val useQuad9 = callingMessengerPackages.any { packageKey(it) in quad9EnabledMessengers }
        return if (useQuad9) UpstreamMode.QUAD9 else UpstreamMode.SYSTEM_DNS
    }

    internal data class ResponseDecision(
        val decision: Decision,
        val matchedCname: String? = null
    )

    private val COMMON_SECOND_LEVEL_PUB_LABELS = setOf(
        "co", "com", "org", "net", "gov", "edu", "ac", "mil", "ne", "or", "go"
    )

    // Pure CDN and edge infrastructure suffixes only; never add user-controlled PaaS hosts here.
    private val KNOWN_CDN_CNAME_SUFFIXES = setOf(
        "cloudfront.net", "akamaiedge.net", "akamai.net", "akadns.net",
        "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net",
        "b-cdn.net", "bunnycdn.com", "cdn77.org", "gcdn.co", "gcore.lu",
        "edgecastcdn.net", "stackpathdns.com", "kxcdn.com", "hwcdn.net",
        "llnwd.net", "llnwi.net", "footprint.net", "incapdns.net",
        "impervadns.net", "azureedge.net", "azurefd.net", "trafficmanager.net",
        "msedge.net", "msecnd.net", "a-msedge.net", "s-msedge.net", "dual-s-msedge.net",
        "l.google.com", "1e100.net", "gvt1.com", "gvt2.com",
        "fbcdn.net", "cdninstagram.com", "vk-cdn.net",
        "alicdn.com", "kunluncan.com", "qcloudcdn.com",
        "ddos-guard.net", "qrator.net", "cdngc.net", "bytefcdn.com",
        "jsdelivr.net", "unpkg.com"
    )

    internal fun isKnownCdnCnameTarget(domain: String): Boolean {
        val norm = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (norm.isEmpty()) return false
        return KNOWN_CDN_CNAME_SUFFIXES.any { suffix -> norm == suffix || norm.endsWith(".$suffix") }
    }

    private fun baseDomain(domain: String?): String? {
        val norm = domain?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT).orEmpty()
        if (norm.isEmpty()) return null
        val labels = norm.split('.')
        if (labels.size < 2 || labels.any { it.isEmpty() }) return null
        val last = labels.last()
        val secondLast = labels[labels.size - 2]
        return if (labels.size >= 3 && last.length == 2 && secondLast in COMMON_SECOND_LEVEL_PUB_LABELS) {
            labels.subList(labels.size - 3, labels.size).joinToString(".")
        } else {
            "$secondLast.$last"
        }
    }

    internal fun isSameBaseDomain(queryDomain: String?, cname: String): Boolean {
        val qBase = baseDomain(queryDomain) ?: return false
        val cBase = baseDomain(cname) ?: return false
        return qBase == cBase
    }

    internal fun decideDomain(
        domain: String?,
        callingMessengerPackages: Set<String>,
        allowlistEnabled: Boolean,
        aiEnabled: Boolean,
        isAllowlisted: (String) -> Boolean,
        quickAiCheck: ((String) -> Boolean?)? = null,
        isLocalBlocklisted: (String) -> Boolean = { false },
        isSessionBlocked: (String) -> Boolean = { false },
        isTemporarilyBypassed: (String) -> Boolean = { false }
    ): Decision {
        if (domain.isNullOrBlank()) {
            return if (!allowlistEnabled && !aiEnabled) Decision.INACTIVE else Decision.INVALID
        }
        val trusted = TrustedMessengerDns.allowedForPackages(callingMessengerPackages, domain) ||
            isAllowlisted(domain)
        if (trusted) return Decision.ALLOWED
        if (allowlistEnabled) return Decision.BLOCKED
        if (isSessionBlocked(domain)) return Decision.BLOCKED_SESSION
        if (!isTemporarilyBypassed(domain) && isLocalBlocklisted(domain)) return Decision.BLOCKED_AI
        if (!aiEnabled) return Decision.INACTIVE
        if (isTemporarilyBypassed(domain)) return Decision.ALLOWED
        if (quickAiCheck != null) {
            val blocked = quickAiCheck(domain) ?: return Decision.NEEDS_AI_LOAD
            if (blocked) return Decision.BLOCKED_AI
        }
        return Decision.ALLOWED
    }

    /**
     * Non-blocking DNS policy check for the TUN reader hot path.
     * Checks allowlist, local blocklist, dynamic session blocklist, LRU cache, and warm ML weights
     * at the extreme VPN threshold without blocking.
     * Returns [Decision.NEEDS_AI_LOAD] ONLY when heavy ML weights are currently offloaded
     * and the domain is a cache miss, so the caller can wake weights on a worker thread.
     */
    fun decide(
        c: Context,
        req: PacketCodec.Request,
        callingMessengerPackages: Set<String> = emptySet(),
        precomputedDomain: String? = null,
        hasPrecomputedDomain: Boolean = false,
        precomputedHasAllowlist: Boolean? = null,
        precomputedAllowlistEnabled: Boolean? = null,
        precomputedAiEnabled: Boolean? = null,
        precomputedProfileKey: String? = null
    ): Decision {
        val hasAllowlist = precomputedHasAllowlist ?: (AllowlistUpdater.count(c) > 0)
        val allowlistEnabled = precomputedAllowlistEnabled ?: (Prefs.browserAllowlist(c) && hasAllowlist)
        val aiEnabled = precomputedAiEnabled ?: Prefs.aiPhishingProtection(c)
        val domain = if (hasPrecomputedDomain) precomputedDomain else PacketCodec.domain(req.request)
        if (domain == null) {
            return if (!allowlistEnabled && !aiEnabled) Decision.INACTIVE else Decision.INVALID
        }
        val decision = decideDomain(
            domain = domain,
            callingMessengerPackages = callingMessengerPackages,
            allowlistEnabled = allowlistEnabled,
            aiEnabled = aiEnabled,
            isAllowlisted = { hasAllowlist && AllowlistUpdater.contains(c, it) },
            isLocalBlocklisted = { d ->
                !AiPhishingStore.isUnavailable() && AiPhishingStore.getIfLoaded()?.isLocalBlocklisted(d) == true
            },
            isSessionBlocked = { DomainSessionPolicy.isSessionBlocked(it) },
            isTemporarilyBypassed = { DomainSessionPolicy.isTemporarilyBypassed(it) },
            quickAiCheck = { d ->
                if (AiPhishingStore.isUnavailable()) false
                else {
                    val classifier = AiPhishingStore.getIfLoaded() ?: return@decideDomain null
                    val profile = SensitivityProfile.fromKey(precomputedProfileKey ?: Prefs.aiSensitivityProfile(c))
                    val wasHot = classifier.isWeightsLoaded
                    val blocked = classifier.quickCheckDns(
                        d,
                        profile,
                        minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD,
                        inferOnMiss = false
                    ) ?: return@decideDomain null
                    if (wasHot) AiPhishingStore.touchActivity(c)
                    blocked
                }
            }
        )
        if (decision == Decision.ALLOWED && aiEnabled && AiPhishingStore.isWeightsLoaded()) {
            AiPhishingStore.touchActivity(c)
        }
        return decision
    }

    /**
     * Worker-thread completion path when [decide] returned [Decision.NEEDS_AI_LOAD].
     * Wakes heavy ML weights on demand, arms the idle auto-offload timer, and scores the domain.
     */
    fun decideBlocking(
        c: Context,
        req: PacketCodec.Request,
        callingMessengerPackages: Set<String> = emptySet(),
        precomputedDomain: String? = null,
        hasPrecomputedDomain: Boolean = false,
        precomputedHasAllowlist: Boolean? = null,
        precomputedAllowlistEnabled: Boolean? = null,
        precomputedAiEnabled: Boolean? = null,
        precomputedProfileKey: String? = null
    ): Decision {
        val hasAllowlist = precomputedHasAllowlist ?: (AllowlistUpdater.count(c) > 0)
        val allowlistEnabled = precomputedAllowlistEnabled ?: (Prefs.browserAllowlist(c) && hasAllowlist)
        // Always check live AI preference on worker thread so disabling AI takes effect immediately.
        val aiEnabled = Prefs.aiPhishingProtection(c)
        val domain = if (hasPrecomputedDomain) precomputedDomain else PacketCodec.domain(req.request)
        if (domain == null) {
            return if (!allowlistEnabled && !aiEnabled) Decision.INACTIVE else Decision.INVALID
        }
        return decideDomain(
            domain = domain,
            callingMessengerPackages = callingMessengerPackages,
            allowlistEnabled = allowlistEnabled,
            aiEnabled = aiEnabled,
            isAllowlisted = { hasAllowlist && AllowlistUpdater.contains(c, it) },
            isLocalBlocklisted = { d ->
                !AiPhishingStore.isUnavailable() && AiPhishingStore.ensureReady(c)?.isLocalBlocklisted(d) == true
            },
            isSessionBlocked = { DomainSessionPolicy.isSessionBlocked(it) },
            isTemporarilyBypassed = { DomainSessionPolicy.isTemporarilyBypassed(it) },
            quickAiCheck = { d ->
                val classifier = AiPhishingStore.ensureLoaded(c)
                val profile = SensitivityProfile.fromKey(precomputedProfileKey ?: Prefs.aiSensitivityProfile(c))
                classifier != null && classifier.shouldBlockDns(
                    d,
                    profile,
                    minThreshold = PhishingDomainClassifier.VPN_EXTREME_THRESHOLD
                )
            }
        )
    }

    /**
     * Checks CNAME targets from a DNS response before writing back to TUN.
     * Respects allowlisted CNAMEs, same-base-domain CNAMEs, and known CDN edge suffixes;
     * blocks blocklisted CNAMEs unconditionally; applies strict AI phishing checks only to
     * cross-domain non-CDN CNAMEs when the queried domain itself is not allowlisted.
     */
    internal fun decideCnamesDetailed(
        cnames: List<String>,
        queryAllowlisted: Boolean,
        isAllowlisted: (String) -> Boolean,
        isBlocklisted: (String) -> Boolean,
        isAiBlocked: ((String) -> Boolean?)? = null,
        queryDomain: String? = null,
        isKnownCdn: (String) -> Boolean = ::isKnownCdnCnameTarget
    ): ResponseDecision {
        var needsAi = false
        for (raw in cnames) {
            val cname = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (cname.isEmpty() || isAllowlisted(cname)) continue
            if (isBlocklisted(cname)) return ResponseDecision(Decision.BLOCKED_AI, cname)
            if (!queryAllowlisted && isAiBlocked != null &&
                !isSameBaseDomain(queryDomain, cname) && !isKnownCdn(cname)) {
                when (isAiBlocked(cname)) {
                    true -> return ResponseDecision(Decision.BLOCKED_AI, cname)
                    null -> needsAi = true
                    false -> Unit
                }
            }
        }
        return ResponseDecision(if (needsAi) Decision.NEEDS_AI_LOAD else Decision.ALLOWED)
    }

    internal fun decideCnames(
        cnames: List<String>,
        queryAllowlisted: Boolean,
        isAllowlisted: (String) -> Boolean,
        isBlocklisted: (String) -> Boolean,
        isAiBlocked: ((String) -> Boolean?)? = null,
        queryDomain: String? = null,
        isKnownCdn: (String) -> Boolean = ::isKnownCdnCnameTarget
    ): Decision = decideCnamesDetailed(
        cnames = cnames,
        queryAllowlisted = queryAllowlisted,
        isAllowlisted = isAllowlisted,
        isBlocklisted = isBlocklisted,
        isAiBlocked = isAiBlocked,
        queryDomain = queryDomain,
        isKnownCdn = isKnownCdn
    ).decision

    internal fun decideResponseDetailed(
        c: Context,
        req: PacketCodec.Request,
        responseDns: ByteArray,
        callingMessengerPackages: Set<String>,
        allowBlockingAi: Boolean
    ): ResponseDecision {
        val cnames = PacketCodec.cnameTargets(responseDns)
        if (cnames.isEmpty()) return ResponseDecision(Decision.ALLOWED)
        val hasAllowlist = AllowlistUpdater.count(c) > 0
        val isAllowlisted: (String) -> Boolean = { d ->
            TrustedMessengerDns.allowedForPackages(callingMessengerPackages, d) ||
                (hasAllowlist && AllowlistUpdater.contains(c, d))
        }
        val queryDomain = PacketCodec.domain(req.request)
        val queryAllowlisted = queryDomain != null && isAllowlisted(queryDomain)
        val aiEnabled = Prefs.aiPhishingProtection(c) && !AiPhishingStore.isUnavailable()
        val classifier = AiPhishingStore.getIfLoaded() ?: if (allowBlockingAi && aiEnabled) {
            AiPhishingStore.ensureReady(c)
        } else {
            null
        }
        if (classifier == null) {
            for (raw in cnames) {
                val cname = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
                if (cname.isEmpty() || isAllowlisted(cname)) continue
                if (DomainSessionPolicy.isSessionBlocked(cname)) {
                    return ResponseDecision(Decision.BLOCKED_AI, cname)
                }
            }
            return ResponseDecision(if (aiEnabled && !allowBlockingAi) Decision.NEEDS_AI_LOAD else Decision.ALLOWED)
        }
        return decideCnamesDetailed(
            cnames = cnames,
            queryAllowlisted = queryAllowlisted,
            isAllowlisted = isAllowlisted,
            isBlocklisted = { cname ->
                DomainSessionPolicy.isSessionBlocked(cname) ||
                    (!DomainSessionPolicy.isTemporarilyBypassed(cname) && classifier.isLocalBlocklisted(cname))
            },
            isAiBlocked = if (aiEnabled) {
                { d ->
                    if (DomainSessionPolicy.isTemporarilyBypassed(d)) {
                        false
                    } else {
                        val wasHot = classifier.isWeightsLoaded
                        val blocked = if (allowBlockingAi) {
                            val loaded = AiPhishingStore.ensureLoaded(c)
                            loaded != null && loaded.shouldBlockCnameDns(d)
                        } else {
                            classifier.quickCheckCnameDns(d)
                        }
                        if (wasHot && classifier.isWeightsLoaded) AiPhishingStore.touchActivity(c)
                        blocked
                    }
                }
            } else null,
            queryDomain = queryDomain
        )
    }
}
