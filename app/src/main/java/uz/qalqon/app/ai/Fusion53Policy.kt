package uz.qalqon.app.ai

import java.io.InputStream
import java.net.IDN
import java.util.Locale

/**
 * Pure-JVM 1:1 port of `fusion5_3/policy.py`:
 * - Exact-host verified `*.onelink.me` allowlist (`onelink_allowlist_v5_3.json`)
 * - 3-tier PaaS risk policy (`infra_taxonomy_v5_3.json`: `paas_low_abuse`, `paas_med_abuse`, `paas_high_abuse`, `cdn_clean`)
 * - Calibrated per-tier PaaS `ALLOW` floors (`strict` / `balance` / `minimal`)
 * - Hardened rules R1–R4 + `explicit_brand_or_gov_escalation` + split audio/dev guards (never suppresses `ml_threshold`)
 */
internal class Fusion53Policy private constructor(
    private val thresholds: ThresholdConfig,
    private val pureTransitCdnSuffixes: Set<String>,
    private val abusedMultitenantPaasSuffixes: Set<String>,
    private val paasLowAbuseSuffixes: Set<String>,
    private val paasHighAbuseSuffixes: Set<String>,
    private val paasMedAbuseSuffixes: Set<String>,
    private val mobileRedirectorSuffixes: Set<String>,
    private val verifiedOnelinkAllowlist: Set<String>,
    private val policyBrands: BrandAndLureAnalyzer,
    private val psl: PslParser
) {
    enum class Action {
        ALLOW,
        WARN,
        BLOCK
    }

    data class Decision(
        val domain: String,
        val isValid: Boolean = true,
        val rejectionReason: String = "",
        val tier: String,
        val matchedSuffix: String,
        val score: Double,
        val mode: String,
        val reputationState: String,
        val explicitBrandOrGovFlag: Boolean,
        val blockThreshold: Double,
        val action: Action,
        val reason: String
    )

    val verifiedOnelinkCount: Int get() = verifiedOnelinkAllowlist.size

    fun resolveTier(domain: String): Pair<String, String> {
        val host = normalizeHost(domain)
        if (host in verifiedOnelinkAllowlist) {
            return "verified_onelink" to "onelink.me"
        }
        val pureHit = matchSuffix(host, pureTransitCdnSuffixes)
        if (pureHit.isNotEmpty()) {
            return "cdn_clean" to pureHit
        }
        val abusedHit = matchSuffix(host, abusedMultitenantPaasSuffixes)
        if (abusedHit.isNotEmpty()) {
            return when (abusedHit) {
                in paasLowAbuseSuffixes -> "paas_low_abuse" to abusedHit
                in paasHighAbuseSuffixes -> "paas_high_abuse" to abusedHit
                else -> "paas_med_abuse" to abusedHit
            }
        }
        val mobileHit = matchSuffix(host, mobileRedirectorSuffixes)
        if (mobileHit.isNotEmpty()) {
            return "mobile_redirectors" to mobileHit
        }
        return "regular" to ""
    }

    fun isPaasGateActive(tier: String): Boolean =
        tier.startsWith("paas_") || tier == "verified_onelink"

    fun evaluate(
        domain: String,
        score: Double,
        mode: String = "balance",
        reputationState: String = "UNKNOWN",
        explicitBrandOrGovFlag: Boolean = false,
        brdExactUzInSldUnofficial: Boolean? = null
    ): Decision {
        require(mode in VALID_MODES) { "mode must be one of $VALID_MODES, got $mode" }
        val profile = modeToProfile(mode)
        val modeThr = thresholds.thresholdFor(profile)
        val tLow = thresholds.tLow
        val rep = reputationState.uppercase(Locale.ROOT)
        val host = normalizeHost(domain)
        val normForTier = BrandAndLureAnalyzer.normalizeDomain(if (host.isNotEmpty()) host else domain)
        if (!normForTier.isValid) {
            return Decision(
                domain = domain,
                isValid = false,
                rejectionReason = normForTier.rejectionReason,
                tier = "invalid_or_reserved",
                matchedSuffix = "",
                score = 0.0,
                mode = mode,
                reputationState = rep,
                explicitBrandOrGovFlag = false,
                blockThreshold = modeThr,
                action = if (rep == "MALICIOUS") Action.BLOCK else Action.ALLOW,
                reason = if (rep == "MALICIOUS") "reputation_malicious" else "invalid_domain:${normForTier.rejectionReason}"
            )
        }
        val canonHost = normForTier.asciiFqdn
        val (tier, matched) = resolveTier(canonHost)

        var blockThr = modeThr
        var action: Action
        var reason: String

        when {
            tier == "verified_onelink" -> {
                if (rep == "MALICIOUS") {
                    action = Action.BLOCK
                    reason = "reputation_malicious"
                } else {
                    action = Action.ALLOW
                    reason = "verified_onelink_allowlist"
                }
            }

            tier == "cdn_clean" -> {
                blockThr = CDN_BLOCK_THR
                action = when {
                    score >= CDN_BLOCK_THR -> {
                        reason = "cdn_clean_high_ml_block"
                        Action.BLOCK
                    }
                    score >= CDN_WARN_THR -> {
                        reason = "cdn_clean_warn"
                        Action.WARN
                    }
                    else -> {
                        reason = "allow"
                        Action.ALLOW
                    }
                }
            }

            tier.startsWith("paas_") || tier == "mobile_redirectors" -> {
                if (rep == "MALICIOUS") {
                    action = Action.BLOCK
                    blockThr = modeThr
                    reason = "reputation_malicious"
                } else if (rep == "TRUSTED") {
                    action = Action.ALLOW
                    blockThr = modeThr
                    reason = "reputation_trusted"
                } else {
                    blockThr = when (tier) {
                        "paas_low_abuse" -> minOf(0.95, modeThr + 0.08)
                        "paas_high_abuse" -> maxOf(tLow, modeThr - 0.04)
                        else -> modeThr
                    }
                    if (score >= blockThr) {
                        action = Action.BLOCK
                        reason = "ml_threshold"
                    } else {
                        action = Action.WARN
                        reason = "paas_warn_floor"
                    }

                    val hostPrefix = extractHostPrefix(canonHost, matched)
                    val isVotingLure = hasUzRuVotingLure(hostPrefix)
                    val isTgPremScam = hasTgPremiumScam(hostPrefix)
                    val isScamBot = hasScamBotCompound(hostPrefix)
                    val anyLure = isVotingLure || isTgPremScam || isScamBot
                    val isBareSingleAlphaOnelink = matched == "onelink.me" &&
                        '.' !in hostPrefix && '-' !in hostPrefix && '_' !in hostPrefix &&
                        isAllUnicodeLetters(hostPrefix) &&
                        !anyLure

                    if (explicitBrandOrGovFlag && score >= EXPLICIT_BRAND_ESCALATION_MIN_SCORE && !isBareSingleAlphaOnelink) {
                        action = Action.BLOCK
                        blockThr = minOf(blockThr, EXPLICIT_BRAND_ESCALATION_MIN_SCORE)
                        reason = "explicit_brand_or_gov_escalation"
                    } else if (action != Action.BLOCK) {
                        if (
                            (tier == "paas_high_abuse" || tier == "paas_med_abuse" || tier == "mobile_redirectors") &&
                            score >= PAAS_VOTING_SCAM_MIN_SCORE &&
                            isVotingLure
                        ) {
                            action = Action.BLOCK
                            blockThr = minOf(blockThr, PAAS_VOTING_SCAM_MIN_SCORE)
                            reason = "paas_voting_scam_block"
                        } else if (
                            (tier == "paas_med_abuse" || tier == "paas_high_abuse" || tier == "mobile_redirectors") &&
                            score >= PAAS_TG_PREMIUM_MIN_SCORE &&
                            isTgPremScam
                        ) {
                            action = Action.BLOCK
                            blockThr = minOf(blockThr, PAAS_TG_PREMIUM_MIN_SCORE)
                            reason = "paas_tg_premium_scam_block"
                        } else if (
                            (tier == "paas_med_abuse" || tier == "paas_high_abuse") &&
                            score >= PAAS_SCAM_BOT_MIN_SCORE &&
                            isScamBot
                        ) {
                            action = Action.BLOCK
                            blockThr = minOf(blockThr, PAAS_SCAM_BOT_MIN_SCORE)
                            reason = "paas_scam_bot_high_ml_block"
                        }
                    }

                    if (action == Action.WARN && !explicitBrandOrGovFlag && !anyLure) {
                        val allowFloor = thresholds.paasAllowFloors[mode]?.get(tier)
                            ?: DEFAULT_PAAS_ALLOW_FLOORS[mode]?.get(tier)
                            ?: 0.0
                        if (allowFloor > 0.0 && score < allowFloor) {
                            action = Action.ALLOW
                            reason = "paas_low_score_allow"
                        }
                    }
                }
            }

            else -> {
                blockThr = modeThr
                when {
                    score >= modeThr -> {
                        action = Action.BLOCK
                        reason = "ml_threshold"
                    }
                    score >= tLow -> {
                        action = Action.WARN
                        reason = "ml_warn"
                    }
                    else -> {
                        action = Action.ALLOW
                        reason = "allow"
                    }
                }

                if (rep != "TRUSTED" && action != Action.BLOCK) {
                    val pslRes = psl.parse(canonHost)
                    if (!policyBrands.isOfficialDomain(canonHost, pslRes)) {
                        if (hasSensitiveSubdomain(pslRes.sub)) {
                            val exactUzHit = brdExactUzInSldUnofficial ?: run {
                                val bvec = policyBrands.analyze(normForTier, pslRes, 0.0).brandFeatures
                                bvec[UZ_EXACT_SLD_IDX] > 0.5 || bvec[UZ_EXACT_SUB_IDX] > 0.5
                            }
                            if (exactUzHit) {
                                action = Action.BLOCK
                                reason = "uz_brand_exact_sensitive_sub_block"
                            }
                        }
                        if (
                            action != Action.BLOCK &&
                            (pslRes.sld.startsWith("xn--") || pslRes.suffix in CHEAP_HIGH_ABUSE_TLDS)
                        ) {
                            val bodyRaw = if (pslRes.sub.isNotEmpty()) "${pslRes.sub}.${pslRes.sld}" else pslRes.sld
                            val bodyDecoded = decodeIdnaText(bodyRaw)
                            if (score >= REGULAR_VOTING_SCAM_MIN_SCORE && hasUzRuVotingLure(bodyDecoded)) {
                                action = Action.BLOCK
                                blockThr = minOf(blockThr, REGULAR_VOTING_SCAM_MIN_SCORE)
                                reason = "regular_idn_or_cheap_voting_scam_block"
                            } else if (score >= REGULAR_TG_PREMIUM_MIN_SCORE && hasTgPremiumScam(bodyDecoded)) {
                                action = Action.BLOCK
                                blockThr = minOf(blockThr, REGULAR_TG_PREMIUM_MIN_SCORE)
                                reason = "regular_idn_or_cheap_tg_premium_block"
                            }
                        }
                    }
                }
            }
        }

        return Decision(
            domain = domain,
            isValid = true,
            rejectionReason = "",
            tier = tier,
            matchedSuffix = matched,
            score = score,
            mode = mode,
            reputationState = rep,
            explicitBrandOrGovFlag = explicitBrandOrGovFlag,
            blockThreshold = blockThr,
            action = action,
            reason = reason
        )
    }

    companion object {
        const val CDN_BLOCK_THR = 0.98
        const val CDN_WARN_THR = 0.90
        const val PAAS_VOTING_SCAM_MIN_SCORE = 0.20
        const val PAAS_SCAM_BOT_MIN_SCORE = 0.45
        const val PAAS_TG_PREMIUM_MIN_SCORE = 0.30
        const val REGULAR_VOTING_SCAM_MIN_SCORE = 0.25
        const val REGULAR_TG_PREMIUM_MIN_SCORE = 0.30
        const val EXPLICIT_BRAND_ESCALATION_MIN_SCORE = 0.55

        private const val UZ_EXACT_SLD_IDX = 7
        private const val UZ_EXACT_SUB_IDX = 8
        private val VALID_MODES = setOf("minimal", "balance", "strict")

        val POLICY_RULE_BLOCK_REASONS: Set<String> = setOf(
            "uz_brand_exact_sensitive_sub_block",
            "explicit_brand_or_gov_escalation",
            "paas_voting_scam_block",
            "paas_tg_premium_scam_block",
            "paas_scam_bot_high_ml_block",
            "regular_idn_or_cheap_voting_scam_block",
            "regular_idn_or_cheap_tg_premium_block"
        )

        val DEFAULT_PAAS_ALLOW_FLOORS: Map<String, Map<String, Double>> = mapOf(
            "strict" to mapOf(
                "paas_low_abuse" to 0.0,
                "paas_med_abuse" to 0.0,
                "paas_high_abuse" to 0.0
            ),
            "balance" to mapOf(
                "paas_low_abuse" to 0.20,
                "paas_med_abuse" to 0.12,
                "paas_high_abuse" to 0.0
            ),
            "minimal" to mapOf(
                "paas_low_abuse" to 0.25,
                "paas_med_abuse" to 0.18,
                "paas_high_abuse" to 0.08
            )
        )

        private val SENSITIVE_AUTH_PAY_SUBDOMAINS: Set<String> = setOf(
            "pay", "oplata", "tolov", "kassa", "billing", "card",
            "login", "auth", "verify", "cabinet", "secure", "lk",
            "client", "wallet", "credit", "kredit"
        )

        private val CHEAP_HIGH_ABUSE_TLDS: Set<String> = setOf(
            "xyz", "top", "click", "site", "online", "icu", "sbs",
            "cyou", "cfd", "buzz", "shop", "pro", "vip", "today"
        )

        private val BENIGN_AUDIO_MEDIA_GUARD: Set<String> = setOf(
            "tts", "podcast", "studio", "radio", "music", "audio", "speech",
            "lyrics", "synth", "acoustic", "fm"
        )

        private val BENIGN_DEV_TEMPLATE_GUARD: Set<String> = setOf(
            "demo", "tutorial", "template", "clone", "example", "starter",
            "test", "portfolio", "docs", "sandbox", "boilerplate", "playground", "widget"
        )

        private val BENIGN_DEV_MEDIA_GUARD: Set<String> = BENIGN_AUDIO_MEDIA_GUARD + BENIGN_DEV_TEMPLATE_GUARD

        private val VOTING_HIGH_PRECISION_COMPACT = arrayOf(
            "golosui", "golosuy", "progolos", "golosovan", "uzgolos",
            "ovozber", "ovozing", "ovozlar", "ovozqollab", "ovozuchun",
            "tanlovovoz", "ovoztanlov", "fotogolos", "golosfoto",
            "konkursgolos", "goloskonkurs", "tggolos", "tgvote",
            "uzvote", "voteuz", "golosbot", "ovozbot", "votebot",
            "golosza", "ovozza",
            "голосуй", "проголос", "овозбер", "танлововоз",
            "голосование", "овозбериш", "проголосовать", "овозингиз"
        )

        private val VOTING_STEM_PREFIXES = arrayOf(
            "golos", "ovoz", "vote", "voting", "голос", "проголос", "овоз"
        )

        private val VOTING_STRONG_SCAM_CONTEXT: Set<String> = setOf(
            "doch", "qiz", "qizim", "qizimga", "singlim", "singlimga", "jiyan", "jiyanim", "jiyanimga",
            "nabiram", "dugonam", "dugonamga", "sinfdosh", "plemyan", "plemyannica", "plemyannicu",
            "vnuchku", "sestru", "syna", "rebenka", "malisha", "uchastnik", "ishtirokchi",
            "ber", "bering", "berish", "beriw", "podderzhi", "qollab", "qollaw", "muhim",
            "конкурс", "танлов", "дочь", "қизим", "қизимга", "синглим", "синглимга", "жиян", "жияним",
            "боғча", "расм", "финал", "участник", "иштирокчи", "поддержи", "бериш", "муҳим",
            "сына", "ребенка", "рисунок"
        )

        private val VOTING_WEAK_SCAM_CONTEXT: Set<String> = setOf(
            "uz", "uzb", "tg", "telegram", "konkurs", "tanlov", "tanlovi",
            "foto", "rasm", "bolalar", "deti", "kids", "mahalla", "bot", "priz",
            "уз", "тг", "фото", "болалар", "дети", "приз"
        )

        private val SCAM_BOT_STRONG_UZ_RU_RE = Regex(
            "(?<![a-z])(" +
                "aksiya|yutuq|sovga|kredit|oplata|tolov|golos|ovoz|" +
                "nafaqa|subsidiya|keshbek|mikroqarz|priz|podarok" +
                ")[-_]?bot(?![a-z])"
        )

        private val SCAM_BOT_GENERIC_EN_RE = Regex(
            "(?<![a-z])(" +
                "promo|bonus|prize|gift|giveaway|credit|cash|pay|verify|auth" +
                ")[-_]?bot(?![a-z])"
        )

        private val UZ_RU_SCAM_CONTEXT_TOKENS: Set<String> = setOf(
            "uz", "uzb", "ozb", "uzbek", "tg", "ovoz", "golos", "yordam", "pul", "sovga",
            "yutuq", "nafaqa", "subsidiya", "keshbek", "mikroqarz", "bepul", "tekin", "darom",
            "podarok", "vyplata", "posobie", "уз", "тг"
        )

        private val TG_TOKENS: Set<String> = setOf("tg", "telegram", "тг", "телеграм")
        private val TG_PREM_TOKENS: Set<String> = setOf(
            "prem", "premium", "stars", "zvezd", "zvezdy", "yulduz", "премиум", "прем", "звезд", "юлдуз"
        )
        private val TG_STRONG_UZ_RU_LURES: Set<String> = setOf(
            "bepul", "tekin", "tekinga", "sovga", "sovgha", "podarok", "besplat",
            "besplatno", "besplatnaya", "besplatnyy", "razdacha", "darom", "olish", "oliw",
            "poluchi", "poluchit", "faollashtir", "aktivaciya",
            "бепул", "текин", "совға", "подарок", "бесплат", "бесплатно", "бесплатный",
            "даром", "раздача", "получи"
        )
        private val TG_GENERIC_EN_LURES: Set<String> = setOf(
            "free", "gift", "claim", "bonus", "giveaway", "aktiv"
        )
        private val TG_PREM_COMPACT = arrayOf(
            "tgprem", "tggift", "tgstars", "telegramprem", "freepremium",
            "bepulprem", "tekinprem", "tgprembepul", "tgpremgift"
        )
        private val TG_PREM_STRONG_COMPACT = arrayOf(
            "tgprembepul", "tgpremfree", "bepultgprem", "tekinprem", "tgpremgift"
        )

        private val SEP_RE = Regex("[-_.\\s]+")
        private val L33T_0_RE = Regex("(?<=[a-z])0|0(?=[a-z])")
        private val L33T_3_RE = Regex("(?<=[a-z])3|3(?=[a-z])")
        private val L33T_1_RE = Regex("(?<=[a-z])1|1(?=[a-z])")
        private val SUB_SPLIT_RE = Regex("[.-]+")

        private fun modeToProfile(mode: String): SensitivityProfile = when (mode) {
            "minimal" -> SensitivityProfile.STRICT
            "strict" -> SensitivityProfile.DEFAULT
            else -> SensitivityProfile.BALANCED
        }

        private fun normalizeHost(domain: String): String {
            var host = domain.trim().lowercase(Locale.ROOT)
            val schemeIdx = host.indexOf("://")
            if (schemeIdx >= 0) {
                host = host.substring(schemeIdx + 3)
            }
            host = host.substringBefore('/').substringBefore('?').substringBefore('#')
            return host.trimEnd('.')
        }

        private fun matchSuffix(host: String, suffixes: Set<String>): String {
            if (host.isEmpty() || suffixes.isEmpty()) return ""
            if (host in suffixes) return host
            var idx = host.indexOf('.')
            while (idx >= 0) {
                val tail = host.substring(idx + 1)
                if (tail in suffixes) return tail
                idx = host.indexOf('.', idx + 1)
            }
            return ""
        }

        internal fun decodeIdnaText(text: String): String {
            val labels = text.split('.')
            val decoded = ArrayList<String>(labels.size)
            for (lbl in labels) {
                if (lbl.startsWith("xn--")) {
                    val uni = runCatching { IDN.toUnicode(lbl, IDN.ALLOW_UNASSIGNED) }.getOrNull()
                    if (uni != null) {
                        decoded.add(uni)
                        continue
                    }
                }
                decoded.add(lbl)
            }
            return decoded.joinToString(".")
        }

        internal fun extractHostPrefix(domain: String, matchedSuffix: String): String {
            val d = domain.lowercase(Locale.ROOT).trim('.')
            val suf = "." + matchedSuffix.lowercase(Locale.ROOT).trim('.')
            val prefix = if (matchedSuffix.isNotEmpty() && d.endsWith(suf)) {
                d.substring(0, d.length - suf.length)
            } else {
                d.substringBefore('.')
            }
            return decodeIdnaText(prefix)
        }

        private fun normalizeL33tCompact(prefix: String): String {
            var s = SEP_RE.replace(prefix.lowercase(Locale.ROOT), "")
            s = L33T_0_RE.replace(s, "o")
            s = L33T_3_RE.replace(s, "e")
            s = L33T_1_RE.replace(s, "i")
            return s
        }

        private fun isAllUnicodeLetters(s: String): Boolean {
            if (s.isEmpty()) return false
            var i = 0
            while (i < s.length) {
                val cp = s.codePointAt(i)
                if (!Character.isLetter(cp)) return false
                i += Character.charCount(cp)
            }
            return true
        }

        private fun tokenizePrefix(prefix: String): Set<String> {
            val lowered = prefix.lowercase(Locale.ROOT).replace("ß", "ss")
            val tokens = HashSet<String>(8)
            val sb = StringBuilder()
            var i = 0
            while (i < lowered.length) {
                val cp = lowered.codePointAt(i)
                if (Character.isLetter(cp)) {
                    sb.appendCodePoint(cp)
                } else if (sb.isNotEmpty()) {
                    tokens.add(sb.toString())
                    sb.setLength(0)
                }
                i += Character.charCount(cp)
            }
            if (sb.isNotEmpty()) tokens.add(sb.toString())
            return tokens
        }

        internal fun hasUzRuVotingLure(hostPrefix: String): Boolean {
            val tokens = tokenizePrefix(hostPrefix)
            val compact = normalizeL33tCompact(hostPrefix)
            if (VOTING_HIGH_PRECISION_COMPACT.any { it in compact }) return true
            val hasVoteStem = tokens.any { t -> VOTING_STEM_PREFIXES.any { t.startsWith(it) } }
            if (!hasVoteStem) return false
            if (tokens.any { it in VOTING_STRONG_SCAM_CONTEXT }) return true
            if (tokens.any { it in BENIGN_AUDIO_MEDIA_GUARD }) return false
            return tokens.any { it in VOTING_WEAK_SCAM_CONTEXT }
        }

        internal fun hasScamBotCompound(hostPrefix: String): Boolean {
            val tokens = tokenizePrefix(hostPrefix)
            if (tokens.any { it in BENIGN_AUDIO_MEDIA_GUARD }) return false
            val low = hostPrefix.lowercase(Locale.ROOT)
            if (SCAM_BOT_STRONG_UZ_RU_RE.containsMatchIn(low)) return true
            if (SCAM_BOT_GENERIC_EN_RE.containsMatchIn(low)) {
                if (tokens.any { it in BENIGN_DEV_TEMPLATE_GUARD } &&
                    tokens.none { it in UZ_RU_SCAM_CONTEXT_TOKENS }
                ) {
                    return false
                }
                return true
            }
            return false
        }

        internal fun hasTgPremiumScam(hostPrefix: String): Boolean {
            val tokens = tokenizePrefix(hostPrefix)
            val compact = normalizeL33tCompact(hostPrefix)
            if (TG_PREM_STRONG_COMPACT.any { it in compact }) return true
            val hasTg = tokens.any { it in TG_TOKENS || it.startsWith("tgprem") || it.startsWith("telegram") } ||
                TG_PREM_COMPACT.any { it in compact }
            val hasPrem = tokens.any {
                it in TG_PREM_TOKENS ||
                    it.startsWith("prem") || it.startsWith("прем") ||
                    it.startsWith("zvezd") || it.startsWith("звезд")
            } || ("prem" in compact || "stars" in compact || "zvezd" in compact || "yulduz" in compact)
            val hasStrongUzRuLure = tokens.any {
                it in TG_STRONG_UZ_RU_LURES ||
                    it.startsWith("besplat") || it.startsWith("бесплат") ||
                    it.startsWith("faollash") || it.startsWith("aktiv")
            }
            if (hasTg && hasPrem && hasStrongUzRuLure) return true
            if (hasPrem && hasStrongUzRuLure && tokens.any { it == "uz" || it == "uzb" || it == "уз" }) return true
            if (tokens.any { it in BENIGN_DEV_MEDIA_GUARD }) return false
            val hasGenLure = tokens.any { it in TG_GENERIC_EN_LURES }
            return hasTg && hasPrem && hasGenLure
        }

        private fun hasSensitiveSubdomain(subdomain: String): Boolean {
            if (subdomain.isEmpty()) return false
            for (tok in subdomain.lowercase(Locale.ROOT).split(SUB_SPLIT_RE)) {
                if (tok.isNotEmpty() && tok in SENSITIVE_AUTH_PAY_SUBDOMAINS) return true
            }
            return false
        }

        fun load(
            thresholds: ThresholdConfig,
            psl: PslParser,
            taxonomyInput: InputStream,
            onelinkAllowlistInput: InputStream,
            brandsYamlInput: InputStream
        ): Fusion53Policy {
            val pure = HashSet<String>(192)
            val abused = HashSet<String>(256)
            val low = HashSet<String>(16)
            val high = HashSet<String>(32)
            val med = HashSet<String>(256)
            val mobile = HashSet<String>(16)

            ModelJsonReader.openAutoDecompress(taxonomyInput).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    when (key) {
                        "pure_transit_cdn_suffixes" -> reader.readArray { pure.add(reader.readString()) }
                        "abused_multitenant_paas_suffixes" -> reader.readArray { abused.add(reader.readString()) }
                        "mobile_redirectors" -> reader.readArray { mobile.add(reader.readString()) }
                        "paas_risk_tiers" -> reader.readObject { tierKey ->
                            when (tierKey) {
                                "paas_low_abuse" -> reader.readArray { low.add(reader.readString()) }
                                "paas_high_abuse" -> reader.readArray { high.add(reader.readString()) }
                                "paas_med_abuse" -> reader.readArray { med.add(reader.readString()) }
                                "mobile_redirectors" -> reader.readArray { mobile.add(reader.readString()) }
                                else -> reader.skipValue()
                            }
                        }
                        else -> reader.skipValue()
                    }
                }
            }

            val allowHosts = HashSet<String>(16)
            ModelJsonReader.openAutoDecompress(onelinkAllowlistInput).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    if (key == "hosts") {
                        reader.readArray {
                            var h = ""
                            reader.readObject { field ->
                                if (field == "host") {
                                    h = reader.readString().trim().lowercase(Locale.ROOT)
                                } else {
                                    reader.skipValue()
                                }
                            }
                            if (h.isNotEmpty()) allowHosts.add(h)
                        }
                    } else {
                        reader.skipValue()
                    }
                }
            }

            val brands = BrandAndLureAnalyzer.loadYaml(brandsYamlInput)
            return Fusion53Policy(
                thresholds = thresholds,
                pureTransitCdnSuffixes = pure,
                abusedMultitenantPaasSuffixes = abused,
                paasLowAbuseSuffixes = low,
                paasHighAbuseSuffixes = high,
                paasMedAbuseSuffixes = med,
                mobileRedirectorSuffixes = mobile,
                verifiedOnelinkAllowlist = allowHosts,
                policyBrands = brands,
                psl = psl
            )
        }
    }
}
