package uz.qalqon.app.ai

import java.io.InputStream
import kotlin.math.sqrt

/**
 * Extracts the 22 offline FUSION-3 infrastructure features matching
 * `fusion3/infra_features.py` and `fusion3/taxonomy.py`.
 *
 * Pure JVM (no Android dependencies).
 */
internal class InfraFeatureExtractor private constructor(
    private val pureTransitCdnSuffixes: Set<String>,
    private val abusedMultitenantPaasSuffixes: Set<String>,
    private val exactServiceRoles: Set<String>,
    private val disguisedInfraPrefixes: Set<String>,
    private val techInfraTokens: Set<String>,
    private val strongPhishLureTokens: Set<String>,
    private val highAbuseTlds: Set<String>,
    private val infraExcludedTlds: Set<String>
) {
    fun isAbusedMultitenantPaas(parsed: PslParser.ParsedDomain): Boolean {
        val fqdn = parsed.fqdn
        if (fqdn.isEmpty()) return false
        if (parsed.suffix in abusedMultitenantPaasSuffixes) return true
        if (parsed.icannRegisteredDomain in abusedMultitenantPaasSuffixes) return true
        if (ABUSED_MULTI_LABEL_RE.containsMatchIn(fqdn)) return true
        return suffixTailMatches(fqdn, abusedMultitenantPaasSuffixes)
    }

    fun isPureTransitCdn(parsed: PslParser.ParsedDomain): Boolean {
        val fqdn = parsed.fqdn
        if (fqdn.isEmpty()) return false
        if (isAbusedMultitenantPaas(parsed)) return false
        if (parsed.suffix in pureTransitCdnSuffixes) return true
        if (parsed.icannRegisteredDomain in pureTransitCdnSuffixes) return true
        return suffixTailMatches(fqdn, pureTransitCdnSuffixes)
    }

    fun extract(
        norm: BrandAndLureAnalyzer.NormalizedDomain,
        parsed: PslParser.ParsedDomain,
        struct141: FloatArray
    ): FloatArray {
        val out = FloatArray(INFRA_FEATURE_COUNT)
        if (!norm.isValid || parsed.fqdn.isEmpty()) return out
        require(struct141.size >= PhishingDomainClassifier.FEATURE_COUNT) {
            "Expected ${PhishingDomainClassifier.FEATURE_COUNT} structure features, got ${struct141.size}"
        }

        val isTransitCdn = if (isPureTransitCdn(parsed)) 1.0 else 0.0
        val isPaas = if (isAbusedMultitenantPaas(parsed)) 1.0 else 0.0
        val isNonPaasPriv = if (parsed.isPrivateSuffix && isPaas == 0.0) 1.0 else 0.0

        val subLabels = parsed.subLabels
        val sld = parsed.sld
        val icannTld = if (parsed.icannSuffix.isNotEmpty()) parsed.icannSuffix.substringAfterLast('.') else ""
        val isMainstreamTld = if (!parsed.isPrivateSuffix && icannTld.isNotEmpty() && icannTld !in infraExcludedTlds) {
            1.0
        } else {
            0.0
        }
        val isHighAbuseTld = if (icannTld in highAbuseTlds) 1.0 else 0.0

        val isCdnProviderRootSld = isTransitCdn > 0.5 &&
            !parsed.isPrivateSuffix &&
            parsed.icannRegisteredDomain in pureTransitCdnSuffixes

        val tenantLabels = if (isCdnProviderRootSld) {
            subLabels
        } else if (sld.isNotEmpty()) {
            val list = ArrayList<String>(subLabels.size + 1)
            list.addAll(subLabels)
            list.add(sld)
            list
        } else {
            subLabels
        }
        val tenantLblCnt = tenantLabels.size.toDouble()

        var exactSvcCnt = 0
        for (lbl in subLabels) {
            if (isExactServiceLabel(lbl)) exactSvcCnt++
        }
        val leftmostExactSvc = if (subLabels.isNotEmpty() && isExactServiceLabel(subLabels[0])) 1.0 else 0.0

        var suspHyphenPrefix = 0.0
        for (lbl in tenantLabels) {
            if (hasSuspiciousServicePrefixHyphen(lbl)) {
                suspHyphenPrefix = 1.0
                break
            }
        }

        val sldParts = if (sld.isNotEmpty()) splitTokens(sld) else emptyList()
        val svcPrefixInSld = if (isCdnProviderRootSld) {
            0.0
        } else if (sldParts.size >= 2 && sldParts[0] in disguisedInfraPrefixes && '-' in sld) {
            1.0
        } else {
            0.0
        }

        var subTokenCount = 0
        var techCnt = 0
        var hasRegVer = 0.0
        for (lbl in subLabels) {
            for (tok in splitTokens(lbl)) {
                subTokenCount++
                val isRegion = REGION_TOKEN_RE.matches(tok)
                if (tok in techInfraTokens || isRegion) {
                    techCnt++
                }
                if (isRegion) {
                    hasRegVer = 1.0
                }
            }
        }
        val techRatio = techCnt.toDouble() / maxOf(subTokenCount, 1).toDouble()

        var hasEdgeCode = 0.0
        for (lbl in subLabels) {
            if (EDGE_CODE_LABEL_RE.matches(lbl)) {
                hasEdgeCode = 1.0
                break
            }
        }
        if (hasEdgeCode == 0.0 && isTransitCdn > 0.5 && sld.isNotEmpty() && EDGE_CODE_LABEL_RE.matches(sld)) {
            hasEdgeCode = 1.0
        }

        val lblReg = if (subLabels.size >= 2) {
            var sumL = 0.0
            for (lbl in subLabels) sumL += lbl.length.toDouble()
            val meanL = sumL / subLabels.size.toDouble()
            var varL = 0.0
            for (lbl in subLabels) {
                val d = lbl.length.toDouble() - meanL
                varL += d * d
            }
            val stdL = sqrt(varL / subLabels.size.toDouble())
            1.0 / (1.0 + stdL)
        } else {
            0.0
        }

        var tenantHyphMax = 0
        for (lbl in tenantLabels) {
            val h = lbl.count { it == '-' }
            if (h > tenantHyphMax) tenantHyphMax = h
        }

        val strongLureHits = HashSet<String>(8)
        for (lbl in tenantLabels) {
            for (tok in splitTokens(lbl)) {
                if (tok in strongPhishLureTokens) {
                    if (tok in SOLE_ALLOWABLE_AUTH_ROLES &&
                        subLabels.size == 1 &&
                        subLabels[0] == tok &&
                        sld !in strongPhishLureTokens
                    ) {
                        continue
                    }
                    strongLureHits.add(tok)
                }
            }
        }

        val effMlLure = if (isCdnProviderRootSld) {
            struct141[IDX_ML_LURE_IN_SUB].toDouble()
        } else {
            struct141[IDX_ML_LURE].toDouble()
        }
        val effMlLureSld = if (isCdnProviderRootSld) {
            0.0
        } else {
            struct141[IDX_ML_LURE_IN_SLD].toDouble()
        }
        val rawStrong = strongLureHits.size.toDouble()
        val sldIsCleanSingleWord = isTransitCdn == 0.0 &&
            struct141[IDX_SLD_HYPH].toDouble() == 0.0 &&
            sld.none { it in '0'..'9' }
        val strongLureCnt = if (rawStrong == 0.0 && effMlLure <= 1.0 && (
                (effMlLureSld == 0.0 && (leftmostExactSvc > 0.5 || isTransitCdn > 0.5)) ||
                    (leftmostExactSvc > 0.5 && sldIsCleanSingleWord)
                )
        ) {
            0.0
        } else {
            maxOf(rawStrong, effMlLure)
        }

        var brandConflict = if (
            struct141[IDX_BRD_UNOFF] > 0.0f ||
            struct141[IDX_BRD_SKEL] > 0.0f ||
            struct141[IDX_BRD_TYPO] > 0.5f
        ) {
            1.0
        } else {
            0.0
        }
        if (brandConflict > 0.5 &&
            isTransitCdn > 0.5 &&
            strongLureCnt == 0.0 &&
            effMlLureSld == 0.0 &&
            suspHyphenPrefix == 0.0 &&
            svcPrefixInSld == 0.0
        ) {
            brandConflict = 0.0
        }

        val cleanTenant = strongLureCnt == 0.0 &&
            brandConflict == 0.0 &&
            suspHyphenPrefix == 0.0 &&
            svcPrefixInSld == 0.0

        val transitXClean = if (isTransitCdn > 0.5 && cleanTenant) 1.0 else 0.0
        val hasCleanSvcStructure = leftmostExactSvc > 0.5 ||
            (exactSvcCnt >= 1 && (hasEdgeCode > 0.5 || hasRegVer > 0.5 || techRatio >= 0.4))
        val svcRoleXCleanIcann = if (
            !parsed.isPrivateSuffix &&
            isPaas == 0.0 &&
            hasCleanSvcStructure &&
            isMainstreamTld > 0.5 &&
            cleanTenant
        ) {
            1.0
        } else {
            0.0
        }

        val subEnt = struct141[IDX_SUB_ENT].toDouble()
        val maxLblEnt = struct141[IDX_MAX_LBL_ENT].toDouble()
        val sldHyph = struct141[IDX_SLD_HYPH].toDouble()

        val entXTransit = subEnt * isTransitCdn
        val entXAbused = maxLblEnt * (if (isPaas > 0.5 || isHighAbuseTld > 0.5) 1.0 else 0.0)
        val paasXLureOrBrand = isPaas * (
            if (strongLureCnt > 0.0 || brandConflict > 0.0 || suspHyphenPrefix > 0.0 || sldHyph >= 2.0) {
                1.0
            } else {
                0.0
            }
        )
        val subDepthXTech = minOf(subLabels.size, 6).toDouble() * techRatio

        out[0] = isTransitCdn.toFloat()
        out[1] = isPaas.toFloat()
        out[2] = isNonPaasPriv.toFloat()
        out[3] = tenantLblCnt.toFloat()
        out[4] = exactSvcCnt.toFloat()
        out[5] = leftmostExactSvc.toFloat()
        out[6] = suspHyphenPrefix.toFloat()
        out[7] = svcPrefixInSld.toFloat()
        out[8] = techCnt.toFloat()
        out[9] = techRatio.toFloat()
        out[10] = hasRegVer.toFloat()
        out[11] = hasEdgeCode.toFloat()
        out[12] = lblReg.toFloat()
        out[13] = tenantHyphMax.toFloat()
        out[14] = strongLureCnt.toFloat()
        out[15] = brandConflict.toFloat()
        out[16] = transitXClean.toFloat()
        out[17] = svcRoleXCleanIcann.toFloat()
        out[18] = entXTransit.toFloat()
        out[19] = entXAbused.toFloat()
        out[20] = paasXLureOrBrand.toFloat()
        out[21] = subDepthXTech.toFloat()
        return out
    }

    private fun isExactServiceLabel(label: String): Boolean {
        if (label in exactServiceRoles) return true
        val m = EXACT_ROLE_NUM_RE.matchEntire(label)
        if (m != null && m.groups[2] != null && m.groupValues[1] in exactServiceRoles) {
            return true
        }
        val parts = splitTokens(label)
        if (parts.size in 1..2 && parts.all { p ->
                p in exactServiceRoles || REGION_TOKEN_RE.matches(p) || p.all { it in '0'..'9' }
            }
        ) {
            return parts.any { it in exactServiceRoles }
        }
        return false
    }

    private fun hasSuspiciousServicePrefixHyphen(label: String): Boolean {
        val parts = splitTokens(label)
        if (parts.size < 2 || parts[0] !in disguisedInfraPrefixes) return false
        for (i in 1 until parts.size) {
            if (!BENIGN_HYPHEN_PART_RE.matches(parts[i])) {
                return true
            }
        }
        return false
    }

    private fun suffixTailMatches(fqdn: String, suffixSet: Set<String>): Boolean {
        if (fqdn.isEmpty()) return false
        if (fqdn in suffixSet) return true
        var idx = fqdn.indexOf('.')
        while (idx >= 0) {
            if (idx + 1 < fqdn.length && fqdn.substring(idx + 1) in suffixSet) {
                return true
            }
            idx = fqdn.indexOf('.', idx + 1)
        }
        return false
    }

    private fun splitTokens(text: String): List<String> {
        if (text.isEmpty()) return emptyList()
        val out = ArrayList<String>(4)
        var start = -1
        for (i in text.indices) {
            val c = text[i]
            if (c == '-' || c == '_') {
                if (start >= 0 && i > start) out.add(text.substring(start, i))
                start = -1
            } else if (start < 0) {
                start = i
            }
        }
        if (start >= 0 && text.length > start) out.add(text.substring(start))
        return out
    }

    companion object {
        const val ASSET_FILE_NAME = "infra_taxonomy.json"
        const val INFRA_FEATURE_COUNT = 22

        private const val IDX_SLD_HYPH = 69
        private const val IDX_SUB_ENT = 83
        private const val IDX_MAX_LBL_ENT = 84
        private const val IDX_BRD_UNOFF = 109
        private const val IDX_BRD_SKEL = 110
        private const val IDX_BRD_TYPO = 112
        private const val IDX_ML_LURE = 124
        private const val IDX_ML_LURE_IN_SLD = 126
        private const val IDX_ML_LURE_IN_SUB = 127

        private val ABUSED_MULTI_LABEL_RE = Regex(
            "(?:^|\\.)(?:s3(?:-[a-z0-9-]+)?\\.amazonaws\\.com|execute-api\\.[a-z0-9-]+\\.amazonaws\\.com|" +
                "lambda-url\\.[a-z0-9-]+\\.on\\.aws|[a-z0-9-]+\\.core\\.windows\\.net|" +
                "a\\.run\\.app|cloudfunctions\\.net|blogspot\\.[a-z.]+|webnode\\.[a-z.]+)$"
        )
        private val EXACT_ROLE_NUM_RE = Regex("^([a-z]+?)(\\d{1,2})?$")
        private val REGION_TOKEN_RE = Regex(
            "^(?:(?:us|eu|ap|sa|af|me|ca|cn)-(?:east|west|north|south|central|northeast|northwest|southeast|southwest)-\\d|" +
                "(?:us|eu|ap)(?:east|west|north|south|central)\\d?|" +
                "(?:fra|iad|lhr|cdg|ams|sin|nrt|hnd|sjc|lax|ord|dfw|atl|nyc|yyz|gru|syd|bom|hyd|icn|pek|pvg|hkg|dxb|waw|arn|dub|mad|mxp|zrh)\\d{1,2}|" +
                "v(?:[1-9]|1[0-9]|20))$"
        )
        private val EDGE_CODE_LABEL_RE = Regex(
            "^(?:[a-z]\\d{1,6}|dsc[a-z0-9]{1,3}|(?:wpc|wac|cs|shv|map|lh|yt|sc|cdn|srv|node|pop|edge)\\d{1,4}|" +
                "scontent-[a-z0-9-]+|edge-[a-z0-9-]+|dualstack|globalredir|v|" +
                "[0-9a-f]{24,64}|default[0-9a-f]{24,}|" +
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|" +
                "[a-z0-9-]+-(?:com|net|org|a))$"
        )
        private val BENIGN_HYPHEN_PART_RE = Regex(
            "^(?:v\\d{1,2}|\\d{1,4}|us|eu|ap|sa|af|me|ca|east|west|north|south|central|prod|prd|stg|dev|qa|beta|" +
                "ssl|tls|global|shared|dualstack|static|assets?|media|edge|cdn|api|ws|wss|auth|oauth|sso|shv|mini|star|" +
                "fra\\d*|iad\\d*|lhr\\d*|sjc\\d*|lax\\d*|sin\\d*|nrt\\d*|syd\\d*|xx|fna|a)$"
        )
        private val SOLE_ALLOWABLE_AUTH_ROLES = setOf(
            "auth", "oauth", "sso", "login", "signin", "accounts", "account", "verify", "update"
        )

        fun load(input: InputStream): InfraFeatureExtractor {
            val pureTransitCdnSuffixes = HashSet<String>(192)
            val abusedMultitenantPaasSuffixes = HashSet<String>(256)
            val exactServiceRoles = HashSet<String>(192)
            val disguisedInfraPrefixes = HashSet<String>(32)
            val techInfraTokens = HashSet<String>(192)
            val strongPhishLureTokens = HashSet<String>(128)
            val highAbuseTlds = HashSet<String>(64)
            val infraExcludedTlds = HashSet<String>(64)

            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    when (key) {
                        "pure_transit_cdn_suffixes" -> reader.readArray {
                            pureTransitCdnSuffixes.add(reader.readString())
                        }
                        "abused_multitenant_paas_suffixes" -> reader.readArray {
                            abusedMultitenantPaasSuffixes.add(reader.readString())
                        }
                        "exact_service_roles" -> reader.readArray {
                            exactServiceRoles.add(reader.readString())
                        }
                        "disguised_infra_prefixes" -> reader.readArray {
                            disguisedInfraPrefixes.add(reader.readString())
                        }
                        "tech_infra_tokens" -> reader.readArray {
                            techInfraTokens.add(reader.readString())
                        }
                        "strong_phish_lure_tokens" -> reader.readArray {
                            strongPhishLureTokens.add(reader.readString())
                        }
                        "high_abuse_tlds" -> reader.readArray {
                            highAbuseTlds.add(reader.readString())
                        }
                        "infra_excluded_tlds" -> reader.readArray {
                            infraExcludedTlds.add(reader.readString())
                        }
                        else -> reader.skipValue()
                    }
                }
            }

            check(pureTransitCdnSuffixes.isNotEmpty()) { "Missing pure_transit_cdn_suffixes in $ASSET_FILE_NAME" }
            check(abusedMultitenantPaasSuffixes.isNotEmpty()) { "Missing abused_multitenant_paas_suffixes in $ASSET_FILE_NAME" }
            check(exactServiceRoles.isNotEmpty()) { "Missing exact_service_roles in $ASSET_FILE_NAME" }
            check(disguisedInfraPrefixes.isNotEmpty()) { "Missing disguised_infra_prefixes in $ASSET_FILE_NAME" }
            check(techInfraTokens.isNotEmpty()) { "Missing tech_infra_tokens in $ASSET_FILE_NAME" }
            check(strongPhishLureTokens.isNotEmpty()) { "Missing strong_phish_lure_tokens in $ASSET_FILE_NAME" }
            check(highAbuseTlds.isNotEmpty()) { "Missing high_abuse_tlds in $ASSET_FILE_NAME" }
            check(infraExcludedTlds.isNotEmpty()) { "Missing infra_excluded_tlds in $ASSET_FILE_NAME" }

            return InfraFeatureExtractor(
                pureTransitCdnSuffixes = pureTransitCdnSuffixes,
                abusedMultitenantPaasSuffixes = abusedMultitenantPaasSuffixes,
                exactServiceRoles = exactServiceRoles,
                disguisedInfraPrefixes = disguisedInfraPrefixes,
                techInfraTokens = techInfraTokens,
                strongPhishLureTokens = strongPhishLureTokens,
                highAbuseTlds = highAbuseTlds,
                infraExcludedTlds = infraExcludedTlds
            )
        }
    }
}
