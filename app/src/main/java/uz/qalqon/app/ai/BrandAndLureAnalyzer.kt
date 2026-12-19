package uz.qalqon.app.ai

import java.io.InputStream
import java.net.IDN
import java.text.Normalizer
import java.util.Locale
import kotlin.math.abs

/**
 * Canonical domain normalizer + brand impersonation + multilingual lure & interaction engine
 * matching qalqon/normalize.py, qalqon/features/brand.py (20 features), and
 * qalqon/features/multilingual.py (23 features) for FUSION-3.
 */
internal class BrandAndLureAnalyzer private constructor(
    private val entries: List<BrandEntry>,
    private val allOfficialDomains: Set<String>,
    private val tokenToEntries: Map<String, List<BrandEntry>>,
    private val substrAliasToEntries: Map<String, List<BrandEntry>>,
    private val substrBuckets: HashMap<Int, Array<String>>,
    private val fuzzyAliasesByLen: Map<Int, List<FuzzyAlias>>
) {
    data class BrandEntry(
        val idx: Int,
        val name: String,
        val aliases: List<String>,
        val officialDomains: Set<String>,
        val isUz: Boolean,
        val boundaryOnly: Boolean,
        val boundaryAliases: Set<String>,
        val excludeSubstr: List<String>
    )

    private data class FuzzyAlias(
        val alias: String,
        val isUz: Boolean,
        val officialDomains: Set<String>,
        val charMask: Long,
        val excludeSubstr: List<String>,
        val brandName: String,
        val entryAliases: Set<String>
    )

    data class NormalizedDomain(
        val rawInput: String,
        val asciiFqdn: String,
        val unicodeFqdn: String,
        val skeletonFqdn: String,
        val translitFqdn: String,
        val isValid: Boolean,
        val rejectionReason: String,
        val hadWwwPrefix: Boolean,
        val hasPunycode: Boolean,
        val hasNonAscii: Boolean,
        val isMalformedPunycode: Boolean,
        val confusableCharCount: Int,
        val mixedScriptLabelCount: Int,
        val leetspeakSkeletonFqdn: String,
        val leetspeakAltSkeletonFqdn: String,
        val hasMixedLeetspeakToken: Boolean
    )

    data class BrandLureResult(
        val brandFeatures: DoubleArray,       // 20 features (indices 98..117)
        val multilingualFeatures: DoubleArray,// 23 features (indices 118..140)
        val isOfficialBrandDomain: Boolean,
        val matchedBrand: String?,
        val totalUnofficialMatches: Int,
        val skeletonMatchUnofficial: Int,
        val typosquatFlag: Boolean,
        val uzTyposquatFlag: Boolean,
        val brandWithDigitsFlag: Boolean,
        val brandPlusHyphenFlag: Boolean,
        val impersonationInSubOtherSld: Boolean,
        val totalLureCount: Int,
        val hasBotOrFormLure: Boolean,
        val hasPunycode: Boolean,
        val confusableCharCount: Int,
        val mixedScriptLabelCount: Int,
        val xLeetspeakNearBrandOrLure: Boolean
    )

    internal fun isOfficialDomain(host: String, psl: PslParser.ParsedDomain): Boolean {
        if (host.isEmpty()) return false
        if (psl.registeredDomain in allOfficialDomains) return true
        if (!psl.isPrivateSuffix && psl.icannRegisteredDomain in allOfficialDomains) return true
        return allOfficialDomains.any { d -> host == d || host.endsWith(".$d") }
    }

    private fun isOfficialForEntry(
        entry: BrandEntry,
        regDom: String,
        icannRegDom: String,
        isPrivateSuffix: Boolean,
        isSharedHosting: Boolean
    ): Boolean {
        if (isSharedHosting || isPrivateSuffix) return false
        if (regDom in entry.officialDomains) return true
        if (icannRegDom in entry.officialDomains) return true
        return false
    }

    private fun findMatchingEntries(
        text: String,
        tokens: Set<String>,
        regDom: String,
        icannRegDom: String,
        isPrivateSuffix: Boolean,
        isSharedHosting: Boolean
    ): Pair<HashSet<Int>, ArrayList<Pair<BrandEntry, String>>> {
        val matchedIds = HashSet<Int>(8)
        val matchedPairs = ArrayList<Pair<BrandEntry, String>>(8)

        // 1. O(1) exact token lookup + boundary alias+digits (e.g. mygov24, nbu24)
        for (tok in tokens) {
            tokenToEntries[tok]?.let { list ->
                for (entry in list) {
                    if (isOfficialForEntry(entry, regDom, icannRegDom, isPrivateSuffix, isSharedHosting)) continue
                    if (matchedIds.add(entry.idx)) {
                        matchedPairs.add(entry to tok)
                    }
                }
            }
            val stripped = tok.trimEnd { it in '0'..'9' }
            if (stripped != tok) {
                tokenToEntries[stripped]?.let { list ->
                    for (entry in list) {
                        if (isOfficialForEntry(entry, regDom, icannRegDom, isPrivateSuffix, isSharedHosting)) continue
                        if (matchedIds.add(entry.idx)) {
                            matchedPairs.add(entry to stripped)
                        }
                    }
                }
            }
        }

        // 2. Prefix-bucketed scan for non-boundary substring matches (len > 3)
        if (text.length >= 4 && substrBuckets.isNotEmpty()) {
            val lastStart = text.length - 4
            for (start in 0..lastStart) {
                val key = (text[start].code shl 16) or text[start + 1].code
                val bucket = substrBuckets[key] ?: continue
                for (alias in bucket) {
                    if (!text.startsWith(alias, start)) continue
                    val list = substrAliasToEntries[alias] ?: break
                    for (entry in list) {
                        if (isOfficialForEntry(entry, regDom, icannRegDom, isPrivateSuffix, isSharedHosting)) continue
                        if (entry.excludeSubstr.isNotEmpty() && entry.excludeSubstr.any { ex -> text.startsWith(ex, start) }) {
                            continue
                        }
                        if (matchedIds.add(entry.idx)) {
                            matchedPairs.add(entry to alias)
                        }
                    }
                    break
                }
            }
        }

        return matchedIds to matchedPairs
    }

    fun analyze(
        norm: NormalizedDomain,
        psl: PslParser.ParsedDomain,
        isCommonGtld: Double
    ): BrandLureResult {
        val sld = psl.sld
        val sub = psl.sub
        val regDom = psl.registeredDomain
        val icannRegDom = psl.icannRegisteredDomain
        val isPriv = psl.isPrivateSuffix
        val isSharedHosting = isSharedHostingHost(norm.asciiFqdn, psl)

        val sldSkel: String
        val subSkel: String
        if (norm.hasNonAscii || norm.hasPunycode) {
            val uLabels = norm.unicodeFqdn.split('.')
            val aLabels = norm.asciiFqdn.split('.')
            if (uLabels.size == aLabels.size) {
                val sldIdx = uLabels.size - psl.suffixLabelCount - 1
                if (sldIdx in uLabels.indices) {
                    sldSkel = computeSkeletonAndStats(uLabels[sldIdx]).skeleton
                    subSkel = if (sldIdx > 0) {
                        computeSkeletonAndStats(uLabels.subList(0, sldIdx).joinToString(".")).skeleton
                    } else ""
                } else {
                    sldSkel = if (sld.isNotEmpty()) computeSkeletonAndStats(sld).skeleton else ""
                    subSkel = if (sub.isNotEmpty()) computeSkeletonAndStats(sub).skeleton else ""
                }
            } else {
                sldSkel = if (sld.isNotEmpty()) computeSkeletonAndStats(sld).skeleton else ""
                subSkel = if (sub.isNotEmpty()) computeSkeletonAndStats(sub).skeleton else ""
            }
        } else {
            sldSkel = sld
            subSkel = sub
        }

        val sldLeetL: String
        val sldLeetI: String
        val subLeetL: String
        val subLeetI: String
        if (norm.hasMixedLeetspeakToken) {
            if (sldSkel.isNotEmpty()) {
                val r = computeLeetspeakSkeleton("$sldSkel.com")
                sldLeetL = r.leetL.substringBeforeLast('.')
                sldLeetI = r.leetI.substringBeforeLast('.')
            } else {
                sldLeetL = ""; sldLeetI = ""
            }
            if (subSkel.isNotEmpty()) {
                val r = computeLeetspeakSkeleton("$subSkel.com")
                subLeetL = r.leetL.substringBeforeLast('.')
                subLeetI = r.leetI.substringBeforeLast('.')
            } else {
                subLeetL = ""; subLeetI = ""
            }
        } else {
            sldLeetL = sldSkel; sldLeetI = sldSkel
            subLeetL = subSkel; subLeetI = subSkel
        }

        val skelDiffers = if (sldSkel != sld || subSkel != sub || norm.hasMixedLeetspeakToken) 1.0 else 0.0

        val sldTokens = splitTokens(sld).toHashSet()
        val subTokens = if (sub.isNotEmpty()) splitTokens(sub).toHashSet() else HashSet()

        val (rawSldIds, rawSldPairs) = findMatchingEntries(sld, sldTokens, regDom, icannRegDom, isPriv, isSharedHosting)
        val (rawSubIds, rawSubPairs) = if (sub.isNotEmpty()) {
            findMatchingEntries(sub, subTokens, regDom, icannRegDom, isPriv, isSharedHosting)
        } else {
            HashSet<Int>() to ArrayList()
        }

        val skelSldIds = HashSet<Int>(4)
        val skelSldPairs = ArrayList<Pair<BrandEntry, String>>(4)
        val sldCandVariants = LinkedHashSet<String>(3).apply {
            if (sldSkel.isNotEmpty() && sldSkel != sld) add(sldSkel)
            if (sldLeetL.isNotEmpty() && sldLeetL != sld) add(sldLeetL)
            if (sldLeetI.isNotEmpty() && sldLeetI != sld) add(sldLeetI)
        }
        val sldSkelTokensAll = HashSet<String>(8)
        for (sv in sldCandVariants) {
            val svToks = splitTokens(sv).toHashSet()
            sldSkelTokensAll.addAll(svToks)
            val (_, pairs) = findMatchingEntries(sv, svToks, regDom, icannRegDom, isPriv, isSharedHosting)
            for (p in pairs) {
                if (skelSldIds.add(p.first.idx)) skelSldPairs.add(p)
            }
        }

        val skelSubIds = HashSet<Int>(4)
        val skelSubPairs = ArrayList<Pair<BrandEntry, String>>(4)
        val subCandVariants = LinkedHashSet<String>(3).apply {
            if (subSkel.isNotEmpty() && subSkel != sub) add(subSkel)
            if (subLeetL.isNotEmpty() && subLeetL != sub) add(subLeetL)
            if (subLeetI.isNotEmpty() && subLeetI != sub) add(subLeetI)
        }
        for (sv in subCandVariants) {
            val svToks = splitTokens(sv).toHashSet()
            val (_, pairs) = findMatchingEntries(sv, svToks, regDom, icannRegDom, isPriv, isSharedHosting)
            for (p in pairs) {
                if (skelSubIds.add(p.first.idx)) skelSubPairs.add(p)
            }
        }

        val uzSldUnoff = rawSldPairs.count { it.first.isUz }
        val globSldUnoff = rawSldPairs.size - uzSldUnoff
        val uzSubUnoff = rawSubPairs.count { it.first.isUz }
        val globSubUnoff = rawSubPairs.size - uzSubUnoff
        val impersonationInSubOtherSld = rawSubPairs.isNotEmpty()

        val skelOnlyIds = HashSet<Int>(skelSldIds.size + skelSubIds.size)
        for (id in skelSldIds) if (id !in rawSldIds) skelOnlyIds.add(id)
        for (id in skelSubIds) if (id !in rawSubIds) skelOnlyIds.add(id)
        val skelUnoff = skelOnlyIds.size

        val uzSkelOnlyIds = HashSet<Int>(4)
        for ((e, _) in skelSldPairs) if (e.idx in skelOnlyIds && e.isUz) uzSkelOnlyIds.add(e.idx)
        for ((e, _) in skelSubPairs) if (e.idx in skelOnlyIds && e.isUz) uzSkelOnlyIds.add(e.idx)
        val uzSkelUnoff = uzSkelOnlyIds.size

        var matchedBrand: String? = rawSldPairs.firstOrNull()?.first?.name
            ?: rawSubPairs.firstOrNull()?.first?.name
            ?: skelSldPairs.firstOrNull { it.first.idx in skelOnlyIds }?.first?.name
            ?: skelSubPairs.firstOrNull { it.first.idx in skelOnlyIds }?.first?.name

        var brandWithDigits = false
        var brandPlusHyphen = false
        if (rawSldPairs.isNotEmpty() || rawSubPairs.isNotEmpty() || skelOnlyIds.isNotEmpty()) {
            val allMatched = ArrayList<Pair<BrandEntry, String>>(rawSldPairs.size + rawSubPairs.size + skelOnlyIds.size)
            allMatched.addAll(rawSldPairs)
            allMatched.addAll(rawSubPairs)
            for (p in skelSldPairs) if (p.first.idx in skelOnlyIds) allMatched.add(p)
            for (p in skelSubPairs) if (p.first.idx in skelOnlyIds) allMatched.add(p)

            val allToks = HashSet<String>(sldTokens.size + subTokens.size)
            allToks.addAll(sldTokens)
            allToks.addAll(subTokens)
            if ('-' in sld || '-' in sub) brandPlusHyphen = true
            outer@ for ((_, alias) in allMatched) {
                for (tok in allToks) {
                    if (alias in tok && tok.any { it in '0'..'9' } && !tok.all { it in '0'..'9' }) {
                        brandWithDigits = true
                        break@outer
                    }
                }
            }
        }

        val isOfficialReg = if (isSharedHosting || isPriv) {
            false
        } else {
            regDom in allOfficialDomains || icannRegDom in allOfficialDomains
        }
        val totalUnoff = uzSldUnoff + uzSubUnoff + globSldUnoff + globSubUnoff
        val isOfficialClean = isOfficialReg && totalUnoff == 0 && skelUnoff == 0

        var minNormDist = 1.0
        var typosquatFlag = false
        var uzTyposquatFlag = false
        if (!isOfficialClean) {
            val candSet = HashSet<String>(sldTokens.size + subTokens.size + sldSkelTokensAll.size)
            fun addCand(t: String) {
                if (t.length in 4..24 && t !in NON_TYPOSQUAT_WORDS) candSet.add(t)
            }
            for (t in sldTokens) addCand(t)
            for (t in subTokens) addCand(t)
            for (t in sldSkelTokensAll) addCand(t)

            for (tok in candSet) {
                val tokLen = tok.length
                val tokMask = charBitmask(tok)
                val loLen = maxOf(4, tokLen - 2)
                val hiLen = tokLen + 2
                for (aLen in loLen..hiLen) {
                    val bucket = fuzzyAliasesByLen[aLen] ?: continue
                    val allowedD = if (minOf(tokLen, aLen) < 6) 1 else 2
                    if (abs(tokLen - aLen) > allowedD) continue
                    for (fa in bucket) {
                        if (tok in fa.entryAliases) continue
                        if (fa.excludeSubstr.isNotEmpty() && fa.excludeSubstr.any { ex -> ex in tok }) continue
                        if (java.lang.Long.bitCount(tokMask and fa.charMask.inv()) > allowedD ||
                            java.lang.Long.bitCount(fa.charMask and tokMask.inv()) > allowedD
                        ) continue
                        if (!isSharedHosting && !isPriv && (regDom in fa.officialDomains || icannRegDom in fa.officialDomains)) continue
                        val d = boundedDamerauLevenshtein(tok, fa.alias, allowedD)
                        if (d in 1..allowedD) {
                            val normD = d.toDouble() / maxOf(tokLen, aLen).toDouble()
                            if (normD < minNormDist) minNormDist = normD
                            typosquatFlag = true
                            if (fa.isUz) uzTyposquatFlag = true
                            if (matchedBrand == null) matchedBrand = fa.brandName
                        }
                    }
                }
            }
        }

        val brandFeatures = doubleArrayOf(
            if (norm.hasPunycode) 1.0 else 0.0,
            if (norm.hasNonAscii) 1.0 else 0.0,
            if (norm.isMalformedPunycode) 1.0 else 0.0,
            norm.confusableCharCount.toDouble(),
            norm.mixedScriptLabelCount.toDouble(),
            skelDiffers,
            if (isOfficialClean) 1.0 else 0.0,
            uzSldUnoff.toDouble(),
            uzSubUnoff.toDouble(),
            globSldUnoff.toDouble(),
            globSubUnoff.toDouble(),
            totalUnoff.toDouble(),
            skelUnoff.toDouble(),
            minNormDist,
            if (typosquatFlag) 1.0 else 0.0,
            if (uzTyposquatFlag) 1.0 else 0.0,
            if (brandWithDigits) 1.0 else 0.0,
            if (brandPlusHyphen) 1.0 else 0.0,
            if (impersonationInSubOtherSld) 1.0 else 0.0,
            uzSkelUnoff.toDouble()
        )

        // --- Multilingual + cross-engine interactions (23 features) ---
        val totalUnofficialBrand = totalUnoff + skelUnoff
        val hasUzBrandUnoff = uzSldUnoff > 0 || uzSubUnoff > 0 || uzTyposquatFlag || uzSkelUnoff > 0

        val bodyAscii = if (sub.isNotEmpty()) "$sub.$sld" else sld
        val transBody = stripPublicSuffix(norm.translitFqdn, psl.suffix)
        val skelBody = stripPublicSuffix(norm.skeletonFqdn, psl.suffix)
        val leetLBody = stripPublicSuffix(norm.leetspeakSkeletonFqdn, psl.suffix)
        val leetIBody = stripPublicSuffix(norm.leetspeakAltSkeletonFqdn, psl.suffix)

        val sldTokList = splitTokens(sld)
        val subTokList = splitTokens(sub)
        val allTokens = splitTokens(bodyAscii)
        val transTokens = splitTokens(transBody)
        val skelTokens = splitTokens(skelBody)
        val leetLTokens = splitTokens(leetLBody)
        val leetITokens = splitTokens(leetIBody)

        val mergedTokSet = LinkedHashSet<String>(allTokens.size + 16).apply {
            addAll(allTokens)
            addAll(transTokens)
            addAll(skelTokens)
            addAll(leetLTokens)
            addAll(leetITokens)
        }
        val mergedJoined = "$bodyAscii|$transBody|$skelBody|$leetLBody|$leetIBody"

        val uzLure = countLexiconHits(mergedTokSet, mergedJoined, UZ_LURE_TERMS, UZ_ROOT_PREFIXES)
        var uzGeo = countLexiconHits(mergedTokSet, mergedJoined, UZ_GEO_TERMS, EMPTY_PREFIXES)
        val isUzTld = psl.icannSuffix == "uz"
        if (!isUzTld && ("uz" in mergedTokSet || mergedTokSet.any { it.endsWith("uzb") || it.endsWith("ozb") || it.endsWith("myuz") })) {
            uzGeo++
        }

        val ruLure = countLexiconHits(mergedTokSet, mergedJoined, RU_LURE_TERMS, RU_ROOT_PREFIXES)
        val enAuth = countLexiconHits(mergedTokSet, mergedJoined, EN_AUTH_TERMS, EMPTY_PREFIXES)
        val enFin = countLexiconHits(mergedTokSet, mergedJoined, EN_FINANCE_TERMS, EMPTY_PREFIXES)
        val enPromo = countLexiconHits(mergedTokSet, mergedJoined, EN_PROMO_BOT_TERMS, EMPTY_PREFIXES)

        val totalLure = uzLure + ruLure + enAuth + enFin + enPromo
        val lureDensity = totalLure.toDouble() / maxOf(allTokens.size, 1).toDouble()

        val lureInSld = countLexiconHits(sldTokList.toHashSet(), sld, ALL_LURE_TERMS, ALL_ROOT_PREFIXES)
        val lureInSub = if (sub.isNotEmpty()) countLexiconHits(subTokList.toHashSet(), sub, ALL_LURE_TERMS, ALL_ROOT_PREFIXES) else 0

        val uzLureNonUzTld = if (!isUzTld && (uzLure + uzGeo) > 0) (uzLure + uzGeo).toDouble() else 0.0
        val langsActive = (if (uzLure + uzGeo > 0) 1 else 0) +
            (if (ruLure > 0) 1 else 0) +
            (if (enAuth + enFin + enPromo > 0) 1 else 0)
        val multilingualMix = if (langsActive >= 2) 1.0 else 0.0

        var cyrLures = 0
        if (norm.hasNonAscii || norm.hasPunycode) {
            val rawHits = countLexiconHits(allTokens.toHashSet(), bodyAscii, ALL_LURE_TERMS, ALL_ROOT_PREFIXES)
            val transHits = countLexiconHits(transTokens.toHashSet(), transBody, ALL_LURE_TERMS, ALL_ROOT_PREFIXES)
            cyrLures = maxOf(transHits - rawHits, 0)
        }

        val hasBotForm = countLexiconHits(mergedTokSet, mergedJoined, BOT_FORM_TERMS, EMPTY_PREFIXES) > 0

        val sldHyphens = sld.count { it == '-' }
        val xBrandPlusLure = if (totalUnofficialBrand > 0 && totalLure > 0) 1.0 else 0.0
        val xBrandPlusPriv = if (totalUnofficialBrand > 0 && isPriv) 1.0 else 0.0
        val xUzPlusPriv = if ((uzLure + uzGeo) > 0 && isPriv) 1.0 else 0.0
        val xAuthFinHyphenSld = if (totalLure >= 2 && sldHyphens >= 1) 1.0 else 0.0
        val xPrivSuspicious = if (isPriv && (lureInSld > 0 || sldHyphens >= 2 || totalUnofficialBrand > 0)) 1.0 else 0.0
        val xUnoffBrandUncommonTld = if (totalUnofficialBrand > 0 && isCommonGtld == 0.0 && !isOfficialClean) 1.0 else 0.0

        val hasMoneyGift = countLexiconHits(mergedTokSet, mergedJoined, MONEY_GIFT_TERMS, MONEY_GIFT_PREFIXES) > 0
        val xUzBrandMoneyGiftUnoff = if (hasUzBrandUnoff && !isOfficialClean && hasMoneyGift) 1.0 else 0.0

        val hasGovTok = mergedTokSet.any { it in GOV_TOKENS }
        val isGovTld = psl.icannSuffix == "gov" || "gov" in psl.icannSuffix.split('.')
        val xLeetNearBrandOrLure = norm.hasMixedLeetspeakToken && (totalUnofficialBrand > 0 || totalLure > 0 || hasGovTok)
        val xGovPlusLureNonGovTld = if (hasGovTok && totalLure > 0 && !isGovTld && !isOfficialClean) 1.0 else 0.0

        val multiFeatures = doubleArrayOf(
            uzLure.toDouble(),
            uzGeo.toDouble(),
            ruLure.toDouble(),
            enAuth.toDouble(),
            enFin.toDouble(),
            enPromo.toDouble(),
            totalLure.toDouble(),
            lureDensity,
            lureInSld.toDouble(),
            lureInSub.toDouble(),
            uzLureNonUzTld,
            multilingualMix,
            cyrLures.toDouble(),
            if (hasBotForm) 1.0 else 0.0,
            xBrandPlusLure,
            xBrandPlusPriv,
            xUzPlusPriv,
            xAuthFinHyphenSld,
            xPrivSuspicious,
            xUnoffBrandUncommonTld,
            xUzBrandMoneyGiftUnoff,
            if (xLeetNearBrandOrLure) 1.0 else 0.0,
            xGovPlusLureNonGovTld
        )

        return BrandLureResult(
            brandFeatures = brandFeatures,
            multilingualFeatures = multiFeatures,
            isOfficialBrandDomain = isOfficialClean,
            matchedBrand = matchedBrand,
            totalUnofficialMatches = totalUnoff,
            skeletonMatchUnofficial = skelUnoff,
            typosquatFlag = typosquatFlag,
            uzTyposquatFlag = uzTyposquatFlag,
            brandWithDigitsFlag = brandWithDigits,
            brandPlusHyphenFlag = brandPlusHyphen,
            impersonationInSubOtherSld = impersonationInSubOtherSld,
            totalLureCount = totalLure,
            hasBotOrFormLure = hasBotForm,
            hasPunycode = norm.hasPunycode,
            confusableCharCount = norm.confusableCharCount,
            mixedScriptLabelCount = norm.mixedScriptLabelCount,
            xLeetspeakNearBrandOrLure = xLeetNearBrandOrLure
        )
    }

    companion object {
        private val EMPTY_PREFIXES = emptyArray<String>()

        private val SHARED_HOSTING_DOMAINS = setOf(
            "sites.google.com",
            "docs.google.com",
            "drive.google.com",
            "script.google.com",
            "forms.google.com",
            "storage.googleapis.com",
            "googleapis.com",
            "googleusercontent.com",
            "github.io",
            "githubusercontent.com",
            "amazonaws.com",
            "cloudfront.net",
            "windows.net",
            "sharepoint.com",
            "onedrive.com",
            "azurewebsites.net",
            "azureedge.net",
            "azurefd.net",
            "azurestaticapps.net"
        )

        internal fun isSharedHostingHost(fqdn: String, parsed: PslParser.ParsedDomain): Boolean {
            if (parsed.isPrivateSuffix) return true
            val host = fqdn.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (host.isEmpty()) return false
            return SHARED_HOSTING_DOMAINS.any { root -> host == root || host.endsWith(".$root") }
        }

        private val RESERVED_SUFFIXES = setOf(
            "local", "lan", "internal", "localhost", "arpa", "home",
            "corp", "test", "invalid", "example", "onion", "intranet", "localdomain"
        )

        private val ASCII_LABEL_RE = Regex("""^[a-z0-9](?:[a-z0-9-_]{0,61}[a-z0-9])?$""")
        private val HOST_SPLIT_RE = Regex("""[\s/\\,?#]+""")
        private val IPV4_RE = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
        private val INTERIOR_LEET_RE = Regex("""[a-z][0134578][a-z]""")
        private val LEADING_LEET_RE = Regex("""^[0134578][a-z]{3,}$""")

        private val CONFUSABLE_CHAR_MAP: Map<Char, String> = mapOf(
            // Cyrillic lookalikes
            'а' to "a", 'е' to "e", 'о' to "o", 'р' to "p", 'с' to "c", 'х' to "x", 'у' to "y",
            'і' to "i", 'ј' to "j", 'ѕ' to "s", 'ԁ' to "d", 'ԛ' to "q", 'ԝ' to "w", 'к' to "k",
            'м' to "m", 'н' to "h", 'т' to "t", 'в' to "b", 'п' to "n", 'г' to "r",
            'ё' to "e", 'ї' to "i", 'є' to "e", 'ў' to "y", 'ғ' to "f", 'қ' to "k", 'ҳ' to "x",
            // Greek lookalikes
            'α' to "a", 'β' to "b", 'ε' to "e", 'ζ' to "z", 'η' to "n", 'ι' to "i", 'κ' to "k",
            'μ' to "m", 'ν' to "v", 'ο' to "o", 'ρ' to "p", 'ς' to "c", 'σ' to "o", 'τ' to "t",
            'υ' to "u", 'χ' to "x",
            // Latin extensions
            'ı' to "i", 'ł' to "l", 'ø' to "o", 'đ' to "d", 'ð' to "d", 'þ' to "p", 'ŋ' to "n",
            'œ' to "oe", 'æ' to "ae", 'ß' to "ss", 'ƒ' to "f", 'ɡ' to "g", 'ɩ' to "i",
            'ⅼ' to "l", 'ⅰ' to "i", 'ⅴ' to "v", 'ⅹ' to "x", 'ⅾ' to "d", 'ⅿ' to "m",
            'ʻ' to "", 'ʼ' to "", '’' to "", '\'' to ""
        )

        private val CYRILLIC_TRANSLIT_MAP: Map<Char, String> = mapOf(
            'а' to "a", 'б' to "b", 'в' to "v", 'г' to "g", 'д' to "d", 'е' to "e", 'ё' to "yo",
            'ж' to "zh", 'з' to "z", 'и' to "i", 'й' to "y", 'к' to "k", 'л' to "l", 'м' to "m",
            'н' to "n", 'о' to "o", 'п' to "p", 'р' to "r", 'с' to "s", 'т' to "t", 'у' to "u",
            'ф' to "f", 'х' to "x", 'ц' to "ts", 'ч' to "ch", 'ш' to "sh", 'щ' to "sh", 'ъ' to "",
            'ы' to "i", 'ь' to "", 'э' to "e", 'ю' to "yu", 'я' to "ya",
            'ў' to "o", 'қ' to "q", 'ғ' to "g", 'ҳ' to "h",
            'і' to "i", 'ї' to "i", 'є' to "e", 'ґ' to "g"
        )

        private val NON_TYPOSQUAT_WORDS = setOf(
            "payment", "payments", "payable", "payday", "payload", "chemistry", "alchemist",
            "plumbing", "plumber", "mail", "email", "webmail", "store", "shop", "cloud",
            "login", "admin", "portal", "mobile", "media", "online", "secure", "server",
            "static", "status", "update", "verify", "wallet", "office", "direct", "market",
            "master", "global", "center", "system", "search", "stream", "studio", "credit",
            "service", "services", "network", "connect", "hosting", "digital", "staging",
            "testing", "preview", "default", "sandbox", "content", "partner", "billing",
            "account", "accounts", "members", "register", "tracking", "delivery", "shipping",
            "exchange", "transfer", "platform", "business", "personal", "security", "download",
            "feedback", "checkout", "redirect", "calendar", "contacts", "messages", "settings",
            "identity", "internal", "external",
            "maktab", "million", "parkway", "tickets", "ticket", "plus", "berlin",
            "express", "osaka", "planet", "matrix", "airways", "sumo", "united",
            "unicef", "customs", "notariat", "notaris",
            "budget", "gitlab", "import", "logger", "packet", "switch",
            "texnopark", "widget", "widgets"
        )

        private val UZ_LURE_TERMS = setOf(
            "yordam", "anketa", "nafaqa", "subsidiya", "kompensatsiya", "kompensaciya",
            "pul", "tolov", "tulov", "karta", "hisob", "hisobim", "tasdiq", "tasdiqlash",
            "royxat", "ariza", "mukofot", "sovrin", "aksiya", "aksiyalar",
            "kredit", "mikroqarz", "qarz", "qarzdorlik", "maosh", "stipendiya",
            "davlat", "xizmat", "xizmatlar", "rasmiy", "murojaat", "shaxsiy",
            "kabinet", "kirish", "parol", "tekshir", "tekshirish", "xavfsizlik",
            "yangilash", "jarima", "soliq", "tashxis", "banki", "plastik",
            "bonuslar", "sovga", "yutuq", "yutdingiz", "yutib", "golib", "omad",
            "ochish", "ulanish", "bepul", "tekin", "shoshilinch", "pulfond",
            "ovoz", "prezident", "yetkazish", "konkurz", "konkurs",
            "keshbek", "qaytim", "qaytarish", "hamyon", "balans", "omonat",
            "chegirma", "kupon", "ball", "ballarim", "imtiyoz", "viygrish"
        )

        private val UZ_ROOT_PREFIXES = arrayOf(
            "yordam", "yut", "golib", "sovg", "nafaqa", "subsid", "kompens",
            "anketa", "ariza", "tolov", "tulov", "tasdiq", "tekshir", "prezident",
            "davlat", "vazir", "hokim", "soliq", "jarima", "pulfond", "mikroqarz",
            "kredit", "bepul", "tekin", "shoshil", "rasmiy", "xizmat", "kabinet",
            "royxat", "xavfsiz", "yangila", "yetkaz", "plastik", "aksiya",
            "konkur", "tashxis", "omad", "olish"
        )

        private val UZ_GEO_TERMS = setOf(
            "uzb", "ozb", "uzbek", "ozbek", "uzbekistan", "ozbekiston", "uzbekiston",
            "tashkent", "toshkent", "samarkand", "samarqand", "bukhara", "buxoro",
            "poytaxt", "govmyuz", "myuz"
        )

        private val RU_LURE_TERMS = setOf(
            "vyplata", "viplata", "vyplaty", "posobie", "posobiya", "zayavka", "zayavlenie",
            "podtverzhdenie", "podtverdit", "vhod", "vkhod", "lichnyy", "lichny",
            "schet", "perevod", "oplata", "shtraf", "nalog", "rozygrysh", "priz",
            "podarok", "lgota", "zaym", "zaim", "mikrozaym", "proverka",
            "bezopasnost", "obnovlenie", "dostup", "vosstanovlenie", "pochta",
            "dostavka", "kurier", "posylka", "tamozhnya", "vozvrat", "sber", "nalogi",
            "pomosh", "golos", "golosui", "vyigrysh", "onlain", "onlayn", "konkurs", "konkurz"
        )

        private val RU_ROOT_PREFIXES = arrayOf(
            "pomosh", "golos", "vyigrysh", "rozygrysh", "konkur", "onlain", "onlayn",
            "vyplat", "posobi", "zayavk", "podtverd", "shtraf", "nalog", "oplat",
            "perevod", "vozvrat", "srochn", "besplat", "oficial", "dostavk", "posylk"
        )

        private val EN_AUTH_TERMS = setOf(
            "login", "signin", "logon", "auth", "oauth", "sso", "verify", "verification",
            "secure", "security", "account", "update", "confirm", "validation",
            "recover", "recovery", "unlock", "password", "credential", "session",
            "webmail", "helpdesk", "support"
        )

        private val EN_FINANCE_TERMS = setOf(
            "pay", "payment", "payments", "billing", "invoice", "wallet", "bank",
            "banking", "checkout", "refund", "transfer", "deposit", "withdraw",
            "payout", "crypto", "airdrop", "claim", "chargeback", "fond", "pulfond",
            "invest", "investment", "trading", "trade", "profit", "wealth",
            "capital", "broker", "markets", "quantum", "defi", "staking", "swap"
        )

        private val EN_PROMO_BOT_TERMS = setOf(
            "promo", "bonus", "reward", "rewards", "prize", "gift", "winner",
            "urgent", "alert", "suspended", "official", "bot", "form", "survey",
            "giveaway", "compensation", "help", "vote", "premium", "prem",
            "toll", "fine", "parking", "tg", "telegram",
            "parcel", "delivery", "track", "tracking", "dealer", "outlet",
            "client", "immediate"
        )

        private val ALL_LURE_TERMS: Set<String> = HashSet<String>().apply {
            addAll(UZ_LURE_TERMS)
            addAll(RU_LURE_TERMS)
            addAll(EN_AUTH_TERMS)
            addAll(EN_FINANCE_TERMS)
            addAll(EN_PROMO_BOT_TERMS)
        }

        private val ALL_ROOT_PREFIXES: Array<String> = UZ_ROOT_PREFIXES + RU_ROOT_PREFIXES

        private val BOT_FORM_TERMS = setOf("bot", "anketa", "form", "survey", "promo", "tg")

        private val MONEY_GIFT_TERMS = setOf(
            // Uzbek
            "pul", "pulfond", "sovga", "yutuq", "yutdingiz", "yutib", "golib",
            "mukofot", "sovrin", "bonus", "bonuslar", "aksiya", "aksiyalar",
            "keshbek", "qaytim", "qaytarish", "hamyon", "balans", "hisob", "hisobim",
            "karta", "tolov", "tulov", "nafaqa", "subsidiya", "kompensatsiya", "kompensaciya",
            "kredit", "mikroqarz", "qarz", "maosh", "stipendiya", "omonat",
            "chegirma", "kupon", "ball", "ballarim", "imtiyoz", "bepul", "tekin",
            "konkurs", "konkurz",
            // Russian
            "priz", "podarok", "vyplata", "viplata", "vyplaty", "posobie", "posobiya",
            "vyigrysh", "viygrish", "rozygrysh", "dengi", "vozvrat", "oplata",
            "perevod", "schet", "lgota", "zaym", "zaim", "mikrozaym", "akciya",
            // English
            "money", "cash", "cashback", "gift", "prize", "reward", "rewards",
            "giveaway", "payout", "pay", "payment", "refund", "claim", "winner",
            "free", "promo", "compensation", "wallet", "credit", "loan", "airdrop",
            "prem", "premium"
        )

        private val MONEY_GIFT_PREFIXES = arrayOf(
            "sovg", "yut", "golib", "mukofot", "sovrin", "bonus", "aksiya", "keshbek",
            "qaytim", "qaytar", "hamyon", "balans", "hisob", "tolov", "tulov", "nafaqa",
            "subsid", "kompens", "kredit", "mikroqarz", "omonat", "chegirma", "kupon",
            "imtiyoz", "vyplat", "viplat", "posobi", "vyigrysh", "viygrish", "rozygrysh",
            "podar", "vozvrat", "oplat", "perevod", "konkur", "pulfond"
        )

        private val GOV_TOKENS = setOf("gov", "mygov", "egov", "govuz", "govmyuz")

        private data class SkeletonStats(val skeleton: String, val confusableCount: Int, val mixedScripts: Int)
        private data class LeetResult(val leetL: String, val leetI: String, val hasLeet: Boolean)

        fun normalizeDomain(raw: String, stripWww: Boolean = true): NormalizedDomain {
            var host = extractHostname(raw)
            if (host.isEmpty()) return invalidNorm(raw, "", "empty")
            if (isIpAddress(host)) return invalidNorm(raw, host, "ip_address")
            val hasNonAscii = host.any { it.code >= 128 }
            if (".." in host || '.' !in host) {
                return invalidNorm(raw, host, "invalid_dot_structure", hasNonAscii = hasNonAscii)
            }

            var hadWww = false
            if (stripWww && host.startsWith("www.") && host.count { it == '.' } >= 2) {
                host = host.substring(4)
                hadWww = true
            }

            val rawLabels = host.split('.')
            val asciiLabels = ArrayList<String>(rawLabels.size)
            val unicodeLabels = ArrayList<String>(rawLabels.size)
            var hasPunycode = false
            var malformedPunycode = false

            for (lbl in rawLabels) {
                if (lbl.isEmpty() || lbl.length > 63) {
                    return invalidNorm(raw, host, "invalid_label_length", hadWww, hasNonAscii)
                }
                val aLbl: String
                if (lbl.all { it.code < 128 }) {
                    aLbl = lbl
                } else {
                    val enc = runCatching { IDN.toASCII(lbl, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT) }.getOrNull()
                    if (enc == null) {
                        return invalidNorm(raw, host, "invalid_label_chars", hadWww, hasNonAscii, malformed = true)
                    }
                    aLbl = enc
                }
                if (!ASCII_LABEL_RE.matches(aLbl)) {
                    return invalidNorm(raw, host, "invalid_label_chars", hadWww, hasNonAscii)
                }

                val uLbl: String
                if (aLbl.startsWith("xn--")) {
                    hasPunycode = true
                    val dec = runCatching { IDN.toUnicode(aLbl, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT) }.getOrNull()
                    if (dec == null || dec == aLbl || !dec.any { it.code >= 128 }) {
                        malformedPunycode = true
                        uLbl = aLbl
                    } else {
                        uLbl = dec
                    }
                } else {
                    uLbl = if (lbl.any { it.code >= 128 }) lbl else aLbl
                }
                asciiLabels.add(aLbl)
                unicodeLabels.add(uLbl)
            }

            val asciiFqdn = asciiLabels.joinToString(".")
            if (asciiFqdn.length > 253 || asciiLabels.size < 2) {
                return invalidNorm(raw, host, "invalid_fqdn_length", hadWww, hasNonAscii, malformedPunycode)
            }

            val tld = asciiLabels.last()
            if (tld in RESERVED_SUFFIXES || tld.all { it in '0'..'9' }) {
                return invalidNorm(raw, host, "reserved_or_numeric_tld:$tld", hadWww, hasNonAscii, malformedPunycode)
            }

            val unicodeFqdn = unicodeLabels.joinToString(".")
            val sk = computeSkeletonAndStats(unicodeFqdn)
            val translitFqdn = transliterateCyrillic(unicodeFqdn)
            val baseForLeet = if (!hasNonAscii && !hasPunycode) asciiFqdn else translitFqdn
            val leet = computeLeetspeakSkeleton(baseForLeet)

            return NormalizedDomain(
                rawInput = raw,
                asciiFqdn = asciiFqdn,
                unicodeFqdn = unicodeFqdn,
                skeletonFqdn = sk.skeleton,
                translitFqdn = translitFqdn,
                isValid = true,
                rejectionReason = "",
                hadWwwPrefix = hadWww,
                hasPunycode = hasPunycode,
                hasNonAscii = hasNonAscii,
                isMalformedPunycode = malformedPunycode,
                confusableCharCount = sk.confusableCount,
                mixedScriptLabelCount = sk.mixedScripts,
                leetspeakSkeletonFqdn = leet.leetL,
                leetspeakAltSkeletonFqdn = leet.leetI,
                hasMixedLeetspeakToken = leet.hasLeet
            )
        }

        private fun invalidNorm(
            raw: String,
            host: String,
            reason: String,
            hadWww: Boolean = false,
            hasNonAscii: Boolean = false,
            malformed: Boolean = false
        ) = NormalizedDomain(
            rawInput = raw,
            asciiFqdn = "",
            unicodeFqdn = host,
            skeletonFqdn = "",
            translitFqdn = "",
            isValid = false,
            rejectionReason = reason,
            hadWwwPrefix = hadWww,
            hasPunycode = "xn--" in host,
            hasNonAscii = hasNonAscii,
            isMalformedPunycode = malformed,
            confusableCharCount = 0,
            mixedScriptLabelCount = 0,
            leetspeakSkeletonFqdn = "",
            leetspeakAltSkeletonFqdn = "",
            hasMixedLeetspeakToken = false
        )

        private fun normalizeIdnaDots(s: String): String {
            if (s.indexOf('\u3002') < 0 && s.indexOf('\uFF0E') < 0 && s.indexOf('\uFF61') < 0) return s
            val sb = StringBuilder(s.length)
            for (ch in s) {
                sb.append(
                    when (ch) {
                        '\u3002', '\uFF0E', '\uFF61' -> '.'
                        else -> ch
                    }
                )
            }
            return sb.toString()
        }

        private fun extractHostname(raw: String): String {
            var s = normalizeIdnaDots(raw.trim()).replace("[.]", ".").replace("(.)", ".")
            if (s.isEmpty()) return ""
            val schemeIdx = s.indexOf("://")
            if (schemeIdx >= 0) {
                s = s.substring(schemeIdx + 3)
            } else if (s.startsWith("//")) {
                s = s.substring(2)
            }
            var host = HOST_SPLIT_RE.split(s, limit = 2)[0]
            val atIdx = host.lastIndexOf('@')
            if (atIdx >= 0) host = host.substring(atIdx + 1)
            if (host.startsWith("[")) {
                val close = host.indexOf(']')
                if (close > 0) host = host.substring(1, close)
            } else if (host.count { it == ':' } == 1) {
                host = host.substringBefore(':')
            }
            return host.trim().trim('[', ']').trimEnd('.').lowercase(Locale.ROOT)
        }

        private fun isIpAddress(host: String): Boolean {
            if (host.isEmpty()) return false
            if (IPV4_RE.matches(host)) {
                val parts = host.split('.')
                if (parts.all { it.toIntOrNull() in 0..255 }) return true
            }
            if (':' in host) return true // IPv6 literal
            return false
        }

        private fun scriptOfChar(ch: Char): Int {
            val cp = ch.code
            if (cp < 128) return if (ch in 'a'..'z') 1 else 0 // 1=LATIN, 0=COMMON
            val block = Character.UnicodeBlock.of(ch)
            return when (block) {
                Character.UnicodeBlock.CYRILLIC,
                Character.UnicodeBlock.CYRILLIC_SUPPLEMENTARY,
                Character.UnicodeBlock.CYRILLIC_EXTENDED_A,
                Character.UnicodeBlock.CYRILLIC_EXTENDED_B -> 2
                Character.UnicodeBlock.GREEK,
                Character.UnicodeBlock.GREEK_EXTENDED -> 3
                Character.UnicodeBlock.BASIC_LATIN,
                Character.UnicodeBlock.LATIN_1_SUPPLEMENT,
                Character.UnicodeBlock.LATIN_EXTENDED_A,
                Character.UnicodeBlock.LATIN_EXTENDED_B,
                Character.UnicodeBlock.LATIN_EXTENDED_ADDITIONAL -> 1
                Character.UnicodeBlock.ARABIC -> 4
                Character.UnicodeBlock.CJK_UNIFIED_IDEOGRAPHS,
                Character.UnicodeBlock.HIRAGANA,
                Character.UnicodeBlock.KATAKANA,
                Character.UnicodeBlock.HANGUL_SYLLABLES -> 5
                else -> 6
            }
        }

        private fun translateLeet(s: String, altI: Boolean): String {
            val sb = StringBuilder(s.length)
            for (ch in s) {
                sb.append(
                    when (ch) {
                        '0' -> 'o'
                        '1' -> if (altI) 'i' else 'l'
                        '3' -> 'e'
                        '4' -> 'a'
                        '5' -> 's'
                        '7' -> 't'
                        '8' -> 'b'
                        else -> ch
                    }
                )
            }
            return sb.toString()
        }

        private fun isMixedLeetspeakToken(tok: String): Boolean {
            if (tok.length < 3) return false
            var allDigits = true
            var allAlpha = true
            var allHex = true
            for (c in tok) {
                val isD = c in '0'..'9'
                val isA = c in 'a'..'z'
                if (!isD) allDigits = false
                if (!isA) allAlpha = false
                if (!isD && c !in 'a'..'f') allHex = false
            }
            if (allDigits || allAlpha) return false
            if (tok.length >= 8 && allHex) return false
            return INTERIOR_LEET_RE.containsMatchIn(tok) || LEADING_LEET_RE.matches(tok)
        }

        private fun computeLeetspeakSkeleton(fqdn: String): LeetResult {
            if (fqdn.isEmpty()) return LeetResult("", "", false)
            var hasLeet = false
            val labels = fqdn.split('.')
            val nLabels = labels.size
            val outL = ArrayList<String>(nLabels)
            val outI = ArrayList<String>(nLabels)
            for (idx in labels.indices) {
                val label = labels[idx]
                if (idx == nLabels - 1) {
                    outL.add(label)
                    outI.add(label)
                    continue
                }
                val sbL = StringBuilder(label.length)
                val sbI = StringBuilder(label.length)
                var pos = 0
                val len = label.length
                while (pos < len) {
                    val c = label[pos]
                    if (c == '-' || c == '_') {
                        sbL.append(c)
                        sbI.append(c)
                        pos++
                    } else {
                        var end = pos + 1
                        while (end < len && label[end] != '-' && label[end] != '_') end++
                        val part = label.substring(pos, end)
                        if (isMixedLeetspeakToken(part)) {
                            hasLeet = true
                            sbL.append(translateLeet(part, altI = false))
                            sbI.append(translateLeet(part, altI = true))
                        } else {
                            sbL.append(part)
                            sbI.append(part)
                        }
                        pos = end
                    }
                }
                outL.add(sbL.toString())
                outI.add(sbI.toString())
            }
            return LeetResult(outL.joinToString("."), outI.joinToString("."), hasLeet)
        }

        private fun computeSkeletonAndStats(unicodeFqdn: String): SkeletonStats {
            var confusableCount = 0
            var mixedScriptLabels = 0
            val labels = unicodeFqdn.split('.')
            val skelLabels = ArrayList<String>(labels.size)
            for (label in labels) {
                var scriptMask = 0
                val sb = StringBuilder(label.length)
                val decomposed = Normalizer.normalize(label, Normalizer.Form.NFKD)
                for (ch in decomposed) {
                    if (Character.getType(ch) == Character.NON_SPACING_MARK.toInt()) continue
                    val sc = scriptOfChar(ch)
                    if (sc != 0) scriptMask = scriptMask or (1 shl sc)
                    val mapped = CONFUSABLE_CHAR_MAP[ch]
                    if (mapped != null) {
                        if (mapped.length != 1 || mapped[0] != ch) confusableCount++
                        sb.append(mapped)
                    } else if (ch.code < 128) {
                        sb.append(ch)
                    } else {
                        confusableCount++
                        sb.append(ch)
                    }
                }
                if (Integer.bitCount(scriptMask) > 1) mixedScriptLabels++
                val joined = translateLeet(sb.toString(), altI = false)
                    .replace("rn", "m")
                    .replace("vv", "w")
                skelLabels.add(joined)
            }
            return SkeletonStats(skelLabels.joinToString("."), confusableCount, mixedScriptLabels)
        }

        private fun transliterateCyrillic(unicodeFqdn: String): String {
            val low = unicodeFqdn.lowercase(Locale.ROOT)
            val sb = StringBuilder(low.length)
            for (ch in low) {
                val mapped = CYRILLIC_TRANSLIT_MAP[ch]
                if (mapped != null) sb.append(mapped) else sb.append(ch)
            }
            return sb.toString()
        }

        private fun splitTokens(text: String): List<String> {
            if (text.isEmpty()) return emptyList()
            val out = ArrayList<String>(8)
            var start = -1
            for (i in text.indices) {
                val c = text[i]
                if (c == '-' || c == '_' || c == '.') {
                    if (start >= 0 && i > start) out.add(text.substring(start, i))
                    start = -1
                } else if (start < 0) {
                    start = i
                }
            }
            if (start >= 0 && text.length > start) out.add(text.substring(start))
            return out
        }

        private fun stripPublicSuffix(fqdn: String, publicSuffix: String): String {
            if (fqdn.isEmpty()) return ""
            if (publicSuffix.isNotEmpty() && fqdn.endsWith(".$publicSuffix")) {
                return fqdn.substring(0, fqdn.length - publicSuffix.length - 1)
            }
            return fqdn
        }

        private fun countLexiconHits(
            tokSet: Set<String>,
            joined: String,
            lexicon: Set<String>,
            prefixes: Array<String>
        ): Int {
            var hits = 0
            for (term in lexicon) {
                if (term in tokSet) {
                    hits++
                } else if (term.length >= 6 && term in joined) {
                    hits++
                }
            }
            if (prefixes.isNotEmpty()) {
                for (root in prefixes) {
                    if (root in lexicon && (root in tokSet || (root.length >= 6 && root in joined))) {
                        continue
                    }
                    val minTok = if (root.length <= 3) 5 else root.length
                    for (tok in tokSet) {
                        if (tok.length >= minTok && tok.startsWith(root)) {
                            hits++
                            break
                        }
                    }
                }
            }
            return hits
        }

        private fun charBitmask(s: String): Long {
            var m = 0L
            for (ch in s) {
                val o = ch.code
                m = when (o) {
                    in 97..122 -> m or (1L shl (o - 97))
                    in 48..57 -> m or (1L shl (26 + o - 48))
                    else -> m or (1L shl 36)
                }
            }
            return m
        }

        private fun boundedDamerauLevenshtein(a: String, b: String, maxDist: Int): Int {
            val la = a.length
            val lb = b.length
            if (abs(la - lb) > maxDist) return maxDist + 1
            if (a == b) return 0
            if (la == 0) return if (lb <= maxDist) lb else maxDist + 1
            if (lb == 0) return if (la <= maxDist) la else maxDist + 1

            val d = Array(la + 1) { IntArray(lb + 1) }
            for (i in 0..la) d[i][0] = i
            for (j in 0..lb) d[0][j] = j

            for (i in 1..la) {
                var rowMin = maxDist + 1
                val ai = a[i - 1]
                for (j in 1..lb) {
                    val cost = if (ai == b[j - 1]) 0 else 1
                    var v = minOf(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
                    if (i > 1 && j > 1 && ai == b[j - 2] && a[i - 2] == b[j - 1]) {
                        v = minOf(v, d[i - 2][j - 2] + cost)
                    }
                    d[i][j] = v
                    if (v < rowMin) rowMin = v
                }
                if (rowMin > maxDist && i < minOf(la, lb)) {
                    if (rowMin - abs((la - i) - (lb - minOf(i, lb))) > maxDist) {
                        return maxDist + 1
                    }
                }
            }
            val res = d[la][lb]
            return if (res <= maxDist) res else maxDist + 1
        }

        fun load(input: InputStream): BrandAndLureAnalyzer {
            val entries = ArrayList<BrandEntry>(160)
            var idxCounter = 0

            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { section ->
                    when (section) {
                        "uzbekistan_brands", "global_brands" -> {
                            val isUz = section == "uzbekistan_brands"
                            reader.readArray {
                                entries.add(readBrand(reader, idxCounter++, isUz))
                            }
                        }
                        else -> reader.skipValue()
                    }
                }
            }
            return buildFromEntries(entries)
        }

        fun loadYaml(input: InputStream): BrandAndLureAnalyzer {
            val entries = ArrayList<BrandEntry>(200)
            var idxCounter = 0
            var currentIsUz: Boolean? = null

            var name: String? = null
            var aliases: List<String> = emptyList()
            var domains: Set<String> = emptySet()
            var boundaryOnly = false
            var boundaryAliases: Set<String> = emptySet()
            var excludeSubstr: List<String> = emptyList()

            fun flushCurrent() {
                val n = name ?: return
                val isUz = currentIsUz ?: return
                entries.add(
                    BrandEntry(
                        idx = idxCounter++,
                        name = n,
                        aliases = aliases,
                        officialDomains = domains,
                        isUz = isUz,
                        boundaryOnly = boundaryOnly,
                        boundaryAliases = boundaryAliases,
                        excludeSubstr = excludeSubstr
                    )
                )
                name = null
                aliases = emptyList()
                domains = emptySet()
                boundaryOnly = false
                boundaryAliases = emptySet()
                excludeSubstr = emptyList()
            }

            input.bufferedReader(Charsets.UTF_8).use { br ->
                var rawLine = br.readLine()
                while (rawLine != null) {
                    val trimmed = rawLine.trim()
                    if (trimmed.isNotEmpty() && !trimmed.startsWith("#")) {
                        when {
                            trimmed == "uzbekistan_brands:" -> {
                                flushCurrent()
                                currentIsUz = true
                            }
                            trimmed == "global_brands:" -> {
                                flushCurrent()
                                currentIsUz = false
                            }
                            trimmed.startsWith("- name:") -> {
                                flushCurrent()
                                name = unquoteYamlScalar(trimmed.removePrefix("- name:").trim()).lowercase(Locale.ROOT)
                            }
                            name != null -> {
                                val colon = trimmed.indexOf(':')
                                if (colon > 0) {
                                    val field = trimmed.substring(0, colon).trim()
                                    val value = trimmed.substring(colon + 1).trim()
                                    when (field) {
                                        "aliases" -> aliases = parseInlineYamlList(value)
                                        "official_domains" -> domains = parseInlineYamlList(value).toHashSet()
                                        "boundary_only" -> boundaryOnly = value.equals("true", ignoreCase = true)
                                        "boundary_aliases" -> boundaryAliases = parseInlineYamlList(value).toHashSet()
                                        "exclude_substr" -> excludeSubstr = parseInlineYamlList(value)
                                    }
                                }
                            }
                        }
                    }
                    rawLine = br.readLine()
                }
                flushCurrent()
            }
            check(entries.isNotEmpty()) { "No brand entries loaded from YAML" }
            return buildFromEntries(entries)
        }

        private fun unquoteYamlScalar(s: String): String {
            if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith('\'') && s.endsWith('\'')))) {
                return s.substring(1, s.length - 1).trim()
            }
            return s.trim()
        }

        private fun parseInlineYamlList(raw: String): List<String> {
            val trimmed = raw.trim()
            if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return emptyList()
            return ModelJsonReader(trimmed.byteInputStream(Charsets.UTF_8))
                .readStringList()
                .map { it.trim().lowercase(Locale.ROOT) }
                .filter { it.isNotEmpty() }
        }

        private fun buildFromEntries(entries: List<BrandEntry>): BrandAndLureAnalyzer {
            val allOfficial = HashSet<String>(320)
            val tokenToEntries = HashMap<String, ArrayList<BrandEntry>>(512)
            val substrAliasToEntries = HashMap<String, ArrayList<BrandEntry>>(320)
            val substrAliases = HashSet<String>(320)
            val fuzzyByLen = HashMap<Int, ArrayList<FuzzyAlias>>(24)

            for (entry in entries) {
                allOfficial.addAll(entry.officialDomains)
                val entryAliasSet = entry.aliases.toHashSet()
                for (alias in entry.aliases) {
                    tokenToEntries.getOrPut(alias) { ArrayList(2) }.add(entry)
                    if (!entry.boundaryOnly && alias !in entry.boundaryAliases && alias.length > 3) {
                        substrAliasToEntries.getOrPut(alias) { ArrayList(2) }.add(entry)
                        substrAliases.add(alias)
                    }
                    if (alias.length >= 4) {
                        fuzzyByLen.getOrPut(alias.length) { ArrayList(16) }.add(
                            FuzzyAlias(
                                alias = alias,
                                isUz = entry.isUz,
                                officialDomains = entry.officialDomains,
                                charMask = charBitmask(alias),
                                excludeSubstr = entry.excludeSubstr,
                                brandName = entry.name,
                                entryAliases = entryAliasSet
                            )
                        )
                    }
                }
            }

            val substrBuckets = HashMap<Int, Array<String>>(256)
            if (substrAliases.isNotEmpty()) {
                val grouped = HashMap<Int, ArrayList<String>>(256)
                for (alias in substrAliases.sortedByDescending { it.length }) {
                    val key = (alias[0].code shl 16) or alias[1].code
                    grouped.getOrPut(key) { ArrayList(4) }.add(alias)
                }
                for ((key, list) in grouped) {
                    substrBuckets[key] = list.toTypedArray()
                }
            }

            return BrandAndLureAnalyzer(
                entries = entries,
                allOfficialDomains = allOfficial,
                tokenToEntries = tokenToEntries,
                substrAliasToEntries = substrAliasToEntries,
                substrBuckets = substrBuckets,
                fuzzyAliasesByLen = fuzzyByLen
            )
        }

        private fun readBrand(reader: ModelJsonReader, idx: Int, isUz: Boolean): BrandEntry {
            var name = ""
            var aliases: List<String> = emptyList()
            var domains: Set<String> = emptySet()
            var boundaryOnly = false
            var boundaryAliases: Set<String> = emptySet()
            var excludeSubstr: List<String> = emptyList()
            reader.readObject { field ->
                when (field) {
                    "name" -> name = reader.readString().trim().lowercase(Locale.ROOT)
                    "aliases" -> aliases = reader.readStringList().map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }
                    "official_domains" -> domains = reader.readStringList().map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toHashSet()
                    "boundary_only" -> boundaryOnly = reader.readBoolean()
                    "boundary_aliases" -> boundaryAliases = reader.readStringList().map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toHashSet()
                    "exclude_substr" -> excludeSubstr = reader.readStringList().map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }
                    else -> reader.skipValue()
                }
            }
            return BrandEntry(idx, name, aliases, domains, isUz, boundaryOnly, boundaryAliases, excludeSubstr)
        }
    }
}
