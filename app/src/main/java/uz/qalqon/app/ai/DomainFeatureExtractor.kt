package uz.qalqon.app.ai

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.nio.LongBuffer
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * Extracts all 5 FUSION-3 input tensors for a normalized domain:
 * - `text`: FloatArray(65536) (`qalqon/features/v4_text.py`)
 * - `structure`: FloatArray(141) (`qalqon/features/pipeline.py`: 58 lexical + 40 structural + 20 brand + 23 multilingual)
 * - `bodyText`: FloatArray(32768) (`Fusion-1-upgrade/body_text.py`)
 * - `charIds`: LongArray(80) (`Fusion-1-upgrade/char_model.py`)
 * - `infraFeatures`: FloatArray(22) (`fusion3/infra_features.py`)
 *
 * Pure JVM (no Android dependencies).
 */
internal class DomainFeatureExtractor(
    private val psl: PslParser,
    private val benignMarkov: MarkovBinaryIndex.MarkovTable,
    private val phishMarkov: MarkovBinaryIndex.MarkovTable,
    private val mainstreamBenignMarkov: MarkovBinaryIndex.MarkovTable,
    private val mainstreamPhishMarkov: MarkovBinaryIndex.MarkovTable,
    private val suffixPriors: SuffixPriorTable,
    private val tokenPriors: TokenPriorTable,
    private val brandAndLure: BrandAndLureAnalyzer,
    private val infraExtractor: InfraFeatureExtractor
) {
    data class MarkovStats(
        val mean2: Double,
        val mean3: Double,
        val oov3: Double,
        val mean4: Double,
        val oov4: Double
    )

    class SuffixPriorTable private constructor(
        private val priorLogodds: Double,
        private val psufLogodds: HashMap<String, Float>,
        private val isufLogodds: HashMap<String, Float>,
        private val psufLogFreq: HashMap<String, Float>
    ) {
        data class SuffixScores(val psLo: Double, val isLo: Double, val psFreq: Double)

        fun score(psl: PslParser.ParsedDomain): SuffixScores {
            val psLo = psufLogodds[psl.suffix]?.toDouble() ?: priorLogodds
            val isLo = isufLogodds[psl.icannSuffix]?.toDouble() ?: priorLogodds
            val psFr = psufLogFreq[psl.suffix]?.toDouble() ?: 0.0
            return SuffixScores(psLo, isLo, psFr)
        }

        companion object {
            fun load(input: InputStream): SuffixPriorTable {
                var prior = 0.0
                val psLo = HashMap<String, Float>(2048)
                val isLo = HashMap<String, Float>(1024)
                val psFr = HashMap<String, Float>(2048)

                ModelJsonReader.openAutoDecompress(input).use { stream ->
                    val reader = ModelJsonReader(stream)
                    reader.readObject { key ->
                        when (key) {
                            "prior_logodds" -> prior = reader.readDouble()
                            "psuf_logodds" -> reader.readObject { k -> psLo[k] = reader.readDouble().toFloat() }
                            "isuf_logodds" -> reader.readObject { k -> isLo[k] = reader.readDouble().toFloat() }
                            "psuf_log_freq" -> reader.readObject { k -> psFr[k] = reader.readDouble().toFloat() }
                            else -> reader.skipValue()
                        }
                    }
                }
                return SuffixPriorTable(prior, psLo, isLo, psFr)
            }
        }
    }

    class TokenPriorTable private constructor(
        private val tokenLogodds: HashMap<String, Float>
    ) {
        data class TokenScores(
            val tokMax: Double,
            val tokMean: Double,
            val tokMin: Double,
            val affMax: Double,
            val affMean: Double,
            val subMax: Double
        )

        fun score(psl: PslParser.ParsedDomain): TokenScores {
            val sld = psl.sld
            val sub = psl.sub

            var tokCount = 0
            var tokSum = 0.0
            var tokMax = Double.NEGATIVE_INFINITY
            var tokMin = Double.POSITIVE_INFINITY
            if (sld.isNotEmpty()) {
                for (t in splitOnChars(sld, includeDot = false)) {
                    if (t.length >= 2) {
                        val v = tokenLogodds["tok:$t"]?.toDouble()
                        if (v != null) {
                            tokCount++
                            tokSum += v
                            if (v > tokMax) tokMax = v
                            if (v < tokMin) tokMin = v
                        }
                    }
                }
            }

            var affCount = 0
            var affSum = 0.0
            var affMax = Double.NEGATIVE_INFINITY
            if (sld.length >= 5) {
                for (key in arrayOf(
                    "p3:${sld.substring(0, 3)}",
                    "s3:${sld.substring(sld.length - 3)}"
                )) {
                    val v = tokenLogodds[key]?.toDouble()
                    if (v != null) {
                        affCount++
                        affSum += v
                        if (v > affMax) affMax = v
                    }
                }
            }
            if (sld.length >= 6) {
                for (key in arrayOf(
                    "p4:${sld.substring(0, 4)}",
                    "s4:${sld.substring(sld.length - 4)}"
                )) {
                    val v = tokenLogodds[key]?.toDouble()
                    if (v != null) {
                        affCount++
                        affSum += v
                        if (v > affMax) affMax = v
                    }
                }
            }

            var subHas = false
            var subMax = Double.NEGATIVE_INFINITY
            if (sub.isNotEmpty()) {
                for (t in splitOnChars(sub, includeDot = true)) {
                    if (t.length >= 2) {
                        val v = tokenLogodds["sub:$t"]?.toDouble()
                        if (v != null) {
                            subHas = true
                            if (v > subMax) subMax = v
                        }
                    }
                }
            }

            return TokenScores(
                tokMax = if (tokCount > 0) tokMax else 0.0,
                tokMean = if (tokCount > 0) tokSum / tokCount.toDouble() else 0.0,
                tokMin = if (tokCount > 0) tokMin else 0.0,
                affMax = if (affCount > 0) affMax else 0.0,
                affMean = if (affCount > 0) affSum / affCount.toDouble() else 0.0,
                subMax = if (subHas) subMax else 0.0
            )
        }

        private fun splitOnChars(text: String, includeDot: Boolean): List<String> {
            val out = ArrayList<String>(8)
            var start = -1
            for (i in text.indices) {
                val c = text[i]
                val isSep = c == '-' || c == '_' || (includeDot && c == '.')
                if (isSep) {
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
            fun load(input: InputStream): TokenPriorTable {
                val table = HashMap<String, Float>(65_536)
                ModelJsonReader.openAutoDecompress(input).use { stream ->
                    val reader = ModelJsonReader(stream)
                    reader.readObject { key ->
                        if (key == "token_logodds") {
                            reader.readObject { k -> table[k] = reader.readDouble().toFloat() }
                        } else {
                            reader.skipValue()
                        }
                    }
                }
                return TokenPriorTable(table)
            }
        }
    }

    data class ExtractedFeatures(
        val text: FloatArray,
        val structure: FloatArray,
        val bodyText: FloatArray,
        val charIds: LongArray,
        val infraFeatures: FloatArray,
        val parsed: PslParser.ParsedDomain,
        val brandLure: BrandAndLureAnalyzer.BrandLureResult
    )

    /**
     * Reusable direct native buffers for zero-LOS-allocation, zero-heap-copy ONNX inference.
     * Sparse text/body vectors are cleared using only touched indices (~100 writes vs 384 KiB memset).
     */
    internal class FeatureWorkspace {
        val textBuf: FloatBuffer = ByteBuffer.allocateDirect(Fusion2Encoders.TEXT_BINS * 4)
            .order(ByteOrder.nativeOrder()).asFloatBuffer()
        val bodyBuf: FloatBuffer = ByteBuffer.allocateDirect(Fusion2Encoders.BODY_BINS * 4)
            .order(ByteOrder.nativeOrder()).asFloatBuffer()
        val structBuf: FloatBuffer = ByteBuffer.allocateDirect(141 * 4)
            .order(ByteOrder.nativeOrder()).asFloatBuffer()
        val charBuf: LongBuffer = ByteBuffer.allocateDirect(Fusion2Encoders.CHAR_MAX_LEN * 8)
            .order(ByteOrder.nativeOrder()).asLongBuffer()
        val infraBuf: FloatBuffer = ByteBuffer.allocateDirect(InfraFeatureExtractor.INFRA_FEATURE_COUNT * 4)
            .order(ByteOrder.nativeOrder()).asFloatBuffer()
        val structArray = FloatArray(141)
        val doubleScratch = DoubleArray(141)
        val textDirty = ArrayList<Int>(256)
        val bodyDirty = ArrayList<Int>(256)

        fun reset() {
            for (i in textDirty.indices) textBuf.put(textDirty[i], 0.0f)
            textDirty.clear()
            for (i in bodyDirty.indices) bodyBuf.put(bodyDirty[i], 0.0f)
            bodyDirty.clear()
            doubleScratch.fill(0.0)
            textBuf.position(0).limit(Fusion2Encoders.TEXT_BINS)
            bodyBuf.position(0).limit(Fusion2Encoders.BODY_BINS)
            structBuf.position(0).limit(141)
            charBuf.position(0).limit(Fusion2Encoders.CHAR_MAX_LEN)
            infraBuf.position(0).limit(InfraFeatureExtractor.INFRA_FEATURE_COUNT)
        }
    }

    data class ExtractedMeta(
        val parsed: PslParser.ParsedDomain,
        val brandLure: BrandAndLureAnalyzer.BrandLureResult
    )

    fun extract(norm: BrandAndLureAnalyzer.NormalizedDomain): ExtractedFeatures {
        val ws = FeatureWorkspace()
        val meta = extractInto(norm, ws)
        val textVec = FloatArray(Fusion2Encoders.TEXT_BINS)
        val bodyVec = FloatArray(Fusion2Encoders.BODY_BINS)
        val charIds = LongArray(Fusion2Encoders.CHAR_MAX_LEN)
        val infraVec = FloatArray(InfraFeatureExtractor.INFRA_FEATURE_COUNT)
        ws.textBuf.position(0); ws.textBuf.get(textVec)
        ws.bodyBuf.position(0); ws.bodyBuf.get(bodyVec)
        ws.charBuf.position(0); ws.charBuf.get(charIds)
        ws.infraBuf.position(0); ws.infraBuf.get(infraVec)
        return ExtractedFeatures(
            text = textVec,
            structure = ws.structArray.copyOf(),
            bodyText = bodyVec,
            charIds = charIds,
            infraFeatures = infraVec,
            parsed = meta.parsed,
            brandLure = meta.brandLure
        )
    }

    internal fun extractInto(
        norm: BrandAndLureAnalyzer.NormalizedDomain,
        ws: FeatureWorkspace
    ): ExtractedMeta {
        ws.reset()
        val parsed = psl.parse(norm.asciiFqdn)
        val fqdn = parsed.fqdn.ifEmpty { norm.asciiFqdn }
        val sld = parsed.sld
        val sub = parsed.sub
        val suf = parsed.suffix
        val body = if (sub.isNotEmpty()) "$sub.$sld" else sld
        val bodyNoDots = body.replace(".", "")

        val f = ws.doubleScratch

        // ==================== 1. LEXICAL ENGINE (58 features: 0..57) ====================
        val bLen = maxOf(bodyNoDots.length, 1).toDouble()
        val sLen = maxOf(sld.length, 1).toDouble()

        var bDigits = 0
        var bAlpha = 0
        var bHyphen = 0
        var bVowels = 0
        var bHex = 0
        val bUnique = HashSet<Char>(32)

        var maxDigitRun = 0; var curD = 0
        var maxConsRun = 0; var curC = 0
        var maxVowelRun = 0; var curV = 0
        var maxHyphenRun = 0; var curH = 0
        var maxAlphaRun = 0; var curA = 0
        var digitClusters = 0

        for (c in bodyNoDots) {
            bUnique.add(c)
            val isD = c in '0'..'9'
            val isA = c in 'a'..'z'
            val isV = isVowel(c)
            if (isD) {
                if (curD == 0) digitClusters++
                bDigits++
                curD++; if (curD > maxDigitRun) maxDigitRun = curD
            } else curD = 0
            if (isA) {
                bAlpha++
                curA++; if (curA > maxAlphaRun) maxAlphaRun = curA
                if (isV) {
                    curV++; if (curV > maxVowelRun) maxVowelRun = curV
                    curC = 0
                } else {
                    curC++; if (curC > maxConsRun) maxConsRun = curC
                    curV = 0
                }
            } else {
                curA = 0; curC = 0; curV = 0
            }
            if (c == '-') {
                bHyphen++
                curH++; if (curH > maxHyphenRun) maxHyphenRun = curH
            } else curH = 0
            if (isV) bVowels++
            if (isD || c in 'a'..'f') bHex++
        }
        val bCons = maxOf(bAlpha - bVowels, 0)
        val bAlnum = maxOf(bDigits + bAlpha, 1).toDouble()

        var sDigits = 0
        var sAlpha = 0
        var sHyphen = 0
        var sVowels = 0
        val sUnique = HashSet<Char>(24)
        var consClusterChars = 0
        var sldConsRun = 0
        var cvTrans = 0
        var prevIsV: Int = -1 // -1=none, 0=cons, 1=vowel

        for (c in sld) {
            sUnique.add(c)
            val isD = c in '0'..'9'
            val isA = c in 'a'..'z'
            val isV = isVowel(c)
            if (isD) sDigits++
            if (isA) sAlpha++
            if (c == '-') sHyphen++
            if (isV) sVowels++
            if (isA && !isV) {
                sldConsRun++
            } else {
                if (sldConsRun >= 3) consClusterChars += sldConsRun
                sldConsRun = 0
            }
            if (isA) {
                val curIsV = if (isV) 1 else 0
                if (prevIsV >= 0 && curIsV != prevIsV) cvTrans++
                prevIsV = curIsV
            } else {
                prevIsV = -1
            }
        }
        if (sldConsRun >= 3) consClusterChars += sldConsRun
        val cvTransRate = cvTrans.toDouble() / maxOf(sAlpha - 1, 1).toDouble()

        val bodyLabels = body.split('.').filter { it.isNotEmpty() }
        var hasLongHex = 0.0
        var hasRandomAlnum = 0.0
        var maxTokLen = 0
        var minTokLen = Int.MAX_VALUE
        var hasTok = false

        for (lbl in bodyLabels) {
            for (tok in lbl.split('-')) {
                if (tok.isEmpty()) continue
                hasTok = true
                val tl = tok.length
                if (tl > maxTokLen) maxTokLen = tl
                if (tl < minTokLen) minTokLen = tl

                if (tl >= 8 && tok.all { it in '0'..'9' || it in 'a'..'f' }) {
                    if (tok.any { it in '0'..'9' } && tok.any { it in 'a'..'f' }) {
                        hasLongHex = 1.0
                    }
                }
                if (tl in 4..12) {
                    var nAlphaT = 0
                    var nDigT = 0
                    var nConsT = 0
                    for (c in tok) {
                        if (c in 'a'..'z') {
                            nAlphaT++
                            if (!isVowel(c)) nConsT++
                        } else if (c in '0'..'9') {
                            nDigT++
                        }
                    }
                    if (nAlphaT >= 2 && nDigT >= 1 && !RANDOM_ALNUM_SAFE_SUFFIXES.any { tok.endsWith(it) }) {
                        var hasInteriorDigit = false
                        for (i in 1 until tl - 1) {
                            if (tok[i - 1] in 'a'..'z' && tok[i] in '0'..'9' && tok[i + 1] in 'a'..'z') {
                                hasInteriorDigit = true
                                break
                            }
                        }
                        if (hasInteriorDigit || (nConsT.toDouble() / maxOf(nAlphaT, 1).toDouble() > 0.72)) {
                            hasRandomAlnum = 1.0
                        }
                    }
                }
            }
        }
        if (!hasTok) minTokLen = 0

        val mSld = benignMarkov.scoreTextFull(sld)
        val pmSld = phishMarkov.scoreTextFull(sld)
        val mBody: MarkovStats
        val pmBody: MarkovStats
        val m3Sub: Double
        val pm3Sub: Double
        if (sub.isNotEmpty()) {
            mBody = benignMarkov.scoreTextFull(body)
            pmBody = phishMarkov.scoreTextFull(body)
            m3Sub = benignMarkov.scoreTextFull(sub).mean3
            pm3Sub = phishMarkov.scoreTextFull(sub).mean3
        } else {
            mBody = mSld
            pmBody = pmSld
            m3Sub = 0.0
            pm3Sub = 0.0
        }

        val worstLblLlr3 = if (sub.isNotEmpty() && bodyLabels.size > 1) {
            var best = Double.NEGATIVE_INFINITY
            for (lbl in bodyLabels) {
                val llr = phishMarkov.scoreTextFull(lbl).mean3 - benignMarkov.scoreTextFull(lbl).mean3
                if (llr > best) best = llr
            }
            best
        } else {
            pmSld.mean3 - mSld.mean3
        }

        val mmSld = mainstreamBenignMarkov.scoreTextFull(sld)
        val mpmSld = mainstreamPhishMarkov.scoreTextFull(sld)
        val ms3LlrSld = mpmSld.mean3 - mmSld.mean3
        val ms4LlrSld = mpmSld.mean4 - mmSld.mean4
        val ms3LlrBody: Double
        val ms3LlrSub: Double
        if (sub.isNotEmpty()) {
            ms3LlrBody = mainstreamPhishMarkov.scoreTextFull(body).mean3 - mainstreamBenignMarkov.scoreTextFull(body).mean3
            ms3LlrSub = mainstreamPhishMarkov.scoreTextFull(sub).mean3 - mainstreamBenignMarkov.scoreTextFull(sub).mean3
        } else {
            ms3LlrBody = ms3LlrSld
            ms3LlrSub = 0.0
        }

        val sldStrippedTrail = sld.trimEnd { it in '0'..'9' }
        val sDigitsExclTrail = sldStrippedTrail.count { it in '0'..'9' }
        val trailingDigitLen = sld.length - sldStrippedTrail.length
        val trailingDigits = sld.substring(sldStrippedTrail.length)
        val trailingSerial = if (trailingDigitLen >= 4 && !(trailingDigitLen == 4 && trailingDigits >= "1990" && trailingDigits <= "2030")) {
            1.0
        } else {
            0.0
        }
        val sldLongUnhyphenated = if (sld.length >= 15 && '-' !in sld) 1.0 else 0.0
        val scamMorpheme = if (sld.length >= 7 && SCAM_SUFFIX_MORPHEMES.any { sld.endsWith(it) }) 1.0 else 0.0

        f[0] = bDigits / bLen
        f[1] = bAlpha / bLen
        f[2] = bHyphen / bLen
        f[3] = bVowels.toDouble() / maxOf(bAlpha, 1).toDouble()
        f[4] = bCons.toDouble() / maxOf(bAlpha, 1).toDouble()
        f[5] = bHex.toDouble() / bAlnum
        f[6] = bUnique.size.toDouble() / bLen
        f[7] = sDigits / sLen
        f[8] = sHyphen / sLen
        f[9] = sVowels.toDouble() / maxOf(sAlpha, 1).toDouble()
        f[10] = sUnique.size.toDouble() / sLen
        f[11] = countDigitAlphaTransitions(bodyNoDots).toDouble() / bLen
        f[12] = countDigitAlphaTransitions(sld).toDouble() / sLen
        f[13] = charContinuationRate(bodyNoDots)
        f[14] = maxDigitRun.toDouble()
        f[15] = maxConsRun.toDouble()
        f[16] = maxHyphenRun.toDouble()
        f[17] = if (sld.isNotEmpty() && sDigits == sld.length) 1.0 else 0.0
        f[18] = if (bodyLabels.any { lbl -> lbl.all { it in '0'..'9' } }) 1.0 else 0.0
        f[19] = if (sld.isNotEmpty() && sld[0] in '0'..'9') 1.0 else 0.0
        f[20] = if (sld.isNotEmpty() && sld.last() in '0'..'9') 1.0 else 0.0
        f[21] = hasLongHex
        f[22] = mSld.mean2
        f[23] = mSld.mean3
        f[24] = mSld.oov3
        f[25] = mBody.mean2
        f[26] = sDigits.toDouble()
        f[27] = maxAlphaRun.toDouble()
        f[28] = consClusterChars.toDouble() / sLen
        f[29] = pmSld.mean2
        f[30] = pmSld.mean3
        f[31] = pmSld.oov3
        f[32] = pmSld.mean2 - mSld.mean2
        f[33] = pmSld.mean3 - mSld.mean3
        f[34] = pmBody.mean2 - mBody.mean2
        f[35] = sDigitsExclTrail.toDouble() / sLen
        f[36] = cvTransRate
        f[37] = maxVowelRun.toDouble()
        f[38] = trailingDigitLen.toDouble()
        f[39] = trailingSerial
        f[40] = digitClusters.toDouble()
        f[41] = hasRandomAlnum
        f[42] = sldLongUnhyphenated
        f[43] = maxTokLen.toDouble()
        f[44] = minTokLen.toDouble()
        f[45] = scamMorpheme
        f[46] = mSld.mean4
        f[47] = mSld.oov4
        f[48] = pmSld.mean4
        f[49] = pmSld.oov4
        f[50] = pmSld.mean4 - mSld.mean4
        f[51] = pmBody.mean3 - mBody.mean3
        f[52] = if (sub.isNotEmpty()) pm3Sub - m3Sub else 0.0
        f[53] = worstLblLlr3
        f[54] = ms3LlrSld
        f[55] = ms4LlrSld
        f[56] = ms3LlrBody
        f[57] = ms3LlrSub

        // ==================== 2. STRUCTURAL ENGINE (40 features: 58..97) ====================
        val fqdnDenom = maxOf(fqdn.length, 1).toDouble()
        val allLabels = fqdn.split('.').filter { it.isNotEmpty() }
        val subLabels = sub.split('.').filter { it.isNotEmpty() }
        val bodyTokens = tokenize(body)

        var maxLbl = 0
        var minLbl = 0
        var meanLbl = 0.0
        var stdLbl = 0.0
        var maxLblEnt = 0.0
        if (bodyLabels.isNotEmpty()) {
            minLbl = Int.MAX_VALUE
            var sumL = 0.0
            for (lbl in bodyLabels) {
                if (lbl.length > maxLbl) maxLbl = lbl.length
                if (lbl.length < minLbl) minLbl = lbl.length
                sumL += lbl.length.toDouble()
                val e = shannonEntropy(lbl)
                if (e > maxLblEnt) maxLblEnt = e
            }
            meanLbl = sumL / bodyLabels.size.toDouble()
            var varL = 0.0
            for (lbl in bodyLabels) {
                val d = lbl.length.toDouble() - meanLbl
                varL += d * d
            }
            stdLbl = sqrt(varL / bodyLabels.size.toDouble())
        }

        val icannTld = if (parsed.icannSuffix.isNotEmpty()) parsed.icannSuffix.substringAfterLast('.') else ""
        val isCcTld = if (icannTld.length == 2 && icannTld.all { it in 'a'..'z' }) 1.0 else 0.0
        val isUzTld = if (icannTld == "uz") 1.0 else 0.0
        val isCommonGtld = if (icannTld in COMMON_GTLDS) 1.0 else 0.0

        var hasTldEmbed = 0.0
        if (bodyTokens.size >= 2) {
            val checkLimit = if (subLabels.isEmpty()) bodyTokens.size - 1 else bodyTokens.size
            for (i in 0 until checkLimit) {
                if (bodyTokens[i] in TLD_EMBED_TOKENS) {
                    hasTldEmbed = 1.0
                    break
                }
            }
        }

        val fqdnEnt = shannonEntropy(fqdn.replace(".", ""))
        val sldEnt = shannonEntropy(sld)
        val sldNormEnt = if (sld.length > 1) sldEnt / (ln(sld.length.toDouble()) / LN2) else 0.0
        val subEnt = if (sub.isNotEmpty()) shannonEntropy(sub.replace(".", "")) else 0.0

        var looksCdn = 0.0
        if (subLabels.isNotEmpty()) {
            if (subLabels.any { it in CDN_INFRA_PREFIXES }) {
                looksCdn = 1.0
            } else if (subLabels.any { lbl ->
                    CDN_NUMBERED_PREFIXES.any { p ->
                        lbl.startsWith(p) && lbl.length > p.length &&
                            (lbl[p.length] == '-' || lbl[p.length] in '0'..'9')
                    }
                }
            ) {
                looksCdn = 1.0
            } else if (subLabels.size == 1 && subLabels[0].length >= 10 &&
                subLabels[0].all { it in 'a'..'z' || it in '0'..'9' } &&
                subLabels[0].any { it in '0'..'9' } &&
                subLabels[0].any { it in 'a'..'z' }
            ) {
                looksCdn = 1.0
            }
        }

        val numSubFlag = if (subLabels.any { lbl -> lbl.all { it in '0'..'9' } }) 1.0 else 0.0
        val cleanInfraFlag = if (!parsed.isPrivateSuffix && subLabels.size == 1 && subLabels[0] in CLEAN_INFRA_SINGLE_SUBS) 1.0 else 0.0
        val sp = suffixPriors.score(parsed)
        val tp = tokenPriors.score(parsed)

        f[58] = fqdn.length.toDouble()
        f[59] = bodyNoDots.length.toDouble()
        f[60] = sld.length.toDouble()
        f[61] = sub.length.toDouble()
        f[62] = suf.length.toDouble()
        f[63] = sld.length.toDouble() / fqdnDenom
        f[64] = sub.length.toDouble() / fqdnDenom
        f[65] = allLabels.size.toDouble()
        f[66] = subLabels.size.toDouble()
        f[67] = bodyTokens.size.toDouble()
        f[68] = body.count { it == '-' }.toDouble()
        f[69] = sHyphen.toDouble()
        f[70] = maxLbl.toDouble()
        f[71] = minLbl.toDouble()
        f[72] = meanLbl
        f[73] = stdLbl
        f[74] = if (parsed.isPrivateSuffix) 1.0 else 0.0
        f[75] = parsed.suffixLabelCount.toDouble()
        f[76] = isCcTld
        f[77] = isUzTld
        f[78] = isCommonGtld
        f[79] = hasTldEmbed
        f[80] = fqdnEnt
        f[81] = sldEnt
        f[82] = sldNormEnt
        f[83] = subEnt
        f[84] = maxLblEnt
        f[85] = subEnt - sldEnt
        f[86] = looksCdn
        f[87] = numSubFlag
        f[88] = cleanInfraFlag
        f[89] = sp.psLo
        f[90] = sp.isLo
        f[91] = sp.psFreq
        f[92] = tp.tokMax
        f[93] = tp.tokMean
        f[94] = tp.tokMin
        f[95] = tp.affMax
        f[96] = tp.affMean
        f[97] = tp.subMax

        // ==================== 3 & 4. BRAND (20: 98..117) + MULTILINGUAL (23: 118..140) ====================
        val br = brandAndLure.analyze(norm, parsed, isCommonGtld)
        System.arraycopy(br.brandFeatures, 0, f, 98, 20)
        System.arraycopy(br.multilingualFeatures, 0, f, 118, 23)

        val structFloat = ws.structArray
        for (i in 0 until 141) {
            val v = f[i].toFloat()
            structFloat[i] = v
            ws.structBuf.put(i, v)
        }
        ws.structBuf.position(0).limit(141)
        Fusion2Encoders.encodeTextInto(norm.asciiFqdn, ws.textBuf, ws.textDirty)
        ws.textBuf.position(0).limit(Fusion2Encoders.TEXT_BINS)
        Fusion2Encoders.encodeBodyTextInto(parsed, ws.bodyBuf, ws.bodyDirty)
        ws.bodyBuf.position(0).limit(Fusion2Encoders.BODY_BINS)
        Fusion2Encoders.encodeCharIdsInto(parsed, ws.charBuf)
        ws.charBuf.position(0).limit(Fusion2Encoders.CHAR_MAX_LEN)
        val infraVec = infraExtractor.extract(norm, parsed, structFloat)
        ws.infraBuf.position(0).limit(InfraFeatureExtractor.INFRA_FEATURE_COUNT)
        ws.infraBuf.put(infraVec)
        ws.infraBuf.position(0).limit(InfraFeatureExtractor.INFRA_FEATURE_COUNT)

        return ExtractedMeta(
            parsed = parsed,
            brandLure = br
        )
    }

    private fun isVowel(c: Char): Boolean =
        c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y'

    private fun countDigitAlphaTransitions(text: String): Int {
        if (text.length < 2) return 0
        var trans = 0
        var prev = 0
        for (ch in text) {
            val cur = when {
                ch in 'a'..'z' -> 1
                ch in '0'..'9' -> 2
                else -> 0
            }
            if (cur != 0 && prev != 0 && cur != prev) trans++
            if (cur != 0) prev = cur
        }
        return trans
    }

    private fun charContinuationRate(text: String): Double {
        if (text.isEmpty()) return 0.0
        var max1 = 0; var max2 = 0; var max3 = 0
        fun cls(c: Char) = when {
            c in 'a'..'z' -> 1
            c in '0'..'9' -> 2
            else -> 3
        }
        var curCls = cls(text[0])
        var curRun = 1
        for (i in 1 until text.length) {
            val c = cls(text[i])
            if (c == curCls) {
                curRun++
            } else {
                when (curCls) {
                    1 -> if (curRun > max1) max1 = curRun
                    2 -> if (curRun > max2) max2 = curRun
                    else -> if (curRun > max3) max3 = curRun
                }
                curCls = c
                curRun = 1
            }
        }
        when (curCls) {
            1 -> if (curRun > max1) max1 = curRun
            2 -> if (curRun > max2) max2 = curRun
            else -> if (curRun > max3) max3 = curRun
        }
        return (max1 + max2 + max3).toDouble() / text.length.toDouble()
    }

    private fun tokenize(text: String): List<String> {
        if (text.isEmpty()) return emptyList()
        val result = ArrayList<String>(8)
        var start = -1
        for (i in text.indices) {
            val c = text[i]
            if (c == '.' || c == '-' || c == '_') {
                if (start >= 0 && i > start) result.add(text.substring(start, i))
                start = -1
            } else if (start < 0) {
                start = i
            }
        }
        if (start >= 0 && text.length > start) result.add(text.substring(start))
        return result
    }

    private fun shannonEntropy(s: String): Double {
        val n = s.length
        if (n <= 1) return 0.0
        val counts = IntArray(128)
        var extra: HashMap<Char, Int>? = null
        for (c in s) {
            val code = c.code
            if (code < 128) {
                counts[code]++
            } else {
                val map = extra ?: HashMap<Char, Int>().also { extra = it }
                map[c] = (map[c] ?: 0) + 1
            }
        }
        val len = n.toDouble()
        var h = 0.0
        for (cnt in counts) {
            if (cnt > 0) {
                val p = cnt.toDouble() / len
                h -= p * (ln(p) / LN2)
            }
        }
        extra?.values?.forEach { cnt ->
            if (cnt > 0) {
                val p = cnt.toDouble() / len
                h -= p * (ln(p) / LN2)
            }
        }
        return h
    }

    companion object {
        private val LN2 = ln(2.0)

        private val COMMON_GTLDS = setOf("com", "org", "net", "edu", "gov", "int")

        private val TLD_EMBED_TOKENS = setOf(
            "com", "net", "org", "info", "biz", "uz", "ru", "kz", "uk", "de", "fr", "jp", "io", "co", "app", "gov"
        )

        private val CDN_INFRA_PREFIXES = setOf(
            "cdn", "static", "assets", "asset", "media", "img", "images", "cache", "edge",
            "api", "gateway", "proxy", "node", "srv", "server", "ns", "dns", "mx",
            "smtp", "imap", "pop", "mail", "ec2", "s3", "elb", "cloudfront", "akamai",
            "fastly", "worker", "blob", "bucket", "storage", "metrics", "telemetry"
        )

        private val CDN_NUMBERED_PREFIXES = arrayOf(
            "cdn", "static", "img", "ns", "mx", "srv", "node", "ec2", "s3", "edge", "cache"
        )

        private val CLEAN_INFRA_SINGLE_SUBS = setOf(
            "mail", "email", "mx1", "mx2", "mx3", "api", "cdn", "cdn1", "cdn2",
            "static", "analytics", "content", "web", "events", "assets", "media",
            "img", "ns1", "ns2", "smtp", "imap", "app", "status", "docs", "blog",
            "dev", "staging", "fts", "images", "telemetry"
        )

        private val RANDOM_ALNUM_SAFE_SUFFIXES = arrayOf(
            "24", "365", "2020", "2021", "2022", "2023", "2024", "2025", "2026"
        )

        private val SCAM_SUFFIX_MORPHEMES = arrayOf(
            "nix", "tix", "vix", "lix", "bix", "dex", "pro", "cap", "bot", "fin",
            "vip", "trx", "fx", "gain", "trade", "invest", "profit", "wealth",
            "dealer", "outlet", "portal"
        )

        fun normalizeInputToDomain(raw: String): String? {
            val norm = BrandAndLureAnalyzer.normalizeDomain(raw)
            return if (norm.isValid) norm.asciiFqdn else null
        }
    }
}
