package uz.qalqon.app.ai

import java.io.InputStream
import java.util.Locale

/**
 * Public Suffix List (PSL) domain splitter supporting both full (ICANN + PRIVATE)
 * and ICANN-only rules from psl_rules.json.gz, matching qalqon/psl.py.
 */
internal class PslParser private constructor(
    private val icannExact: Set<String>,
    private val icannWildcards: Set<String>,
    private val icannExceptions: Set<String>,
    private val privateExact: Set<String>,
    private val privateWildcards: Set<String>,
    private val privateExceptions: Set<String>
) {
    private val allExact: Set<String> = HashSet<String>(icannExact.size + privateExact.size).apply {
        addAll(icannExact)
        addAll(privateExact)
    }
    private val allWildcards: Set<String> = HashSet<String>(icannWildcards.size + privateWildcards.size).apply {
        addAll(icannWildcards)
        addAll(privateWildcards)
    }
    private val allExceptions: Set<String> = HashSet<String>(icannExceptions.size + privateExceptions.size).apply {
        addAll(icannExceptions)
        addAll(privateExceptions)
    }

    data class ParsedDomain(
        val fqdn: String,
        val labels: List<String>,
        val suffix: String,
        val suffixLabels: List<String>,
        val sld: String,
        val sub: String,
        val subLabels: List<String>,
        val body: String,
        val bodyLabels: List<String>,
        val registeredDomain: String,
        val isPrivateSuffix: Boolean,
        val icannSuffix: String,
        val icannSld: String,
        val icannSub: String,
        val icannRegisteredDomain: String,
        val suffixLabelCount: Int
    )

    fun parse(rawFqdn: String): ParsedDomain {
        val fqdn = rawFqdn.trim().trim('.').lowercase(Locale.ROOT)
        val labels = if (fqdn.isEmpty()) emptyList() else fqdn.split('.').filter { it.isNotEmpty() }
        if (labels.isEmpty()) {
            return ParsedDomain(
                fqdn = "",
                labels = emptyList(),
                suffix = "",
                suffixLabels = emptyList(),
                sld = "",
                sub = "",
                subLabels = emptyList(),
                body = "",
                bodyLabels = emptyList(),
                registeredDomain = "",
                isPrivateSuffix = false,
                icannSuffix = "",
                icannSld = "",
                icannSub = "",
                icannRegisteredDomain = "",
                suffixLabelCount = 0
            )
        }

        val (icannIdx, _) = matchSuffix(labels, icannExact, icannWildcards, icannExceptions)
        val (icannSub, icannSld, icannSuf, icannReg) = splitAt(labels, icannIdx)

        val (fullIdx, matchedExc) = matchSuffix(labels, allExact, allWildcards, allExceptions)
        val (sub, sld, suf, reg) = splitAt(labels, fullIdx)

        val isPrivate = when {
            fullIdx < icannIdx -> true
            suf in privateExact -> true
            fullIdx + 1 < labels.size && joinRange(labels, fullIdx + 1, labels.size) in privateWildcards -> true
            matchedExc && fullIdx > 0 && joinRange(labels, fullIdx - 1, labels.size) in privateExceptions -> true
            else -> false
        }

        val suffixLabels = labels.subList(fullIdx, labels.size)
        val bodyLabels = if (fullIdx > 0) labels.subList(0, fullIdx) else emptyList()
        val subLabels = if (fullIdx >= 2) labels.subList(0, fullIdx - 1) else emptyList()
        val body = if (sub.isNotEmpty()) "$sub.$sld" else sld

        return ParsedDomain(
            fqdn = fqdn,
            labels = labels,
            suffix = suf,
            suffixLabels = suffixLabels,
            sld = sld,
            sub = sub,
            subLabels = subLabels,
            body = body,
            bodyLabels = bodyLabels,
            registeredDomain = reg,
            isPrivateSuffix = isPrivate,
            icannSuffix = icannSuf,
            icannSld = icannSld,
            icannSub = icannSub,
            icannRegisteredDomain = icannReg,
            suffixLabelCount = labels.size - fullIdx
        )
    }

    private fun matchSuffix(
        labels: List<String>,
        exact: Set<String>,
        wildcards: Set<String>,
        exceptions: Set<String>
    ): Pair<Int, Boolean> {
        val n = labels.size
        if (n == 0) return 0 to false

        // 1. Longest exception rule check.
        for (i in 0 until n) {
            val cand = joinRange(labels, i, n)
            if (cand in exceptions) {
                return minOf(i + 1, n - 1) to true
            }
        }

        // 2. Longest exact or wildcard rule check.
        for (i in 0 until n) {
            val cand = joinRange(labels, i, n)
            if (cand in exact) {
                return i to false
            }
            if (i + 1 < n) {
                val parent = joinRange(labels, i + 1, n)
                if (parent in wildcards) {
                    return i to false
                }
            }
        }

        // 3. Unlisted TLD fallback: prevailing rule is '*'.
        return (n - 1) to false
    }

    private data class SplitParts(val sub: String, val sld: String, val suffix: String, val reg: String)

    private fun splitAt(labels: List<String>, suffixIdx: Int): SplitParts {
        val suffix = joinRange(labels, suffixIdx, labels.size)
        if (suffixIdx == 0) {
            return SplitParts("", "", suffix, suffix)
        }
        val sld = labels[suffixIdx - 1]
        val sub = if (suffixIdx >= 2) joinRange(labels, 0, suffixIdx - 1) else ""
        return SplitParts(sub, sld, suffix, "$sld.$suffix")
    }

    private fun joinRange(labels: List<String>, from: Int, to: Int): String {
        val sb = StringBuilder()
        for (i in from until to) {
            if (i > from) sb.append('.')
            sb.append(labels[i])
        }
        return sb.toString()
    }

    companion object {
        fun load(input: InputStream): PslParser {
            val icannExact = HashSet<String>(8192)
            val icannWild = HashSet<String>(64)
            val icannExc = HashSet<String>(32)
            val privExact = HashSet<String>(4096)
            val privWild = HashSet<String>(512)
            val privExc = HashSet<String>(16)

            ModelJsonReader.openAutoDecompress(input).use { stream ->
                val reader = ModelJsonReader(stream)
                reader.readObject { key ->
                    when (key) {
                        "icann_exact" -> reader.readArray { icannExact.add(reader.readString()) }
                        "icann_wildcards" -> reader.readArray { icannWild.add(reader.readString()) }
                        "icann_exceptions" -> reader.readArray { icannExc.add(reader.readString()) }
                        "private_exact" -> reader.readArray { privExact.add(reader.readString()) }
                        "private_wildcards" -> reader.readArray { privWild.add(reader.readString()) }
                        "private_exceptions" -> reader.readArray { privExc.add(reader.readString()) }
                        else -> reader.skipValue()
                    }
                }
            }
            return PslParser(icannExact, icannWild, icannExc, privExact, privWild, privExc)
        }
    }
}
