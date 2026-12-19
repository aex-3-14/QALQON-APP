package uz.qalqon.app.ai

import java.net.IDN
import java.text.Normalizer
import java.nio.FloatBuffer
import java.nio.LongBuffer
import java.util.Locale
import java.util.zip.CRC32
import kotlin.math.sqrt

/**
 * Pure-JVM deterministic FUSION-3 tensor encoders matching:
 * - `qalqon/features/v4_text.py` (`text`: Float32[65536])
 * - `Fusion-1-upgrade/body_text.py` (`body_text`: Float32[32768])
 * - `Fusion-1-upgrade/char_model.py` (`char_ids`: Int64[80])
 */
internal object Fusion2Encoders {
    const val TEXT_BINS = 65536
    const val BODY_BINS = 32768
    const val CHAR_MAX_LEN = 80

    private const val CHAR_UNK = 42L
    private const val CHAR_PIPE = 43L
    private const val CHAR_HASH = 44L
    private const val CHAR_TILDE = 45L

    private val ALIAS: Map<String, String> = HashMap<String, String>(96).apply {
        val concepts = mapOf(
            "verify" to "verify verification confirm confirmation tasdiq tasdiqlash tasdik тасдиқ тасдиқлаш подтвердить подтверждение проверка",
            "compensation" to "compensation kompensatsiya kompensasiya компенсация компенсацияси",
            "account" to "account akkaunt hisob profil аккаунт счет счёт ҳисоб",
            "payment" to "pay payment tolov tulov pul oplata оплата тўлов платеж платёж",
            "access" to "login signin kirish vhod кириш вход",
            "reward" to "bonus gift sovga sovgha prize yutuq бонус приз подарок совға ютуқ",
            "support" to "support help yordam поддержка помощь ёрдам",
            "service" to "service xizmat xizmatlar сервис услуга хизмат хизматлар",
            "region" to "uz uzb uzbekistan ozbekiston uzbekiston ўзбекистон узбекистан"
        )
        for ((concept, terms) in concepts) {
            for (term in terms.split(' ')) {
                if (term.isNotEmpty()) put(term, concept)
            }
        }
    }

    private fun crc32Mod(text: String, mod: Int): Int {
        val crc = CRC32()
        val bytes = text.toByteArray(Charsets.UTF_8)
        crc.update(bytes, 0, bytes.size)
        return (crc.value % mod.toLong()).toInt()
    }

    private fun extractUnicodeWords(label: String): List<String> {
        val decoded = if (label.startsWith("xn--")) {
            runCatching { IDN.toUnicode(label, IDN.ALLOW_UNASSIGNED) }.getOrDefault(label)
        } else {
            label
        }
        val normalized = Normalizer.normalize(decoded, Normalizer.Form.NFKC)
            .lowercase(Locale.ROOT)
            .replace("ß", "ss")
        val out = ArrayList<String>(4)
        val sb = StringBuilder()
        var i = 0
        while (i < normalized.length) {
            val cp = normalized.codePointAt(i)
            val charCount = Character.charCount(cp)
            val isWordChar = Character.isLetter(cp) || when (Character.getType(cp)) {
                Character.LETTER_NUMBER.toInt(),
                Character.OTHER_NUMBER.toInt() -> true
                else -> false
            }
            if (isWordChar) {
                sb.appendCodePoint(cp)
            } else if (sb.isNotEmpty()) {
                out.add(sb.toString())
                sb.setLength(0)
            }
            i += charCount
        }
        if (sb.isNotEmpty()) out.add(sb.toString())
        return out
    }

    private fun addWordFeatures(labels: List<String>, mod: Int, bins: HashSet<Int>) {
        var previous: String? = null
        for (label in labels) {
            for (token in extractUnicodeWords(label)) {
                val concept = ALIAS[token]
                val current = if (concept != null) "c/$concept" else "w/$token"
                bins.add(crc32Mod("word/$token", mod))
                if (concept != null) {
                    bins.add(crc32Mod(current, mod))
                }
                if (previous != null) {
                    bins.add(crc32Mod("pair/$previous/$current", mod))
                }
                previous = current
            }
        }
    }

    private fun addCharNgrams(prefix: String, view: String, widths: IntRange, mod: Int, bins: HashSet<Int>) {
        val seq = "^$view$"
        val n = seq.length
        for (w in widths) {
            if (w > n) continue
            for (i in 0..(n - w)) {
                bins.add(crc32Mod(prefix + seq.substring(i, i + w), mod))
            }
        }
    }

    fun encodeText(asciiFqdn: String): FloatArray {
        val out = FloatArray(TEXT_BINS)
        encodeTextInto(asciiFqdn, FloatBuffer.wrap(out), ArrayList(128))
        return out
    }

    fun encodeTextInto(asciiFqdn: String, out: FloatBuffer, dirtyOut: ArrayList<Int>) {
        val host = asciiFqdn.trim().lowercase(Locale.ROOT)
        if (host.isEmpty() || '.' !in host) return

        val labels = host.split('.')
        val bodyLabels = labels.subList(0, labels.size - 1)
        val body = bodyLabels.joinToString(".")
        val left = labels[0]
        val tld = labels.last()

        val bins = HashSet<Int>(128)
        addWordFeatures(bodyLabels, TEXT_BINS, bins)
        bins.add(crc32Mod("T$tld", TEXT_BINS))
        if (labels.size >= 3) {
            bins.add(crc32Mod("S${labels[labels.size - 2]}.$tld", TEXT_BINS))
        }
        addCharNgrams("F", host, 2..5, TEXT_BINS, bins)
        addCharNgrams("B", body, 2..5, TEXT_BINS, bins)
        if (labels.size >= 3) {
            addCharNgrams("L", left, 2..4, TEXT_BINS, bins)
        }
        if (bins.isNotEmpty()) {
            val valF = (1.0 / sqrt(bins.size.toDouble())).toFloat()
            for (idx in bins) {
                out.put(idx, valF)
                dirtyOut.add(idx)
            }
        }
    }

    fun encodeBodyText(parsed: PslParser.ParsedDomain): FloatArray {
        val out = FloatArray(BODY_BINS)
        encodeBodyTextInto(parsed, FloatBuffer.wrap(out), ArrayList(128))
        return out
    }

    fun encodeBodyTextInto(parsed: PslParser.ParsedDomain, out: FloatBuffer, dirtyOut: ArrayList<Int>) {
        val sld = parsed.sld
        if (sld.isEmpty()) return
        val sub = parsed.sub
        val body = if (sub.isNotEmpty()) "$sub.$sld" else sld

        val bins = HashSet<Int>(128)
        // 1. SLD-only 2..6 char n-grams
        addCharNgrams("S", sld, 2..6, BODY_BINS, bins)

        // 2. Subdomain-only 2..5 & full-body 3..6 char n-grams when subdomain exists
        if (sub.isNotEmpty()) {
            addCharNgrams("U", sub, 2..5, BODY_BINS, bins)
            addCharNgrams("B", body, 3..6, BODY_BINS, bins)
        }

        // 3. Multilingual word, concept, and ordered pair tokens (suffix-blind)
        val bodyLabels = body.split('.').filter { it.isNotEmpty() }
        addWordFeatures(bodyLabels, BODY_BINS, bins)

        // 4. Compact suffix-blind shape tokens
        bins.add(crc32Mod(if (sub.isNotEmpty()) "#sub=1" else "#sub=0", BODY_BINS))
        val sLen = sld.length
        val lenTag = when {
            sLen <= 5 -> "s"
            sLen <= 10 -> "m"
            sLen <= 16 -> "l"
            else -> "xl"
        }
        bins.add(crc32Mod("#len=$lenTag", BODY_BINS))

        val trailDigits = sld.length - sld.trimEnd { it in '0'..'9' }.length
        val digTag = when {
            trailDigits >= 4 -> "ser"
            body.any { it in '0'..'9' } -> "1"
            else -> "0"
        }
        bins.add(crc32Mod("#dig=$digTag", BODY_BINS))

        val hyphCnt = body.count { it == '-' }
        val hyphTag = when {
            hyphCnt == 0 -> "0"
            hyphCnt == 1 -> "1"
            else -> "multi"
        }
        bins.add(crc32Mod("#hyph=$hyphTag", BODY_BINS))

        if (bins.isNotEmpty()) {
            val valF = (1.0 / sqrt(bins.size.toDouble())).toFloat()
            for (idx in bins) {
                out.put(idx, valF)
                dirtyOut.add(idx)
            }
        }
    }

    fun encodeCharIds(parsed: PslParser.ParsedDomain): LongArray {
        val out = LongArray(CHAR_MAX_LEN)
        encodeCharIdsInto(parsed, LongBuffer.wrap(out))
        return out
    }

    fun encodeCharIdsInto(parsed: PslParser.ParsedDomain, out: LongBuffer) {
        for (i in 0 until CHAR_MAX_LEN) out.put(i, 0L)
        if (parsed.fqdn.isEmpty()) return

        val tail: String
        val prefix: String
        if (parsed.sld.isNotEmpty()) {
            tail = "|${parsed.sld}#${parsed.suffix}$"
            prefix = if (parsed.sub.isNotEmpty()) "^${parsed.sub}" else "^"
        } else {
            tail = "|#${parsed.suffix}$"
            prefix = "^"
        }

        val seq = when {
            prefix.length + tail.length <= CHAR_MAX_LEN -> prefix + tail
            tail.length >= CHAR_MAX_LEN - 2 -> "^~" + tail.substring(tail.length - (CHAR_MAX_LEN - 2))
            else -> {
                val avail = CHAR_MAX_LEN - tail.length - 1
                val keepLeft = maxOf(1, (avail + 1) / 2)
                val keepRight = avail - keepLeft
                val pRight = if (keepRight > 0) prefix.substring(prefix.length - keepRight) else ""
                "${prefix.substring(0, keepLeft)}~$pRight$tail"
            }
        }

        val limit = minOf(seq.length, CHAR_MAX_LEN)
        for (i in 0 until limit) {
            out.put(i, charToId(seq[i]))
        }
    }

    private fun charToId(ch: Char): Long = when (ch) {
        '^' -> 1L
        '$' -> 2L
        '.' -> 3L
        '-' -> 4L
        '_' -> 5L
        in 'a'..'z' -> (6 + (ch - 'a')).toLong()
        in '0'..'9' -> (32 + (ch - '0')).toLong()
        '|' -> CHAR_PIPE
        '#' -> CHAR_HASH
        '~' -> CHAR_TILDE
        else -> CHAR_UNK
    }
}
