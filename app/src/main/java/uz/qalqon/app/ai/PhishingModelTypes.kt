package uz.qalqon.app.ai

/** Sensitivity profiles mapped to calibrated blocking thresholds from thresholds.json. */
enum class SensitivityProfile(
    val key: String,
    val jsonKey: String,
    val fallbackThreshold: Double
) {
    STRICT("strict", "minimal", 0.8774009943008423),
    BALANCED("balanced", "balance", 0.82),
    DEFAULT("default", "strict", 0.7729397416114807);

    companion object {
        fun fromKey(key: String?): SensitivityProfile = when (key?.trim()?.lowercase()) {
            "strict" -> STRICT
            "default", "broad" -> DEFAULT
            else -> BALANCED
        }
    }
}

enum class RiskVerdict {
    SAFE,
    SUSPICIOUS,
    PHISHING
}

data class ThresholdConfig(
    val tLow: Double,
    val tHigh: Double,
    val profileThresholds: Map<SensitivityProfile, Double>,
    val paasAllowFloors: Map<String, Map<String, Double>> = emptyMap()
) {
    fun thresholdFor(profile: SensitivityProfile): Double =
        profileThresholds[profile] ?: profile.fallbackThreshold
}

object SignalCode {
    const val OFFICIAL_BRAND = "OFFICIAL_BRAND"
    const val LOCAL_BLOCKLIST = "LOCAL_BLOCKLIST"
    const val BRAND_IMPERSONATION = "BRAND_IMPERSONATION"
    const val TYPOSQUAT = "TYPOSQUAT"
    const val HOMOGLYPH_OR_PUNYCODE = "HOMOGLYPH_OR_PUNYCODE"
    const val PHISHING_LURE_KEYWORDS = "PHISHING_LURE_KEYWORDS"
    const val PRIVATE_HOSTING_SUFFIX = "PRIVATE_HOSTING_SUFFIX"
    const val HIGH_ENTROPY_OR_RANDOM = "HIGH_ENTROPY_OR_RANDOM"
    const val SUSPICIOUS_STRUCTURE = "SUSPICIOUS_STRUCTURE"
}

data class Assessment(
    val input: String,
    val normalizedDomain: String,
    val probability: Double,
    val rawLogit: Double,
    val verdict: RiskVerdict,
    val blockThreshold: Double,
    val tLow: Double,
    val isOfficialBrand: Boolean,
    val matchedBrand: String?,
    val signals: List<String>,
    val inferenceMicros: Long
)
