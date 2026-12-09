package uz.qalqon.app.ai

/** Sensitivity profiles mapped to calibrated blocking thresholds from thresholds.json. */
enum class SensitivityProfile(
    val key: String,
    val jsonKey: String,
    val fallbackThreshold: Double
) {
    STRICT("strict", "strict_0.1pct_fpr", 0.8814547657966614),
    BALANCED("balanced", "balanced_0.25pct_fpr", 0.673464834690094),
    DEFAULT("default", "high_recall_1pct_fpr", 0.44662240147590637);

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
    val profileThresholds: Map<SensitivityProfile, Double>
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
