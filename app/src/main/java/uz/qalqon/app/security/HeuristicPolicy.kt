package uz.qalqon.app.security

import java.util.Locale
import java.util.zip.ZipException

/** Manifest-based rule; no claimed proof of malicious code execution.
 * A sideloaded application must both declare a real AccessibilityService protected
 * by BIND_ACCESSIBILITY_SERVICE and request SMS reading, receiving or sending.
 * Other sideloaded apps are not classified as malicious on origin alone.
 */
object HeuristicPolicy {
    enum class ApkAntiAnalysisMarker {
        APK_FAKE_ENCRYPTION_ANTI_ANALYSIS,
        DECEPTIVE_DOUBLE_EXTENSION
    }

    data class AntiAnalysisAssessment(
        val markers: Set<ApkAntiAnalysisMarker>,
        val scoreBonus: Int,
        val isHighRisk: Boolean,
        val reasons: List<String>
    )

    const val SCORE_APK_FAKE_ENCRYPTION = 75
    const val SCORE_DECEPTIVE_DOUBLE_EXTENSION = 20
    const val SCORE_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO = 25

    const val REASON_HIGH_RISK_FAKE_ENC_DOUBLE_EXT =
        "High-risk: APK uses fake ZIP encryption (0x0001) combined with a deceptive double extension. Avoid installing this file."
    const val REASON_HIGH_RISK_FAKE_ENCRYPTION =
        "High-risk: APK sets the ZIP encryption flag (0x0001) to evade static analysis. Avoid installing this file."
    const val REASON_FAKE_ENCRYPTION =
        "Anti-analysis: APK sets ZIP encryption flag (0x0001) to evade static inspection (+$SCORE_APK_FAKE_ENCRYPTION heuristic)"
    const val REASON_DECEPTIVE_DOUBLE_EXTENSION =
        "Deceptive double file extension masquerading as a non-APK file (+$SCORE_DECEPTIVE_DOUBLE_EXTENSION heuristic)"
    const val REASON_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO =
        "Combined fake encryption and deceptive extension evasion pattern (+$SCORE_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO combo penalty)"

    private val BIDI_AND_INVISIBLE_CHARS = Regex("[\\u061C\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]")
    private val DECEPTIVE_DOUBLE_EXT_REGEX =
        Regex("(?i).+\\.(jpe?g|png|gif|webp|bmp|heic|pdf|docx?|xlsx?|pptx?|txt|mp3|mp4|mov|avi|zip|rar)\\.apk$")

    fun normalizeFileName(rawName: String): String =
        rawName.substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(BIDI_AND_INVISIBLE_CHARS, "")
            .trim()

    fun hasDeceptiveDoubleExtension(fileName: String?): Boolean {
        if (fileName.isNullOrBlank()) return false
        val normalized = normalizeFileName(fileName)
        return normalized.isNotEmpty() && DECEPTIVE_DOUBLE_EXT_REGEX.matches(normalized)
    }

    fun isEncryptionZipException(error: Throwable?): Boolean {
        var current = error
        val visited = HashSet<Throwable>(4)
        var depth = 0
        while (current != null && depth++ < 16 && visited.add(current)) {
            if (current is ZipException) {
                val msg = current.message?.lowercase(Locale.ROOT).orEmpty()
                if ("encrypt" in msg || "password" in msg || "bit 0" in msg) {
                    return true
                }
            }
            current = current.cause
        }
        return false
    }

    fun assessAntiAnalysis(
        encryptionFlagDetected: Boolean,
        deceptiveDoubleExtension: Boolean
    ): AntiAnalysisAssessment {
        if (!encryptionFlagDetected && !deceptiveDoubleExtension) {
            return AntiAnalysisAssessment(
                markers = emptySet(),
                scoreBonus = 0,
                isHighRisk = false,
                reasons = emptyList()
            )
        }
        val markers = LinkedHashSet<ApkAntiAnalysisMarker>(2)
        val reasons = ArrayList<String>(4)
        var scoreBonus = 0
        var isHighRisk = false
        if (encryptionFlagDetected && deceptiveDoubleExtension) {
            markers += ApkAntiAnalysisMarker.APK_FAKE_ENCRYPTION_ANTI_ANALYSIS
            markers += ApkAntiAnalysisMarker.DECEPTIVE_DOUBLE_EXTENSION
            isHighRisk = true
            scoreBonus = SCORE_APK_FAKE_ENCRYPTION +
                SCORE_DECEPTIVE_DOUBLE_EXTENSION +
                SCORE_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO
            reasons += REASON_HIGH_RISK_FAKE_ENC_DOUBLE_EXT
            reasons += REASON_FAKE_ENCRYPTION
            reasons += REASON_DECEPTIVE_DOUBLE_EXTENSION
            reasons += REASON_FAKE_ENCRYPTION_DOUBLE_EXT_COMBO
        } else if (encryptionFlagDetected) {
            markers += ApkAntiAnalysisMarker.APK_FAKE_ENCRYPTION_ANTI_ANALYSIS
            isHighRisk = true
            scoreBonus = SCORE_APK_FAKE_ENCRYPTION
            reasons += REASON_HIGH_RISK_FAKE_ENCRYPTION
            reasons += REASON_FAKE_ENCRYPTION
        } else {
            markers += ApkAntiAnalysisMarker.DECEPTIVE_DOUBLE_EXTENSION
            scoreBonus = SCORE_DECEPTIVE_DOUBLE_EXTENSION
            reasons += REASON_DECEPTIVE_DOUBLE_EXTENSION
        }
        return AntiAnalysisAssessment(
            markers = markers,
            scoreBonus = scoreBonus,
            isHighRisk = isHighRisk,
            reasons = reasons
        )
    }

    fun suspicious(score: Int, sendSmsPermission: Boolean) = score >= 75 && sendSmsPermission
    private val SMS = setOf(
        "android.permission.SEND_SMS", "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS", "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH")
    private val CALLS = setOf(
        "android.permission.CALL_PHONE", "android.permission.READ_PHONE_STATE",
        "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
        "android.permission.ANSWER_PHONE_CALLS", "android.permission.PROCESS_OUTGOING_CALLS")
    private val CALLS_DANGEROUS = setOf(
        "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG", "android.permission.ANSWER_PHONE_CALLS",
        "android.permission.PROCESS_OUTGOING_CALLS")
    private val INSTALL_OR_ADMIN = setOf(
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_DEVICE_ADMIN")
    private val SENSITIVE_INHERITED = setOf(
        "sms-send", "sms-read", "accessibility-control", "dynamic-code",
        "process-exec", "device-admin", "screen-capture", "install-api",
        "phone-operations", "notification-access")

    data class DexSignalAssessment(
        val scoreBonus: Int,
        val escalate: Boolean,
        val reasons: List<String>,
        val gatedInheritedCalls: Set<String>
    )

    fun hasSmsPermission(permissions: Set<String>): Boolean =
        permissions.any { it in SMS }

    fun hasDangerousDexPermissions(permissions: Set<String>, hasAccessibilityService: Boolean): Boolean =
        hasAccessibilityService ||
            hasSmsPermission(permissions) ||
            "android.permission.SYSTEM_ALERT_WINDOW" in permissions ||
            permissions.any { it in INSTALL_OR_ADMIN || it in CALLS_DANGEROUS }

    fun hasHighRiskNonOverlayPermission(permissions: Set<String>, hasAccessibilityService: Boolean): Boolean =
        hasAccessibilityService ||
            hasSmsPermission(permissions) ||
            permissions.any { it in INSTALL_OR_ADMIN || it in CALLS_DANGEROUS }

    fun evaluateDexSignals(
        permissions: Set<String>,
        hasAccessibilityService: Boolean,
        inheritedInvoked: Set<String>,
        indirectInvoked: Set<String>
    ): DexSignalAssessment {
        if (!hasDangerousDexPermissions(permissions, hasAccessibilityService)) {
            return DexSignalAssessment(0, false, emptyList(), emptySet())
        }
        val sensitiveInherited = inheritedInvoked.filterTo(linkedSetOf()) { it in SENSITIVE_INHERITED }
        val hasDynamicCode = "dynamic-code" in indirectInvoked || "dynamic-code" in inheritedInvoked
        val hasReflection = "reflection" in indirectInvoked || "reflection" in inheritedInvoked
        val hasReflectionTarget = "reflection-target" in indirectInvoked
        val strongPerm = hasHighRiskNonOverlayPermission(permissions, hasAccessibilityService)
        val hasDirectInheritedMatch =
            ("accessibility-control" in sensitiveInherited && hasAccessibilityService) ||
                ("sms-send" in sensitiveInherited && hasSmsPermission(permissions)) ||
                ("device-admin" in sensitiveInherited && "android.permission.BIND_DEVICE_ADMIN" in permissions) ||
                ("install-api" in sensitiveInherited && "android.permission.REQUEST_INSTALL_PACKAGES" in permissions)

        val reasons = mutableListOf<String>()
        var scoreBonus = 0
        if (sensitiveInherited.isNotEmpty()) {
            reasons += "Inherited sensitive API calls with dangerous permissions: ${sensitiveInherited.sorted().joinToString(", ")}"
            scoreBonus += if (strongPerm) 40 else 25
        }
        if (hasDynamicCode) {
            reasons += "Dynamic DEX code loading with dangerous permissions"
            scoreBonus += if (strongPerm) 35 else 25
        }
        if (hasReflection) {
            reasons += if (hasReflectionTarget) {
                "Reflective invocation targeting sensitive APIs with dangerous permissions"
            } else {
                "Indirect reflective invocation with dangerous permissions"
            }
            scoreBonus += if (strongPerm) 20 else 15
        }

        val escalate = strongPerm && (
            (sensitiveInherited.isNotEmpty() && (hasDynamicCode || hasReflection || hasDirectInheritedMatch)) ||
                (hasDynamicCode && hasReflection) ||
                (hasReflection && hasReflectionTarget)
            )
        if (escalate) scoreBonus = maxOf(scoreBonus, 65)
        return DexSignalAssessment(scoreBonus, escalate, reasons, sensitiveInherited)
    }

    /** Unverified non-system app claiming an official store package ID:
     *  escalate to high-risk/DANGEROUS if it requests sensitive SMS permissions
     *  or declares a real AccessibilityService. */
    fun dangerousUnverifiedStore(
        isUnverifiedStoreApp: Boolean,
        hasAccessibilityService: Boolean,
        permissions: Set<String>
    ): Boolean =
        isUnverifiedStoreApp && (hasAccessibilityService || hasSmsPermission(permissions))

    /** A cautionary risk tier; never represents a verified malware signature. */
    fun dangerousSideload(isSideload: Boolean, permissions: Set<String>): Boolean =
        isSideload && hasSmsPermission(permissions)

    fun overlayRisk(isSideload: Boolean, permissions: Set<String>): Boolean =
        isSideload && "android.permission.SYSTEM_ALERT_WINDOW" in permissions

    fun needsAdaptiveDex(isSideload: Boolean, accessibility: Boolean,
                         permissions: Set<String>): Boolean =
        isSideload && (accessibility || overlayRisk(isSideload, permissions) ||
            permissions.any { it in SMS || it in CALLS || it in INSTALL_OR_ADMIN })
}
