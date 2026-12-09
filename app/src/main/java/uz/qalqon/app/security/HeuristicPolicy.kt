package uz.qalqon.app.security

/** Manifest-based rule; no claimed proof of malicious code execution.
 * A sideloaded application must both declare a real AccessibilityService protected
 * by BIND_ACCESSIBILITY_SERVICE and request SMS reading, receiving or sending.
 * Other sideloaded apps are not classified as malicious on origin alone.
 */
object HeuristicPolicy {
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
