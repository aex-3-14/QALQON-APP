package uz.qalqon.app.core

import uz.qalqon.app.security.ScanCoverage
import uz.qalqon.app.security.Verdict

/**
 * Pure, unit-testable policy for recording and displaying Protection History events.
 *
 * Keeps routine clean system-app updates out of the visible timeline while always
 * recording/displaying malicious matches and scan failures regardless of source, and
 * retrofits existing legacy "UNKNOWN" history records using verified on-device metadata.
 */
object HistoryEventPolicy {
    data class HistoryRecord(val title: String, val verdict: String, val detail: String)

    /** Verified on-device metadata for resolving legacy raw-package history entries. */
    data class AppMetadata(
        val label: String,
        val systemApp: Boolean? = null,
        val officialStore: String? = null,
        val inspected: Boolean? = null
    )

    enum class ResolvedKind {
        HIDE,
        APP_OFFICIAL_CLEAN,
        APP_REVIEW,
        APP_UNVERIFIED,
        APP_SCAN_FAILED,
        APK_CHECKED,
        MALICIOUS,
        HIGH_RISK,
        SUSPICIOUS,
        CLEAN,
        OTHER
    }

    data class ResolvedEvent(
        val kind: ResolvedKind,
        val displayTitle: String,
        val officialStore: String = ""
    )

    private val packageRegex = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")

    private val nonAppVerdicts = setOf(
        "SCAN_DONE", "SCAN_PARTIAL", "SCAN_WARNINGS", "SCAN_THREATS",
        "PAUSED", "RESUMED", "UPDATED", "UPDATE_UNCHANGED", "UPDATE_FAILED",
        "STARTED", "ERROR", "DNS_DISABLED", "DNS_ERROR", "APP_REMOVED", "AI_BLOCKED"
    )

    private val nonAppSources = setOf(
        "Installer", "Device scan", "Background app scan", "Phone scan",
        "Detailed scan", "Stored APK scan", "System app check",
        "Quad9 DNS VPN", "QALQON DNS allowlist", "QALQON VPN app allowlist",
        "AI Phishing Shield",
        "Scanning and website protection", "Security lists"
    )

    private val scanFailureMarkers = listOf(
        "could not access",
        "unable to schedule",
        "could not be inspected",
        "not readable",
        "inaccessible",
        "could not calculate",
        "hash computation failed",
        "file unavailable",
        "file could not be opened",
        "cannot access file",
        "exceeds the 180 mb",
        "exceeds the 150 mb",
        "not scanned",
        "exceeds hash limit",
        "not a valid apk"
    )

    fun isPackageName(raw: String): Boolean = packageRegex.matches(raw.trim())

    fun isScanFailureDetail(detail: String): Boolean {
        if (detail.isBlank()) return false
        val lower = detail.lowercase()
        return scanFailureMarkers.any { it in lower }
    }

    fun extractOfficialStore(detail: String): String {
        val prefix = "Official store: "
        return if (detail.startsWith(prefix)) detail.removePrefix(prefix).trim() else ""
    }

    /**
     * Determines what to record in Protection History after a post-install / update check.
     * Returns null ONLY for routine clean system-app updates or routine clean official-store
     * app updates (full coverage, inspected, no threat).
     */
    fun forPostInstall(
        appName: String,
        pkg: String,
        verdict: Verdict,
        reason: String,
        inspected: Boolean,
        coverage: ScanCoverage,
        systemApp: Boolean,
        playSource: Boolean,
        sourceStore: String,
        group: String,
        isUpdate: Boolean = false
    ): HistoryRecord? {
        val title = appName.ifBlank { pkg }
        if (verdict == Verdict.MALICIOUS) {
            return HistoryRecord(title, "MALICIOUS", reason)
        }
        if (verdict == Verdict.SUSPICIOUS) {
            val kind = if (group == "malicious" || reason.startsWith("High-risk:")) "HIGH_RISK" else "SUSPICIOUS"
            return HistoryRecord(title, kind, reason)
        }
        // Always record scan failures regardless of installation source (including system apps and updates).
        if (!inspected || ((systemApp || playSource) && coverage != ScanCoverage.FULL)) {
            return HistoryRecord(title, "APP_SCAN_FAILED", reason.ifBlank { "APK could not be inspected" })
        }
        // Hide routine clean system-app updates from Protection History.
        if (systemApp) return null
        if (playSource) {
            // Hide routine clean official-store app updates so batch updates don't flood History.
            if (isUpdate) return null
            val storeDetail = if (sourceStore.isNotBlank()) "Official store: $sourceStore" else "Official store"
            return HistoryRecord(title, "APP_OFFICIAL_CLEAN", storeDetail)
        }
        if (group == "review" || reason.startsWith("Overlay permission requested")) {
            return HistoryRecord(title, "APP_REVIEW", reason)
        }
        if (verdict == Verdict.CLEAN) {
            return HistoryRecord(title, "CLEAN", reason)
        }
        return HistoryRecord(title, "APP_UNVERIFIED", reason)
    }

    /** Determines what to record in Protection History after a user-selected APK file scan. */
    fun forManualApkScan(
        label: String,
        sha256: String?,
        verdict: Verdict,
        reasons: List<String>
    ): HistoryRecord {
        val detail = reasons.joinToString("; ")
        val title = label.ifBlank { "Selected APK" }
        return when {
            verdict == Verdict.MALICIOUS -> HistoryRecord(title, "MALICIOUS", detail)
            verdict == Verdict.SUSPICIOUS -> {
                val kind = if (reasons.any { it.startsWith("High-risk:") }) "HIGH_RISK" else "SUSPICIOUS"
                HistoryRecord(title, kind, detail)
            }
            reasons.any { it.startsWith("Overlay permission requested") } ->
                HistoryRecord(title, "APP_REVIEW", detail)
            sha256 == null ->
                HistoryRecord(title, "APP_SCAN_FAILED", detail.ifBlank { "APK could not be inspected" })
            verdict == Verdict.CLEAN -> HistoryRecord(title, "CLEAN", detail)
            else -> HistoryRecord(title, "APK_CHECKED", detail)
        }
    }

    /**
     * Resolves a stored history entry (both newly formatted and legacy "UNKNOWN" records)
     * into a display kind, human-readable title, and optional verified store name.
     */
    fun resolve(
        source: String,
        rawVerdict: String,
        detail: String,
        meta: AppMetadata? = null
    ): ResolvedEvent {
        val trimmedSource = source.trim()
        val displayName = meta?.label?.takeIf { it.isNotBlank() } ?: trimmedSource
        if (trimmedSource == "Installer" || rawVerdict in nonAppVerdicts || trimmedSource in nonAppSources) {
            return ResolvedEvent(ResolvedKind.OTHER, displayName)
        }
        return when (rawVerdict) {
            "MALICIOUS" -> ResolvedEvent(ResolvedKind.MALICIOUS, displayName)
            "HIGH_RISK" -> ResolvedEvent(ResolvedKind.HIGH_RISK, displayName)
            "SUSPICIOUS" -> {
                val kind = if (detail.startsWith("High-risk:")) ResolvedKind.HIGH_RISK else ResolvedKind.SUSPICIOUS
                ResolvedEvent(kind, displayName)
            }
            "APP_SCAN_FAILED" -> ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
            "APP_OFFICIAL_CLEAN" -> {
                val store = extractOfficialStore(detail).ifBlank { meta?.officialStore.orEmpty() }
                ResolvedEvent(ResolvedKind.APP_OFFICIAL_CLEAN, displayName, store)
            }
            "APP_REVIEW" -> ResolvedEvent(ResolvedKind.APP_REVIEW, displayName)
            "APP_UNVERIFIED" -> ResolvedEvent(ResolvedKind.APP_UNVERIFIED, displayName)
            "APK_CHECKED" -> ResolvedEvent(ResolvedKind.APK_CHECKED, displayName)
            "CLEAN" -> ResolvedEvent(ResolvedKind.CLEAN, displayName)
            "UNKNOWN" -> resolveLegacyUnknown(trimmedSource, displayName, detail, meta)
            else -> ResolvedEvent(ResolvedKind.OTHER, displayName)
        }
    }

    private fun resolveLegacyUnknown(
        source: String,
        displayName: String,
        detail: String,
        meta: AppMetadata?
    ): ResolvedEvent {
        // Always surface scan failures regardless of source.
        if (isScanFailureDetail(detail)) {
            return ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
        }
        val pkgLike = isPackageName(source)
        // Legacy routine clean system-app updates recorded "System app; no confirmed malicious hash match".
        if (detail.startsWith("System app;")) {
            if (meta?.inspected == false) {
                return ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
            }
            if (meta?.systemApp == false) {
                return ResolvedEvent(ResolvedKind.APP_UNVERIFIED, displayName)
            }
            return ResolvedEvent(ResolvedKind.HIDE, displayName)
        }
        if (pkgLike && meta?.systemApp == true && detail.startsWith("No exact hash match")) {
            return if (meta.inspected == false) {
                ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
            } else {
                ResolvedEvent(ResolvedKind.HIDE, displayName)
            }
        }
        // Legacy overlay-permission findings (including apps that previously fell through overlayOnly).
        if (detail.startsWith("Overlay permission requested") ||
            detail.startsWith("Requests SYSTEM_ALERT_WINDOW")
        ) {
            return ResolvedEvent(ResolvedKind.APP_REVIEW, displayName)
        }
        // Legacy verified official-store hash-only checks recorded "No exact hash match; not proof of safety".
        if (pkgLike && detail.startsWith("No exact hash match")) {
            if (meta?.inspected == false) {
                return ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
            }
            return ResolvedEvent(ResolvedKind.APP_OFFICIAL_CLEAN, displayName, meta?.officialStore.orEmpty())
        }
        if ((source == "Selected APK" || source == "Selected file") && detail.startsWith("No matching threat")) {
            return ResolvedEvent(ResolvedKind.APK_CHECKED, source)
        }
        if (pkgLike && !meta?.officialStore.isNullOrBlank() && meta?.systemApp != true) {
            if (meta?.inspected == false) {
                return ResolvedEvent(ResolvedKind.APP_SCAN_FAILED, displayName)
            }
            return ResolvedEvent(ResolvedKind.APP_OFFICIAL_CLEAN, displayName, meta?.officialStore.orEmpty())
        }
        if (pkgLike && (detail.startsWith("No matching threat") ||
                detail.startsWith("Requests ") ||
                detail.startsWith("Unverified installation source"))
        ) {
            return ResolvedEvent(ResolvedKind.APP_UNVERIFIED, displayName)
        }
        return ResolvedEvent(ResolvedKind.OTHER, displayName)
    }
}
