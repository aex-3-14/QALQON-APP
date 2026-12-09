package uz.qalqon.app.security

/** System archives must never be labelled risky solely because of their install source,
 * permissions. Only an exact SHA-256 match to one of the malicious hash
 * databases can escalate a system package.
 */
internal object SystemAppPolicy {
    fun verdict(hashOnlyVerdict: Verdict): Verdict =
        if (hashOnlyVerdict == Verdict.MALICIOUS) Verdict.MALICIOUS else Verdict.UNKNOWN

    fun severity(resultVerdict: Verdict): Int =
        if (resultVerdict == Verdict.MALICIOUS) 2 else 0
}
