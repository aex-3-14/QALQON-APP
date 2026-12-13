package uz.qalqon.app.vpn

import java.util.Locale

/** Narrow service-domain exceptions scoped per verified messenger package so sign-in,
 * media and push notifications can use DNS without placing arbitrary chat links on the allowlist.
 * Exact-domain/subdomain matching; NEVER suffix-of-text or wildcard TLD matching.
 * Unknown callers fail closed (empty package set -> false).
 */
internal object TrustedMessengerDns {
    private val fcmPushHosts = setOf(
        "mtalk.google.com",
        "firebaseinstallations.googleapis.com",
        "fcmregistrations.googleapis.com",
        "fcm.googleapis.com",
        "firebaseremoteconfig.googleapis.com"
    )
    // Scoped strictly to verified Telegram packages for fallback DoH/DNS resolution
    // in allowlist mode; never shared with browsers or other messengers.
    private val telegramFallbackDnsHosts = setOf(
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "one.one.one.one"
    )
    // Core Telegram service, API, CDN, and DC-config domains only; user-generated
    // content hosts frequently abused for phishing (e.g. telegra.ph) stay excluded.
    private val telegramHosts = setOf(
        "telegram.org", "telegram.me", "telegram.dog", "t.me", "tx.me",
        "telesco.pe", "telegram-cdn.org", "cdn-telegram.org", "telegram.space",
        "stel.com", "tdesktop.com", "tg.dev"
    ) + telegramFallbackDnsHosts + fcmPushHosts
    private val whatsappHosts = setOf(
        "whatsapp.net", "whatsapp.com", "wa.me"
    ) + fcmPushHosts
    private val signalHosts = setOf(
        "signal.org", "whispersystems.org", "signal.art", "signal.me", "signal.group"
    ) + fcmPushHosts
    private val facebookMessengerHosts = setOf(
        "messenger.com", "m.me", "facebook.com", "fbcdn.net", "facebook.net", "fbsbx.com"
    ) + fcmPushHosts
    private val viberHosts = setOf(
        "viber.com", "viber.io"
    ) + fcmPushHosts
    private val discordHosts = setOf(
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"
    ) + fcmPushHosts

    private val hostsByPackage: Map<String, Set<String>> = mapOf(
        "org.telegram.messenger" to telegramHosts,
        "org.telegram.messenger.web" to telegramHosts,
        "org.telegram.messenger.beta" to telegramHosts,
        "org.telegram.plus" to telegramHosts,
        "ir.ilmili.telegraph" to telegramHosts,
        "tw.nekomimi.nekogram" to telegramHosts,
        "org.aka.messenger" to telegramHosts,
        "org.vidogram.messenger" to telegramHosts,
        "org.thunderdog.challegram" to telegramHosts,
        "com.iMe.android" to telegramHosts,
        "uz.unnarsx.cherrygram" to telegramHosts,
        "the.best.gram" to telegramHosts,
        "org.vidogram.lite" to telegramHosts,
        "org.aka.lite" to telegramHosts,
        "com.velogram.app" to telegramHosts,
        "tg.televpn.messenger" to telegramHosts,
        "cassian.telegram.ooa.pro" to telegramHosts,
        "com.exteragram.messenger" to telegramHosts,
        "com.exteragram.messenger.FOSS" to telegramHosts,
        "com.radolyn.ayugram" to telegramHosts,
        "com.whatsapp" to whatsappHosts,
        "com.whatsapp.w4b" to whatsappHosts,
        "org.thoughtcrime.securesms" to signalHosts,
        "com.facebook.orca" to facebookMessengerHosts,
        "com.facebook.mlite" to facebookMessengerHosts,
        "com.viber.voip" to viberHosts,
        "com.discord" to discordHosts
    )

    private val allRoots: Set<String> = hostsByPackage.values.flatten().toSet()

    private fun matchesAnyHost(domain: String, hosts: Set<String>): Boolean {
        val name = domain.trimEnd('.').lowercase(Locale.ROOT)
        if (name.isEmpty()) return false
        return hosts.any { name == it || name.endsWith(".$it") }
    }

    /** Route only UIDs wholly owned by selected messengers. Service exceptions below
     * still require every package to be in the separate, built-in trust table. */
    fun buildVerifiedUidMap(
        installedUidToPackages: Map<Int, Set<String>>,
        excludedPackages: Set<String> = emptySet(),
        catalog: ProtectedPackages = ProtectedPackages()
    ): Map<Int, Set<String>> {
        val result = LinkedHashMap<Int, Set<String>>()
        for ((uid, pkgs) in installedUidToPackages) {
            if (uid <= 0 || pkgs.isEmpty()) continue
            if (pkgs.all { catalog.category(it) == AppCategory.MESSENGER && packageKey(it) !in excludedPackages }) {
                result[uid] = pkgs.toSet()
            }
        }
        return result
    }

    /** Fail-closed UID lookup: null, invalid, or unmapped UIDs yield an empty set. */
    fun verifiedPackagesForUid(
        uid: Int?,
        messengerPackagesByUid: Map<Int, Set<String>>
    ): Set<String> {
        if (uid == null || uid <= 0) return emptySet()
        return messengerPackagesByUid[uid].orEmpty()
    }

    /** Fail-closed per-caller check: unknown/empty caller packages never receive messenger exceptions. */
    fun allowedForPackages(callingPackages: Set<String>, domain: String): Boolean {
        if (callingPackages.isEmpty() || callingPackages.any { it !in hostsByPackage }) return false
        return callingPackages.any { pkg ->
            val hosts = hostsByPackage[pkg] ?: return@any false
            matchesAnyHost(domain, hosts)
        }
    }

    fun allowedForPackage(callingPackage: String?, domain: String): Boolean =
        if (callingPackage.isNullOrBlank()) false else allowedForPackages(setOf(callingPackage), domain)

    fun allowed(domain: String): Boolean = matchesAnyHost(domain, allRoots)
}
