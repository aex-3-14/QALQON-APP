package uz.qalqon.app.vpn

/** Explicitly supported Telegram clients, including third-party forks.
 * Inclusion in this catalog is not an endorsement or a malware trust decision.
 * The DNS-only VPN cannot distinguish embedded WebView traffic from app messaging
 * using Android per-app routing; both share a UID and routing policy.
 */
internal object MessengerPackages {
    val supported = setOf(
        "org.telegram.messenger", "org.telegram.messenger.web", "org.telegram.messenger.beta",
        "org.telegram.plus", "ir.ilmili.telegraph", "tw.nekomimi.nekogram",
        "org.aka.messenger", "org.vidogram.messenger", "org.thunderdog.challegram",
        "com.iMe.android", "uz.unnarsx.cherrygram", "the.best.gram",
        "org.vidogram.lite", "org.aka.lite", "com.velogram.app",
        "tg.televpn.messenger", "cassian.telegram.ooa.pro",
        // exteraGram production, FOSS and known alternative build.
        "com.exteragram.messenger", "com.exteragram.messenger.FOSS",
        // AyuGram legacy, Telegram-compatible FCM and FCMWeb builds.
        "com.radolyn.ayugram",
        // QALQON 0.8.1: other widely used messengers (official package names).
        "com.whatsapp", "com.whatsapp.w4b",              // WhatsApp, WhatsApp Business
        "org.thoughtcrime.securesms",                    // Signal
        "com.facebook.orca", "com.facebook.mlite",       // Facebook Messenger, Messenger Lite
        "com.viber.voip",                                // Viber
        "com.discord"                                    // Discord
    )
    fun installed(packages: Collection<String>): Set<String> =
        packages.filterTo(LinkedHashSet()) { it in supported }
}
