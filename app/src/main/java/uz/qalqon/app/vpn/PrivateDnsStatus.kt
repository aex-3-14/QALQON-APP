package uz.qalqon.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings

/** Inspects Android's Private DNS state to prevent strict DoT mode from blackholing
 * browser traffic while QALQON's split-route DNS-only VPN is active.
 */
object PrivateDnsStatus {
    fun parseStrictHostname(mode: String?, specifier: String?, linkServerName: String?): String? {
        val normalizedMode = mode?.trim()?.lowercase()
        if (normalizedMode == "off" || normalizedMode == "opportunistic") return null
        val spec = specifier?.trim()?.takeIf { it.isNotBlank() }
        val link = linkServerName?.trim()?.takeIf { it.isNotBlank() }
        if (normalizedMode == "hostname") return spec ?: link ?: "Private DNS"
        return link
    }

    fun strictHostname(context: Context): String? {
        val cr = context.contentResolver
        val mode = runCatching { Settings.Global.getString(cr, "private_dns_mode") }.getOrNull()
        val specifier = runCatching { Settings.Global.getString(cr, "private_dns_specifier") }.getOrNull()
        val linkHost = if (Build.VERSION.SDK_INT >= 28) {
            runCatching {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    ?: return@runCatching null
                val active = cm.activeNetwork
                val candidates = buildList {
                    if (active != null) add(active)
                    @Suppress("DEPRECATION")
                    cm.allNetworks.forEach { n -> if (n != active) add(n) }
                }
                candidates.firstNotNullOfOrNull { network ->
                    val caps = cm.getNetworkCapabilities(network) ?: return@firstNotNullOfOrNull null
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        return@firstNotNullOfOrNull null
                    }
                    val lp = cm.getLinkProperties(network) ?: return@firstNotNullOfOrNull null
                    if (lp.isPrivateDnsActive) lp.privateDnsServerName?.takeIf { it.isNotBlank() } else null
                }
            }.getOrNull()
        } else null
        return parseStrictHostname(mode, specifier, linkHost)
    }
}
