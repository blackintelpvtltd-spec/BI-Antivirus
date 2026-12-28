package com.biantivirus.security.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build

enum class NetworkSecurityLevel {
    SECURE,
    CAUTION,
    WARNING,
    CRITICAL,
    OFFLINE
}

enum class DnsResolverCategory {
    TRUSTED_PUBLIC,
    LOCAL_ROUTER_RFC1918,
    UNVERIFIED_CGNAT,
    ISP_CARRIER_DNS,
    EXTERNAL_UNVERIFIED
}

data class TelecomDnsEntry(
    val carrier: String,
    val ipOrPrefix: String,
    val isPrefix: Boolean,
    val sourceAttribution: String,
    val verifiedDate: String,
    val confidence: String = "HIGH"
)

data class WifiSecurityReport(
    val transportType: String,
    val isConnected: Boolean,
    val isWifi: Boolean,
    val ssid: String? = null,
    val frequencyBand: String? = null,
    val encryptionType: String,
    val isOpenNetwork: Boolean,
    val isPrivateDnsActive: Boolean?,
    val privateDnsServer: String?,
    val dnsServers: List<String>,
    val gatewayIp: String?,
    val securityLevel: NetworkSecurityLevel,
    val findings: List<String>,
    val unsupportedChecksNote: String
)

/**
 * FT-06: Feasible Android-supported Wi-Fi & Network Security Auditor.
 * Uses ConnectivityManager + LinkProperties + WifiInfo without location permission or fake ARP/SSL checks.
 */
class WifiSecurityAuditor(private val context: Context) {

    companion object {
        private val TRUSTED_PUBLIC_DNS = setOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220",
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2620:fe::fe", "2620:fe::9"
        )

        /**
         * Sourced Indian telecom recursive DNS resolver registry.
         * Only recursive subscriber resolvers with primary/independently corroborated evidence are allowlisted:
         * - BSNL 61.1.1.1 (pan-India Anycast primary recursive DNS announced by @BSNLCorporate, May 2020; corroborated by Gadgets360 / OnlyTech).
         * - BSNL regional secondaries (61.0.1.1, 61.0.2.2, 61.0.3.3, 218.248.112.49) lack primary official BSNL documentation (only community/third-party listings) -> downgraded to CAUTION.
         * - Jio 49.45.43.42 / 49.45.43.43 (ns1/ns2.jio.com) are authoritative nameservers, and 2409:40d4::/32 is a broad prefix -> kept CAUTION.
         * - Airtel (59.144.*, 202.56.*, 2401:4900:*) & Vi (182.19.95.*, 122.15.192.21) lack primary recursive-resolver docs (only forum/third-party listings) -> downgraded to CAUTION until live-SIM verified.
         */
        val TELECOM_DNS_REGISTRY: List<TelecomDnsEntry> = listOf(
            // BSNL (AS9829) — primary-announced pan-India Anycast recursive resolver IP
            TelecomDnsEntry("BSNL", "61.1.1.1", false, "https://www.gadgetsnow.com / @BSNLCorporate (May 2020 Anycast primary recursive DNS)", "2026-12-26", "HIGH")
        )

        fun isValidIpAddress(ip: String): Boolean {
            val s = ip.trim()
            if (s.isEmpty() || s.any { it.isWhitespace() } || s.contains('/')) return false
            if (s.contains('.')) {
                val parts = s.split(".")
                if (parts.size != 4) return false
                return parts.all { part ->
                    part.isNotEmpty() && part.all { it.isDigit() } && (part.toIntOrNull()?.let { it in 0..255 } == true)
                }
            }
            if (s.contains(':')) {
                val clean = s.substringBefore('%')
                if (clean.isEmpty() || clean.contains(":::")) return false
                return clean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' }
            }
            return false
        }

        fun isCgnatIp(ip: String): Boolean {
            if (!isValidIpAddress(ip) || !ip.startsWith("100.")) return false
            val parts = ip.split(".")
            val second = parts.getOrNull(1)?.toIntOrNull() ?: return false
            return second in 64..127
        }

        fun isPrivateOrLocalIp(ip: String): Boolean {
            val clean = ip.trim().lowercase()
            if (!isValidIpAddress(clean)) return false
            if (clean.startsWith("172.")) {
                val second = clean.split(".").getOrNull(1)?.toIntOrNull()
                if (second != null && second in 16..31) return true
            }
            return clean.startsWith("192.168.") ||
                clean.startsWith("10.") ||
                clean == "127.0.0.1" || clean == "::1" ||
                clean.startsWith("fe80:") || clean.startsWith("fd") || clean.startsWith("fc")
        }

        fun findTelecomEntry(ip: String): TelecomDnsEntry? {
            val normalized = ip.trim().lowercase()
            if (!isValidIpAddress(normalized)) return null
            return TELECOM_DNS_REGISTRY.firstOrNull { entry ->
                if (entry.isPrefix) normalized.startsWith(entry.ipOrPrefix) else normalized == entry.ipOrPrefix
            }
        }

        fun classifyDnsResolver(ip: String, isCellular: Boolean = false): DnsResolverCategory {
            val normalized = ip.trim().lowercase()
            if (!isValidIpAddress(normalized)) return DnsResolverCategory.EXTERNAL_UNVERIFIED
            if (normalized in TRUSTED_PUBLIC_DNS) return DnsResolverCategory.TRUSTED_PUBLIC
            if (findTelecomEntry(normalized) != null) return DnsResolverCategory.ISP_CARRIER_DNS
            if (isCgnatIp(normalized)) return DnsResolverCategory.UNVERIFIED_CGNAT
            if (isPrivateOrLocalIp(normalized)) {
                return if (isCellular && normalized.startsWith("10.")) {
                    DnsResolverCategory.UNVERIFIED_CGNAT
                } else {
                    DnsResolverCategory.LOCAL_ROUTER_RFC1918
                }
            }
            return DnsResolverCategory.EXTERNAL_UNVERIFIED
        }

        fun formatWifiSsid(rawSsid: String?): String? {
            val cleaned = rawSsid?.trim()?.trim('"')?.trim()
            if (cleaned.isNullOrBlank() ||
                cleaned.equals("<unknown ssid>", ignoreCase = true) ||
                cleaned.equals("0x", ignoreCase = true)
            ) {
                return null
            }
            return cleaned
        }

        fun formatFrequencyBand(freqMhz: Int): String? {
            return when (freqMhz) {
                in 2400..2500 -> "2.4 GHz ($freqMhz MHz)"
                in 4900..5900 -> "5 GHz ($freqMhz MHz)"
                in 5925..7125 -> "6 GHz ($freqMhz MHz)"
                else -> null
            }
        }

        fun openPrivateDnsSettings(context: Context): Pair<Boolean, String?> {
            val pm = context.packageManager
            val primary = android.content.Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS).apply {
                flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK
            }
            if (primary.resolveActivity(pm) != null) {
                try {
                    context.startActivity(primary)
                    return true to null
                } catch (_: Exception) {
                }
            }
            val fallbacks = listOf(
                android.content.Intent(android.provider.Settings.ACTION_WIFI_SETTINGS).apply {
                    flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK
                },
                android.content.Intent(android.provider.Settings.ACTION_SETTINGS).apply {
                    flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK
                }
            )
            for (fallback in fallbacks) {
                if (fallback.resolveActivity(pm) != null) {
                    try {
                        context.startActivity(fallback)
                        return false to "Opened general Android Network Settings. Navigate to Private DNS."
                    } catch (_: Exception) {
                    }
                }
            }
            return false to "Unable to open Android Network Settings."
        }

        fun evaluateSecurity(
            isConnected: Boolean,
            isWifi: Boolean,
            securityTypeLabel: String,
            isOpen: Boolean,
            isPrivateDnsActive: Boolean?,
            dnsServers: List<String>,
            gatewayIp: String?,
            previousGatewayIp: String? = null,
            isCellular: Boolean = false
        ): Pair<NetworkSecurityLevel, List<String>> {
            if (!isConnected) {
                return NetworkSecurityLevel.OFFLINE to listOf("Device is currently offline.")
            }
            val findings = mutableListOf<String>()
            var level = NetworkSecurityLevel.SECURE

            if (isWifi && isOpen) {
                level = NetworkSecurityLevel.CRITICAL
                findings.add("Connected to an unencrypted Open/WEP Wi-Fi network ($securityTypeLabel). Avoid banking or sensitive logins.")
            } else if (isWifi && securityTypeLabel.startsWith("WPA")) {
                findings.add("Wi-Fi encryption active ($securityTypeLabel).")
            } else if (isWifi) {
                findings.add("Wi-Fi encryption details: $securityTypeLabel")
            }

            if (isPrivateDnsActive == true) {
                findings.add("Android Private DNS (DNS-over-TLS) is active.")
            } else if (isPrivateDnsActive == false && isWifi) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Private DNS (DNS-over-TLS) is not active; DNS queries may be visible on local Wi-Fi.")
            }

            val externalUnverified = mutableListOf<String>()
            val cgnatResolvers = mutableListOf<String>()
            val carrierResolvers = mutableListOf<String>()
            for (dns in dnsServers) {
                when (classifyDnsResolver(dns, isCellular = isCellular)) {
                    DnsResolverCategory.ISP_CARRIER_DNS -> {
                        val entry = findTelecomEntry(dns)
                        carrierResolvers.add(if (entry != null) "$dns (${entry.carrier})" else dns)
                    }
                    DnsResolverCategory.UNVERIFIED_CGNAT -> cgnatResolvers.add(dns)
                    DnsResolverCategory.EXTERNAL_UNVERIFIED -> externalUnverified.add(dns)
                    else -> {}
                }
            }
            if (carrierResolvers.isNotEmpty()) {
                findings.add("Verified ISP/carrier DNS resolver active: ${carrierResolvers.joinToString()}")
            }
            if (cgnatResolvers.isNotEmpty()) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Unverified CGNAT/private DNS resolver (${cgnatResolvers.joinToString()}); consider enabling Private DNS.")
            }
            if (externalUnverified.isNotEmpty()) {
                if (isCellular) {
                    if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                    findings.add("Unverified external DNS resolver on cellular link: ${externalUnverified.joinToString()} (Consider enabling Private DNS).")
                } else {
                    if (level != NetworkSecurityLevel.CRITICAL) level = NetworkSecurityLevel.WARNING
                    findings.add("Unusual external DNS resolver detected: ${externalUnverified.joinToString()}")
                }
            }

            if (!previousGatewayIp.isNullOrBlank() && !gatewayIp.isNullOrBlank() && previousGatewayIp != gatewayIp) {
                if (level == NetworkSecurityLevel.SECURE) level = NetworkSecurityLevel.CAUTION
                findings.add("Default gateway changed since last check ($previousGatewayIp -> $gatewayIp).")
            }

            if (findings.isEmpty()) {
                findings.add("Network connection parameters appear normal.")
            }
            return level to findings
        }
    }

    private var lastObservedGateway: String? = null

    fun auditCurrentNetwork(): WifiSecurityReport {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNetwork = cm?.activeNetwork
        val caps = if (activeNetwork != null) cm.getNetworkCapabilities(activeNetwork) else null
        val linkProps = if (activeNetwork != null) cm.getLinkProperties(activeNetwork) else null

        val isConnected = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val transportType = when {
            !isConnected -> "Offline"
            isWifi && isVpn -> "Wi-Fi + VPN"
            isWifi -> "Wi-Fi"
            isCellular -> "Mobile Cellular"
            isVpn -> "VPN"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "Ethernet"
            else -> "Connected"
        }

        val (encLabel, isOpen) = inspectWifiEncryption(isWifi, caps)
        val (ssidLabel, bandLabel) = inspectWifiSsidAndBand(isWifi, caps)
        val dnsList = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()
        val privateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) linkProps?.isPrivateDnsActive else null
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) linkProps?.privateDnsServerName else null
        val gatewayIp = linkProps?.routes?.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway?.hostAddress

        val (level, findings) = evaluateSecurity(
            isConnected = isConnected,
            isWifi = isWifi,
            securityTypeLabel = encLabel,
            isOpen = isOpen,
            isPrivateDnsActive = privateDnsActive,
            dnsServers = dnsList,
            gatewayIp = gatewayIp,
            previousGatewayIp = lastObservedGateway,
            isCellular = isCellular
        )
        if (!gatewayIp.isNullOrBlank()) {
            lastObservedGateway = gatewayIp
        }

        return WifiSecurityReport(
            transportType = transportType,
            isConnected = isConnected,
            isWifi = isWifi,
            ssid = ssidLabel,
            frequencyBand = bandLabel,
            encryptionType = encLabel,
            isOpenNetwork = isOpen,
            isPrivateDnsActive = privateDnsActive,
            privateDnsServer = privateDnsServer,
            dnsServers = dnsList,
            gatewayIp = gatewayIp,
            securityLevel = level,
            findings = findings,
            unsupportedChecksNote = "Platform limitation: Non-rooted Android does not allow raw ARP table inspection or third-party SSL-stripping packet capture."
        )
    }

    private fun inspectWifiSsidAndBand(isWifi: Boolean, caps: NetworkCapabilities?): Pair<String?, String?> {
        if (!isWifi) return null to null
        return try {
            val info = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) caps?.transportInfo as? WifiInfo else null)
                ?: @Suppress("DEPRECATION") (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
            val ssid = formatWifiSsid(info?.ssid)
            val freqMhz = info?.frequency ?: 0
            val band = formatFrequencyBand(freqMhz)
            ssid to band
        } catch (_: Exception) {
            null to null
        }
    }

    private fun inspectWifiEncryption(isWifi: Boolean, caps: NetworkCapabilities?): Pair<String, Boolean> {
        if (!isWifi) return "Not on Wi-Fi" to false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            val info = caps?.transportInfo as? WifiInfo
                ?: (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
            val secType = info?.currentSecurityType
            return when (secType) {
                WifiInfo.SECURITY_TYPE_OPEN -> "Open (Unencrypted)" to true
                WifiInfo.SECURITY_TYPE_WEP -> "WEP (Weak / Legacy)" to true
                WifiInfo.SECURITY_TYPE_PSK -> "WPA/WPA2-PSK" to false
                WifiInfo.SECURITY_TYPE_SAE -> "WPA3-SAE" to false
                WifiInfo.SECURITY_TYPE_EAP -> "WPA2/WPA3-Enterprise (EAP)" to false
                WifiInfo.SECURITY_TYPE_OWE -> "OWE (Enhanced Open)" to false
                else -> "Unavailable without Location permission" to false
            }
        }
        return "Unavailable on Android < 12 without Location permission" to false
    }
}
