package app.lanvpn.net

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Pure IP-literal parsing and endpoint-selection helpers for gateway discovery and failover.
 * Kept free of Android framework types so it can be unit-tested on the JVM without DNS lookups.
 */
object EndpointSelection {

    /** Whether [raw] is a literal IPv4 address (rather than an IPv6 address or hostname). */
    fun isIpv4Literal(raw: String): Boolean {
        val parts = raw.trim().split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } &&
                (part.length == 1 || part[0] != '0') &&
                part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    /**
     * Parses a literal IPv4 or IPv6 address (with any `%zone` suffix removed) without performing DNS
     * resolution. Returns `null` if [raw] is a hostname or malformed.
     */
    fun parseIpLiteral(raw: String): InetAddress? {
        val cleaned = raw.trim().removeSurrounding("[", "]").substringBefore('%')
        if (cleaned.isEmpty()) return null
        val looksLikeIp = isIpv4Literal(cleaned) ||
            (cleaned.contains(':') && cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' })
        if (!looksLikeIp) return null
        return try {
            InetAddress.getByName(cleaned)
        } catch (_: Exception) {
            null
        }
    }

    /** Formats [addr] cleanly (using RFC 5952 zero compression for IPv6, no `%zone`). */
    fun formatCanonicalIp(addr: InetAddress): String {
        if (addr !is Inet6Address) {
            return addr.hostAddress.orEmpty()
        }
        val bytes = addr.address
        val hextets = IntArray(8) { i ->
            ((bytes[i * 2].toInt() and 0xff) shl 8) or (bytes[i * 2 + 1].toInt() and 0xff)
        }
        var bestStart = -1
        var bestLen = 0
        var runStart = -1
        var runLen = 0
        for (i in 0 until 8) {
            if (hextets[i] == 0) {
                if (runStart < 0) runStart = i
                runLen++
                if (runLen > bestLen) {
                    bestStart = runStart
                    bestLen = runLen
                }
            } else {
                runStart = -1
                runLen = 0
            }
        }
        if (bestLen < 2) {
            return hextets.joinToString(":") { it.toString(16) }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (i > 0 && i != bestStart + bestLen) {
                sb.append(':')
            }
            sb.append(hextets[i].toString(16))
            i++
        }
        return sb.toString()
    }

    /** Compares two host strings, normalizing literal IP addresses so `::` vs `0:0` match. */
    fun sameIpHost(a: String, b: String): Boolean {
        val pa = parseIpLiteral(a)
        val pb = parseIpLiteral(b)
        if (pa != null && pb != null) {
            return pa.address.contentEquals(pb.address)
        }
        return a.trim().equals(b.trim(), ignoreCase = true)
    }

    /** Parses `1.2.3.4:51820` or `[2607:...]:51820` into `(host, port)`. */
    fun parseEndpoint(endpoint: String): Pair<String, Int>? {
        val trimmed = endpoint.trim()
        if (trimmed.isEmpty()) return null
        val (host, portStr) = if (trimmed.startsWith('[')) {
            val close = trimmed.indexOf(']')
            if (close <= 1 || close + 2 >= trimmed.length || trimmed[close + 1] != ':') return null
            trimmed.substring(1, close) to trimmed.substring(close + 2)
        } else {
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0 || trimmed.indexOf(':') != colon) return null
            trimmed.substring(0, colon) to trimmed.substring(colon + 1)
        }
        val port = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        return host to port
    }

    /**
     * Filters and orders [hosts] by current LAN reachability:
     * - On IPv6-only Wi-Fi (`!lanHasIpv4`), IPv4 hosts that are not on another local interface
     *   (such as `172.20.10.1` over 464XLAT `v4-wlan0`) are unreachable and omitted, and IPv6
     *   addresses come first.
     * - On IPv4-capable networks, IPv4 addresses come before IPv6.
     */
    fun filterAndOrderGatewayHosts(
        hosts: List<String>,
        lanHasIpv4: Boolean,
        isOnOtherLocalInterface: (String) -> Boolean = { false }
    ): List<String> {
        val v4 = mutableListOf<String>()
        val v6 = mutableListOf<String>()
        val seen = mutableListOf<InetAddress>()
        for (raw in hosts) {
            val parsed = parseIpLiteral(raw)
            val canonical = if (parsed != null) {
                if (seen.any { it.address.contentEquals(parsed.address) }) continue
                seen.add(parsed)
                formatCanonicalIp(parsed)
            } else {
                raw.trim().takeIf { it.isNotEmpty() } ?: continue
            }
            val isV4 = parsed is Inet4Address || (parsed == null && isIpv4Literal(canonical))
            if (isV4) {
                if (!lanHasIpv4 && !isOnOtherLocalInterface(canonical)) {
                    continue
                }
                if (canonical !in v4) v4.add(canonical)
            } else {
                if (canonical !in v6) v6.add(canonical)
            }
        }
        return if (!lanHasIpv4) v6 + v4 else v4 + v6
    }

    /**
     * Chooses the best target from [usableHosts], keeping [currentKnownHost] if [portMatches] and it
     * remains usable to avoid churning a valid endpoint.
     */
    fun choosePreferredHost(
        usableHosts: List<String>,
        currentKnownHost: String?,
        portMatches: Boolean
    ): String? {
        if (usableHosts.isEmpty()) return null
        if (portMatches && !currentKnownHost.isNullOrBlank()) {
            usableHosts.firstOrNull { sameIpHost(it, currentKnownHost) }?.let { return it }
        }
        return usableHosts.first()
    }
}
