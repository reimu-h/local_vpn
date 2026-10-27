package app.lanvpn.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class EndpointSelectionTest {

    @Test
    fun parseEndpointHandlesIpv4AndBracketedIpv6() {
        assertEquals("192.168.1.10" to 51820, EndpointSelection.parseEndpoint("192.168.1.10:51820"))
        assertEquals(
            "2001:db8:aaaa:1:1111:2222:3333:4444" to 51820,
            EndpointSelection.parseEndpoint("[2001:db8:aaaa:1:1111:2222:3333:4444]:51820")
        )
        assertNull(EndpointSelection.parseEndpoint("2001:db8::1"))
        assertNull(EndpointSelection.parseEndpoint(""))
    }

    @Test
    fun sameIpHostNormalizesIpv6CompressionAndScope() {
        assertTrue(
            EndpointSelection.sameIpHost(
                "2001:db8:aaaa:1:0:0:0:1",
                "2001:db8:aaaa:1::1"
            )
        )
        assertTrue(EndpointSelection.sameIpHost("fd1f:0000:0000:0000::0002", "fd1f::2"))
        assertFalse(EndpointSelection.sameIpHost("2001:db8:bbbb:2::1", "2001:db8:aaaa:1::1"))
    }

    @Test
    fun formatCanonicalIpFollowsRfc5952() {
        assertEquals(
            "2001:db8::1",
            EndpointSelection.formatCanonicalIp(InetAddress.getByName("2001:0db8:0:0:0:0:0:1"))
        )
        assertEquals(
            "2001:db8:0:1::1",
            EndpointSelection.formatCanonicalIp(InetAddress.getByName("2001:db8:0:1:0:0:0:1"))
        )
        assertEquals("::1", EndpointSelection.formatCanonicalIp(InetAddress.getByName("0:0:0:0:0:0:0:1")))
        assertEquals("172.20.10.1", EndpointSelection.formatCanonicalIp(InetAddress.getByName("172.20.10.1")))
    }

    @Test
    fun ipv6OnlyLanDropsUnreachableHotspotIpv4AndKeepsIpv6() {
        val hosts = listOf("172.20.10.1", "2001:db8:aaaa:1:1111:2222:3333:4444")
        assertEquals(
            listOf("2001:db8:aaaa:1:1111:2222:3333:4444"),
            EndpointSelection.filterAndOrderGatewayHosts(hosts, lanHasIpv4 = false)
        )
        // Before the AAAA arrives on an IPv6-only Wi-Fi, IPv4-only mDNS yields no usable host,
        // avoiding overwriting a stored IPv6 profile with unreachable 172.20.10.1.
        assertEquals(
            emptyList<String>(),
            EndpointSelection.filterAndOrderGatewayHosts(listOf("172.20.10.1"), lanHasIpv4 = false)
        )
    }

    @Test
    fun ipv4OnOtherLocalInterfaceRemainsUsableWhenWifiIsIpv6Only() {
        val hosts = listOf("172.20.10.1", "192.168.43.1", "2001:db8:aaaa:1::1")
        val filtered = EndpointSelection.filterAndOrderGatewayHosts(
            hosts = hosts,
            lanHasIpv4 = false,
            isOnOtherLocalInterface = { it == "192.168.43.1" }
        )
        assertEquals(listOf("2001:db8:aaaa:1::1", "192.168.43.1"), filtered)
    }

    @Test
    fun choosePreferredHostReplacesStaleIpv6OrUnreachableIpv4() {
        val preferredAfterRotation = EndpointSelection.choosePreferredHost(
            usableHosts = listOf("2001:db8:aaaa:1:1111:2222:3333:4444"),
            currentKnownHost = "2001:db8:bbbb:2:5555:6666:7777:8888",
            portMatches = true
        )
        assertEquals("2001:db8:aaaa:1:1111:2222:3333:4444", preferredAfterRotation)

        val keepsMatchingCompressedIpv6 = EndpointSelection.choosePreferredHost(
            usableHosts = listOf("2001:db8::2", "2001:db8::1"),
            currentKnownHost = "2001:db8:0:0:0:0:0:1",
            portMatches = true
        )
        assertEquals("2001:db8::1", keepsMatchingCompressedIpv6)
    }
}
