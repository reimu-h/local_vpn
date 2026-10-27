package app.lanvpn.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import uniffi.lanvpn.SocketBinding

/**
 * Tracks the device's Wi-Fi/Ethernet LAN network, the cellular network and the default network,
 * and decides which network LAN and uplink sockets are bound to.
 *
 * When an Android phone joins a Wi-Fi LAN that has no internet access while cellular data is on,
 * Android keeps cellular as the default network, so LAN sockets must be bound to the Wi-Fi
 * network to reach the LAN. A socket bound to a network only uses that network's routes, though,
 * and can't reach other local interfaces such as this phone's own hotspot, so LAN sockets stay
 * unbound whenever binding isn't needed (see [lanSocketBinding]).
 */
class LanNetworkMonitor(context: Context) {

    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)

    private val _wifiNetwork = MutableStateFlow<Network?>(null)
    val wifiNetwork: StateFlow<Network?> = _wifiNetwork.asStateFlow()

    private val _cellularNetwork = MutableStateFlow<Network?>(null)
    val cellularNetwork: StateFlow<Network?> = _cellularNetwork.asStateFlow()

    private val _defaultNetwork = MutableStateFlow<Network?>(null)
    val defaultNetwork: StateFlow<Network?> = _defaultNetwork.asStateFlow()

    private val _wifiLinkVersion = MutableStateFlow(0L)
    val wifiLinkVersion: StateFlow<Long> = _wifiLinkVersion.asStateFlow()
    private var lastWifiLinkSignature: Pair<Long, List<String>>? = null

    private val wifiCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(this@LanNetworkMonitor) {
                if (lastWifiLinkSignature?.first != network.networkHandle) {
                    lastWifiLinkSignature = null
                }
            }
            _wifiNetwork.value = network
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (_wifiNetwork.value != network) return
            val sig = network.networkHandle to linkProperties.linkAddresses
                .mapNotNull { it.address.hostAddress?.substringBefore('%') }
                .sorted()
            val changed = synchronized(this@LanNetworkMonitor) {
                if (lastWifiLinkSignature == sig) {
                    false
                } else {
                    lastWifiLinkSignature = sig
                    true
                }
            }
            if (changed) {
                _wifiLinkVersion.update { it + 1L }
            }
        }

        override fun onLost(network: Network) {
            if (_wifiNetwork.value == network) {
                synchronized(this@LanNetworkMonitor) {
                    lastWifiLinkSignature = null
                }
                _wifiNetwork.value = findActiveTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    ?: findActiveTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            }
        }
    }

    private val cellularCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            _cellularNetwork.value = network
        }

        override fun onLost(network: Network) {
            if (_cellularNetwork.value == network) {
                _cellularNetwork.value = findActiveTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            }
        }
    }

    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            _defaultNetwork.value = network
        }

        override fun onLost(network: Network) {
            if (_defaultNetwork.value == network) {
                _defaultNetwork.value = null
            }
        }
    }

    init {
        _wifiNetwork.value = findActiveTransport(NetworkCapabilities.TRANSPORT_WIFI)
            ?: findActiveTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        _cellularNetwork.value = findActiveTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        _defaultNetwork.value = connectivityManager?.activeNetwork

        try {
            val lanRequest = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            connectivityManager?.registerNetworkCallback(lanRequest, wifiCallback)
        } catch (_: Exception) {
        }

        try {
            val cellRequest = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .build()
            connectivityManager?.registerNetworkCallback(cellRequest, cellularCallback)
        } catch (_: Exception) {
        }

        try {
            connectivityManager?.registerDefaultNetworkCallback(defaultCallback)
        } catch (_: Exception) {
        }
    }

    fun currentLanNetwork(): Network? {
        return _wifiNetwork.value
            ?: findActiveTransport(NetworkCapabilities.TRANSPORT_WIFI)
            ?: findActiveTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    /**
     * Whether the current Wi-Fi/Ethernet LAN interface itself has an IPv4 address.
     * On IPv6-only networks (e.g. DHCP Option 108 / 464XLAT with `v4-wlan0`), the base LAN
     * interface has only IPv6 addresses and local IPv4 peers are unreachable over CLAT.
     */
    fun lanHasIpv4(): Boolean {
        val cm = connectivityManager ?: return true
        val lan = currentLanNetwork() ?: return true
        val addrs = cm.getLinkProperties(lan)?.linkAddresses.orEmpty()
        if (addrs.isEmpty()) return true
        return addrs.any { it.address is Inet4Address }
    }

    /**
     * The network that LAN sockets talking to [hosts] (or accepting connections, if empty) must be
     * bound to, or null to leave them unbound.
     *
     * Unbound sockets use the default network plus Android's routes for local interfaces such as
     * this phone's hotspot. Binding is only needed when the Wi-Fi/Ethernet LAN isn't the default
     * network, and is skipped for hosts on another local interface, which a bound socket can't
     * reach.
     */
    fun lanNetworkFor(hosts: Collection<String> = emptyList()): Network? {
        val lan = currentLanNetwork() ?: return null
        val cm = connectivityManager ?: return null
        if (hosts.isEmpty() && cm.activeNetwork == lan) return null
        val lanInterface = cm.getLinkProperties(lan)?.interfaceName
        if (hosts.any { isOnOtherLocalInterface(it, lanInterface) }) return null
        return lan
    }

    /** [SocketBinding] for LAN sockets talking to [hosts]; see [lanNetworkFor]. */
    fun lanSocketBinding(hosts: Collection<String> = emptyList()): SocketBinding {
        val net = lanNetworkFor(hosts) ?: return SocketBinding.Default
        return SocketBinding.AndroidNetwork(net.networkHandle.toULong())
    }

    /**
     * For Gateway outbound traffic: if the user prefers cellular uplink and cellular is
     * available, bind specifically to cellular; otherwise use the OS default network.
     */
    fun uplinkSocketBinding(preferCellular: Boolean): SocketBinding {
        val net = uplinkNetwork(preferCellular) ?: return SocketBinding.Default
        if (net == connectivityManager?.activeNetwork) return SocketBinding.Default
        return SocketBinding.AndroidNetwork(net.networkHandle.toULong())
    }

    private fun uplinkNetwork(preferCellular: Boolean): Network? {
        if (preferCellular) {
            val cell = _cellularNetwork.value ?: findActiveTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            if (cell != null) return cell
        }
        return connectivityManager?.activeNetwork
    }

    /**
     * DNS servers of the network the gateway's outbound traffic uses, so relayed DNS queries go
     * to the same resolvers the gateway itself uses instead of public ones.
     */
    fun uplinkDnsServers(preferCellular: Boolean): List<String> {
        val net = uplinkNetwork(preferCellular) ?: return emptyList()
        return try {
            connectivityManager?.getLinkProperties(net)?.dnsServers.orEmpty()
                .filter { !it.isLinkLocalAddress }
                .mapNotNull { it.hostAddress?.substringBefore('%') }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private var cellularRequest: ConnectivityManager.NetworkCallback? = null

    /**
     * Keeps mobile data up while the gateway prefers the cellular uplink. Merely listening is not
     * enough: with validated Wi-Fi as the default network, Android tears cellular down unless an
     * app requests it.
     */
    @Synchronized
    fun requestCellular(enable: Boolean) {
        val cm = connectivityManager ?: return
        if (enable && cellularRequest == null) {
            val callback = object : ConnectivityManager.NetworkCallback() {}
            try {
                val request = NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
                cm.requestNetwork(request, callback)
                cellularRequest = callback
            } catch (_: Exception) {
            }
        } else if (!enable) {
            cellularRequest?.let {
                try {
                    cm.unregisterNetworkCallback(it)
                } catch (_: Exception) {
                }
            }
            cellularRequest = null
        }
    }

    /** Whether [host] is on another local interface's subnet (e.g. this device's hotspot). */
    fun isHostOnOtherLocalInterface(host: String): Boolean {
        val cm = connectivityManager ?: return false
        val lan = currentLanNetwork() ?: return false
        val lanInterface = cm.getLinkProperties(lan)?.interfaceName
        return isOnOtherLocalInterface(host, lanInterface)
    }

    /** Whether [host] is on the subnet of a local interface other than [lanInterface]. */
    private fun isOnOtherLocalInterface(host: String, lanInterface: String?): Boolean {
        return try {
            val target = EndpointSelection.parseIpLiteral(host) ?: return false
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().any { iface ->
                iface.name != lanInterface && iface.isUp && !iface.isLoopback &&
                    !iface.name.startsWith("tun") && !iface.name.startsWith("utun") &&
                    !iface.name.startsWith("v4-") &&
                    iface.interfaceAddresses.any { addr ->
                        inSubnet(target, addr.address, addr.networkPrefixLength.toInt())
                    }
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun inSubnet(address: InetAddress, network: InetAddress?, prefixLength: Int): Boolean {
        val a = address.address
        val n = network?.address ?: return false
        if (a.size != n.size || prefixLength <= 0) return false
        var bits = prefixLength
        for (i in a.indices) {
            if (bits <= 0) break
            val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((a[i].toInt() and mask) != (n[i].toInt() and mask)) return false
            bits -= 8
        }
        return true
    }

    @Suppress("DEPRECATION")
    private fun findActiveTransport(transport: Int): Network? {
        val cm = connectivityManager ?: return null
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(transport) && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return net
            }
        }
        return null
    }
}
