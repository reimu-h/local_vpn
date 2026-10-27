package app.lanvpn.net

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ext.SdkExtensions
import androidx.annotation.RequiresApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.Executors
import uniffi.lanvpn.Store
import uniffi.lanvpn.gatewayTxtRecord
import uniffi.lanvpn.keyFingerprint
import uniffi.lanvpn.txtKeyToPublicKey

data class DiscoveredGateway(
    val serviceName: String,
    val host: String,
    val hosts: List<String>,
    val port: Int,
    val publicKey: String?,
    val fingerprint: String?
)

/**
 * Local mDNS / NSD (`_lanvpn._tcp`) discovery and advertisement.
 * Runs 100% on the LAN with no external servers.
 */
class LanDiscovery(
    context: Context,
    private val preferIpv6: () -> Boolean = { false },
    private val onGatewayResolved: (DiscoveredGateway) -> Unit
) {
    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(NsdManager::class.java)
    private val wifiManager = appContext.getSystemService(WifiManager::class.java)

    private data class ServiceKey(val serviceName: String, val networkHandle: Long)

    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    private val byKey = mutableMapOf<ServiceKey, DiscoveredGateway>()
    private val serviceCallbacks = mutableMapOf<ServiceKey, Any>()
    private val _gateways = MutableStateFlow<List<DiscoveredGateway>>(emptyList())
    val gateways: StateFlow<List<DiscoveredGateway>> = _gateways.asStateFlow()

    private val callbackExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "lanvpn-nsd").apply { isDaemon = true }
    }

    private val resolveQueue = ArrayDeque<Triple<NsdServiceInfo, NsdManager.DiscoveryListener, String>>()
    private var resolving = false

    val isDiscovering: Boolean
        @Synchronized get() = discoveryListener != null

    val isAdvertising: Boolean
        @Synchronized get() = registrationListener != null

    @Synchronized
    fun startDiscovery(ownPublicKey: String) {
        if (discoveryListener != null || nsdManager == null) return

        acquireMulticastLock()

        lateinit var listener: NsdManager.DiscoveryListener
        listener = object : NsdManager.DiscoveryListener {
            override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {
                synchronized(this@LanDiscovery) {
                    if (discoveryListener === listener) {
                        discoveryListener = null
                        unregisterAllCallbacksLocked()
                        releaseMulticastLock()
                    }
                }
            }

            override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {
                synchronized(this@LanDiscovery) {
                    if (discoveryListener === listener) {
                        discoveryListener = null
                    }
                }
            }

            override fun onDiscoveryStarted(serviceType: String?) {}

            override fun onDiscoveryStopped(serviceType: String?) {
                synchronized(this@LanDiscovery) {
                    if (discoveryListener === listener) {
                        discoveryListener = null
                    }
                }
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    subscribeServiceUpdates(serviceInfo, listener, ownPublicKey)
                } else {
                    resolveService(serviceInfo, listener, ownPublicKey)
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                handleServiceLost(serviceInfo, listener)
            }
        }

        try {
            discoveryListener = listener
            nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Exception) {
            if (discoveryListener === listener) {
                discoveryListener = null
                releaseMulticastLock()
            }
        }
    }

    /** Restarts active discovery (e.g. after a Wi-Fi switch) to clear stale platform state. */
    @Synchronized
    fun restartDiscovery(ownPublicKey: String) {
        if (discoveryListener == null) return
        stopDiscovery()
        startDiscovery(ownPublicKey)
    }

    @Synchronized
    fun stopDiscovery() {
        val listener = discoveryListener ?: return
        discoveryListener = null
        unregisterAllCallbacksLocked()
        synchronized(resolveQueue) {
            resolveQueue.clear()
            resolving = false
        }
        try {
            nsdManager?.stopServiceDiscovery(listener)
        } catch (_: Exception) {
        }
        byKey.clear()
        _gateways.value = emptyList()
        releaseMulticastLock()
    }

    @Synchronized
    fun registerGatewayService(store: Store, port: Int) {
        unregisterGatewayService()
        val nsd = nsdManager ?: return
        acquireMulticastLock()

        val identity = store.identity()
        val txt = gatewayTxtRecord(store)
        val serviceInfo = NsdServiceInfo().apply {
            serviceName = identity.deviceName.take(48).ifBlank { "LAN-VPN-Gateway" }
            serviceType = SERVICE_TYPE
            setPort(port)
            for ((k, v) in txt) {
                try {
                    setAttribute(k, v)
                } catch (_: Exception) {
                }
            }
        }

        val listener = object : NsdManager.RegistrationListener {
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo?, errorCode: Int) {
                synchronized(this@LanDiscovery) {
                    if (registrationListener === this) {
                        registrationListener = null
                        releaseMulticastLock()
                    }
                }
            }
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo?, errorCode: Int) {}
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo?) {}
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo?) {}
        }

        try {
            nsd.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
            registrationListener = listener
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun unregisterGatewayService() {
        val listener = registrationListener ?: return
        registrationListener = null
        try {
            nsdManager?.unregisterService(listener)
        } catch (_: Exception) {
        }
        releaseMulticastLock()
    }

    private fun serviceKeyFor(info: NsdServiceInfo): ServiceKey {
        val netHandle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            info.network?.networkHandle ?: 0L
        } else {
            0L
        }
        return ServiceKey(info.serviceName, netHandle)
    }

    private fun publishGatewaysLocked() {
        val deduped = linkedMapOf<String, DiscoveredGateway>()
        for (gw in byKey.values) {
            deduped[gw.serviceName] = gw
        }
        _gateways.value = deduped.values.sortedBy { it.serviceName }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun subscribeServiceUpdates(
        serviceInfo: NsdServiceInfo,
        listener: NsdManager.DiscoveryListener,
        ownPublicKey: String
    ) {
        val nsd = nsdManager ?: return
        val key = serviceKeyFor(serviceInfo)
        val callback = object : NsdManager.ServiceInfoCallback {
            override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {
                val shouldFallback = synchronized(this@LanDiscovery) {
                    discoveryListener === listener && serviceCallbacks.remove(key, this)
                }
                if (shouldFallback) {
                    resolveService(serviceInfo, listener, ownPublicKey)
                }
            }

            override fun onServiceUpdated(updatedInfo: NsdServiceInfo) {
                handleResolved(updatedInfo, listener, this, ownPublicKey)
            }

            override fun onServiceLost() {
                synchronized(this@LanDiscovery) {
                    if (discoveryListener !== listener || serviceCallbacks[key] !== this) return
                    serviceCallbacks.remove(key)
                    try {
                        nsd.unregisterServiceInfoCallback(this)
                    } catch (_: Exception) {
                    }
                    byKey.remove(key)
                    publishGatewaysLocked()
                }
            }

            override fun onServiceInfoCallbackUnregistered() {}
        }

        synchronized(this) {
            if (discoveryListener !== listener) return
            val existing = serviceCallbacks.put(key, callback)
            if (existing != null) {
                unregisterCallbackQuietly(existing)
            }
        }

        try {
            nsd.registerServiceInfoCallback(serviceInfo, callbackExecutor, callback)
        } catch (_: Exception) {
            val removed = synchronized(this) { serviceCallbacks.remove(key, callback) }
            if (removed) {
                resolveService(serviceInfo, listener, ownPublicKey)
            }
        }
    }

    private fun unregisterAllCallbacksLocked() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            for (cb in serviceCallbacks.values) {
                unregisterCallbackQuietly(cb)
            }
        }
        serviceCallbacks.clear()
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun unregisterCallbackQuietly(callback: Any) {
        val cb = callback as? NsdManager.ServiceInfoCallback ?: return
        try {
            nsdManager?.unregisterServiceInfoCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun handleServiceLost(info: NsdServiceInfo, listener: NsdManager.DiscoveryListener) {
        synchronized(this) {
            if (discoveryListener !== listener) return
            val matchingKeys = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && info.network != null) {
                listOf(serviceKeyFor(info))
            } else {
                val byNameKeys = (byKey.keys + serviceCallbacks.keys).filter { it.serviceName == info.serviceName }.distinct()
                byNameKeys
            }
            for (key in matchingKeys) {
                val cb = serviceCallbacks.remove(key)
                if (cb != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    unregisterCallbackQuietly(cb)
                }
                byKey.remove(key)
            }
            publishGatewaysLocked()
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveService(
        serviceInfo: NsdServiceInfo,
        listener: NsdManager.DiscoveryListener,
        ownPublicKey: String
    ) {
        val key = serviceKeyFor(serviceInfo)
        synchronized(resolveQueue) {
            // Before API 34 NsdManager resolves one service at a time (FAILURE_ALREADY_ACTIVE
            // otherwise), so resolves are queued and run one after another.
            if (resolveQueue.any { serviceKeyFor(it.first) == key && it.second === listener }) return
            resolveQueue.addLast(Triple(serviceInfo, listener, ownPublicKey))
            if (resolving) return
            resolving = true
        }
        resolveNext()
    }

    @Suppress("DEPRECATION")
    private fun resolveNext() {
        val nsd = nsdManager
        val (serviceInfo, listener, ownPublicKey) = synchronized(resolveQueue) {
            val next = resolveQueue.removeFirstOrNull()
            if (next == null || nsd == null) {
                resolving = false
                resolveQueue.clear()
                return
            }
            next
        }
        try {
            nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                override fun onResolveFailed(info: NsdServiceInfo?, errorCode: Int) {
                    resolveNext()
                }

                override fun onServiceResolved(info: NsdServiceInfo) {
                    try {
                        handleResolved(info, listener, null, ownPublicKey)
                    } finally {
                        resolveNext()
                    }
                }
            })
        } catch (_: Exception) {
            resolveNext()
        }
    }

    private fun handleResolved(
        info: NsdServiceInfo,
        listener: NsdManager.DiscoveryListener,
        expectedCallback: Any?,
        ownPublicKey: String
    ) {
        if (info.port <= 0) return
        val addresses = extractHostAddresses(info)
        val hostAddress = addresses.firstOrNull() ?: return
        val attrs = info.attributes
        val kUrl = attrs["k"]?.let { String(it, Charsets.UTF_8) }
        val pkBase64 = kUrl?.let { txtKeyToPublicKey(it) }
        if (pkBase64 != null && pkBase64 == ownPublicKey) {
            return
        }
        val fp = pkBase64?.let { keyFingerprint(it) }
        val item = DiscoveredGateway(
            serviceName = info.serviceName,
            host = hostAddress,
            hosts = addresses,
            port = info.port,
            publicKey = pkBase64,
            fingerprint = fp
        )
        val key = serviceKeyFor(info)
        val accepted = synchronized(this) {
            if (discoveryListener !== listener) {
                false
            } else if (expectedCallback != null && serviceCallbacks[key] !== expectedCallback) {
                false
            } else {
                byKey[key] = item
                publishGatewaysLocked()
                true
            }
        }
        if (accepted) {
            onGatewayResolved(item)
        }
    }

    private fun extractHostAddresses(info: NsdServiceInfo): List<String> {
        val rawAddrs: List<InetAddress> = if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            SdkExtensions.getExtensionVersion(Build.VERSION_CODES.TIRAMISU) >= 7
        ) {
            info.hostAddresses
        } else {
            @Suppress("DEPRECATION")
            listOfNotNull(info.host)
        }
        val v4 = mutableListOf<String>()
        val v6 = mutableListOf<String>()
        for (addr in rawAddrs) {
            if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isMulticastAddress || addr.isAnyLocalAddress) {
                continue
            }
            val canonical = EndpointSelection.formatCanonicalIp(addr).takeIf { it.isNotBlank() } ?: continue
            if (addr is Inet4Address) {
                if (canonical !in v4) v4.add(canonical)
            } else {
                if (canonical !in v6) v6.add(canonical)
            }
        }
        return if (preferIpv6()) v6 + v4 else v4 + v6
    }

    private fun acquireMulticastLock() {
        if (multicastLock?.isHeld == true) return
        try {
            val lock = wifiManager?.createMulticastLock("lanvpn_mdns")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            multicastLock = lock
        } catch (_: Exception) {
        }
    }

    private fun releaseMulticastLock() {
        if (registrationListener != null || discoveryListener != null) return
        try {
            multicastLock?.let {
                if (it.isHeld) it.release()
            }
        } catch (_: Exception) {
        }
        multicastLock = null
    }

    companion object {
        private const val SERVICE_TYPE = "_lanvpn._tcp."
    }
}
