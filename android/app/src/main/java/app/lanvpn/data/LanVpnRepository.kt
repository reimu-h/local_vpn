package app.lanvpn.data

import android.content.Context
import android.content.Intent
import android.net.Network
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import app.lanvpn.net.DiscoveredGateway
import app.lanvpn.net.EndpointSelection
import app.lanvpn.net.LanDiscovery
import app.lanvpn.net.LanNetworkMonitor
import app.lanvpn.service.LanVpnClientService
import app.lanvpn.service.LanVpnGatewayService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import uniffi.lanvpn.ClientNetworkSettings
import uniffi.lanvpn.ClientRecord
import uniffi.lanvpn.ClientSettings
import uniffi.lanvpn.ClientStatus
import uniffi.lanvpn.ClientTunnel
import uniffi.lanvpn.ClientTunnelOptions
import uniffi.lanvpn.Gateway
import uniffi.lanvpn.GatewayOptions
import uniffi.lanvpn.GatewayProfile
import uniffi.lanvpn.GatewayStatus
import uniffi.lanvpn.Identity
import uniffi.lanvpn.LanVpnException
import uniffi.lanvpn.PairingConfirmation
import uniffi.lanvpn.PairingListener
import uniffi.lanvpn.PairingProgress
import uniffi.lanvpn.PairingRequest
import uniffi.lanvpn.PairingServer
import uniffi.lanvpn.PairingTarget
import uniffi.lanvpn.SocketBinding
import uniffi.lanvpn.Store
import uniffi.lanvpn.lanAddresses
import uniffi.lanvpn.manualPairingTarget
import uniffi.lanvpn.pairWithGateway
import uniffi.lanvpn.pairingTargetForHosts
import uniffi.lanvpn.parsePairingUri
import uniffi.lanvpn.recentLogs

sealed class ClientPairingState {
    data object Idle : ClientPairingState()
    data class Connecting(val host: String, val port: Int) : ClientPairingState()

    /** The user must compare [verificationCode] with the gateway screen and confirm or reject. */
    data class ConfirmCode(
        val host: String,
        val verificationCode: String
    ) : ClientPairingState()

    /** The user confirmed the code; waiting for the gateway user's approval. */
    data class WaitingApproval(
        val host: String,
        val verificationCode: String
    ) : ClientPairingState()
    data class Succeeded(val profile: GatewayProfile) : ClientPairingState()
    data class Failed(val reason: String) : ClientPairingState()
}

data class ActivePairingSession(
    val uri: String,
    val port: Int
)

class LanVpnRepository(private val appContext: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val coreDispatcher = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "lanvpn-core").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    private val prefs = appContext.getSharedPreferences("lanvpn", Context.MODE_PRIVATE)

    val store: Store = Store.open(
        appContext.filesDir.absolutePath,
        defaultDeviceName()
    )

    val networkMonitor = LanNetworkMonitor(appContext)

    private val gatewayLock = Any()
    private val clientLock = Any()
    private val pairingLock = Any()

    private val gatewayEngine = Gateway(store)
    private var pairingServer: PairingServer? = null
    private var clientTunnel: ClientTunnel? = null
    private var activeClientGatewayKey: String? = null

    private val _identity = MutableStateFlow(store.identity())
    val identity: StateFlow<Identity> = _identity.asStateFlow()

    private val _gatewayPort = MutableStateFlow(store.gatewayPort().toInt())
    val gatewayPort: StateFlow<Int> = _gatewayPort.asStateFlow()

    private val _gateways = MutableStateFlow(store.gateways())
    val gateways: StateFlow<List<GatewayProfile>> = _gateways.asStateFlow()

    private val _clients = MutableStateFlow(store.clients())
    val clients: StateFlow<List<ClientRecord>> = _clients.asStateFlow()

    private val _clientSettings = MutableStateFlow(store.clientSettings())
    val clientSettings: StateFlow<ClientSettings> = _clientSettings.asStateFlow()

    private val _gatewayStatus = MutableStateFlow(gatewayEngine.status())
    val gatewayStatus: StateFlow<GatewayStatus> = _gatewayStatus.asStateFlow()

    private val _clientStatus = MutableStateFlow<ClientStatus?>(null)
    val clientStatus: StateFlow<ClientStatus?> = _clientStatus.asStateFlow()

    private val _activeGatewayKeyFlow = MutableStateFlow<String?>(null)
    val activeGatewayKey: StateFlow<String?> = _activeGatewayKeyFlow.asStateFlow()

    private val _lanAddrs = MutableStateFlow(lanAddresses())
    val lanAddrs: StateFlow<List<String>> = _lanAddrs.asStateFlow()

    private val _logs = MutableStateFlow(recentLogs(200u))
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val _preferCellularUplink = MutableStateFlow(prefs.getBoolean(PREF_PREFER_CELLULAR, true))
    val preferCellularUplink: StateFlow<Boolean> = _preferCellularUplink.asStateFlow()

    private val _pairingSession = MutableStateFlow<ActivePairingSession?>(null)
    val pairingSession: StateFlow<ActivePairingSession?> = _pairingSession.asStateFlow()

    private val _pendingRequests = MutableStateFlow<List<PairingRequest>>(emptyList())
    val pendingRequests: StateFlow<List<PairingRequest>> = _pendingRequests.asStateFlow()

    private val _clientPairingState = MutableStateFlow<ClientPairingState>(ClientPairingState.Idle)
    val clientPairingState: StateFlow<ClientPairingState> = _clientPairingState.asStateFlow()

    private val _errorBanner = MutableStateFlow<String?>(null)
    val errorBanner: StateFlow<String?> = _errorBanner.asStateFlow()

    val discovery = LanDiscovery(
        appContext,
        preferIpv6 = { !networkMonitor.lanHasIpv4() }
    ) { resolved ->
        onGatewayDiscovered(resolved)
    }

    val discoveredGateways: StateFlow<List<DiscoveredGateway>> = discovery.gateways

    /** The app UI is in the foreground; drives discovery and status polling. */
    @Volatile
    private var uiVisible = false

    private var pairingJob: Job? = null
    private var pairingConfirmation: PairingConfirmation? = null
    private var pairingServerTimeout: Job? = null

    /** An endpoint learned from discovery, saved only once a handshake through it succeeded. */
    private var pendingEndpoint: Triple<String, String, Int>? = null
    private var endpointProbeAttemptAtMs: Long = 0L
    private var lastClientBinding: SocketBinding? = null
    private var lastObservedWifiHandle: Long? = networkMonitor.currentLanNetwork()?.networkHandle

    init {
        scope.launch {
            combine(
                networkMonitor.wifiNetwork,
                networkMonitor.wifiLinkVersion,
                networkMonitor.cellularNetwork,
                networkMonitor.defaultNetwork
            ) { wifi, _, _, _ ->
                wifi?.networkHandle
            }
                .drop(1)
                .collect { wifiHandle ->
                    val wifiChanged = wifiHandle != lastObservedWifiHandle
                    lastObservedWifiHandle = wifiHandle
                    rebindActiveSockets()
                    if (wifiChanged) {
                        discovery.restartDiscovery(_identity.value.publicKey)
                    }
                    recheckDiscoveredGateways()
                }
        }

        scope.launch {
            while (true) {
                delay(1000)
                if (uiVisible || gatewayEngine.isRunning() || clientTunnel != null) {
                    refreshPeriodicState()
                }
            }
        }
    }

    /** Called by the activity when it becomes visible or hidden. */
    fun setUiVisible(visible: Boolean) {
        uiVisible = visible
        updateDiscovery()
        if (visible) {
            scope.launch { refreshPeriodicState() }
        }
    }

    /** mDNS discovery runs only while the UI is visible or a client tunnel needs endpoint updates. */
    private fun updateDiscovery() {
        if (uiVisible || activeClientGatewayKey != null) {
            discovery.startDiscovery(_identity.value.publicKey)
        } else {
            discovery.stopDiscovery()
        }
    }

    /** LAN socket binding for a client tunnel to the gateway with [gatewayPublicKey]. */
    private fun clientLanBinding(gatewayPublicKey: String, overrideHost: String? = null): SocketBinding {
        val host = overrideHost
            ?: pendingEndpoint?.takeIf { it.first == gatewayPublicKey }?.second
            ?: store.gateway(gatewayPublicKey)?.host
        return networkMonitor.lanSocketBinding(listOfNotNull(host))
    }

    fun currentUnderlyingLanNetwork(gatewayPublicKey: String? = null): Network? {
        val host = synchronized(clientLock) {
            val pk = gatewayPublicKey ?: activeClientGatewayKey
            pk?.let { key ->
                pendingEndpoint?.takeIf { it.first == key }?.second ?: store.gateway(key)?.host
            }
        }
        return networkMonitor.lanNetworkFor(listOfNotNull(host))
    }

    private fun rebindActiveSockets() {
        val preferCellular = _preferCellularUplink.value
        val uplinkBinding = networkMonitor.uplinkSocketBinding(preferCellular)
        synchronized(gatewayLock) {
            try {
                if (gatewayEngine.isRunning()) {
                    gatewayEngine.setBindings(networkMonitor.lanSocketBinding(), uplinkBinding)
                    gatewayEngine.setDnsServers(networkMonitor.uplinkDnsServers(preferCellular))
                }
            } catch (_: Exception) {
            }
        }
        synchronized(clientLock) {
            try {
                val gatewayKey = activeClientGatewayKey
                if (gatewayKey != null) {
                    val binding = clientLanBinding(gatewayKey)
                    clientTunnel?.rebind(binding)
                    lastClientBinding = binding
                }
            } catch (_: Exception) {
            }
        }
    }

    fun clearError() {
        _errorBanner.value = null
    }

    fun reloadStoreSnapshots() {
        _identity.value = store.identity()
        _gatewayPort.value = store.gatewayPort().toInt()
        _gateways.value = store.gateways()
        _clients.value = store.clients()
        _clientSettings.value = store.clientSettings()
    }

    private fun refreshPeriodicState() {
        _gatewayStatus.value = gatewayEngine.status()
        synchronized(clientLock) {
            val status = clientTunnel?.status()
            _clientStatus.value = status
            commitPendingEndpoint(status)
            maybeRotateCandidateEndpointLocked(status)
        }
        _lanAddrs.value = lanAddresses()
        _logs.value = recentLogs(200u)
    }

    /**
     * Discovery records are not authenticated, so an address learned from them is only saved
     * once the tunnel completed a WireGuard handshake through it.
     */
    private fun commitPendingEndpoint(status: ClientStatus?) {
        val (pk, host, port) = pendingEndpoint ?: return
        if (status == null || activeClientGatewayKey != pk) {
            pendingEndpoint = null
            return
        }
        val handshakeAge = status.lastHandshakeSecs ?: return
        val current = EndpointSelection.parseEndpoint(status.endpoint) ?: return
        if (status.connected && handshakeAge < 10uL &&
            EndpointSelection.sameIpHost(current.first, host) && current.second == port
        ) {
            pendingEndpoint = null
            try {
                store.updateGatewayHost(pk, host, port.toUShort())
                _gateways.value = store.gateways()
            } catch (_: Exception) {
            }
        }
    }

    private fun usableHostsFor(hosts: List<String>): List<String> =
        EndpointSelection.filterAndOrderGatewayHosts(
            hosts = hosts,
            lanHasIpv4 = networkMonitor.lanHasIpv4(),
            isOnOtherLocalInterface = networkMonitor::isHostOnOtherLocalInterface
        )

    private fun recheckDiscoveredGateways() {
        for (gw in discovery.gateways.value) {
            onGatewayDiscovered(gw)
        }
    }

    /**
     * Refreshes the stored endpoint for [gatewayPublicKey] from currently discovered LAN records
     * before building VPN routes, so reconnecting uses the gateway's latest reachable IP.
     */
    fun prepareGatewayForConnect(gatewayPublicKey: String) {
        val resolved = discovery.gateways.value.firstOrNull { it.publicKey == gatewayPublicKey } ?: return
        val known = _gateways.value.firstOrNull { it.publicKey == gatewayPublicKey } ?: return
        val usable = usableHostsFor(resolved.hosts)
        val portMatches = known.port.toInt() == resolved.port
        val preferred = EndpointSelection.choosePreferredHost(usable, known.host, portMatches) ?: return
        if (!EndpointSelection.sameIpHost(known.host, preferred) || !portMatches) {
            try {
                store.updateGatewayHost(gatewayPublicKey, preferred, resolved.port.toUShort())
                _gateways.value = store.gateways()
            } catch (_: Exception) {
            }
        }
    }

    private fun switchClientTunnelEndpointLocked(
        tunnel: ClientTunnel,
        pk: String,
        host: String,
        port: Int
    ) {
        tunnel.setEndpoint(host, port.toUShort())
        val newBinding = clientLanBinding(pk, host)
        if (newBinding != lastClientBinding) {
            tunnel.rebind(newBinding)
            lastClientBinding = newBinding
        }
        pendingEndpoint = Triple(pk, host, port)
        endpointProbeAttemptAtMs = SystemClock.elapsedRealtime()
    }

    private fun maybeRotateCandidateEndpointLocked(status: ClientStatus?) {
        val tunnel = clientTunnel ?: return
        val pk = activeClientGatewayKey ?: return
        if (status == null || !status.running || status.connected) return
        val now = SystemClock.elapsedRealtime()
        if (now - endpointProbeAttemptAtMs < ENDPOINT_PROBE_INTERVAL_MS) return
        val resolved = discovery.gateways.value.firstOrNull { it.publicKey == pk } ?: return
        val usable = usableHostsFor(resolved.hosts)
        if (usable.size <= 1) return
        val current = EndpointSelection.parseEndpoint(status.endpoint)
        val currentIdx = current?.let { (curHost, _) ->
            usable.indexOfFirst { EndpointSelection.sameIpHost(it, curHost) }
        } ?: -1
        val nextHost = usable[(currentIdx + 1) % usable.size]
        try {
            switchClientTunnelEndpointLocked(tunnel, pk, nextHost, resolved.port)
        } catch (_: Exception) {
            endpointProbeAttemptAtMs = now
        }
    }

    private fun onGatewayDiscovered(resolved: DiscoveredGateway) {
        val pk = resolved.publicKey ?: return
        val known = _gateways.value.firstOrNull { it.publicKey == pk } ?: return
        val usable = usableHostsFor(resolved.hosts)
        val portMatches = known.port.toInt() == resolved.port
        val preferred = EndpointSelection.choosePreferredHost(usable, known.host, portMatches) ?: return

        try {
            synchronized(clientLock) {
                val tunnel = clientTunnel
                if (tunnel != null && activeClientGatewayKey == pk) {
                    // Never move a working tunnel because of an unauthenticated record; only try
                    // the new address while the gateway is unreachable, and keep it once the
                    // handshake through it succeeds.
                    val status = _clientStatus.value ?: tunnel.status()
                    if (status.connected) return
                    val current = EndpointSelection.parseEndpoint(status.endpoint)
                    val currentStillUsable = current != null && current.second == resolved.port &&
                        usable.any { EndpointSelection.sameIpHost(it, current.first) }
                    if (currentStillUsable) return
                    switchClientTunnelEndpointLocked(tunnel, pk, preferred, resolved.port)
                    return
                }
            }
            // No tunnel: remember the latest address for the next connection.
            if (!EndpointSelection.sameIpHost(known.host, preferred) || !portMatches) {
                store.updateGatewayHost(pk, preferred, resolved.port.toUShort())
                _gateways.value = store.gateways()
            }
        } catch (_: Exception) {
        }
    }

    // -------------------------------------------------------------------------
    // Identity & settings
    // -------------------------------------------------------------------------

    fun setDeviceName(name: String) {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return
        scope.launch(coreDispatcher) {
            try {
                store.setDeviceName(trimmed)
                reloadStoreSnapshots()
                val pairingPort = synchronized(pairingLock) { pairingServer?.port()?.toInt() }
                val activePort = pairingPort ?: synchronized(gatewayLock) {
                    if (gatewayEngine.isRunning()) gatewayEngine.status().port.toInt() else null
                }
                if (activePort != null) {
                    discovery.registerGatewayService(store, activePort)
                }
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to update device name"
            }
        }
    }

    fun setGatewayPort(port: Int) {
        if (port !in 1024..65535) {
            _errorBanner.value = "Port must be between 1024 and 65535"
            return
        }
        scope.launch(coreDispatcher) {
            try {
                store.setGatewayPort(port.toUShort())
                reloadStoreSnapshots()
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to update port"
            }
        }
    }

    fun setPreferCellularUplink(prefer: Boolean) {
        _preferCellularUplink.value = prefer
        prefs.edit { putBoolean(PREF_PREFER_CELLULAR, prefer) }
        scope.launch(coreDispatcher) {
            synchronized(gatewayLock) {
                try {
                    if (gatewayEngine.isRunning()) {
                        networkMonitor.requestCellular(prefer)
                        gatewayEngine.setBindings(
                            networkMonitor.lanSocketBinding(),
                            networkMonitor.uplinkSocketBinding(prefer)
                        )
                        gatewayEngine.setDnsServers(networkMonitor.uplinkDnsServers(prefer))
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    fun updateClientSettings(settings: ClientSettings) {
        scope.launch(coreDispatcher) {
            try {
                store.setClientSettings(settings)
                _clientSettings.value = store.clientSettings()
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Invalid routing settings"
            }
        }
    }

    fun computeClientNetworkSettings(gatewayPublicKey: String): ClientNetworkSettings {
        return store.clientNetworkSettings(gatewayPublicKey)
    }

    // -------------------------------------------------------------------------
    // Gateway lifecycle (managed via LanVpnGatewayService)
    // -------------------------------------------------------------------------

    fun requestStartGateway() {
        val intent = Intent(appContext, LanVpnGatewayService::class.java).apply {
            action = LanVpnGatewayService.ACTION_START
        }
        ContextCompat.startForegroundService(appContext, intent)
    }

    fun requestStopGateway() {
        val intent = Intent(appContext, LanVpnGatewayService::class.java).apply {
            action = LanVpnGatewayService.ACTION_STOP
        }
        appContext.startService(intent)
    }

    fun startGatewayEngineInternal(shouldProceed: () -> Boolean = { true }): Result<Unit> {
        return synchronized(gatewayLock) {
            if (!shouldProceed()) {
                return@synchronized Result.failure(Exception("Cancelled"))
            }
            try {
                val preferCellular = _preferCellularUplink.value
                networkMonitor.requestCellular(preferCellular)
                val options = GatewayOptions(
                    lanBinding = networkMonitor.lanSocketBinding(),
                    uplinkBinding = networkMonitor.uplinkSocketBinding(preferCellular),
                    dnsServers = networkMonitor.uplinkDnsServers(preferCellular),
                    tcpBufferKib = 0u,
                    maxTcpFlows = 0u,
                    lowMemory = false
                )
                gatewayEngine.start(options)
                val status = gatewayEngine.status()
                _gatewayStatus.value = status
                discovery.registerGatewayService(store, status.port.toInt())
                Result.success(Unit)
            } catch (e: Exception) {
                networkMonitor.requestCellular(false)
                val msg = e.message ?: "Failed to start gateway"
                _errorBanner.value = msg
                Result.failure(e)
            }
        }
    }

    fun stopGatewayEngineInternal() {
        stopPairingServerInternal()
        synchronized(gatewayLock) {
            try {
                discovery.unregisterGatewayService()
                gatewayEngine.stop()
                networkMonitor.requestCellular(false)
                _gatewayStatus.value = gatewayEngine.status()
            } catch (_: Exception) {
            }
        }
    }

    fun removeClient(publicKey: String) {
        scope.launch(coreDispatcher) {
            try {
                store.removeClient(publicKey)
                gatewayEngine.reloadPeers()
                reloadStoreSnapshots()
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to remove client"
            }
        }
    }

    // -------------------------------------------------------------------------
    // Gateway Pairing Server (QR code + SAS approval)
    // -------------------------------------------------------------------------

    fun startPairingServer() {
        scope.launch(coreDispatcher) {
            startPairingServerInternal()
        }
    }

    private fun startPairingServerInternal() {
        synchronized(pairingLock) {
            stopPairingServerInternal()
            try {
                val listener = object : PairingListener {
                    override fun onRequest(request: PairingRequest) {
                        _pendingRequests.update { list -> list.filterNot { it.id == request.id } + request }
                    }

                    override fun onFinished(
                        requestId: ULong,
                        client: ClientRecord?,
                        error: String?
                    ) {
                        _pendingRequests.update { list -> list.filterNot { it.id == requestId } }
                        if (client != null) {
                            try {
                                gatewayEngine.reloadPeers()
                            } catch (_: Exception) {
                            }
                            reloadStoreSnapshots()
                            // The one-time QR token rotates after a QR pairing; show the new code.
                            refreshPairingUri()
                        } else if (!error.isNullOrBlank()) {
                            _errorBanner.value = "Pairing failed: $error"
                        }
                    }
                }
                val server = PairingServer.start(store, listener)
                pairingServer = server
                val uri = server.pairingUri()
                val port = server.port().toInt()
                _pairingSession.value = ActivePairingSession(
                    uri = uri,
                    port = port
                )
                discovery.registerGatewayService(store, port)
                // Don't leave pairing open indefinitely (e.g. when the app goes to the background).
                pairingServerTimeout = scope.launch {
                    delay(PAIRING_WINDOW_MS)
                    stopPairingServer()
                }
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to start pairing listener"
            }
        }
    }

    private fun refreshPairingUri() {
        synchronized(pairingLock) {
            val server = pairingServer ?: return
            _pairingSession.value = _pairingSession.value?.copy(uri = server.pairingUri())
        }
    }

    fun stopPairingServer() {
        scope.launch(coreDispatcher) {
            stopPairingServerInternal()
        }
    }

    private fun stopPairingServerInternal() {
        synchronized(pairingLock) {
            pairingServerTimeout?.cancel()
            pairingServerTimeout = null
            try {
                pairingServer?.stop()
                pairingServer?.close()
            } catch (_: Exception) {
            }
            if (pairingServer != null && !gatewayEngine.isRunning()) {
                // Only a running gateway keeps advertising itself.
                discovery.unregisterGatewayService()
            }
            pairingServer = null
            _pairingSession.value = null
            _pendingRequests.value = emptyList()
        }
    }

    fun respondPairingRequest(requestId: ULong, approve: Boolean) {
        scope.launch(coreDispatcher) {
            synchronized(pairingLock) {
                val server = pairingServer ?: return@synchronized
                try {
                    server.respond(requestId, approve)
                    _pendingRequests.update { list -> list.filterNot { it.id == requestId } }
                } catch (e: Exception) {
                    _errorBanner.value = e.message ?: "Failed to respond to pairing request"
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Client Pairing (QR URI or Manual IP:port / Discovered Gateway)
    // -------------------------------------------------------------------------

    /** Cancels a pairing in progress (if any) and returns to idle. */
    fun resetClientPairingState() {
        synchronized(pairingLock) {
            pairingConfirmation?.cancel()
            pairingConfirmation = null
            pairingJob?.cancel()
            pairingJob = null
            _clientPairingState.value = ClientPairingState.Idle
        }
    }

    /** The user compared the codes: [match] confirms the pairing, otherwise it is cancelled. */
    fun answerVerificationCode(match: Boolean) {
        synchronized(pairingLock) {
            val confirmation = pairingConfirmation ?: return
            val state = _clientPairingState.value
            if (match) {
                confirmation.confirm()
                if (state is ClientPairingState.ConfirmCode) {
                    _clientPairingState.value = ClientPairingState.WaitingApproval(state.host, state.verificationCode)
                }
            } else {
                resetClientPairingState()
            }
        }
    }

    fun pairUsingQrUri(uri: String) {
        val target: PairingTarget = try {
            parsePairingUri(uri.trim())
        } catch (e: Exception) {
            _clientPairingState.value =
                ClientPairingState.Failed(e.message ?: "Invalid QR code URI")
            return
        }
        runClientPairing(target)
    }

    /**
     * Pairs with [host]:[port]. Keys from mDNS discovery are not passed in: discovery records are
     * unauthenticated, so the code comparison on both screens is what verifies the gateway.
     */
    fun pairUsingManualEndpoint(host: String, port: Int) {
        val target: PairingTarget = try {
            manualPairingTarget(host.trim(), port.toUShort())
        } catch (e: Exception) {
            _clientPairingState.value =
                ClientPairingState.Failed(e.message ?: "Invalid host or port")
            return
        }
        runClientPairing(target)
    }

    /**
     * Pairs with a discovered gateway, trying all of its resolved LAN IPv4/IPv6 addresses in
     * parallel. Keys from mDNS discovery are not pinned: comparing the code verifies the gateway.
     */
    fun pairUsingDiscoveredGateway(hosts: List<String>, port: Int) {
        val target: PairingTarget = try {
            pairingTargetForHosts(hosts.map { it.trim() }, port.toUShort())
        } catch (e: Exception) {
            _clientPairingState.value =
                ClientPairingState.Failed(e.message ?: "Invalid host or port")
            return
        }
        runClientPairing(target)
    }

    private fun runClientPairing(target: PairingTarget) {
        synchronized(pairingLock) {
            resetClientPairingState()
            val firstHost = target.hosts.firstOrNull() ?: "gateway"
            _clientPairingState.value = ClientPairingState.Connecting(firstHost, target.port.toInt())
            val confirmation = PairingConfirmation()
            pairingConfirmation = confirmation

            // Results of an attempt that was cancelled or superseded must not touch the UI state.
            fun publish(state: ClientPairingState) {
                synchronized(pairingLock) {
                    if (pairingConfirmation === confirmation) {
                        _clientPairingState.value = state
                    }
                }
            }

            pairingJob = scope.launch {
                try {
                    val progress = object : PairingProgress {
                        override fun onCode(code: String) {
                            publish(ClientPairingState.ConfirmCode(host = firstHost, verificationCode = code))
                        }
                    }
                    val profile = pairWithGateway(
                        store = store,
                        target = target,
                        lanBinding = networkMonitor.lanSocketBinding(target.hosts),
                        progress = progress,
                        confirmation = confirmation
                    )
                    reloadStoreSnapshots()
                    publish(ClientPairingState.Succeeded(profile))
                } catch (e: LanVpnException.Cancelled) {
                    publish(ClientPairingState.Idle)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    publish(ClientPairingState.Failed(e.message ?: "Pairing failed"))
                }
            }
        }
    }

    fun removeGateway(publicKey: String) {
        scope.launch(coreDispatcher) {
            try {
                val isActive = synchronized(clientLock) { activeClientGatewayKey == publicKey }
                if (isActive) {
                    requestStopClientTunnel()
                }
                store.removeGateway(publicKey)
                reloadStoreSnapshots()
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to remove gateway"
            }
        }
    }

    fun updateGatewayEndpoint(publicKey: String, host: String, port: Int) {
        scope.launch(coreDispatcher) {
            try {
                val trimmedHost = host.trim()
                store.updateGatewayHost(publicKey, trimmedHost, port.toUShort())
                reloadStoreSnapshots()
                synchronized(clientLock) {
                    val tunnel = clientTunnel
                    if (tunnel != null && activeClientGatewayKey == publicKey) {
                        tunnel.setEndpoint(trimmedHost, port.toUShort())
                        val binding = clientLanBinding(publicKey, trimmedHost)
                        tunnel.rebind(binding)
                        lastClientBinding = binding
                        pendingEndpoint = null
                        endpointProbeAttemptAtMs = SystemClock.elapsedRealtime()
                    }
                }
            } catch (e: Exception) {
                _errorBanner.value = e.message ?: "Failed to update endpoint"
            }
        }
    }

    internal fun reportClientStartError(message: String) {
        _errorBanner.value = message
    }

    // -------------------------------------------------------------------------
    // Client Tunnel lifecycle (managed via LanVpnClientService)
    // -------------------------------------------------------------------------

    fun requestStartClientTunnel(gatewayPublicKey: String) {
        val intent = Intent(appContext, LanVpnClientService::class.java).apply {
            action = LanVpnClientService.ACTION_CONNECT
            putExtra(LanVpnClientService.EXTRA_GATEWAY_PK, gatewayPublicKey)
        }
        ContextCompat.startForegroundService(appContext, intent)
    }

    fun requestStopClientTunnel() {
        val intent = Intent(appContext, LanVpnClientService::class.java).apply {
            action = LanVpnClientService.ACTION_DISCONNECT
        }
        appContext.startService(intent)
    }

    fun attachClientTunnelInternal(
        gatewayPublicKey: String,
        pfd: android.os.ParcelFileDescriptor,
        shouldProceed: () -> Boolean = { true }
    ): Result<ClientStatus> {
        return synchronized(clientLock) {
            if (!shouldProceed()) {
                runCatching { pfd.close() }
                return@synchronized Result.failure(Exception("Cancelled"))
            }
            stopClientTunnelInternal()
            var detached = false
            try {
                val binding = clientLanBinding(gatewayPublicKey)
                val options = ClientTunnelOptions(
                    lanBinding = binding,
                    tunPacketInfo = false,
                    ownsTunFd = true
                )
                val rawFd = pfd.detachFd()
                detached = true
                val tunnel = ClientTunnel.start(
                    store = store,
                    gatewayPublicKey = gatewayPublicKey,
                    tunFd = rawFd,
                    options = options
                )
                clientTunnel = tunnel
                activeClientGatewayKey = gatewayPublicKey
                lastClientBinding = binding
                endpointProbeAttemptAtMs = SystemClock.elapsedRealtime()
                _activeGatewayKeyFlow.value = gatewayPublicKey
                prefs.edit { putString(PREF_LAST_GATEWAY, gatewayPublicKey) }
                updateDiscovery()
                val st = tunnel.status()
                _clientStatus.value = st
                Result.success(st)
            } catch (e: Exception) {
                if (!detached) {
                    runCatching { pfd.close() }
                }
                val msg = e.message ?: "Failed to start client tunnel"
                _errorBanner.value = msg
                Result.failure(e)
            }
        }
    }

    /** The gateway of the last client tunnel (used to reconnect for Always-on VPN). */
    fun lastGatewayKey(): String? = prefs.getString(PREF_LAST_GATEWAY, null)
        ?.takeIf { key -> store.gateway(key) != null }

    fun stopClientTunnelInternal() {
        synchronized(clientLock) {
            try {
                clientTunnel?.stop()
                clientTunnel?.close()
            } catch (_: Exception) {
            }
            clientTunnel = null
            activeClientGatewayKey = null
            pendingEndpoint = null
            lastClientBinding = null
            endpointProbeAttemptAtMs = 0L
            _activeGatewayKeyFlow.value = null
            _clientStatus.value = null
            updateDiscovery()
        }
    }

    private fun defaultDeviceName(): String {
        val manufacturer = Build.MANUFACTURER?.replaceFirstChar { it.uppercase() }.orEmpty()
        val model = Build.MODEL.orEmpty()
        return when {
            model.startsWith(manufacturer, ignoreCase = true) -> model
            manufacturer.isNotBlank() && model.isNotBlank() -> "$manufacturer $model"
            model.isNotBlank() -> model
            else -> "Android Device"
        }
    }

    private companion object {
        const val PREF_PREFER_CELLULAR = "prefer_cellular_uplink"
        const val PREF_LAST_GATEWAY = "last_gateway_public_key"

        /** How long the gateway accepts pairing requests after "Add device" is opened. */
        const val PAIRING_WINDOW_MS = 10 * 60 * 1000L

        /** Delay before trying the next candidate gateway IP when handshaking has not completed. */
        const val ENDPOINT_PROBE_INTERVAL_MS = 5000L
    }
}
