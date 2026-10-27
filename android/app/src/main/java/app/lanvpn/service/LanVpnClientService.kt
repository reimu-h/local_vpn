package app.lanvpn.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import app.lanvpn.LanVpnApp
import app.lanvpn.MainActivity
import app.lanvpn.ui.formatBytesUi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress

class LanVpnClientService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    @Volatile
    private var connectGeneration = 0L
    private var startJob: Job? = null
    private var monitorJob: Job? = null
    private var underlyingJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val repo = LanVpnApp.instance.repositoryOrNull ?: run {
            stopSelf()
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                connectGeneration++
                startJob?.cancel()
                monitorJob?.cancel()
                underlyingJob?.cancel()
                repo.stopClientTunnelInternal()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                // ACTION_CONNECT carries the gateway; the system starts the service with
                // `android.net.VpnService` (Always-on VPN) or a null intent (sticky restart),
                // in which case the last used gateway is reconnected.
                val gatewayPk = intent?.getStringExtra(EXTRA_GATEWAY_PK)?.takeIf { it.isNotBlank() }
                    ?: repo.lastGatewayKey()
                if (gatewayPk == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                try {
                    startForegroundCompat(buildNotification("Connecting to LAN Gateway..."))
                } catch (_: Exception) {
                    // Not allowed to show a foreground notification right now; the VPN itself
                    // is still kept alive by the system's binding.
                }
                val gen = ++connectGeneration
                startJob?.cancel()
                startJob = scope.launch {
                    val ok = withContext(Dispatchers.IO) { establishAndStartTunnel(gatewayPk, gen) }
                    if (!ok) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        return@launch
                    }
                    startStatusUpdater()
                    startUnderlyingNetworkUpdater(gatewayPk)
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        connectGeneration++
        startJob?.cancel()
        monitorJob?.cancel()
        underlyingJob?.cancel()
        LanVpnApp.instance.repositoryOrNull?.stopClientTunnelInternal()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        connectGeneration++
        startJob?.cancel()
        monitorJob?.cancel()
        underlyingJob?.cancel()
        scope.cancel()
        LanVpnApp.instance.repositoryOrNull?.stopClientTunnelInternal()
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        super.onDestroy()
    }

    private fun establishAndStartTunnel(gatewayPublicKey: String, generation: Long): Boolean {
        val repo = LanVpnApp.instance.repositoryOrNull ?: return false
        return try {
            repo.prepareGatewayForConnect(gatewayPublicKey)
            val netSettings = repo.computeClientNetworkSettings(gatewayPublicKey)
            if (connectGeneration != generation) return false
            val pfd = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                netSettings.includedRoutes.isNotEmpty()
            ) {
                try {
                    configureBuilder(netSettings, useNativeExcludeRoutes = true).establish()
                } catch (_: Exception) {
                    configureBuilder(netSettings, useNativeExcludeRoutes = false).establish()
                }
            } else {
                configureBuilder(netSettings, useNativeExcludeRoutes = false).establish()
            } ?: run {
                repo.reportClientStartError("Failed to establish VPN interface")
                return false
            }
            if (connectGeneration != generation) {
                runCatching { pfd.close() }
                return false
            }
            repo.attachClientTunnelInternal(gatewayPublicKey, pfd) {
                connectGeneration == generation
            }.isSuccess
        } catch (e: Exception) {
            repo.reportClientStartError(e.message ?: "Failed to start client tunnel")
            false
        }
    }

    private fun configureBuilder(
        netSettings: uniffi.lanvpn.ClientNetworkSettings,
        useNativeExcludeRoutes: Boolean
    ): Builder {
        val repo = LanVpnApp.instance.repository
        val builder = Builder()
            .setSession("LAN VPN (${netSettings.addressV4})")
            .setMtu(netSettings.mtu.toInt())
            .setBlocking(false)

        // Meteredness is left at the VPN default (metered): traffic leaves through the
        // gateway's uplink, typically its cellular plan, so apps should treat it as metered.

        builder.addAddress(netSettings.addressV4, 24)
        val v6 = netSettings.addressV6
        if (!v6.isNullOrBlank()) {
            builder.addAddress(v6, 64)
        }

        for (dns in netSettings.dnsServers) {
            try {
                builder.addDnsServer(dns)
            } catch (_: Exception) {
            }
        }

        if (useNativeExcludeRoutes && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // Add true /0 default routes (`0.0.0.0/0`, `::/0`) so Android's Vpn.java sets
            // `hasDefaultRoute = true` and treats the tunnel as the system default network + DNS.
            for (cidr in netSettings.includedRoutes) {
                val (addr, prefix) = parseCidr(cidr) ?: continue
                builder.addRoute(addr, prefix)
            }
            for (cidr in netSettings.excludedRoutes) {
                val (addr, prefix) = parseCidr(cidr) ?: continue
                if (!isExcludableUnicastPrefix(addr, prefix)) continue
                builder.excludeRoute(IpPrefix(addr, prefix))
            }
        } else {
            for (cidr in netSettings.effectiveRoutes) {
                val (addr, prefix) = parseCidr(cidr) ?: continue
                builder.addRoute(addr, prefix)
            }
        }

        // Never route our own app's sockets (WireGuard UDP + mDNS) into the TUN.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        // If the tunnel's socket is bound to the Wi-Fi/Ethernet LAN, tell Android that network
        // underlies the VPN; otherwise the VPN follows the default network.
        repo.networkMonitor.lanNetworkFor(listOf(netSettings.gatewayHost))?.let { lanNet ->
            builder.setUnderlyingNetworks(arrayOf(lanNet))
        }

        return builder
    }

    private fun isExcludableUnicastPrefix(addr: InetAddress, prefix: Int): Boolean {
        if (prefix <= 0) return false
        if (addr.isMulticastAddress || addr.isLinkLocalAddress || addr.isLoopbackAddress || addr.isAnyLocalAddress) {
            return false
        }
        val raw = addr.address
        if (raw.size == 4 && raw.all { it == (-1).toByte() }) {
            return false
        }
        return true
    }

    private fun parseCidr(cidr: String): Pair<InetAddress, Int>? {
        val parts = cidr.trim().split('/')
        if (parts.size != 2) return null
        val addr = InetAddress.getByName(parts[0])
        val prefix = parts[1].toIntOrNull() ?: return null
        return addr to prefix
    }

    private fun startStatusUpdater() {
        monitorJob?.cancel()
        val repo = LanVpnApp.instance.repository
        val nm = getSystemService(NotificationManager::class.java)
        monitorJob = scope.launch {
            while (isActive) {
                val st = repo.clientStatus.value
                if (st == null || !st.running) {
                    repo.stopClientTunnelInternal()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    break
                }
                val stateLabel = if (st.connected) "Connected" else "Handshaking"
                val text = "$stateLabel • ${st.gatewayName} (${st.endpoint}) • " +
                    "↓ ${formatBytesUi(st.rxBytes.toLong())} ↑ ${formatBytesUi(st.txBytes.toLong())}"
                nm?.notify(NOTIFICATION_ID, buildNotification(text))
                delay(2000)
            }
        }
    }

    private fun startUnderlyingNetworkUpdater(gatewayPublicKey: String) {
        underlyingJob?.cancel()
        val repo = LanVpnApp.instance.repository
        var lastHandle: Long? = repo.currentUnderlyingLanNetwork(gatewayPublicKey)?.networkHandle
        underlyingJob = scope.launch {
            combine(repo.networkMonitor.wifiNetwork, repo.networkMonitor.defaultNetwork) { _, _ ->
                repo.currentUnderlyingLanNetwork(gatewayPublicKey)
            }
                .drop(1)
                .collect { net ->
                    val nextHandle = net?.networkHandle
                    if (nextHandle != lastHandle) {
                        lastHandle = nextHandle
                        try {
                            setUnderlyingNetworks(net?.let { arrayOf(it) })
                        } catch (_: Exception) {
                        }
                    }
                }
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LanVpnClientService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, LanVpnApp.CHANNEL_CLIENT)
            .setSmallIcon(app.lanvpn.R.drawable.ic_launcher_foreground)
            .setContentTitle("LAN VPN Client Tunnel")
            .setContentText(contentText)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(0, "Disconnect", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_CONNECT = "app.lanvpn.action.CONNECT_CLIENT"
        const val ACTION_DISCONNECT = "app.lanvpn.action.DISCONNECT_CLIENT"
        const val EXTRA_GATEWAY_PK = "gateway_public_key"
        private const val NOTIFICATION_ID = 1002
    }
}
