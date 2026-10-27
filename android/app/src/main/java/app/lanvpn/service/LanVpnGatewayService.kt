package app.lanvpn.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import app.lanvpn.LanVpnApp
import app.lanvpn.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class LanVpnGatewayService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    @Volatile
    private var startGeneration = 0L
    private var startJob: Job? = null
    private var monitorJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val repo = LanVpnApp.instance.repositoryOrNull ?: run {
            stopSelf()
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_STOP -> {
                startGeneration++
                startJob?.cancel()
                monitorJob?.cancel()
                repo.stopGatewayEngineInternal()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                try {
                    startForegroundCompat(buildNotification("Starting LAN Gateway..."))
                } catch (_: Exception) {
                    // Android 12+ refuses foreground services started from the background.
                    stopSelf()
                    return START_NOT_STICKY
                }
                val gen = ++startGeneration
                startJob?.cancel()
                startJob = scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        repo.startGatewayEngineInternal { startGeneration == gen }
                    }
                    if (res.isFailure) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        return@launch
                    }
                    startStatusUpdater()
                }
                // Not sticky: a restart after process death would try to start a foreground
                // service from the background, which recent Android versions forbid.
                return START_NOT_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        startGeneration++
        startJob?.cancel()
        monitorJob?.cancel()
        scope.cancel()
        LanVpnApp.instance.repositoryOrNull?.stopGatewayEngineInternal()
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        super.onDestroy()
    }

    private fun startStatusUpdater() {
        monitorJob?.cancel()
        val repo = LanVpnApp.instance.repository
        val nm = getSystemService(NotificationManager::class.java)
        monitorJob = scope.launch {
            while (isActive) {
                val st = repo.gatewayStatus.value
                if (!st.running) {
                    repo.stopGatewayEngineInternal()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    break
                }
                val online = st.peers.count { it.connected }
                val text = "Port ${st.port} • $online/${st.peers.size} peers online • " +
                    "TCP ${st.activeTcpFlows} / UDP ${st.activeUdpFlows}"
                nm?.notify(NOTIFICATION_ID, buildNotification(text))
                delay(2000)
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
            Intent(this, LanVpnGatewayService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, LanVpnApp.CHANNEL_GATEWAY)
            .setSmallIcon(app.lanvpn.R.drawable.ic_launcher_foreground)
            .setContentTitle("LAN VPN Gateway Active")
            .setContentText(contentText)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(0, "Stop", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "app.lanvpn.action.START_GATEWAY"
        const val ACTION_STOP = "app.lanvpn.action.STOP_GATEWAY"
        private const val NOTIFICATION_ID = 1001
    }
}
