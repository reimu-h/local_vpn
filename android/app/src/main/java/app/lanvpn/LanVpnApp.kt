package app.lanvpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.util.Log
import app.lanvpn.data.LanVpnRepository
import uniffi.lanvpn.LogLevel
import uniffi.lanvpn.LogSink
import uniffi.lanvpn.initLogging
import uniffi.lanvpn.resetStore
import uniffi.lanvpn.setLogSink

class LanVpnApp : Application() {

    /** Null if the saved state could not be opened; see [startupError]. */
    @Volatile
    var repositoryOrNull: LanVpnRepository? = null
        private set

    val repository: LanVpnRepository
        get() = checkNotNull(repositoryOrNull) { "LAN VPN state is unavailable: $startupError" }

    /** Why the saved state could not be opened (the UI offers a reset), or null. */
    @Volatile
    var startupError: String? = null
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        createNotificationChannels()

        initLogging(LogLevel.INFO)
        setLogSink(object : LogSink {
            override fun log(level: LogLevel, message: String) {
                when (level) {
                    LogLevel.ERROR -> Log.e("LanVpnCore", message)
                    LogLevel.WARN -> Log.w("LanVpnCore", message)
                    else -> Log.i("LanVpnCore", message)
                }
            }
        })

        openRepository()
    }

    private fun openRepository() {
        try {
            repositoryOrNull = LanVpnRepository(this)
            startupError = null
        } catch (e: Exception) {
            Log.e("LanVpn", "cannot open the saved state", e)
            startupError = e.message ?: e.toString()
        }
    }

    /**
     * Moves the damaged state aside and starts over with a new identity (paired devices must
     * pair again). Returns true if the app is usable afterwards.
     */
    fun resetStateAndRetry(): Boolean {
        try {
            resetStore(filesDir.absolutePath)
        } catch (e: Exception) {
            startupError = e.message ?: e.toString()
            return false
        }
        openRepository()
        return repositoryOrNull != null
    }

    private fun createNotificationChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val gatewayChannel = NotificationChannel(
            CHANNEL_GATEWAY,
            getString(R.string.gateway_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Keeps the LAN VPN Gateway active in the background"
        }
        val clientChannel = NotificationChannel(
            CHANNEL_CLIENT,
            getString(R.string.client_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Shows the active LAN VPN Client tunnel status"
        }
        manager.createNotificationChannel(gatewayChannel)
        manager.createNotificationChannel(clientChannel)
    }

    companion object {
        const val CHANNEL_GATEWAY = "lanvpn_gateway"
        const val CHANNEL_CLIENT = "lanvpn_client"

        lateinit var instance: LanVpnApp
            private set
    }
}
