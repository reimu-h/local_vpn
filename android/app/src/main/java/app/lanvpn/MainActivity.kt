package app.lanvpn

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.lanvpn.ui.ClientScreen
import app.lanvpn.ui.GatewayScreen
import app.lanvpn.ui.SettingsLogsScreen

class MainActivity : ComponentActivity() {

    private var pendingGatewayPublicKey: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        val pk = pendingGatewayPublicKey
        pendingGatewayPublicKey = null
        if (pk != null && VpnService.prepare(this) == null) {
            LanVpnApp.instance.repositoryOrNull?.requestStartClientTunnel(pk)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingGatewayPublicKey = savedInstanceState?.getString(STATE_PENDING_GATEWAY)

        val repo = LanVpnApp.instance.repositoryOrNull
        if (repo == null) {
            setContent {
                MaterialTheme(colorScheme = darkColorScheme()) {
                    StateRecoveryScreen(
                        error = LanVpnApp.instance.startupError.orEmpty(),
                        onReset = {
                            if (LanVpnApp.instance.resetStateAndRetry()) recreate()
                        }
                    )
                }
            }
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                MainContent(
                    onRequestVpnConnect = { gatewayPublicKey ->
                        val prepareIntent = VpnService.prepare(this)
                        if (prepareIntent != null) {
                            pendingGatewayPublicKey = gatewayPublicKey
                            vpnPermissionLauncher.launch(prepareIntent)
                        } else {
                            repo.requestStartClientTunnel(gatewayPublicKey)
                        }
                    }
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        LanVpnApp.instance.repositoryOrNull?.setUiVisible(true)
    }

    override fun onStop() {
        LanVpnApp.instance.repositoryOrNull?.setUiVisible(false)
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        pendingGatewayPublicKey?.let { outState.putString(STATE_PENDING_GATEWAY, it) }
    }

    private companion object {
        const val STATE_PENDING_GATEWAY = "pending_gateway_public_key"
    }
}

/** Shown when the saved state cannot be opened, instead of crashing on every launch. */
@Composable
private fun StateRecoveryScreen(error: String, onReset: () -> Unit) {
    var confirming by rememberSaveable { mutableStateOf(false) }
    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier.padding(24.dp),
            verticalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(16.dp)
        ) {
            Text("LAN VPN can't open its saved data", style = MaterialTheme.typography.titleLarge)
            Text(error, style = MaterialTheme.typography.bodyMedium)
            Text(
                "Resetting creates a new device identity. Gateways and clients paired with this " +
                    "device have to pair again. The damaged file is kept in the app's storage.",
                style = MaterialTheme.typography.bodySmall
            )
            Button(onClick = { confirming = true }) { Text("Reset LAN VPN data") }
        }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Reset LAN VPN data?") },
            text = { Text("This device gets a new identity and all pairings are removed.") },
            confirmButton = {
                TextButton(onClick = {
                    confirming = false
                    onReset()
                }) { Text("Reset") }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainContent(
    onRequestVpnConnect: (String) -> Unit
) {
    val repo = LanVpnApp.instance.repository
    val errorBanner by repo.errorBanner.collectAsState()
    val pendingRequests by repo.pendingRequests.collectAsState()
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("LAN VPN • Zero-Cloud Traffic Delegation") }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.VpnKey, contentDescription = null) },
                    label = { Text("Client") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (pendingRequests.isNotEmpty()) {
                                    Badge { Text(pendingRequests.size.toString()) }
                                }
                            }
                        ) {
                            Icon(Icons.Default.Router, contentDescription = null)
                        }
                    },
                    label = { Text("Gateway") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Terminal, contentDescription = null) },
                    label = { Text("Identity & Logs") }
                )
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (errorBanner != null) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    androidx.compose.foundation.layout.Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        horizontalArrangement = androidx.compose.foundation.layout.Arrangement.SpaceBetween,
                        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
                    ) {
                        Text(
                            text = errorBanner.orEmpty(),
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { repo.clearError() }) {
                            Text("Dismiss")
                        }
                    }
                }
            }

            when (selectedTab) {
                0 -> ClientScreen(repo = repo, onRequestConnect = onRequestVpnConnect)
                1 -> GatewayScreen(repo = repo)
                else -> SettingsLogsScreen(repo = repo)
            }
        }
    }
}
