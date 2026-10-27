package app.lanvpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.WifiFind
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.lanvpn.data.ClientPairingState
import app.lanvpn.data.LanVpnRepository
import app.lanvpn.net.DiscoveredGateway
import uniffi.lanvpn.ClientSettings
import uniffi.lanvpn.ClientStatus
import uniffi.lanvpn.GatewayProfile
import uniffi.lanvpn.keyFingerprint
import java.util.Locale

@Composable
fun ClientScreen(
    repo: LanVpnRepository,
    onRequestConnect: (String) -> Unit
) {
    val gateways by repo.gateways.collectAsState()
    val discovered by repo.discoveredGateways.collectAsState()
    val clientStatus by repo.clientStatus.collectAsState()
    val activeGatewayKey by repo.activeGatewayKey.collectAsState()
    val clientSettings by repo.clientSettings.collectAsState()
    val pairingState by repo.clientPairingState.collectAsState()

    var showQrScanner by remember { mutableStateOf(false) }
    var showManualDialog by remember { mutableStateOf(false) }
    var editingGateway by remember { mutableStateOf<GatewayProfile?>(null) }
    var customRoutesText by remember(clientSettings.customRoutes) {
        mutableStateOf(clientSettings.customRoutes.joinToString(", "))
    }

    if (showQrScanner) {
        QrScannerDialog(
            onDismiss = { showQrScanner = false },
            onQrScanned = { uri ->
                showQrScanner = false
                repo.pairUsingQrUri(uri)
            }
        )
    }

    if (showManualDialog) {
        ManualPairDialog(
            onDismiss = { showManualDialog = false },
            onPair = { host, port ->
                showManualDialog = false
                repo.pairUsingManualEndpoint(host, port)
            }
        )
    }

    editingGateway?.let { gw ->
        EditEndpointDialog(
            gateway = gw,
            onDismiss = { editingGateway = null },
            onSave = { host, port ->
                repo.updateGatewayEndpoint(gw.publicKey, host, port)
                editingGateway = null
            }
        )
    }

    if (pairingState !is ClientPairingState.Idle) {
        ClientPairingProgressDialog(
            state = pairingState,
            onAnswer = { match -> repo.answerVerificationCode(match) },
            onClose = { repo.resetClientPairingState() }
        )
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            ActiveClientStatusCard(
                status = clientStatus,
                onDisconnect = { repo.requestStopClientTunnel() }
            )
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Pair with a LAN Gateway",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Scan the Gateway's QR code, select an auto-discovered LAN device below, or enter its LAN IP.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Button(
                            onClick = { showQrScanner = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan QR / URI")
                        }
                        OutlinedButton(
                            onClick = { showManualDialog = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Enter IP")
                        }
                    }
                }
            }
        }

        if (discovered.isNotEmpty()) {
            item {
                Text(
                    text = "Discovered on LAN (_lanvpn._tcp)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            items(discovered, key = { "${it.serviceName}-${it.host}-${it.port}" }) { item ->
                val alreadyPaired = gateways.any {
                    it.publicKey == item.publicKey
                }
                DiscoveredGatewayRow(
                    item = item,
                    alreadyPaired = alreadyPaired,
                    onPair = {
                        repo.pairUsingDiscoveredGateway(item.hosts, item.port)
                    }
                )
            }
        }

        item {
            Text(
                text = "Paired Gateways (${gateways.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
        }

        if (gateways.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant
                    )
                ) {
                    Text(
                        text = "No gateways paired yet. Start Gateway mode on another device on the same Wi-Fi/LAN and pair above.",
                        modifier = Modifier.padding(16.dp),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        } else {
            items(gateways, key = { it.publicKey }) { gw ->
                val isConnectedHere =
                    clientStatus?.running == true && activeGatewayKey == gw.publicKey
                PairedGatewayCard(
                    gateway = gw,
                    isActive = isConnectedHere,
                    onConnect = { onRequestConnect(gw.publicKey) },
                    onDisconnect = { repo.requestStopClientTunnel() },
                    onEditEndpoint = { editingGateway = gw },
                    onRemove = { repo.removeGateway(gw.publicKey) }
                )
            }
        }

        item {
            RoutingSettingsCard(
                settings = clientSettings,
                customRoutesText = customRoutesText,
                onCustomRoutesTextChange = { customRoutesText = it },
                onSaveSettings = { updated -> repo.updateClientSettings(updated) }
            )
        }
    }
}

@Composable
private fun ActiveClientStatusCard(
    status: ClientStatus?,
    onDisconnect: () -> Unit
) {
    val active = status != null && status.running
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (active) {
                MaterialTheme.colorScheme.primaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            }
        )
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.VpnKey, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (!active) {
                            "Client Tunnel Disconnected"
                        } else if (status.connected) {
                            "Connected to ${status.gatewayName}"
                        } else {
                            "Handshaking with ${status.gatewayName}..."
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                if (active) {
                    Button(
                        onClick = onDisconnect,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error
                        )
                    ) {
                        Text("Disconnect")
                    }
                }
            }

            if (active) {
                Text(
                    text = "Endpoint: ${status.endpoint}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
                val handshakeInfo = status.lastHandshakeSecs?.let { "${it}s ago" } ?: "pending"
                Text(
                    text = "↓ ${formatBytesUi(status.rxBytes.toLong())}   " +
                        "↑ ${formatBytesUi(status.txBytes.toLong())}   •   " +
                        "Last handshake: $handshakeInfo",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            } else {
                Text(
                    text = "Select a paired LAN gateway below to delegate this device's traffic through it.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun DiscoveredGatewayRow(
    item: DiscoveredGateway,
    alreadyPaired: Boolean,
    onPair: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.WifiFind, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = item.serviceName,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text(
                    text = "${item.host}:${item.port}" +
                        (item.fingerprint?.let { " • $it" } ?: ""),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
            if (alreadyPaired) {
                AssistChip(
                    onClick = {},
                    label = { Text("Paired") }
                )
            } else {
                Button(onClick = onPair) {
                    Text("Pair")
                }
            }
        }
    }
}

@Composable
private fun PairedGatewayCard(
    gateway: GatewayProfile,
    isActive: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onEditEndpoint: () -> Unit,
    onRemove: () -> Unit
) {
    val fp = remember(gateway.publicKey) { keyFingerprint(gateway.publicKey) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = gateway.name,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Fingerprint: $fp",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Row {
                    IconButton(onClick = onEditEndpoint) {
                        Icon(Icons.Default.Edit, contentDescription = "Edit endpoint")
                    }
                    IconButton(onClick = onRemove) {
                        Icon(Icons.Default.Delete, contentDescription = "Remove gateway")
                    }
                }
            }

            Text(
                text = "LAN Endpoint: ${gateway.host}:${gateway.port} • Tunnel IP: ${gateway.clientAddressV4} → ${gateway.gatewayAddressV4}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                if (isActive) {
                    OutlinedButton(onClick = onDisconnect) {
                        Text("Disconnect")
                    }
                } else {
                    Button(onClick = onConnect) {
                        Text("Delegate Traffic via ${gateway.name}")
                    }
                }
            }
        }
    }
}

@Composable
private fun RoutingSettingsCard(
    settings: ClientSettings,
    customRoutesText: String,
    onCustomRoutesTextChange: (String) -> Unit,
    onSaveSettings: (ClientSettings) -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "Delegated Traffic & Routing",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Route All Traffic", fontWeight = FontWeight.Medium)
                    Text(
                        "Send all traffic through the LAN gateway except excluded LAN subnets",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(
                    checked = settings.routeAllTraffic,
                    onCheckedChange = { checked ->
                        onSaveSettings(settings.copy(routeAllTraffic = checked))
                    }
                )
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Bypass Local LAN Subnets", fontWeight = FontWeight.Medium)
                    Text(
                        "Keep direct LAN traffic local so peers on the same Wi-Fi stay reachable",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(
                    checked = settings.bypassLan,
                    onCheckedChange = { checked ->
                        onSaveSettings(settings.copy(bypassLan = checked))
                    }
                )
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Enable IPv6 in Tunnel", fontWeight = FontWeight.Medium)
                    Text(
                        "Assign ULA IPv6 address and route IPv6 traffic when supported",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(
                    checked = settings.routeIpv6,
                    onCheckedChange = { checked ->
                        onSaveSettings(settings.copy(routeIpv6 = checked))
                    }
                )
            }

            if (!settings.routeAllTraffic) {
                HorizontalDivider()
                OutlinedTextField(
                    value = customRoutesText,
                    onValueChange = onCustomRoutesTextChange,
                    label = { Text("Custom Included Subnets (comma-separated CIDRs)") },
                    placeholder = { Text("1.1.1.0/24, 8.8.8.0/24") },
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        val list = customRoutesText
                            .split(',')
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                        onSaveSettings(settings.copy(customRoutes = list))
                    }
                ) {
                    Text("Apply Custom Subnets")
                }
            }
        }
    }
}

@Composable
private fun ManualPairDialog(
    onDismiss: () -> Unit,
    onPair: (String, Int) -> Unit
) {
    var host by remember { mutableStateOf("") }
    var portText by remember { mutableStateOf("51820") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pair by Gateway LAN IP") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Make sure the Gateway has 'Open Pairing QR' active. You will verify a 6-digit SAS code on both devices.",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("Gateway LAN IPv4 / IPv6") },
                    placeholder = { Text("192.168.1.10") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it },
                    label = { Text("Port") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            val port = portText.toIntOrNull() ?: 0
            Button(
                enabled = host.isNotBlank() && port in 1..65535,
                onClick = { onPair(host.trim(), port) }
            ) {
                Text("Pair")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
private fun EditEndpointDialog(
    gateway: GatewayProfile,
    onDismiss: () -> Unit,
    onSave: (String, Int) -> Unit
) {
    var host by remember { mutableStateOf(gateway.host) }
    var portText by remember { mutableStateOf(gateway.port.toString()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Edit Endpoint for ${gateway.name}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("LAN Host / IP") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it },
                    label = { Text("UDP Port") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            val port = portText.toIntOrNull() ?: 0
            Button(
                enabled = host.isNotBlank() && port in 1..65535,
                onClick = { onSave(host.trim(), port) }
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
private fun ClientPairingProgressDialog(
    state: ClientPairingState,
    onAnswer: (Boolean) -> Unit,
    onClose: () -> Unit
) {
    val finished = state is ClientPairingState.Succeeded || state is ClientPairingState.Failed
    AlertDialog(
        // Tapping outside must not silently abandon a pairing that is still running.
        onDismissRequest = { if (finished) onClose() },
        title = {
            Text(
                when (state) {
                    is ClientPairingState.Connecting -> "Connecting to Gateway..."
                    is ClientPairingState.ConfirmCode -> "Compare the Codes"
                    is ClientPairingState.WaitingApproval -> "Approve on the Gateway"
                    is ClientPairingState.Succeeded -> "Pairing Complete"
                    is ClientPairingState.Failed -> "Pairing Failed"
                    ClientPairingState.Idle -> ""
                }
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                when (state) {
                    is ClientPairingState.Connecting -> {
                        CircularProgressIndicator()
                        Text("Performing Noise_XX handshake with ${state.host}:${state.port}...")
                    }
                    is ClientPairingState.ConfirmCode -> {
                        Text(
                            text = "Gateway Host: ${state.host}",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text(
                            text = "Does the Gateway screen show exactly this code?",
                            style = MaterialTheme.typography.bodySmall
                        )
                        VerificationCode(state.verificationCode)
                        Text(
                            text = "If the codes differ, someone may be intercepting the pairing: tap \"Codes differ\".",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    is ClientPairingState.WaitingApproval -> {
                        VerificationCode(state.verificationCode)
                        Text(
                            text = "Now tap Approve on the Gateway.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        CircularProgressIndicator()
                    }
                    is ClientPairingState.Succeeded -> {
                        Text(
                            text = "Paired with ${state.profile.name}!\nAssigned tunnel IP: ${state.profile.clientAddressV4}",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                    is ClientPairingState.Failed -> {
                        Text(
                            text = state.reason,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                    ClientPairingState.Idle -> {}
                }
            }
        },
        confirmButton = {
            when {
                finished -> Button(onClick = onClose) { Text("Done") }
                state is ClientPairingState.ConfirmCode -> Button(onClick = { onAnswer(true) }) { Text("Codes match") }
                else -> {}
            }
        },
        dismissButton = {
            when {
                finished -> {}
                state is ClientPairingState.ConfirmCode -> TextButton(onClick = { onAnswer(false) }) { Text("Codes differ") }
                else -> TextButton(onClick = onClose) { Text("Cancel") }
            }
        }
    )
}

@Composable
private fun VerificationCode(code: String) {
    Text(
        text = code,
        style = MaterialTheme.typography.headlineLarge,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary
    )
}

internal fun formatBytesUi(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(Locale.ROOT, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.ROOT, "%.1f MB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.ROOT, "%.2f GB", gb)
}
