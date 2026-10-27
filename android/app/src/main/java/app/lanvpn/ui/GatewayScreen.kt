package app.lanvpn.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.Router
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.lanvpn.data.ActivePairingSession
import app.lanvpn.data.LanVpnRepository
import uniffi.lanvpn.ClientRecord
import uniffi.lanvpn.PairingRequest
import uniffi.lanvpn.PeerStatus
import uniffi.lanvpn.keyFingerprint

@Composable
fun GatewayScreen(repo: LanVpnRepository) {
    val gatewayPort by repo.gatewayPort.collectAsState()
    val status by repo.gatewayStatus.collectAsState()
    val clients by repo.clients.collectAsState()
    val lanAddrs by repo.lanAddrs.collectAsState()
    val preferCellular by repo.preferCellularUplink.collectAsState()
    val pairingSession by repo.pairingSession.collectAsState()
    val pendingRequests by repo.pendingRequests.collectAsState()

    var portText by remember(gatewayPort) {
        mutableStateOf(gatewayPort.toString())
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (status.running) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant
                    }
                )
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Router, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = if (status.running) {
                                        "Gateway Running (Port ${status.port})"
                                    } else {
                                        "Gateway Stopped (Port $gatewayPort)"
                                    },
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "Userspace WireGuard + TCP/UDP/DNS NAT",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                        Switch(
                            checked = status.running,
                            onCheckedChange = { checked ->
                                if (checked) {
                                    repo.requestStartGateway()
                                } else {
                                    repo.requestStopGateway()
                                }
                            }
                        )
                    }

                    val lanSummary = if (lanAddrs.isEmpty()) {
                        "No LAN address detected"
                    } else {
                        lanAddrs.joinToString(" • ")
                    }
                    Text(
                        text = "LAN Addresses: $lanSummary",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )

                    if (status.running) {
                        val onlineCount = status.peers.count { it.connected }
                        Text(
                            text = "Online Peers: $onlineCount/${status.peers.size}   •   " +
                                "Active NAT Flows: TCP ${status.activeTcpFlows} / UDP ${status.activeUdpFlows}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
        }

        if (pendingRequests.isNotEmpty()) {
            item {
                Text(
                    text = "Pending Pairing Approvals (${pendingRequests.size})",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
            }
            items(pendingRequests, key = { it.id.toLong() }) { req ->
                PendingPairingRequestCard(
                    request = req,
                    onApprove = { repo.respondPairingRequest(req.id, true) },
                    onReject = { repo.respondPairingRequest(req.id, false) }
                )
            }
        }

        item {
            PairingServerCard(
                session = pairingSession,
                onStartPairing = { repo.startPairingServer() },
                onStopPairing = { repo.stopPairingServer() }
            )
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Gateway Uplink & Port Settings",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Prefer Cellular Uplink for NAT", fontWeight = FontWeight.Medium)
                            Text(
                                "Bind outbound NAT sockets to Cellular when available while listening for clients on Wi-Fi LAN",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(
                            checked = preferCellular,
                            onCheckedChange = { repo.setPreferCellularUplink(it) }
                        )
                    }

                    HorizontalDivider()

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = portText,
                            onValueChange = { portText = it },
                            label = { Text("UDP/TCP Port") },
                            singleLine = true,
                            enabled = !status.running,
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            enabled = !status.running,
                            onClick = {
                                val p = portText.toIntOrNull() ?: return@Button
                                repo.setGatewayPort(p)
                            }
                        ) {
                            Text("Save Port")
                        }
                    }
                }
            }
        }

        item {
            Text(
                text = "Approved Client Peers (${clients.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
        }

        if (clients.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant
                    )
                ) {
                    Text(
                        text = "No clients paired yet. Tap 'Open Pairing QR' above to authorize a client device on the LAN.",
                        modifier = Modifier.padding(16.dp),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        } else {
            items(clients, key = { it.publicKey }) { client ->
                val live = status.peers.firstOrNull {
                    it.publicKey == client.publicKey
                }
                ApprovedClientCard(
                    record = client,
                    liveStatus = live,
                    onRemove = { repo.removeClient(client.publicKey) }
                )
            }
        }
    }
}

@Composable
private fun PairingServerCard(
    session: ActivePairingSession?,
    onStartPairing: () -> Unit,
    onStopPairing: () -> Unit
) {
    val context = LocalContext.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Pair New Client",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Generates a one-time token and listens over TCP on your LAN port.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                if (session == null) {
                    Button(onClick = onStartPairing) {
                        Icon(Icons.Default.QrCode, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Open Pairing QR")
                    }
                } else {
                    OutlinedButton(onClick = onStopPairing) {
                        Text("Close Pairing")
                    }
                }
            }

            if (session != null) {
                val qrBitmap = remember(session.uri) {
                    QrCodeUtils.generateQrBitmap(session.uri, 640)
                }
                if (qrBitmap != null) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Image(
                            bitmap = qrBitmap,
                            contentDescription = "Pairing QR Code",
                            modifier = Modifier.size(220.dp)
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = session.uri,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        onClick = {
                            val clip = ClipData.newPlainText("Pairing URI", session.uri)
                            // The URI carries the one-time pairing token: keep it out of
                            // clipboard previews and suggestions.
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                clip.description.extras = PersistableBundle().apply {
                                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                                }
                            }
                            context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                        }
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Copy URI")
                    }
                }
            }
        }
    }
}

@Composable
private fun PendingPairingRequestCard(
    request: PairingRequest,
    onApprove: () -> Unit,
    onReject: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer
        )
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "Pairing Request from ${request.clientName}",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Client Address: ${request.remoteAddress} • Fingerprint: ${request.clientFingerprint}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            Text(
                text = if (request.viaQr) {
                    "Scanned this gateway's QR code ✓ — still check that the client shows this code:"
                } else {
                    "Check that the client shows exactly this code (the client confirms it too):"
                },
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium
            )
            Text(
                text = "Code: ${request.code}",
                style = MaterialTheme.typography.headlineSmall,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End)
            ) {
                OutlinedButton(onClick = onReject) {
                    Icon(Icons.Default.Close, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Reject")
                }
                Button(
                    onClick = onApprove,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary
                    )
                ) {
                    Icon(Icons.Default.Check, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Codes match — Approve")
                }
            }
        }
    }
}

@Composable
private fun ApprovedClientCard(
    record: ClientRecord,
    liveStatus: PeerStatus?,
    onRemove: () -> Unit
) {
    val online = liveStatus?.connected == true
    val fp = remember(record.publicKey) { keyFingerprint(record.publicKey) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = if (online) "● " else "○ ",
                        color = if (online) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.outline
                        },
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = record.name,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text(
                    text = "Tunnel IP: ${record.addressV4} • Fingerprint: $fp",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
                if (liveStatus != null) {
                    val ep = liveStatus.endpoint ?: "no endpoint"
                    Text(
                        text = "Endpoint: $ep • ↓ ${formatBytesUi(liveStatus.rxBytes.toLong())} ↑ ${formatBytesUi(liveStatus.txBytes.toLong())}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
            IconButton(onClick = onRemove) {
                Icon(Icons.Default.Delete, contentDescription = "Remove client")
            }
        }
    }
}
