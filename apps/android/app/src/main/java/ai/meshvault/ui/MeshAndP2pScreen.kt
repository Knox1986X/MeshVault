package ai.meshvault.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ai.meshvault.cloud.CloudOAuthManager
import ai.meshvault.cloud.OAuthCloudProvider
import ai.meshvault.data.VaultRepository
import ai.meshvault.p2p.P2pPairingCodec
import ai.meshvault.p2p.P2pPairingPayload
import ai.meshvault.p2p.P2pSyncManager
import ai.meshvault.qr.QrTools
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiBackendHealth
import java.io.File

@Composable
fun MeshAndP2pScreen(
    p2pManager: P2pSyncManager,
    oauthManager: CloudOAuthManager,
    pendingPairingUri: String?,
    onConsumePairingUri: () -> Unit,
    onMessage: (String) -> Unit,
    onSyncCompleted: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val p2pStatus by p2pManager.status.collectAsState()
    val discoveredPeers by p2pManager.discovery.peers.collectAsState()

    var healthList by remember { mutableStateOf<List<FfiBackendHealth>>(emptyList()) }
    var tieredEnabled by remember { mutableStateOf(true) }
    var showMyQr by remember { mutableStateOf(false) }
    var showPairInput by remember { mutableStateOf(false) }
    var pairUriText by remember { mutableStateOf("") }
    var pendingVerifyPayload by remember { mutableStateOf<P2pPairingPayload?>(null) }
    var pendingQrCaptureFile by remember { mutableStateOf<File?>(null) }

    fun handleDecodedPairingQr(rawQr: String?) {
        if (rawQr == null) {
            onMessage("QR-код не распознан — поднесите камеру ближе или выберите фото с QR")
            return
        }
        P2pPairingCodec.decode(rawQr)
            .onSuccess {
                showPairInput = false
                pendingVerifyPayload = it
            }
            .onFailure { onMessage("Неверный P2P QR: ${it.message}") }
    }

    val takePairQrLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.TakePicture()
    ) { ok ->
        val file = pendingQrCaptureFile
        pendingQrCaptureFile = null
        if (!ok || file == null) {
            file?.delete()
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            val decoded = withContext(Dispatchers.IO) {
                try {
                    QrTools.decodeQrFromFile(file)
                } finally {
                    file.delete()
                }
            }
            handleDecodedPairingQr(decoded)
        }
    }

    val pickPairQrLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { pickedUri: Uri? ->
        if (pickedUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val decoded = withContext(Dispatchers.IO) { QrTools.decodeQrFromUri(context, pickedUri) }
            handleDecodedPairingQr(decoded)
        }
    }

    val pickPairQrFallbackLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { pickedUri: Uri? ->
        if (pickedUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val decoded = withContext(Dispatchers.IO) { QrTools.decodeQrFromUri(context, pickedUri) }
            handleDecodedPairingQr(decoded)
        }
    }

    fun launchCameraQrScan() {
        runCatching {
            val (file, capUri) = QrTools.createCaptureUri(context)
            pendingQrCaptureFile = file
            takePairQrLauncher.launch(capUri)
        }.onFailure { err ->
            pendingQrCaptureFile?.delete()
            pendingQrCaptureFile = null
            onMessage("Камера недоступна: ${err.message ?: err.javaClass.simpleName}")
        }
    }

    fun launchPhotoQrScan() {
        runCatching {
            pickPairQrLauncher.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
        }.onFailure {
            runCatching { pickPairQrFallbackLauncher.launch("image/*") }
                .onFailure { err -> onMessage("Не удалось выбрать изображение: ${err.message}") }
        }
    }

    var oauthDialogProvider by remember { mutableStateOf<OAuthCloudProvider?>(null) }
    var showTeraBoxDialog by remember { mutableStateOf(false) }
    var showWebDavDialog by remember { mutableStateOf(false) }
    var showS3Dialog by remember { mutableStateOf(false) }

    if (pendingPairingUri != null && pendingVerifyPayload == null) {
        P2pPairingCodec.decode(pendingPairingUri)
            .onSuccess { pendingVerifyPayload = it }
            .onFailure { onMessage("Invalid pairing QR/URI: ${it.message}") }
        onConsumePairingUri()
    }

    Column(
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .padding(vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Direct P2P LAN / Hotspot Sync (CachyOS <-> Android)
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Wifi, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
                        Column {
                            Text("Direct P2P LAN Sync", fontWeight = FontWeight.Bold)
                            Text(
                                if (p2pStatus.listenerRunning) {
                                    "Listening ${p2pStatus.localIp ?: "?"}:${p2pStatus.listeningPort} • _meshvault._tcp."
                                } else {
                                    "Zero-cloud Wi-Fi / Hotspot sync w/ CachyOS"
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                    Switch(
                        checked = p2pStatus.listenerRunning,
                        onCheckedChange = { enable ->
                            if (enable) p2pManager.startListenerAndDiscovery() else p2pManager.stopAll()
                        }
                    )
                }

                p2pStatus.lastSyncSummary?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { launchCameraQrScan() },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
                    ) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Скан QR")
                    }
                    OutlinedButton(
                        onClick = {
                            if (!p2pStatus.listenerRunning) p2pManager.startListenerAndDiscovery()
                            showMyQr = true
                        },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
                    ) {
                        Icon(Icons.Default.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Мой QR")
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { launchPhotoQrScan() },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp)
                    ) {
                        Icon(Icons.Default.PhotoLibrary, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("QR из фото", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = { showPairInput = true },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp)
                    ) {
                        Icon(Icons.Default.Devices, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Ввести URI", style = MaterialTheme.typography.labelMedium)
                    }
                }

                if (discoveredPeers.isNotEmpty()) {
                    Text("Discovered LAN Peers (${discoveredPeers.size}):", style = MaterialTheme.typography.labelMedium)
                    discoveredPeers.forEach { peer ->
                        Card(Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(peer.deviceNameHint ?: peer.serviceName, fontWeight = FontWeight.Medium)
                                    Text(
                                        "${peer.host}:${peer.port}",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                                OutlinedButton(onClick = {
                                    pairUriText = "mvpair://v1?ep=${peer.host}:${peer.port}"
                                    showPairInput = true
                                }) {
                                    Text("Connect")
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Multi-Cloud Mesh Policy & Backends
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Tiered Cloud Mesh Policy", fontWeight = FontWeight.Bold)
                        Text(
                            if (tieredEnabled) {
                                "Hot (Passwords/Thumbs): Google Drive + Dropbox\nCold (4K Video/RAW): TeraBox + S3 + NAS"
                            } else {
                                "MirrorAll: All blobs replicated across every healthy backend"
                            },
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Switch(
                        checked = tieredEnabled,
                        onCheckedChange = { useTiered ->
                            tieredEnabled = useTiered
                            scope.launch {
                                if (useTiered) {
                                    VaultRepository.setTieredPolicy(
                                        hotTargets = listOf("gdrive_primary", "dropbox_mirror", "android_local"),
                                        coldTargets = listOf("terabox_cold", "dropbox_mirror", "s3_cold", "android_local"),
                                        minHotAcks = 1,
                                        minColdAcks = 1
                                    )
                                }
                                onMessage("Updated replication policy")
                            }
                        }
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                val rep = VaultRepository.syncNow()
                                healthList = VaultRepository.checkBackendsHealth()
                                onSyncCompleted()
                                onMessage(
                                    "Cloud Sync: up=${rep?.uploadedSnapshots ?: 0}, merged=${rep?.mergedOps ?: 0}, errs=${rep?.errors?.size ?: 0}"
                                )
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Sync, contentDescription = null)
                        Spacer(Modifier.padding(2.dp))
                        Text("Sync Clouds")
                    }
                    OutlinedButton(
                        onClick = {
                            scope.launch { healthList = VaultRepository.checkBackendsHealth() }
                        }
                    ) {
                        Text("Probe")
                    }
                }
            }
        }

        // 3. Add Cloud Providers
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Connect Cloud Storage Providers", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { oauthDialogProvider = OAuthCloudProvider.GoogleDrive },
                        modifier = Modifier.weight(1f)
                    ) { Text("Google Drive") }
                    OutlinedButton(
                        onClick = { oauthDialogProvider = OAuthCloudProvider.Dropbox },
                        modifier = Modifier.weight(1f)
                    ) { Text("Dropbox") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { showTeraBoxDialog = true },
                        modifier = Modifier.weight(1f)
                    ) { Text("TeraBox") }
                    OutlinedButton(
                        onClick = { showWebDavDialog = true },
                        modifier = Modifier.weight(1f)
                    ) { Text("WebDAV") }
                    OutlinedButton(
                        onClick = { showS3Dialog = true },
                        modifier = Modifier.weight(1f)
                    ) { Text("S3 / B2") }
                }
            }
        }

        // 4. Health Status Cards
        healthList.forEach { b ->
            Card(Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.Cloud, contentDescription = null)
                        Column {
                            Text("${b.backendId} (${b.provider})", fontWeight = FontWeight.Medium)
                            Text(b.message, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    AssistChip(onClick = {}, label = { Text(if (b.ok) "${b.latencyMs}ms" else "ERR") })
                }
            }
        }
    }

    if (showMyQr) {
        val uri = p2pManager.buildLocalPairingUri()
        val qrBmp = remember(uri) { uri?.let { P2pPairingCodec.renderQrBitmap(it, 520) } }
        AlertDialog(
            onDismissRequest = { showMyQr = false },
            title = { Text("Pair Device via QR / URI") },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    qrBmp?.let { bmp ->
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "MeshVault Pairing QR",
                            modifier = Modifier.size(220.dp)
                        )
                    }
                    Text(
                        uri ?: "Unlock vault first",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showMyQr = false }) { Text("Close") }
            }
        )
    }

    if (showPairInput) {
        AlertDialog(
            onDismissRequest = { showPairInput = false },
            title = { Text("Подключить CachyOS / Устройство") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = pairUriText,
                        onValueChange = { pairUriText = it },
                        label = { Text("Вставьте mvpair://v1?... с ПК") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { launchCameraQrScan() },
                            modifier = Modifier.weight(1f)
                        ) { Text("Скан QR") }
                        OutlinedButton(
                            onClick = { launchPhotoQrScan() },
                            modifier = Modifier.weight(1f)
                        ) { Text("Из фото") }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    P2pPairingCodec.decode(pairUriText)
                        .onSuccess {
                            pendingVerifyPayload = it
                            showPairInput = false
                        }
                        .onFailure { onMessage(it.message ?: "Неверный URI сопряжения") }
                }) { Text("Сверить SAS") }
            },
            dismissButton = {
                TextButton(onClick = { showPairInput = false }) { Text("Отмена") }
            }
        )
    }

    pendingVerifyPayload?.let { payload ->
        val sas = remember(payload) {
            p2pManager.computeSasForPeer(payload.verifyingKeyHex) ?: "------"
        }
        AlertDialog(
            onDismissRequest = { pendingVerifyPayload = null },
            title = { Text("Confirm 6-Digit SAS Code") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Peer: ${payload.deviceName} (${payload.endpoint})")
                    Text(
                        "SAS Verification Code:",
                        style = MaterialTheme.typography.labelMedium
                    )
                    Text(
                        sas,
                        style = MaterialTheme.typography.headlineMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Text(
                        "Confirm this 6-digit code matches the MeshVault screen on your CachyOS PC before trusting & syncing.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    val target = payload
                    pendingVerifyPayload = null
                    scope.launch {
                        runCatching { p2pManager.enrollAndSyncPeer(target) }
                            .onSuccess { msg ->
                                onSyncCompleted()
                                onMessage(msg)
                            }
                            .onFailure { onMessage("P2P sync failed: ${it.message}") }
                    }
                }) { Text("Trust & Sync Now") }
            },
            dismissButton = {
                TextButton(onClick = { pendingVerifyPayload = null }) { Text("Reject") }
            }
        )
    }

    oauthDialogProvider?.let { provider ->
        var clientId by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { oauthDialogProvider = null },
            title = { Text("Connect ${provider.name} (OAuth2 PKCE)") },
            text = {
                OutlinedTextField(
                    value = clientId,
                    onValueChange = { clientId = it },
                    label = { Text("OAuth2 Client ID") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(
                    enabled = clientId.isNotBlank(),
                    onClick = {
                        oauthManager.launchPkceLogin(provider, clientId)
                        oauthDialogProvider = null
                    }
                ) { Text("Authorize in Browser") }
            },
            dismissButton = {
                TextButton(onClick = { oauthDialogProvider = null }) { Text("Cancel") }
            }
        )
    }

    if (showTeraBoxDialog) {
        TeraBoxConfigDialog(
            onDismiss = { showTeraBoxDialog = false },
            onConfigured = { msg ->
                showTeraBoxDialog = false
                onMessage(msg)
            }
        )
    }

    if (showWebDavDialog) {
        WebDavConfigDialog(
            onDismiss = { showWebDavDialog = false },
            onConfigured = { msg ->
                showWebDavDialog = false
                onMessage(msg)
            }
        )
    }

    if (showS3Dialog) {
        S3ConfigDialog(
            onDismiss = { showS3Dialog = false },
            onConfigured = { msg ->
                showS3Dialog = false
                onMessage(msg)
            }
        )
    }
}

@Composable
private fun TeraBoxConfigDialog(onDismiss: () -> Unit, onConfigured: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var experimentalDirect by remember { mutableStateOf(false) }
    var urlOrCookie by remember { mutableStateOf("") }
    var userOrToken by remember { mutableStateOf("") }
    var passOrDir by remember { mutableStateOf("/MeshVault") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configure TeraBox Cold Storage") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !experimentalDirect,
                        onClick = { experimentalDirect = false },
                        label = { Text("WebDAV Bridge") }
                    )
                    FilterChip(
                        selected = experimentalDirect,
                        onClick = { experimentalDirect = true },
                        label = { Text("Experimental API") }
                    )
                }
                OutlinedTextField(
                    value = urlOrCookie,
                    onValueChange = { urlOrCookie = it },
                    label = { Text(if (experimentalDirect) "ndus Cookie" else "WebDAV Bridge URL") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = userOrToken,
                    onValueChange = { userOrToken = it },
                    label = { Text(if (experimentalDirect) "jsToken" else "Username") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = passOrDir,
                    onValueChange = { passOrDir = it },
                    label = { Text(if (experimentalDirect) "Remote Dir (/MeshVault)" else "Password") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = {
                scope.launch {
                    if (experimentalDirect) {
                        VaultRepository.configureTeraBoxExperimental("terabox_cold", urlOrCookie, userOrToken, passOrDir)
                    } else {
                        VaultRepository.configureTeraBoxWebDav("terabox_cold", urlOrCookie, userOrToken, passOrDir)
                    }
                    onConfigured("TeraBox backend registered for Cold 4K tier")
                }
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun WebDavConfigDialog(onDismiss: () -> Unit, onConfigured: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var baseUrl by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var rootPath by remember { mutableStateOf("/MeshVault") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configure WebDAV (Nextcloud / Yandex / Koofr)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = baseUrl, onValueChange = { baseUrl = it }, label = { Text("Base URL") })
                OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username") })
                OutlinedTextField(value = password, onValueChange = { password = it }, label = { Text("App Password") })
                OutlinedTextField(value = rootPath, onValueChange = { rootPath = it }, label = { Text("Root Path") })
            }
        },
        confirmButton = {
            Button(onClick = {
                scope.launch {
                    VaultRepository.configureWebDav("webdav_mesh", baseUrl, username, password, rootPath)
                    onConfigured("WebDAV backend registered")
                }
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun S3ConfigDialog(onDismiss: () -> Unit, onConfigured: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var endpoint by remember { mutableStateOf("https://s3.us-west-004.backblazeb2.com") }
    var region by remember { mutableStateOf("us-west-004") }
    var bucket by remember { mutableStateOf("") }
    var accessKey by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configure S3 / Backblaze B2 / R2") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = endpoint, onValueChange = { endpoint = it }, label = { Text("Endpoint URL") })
                OutlinedTextField(value = region, onValueChange = { region = it }, label = { Text("Region") })
                OutlinedTextField(value = bucket, onValueChange = { bucket = it }, label = { Text("Bucket") })
                OutlinedTextField(value = accessKey, onValueChange = { accessKey = it }, label = { Text("Access Key ID") })
                OutlinedTextField(value = secretKey, onValueChange = { secretKey = it }, label = { Text("Secret Key") })
            }
        },
        confirmButton = {
            Button(onClick = {
                scope.launch {
                    VaultRepository.configureS3("s3_cold", endpoint, region, bucket, "meshvault", accessKey, secretKey)
                    onConfigured("S3 SigV4 backend registered")
                }
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}
