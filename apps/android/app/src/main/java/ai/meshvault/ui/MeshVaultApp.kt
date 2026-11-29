package ai.meshvault.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import ai.meshvault.cloud.CloudOAuthManager
import ai.meshvault.cloud.OAuthCloudProvider
import ai.meshvault.crypto.BiometricKeyManager
import ai.meshvault.data.VaultRepository
import ai.meshvault.media.ThumbnailCache
import ai.meshvault.p2p.P2pSyncManager
import ai.meshvault.sync.MediaBackupWorker
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.meshvault_ffi.FfiAuditSummary
import uniffi.meshvault_ffi.FfiMediaItem
import uniffi.meshvault_ffi.FfiSecretItem

private val MeshDarkColors = darkColorScheme(
    primary = Color(0xFF10B981),
    secondary = Color(0xFF22D3EE),
    background = Color(0xFF090D14),
    surface = Color(0xFF111825),
    surfaceVariant = Color(0xFF172032)
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MeshVaultApp(
    activity: FragmentActivity,
    incomingUri: Uri?,
    onConsumeIncomingUri: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val unlocked by VaultRepository.unlocked.collectAsState()

    val bioManager = remember { BiometricKeyManager(context) }
    val p2pManager = remember { P2pSyncManager(context) }
    val oauthManager = remember { CloudOAuthManager(context) }

    var recoveryDisplay by remember { mutableStateOf<String?>(null) }
    var pendingPairingUri by remember { mutableStateOf<String?>(null) }
    var selectedTab by remember { mutableIntStateOf(0) }

    DisposableEffect(Unit) {
        onDispose {
            p2pManager.stopAll()
        }
    }

    LaunchedEffect(incomingUri, unlocked) {
        val uri = incomingUri ?: return@LaunchedEffect
        when (uri.scheme) {
            "ai.meshvault" -> {
                onConsumeIncomingUri()
                oauthManager.handleCallbackUri(uri)
                    .onSuccess { outcome ->
                        when (outcome.provider) {
                            OAuthCloudProvider.GoogleDrive -> VaultRepository.configureGoogleDrive(
                                id = "gdrive_primary",
                                clientId = outcome.clientId,
                                refreshToken = outcome.refreshToken
                            )
                            OAuthCloudProvider.Dropbox -> VaultRepository.configureDropbox(
                                id = "dropbox_mirror",
                                clientId = outcome.clientId,
                                refreshToken = outcome.refreshToken
                            )
                        }
                        snackbarHostState.showSnackbar("Connected ${outcome.provider.name} via OAuth2 PKCE!")
                    }
                    .onFailure { err ->
                        snackbarHostState.showSnackbar("OAuth error: ${err.message}")
                    }
            }
            "mvpair" -> {
                if (unlocked) {
                    pendingPairingUri = uri.toString()
                    selectedTab = 2
                    onConsumeIncomingUri()
                }
            }
        }
    }

    MaterialTheme(colorScheme = MeshDarkColors) {
        if (!unlocked) {
            UnlockScreen(
                hasExisting = VaultRepository.hasExistingVault(context),
                hasBiometric = bioManager.hasWrappedSecret(),
                onCreate = { pw ->
                    scope.launch {
                        runCatching { VaultRepository.createVault(context, pw) }
                            .onSuccess { rec ->
                                recoveryDisplay = rec
                                MediaBackupWorker.schedule(context)
                            }
                            .onFailure { snackbarHostState.showSnackbar(it.message ?: "Create failed") }
                    }
                },
                onUnlockPassword = { pw ->
                    scope.launch {
                        runCatching { VaultRepository.unlockWithPassword(context, pw) }
                            .onSuccess { MediaBackupWorker.schedule(context) }
                            .onFailure { snackbarHostState.showSnackbar("Invalid master password") }
                    }
                },
                onUnlockRecovery = { code ->
                    scope.launch {
                        runCatching { VaultRepository.unlockWithRecovery(context, code) }
                            .onSuccess { MediaBackupWorker.schedule(context) }
                            .onFailure { snackbarHostState.showSnackbar("Invalid MV1 recovery code") }
                    }
                },
                onUnlockBiometric = {
                    bioManager.authenticateAndUnwrap(
                        activity = activity,
                        onSuccess = { unwrappedPw ->
                            scope.launch {
                                VaultRepository.unlockWithPassword(context, unwrappedPw)
                                MediaBackupWorker.schedule(context)
                            }
                        },
                        onError = { msg ->
                            scope.launch { snackbarHostState.showSnackbar(msg) }
                        }
                    )
                },
                snackbarHostState = snackbarHostState
            )
            return@MaterialTheme
        }

        var secrets by remember { mutableStateOf<List<FfiSecretItem>>(emptyList()) }
        var media by remember { mutableStateOf<List<FfiMediaItem>>(emptyList()) }
        var audit by remember { mutableStateOf<FfiAuditSummary?>(null) }
        var totpCodes by remember { mutableStateOf<Map<String, Pair<String, Long>>>(emptyMap()) }

        suspend fun reloadAll() {
            secrets = VaultRepository.listSecrets()
            media = VaultRepository.listMedia()
            audit = VaultRepository.runAudit()
        }

        LaunchedEffect(unlocked) {
            reloadAll()
            while (true) {
                val now = System.currentTimeMillis() / 1000
                val map = mutableMapOf<String, Pair<String, Long>>()
                for (item in secrets) {
                    if (item.hasTotp) {
                        VaultRepository.computeTotp(item.id, now)?.let {
                            map[item.id] = it.code to it.remainingSeconds.toLong()
                        }
                    }
                }
                totpCodes = map
                delay(1000)
            }
        }

        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = { Text("MeshVault", fontWeight = FontWeight.Bold) },
                    actions = {
                        IconButton(onClick = {
                            scope.launch {
                                val rep = VaultRepository.syncNow()
                                reloadAll()
                                snackbarHostState.showSnackbar(
                                    "Mesh Sync: ${rep?.appliedRemoteSnapshots ?: 0} snapshots merged"
                                )
                            }
                        }) {
                            Icon(Icons.Default.CloudSync, contentDescription = "Sync Mesh")
                        }
                        IconButton(onClick = {
                            p2pManager.stopAll()
                            ThumbnailCache.clear()
                            VaultRepository.lock()
                        }) {
                            Icon(Icons.Default.Lock, contentDescription = "Lock & Zeroize")
                        }
                    }
                )
            },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        icon = { Icon(Icons.Default.Key, contentDescription = null) },
                        label = { Text("Vault") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Default.PhotoLibrary, contentDescription = null) },
                        label = { Text("Gallery") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        icon = { Icon(Icons.Default.CloudSync, contentDescription = null) },
                        label = { Text("Mesh & P2P") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 3,
                        onClick = { selectedTab = 3 },
                        icon = { Icon(Icons.Default.Security, contentDescription = null) },
                        label = { Text("Audit") }
                    )
                }
            }
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(horizontal = 16.dp)
            ) {
                recoveryDisplay?.let { code ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF31240C)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp)
                    ) {
                        Column(Modifier.padding(12.dp)) {
                            Text("Save 256-bit Recovery Key Offline:", fontWeight = FontWeight.Bold)
                            Text(code, fontFamily = FontFamily.Monospace)
                            Spacer(Modifier.height(6.dp))
                            OutlinedButton(onClick = { recoveryDisplay = null }) {
                                Text("I Saved It Safely")
                            }
                        }
                    }
                }

                when (selectedTab) {
                    0 -> VaultSecretsTab(
                        secrets = secrets,
                        totpCodes = totpCodes,
                        onCopy = { title, secret ->
                            copySensitive(context, title, secret)
                            scope.launch {
                                snackbarHostState.showSnackbar("Copied '$title' (IS_SENSITIVE)")
                            }
                        },
                        onSaved = { scope.launch { reloadAll() } }
                    )
                    1 -> EncryptedGalleryTab(media = media)
                    2 -> MeshAndP2pScreen(
                        p2pManager = p2pManager,
                        oauthManager = oauthManager,
                        pendingPairingUri = pendingPairingUri,
                        onConsumePairingUri = { pendingPairingUri = null },
                        onMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } },
                        onSyncCompleted = { scope.launch { reloadAll() } }
                    )
                    3 -> AuditAndSettingsScreen(
                        activity = activity,
                        audit = audit,
                        onMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                }
            }
        }
    }
}

@Composable
private fun UnlockScreen(
    hasExisting: Boolean,
    hasBiometric: Boolean,
    onCreate: (String) -> Unit,
    onUnlockPassword: (String) -> Unit,
    onUnlockRecovery: (String) -> Unit,
    onUnlockBiometric: () -> Unit,
    snackbarHostState: SnackbarHostState
) {
    var password by remember { mutableStateOf("") }
    var recoveryMode by remember { mutableStateOf(false) }
    var createMode by remember { mutableStateOf(!hasExisting) }

    Scaffold(snackbarHost = { SnackbarHost(snackbarHostState) }) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text("MeshVault", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text(
                "Zero-Knowledge Passwords + Seekable Media + P2P Mesh",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(24.dp))

            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = {
                    Text(
                        when {
                            recoveryMode -> "MV1-... 256-Bit Recovery Code"
                            createMode -> "Choose Master Password"
                            else -> "Master Password"
                        }
                    )
                },
                visualTransformation = if (recoveryMode) androidx.compose.ui.text.input.VisualTransformation.None else PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(14.dp))

            Button(
                onClick = {
                    when {
                        recoveryMode -> onUnlockRecovery(password)
                        createMode -> onCreate(password)
                        else -> onUnlockPassword(password)
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = password.isNotBlank()
            ) {
                Text(
                    when {
                        recoveryMode -> "Unlock with Recovery Key"
                        createMode -> "Initialize Argon2id Vault"
                        else -> "Unlock Vault"
                    }
                )
            }

            if (hasBiometric && !createMode && !recoveryMode) {
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onUnlockBiometric,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Fingerprint, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("Unlock with StrongBox Biometrics")
                }
            }

            if (hasExisting) {
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = {
                    recoveryMode = !recoveryMode
                    createMode = false
                    password = ""
                }) {
                    Text(if (recoveryMode) "Use Master Password Instead" else "Use MV1 Recovery Code")
                }
                Spacer(Modifier.height(6.dp))
                OutlinedButton(onClick = {
                    createMode = !createMode
                    recoveryMode = false
                    password = ""
                }) {
                    Text(if (createMode) "Switch to Unlock Existing" else "Create New Vault Instead")
                }
            }
        }
    }
}

private fun copySensitive(context: Context, label: String, value: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, value).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
    }
    cm.setPrimaryClip(clip)
}
