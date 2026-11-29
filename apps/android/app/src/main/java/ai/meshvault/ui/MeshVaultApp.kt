package ai.meshvault.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SystemUpdate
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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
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
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import ai.meshvault.cloud.CloudOAuthManager
import ai.meshvault.cloud.OAuthCloudProvider
import ai.meshvault.crypto.BiometricKeyManager
import ai.meshvault.data.VaultRepository
import ai.meshvault.media.ThumbnailCache
import ai.meshvault.p2p.P2pSyncManager
import ai.meshvault.sync.MediaBackupWorker
import ai.meshvault.update.GitHubReleaseCheck
import ai.meshvault.update.GitHubUpdater
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.meshvault_ffi.FfiAuditSummary
import uniffi.meshvault_ffi.FfiMediaItem
import uniffi.meshvault_ffi.FfiSecretItem

private val MeshDarkColors = darkColorScheme(
    primary = Color(0xFF10B981),
    onPrimary = Color(0xFF042F2E),
    secondary = Color(0xFF22D3EE),
    background = Color(0xFF070B12),
    surface = Color(0xFF0E1522),
    surfaceVariant = Color(0xFF162133),
    outline = Color(0xFF1E293B)
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MeshVaultApp(
    activity: FragmentActivity,
    incomingUri: Uri?,
    onConsumeIncomingUri: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val unlocked by VaultRepository.unlocked.collectAsState()

    val prefs = remember { context.getSharedPreferences("meshvault_prefs", Context.MODE_PRIVATE) }
    var autoCheckUpdates by remember { mutableStateOf(prefs.getBoolean("auto_check_updates", true)) }
    var autoLockMinutes by remember { mutableIntStateOf(prefs.getInt("auto_lock_minutes", 5)) }
    var latestRelease by remember { mutableStateOf<GitHubReleaseCheck?>(null) }
    var updateBannerDismissed by remember { mutableStateOf(false) }

    val bioManager = remember { BiometricKeyManager(context) }
    val p2pManager = remember { P2pSyncManager(context) }
    val oauthManager = remember { CloudOAuthManager(context) }

    var recoveryDisplay by remember { mutableStateOf<String?>(null) }
    var pendingPairingUri by remember { mutableStateOf<String?>(null) }
    var selectedTab by remember { mutableIntStateOf(0) }
    var backgroundPausedAtMs by remember { mutableLongStateOf(0L) }
    var clipboardClearJob by remember { mutableStateOf<Job?>(null) }

    fun lockNow() {
        p2pManager.stopAll()
        ThumbnailCache.clear()
        VaultRepository.lock()
    }

    DisposableEffect(lifecycleOwner, autoLockMinutes, unlocked) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_STOP -> {
                    backgroundPausedAtMs = System.currentTimeMillis()
                }
                Lifecycle.Event.ON_START -> {
                    if (unlocked && autoLockMinutes > 0 && backgroundPausedAtMs > 0L) {
                        val elapsedMs = System.currentTimeMillis() - backgroundPausedAtMs
                        if (elapsedMs >= autoLockMinutes * 60_000L) {
                            lockNow()
                        }
                    }
                    backgroundPausedAtMs = 0L
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            p2pManager.stopAll()
        }
    }

    LaunchedEffect(autoCheckUpdates) {
        if (autoCheckUpdates && latestRelease == null) {
            GitHubUpdater.checkForUpdate().onSuccess { rel ->
                latestRelease = rel
            }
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
                        snackbarHostState.showSnackbar("Подключено: ${outcome.provider.name} (OAuth2 PKCE)")
                    }
                    .onFailure { err ->
                        snackbarHostState.showSnackbar("Ошибка OAuth: ${err.message}")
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
                latestRelease = latestRelease,
                onCreate = { pw ->
                    scope.launch {
                        runCatching { VaultRepository.createVault(context, pw) }
                            .onSuccess { rec ->
                                recoveryDisplay = rec
                                MediaBackupWorker.schedule(context)
                            }
                            .onFailure { snackbarHostState.showSnackbar(it.message ?: "Ошибка создания сейфа") }
                    }
                },
                onUnlockPassword = { pw ->
                    scope.launch {
                        runCatching { VaultRepository.unlockWithPassword(context, pw) }
                            .onSuccess { MediaBackupWorker.schedule(context) }
                            .onFailure { snackbarHostState.showSnackbar("Неверный мастер-пароль") }
                    }
                },
                onUnlockRecovery = { code ->
                    scope.launch {
                        runCatching { VaultRepository.unlockWithRecovery(context, code) }
                            .onSuccess { MediaBackupWorker.schedule(context) }
                            .onFailure { snackbarHostState.showSnackbar("Неверный ключ восстановления MV1") }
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
            containerColor = MeshDarkColors.background,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = Color(0xFF0A0F1A)),
                    title = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("MeshVault", fontWeight = FontWeight.Bold)
                            if (latestRelease?.updateAvailable == true) {
                                Surface(
                                    onClick = { selectedTab = 3 },
                                    color = Color(0xFF0E2B24),
                                    border = BorderStroke(1.dp, Color(0xFF10B981)),
                                    shape = androidx.compose.foundation.shape.RoundedCornerShape(10.dp)
                                ) {
                                    Text(
                                        "Обновление",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                    )
                                }
                            }
                        }
                    },
                    actions = {
                        IconButton(onClick = {
                            scope.launch {
                                val rep = VaultRepository.syncNow()
                                reloadAll()
                                snackbarHostState.showSnackbar(
                                    "Синхронизация: ${rep?.appliedRemoteSnapshots ?: 0} снимков объединено"
                                )
                            }
                        }) {
                            Icon(Icons.Default.CloudSync, contentDescription = "Синхронизация")
                        }
                        IconButton(onClick = { lockNow() }) {
                            Icon(Icons.Default.Lock, contentDescription = "Заблокировать")
                        }
                    }
                )
            },
            bottomBar = {
                NavigationBar(containerColor = Color(0xFF0A0F1A)) {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        icon = { Icon(Icons.Default.Key, contentDescription = null) },
                        label = { Text("Сейф") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Default.PhotoLibrary, contentDescription = null) },
                        label = { Text("Галерея") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        icon = { Icon(Icons.Default.CloudSync, contentDescription = null) },
                        label = { Text("Сеть") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 3,
                        onClick = { selectedTab = 3 },
                        icon = { Icon(Icons.Default.Security, contentDescription = null) },
                        label = { Text("Ещё") }
                    )
                }
            }
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(horizontal = 14.dp)
            ) {
                if (!updateBannerDismissed && latestRelease?.updateAvailable == true) {
                    val rel = latestRelease
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF0D2420)),
                        border = BorderStroke(1.dp, Color(0xFF10B981).copy(alpha = 0.6f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    Icons.Default.SystemUpdate,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    "Доступно обновление GitHub (${rel?.targetCommitSha})",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            Row {
                                TextButton(onClick = { selectedTab = 3 }) { Text("Открыть") }
                                TextButton(onClick = { updateBannerDismissed = true }) { Text("✕") }
                            }
                        }
                    }
                }

                recoveryDisplay?.let { code ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF31240C)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp)
                    ) {
                        Column(Modifier.padding(12.dp)) {
                            Text("Сохраните 256-битный ключ восстановления:", fontWeight = FontWeight.Bold)
                            Text(code, fontFamily = FontFamily.Monospace)
                            Spacer(Modifier.height(6.dp))
                            OutlinedButton(onClick = { recoveryDisplay = null }) {
                                Text("Ключ сохранён")
                            }
                        }
                    }
                }

                when (selectedTab) {
                    0 -> VaultSecretsTab(
                        secrets = secrets,
                        totpCodes = totpCodes,
                        onCopy = { title, secret ->
                            copySensitiveWithAutoClear(context, title, secret)
                            clipboardClearJob?.cancel()
                            clipboardClearJob = scope.launch {
                                delay(30_000L)
                                clearClipboard(context)
                            }
                            scope.launch {
                                snackbarHostState.showSnackbar("Скопировано «$title» (очистка буфера через 30с)")
                            }
                        },
                        onSaved = { scope.launch { reloadAll() } },
                        onMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    1 -> EncryptedGalleryTab(
                        media = media,
                        onChanged = { scope.launch { reloadAll() } },
                        onMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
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
                        latestRelease = latestRelease,
                        autoCheckUpdates = autoCheckUpdates,
                        autoLockMinutes = autoLockMinutes,
                        onToggleAutoCheckUpdates = { enabled ->
                            autoCheckUpdates = enabled
                            prefs.edit().putBoolean("auto_check_updates", enabled).apply()
                        },
                        onChangeAutoLockMinutes = { mins ->
                            autoLockMinutes = mins
                            prefs.edit().putInt("auto_lock_minutes", mins).apply()
                        },
                        onReleaseChecked = { latestRelease = it },
                        onVaultReloadNeeded = { scope.launch { reloadAll() } },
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
    latestRelease: GitHubReleaseCheck?,
    onCreate: (String) -> Unit,
    onUnlockPassword: (String) -> Unit,
    onUnlockRecovery: (String) -> Unit,
    onUnlockBiometric: () -> Unit,
    snackbarHostState: SnackbarHostState
) {
    var password by remember { mutableStateOf("") }
    var recoveryMode by remember { mutableStateOf(false) }
    var createMode by remember { mutableStateOf(!hasExisting) }

    Scaffold(
        containerColor = MeshDarkColors.background,
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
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
                "Zero-Knowledge пароли, Passkeys, шифрованная галерея и P2P",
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
                            recoveryMode -> "Ключ восстановления MV1-..."
                            createMode -> "Придумайте мастер-пароль"
                            else -> "Мастер-пароль"
                        }
                    )
                },
                visualTransformation = if (recoveryMode) VisualTransformation.None else PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (createMode && !recoveryMode && password.isNotEmpty()) {
                val bits = remember(password) { VaultRepository.estimateStrengthBits(password) }
                val (label, col) = when {
                    bits >= 80.0 -> "Отличный" to Color(0xFF10B981)
                    bits >= 55.0 -> "Надёжный" to Color(0xFF22D3EE)
                    else -> "Слабый (добавьте длину/символы)" to Color(0xFFFCA5A5)
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "Стойкость мастер-пароля: ${bits.toInt()} бит • $label",
                    style = MaterialTheme.typography.labelSmall,
                    color = col,
                    modifier = Modifier.fillMaxWidth()
                )
            }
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
                        recoveryMode -> "Восстановить по MV1"
                        createMode -> "Создать зашифрованный сейф"
                        else -> "Разблокировать"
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
                    Spacer(Modifier.width(6.dp))
                    Text("Войти по отпечатку (StrongBox)")
                }
            }

            if (hasExisting) {
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = {
                    recoveryMode = !recoveryMode
                    createMode = false
                    password = ""
                }) {
                    Text(if (recoveryMode) "Использовать мастер-пароль" else "Войти по ключу MV1")
                }
                Spacer(Modifier.height(6.dp))
                TextButton(onClick = {
                    createMode = !createMode
                    recoveryMode = false
                    password = ""
                }) {
                    Text(if (createMode) "Открыть существующий сейф" else "Создать новый сейф")
                }
            }

            if (latestRelease?.updateAvailable == true) {
                Spacer(Modifier.height(12.dp))
                Text(
                    "Доступно обновление с GitHub (${latestRelease.targetCommitSha}) — можно установить после входа",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.secondary
                )
            }
        }
    }
}

private fun copySensitiveWithAutoClear(context: Context, label: String, value: String) {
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

private fun clearClipboard(context: Context) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        runCatching { cm.clearPrimaryClip() }
    } else {
        runCatching { cm.setPrimaryClip(ClipData.newPlainText("", "")) }
    }
}
