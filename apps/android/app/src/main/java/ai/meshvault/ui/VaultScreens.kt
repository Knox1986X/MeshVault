package ai.meshvault.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import ai.meshvault.data.VaultRepository
import ai.meshvault.qr.OtpAuthParser
import ai.meshvault.qr.QrTools
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiSecretItem
import java.io.File

@Composable
fun VaultSecretsTab(
    secrets: List<FfiSecretItem>,
    totpCodes: Map<String, Pair<String, Long>>,
    onCopy: (String, String) -> Unit,
    onSaved: () -> Unit,
    onMessage: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var query by remember { mutableStateOf("") }
    var kindFilter by remember { mutableStateOf("Все") }
    var editingItem by remember { mutableStateOf<FfiSecretItem?>(null) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showSshQuickDialog by remember { mutableStateOf(false) }
    var detailItem by remember { mutableStateOf<FfiSecretItem?>(null) }

    val csvImportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                val text = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("Не удалось прочитать CSV-файл")
                }
                VaultRepository.importPasswordsCsv(text)
            }.onSuccess { rep ->
                onSaved()
                onMessage("Импорт CSV: добавлено ${rep.importedCount}, пропущено ${rep.skippedCount}")
            }.onFailure { err ->
                onMessage("Ошибка импорта CSV: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    val filtered = remember(secrets, query, kindFilter) {
        secrets.filter { item ->
            val matchesKind = when (kindFilter) {
                "Все" -> true
                "Логины" -> item.kind == "Login"
                "2FA" -> item.hasTotp
                "Passkey" -> item.kind == "Passkey"
                "SSH" -> item.kind == "SshKey"
                "Заметки" -> item.kind == "SecureNote"
                else -> true
            }
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
                item.title.lowercase().contains(q) ||
                item.username.lowercase().contains(q) ||
                (item.primaryUri?.lowercase()?.contains(q) == true) ||
                (item.passkeyRpId?.lowercase()?.contains(q) == true)
            matchesKind && matchesQuery
        }
    }

    Scaffold(
        containerColor = Color.Transparent,
        floatingActionButton = {
            FloatingActionButton(
                onClick = {
                    editingItem = null
                    showAddDialog = true
                },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = Color(0xFF042F2E)
            ) {
                Icon(Icons.Default.Add, contentDescription = "Добавить запись")
            }
        }
    ) { innerPad ->
        Column(modifier = Modifier.padding(innerPad)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    placeholder = { Text("Поиск логинов, Passkey, SSH, URI...") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(
                    onClick = { showSshQuickDialog = true },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 14.dp)
                ) {
                    Icon(Icons.Default.Terminal, contentDescription = "Новый SSH", modifier = Modifier.size(18.dp))
                }
                OutlinedButton(
                    onClick = {
                        runCatching {
                            csvImportLauncher.launch(arrayOf("text/*", "text/csv", "text/comma-separated-values", "*/*"))
                        }.onFailure { err ->
                            onMessage("Не удалось открыть CSV: ${err.message ?: err.javaClass.simpleName}")
                        }
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 14.dp)
                ) {
                    Icon(Icons.Default.UploadFile, contentDescription = "Импорт CSV", modifier = Modifier.size(18.dp))
                }
            }

            Row(
                modifier = Modifier
                    .horizontalScroll(rememberScrollState())
                    .padding(vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("Все", "Логины", "2FA", "Passkey", "SSH", "Заметки").forEach { chip ->
                    FilterChip(
                        selected = kindFilter == chip,
                        onClick = { kindFilter = chip },
                        label = { Text(chip) }
                    )
                }
            }

            if (filtered.isEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
                    border = BorderStroke(1.dp, Color(0xFF1E293B)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("Записей не найдено", fontWeight = FontWeight.Bold)
                        Text(
                            "Нажмите «+» внизу справа, чтобы добавить логин, TOTP 2FA, заметку или Passkey.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    contentPadding = PaddingValues(bottom = 88.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(filtered, key = { it.id }) { item ->
                        Card(
                            onClick = { detailItem = item },
                            colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
                            border = BorderStroke(1.dp, Color(0xFF1E293B)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(14.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        modifier = Modifier.weight(1f),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Surface(
                                            color = Color(0xFF16243A),
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.size(38.dp)
                                        ) {
                                            androidx.compose.foundation.layout.Box(contentAlignment = Alignment.Center) {
                                                Icon(
                                                    when (item.kind) {
                                                        "Passkey" -> Icons.Default.Fingerprint
                                                        "SshKey" -> Icons.Default.Terminal
                                                        else -> Icons.Default.Key
                                                    },
                                                    contentDescription = null,
                                                    tint = if (item.kind == "Passkey") {
                                                        MaterialTheme.colorScheme.secondary
                                                    } else {
                                                        MaterialTheme.colorScheme.primary
                                                    },
                                                    modifier = Modifier.size(20.dp)
                                                )
                                            }
                                        }
                                        Column {
                                            Text(
                                                item.title,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            if (item.username.isNotBlank()) {
                                                Text(
                                                    item.username,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                        }
                                    }
                                    AssistChip(onClick = { detailItem = item }, label = { Text(item.kind) })
                                }

                                (item.primaryUri ?: item.passkeyRpId)?.let { uri ->
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        uri,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }

                                totpCodes[item.id]?.let { (code, rem) ->
                                    Spacer(Modifier.height(8.dp))
                                    Surface(
                                        onClick = { onCopy("${item.title} 2FA", code) },
                                        color = Color(0xFF0E232E),
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, Color(0xFF22D3EE).copy(alpha = 0.4f)),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    "2FA: ${code.chunked(3).joinToString(" ")}",
                                                    fontFamily = FontFamily.Monospace,
                                                    color = MaterialTheme.colorScheme.secondary,
                                                    fontWeight = FontWeight.Bold
                                                )
                                                Text(
                                                    "${rem}s • нажми для копии",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                            Spacer(Modifier.height(4.dp))
                                            LinearProgressIndicator(
                                                progress = { (rem.toFloat() / 30f).coerceIn(0f, 1f) },
                                                modifier = Modifier.fillMaxWidth()
                                            )
                                        }
                                    }
                                }

                                Spacer(Modifier.height(8.dp))
                                Row(
                                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    if (item.username.isNotBlank()) {
                                        OutlinedButton(
                                            onClick = { onCopy("${item.title} (логин)", item.username) },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                                        ) {
                                            Text("Логин", style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                    if (item.password.isNotEmpty()) {
                                        OutlinedButton(
                                            onClick = { onCopy(item.title, item.password) },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                                        ) {
                                            Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Пароль", style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                    item.sshPublicOpenssh?.let { sshPub ->
                                        OutlinedButton(
                                            onClick = { onCopy("${item.title} SSH Pub", sshPub) },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                                        ) {
                                            Text("SSH Pub", style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AddOrEditSecretDialog(
            existing = editingItem,
            onDismiss = {
                showAddDialog = false
                editingItem = null
            },
            onSaved = {
                showAddDialog = false
                editingItem = null
                onSaved()
            }
        )
    }

    if (showSshQuickDialog) {
        var sshTitle by remember { mutableStateOf("Phone-GitHub") }
        var sshUser by remember { mutableStateOf("git") }
        AlertDialog(
            onDismissRequest = { showSshQuickDialog = false },
            title = { Text("Создать Ed25519 SSH-ключ") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Ключ генерируется внутри зашифрованного CRDT-сейфа и синхронизируется с CachyOS SSH-агентом.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = sshTitle,
                        onValueChange = { sshTitle = it },
                        label = { Text("Название (напр. Homelab)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = sshUser,
                        onValueChange = { sshUser = it },
                        label = { Text("Пользователь (напр. git / root)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = sshTitle.isNotBlank(),
                    onClick = {
                        showSshQuickDialog = false
                        scope.launch {
                            VaultRepository.generateSshKey(sshTitle.trim(), sshUser.trim())
                            onSaved()
                            onMessage("Создан Ed25519 SSH-ключ «${sshTitle.trim()}»")
                        }
                    }
                ) { Text("Сгенерировать") }
            },
            dismissButton = {
                TextButton(onClick = { showSshQuickDialog = false }) { Text("Отмена") }
            }
        )
    }

    detailItem?.let { item ->
        SecretDetailDialog(
            item = item,
            totp = totpCodes[item.id],
            onCopy = onCopy,
            onEdit = {
                detailItem = null
                editingItem = item
                showAddDialog = true
            },
            onDelete = {
                detailItem = null
                scope.launch {
                    VaultRepository.deleteSecret(item.id)
                    onSaved()
                    onMessage("Удалено из сейфа: ${item.title}")
                }
            },
            onDismiss = { detailItem = null }
        )
    }
}

@Composable
private fun AddOrEditSecretDialog(
    existing: FfiSecretItem?,
    onDismiss: () -> Unit,
    onSaved: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var kind by remember { mutableStateOf(existing?.kind ?: "Login") }
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var usePassphrase by remember { mutableStateOf(false) }
    var pwLen by remember { mutableFloatStateOf((existing?.password?.length?.coerceIn(14, 48) ?: 24).toFloat()) }
    var wordCount by remember { mutableFloatStateOf(5f) }
    var password by remember {
        mutableStateOf(existing?.password ?: VaultRepository.generateSecurePassword(24, true))
    }
    var uri by remember { mutableStateOf(existing?.primaryUri ?: "") }
    var totp by remember { mutableStateOf(existing?.totpSecret ?: "") }
    var sshPub by remember { mutableStateOf(existing?.sshPublicOpenssh ?: "") }
    var passkeyRp by remember { mutableStateOf(existing?.passkeyRpId ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    var saving by remember { mutableStateOf(false) }
    var dialogError by remember { mutableStateOf<String?>(null) }
    var pendingCaptureFile by remember { mutableStateOf<File?>(null) }

    fun applyDecodedTotp(rawQr: String) {
        val parsed = OtpAuthParser.parse(rawQr)
        if (parsed == null) {
            dialogError = "QR распознан, но не содержит секрет TOTP / otpauth://totp"
            return
        }
        dialogError = null
        totp = parsed.secretBase32
        if (title.isBlank() && !parsed.issuer.isNullOrBlank()) {
            title = parsed.issuer
        }
        if (username.isBlank() && !parsed.account.isNullOrBlank()) {
            username = parsed.account
        }
    }

    val takeTotpPhotoLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.TakePicture()
    ) { ok ->
        val file = pendingCaptureFile
        pendingCaptureFile = null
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
            if (decoded != null) {
                applyDecodedTotp(decoded)
            } else {
                dialogError = "QR-код на снимке не найден — поднесите ближе или выберите скриншот"
            }
        }
    }

    val pickTotpImageLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { pickedUri: Uri? ->
        if (pickedUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val decoded = withContext(Dispatchers.IO) { QrTools.decodeQrFromUri(context, pickedUri) }
            if (decoded != null) {
                applyDecodedTotp(decoded)
            } else {
                dialogError = "QR-код на изображении не распознан"
            }
        }
    }

    val pickTotpFallbackLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { pickedUri: Uri? ->
        if (pickedUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val decoded = withContext(Dispatchers.IO) { QrTools.decodeQrFromUri(context, pickedUri) }
            if (decoded != null) {
                applyDecodedTotp(decoded)
            } else {
                dialogError = "QR-код на изображении не распознан"
            }
        }
    }

    val entropyBits = remember(password) { VaultRepository.estimateStrengthBits(password) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (existing == null) "Новая запись в сейф" else "Редактировать запись") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("Login", "SshKey", "Passkey", "SecureNote").forEach { k ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(k) })
                    }
                }

                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("Название") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Логин / Email") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                if (kind == "Login" || kind == "SshKey") {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !usePassphrase,
                            onClick = {
                                usePassphrase = false
                                password = VaultRepository.generateSecurePassword(pwLen.toInt(), true)
                            },
                            label = { Text("Пароль") }
                        )
                        FilterChip(
                            selected = usePassphrase,
                            onClick = {
                                usePassphrase = true
                                password = VaultRepository.generatePassphrase(wordCount.toInt(), "-")
                            },
                            label = { Text("Фраза (слова)") }
                        )
                    }
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Пароль / Секрет (${password.length} симв.)") },
                        trailingIcon = {
                            IconButton(onClick = {
                                password = if (usePassphrase) {
                                    VaultRepository.generatePassphrase(wordCount.toInt(), "-")
                                } else {
                                    VaultRepository.generateSecurePassword(pwLen.toInt(), true)
                                }
                            }) {
                                Icon(Icons.Default.Casino, contentDescription = "Сгенерировать CSPRNG")
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (password.isNotEmpty()) {
                        val (strengthLabel, strengthColor) = when {
                            entropyBits >= 80.0 -> "Отличный" to Color(0xFF10B981)
                            entropyBits >= 55.0 -> "Надёжный" to Color(0xFF22D3EE)
                            else -> "Слабый" to Color(0xFFFCA5A5)
                        }
                        Text(
                            "Стойкость: ${entropyBits.toInt()} бит ($strengthLabel)",
                            style = MaterialTheme.typography.labelSmall,
                            color = strengthColor
                        )
                    }
                    if (usePassphrase) {
                        Text("Слов в фразе: ${wordCount.toInt()}", style = MaterialTheme.typography.labelSmall)
                        Slider(
                            value = wordCount,
                            onValueChange = {
                                wordCount = it
                                password = VaultRepository.generatePassphrase(it.toInt(), "-")
                            },
                            valueRange = 3f..8f
                        )
                    } else {
                        Text("Длина генератора: ${pwLen.toInt()}", style = MaterialTheme.typography.labelSmall)
                        Slider(
                            value = pwLen,
                            onValueChange = {
                                pwLen = it
                                password = VaultRepository.generateSecurePassword(it.toInt(), true)
                            },
                            valueRange = 14f..48f
                        )
                    }
                }

                if (kind == "Login") {
                    OutlinedTextField(
                        value = uri,
                        onValueChange = { uri = it },
                        label = { Text("Адрес сайта (https://...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = totp,
                        onValueChange = { totp = it },
                        label = { Text("2FA TOTP Base32 или otpauth://...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                dialogError = null
                                runCatching {
                                    val (file, capUri) = QrTools.createCaptureUri(context)
                                    pendingCaptureFile = file
                                    takeTotpPhotoLauncher.launch(capUri)
                                }.onFailure { err ->
                                    pendingCaptureFile?.delete()
                                    pendingCaptureFile = null
                                    dialogError = "Камера недоступна: ${err.message ?: err.javaClass.simpleName}"
                                }
                            },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Скан 2FA QR", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = {
                                dialogError = null
                                runCatching {
                                    pickTotpImageLauncher.launch(
                                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                    )
                                }.onFailure {
                                    runCatching { pickTotpFallbackLauncher.launch("image/*") }
                                        .onFailure { err ->
                                            dialogError = "Не удалось выбрать изображение: ${err.message}"
                                        }
                                }
                            },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.PhotoLibrary, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("QR из фото", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }

                if (kind == "SshKey") {
                    OutlinedTextField(
                        value = sshPub,
                        onValueChange = { sshPub = it },
                        label = { Text("Публичный ключ OpenSSH") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (kind == "Passkey") {
                    OutlinedTextField(
                        value = passkeyRp,
                        onValueChange = { passkeyRp = it },
                        label = { Text("Relying Party ID (напр. github.com)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Заметка") },
                    modifier = Modifier.fillMaxWidth()
                )

                dialogError?.let { err ->
                    Text(
                        err,
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFCA5A5)
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = title.isNotBlank() && !saving,
                onClick = {
                    saving = true
                    dialogError = null
                    scope.launch {
                        runCatching {
                            VaultRepository.upsertSecret(
                                id = existing?.id,
                                kind = kind,
                                title = title.trim(),
                                username = username.trim(),
                                password = password,
                                uri = uri.takeIf { it.isNotBlank() },
                                totpSecret = totp.takeIf { it.isNotBlank() },
                                sshPublicKey = sshPub.takeIf { it.isNotBlank() },
                                sshPrivateKey = if (kind == "SshKey" && existing == null) password else null,
                                passkeyRpId = passkeyRp.takeIf { it.isNotBlank() },
                                notes = notes
                            )
                        }.onSuccess {
                            saving = false
                            onSaved()
                        }.onFailure { err ->
                            saving = false
                            dialogError = err.message ?: err.javaClass.simpleName
                        }
                    }
                }
            ) {
                Text("Сохранить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Отмена") }
        }
    )
}

@Composable
private fun SecretDetailDialog(
    item: FfiSecretItem,
    totp: Pair<String, Long>?,
    onCopy: (String, String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onDismiss: () -> Unit
) {
    var showSecret by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(item.title) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Тип: ${item.kind}", style = MaterialTheme.typography.labelMedium)
                if (item.username.isNotBlank()) {
                    Text("Логин: ${item.username}")
                }
                item.primaryUri?.let { Text("URI: $it", fontFamily = FontFamily.Monospace) }
                if (item.password.isNotEmpty()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = if (showSecret) item.password else "••••••••••••••••",
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(onClick = { showSecret = !showSecret }) {
                            Icon(
                                if (showSecret) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                contentDescription = "Показать или скрыть"
                            )
                        }
                    }
                }
                totp?.let { (code, rem) ->
                    Text(
                        "Live TOTP: ${code.chunked(3).joinToString(" ")} (${rem}s)",
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.secondary,
                        fontWeight = FontWeight.Bold
                    )
                }
                item.passkeyRpId?.let { rp ->
                    Text("Passkey RP: $rp", fontFamily = FontFamily.Monospace)
                }
                item.passkeyCredentialId?.let { cid ->
                    Text("Credential ID: ${cid.take(32)}...", fontFamily = FontFamily.Monospace)
                }
                item.sshPublicOpenssh?.let { pk ->
                    Text("SSH Pub: ${pk.take(56)}...", fontFamily = FontFamily.Monospace)
                }
                if (item.notes.isNotBlank()) {
                    Text("Заметка: ${item.notes}", style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onEdit, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Изменить")
                    }
                    OutlinedButton(onClick = { confirmDelete = true }, modifier = Modifier.weight(1f)) {
                        Icon(
                            Icons.Default.Delete,
                            contentDescription = null,
                            tint = Color(0xFFFCA5A5),
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("Удалить", color = Color(0xFFFCA5A5))
                    }
                }
            }
        },
        confirmButton = {
            if (item.password.isNotEmpty()) {
                Button(onClick = { onCopy(item.title, item.password) }) {
                    Text("Копировать пароль")
                }
            } else {
                Button(onClick = onDismiss) { Text("Готово") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Закрыть") }
        }
    )

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Удалить «${item.title}»?") },
            text = { Text("Запись будет помечена удалённой в CRDT-журнале.") },
            confirmButton = {
                Button(onClick = {
                    confirmDelete = false
                    onDelete()
                }) { Text("Удалить") }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text("Отмена") }
            }
        )
    }
}
