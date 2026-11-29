package ai.meshvault.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.InstallMobile
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import ai.meshvault.BuildConfig
import ai.meshvault.crypto.BiometricKeyManager
import ai.meshvault.data.VaultRepository
import ai.meshvault.sync.MediaBackupWorker
import ai.meshvault.update.GitHubReleaseCheck
import ai.meshvault.update.GitHubUpdater
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiAuditSummary
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AuditAndSettingsScreen(
    activity: FragmentActivity,
    audit: FfiAuditSummary?,
    latestRelease: GitHubReleaseCheck?,
    autoCheckUpdates: Boolean,
    autoLockMinutes: Int,
    onToggleAutoCheckUpdates: (Boolean) -> Unit,
    onChangeAutoLockMinutes: (Int) -> Unit,
    onReleaseChecked: (GitHubReleaseCheck) -> Unit,
    onVaultReloadNeeded: () -> Unit,
    onMessage: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val bioManager = remember { BiometricKeyManager(context) }
    val autofillMgr = remember { context.getSystemService(AutofillManager::class.java) }
    val autofillEnabled = remember {
        runCatching { autofillMgr?.hasEnabledAutofillServices() == true }.getOrDefault(false)
    }

    var showBiometricEnroll by remember { mutableStateOf(false) }
    var showRotatePassword by remember { mutableStateOf(false) }

    var checkingUpdate by remember { mutableStateOf(false) }
    var downloadingUpdate by remember { mutableStateOf(false) }
    var downloadProgress by remember { mutableFloatStateOf(0f) }
    var downloadedApk by remember { mutableStateOf<File?>(null) }

    val prefs = remember { context.getSharedPreferences("meshvault_prefs", Context.MODE_PRIVATE) }
    var lastCrashTrace by remember { mutableStateOf(prefs.getString("last_crash_trace", null)) }

    val csvImportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                val text = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("Не удалось прочитать файл")
                }
                VaultRepository.importPasswordsCsv(text)
            }.onSuccess { rep ->
                onVaultReloadNeeded()
                onMessage("Импорт CSV: добавлено ${rep.importedCount}, пропущено ${rep.skippedCount}")
            }.onFailure { err ->
                onMessage("Ошибка импорта CSV: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    val backupExportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destUri: Uri? ->
        if (destUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                VaultRepository.exportEncryptedBackupToUri(context, destUri)
            }.onSuccess {
                onMessage("Зашифрованная резервная копия .db успешно сохранена")
            }.onFailure { err ->
                onMessage("Ошибка экспорта: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    Column(
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .padding(vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. GitHub Auto-Updater Card
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF101928)),
            border = BorderStroke(
                1.dp,
                if (latestRelease?.updateAvailable == true) Color(0xFF10B981) else Color(0xFF1E293B)
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        Icons.Default.SystemUpdate,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.secondary
                    )
                    Column(Modifier.weight(1f)) {
                        Text("Автообновление с GitHub", fontWeight = FontWeight.Bold)
                        Text(
                            "Установлено: v${BuildConfig.VERSION_NAME} • ${BuildConfig.GIT_SHA}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Проверять обновления при запуске",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Switch(
                        checked = autoCheckUpdates,
                        onCheckedChange = onToggleAutoCheckUpdates
                    )
                }

                latestRelease?.let { rel ->
                    val mb = (rel.apkAsset?.sizeBytes ?: 0L) / (1024.0 * 1024.0)
                    Text(
                        if (rel.updateAvailable) {
                            "Доступна новая сборка: ${rel.targetCommitSha} (${String.format("%.1f", mb)} МБ)"
                        } else {
                            "У вас актуальная сборка (${rel.tagName} • ${rel.targetCommitSha})"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (rel.updateAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                if (downloadingUpdate) {
                    LinearProgressIndicator(
                        progress = { downloadProgress },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        "Скачивание и проверка SHA-256: ${(downloadProgress * 100).toInt()}%",
                        style = MaterialTheme.typography.labelSmall
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !checkingUpdate && !downloadingUpdate,
                        onClick = {
                            checkingUpdate = true
                            scope.launch {
                                GitHubUpdater.checkForUpdate()
                                    .onSuccess { rel ->
                                        onReleaseChecked(rel)
                                        onMessage(
                                            if (rel.updateAvailable) {
                                                "Найдено обновление ${rel.targetCommitSha}"
                                            } else {
                                                "Обновлений пока нет (${rel.targetCommitSha})"
                                            }
                                        )
                                    }
                                    .onFailure { onMessage("Ошибка проверки GitHub: ${it.message}") }
                                checkingUpdate = false
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (checkingUpdate) "Проверка..." else "Проверить")
                    }

                    val canDownload = latestRelease?.apkAsset != null
                    Button(
                        enabled = canDownload && !downloadingUpdate,
                        onClick = {
                            val cached = downloadedApk
                            if (cached != null && cached.exists()) {
                                val started = GitHubUpdater.launchApkInstaller(context, cached)
                                if (!started) {
                                    onMessage("Разрешите установку из MeshVault и нажмите ещё раз")
                                }
                                return@Button
                            }
                            val rel = latestRelease ?: return@Button
                            downloadingUpdate = true
                            downloadProgress = 0f
                            scope.launch {
                                GitHubUpdater.downloadAndVerifyApk(
                                    context = context,
                                    release = rel,
                                    onProgress = { p -> downloadProgress = p }
                                ).onSuccess { file ->
                                    downloadedApk = file
                                    val started = GitHubUpdater.launchApkInstaller(context, file)
                                    onMessage(
                                        if (started) {
                                            "SHA-256 подтверждён! Запущен установщик Android"
                                        } else {
                                            "Разрешите установку обновлений в настройках и нажмите «Установить»"
                                        }
                                    )
                                }.onFailure { err ->
                                    onMessage("Ошибка загрузки APK: ${err.message}")
                                }
                                downloadingUpdate = false
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.InstallMobile, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(if (downloadedApk != null) "Установить" else "Скачать APK")
                    }
                }
            }
        }

        // 2. Offline Password Security Audit Card
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
            border = BorderStroke(1.dp, Color(0xFF1E293B)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(14.dp)) {
                Text(
                    "Офлайн-аудит безопасности: ${audit?.score ?: 100}/100",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Логинов: ${audit?.totalLogins ?: 0} • Слабых: ${audit?.weakCount ?: 0} • " +
                        "Повторы: ${audit?.reusedGroups ?: 0} • Без 2FA: ${audit?.missingTotpCount ?: 0}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        audit?.findingMessages?.take(6)?.forEach { msg ->
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF0E1522)),
                border = BorderStroke(1.dp, Color(0xFF1E293B)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        // 3. System Autofill & Passkey Integration
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
            border = BorderStroke(1.dp, Color(0xFF1E293B)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        Icons.Default.VerifiedUser,
                        contentDescription = null,
                        tint = if (autofillEnabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                    )
                    Column {
                        Text("Автозаполнение и Passkeys Android", fontWeight = FontWeight.Bold)
                        Text(
                            if (autofillEnabled) {
                                "Служба автозаполнения MeshVault активна"
                            } else {
                                "Включите MeshVault в настройках автозаполнения и Passkeys"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                OutlinedButton(
                    onClick = {
                        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            Intent(
                                Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                                Uri.parse("package:${context.packageName}")
                            )
                        } else {
                            Intent(Settings.ACTION_SETTINGS)
                        }
                        runCatching { context.startActivity(intent) }
                            .onFailure {
                                context.startActivity(Intent(Settings.ACTION_SETTINGS))
                            }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Открыть настройки Автозаполнения / Passkeys")
                }
            }
        }

        // 4. Backup & Migration (Encrypted DB Export + CSV Import)
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
            border = BorderStroke(1.dp, Color(0xFF1E293B)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Default.Backup, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
                    Column {
                        Text("Резервные копии и импорт", fontWeight = FontWeight.Bold)
                        Text(
                            "Снимок базы полностью зашифрован (Argon2id + XChaCha20-Poly1305)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                OutlinedButton(
                    onClick = {
                        runCatching {
                            csvImportLauncher.launch(arrayOf("text/*", "text/csv", "text/comma-separated-values", "*/*"))
                        }.onFailure { err ->
                            onMessage("Не удалось открыть CSV: ${err.message ?: err.javaClass.simpleName}")
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Импорт паролей CSV (Chrome / Firefox / Bitwarden)")
                }
                OutlinedButton(
                    onClick = {
                        val stamp = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
                        runCatching {
                            backupExportLauncher.launch("meshvault-backup-$stamp.db")
                        }.onFailure { err ->
                            onMessage("Не удалось выбрать место сохранения: ${err.message ?: err.javaClass.simpleName}")
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Backup, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Экспорт зашифрованной базы (.db)")
                }
            }
        }

        // 5. Auto-lock & Vault Security Controls
        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
            border = BorderStroke(1.dp, Color(0xFF1E293B)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Default.LockClock, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
                    Text("Автоблокировка и защита сейфа", fontWeight = FontWeight.Bold)
                }

                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(1 to "1 мин", 5 to "5 мин", 15 to "15 мин", 0 to "Выкл").forEach { (mins, label) ->
                        FilterChip(
                            selected = autoLockMinutes == mins,
                            onClick = { onChangeAutoLockMinutes(mins) },
                            label = { Text(label) }
                        )
                    }
                }

                OutlinedButton(
                    onClick = { showBiometricEnroll = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Fingerprint, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text(
                        if (bioManager.hasWrappedSecret()) {
                            "Обновить вход по отпечатку (StrongBox)"
                        } else {
                            "Включить вход по отпечатку (StrongBox)"
                        }
                    )
                }

                OutlinedButton(
                    onClick = { showRotatePassword = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Password, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Сменить мастер-пароль (без перешифровки фото)")
                }

                Button(
                    onClick = {
                        scope.launch {
                            val rep = MediaBackupWorker.freeUpSyncedOriginals(context)
                            onMessage(
                                "Проверено по кворуму: ${rep.evaluatedFiles}; освобождено: ${rep.freedFiles} (${rep.freedBytes / (1024 * 1024)} МБ)"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.CleaningServices, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Освободить память (проверено облачным кворумом)")
                }
            }
        }

        lastCrashTrace?.let { trace ->
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF281217)),
                border = BorderStroke(1.dp, Color(0xFFFCA5A5).copy(alpha = 0.55f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Журнал последнего сбоя", fontWeight = FontWeight.Bold, color = Color(0xFFFCA5A5))
                    Text(
                        trace.lines().take(12).joinToString("\n"),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFFFEE2E2)
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("MeshVault Crash Trace", trace))
                                onMessage("Лог сбоя скопирован")
                            },
                            modifier = Modifier.weight(1f)
                        ) { Text("Копировать лог") }
                        OutlinedButton(
                            onClick = {
                                prefs.edit().remove("last_crash_trace").apply()
                                lastCrashTrace = null
                            },
                            modifier = Modifier.weight(1f)
                        ) { Text("Очистить") }
                    }
                }
            }
        }
    }

    if (showBiometricEnroll) {
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showBiometricEnroll = false },
            title = { Text("Привязать биометрию StrongBox") },
            text = {
                OutlinedTextField(
                    value = pw,
                    onValueChange = { pw = it },
                    label = { Text("Подтвердите мастер-пароль") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
            },
            confirmButton = {
                Button(onClick = {
                    showBiometricEnroll = false
                    bioManager.enrollBiometricUnlock(
                        activity = activity,
                        masterPassword = pw,
                        onSuccess = { onMessage("Биометрическая разблокировка StrongBox включена") },
                        onError = { err -> onMessage("Ошибка биометрии: $err") }
                    )
                }) { Text("Привязать") }
            },
            dismissButton = { TextButton(onClick = { showBiometricEnroll = false }) { Text("Отмена") } }
        )
    }

    if (showRotatePassword) {
        var newPw by remember { mutableStateOf("") }
        val newPwBits = remember(newPw) { VaultRepository.estimateStrengthBits(newPw) }
        AlertDialog(
            onDismissRequest = { showRotatePassword = false },
            title = { Text("Сменить мастер-пароль") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Перешифровывает только VaultRootKey с новой солью Argon2id за миллисекунды.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = newPw,
                        onValueChange = { newPw = it },
                        label = { Text("Новый мастер-пароль (мин. 8 симв.)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    if (newPw.isNotEmpty()) {
                        Text(
                            "Стойкость: ${newPwBits.toInt()} бит",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (newPwBits >= 65.0) Color(0xFF10B981) else Color(0xFFFCA5A5)
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = newPw.length >= 8,
                    onClick = {
                        scope.launch {
                            VaultRepository.rotateMasterPassword(newPw)
                            showRotatePassword = false
                            onMessage("Мастер-пароль обновлён")
                        }
                    }
                ) { Text("Сменить") }
            },
            dismissButton = { TextButton(onClick = { showRotatePassword = false }) { Text("Отмена") } }
        )
    }
}
