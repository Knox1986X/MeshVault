package ai.meshvault.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ai.meshvault.data.VaultRepository
import kotlinx.coroutines.launch
import uniffi.meshvault_ffi.FfiSecretItem

@Composable
fun VaultSecretsTab(
    secrets: List<FfiSecretItem>,
    totpCodes: Map<String, Pair<String, Long>>,
    onCopy: (String, String) -> Unit,
    onSaved: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    var kindFilter by remember { mutableStateOf("All") }
    var showAddDialog by remember { mutableStateOf(false) }
    var detailItem by remember { mutableStateOf<FfiSecretItem?>(null) }

    val filtered = remember(secrets, query, kindFilter) {
        secrets.filter { item ->
            val matchesKind = when (kindFilter) {
                "All" -> true
                "2FA" -> item.hasTotp
                else -> item.kind.equals(kindFilter, ignoreCase = true)
            }
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
                item.title.lowercase().contains(q) ||
                item.username.lowercase().contains(q) ||
                (item.primaryUri?.lowercase()?.contains(q) == true)
            matchesKind && matchesQuery
        }
    }

    Scaffold(
        floatingActionButton = {
            FloatingActionButton(onClick = { showAddDialog = true }) {
                Icon(Icons.Default.Add, contentDescription = "Add Secret")
            }
        }
    ) { innerPad ->
        Column(modifier = Modifier.padding(innerPad)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                placeholder = { Text("Search logins, SSH keys, passkeys, URIs...") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp)
            )

            Row(
                modifier = Modifier
                    .horizontalScroll(rememberScrollState())
                    .padding(vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("All", "Login", "2FA", "SshKey", "Passkey", "SecureNote").forEach { chip ->
                    FilterChip(
                        selected = kindFilter == chip,
                        onClick = { kindFilter = chip },
                        label = { Text(chip) }
                    )
                }
            }

            LazyColumn(
                contentPadding = PaddingValues(bottom = 84.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(filtered, key = { it.id }) { item ->
                    Card(
                        onClick = { detailItem = item },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(14.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(item.title, fontWeight = FontWeight.SemiBold)
                                    if (item.username.isNotBlank()) {
                                        Text(
                                            item.username,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                                AssistChip(onClick = {}, label = { Text(item.kind) })
                            }

                            item.primaryUri?.let { uri ->
                                Text(
                                    uri,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            totpCodes[item.id]?.let { (code, rem) ->
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    "2FA: ${code.chunked(3).joinToString(" ")} (${rem}s)",
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.secondary,
                                    fontWeight = FontWeight.Bold
                                )
                                LinearProgressIndicator(
                                    progress = { (rem.toFloat() / 30f).coerceIn(0f, 1f) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(top = 4.dp)
                                )
                            }

                            Spacer(Modifier.height(8.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (item.password.isNotEmpty()) {
                                    OutlinedButton(onClick = { onCopy(item.title, item.password) }) {
                                        Icon(Icons.Default.ContentCopy, contentDescription = null)
                                        Spacer(Modifier.padding(2.dp))
                                        Text("Copy Secret")
                                    }
                                }
                                totpCodes[item.id]?.let { (code, _) ->
                                    OutlinedButton(onClick = { onCopy("${item.title} 2FA", code) }) {
                                        Text("Copy 2FA")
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
        AddSecretDialog(
            onDismiss = { showAddDialog = false },
            onSaved = {
                showAddDialog = false
                onSaved()
            }
        )
    }

    detailItem?.let { item ->
        SecretDetailDialog(
            item = item,
            totp = totpCodes[item.id],
            onCopy = onCopy,
            onDismiss = { detailItem = null }
        )
    }
}

@Composable
private fun AddSecretDialog(
    onDismiss: () -> Unit,
    onSaved: () -> Unit
) {
    var kind by remember { mutableStateOf("Login") }
    var title by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var pwLen by remember { mutableFloatStateOf(24f) }
    var password by remember { mutableStateOf(VaultRepository.generateSecurePassword(24, true)) }
    var uri by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var sshPub by remember { mutableStateOf("") }
    var passkeyRp by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }

    val scope = androidx.compose.runtime.rememberCoroutineScope()

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("New Encrypted Vault Item") },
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
                    label = { Text("Title") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username / Email / Identity") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                if (kind == "Login" || kind == "SshKey") {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Secret / Password (${password.length} chars)") },
                        trailingIcon = {
                            IconButton(onClick = {
                                password = VaultRepository.generateSecurePassword(pwLen.toInt(), true)
                            }) {
                                Icon(Icons.Default.Casino, contentDescription = "Regenerate CSPRNG")
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text("Generator length: ${pwLen.toInt()}", style = MaterialTheme.typography.labelSmall)
                    Slider(
                        value = pwLen,
                        onValueChange = {
                            pwLen = it
                            password = VaultRepository.generateSecurePassword(it.toInt(), true)
                        },
                        valueRange = 14f..48f
                    )
                }

                if (kind == "Login") {
                    OutlinedTextField(
                        value = uri,
                        onValueChange = { uri = it },
                        label = { Text("Website URI (https://...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = totp,
                        onValueChange = { totp = it },
                        label = { Text("TOTP Base32 Secret (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (kind == "SshKey") {
                    OutlinedTextField(
                        value = sshPub,
                        onValueChange = { sshPub = it },
                        label = { Text("OpenSSH Public Key") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (kind == "Passkey") {
                    OutlinedTextField(
                        value = passkeyRp,
                        onValueChange = { passkeyRp = it },
                        label = { Text("WebAuthn Relying Party ID (e.g. github.com)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Notes") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                enabled = title.isNotBlank() && !saving,
                onClick = {
                    saving = true
                    scope.launch {
                        VaultRepository.upsertSecret(
                            id = null,
                            kind = kind,
                            title = title,
                            username = username,
                            password = password,
                            uri = uri.takeIf { it.isNotBlank() },
                            totpSecret = totp.takeIf { it.isNotBlank() },
                            sshPublicKey = sshPub.takeIf { it.isNotBlank() },
                            sshPrivateKey = if (kind == "SshKey") password else null,
                            passkeyRpId = passkeyRp.takeIf { it.isNotBlank() },
                            notes = notes
                        )
                        onSaved()
                    }
                }
            ) {
                Text("Save CRDT Item")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun SecretDetailDialog(
    item: FfiSecretItem,
    totp: Pair<String, Long>?,
    onCopy: (String, String) -> Unit,
    onDismiss: () -> Unit
) {
    var showSecret by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(item.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Kind: ${item.kind}", style = MaterialTheme.typography.labelMedium)
                Text("User: ${item.username}")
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
                                contentDescription = "Toggle visibility"
                            )
                        }
                    }
                }
                totp?.let { (code, rem) ->
                    Text(
                        "Live TOTP: $code (${rem}s)",
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.secondary,
                        fontWeight = FontWeight.Bold
                    )
                }
                item.passkeyRpId?.let { rp ->
                    Text("Passkey RP: $rp", fontFamily = FontFamily.Monospace)
                }
                item.passkeyCredentialId?.let { cid ->
                    Text("Credential ID: ${cid.take(28)}...", fontFamily = FontFamily.Monospace)
                }
                item.sshPublicOpenssh?.let { pk ->
                    Text("SSH Pub: ${pk.take(48)}...", fontFamily = FontFamily.Monospace)
                }
                if (item.notes.isNotBlank()) {
                    Text("Notes: ${item.notes}", style = MaterialTheme.typography.bodySmall)
                }
                Text(
                    "CRDT HLC updated: ${item.updatedAtMs} ms",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(onClick = { onCopy(item.title, item.password) }) {
                Text("Copy Secret")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}
