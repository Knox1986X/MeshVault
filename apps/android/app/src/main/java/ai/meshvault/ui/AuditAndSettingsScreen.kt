package ai.meshvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Password
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import ai.meshvault.crypto.BiometricKeyManager
import ai.meshvault.data.VaultRepository
import ai.meshvault.sync.MediaBackupWorker
import kotlinx.coroutines.launch
import uniffi.meshvault_ffi.FfiAuditSummary

@Composable
fun AuditAndSettingsScreen(
    activity: FragmentActivity,
    audit: FfiAuditSummary?,
    onMessage: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val bioManager = remember { BiometricKeyManager(context) }

    var showBiometricEnroll by remember { mutableStateOf(false) }
    var showRotatePassword by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .verticalScroll(rememberScrollState())
            .padding(vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp)) {
                Text(
                    "Offline Security Score: ${audit?.score ?: 100}/100",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Logins: ${audit?.totalLogins ?: 0} • Weak: ${audit?.weakCount ?: 0} • " +
                        "Reused: ${audit?.reusedGroups ?: 0} • Missing 2FA: ${audit?.missingTotpCount ?: 0}",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }

        audit?.findingMessages?.forEach { msg ->
            Card(Modifier.fillMaxWidth()) {
                Text(msg, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Device Security & Smart Storage", fontWeight = FontWeight.Bold)

                OutlinedButton(
                    onClick = { showBiometricEnroll = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Fingerprint, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text(
                        if (bioManager.hasWrappedSecret()) {
                            "Re-enroll StrongBox Biometric Unlock"
                        } else {
                            "Enable StrongBox Biometric Unlock"
                        }
                    )
                }

                OutlinedButton(
                    onClick = { showRotatePassword = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Password, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("Rotate Master Password (Zero Media Re-Encryption)")
                }

                Button(
                    onClick = {
                        scope.launch {
                            val rep = MediaBackupWorker.freeUpSyncedOriginals(context)
                            onMessage(
                                "Verified quorum on ${rep.evaluatedFiles} items; freed ${rep.freedFiles} files (${rep.freedBytes / (1024 * 1024)} MiB)"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.CleaningServices, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("Smart Free Up Space (Quorum-Verified)")
                }
            }
        }
    }

    if (showBiometricEnroll) {
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showBiometricEnroll = false },
            title = { Text("Enroll StrongBox Biometrics") },
            text = {
                OutlinedTextField(
                    value = pw,
                    onValueChange = { pw = it },
                    label = { Text("Confirm Current Master Password") },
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
                        onSuccess = { onMessage("StrongBox biometric unlock enabled") },
                        onError = { err -> onMessage("Biometric error: $err") }
                    )
                }) { Text("Bind Biometrics") }
            },
            dismissButton = { TextButton(onClick = { showBiometricEnroll = false }) { Text("Cancel") } }
        )
    }

    if (showRotatePassword) {
        var newPw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showRotatePassword = false },
            title = { Text("Rotate Master Password") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Re-wraps VaultRootKey with a fresh Argon2id salt in milliseconds without touching media chunks.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = newPw,
                        onValueChange = { newPw = it },
                        label = { Text("New Master Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = newPw.length >= 8,
                    onClick = {
                        scope.launch {
                            VaultRepository.rotateMasterPassword(newPw)
                            showRotatePassword = false
                            onMessage("Master Password rotated successfully")
                        }
                    }
                ) { Text("Rotate Key") }
            },
            dismissButton = { TextButton(onClick = { showRotatePassword = false }) { Text("Cancel") } }
        )
    }
}
