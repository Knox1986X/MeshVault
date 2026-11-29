package ai.meshvault.passkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import ai.meshvault.MainActivity
import ai.meshvault.autofill.DomainMatcher
import ai.meshvault.data.VaultRepository

/**
 * Android 14+ (API 34) Credential Manager provider exposing MeshVault ES256 Passkeys & Passwords.
 * Key generation and ECDSA signing run inside Rust `meshvault-ffi` so private keys never sit in JVM UI state.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class MeshVaultCredentialProviderService : CredentialProviderService() {

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        val handle = VaultRepository.currentHandle()
        val builder = BeginGetCredentialResponse.Builder()
        if (handle == null || !handle.isUnlocked()) {
            val unlockIntent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            val pending = PendingIntent.getActivity(
                this,
                9001,
                unlockIntent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            builder.addAuthenticationAction(AuthenticationAction("Unlock MeshVault", pending))
            callback.onResult(builder.build())
            return
        }

        val callingPkg = request.callingAppInfo?.packageName
        val secrets = runCatching { handle.listSecrets() }.getOrDefault(emptyList())
        var reqCode = 9100

        for (option in request.beginGetCredentialOptions) {
            when (option) {
                is BeginGetPasswordOption -> {
                    val matches = secrets.filter { s ->
                        s.kind == "Login" && s.password.isNotEmpty() && (
                            callingPkg.isNullOrBlank() ||
                                s.primaryUri == null ||
                                DomainMatcher.evaluate(s.primaryUri, callingPkg).matches
                            )
                    }
                    for (secret in matches.take(8)) {
                        val intent = Intent(this, MainActivity::class.java).apply {
                            putExtra(MainActivity.EXTRA_CREDENTIAL_SECRET_ID, secret.id)
                        }
                        val pending = PendingIntent.getActivity(
                            this,
                            reqCode++,
                            intent,
                            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                        )
                        val entry = PasswordCredentialEntry.Builder(
                            this,
                            secret.username.ifBlank { secret.title },
                            pending,
                            option
                        )
                            .setDisplayName(secret.title)
                            .build()
                        builder.addCredentialEntry(entry)
                    }
                }
                is BeginGetPublicKeyCredentialOption -> {
                    val parsedOpts = PasskeyRequestParser.parseGetOptions(option.requestJson)
                    val matches = secrets.filter { s ->
                        s.kind == "Passkey" &&
                            PasskeyRequestParser.matchesCandidate(
                                secretRpId = s.passkeyRpId,
                                secretCredentialId = s.passkeyCredentialId,
                                requestOptions = parsedOpts,
                                callingPackageName = callingPkg
                            )
                    }
                    for (secret in matches.take(8)) {
                        val intent = Intent(this, MainActivity::class.java).apply {
                            putExtra(MainActivity.EXTRA_CREDENTIAL_SECRET_ID, secret.id)
                        }
                        val pending = PendingIntent.getActivity(
                            this,
                            reqCode++,
                            intent,
                            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                        )
                        val entry = PublicKeyCredentialEntry.Builder(
                            this,
                            secret.username.ifBlank { secret.title },
                            pending,
                            option
                        )
                            .setDisplayName(secret.passkeyRpId ?: secret.title)
                            .build()
                        builder.addCredentialEntry(entry)
                    }
                }
            }
        }

        callback.onResult(builder.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        val handle = VaultRepository.currentHandle()
        val builder = BeginCreateCredentialResponse.Builder()

        when (request) {
            is BeginCreatePublicKeyCredentialRequest -> {
                val info = PasskeyRequestParser.parseCreateDisplayInfo(request.requestJson)
                val label = info.userName ?: info.rpName ?: info.rpId ?: "MeshVault Passkey"
                val intent = Intent(this, MainActivity::class.java).apply {
                    putExtra(MainActivity.EXTRA_CREATE_CREDENTIAL_FLOW, true)
                }
                val pending = PendingIntent.getActivity(
                    this,
                    9501,
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val entryBuilder = CreateEntry.Builder(label, pending)
                    .setDescription(
                        if (handle != null && handle.isUnlocked()) {
                            "Save ES256 passkey to MeshVault (${info.rpId ?: "zero-knowledge"})"
                        } else {
                            "Unlock MeshVault to save passkey"
                        }
                    )
                if (handle != null && handle.isUnlocked()) {
                    val secrets = runCatching { handle.listSecrets() }.getOrDefault(emptyList())
                    entryBuilder
                        .setPublicKeyCredentialCount(secrets.count { it.kind == "Passkey" })
                        .setTotalCredentialCount(secrets.size)
                }
                builder.addCreateEntry(entryBuilder.build())
            }
            is BeginCreatePasswordCredentialRequest -> {
                val pkg = request.callingAppInfo?.packageName ?: "MeshVault Vault"
                val intent = Intent(this, MainActivity::class.java).apply {
                    putExtra(MainActivity.EXTRA_CREATE_CREDENTIAL_FLOW, true)
                }
                val pending = PendingIntent.getActivity(
                    this,
                    9502,
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val entryBuilder = CreateEntry.Builder(pkg, pending)
                    .setDescription(
                        if (handle != null && handle.isUnlocked()) {
                            "Save password to MeshVault"
                        } else {
                            "Unlock MeshVault to save password"
                        }
                    )
                if (handle != null && handle.isUnlocked()) {
                    val secrets = runCatching { handle.listSecrets() }.getOrDefault(emptyList())
                    entryBuilder
                        .setPasswordCredentialCount(secrets.count { it.kind == "Login" })
                        .setTotalCredentialCount(secrets.size)
                }
                builder.addCreateEntry(entryBuilder.build())
            }
        }

        callback.onResult(builder.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) {
        callback.onResult(null)
    }
}
