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
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import ai.meshvault.MainActivity
import ai.meshvault.autofill.DomainMatcher
import ai.meshvault.data.VaultRepository

/**
 * Android 14+ (API 34) Credential Manager provider exposing MeshVault Passkeys & Password credentials.
 * Uses the unlocked Rust vault session (`VaultRepository`) so private key material never leaves Rust core.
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
                    val matches = secrets.filter { s -> s.kind == "Passkey" }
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
                            .setDisplayName(secret.title)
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
        callback.onResult(BeginCreateCredentialResponse.Builder().build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) {
        callback.onResult(null)
    }
}
