package ai.meshvault

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PasswordCredential
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import ai.meshvault.data.VaultRepository
import ai.meshvault.ui.MeshVaultApp

class MainActivity : FragmentActivity() {

    companion object {
        const val EXTRA_CREDENTIAL_SECRET_ID = "ai.meshvault.extra.CREDENTIAL_SECRET_ID"
    }

    private var incomingUri by mutableStateOf<Uri?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent screenshots & recent-apps thumbnail leaks of decrypted passwords/media
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (maybeCompleteCredentialProviderRequest(intent)) {
            return
        }
        incomingUri = intent?.data
        setContent {
            MeshVaultApp(
                activity = this,
                incomingUri = incomingUri,
                onConsumeIncomingUri = { incomingUri = null }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (maybeCompleteCredentialProviderRequest(intent)) {
            return
        }
        intent.data?.let { incomingUri = it }
    }

    private fun maybeCompleteCredentialProviderRequest(intent: Intent?): Boolean {
        if (intent == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return false
        }
        val secretId = intent.getStringExtra(EXTRA_CREDENTIAL_SECRET_ID) ?: return false
        val getReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return false
        val handle = VaultRepository.currentHandle() ?: return false
        if (!handle.isUnlocked()) return false
        val secret = runCatching { handle.listSecrets().firstOrNull { it.id == secretId } }.getOrNull()
            ?: return false
        if (secret.password.isEmpty() || getReq.credentialOptions.isEmpty()) return false

        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialResponse(
            resultIntent,
            GetCredentialResponse(PasswordCredential(secret.username.ifBlank { secret.title }, secret.password))
        )
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
        return true
    }
}
