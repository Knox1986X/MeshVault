package ai.meshvault

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import ai.meshvault.data.VaultRepository
import ai.meshvault.passkey.PasskeyRequestParser
import ai.meshvault.ui.MeshVaultApp
import java.io.PrintWriter
import java.io.StringWriter
import java.security.MessageDigest

class MainActivity : FragmentActivity() {

    companion object {
        const val EXTRA_CREDENTIAL_SECRET_ID = "ai.meshvault.extra.CREDENTIAL_SECRET_ID"
        const val EXTRA_CREATE_CREDENTIAL_FLOW = "ai.meshvault.extra.CREATE_CREDENTIAL_FLOW"
        @Volatile
        private var crashHandlerInstalled = false
    }

    private var incomingUri by mutableStateOf<Uri?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installCrashRecorder()
        cleanStaleImportTempFiles()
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
        if (maybeCompleteGetCredential(intent)) {
            return true
        }
        if (maybeCompleteCreateCredential(intent)) {
            return true
        }
        return false
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun maybeCompleteGetCredential(intent: Intent): Boolean {
        val secretId = intent.getStringExtra(EXTRA_CREDENTIAL_SECRET_ID) ?: return false
        val getReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return false
        val handle = VaultRepository.currentHandle()
        if (handle == null || !handle.isUnlocked()) {
            val errIntent = Intent()
            PendingIntentHandler.setGetCredentialException(
                errIntent,
                GetCredentialUnknownException("MeshVault is locked")
            )
            setResult(Activity.RESULT_OK, errIntent)
            finish()
            return true
        }

        val secret = runCatching { handle.listSecrets().firstOrNull { it.id == secretId } }.getOrNull()
        if (secret == null || getReq.credentialOptions.isEmpty()) {
            val errIntent = Intent()
            PendingIntentHandler.setGetCredentialException(
                errIntent,
                GetCredentialUnknownException("Selected credential no longer exists")
            )
            setResult(Activity.RESULT_OK, errIntent)
            finish()
            return true
        }

        val pkOpt = getReq.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
        val resultIntent = Intent()
        if (pkOpt != null && secret.kind == "Passkey") {
            val rpId = PasskeyRequestParser.parseGetOptions(pkOpt.requestJson).rpId
                ?: secret.passkeyRpId
                ?: getReq.callingAppInfo.packageName
            val (origin, cdHash) = resolveOriginAndClientDataHash(
                callingAppInfo = getReq.callingAppInfo,
                clientDataHash = pkOpt.clientDataHash,
                fallbackRpId = rpId
            )
            val assertion = runCatching {
                handle.signWebauthnAssertion(
                    secretId = secret.id,
                    requestJson = pkOpt.requestJson,
                    origin = origin,
                    clientDataHash = cdHash
                )
            }
            assertion.onSuccess { res ->
                PendingIntentHandler.setGetCredentialResponse(
                    resultIntent,
                    GetCredentialResponse(PublicKeyCredential(res.authenticationResponseJson))
                )
            }.onFailure { err ->
                PendingIntentHandler.setGetCredentialException(
                    resultIntent,
                    GetCredentialUnknownException(err.message ?: "Passkey assertion failed")
                )
            }
            setResult(Activity.RESULT_OK, resultIntent)
            finish()
            return true
        }

        if (secret.password.isEmpty()) {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialUnknownException("Selected entry has no password")
            )
        } else {
            PendingIntentHandler.setGetCredentialResponse(
                resultIntent,
                GetCredentialResponse(PasswordCredential(secret.username.ifBlank { secret.title }, secret.password))
            )
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
        return true
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun maybeCompleteCreateCredential(intent: Intent): Boolean {
        val createReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return false
        val handle = VaultRepository.currentHandle()
        val resultIntent = Intent()
        if (handle == null || !handle.isUnlocked()) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialUnknownException("Unlock MeshVault before saving credentials")
            )
            setResult(Activity.RESULT_OK, resultIntent)
            finish()
            return true
        }

        when (val callingReq = createReq.callingRequest) {
            is CreatePublicKeyCredentialRequest -> {
                val info = PasskeyRequestParser.parseCreateDisplayInfo(callingReq.requestJson)
                val fallbackRp = info.rpId ?: createReq.callingAppInfo.packageName
                val (origin, cdHash) = resolveOriginAndClientDataHash(
                    callingAppInfo = createReq.callingAppInfo,
                    clientDataHash = callingReq.clientDataHash,
                    fallbackRpId = fallbackRp
                )
                runCatching {
                    handle.createWebauthnPasskey(
                        requestJson = callingReq.requestJson,
                        origin = origin,
                        clientDataHash = cdHash
                    )
                }.onSuccess { res ->
                    PendingIntentHandler.setCreateCredentialResponse(
                        resultIntent,
                        CreatePublicKeyCredentialResponse(res.registrationResponseJson)
                    )
                }.onFailure { err ->
                    PendingIntentHandler.setCreateCredentialException(
                        resultIntent,
                        CreateCredentialUnknownException(err.message ?: "Passkey creation failed")
                    )
                }
            }
            is CreatePasswordRequest -> {
                runCatching {
                    val uri = callingReq.origin ?: "https://${createReq.callingAppInfo.packageName}"
                    handle.upsertLogin(
                        id = null,
                        title = createReq.callingAppInfo.packageName,
                        username = callingReq.id,
                        password = callingReq.password,
                        uri = uri,
                        totpSecret = null,
                        notes = "Saved via Android Credential Manager"
                    )
                }.onSuccess {
                    PendingIntentHandler.setCreateCredentialResponse(
                        resultIntent,
                        CreatePasswordResponse()
                    )
                }.onFailure { err ->
                    PendingIntentHandler.setCreateCredentialException(
                        resultIntent,
                        CreateCredentialUnknownException(err.message ?: "Failed to save password")
                    )
                }
            }
            else -> {
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreateCredentialUnknownException("Unsupported credential request type")
                )
            }
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
        return true
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun resolveOriginAndClientDataHash(
        callingAppInfo: CallingAppInfo,
        clientDataHash: ByteArray?,
        fallbackRpId: String
    ): Pair<String, ByteArray?> {
        if (callingAppInfo.isOriginPopulated() && clientDataHash != null && clientDataHash.size == 32) {
            return "https://$fallbackRpId" to clientDataHash
        }
        val certBytes = (
            callingAppInfo.signingInfo.apkContentsSigners?.firstOrNull()
                ?: callingAppInfo.signingInfo.signingCertificateHistory?.firstOrNull()
            )?.toByteArray()
        val nativeOrigin = if (certBytes != null) {
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            val b64 = Base64.encodeToString(digest, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE)
            "android:apk-key-hash:$b64"
        } else {
            "android:${callingAppInfo.packageName}"
        }
        return nativeOrigin to null
    }

    private fun installCrashRecorder() {
        if (crashHandlerInstalled) return
        crashHandlerInstalled = true
        val appCtx = applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val sw = StringWriter()
                PrintWriter(sw).use { pw ->
                    pw.println("Version: ${BuildConfig.VERSION_NAME} (${BuildConfig.GIT_SHA})")
                    pw.println("Thread: ${thread.name}")
                    throwable.printStackTrace(pw)
                }
                val text = sw.toString().take(12_000)
                appCtx.getSharedPreferences("meshvault_prefs", Context.MODE_PRIVATE)
                    .edit()
                    .putString("last_crash_trace", text)
                    .commit()
            }
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun cleanStaleImportTempFiles() {
        runCatching {
            cacheDir.listFiles { f -> f.name.startsWith("mv_import_") && f.name.endsWith(".tmp") }
                ?.forEach { it.delete() }
            java.io.File(cacheDir, "qr_capture").listFiles()?.forEach { it.delete() }
            java.io.File(cacheDir, "vault_backups").listFiles()?.forEach { it.delete() }
        }
    }
}
