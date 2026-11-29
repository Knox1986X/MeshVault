package ai.meshvault.cloud

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.browser.customtabs.CustomTabsIntent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom

enum class OAuthCloudProvider {
    GoogleDrive,
    Dropbox
}

data class PendingPkceSession(
    val provider: OAuthCloudProvider,
    val clientId: String,
    val codeVerifier: String,
    val state: String
)

data class OAuthTokenOutcome(
    val provider: OAuthCloudProvider,
    val clientId: String,
    val refreshToken: String
)

/**
 * RFC 7636 OAuth2 PKCE (`S256`) authorization launcher & token exchanger for Google Drive and Dropbox.
 * Launches system Chrome Custom Tabs (never an untrusted embedded WebView) and exchanges the returned
 * authorization code on `ai.meshvault://oauth2/callback`.
 */
class CloudOAuthManager(private val context: Context) {

    companion object {
        const val REDIRECT_URI = "ai.meshvault://oauth2/callback"
    }

    private var pending: PendingPkceSession? = null

    fun launchPkceLogin(provider: OAuthCloudProvider, clientId: String) {
        val verifier = randomUrlSafe(64)
        val challenge = sha256Base64Url(verifier)
        val state = randomUrlSafe(24)

        pending = PendingPkceSession(
            provider = provider,
            clientId = clientId.trim(),
            codeVerifier = verifier,
            state = state
        )

        val authUri = when (provider) {
            OAuthCloudProvider.GoogleDrive -> Uri.parse("https://accounts.google.com/o/oauth2/v2/auth")
                .buildUpon()
                .appendQueryParameter("client_id", clientId.trim())
                .appendQueryParameter("redirect_uri", REDIRECT_URI)
                .appendQueryParameter("response_type", "code")
                .appendQueryParameter(
                    "scope",
                    "https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file"
                )
                .appendQueryParameter("access_type", "offline")
                .appendQueryParameter("prompt", "consent")
                .appendQueryParameter("code_challenge", challenge)
                .appendQueryParameter("code_challenge_method", "S256")
                .appendQueryParameter("state", state)
                .build()

            OAuthCloudProvider.Dropbox -> Uri.parse("https://www.dropbox.com/oauth2/authorize")
                .buildUpon()
                .appendQueryParameter("client_id", clientId.trim())
                .appendQueryParameter("redirect_uri", REDIRECT_URI)
                .appendQueryParameter("response_type", "code")
                .appendQueryParameter("token_access_type", "offline")
                .appendQueryParameter("code_challenge", challenge)
                .appendQueryParameter("code_challenge_method", "S256")
                .appendQueryParameter("state", state)
                .build()
        }

        val customTabs = CustomTabsIntent.Builder()
            .setShowTitle(true)
            .build()
        customTabs.launchUrl(context, authUri)
    }

    suspend fun handleCallbackUri(uri: Uri): Result<OAuthTokenOutcome> = withContext(Dispatchers.IO) {
        runCatching {
            val session = pending ?: error("No active OAuth2 PKCE session")
            pending = null

            val err = uri.getQueryParameter("error")
            if (!err.isNullOrBlank()) {
                error("OAuth denied: $err")
            }
            val returnedState = uri.getQueryParameter("state")
            require(returnedState == session.state) {
                "OAuth2 state mismatch (CSRF check failed)"
            }
            val code = uri.getQueryParameter("code")?.takeIf { it.isNotBlank() }
                ?: error("Missing authorization code in callback")

            val tokenEndpoint = when (session.provider) {
                OAuthCloudProvider.GoogleDrive -> "https://oauth2.googleapis.com/token"
                OAuthCloudProvider.Dropbox -> "https://api.dropboxapi.com/oauth2/token"
            }

            val body = mapOf(
                "client_id" to session.clientId,
                "code" to code,
                "code_verifier" to session.codeVerifier,
                "grant_type" to "authorization_code",
                "redirect_uri" to REDIRECT_URI
            ).entries.joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
            }

            val conn = (URL(tokenEndpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 15_000
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            }

            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body) }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val respText = stream.bufferedReader().use { it.readText() }
            if (status !in 200..299) {
                error("Token exchange failed ($status): $respText")
            }

            val json = JSONObject(respText)
            val refresh = json.optString("refresh_token").takeIf { it.isNotBlank() }
                ?: error("Provider did not return offline refresh_token")

            OAuthTokenOutcome(
                provider = session.provider,
                clientId = session.clientId,
                refreshToken = refresh
            )
        }
    }

    private fun randomUrlSafe(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    private fun sha256Base64Url(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(Charsets.US_ASCII))
        return Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }
}
