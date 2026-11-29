package ai.meshvault.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import ai.meshvault.BuildConfig
import ai.meshvault.passkey.PasskeyRequestParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.time.Instant

data class ReleaseAssetInfo(
    val name: String,
    val downloadUrl: String,
    val sizeBytes: Long,
    val updatedAtEpochMs: Long
)

data class GitHubReleaseCheck(
    val tagName: String,
    val targetCommitSha: String,
    val htmlUrl: String,
    val notes: String,
    val apkAsset: ReleaseAssetInfo?,
    val checksumsUrl: String?,
    val updateAvailable: Boolean,
    val currentVersion: String,
    val currentCommitSha: String
)

object GitHubUpdater {

    private const val REPO = "Knox1986X/MeshVault"
    private const val PREVIEW_URL = "https://api.github.com/repos/$REPO/releases/tags/preview-latest"

    suspend fun checkForUpdate(): Result<GitHubReleaseCheck> = withContext(Dispatchers.IO) {
        runCatching {
            val raw = httpGetString(PREVIEW_URL)
            parseReleaseJson(
                json = raw,
                isDebugBuild = BuildConfig.DEBUG,
                currentVersion = BuildConfig.VERSION_NAME,
                currentCommitSha = BuildConfig.GIT_SHA,
                currentBuildEpochMs = BuildConfig.BUILD_EPOCH_MS
            )
        }
    }

    suspend fun downloadAndVerifyApk(
        context: Context,
        release: GitHubReleaseCheck,
        onProgress: (Float) -> Unit
    ): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val asset = requireNotNull(release.apkAsset) { "APK asset not found in GitHub release" }
            val expectedSha256 = release.checksumsUrl?.let { url ->
                runCatching {
                    val sums = httpGetString(url)
                    parseSha256ForAsset(sums, asset.name)
                }.getOrNull()
            }

            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val tmpFile = File(dir, "${asset.name}.part")
            val finalFile = File(dir, asset.name)
            if (tmpFile.exists()) tmpFile.delete()

            val conn = (URL(asset.downloadUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 30_000
                setRequestProperty("Accept", "application/octet-stream")
                setRequestProperty("User-Agent", "MeshVault-Android/${BuildConfig.VERSION_NAME}")
                instanceFollowRedirects = true
            }

            val digest = MessageDigest.getInstance("SHA-256")
            conn.inputStream.use { input ->
                tmpFile.outputStream().use { output ->
                    val buf = ByteArray(32 * 1024)
                    var totalRead = 0L
                    val expectedLen = conn.contentLengthLong.takeIf { it > 0L } ?: asset.sizeBytes.coerceAtLeast(1L)
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        output.write(buf, 0, read)
                        digest.update(buf, 0, read)
                        totalRead += read
                        onProgress((totalRead.toFloat() / expectedLen.toFloat()).coerceIn(0f, 1f))
                    }
                    output.flush()
                }
            }

            val actualHex = digest.digest().joinToString("") { "%02x".format(it) }
            if (!expectedSha256.isNullOrBlank() && !actualHex.equals(expectedSha256, ignoreCase = true)) {
                tmpFile.delete()
                throw SecurityException("SHA-256 mismatch! Expected $expectedSha256, got $actualHex")
            }

            if (finalFile.exists()) finalFile.delete()
            if (!tmpFile.renameTo(finalFile)) {
                tmpFile.copyTo(finalFile, overwrite = true)
                tmpFile.delete()
            }
            onProgress(1f)
            finalFile
        }
    }

    fun launchApkInstaller(context: Context, apkFile: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !context.packageManager.canRequestPackageInstalls()) {
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(permIntent)
            return false
        }

        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }

    internal fun parseReleaseJson(
        json: String,
        isDebugBuild: Boolean,
        currentVersion: String,
        currentCommitSha: String,
        currentBuildEpochMs: Long
    ): GitHubReleaseCheck {
        val root = PasskeyRequestParser.parseJsonObject(json)
            ?: throw IllegalArgumentException("Invalid GitHub Release JSON")

        val tagName = (root["tag_name"] as? String).orEmpty().ifBlank { "preview-latest" }
        val commit = (root["target_commitish"] as? String).orEmpty().take(8)
        val htmlUrl = (root["html_url"] as? String).orEmpty()
            .ifBlank { "https://github.com/$REPO/releases/tag/$tagName" }
        val body = (root["body"] as? String).orEmpty()

        val rawAssets = (root["assets"] as? List<*>)
            ?.mapNotNull { it as? Map<*, *> }
            .orEmpty()

        val parsedAssets = rawAssets.mapNotNull { a ->
            val name = a["name"] as? String ?: return@mapNotNull null
            val url = a["browser_download_url"] as? String ?: return@mapNotNull null
            val size = (a["size"] as? Number)?.toLong() ?: 0L
            val updatedIso = a["updated_at"] as? String
            val updatedMs = updatedIso?.let {
                runCatching { Instant.parse(it).toEpochMilli() }.getOrNull()
            } ?: 0L
            ReleaseAssetInfo(name, url, size, updatedMs)
        }

        val preferredName = if (isDebugBuild) {
            "MeshVault-android-debug.apk"
        } else {
            "MeshVault-android-release-preview.apk"
        }
        val apkAsset = parsedAssets.firstOrNull { it.name == preferredName }
            ?: parsedAssets.firstOrNull { it.name.endsWith(".apk") }
        val checksumsUrl = parsedAssets.firstOrNull { it.name == "SHA256SUMS-android.txt" }?.downloadUrl

        val isUpdate = isNewerRelease(
            currentCommitSha = currentCommitSha,
            currentBuildEpochMs = currentBuildEpochMs,
            remoteCommitSha = commit,
            remoteAssetEpochMs = apkAsset?.updatedAtEpochMs ?: 0L
        )

        return GitHubReleaseCheck(
            tagName = tagName,
            targetCommitSha = commit,
            htmlUrl = htmlUrl,
            notes = body,
            apkAsset = apkAsset,
            checksumsUrl = checksumsUrl,
            updateAvailable = isUpdate,
            currentVersion = currentVersion,
            currentCommitSha = currentCommitSha
        )
    }

    internal fun isNewerRelease(
        currentCommitSha: String,
        currentBuildEpochMs: Long,
        remoteCommitSha: String,
        remoteAssetEpochMs: Long
    ): Boolean {
        val localSha = currentCommitSha.trim().lowercase()
        val remoteSha = remoteCommitSha.trim().lowercase()
        if (localSha.isNotBlank() && localSha != "local" && remoteSha.isNotBlank()) {
            if (localSha.startsWith(remoteSha) || remoteSha.startsWith(localSha)) {
                return false
            }
            // Different commit SHA: consider it newer unless remote asset is substantially older than local build
            return remoteAssetEpochMs == 0L || remoteAssetEpochMs + 120_000L >= currentBuildEpochMs
        }
        return remoteAssetEpochMs > currentBuildEpochMs + 120_000L
    }

    internal fun parseSha256ForAsset(checksumsTxt: String, assetFileName: String): String? {
        return checksumsTxt.lineSequence()
            .map { it.trim() }
            .firstOrNull { line ->
                line.endsWith(assetFileName) || line.endsWith("/$assetFileName")
            }
            ?.split(Regex("\\s+"))
            ?.firstOrNull()
            ?.takeIf { it.length == 64 }
    }

    private fun httpGetString(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "MeshVault-Android")
            instanceFollowRedirects = true
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("GitHub HTTP $code")
        }
        return conn.inputStream.bufferedReader().use { it.readText() }
    }
}
