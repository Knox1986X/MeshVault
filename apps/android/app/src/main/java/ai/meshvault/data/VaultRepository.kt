package ai.meshvault.data

import android.content.Context
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiAuditSummary
import uniffi.meshvault_ffi.FfiBackendHealth
import uniffi.meshvault_ffi.FfiCsvImportReport
import uniffi.meshvault_ffi.FfiMediaItem
import uniffi.meshvault_ffi.FfiPairingInfo
import uniffi.meshvault_ffi.FfiPasskeyAssertResult
import uniffi.meshvault_ffi.FfiPasskeyCreateResult
import uniffi.meshvault_ffi.FfiSecretItem
import uniffi.meshvault_ffi.FfiSyncReport
import uniffi.meshvault_ffi.FfiTotpResult
import uniffi.meshvault_ffi.MeshVaultHandle
import uniffi.meshvault_ffi.createMobileVault
import uniffi.meshvault_ffi.estimatePasswordStrength
import uniffi.meshvault_ffi.generatePassphraseWords
import uniffi.meshvault_ffi.generatePassword
import uniffi.meshvault_ffi.openVaultPassword
import uniffi.meshvault_ffi.openVaultRecovery
import java.io.File

/**
 * Thread-safe repository wrapping the Rust UniFFI `MeshVaultHandle`.
 * Single source of truth shared by Compose UI, AutofillService, CredentialProvider, WorkManager & Media3 ExoPlayer.
 */
object VaultRepository {

    private var handle: MeshVaultHandle? = null

    private val _unlocked = MutableStateFlow(false)
    val unlocked: StateFlow<Boolean> = _unlocked.asStateFlow()

    private fun dbFile(context: Context): File =
        File(context.filesDir, "meshvault.db")

    private fun mirrorDir(context: Context): File =
        File(context.filesDir, "local_mirror").apply { mkdirs() }

    fun hasExistingVault(context: Context): Boolean = dbFile(context).exists()

    fun currentHandle(): MeshVaultHandle? = handle

    suspend fun createVault(context: Context, masterPassword: String): String =
        withContext(Dispatchers.IO) {
            val res = createMobileVault(
                dbPath = dbFile(context).absolutePath,
                masterPassword = masterPassword,
                deviceName = "${Build.MANUFACTURER} ${Build.MODEL}"
            )
            res.handle.addLocalBackend("android_local", mirrorDir(context).absolutePath)
            handle = res.handle
            _unlocked.value = true
            res.recoveryCode
        }

    suspend fun unlockWithPassword(context: Context, masterPassword: String) =
        withContext(Dispatchers.IO) {
            val h = openVaultPassword(dbFile(context).absolutePath, masterPassword)
            h.addLocalBackend("android_local", mirrorDir(context).absolutePath)
            handle = h
            _unlocked.value = true
        }

    suspend fun unlockWithRecovery(context: Context, recoveryCode: String) =
        withContext(Dispatchers.IO) {
            val h = openVaultRecovery(dbFile(context).absolutePath, recoveryCode)
            h.addLocalBackend("android_local", mirrorDir(context).absolutePath)
            handle = h
            _unlocked.value = true
        }

    fun lock() {
        handle?.lockVault()
        handle = null
        _unlocked.value = false
    }

    suspend fun listSecrets(): List<FfiSecretItem> = withContext(Dispatchers.IO) {
        handle?.listSecrets().orEmpty()
    }

    suspend fun deleteSecret(secretId: String) = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Vault is locked" }
        h.deleteSecret(secretId)
    }

    suspend fun generateSshKey(title: String, username: String): String =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Vault is locked" }
            h.generateSshKey(title, username)
        }

    suspend fun upsertSecret(
        id: String?,
        kind: String,
        title: String,
        username: String,
        password: String,
        uri: String?,
        totpSecret: String?,
        sshPublicKey: String?,
        sshPrivateKey: String?,
        passkeyRpId: String?,
        notes: String
    ): String = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Vault is locked" }
        h.upsertSecretFull(
            id = id,
            kind = kind,
            title = title,
            username = username,
            password = password,
            uri = uri,
            totpSecret = totpSecret,
            sshPublicKey = sshPublicKey,
            sshPrivateKey = sshPrivateKey,
            passkeyRpId = passkeyRpId,
            notes = notes
        )
    }

    fun generateSecurePassword(length: Int = 24, includeSymbols: Boolean = true): String =
        generatePassword(length.toUInt(), includeSymbols)

    fun generatePassphrase(wordCount: Int = 5, separator: String = "-"): String =
        generatePassphraseWords(wordCount.toUInt(), separator)

    fun estimateStrengthBits(password: String): Double =
        runCatching { estimatePasswordStrength(password) }.getOrDefault(0.0)

    suspend fun importPasswordsCsv(csvContent: String): FfiCsvImportReport =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Сейф заблокирован — разблокируйте MeshVault" }
            h.importPasswordsCsv(csvContent)
        }

    suspend fun exportEncryptedBackupToUri(context: Context, destUri: Uri) =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Сейф заблокирован" }
            val dir = File(context.cacheDir, "vault_backups").apply { mkdirs() }
            val tempDb = File(dir, "mv_backup_${System.currentTimeMillis()}.db")
            if (tempDb.exists()) tempDb.delete()
            try {
                h.exportEncryptedBackup(tempDb.absolutePath)
                val out = context.contentResolver.openOutputStream(destUri)
                    ?: error("Не удалось открыть файл для записи")
                out.use { stream ->
                    tempDb.inputStream().use { input ->
                        input.copyTo(stream, bufferSize = 65_536)
                    }
                    stream.flush()
                }
            } finally {
                tempDb.delete()
            }
        }

    suspend fun computeTotp(entryId: String, unixSeconds: Long): FfiTotpResult? =
        withContext(Dispatchers.IO) {
            runCatching { handle?.computeTotp(entryId, unixSeconds.toULong()) }.getOrNull()
        }

    suspend fun listMedia(): List<FfiMediaItem> = withContext(Dispatchers.IO) {
        handle?.listMedia().orEmpty()
    }

    suspend fun ensureMediaFolder(parentId: String?, pathSegments: List<String>): String? =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Vault is locked" }
            h.ensureMediaFolder(parentId, pathSegments)
        }

    suspend fun ensureLocalBackend(context: Context) = withContext(Dispatchers.IO) {
        val h = handle ?: return@withContext
        runCatching {
            h.addLocalBackend("android_local", mirrorDir(context).absolutePath)
        }
    }

    suspend fun ingestMediaBytes(
        name: String,
        mimeType: String,
        bytes: ByteArray,
        microThumbB64: String?
    ): String = ingestMediaIntoFolder(name, mimeType, bytes, microThumbB64, null)

    suspend fun ingestMediaIntoFolder(
        name: String,
        mimeType: String,
        bytes: ByteArray,
        microThumbB64: String?,
        parentId: String?
    ): String = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Сейф заблокирован — разблокируйте MeshVault" }
        h.ingestMediaIntoFolder(name, mimeType, bytes, microThumbB64, parentId)
    }

    suspend fun ingestMediaFromFile(
        name: String,
        mimeType: String,
        filePath: String,
        microThumbB64: String?,
        parentId: String?
    ): String = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Сейф заблокирован — разблокируйте MeshVault" }
        h.ingestMediaFromFile(name, mimeType, filePath, microThumbB64, parentId)
    }

    suspend fun deleteMediaNode(nodeId: String): Int = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Vault is locked" }
        h.deleteMediaNode(nodeId).toInt()
    }

    suspend fun moveMediaNode(nodeId: String, newParentId: String?, newName: String?) =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Vault is locked" }
            h.moveMediaNode(nodeId, newParentId, newName)
        }

    suspend fun readMediaRange(assetId: String, offset: Long, len: Long): ByteArray =
        withContext(Dispatchers.IO) {
            val h = requireNotNull(handle) { "Vault is locked" }
            h.readMediaRange(assetId, offset.toULong(), len.toULong())
        }

    suspend fun runAudit(): FfiAuditSummary? = withContext(Dispatchers.IO) {
        handle?.runAudit()
    }

    suspend fun syncNow(): FfiSyncReport? = withContext(Dispatchers.IO) {
        handle?.syncNow()
    }

    suspend fun checkBackendsHealth(): List<FfiBackendHealth> = withContext(Dispatchers.IO) {
        handle?.backendHealth().orEmpty()
    }

    suspend fun rotateMasterPassword(newPassword: String) = withContext(Dispatchers.IO) {
        requireNotNull(handle) { "Vault is locked" }.rotateMasterPassword(newPassword)
    }

    suspend fun configureGoogleDrive(id: String, clientId: String, refreshToken: String) =
        withContext(Dispatchers.IO) {
            handle?.addGoogleDriveBackend(id, clientId, refreshToken)
        }

    suspend fun configureDropbox(id: String, clientId: String, refreshToken: String) =
        withContext(Dispatchers.IO) {
            handle?.addDropboxBackend(id, clientId, refreshToken)
        }

    suspend fun configureWebDav(
        id: String,
        baseUrl: String,
        username: String,
        password: String,
        rootPath: String
    ) = withContext(Dispatchers.IO) {
        handle?.addWebdavBackend(id, baseUrl, username, password, rootPath)
    }

    suspend fun configureS3(
        id: String,
        endpoint: String,
        region: String,
        bucket: String,
        prefix: String,
        accessKeyId: String,
        secretAccessKey: String
    ) = withContext(Dispatchers.IO) {
        handle?.addS3Backend(id, endpoint, region, bucket, prefix, accessKeyId, secretAccessKey)
    }

    suspend fun configureTeraBoxWebDav(
        id: String,
        baseUrl: String,
        username: String,
        password: String
    ) = withContext(Dispatchers.IO) {
        handle?.addTeraboxWebdavBackend(id, baseUrl, username, password)
    }

    suspend fun configureTeraBoxExperimental(
        id: String,
        ndusCookie: String,
        jsToken: String,
        remoteDir: String
    ) = withContext(Dispatchers.IO) {
        handle?.addTeraboxDirectBackend(id, ndusCookie, jsToken, remoteDir)
    }

    suspend fun setTieredPolicy(
        hotTargets: List<String>,
        coldTargets: List<String>,
        minHotAcks: Int,
        minColdAcks: Int
    ) = withContext(Dispatchers.IO) {
        handle?.setTieredReplicationPolicy(
            hotTargets = hotTargets,
            coldTargets = coldTargets,
            minHotAcks = minHotAcks.toUInt(),
            minColdAcks = minColdAcks.toUInt()
        )
    }

    fun localPairingInfo(): FfiPairingInfo? = handle?.localPairingInfo()

    suspend fun createWebauthnPasskey(
        requestJson: String,
        origin: String,
        clientDataHash: ByteArray?
    ): FfiPasskeyCreateResult = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Vault is locked" }
        h.createWebauthnPasskey(requestJson, origin, clientDataHash)
    }

    suspend fun signWebauthnAssertion(
        secretId: String,
        requestJson: String,
        origin: String,
        clientDataHash: ByteArray?
    ): FfiPasskeyAssertResult = withContext(Dispatchers.IO) {
        val h = requireNotNull(handle) { "Vault is locked" }
        h.signWebauthnAssertion(secretId, requestJson, origin, clientDataHash)
    }
}
