package ai.meshvault.media

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import ai.meshvault.data.VaultRepository
import java.io.IOException

/**
 * Custom Media3 ExoPlayer DataSource streaming decrypted byte ranges directly from Rust `MeshVaultHandle`.
 * Seeking inside a 4K encrypted video downloads and decrypts only the 1 MiB FastCDC chunks at that offset.
 */
@UnstableApi
class VaultMediaDataSource : BaseDataSource(/* isNetwork = */ true) {

    private var uri: Uri? = null
    private var assetId: String? = null
    private var position: Long = 0
    private var remaining: Long = C.LENGTH_UNSET.toLong()
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        uri = dataSpec.uri
        val id = dataSpec.uri.lastPathSegment
            ?: throw IOException("Missing MeshVault asset UUID in URI: ${dataSpec.uri}")
        assetId = id
        position = dataSpec.position

        val handle = VaultRepository.currentHandle()
            ?: throw IOException("Vault locked while opening media stream")
        val totalLen = handle.getMediaTotalBytes(id)?.toLong() ?: C.LENGTH_UNSET.toLong()

        remaining = when {
            dataSpec.length != C.LENGTH_UNSET.toLong() -> dataSpec.length
            totalLen != C.LENGTH_UNSET.toLong() -> (totalLen - dataSpec.position).coerceAtLeast(0L)
            else -> C.LENGTH_UNSET.toLong()
        }
        opened = true
        transferStarted(dataSpec)
        return remaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (remaining == 0L) return C.RESULT_END_OF_INPUT

        val handle = VaultRepository.currentHandle()
            ?: throw IOException("Vault locked while streaming media")
        val id = assetId ?: throw IOException("DataSource not opened")

        val toRead = if (remaining == C.LENGTH_UNSET.toLong()) {
            length
        } else {
            minOf(length.toLong(), remaining).toInt()
        }

        val decrypted = try {
            handle.readMediaRange(id, position.toULong(), toRead.toULong())
        } catch (t: Throwable) {
            throw IOException("Failed to decrypt chunk range at $position", t)
        }

        if (decrypted.isEmpty()) {
            return C.RESULT_END_OF_INPUT
        }

        val count = minOf(decrypted.size, toRead)
        System.arraycopy(decrypted, 0, buffer, offset, count)
        position += count
        if (remaining != C.LENGTH_UNSET.toLong()) {
            remaining -= count
        }
        bytesTransferred(count)
        return count
    }

    override fun getUri(): Uri? = uri

    override fun close() {
        uri = null
        assetId = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }

    class Factory : DataSource.Factory {
        override fun createDataSource(): DataSource = VaultMediaDataSource()
    }
}
