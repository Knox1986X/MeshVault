package ai.meshvault.sync

import android.content.ContentUris
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.util.Base64
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import ai.meshvault.data.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

data class FreeSpaceReport(
    val evaluatedFiles: Int,
    val freedFiles: Int,
    val freedBytes: Long
)

/**
 * Background incremental camera roll backup worker (Photos + Videos):
 * - Generates encrypted micro-thumbnails locally
 * - Chunks & deduplicates via Rust FastCDC + Keyed BLAKE3
 * - Runs signed CRDT snapshot sync over unmetered Wi-Fi
 * - Supports safe "Free Up Space" only after cryptographic cloud quorum verification
 */
class MediaBackupWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val handle = VaultRepository.currentHandle()
        if (handle == null || !handle.isUnlocked()) {
            return Result.retry()
        }

        val existingNames = VaultRepository.listMedia().map { it.name }.toSet()
        ingestCollection(
            collectionUri = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            existingNames = existingNames,
            isVideo = false,
            limit = 15
        )
        ingestCollection(
            collectionUri = MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
            existingNames = existingNames,
            isVideo = true,
            limit = 4
        )

        VaultRepository.syncNow()
        return Result.success()
    }

    private suspend fun ingestCollection(
        collectionUri: Uri,
        existingNames: Set<String>,
        isVideo: Boolean,
        limit: Int
    ) {
        val projection = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.MIME_TYPE,
            MediaStore.MediaColumns.SIZE
        )
        applicationContext.contentResolver.query(
            collectionUri,
            projection,
            null,
            null,
            "${MediaStore.MediaColumns.DATE_ADDED} DESC"
        )?.use { cursor ->
            val idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
            val nameCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
            val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.MIME_TYPE)
            val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)

            var ingested = 0
            while (cursor.moveToNext() && ingested < limit) {
                val id = cursor.getLong(idCol)
                val name = cursor.getString(nameCol) ?: continue
                if (name in existingNames) continue
                val size = cursor.getLong(sizeCol)
                if (size <= 0 || size > 512L * 1024 * 1024) continue

                val mime = cursor.getString(mimeCol)
                    ?: if (isVideo) "video/mp4" else "image/jpeg"
                val contentUri = ContentUris.withAppendedId(collectionUri, id)

                val bytes = applicationContext.contentResolver
                    .openInputStream(contentUri)
                    ?.use { it.readBytes() } ?: continue

                val thumbB64 = if (isVideo) {
                    createVideoMicroThumbDataUrl(contentUri)
                } else {
                    createImageMicroThumbDataUrl(bytes)
                }
                VaultRepository.ingestMediaBytes(name, mime, bytes, thumbB64)
                ingested++
            }
        }
    }

    private fun createImageMicroThumbDataUrl(imageBytes: ByteArray): String? {
        val opts = BitmapFactory.Options().apply { inSampleSize = 8 }
        val bmp = BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, opts) ?: return null
        return bitmapToWebpDataUrl(bmp)
    }

    private fun createVideoMicroThumbDataUrl(uri: Uri): String? {
        val retriever = MediaMetadataRetriever()
        return runCatching {
            retriever.setDataSource(applicationContext, uri)
            val frame = retriever.getFrameAtTime(500_000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                ?: return null
            bitmapToWebpDataUrl(frame)
        }.also {
            runCatching { retriever.release() }
        }.getOrNull()
    }

    private fun bitmapToWebpDataUrl(bmp: Bitmap): String {
        val scaled = Bitmap.createScaledBitmap(bmp, 180, 180, true)
        val out = ByteArrayOutputStream()
        val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Bitmap.CompressFormat.WEBP_LOSSY
        } else {
            @Suppress("DEPRECATION")
            Bitmap.CompressFormat.WEBP
        }
        scaled.compress(format, 68, out)
        bmp.recycle()
        scaled.recycle()
        val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
        return "data:image/webp;base64,$b64"
    }

    companion object {
        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.UNMETERED)
                .setRequiresBatteryNotLow(true)
                .build()

            val req = PeriodicWorkRequestBuilder<MediaBackupWorker>(30, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                "meshvault_media_backup",
                ExistingPeriodicWorkPolicy.KEEP,
                req
            )
        }

        /**
         * Deletes local camera roll originals ONLY after confirming that every chunk of the asset
         * exists in the encrypted cloud replication quorum (Google Drive / Dropbox / TeraBox).
         */
        suspend fun freeUpSyncedOriginals(context: Context): FreeSpaceReport =
            withContext(Dispatchers.IO) {
                val handle = VaultRepository.currentHandle()
                    ?: return@withContext FreeSpaceReport(0, 0, 0L)
                val syncedAssets = handle.listMedia().associateBy { it.name }
                var evaluated = 0
                var freed = 0
                var freedBytes = 0L

                val uris = listOf(
                    MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                    MediaStore.Video.Media.EXTERNAL_CONTENT_URI
                )
                val projection = arrayOf(
                    MediaStore.MediaColumns._ID,
                    MediaStore.MediaColumns.DISPLAY_NAME,
                    MediaStore.MediaColumns.SIZE
                )

                for (collection in uris) {
                    context.contentResolver.query(collection, projection, null, null, null)?.use { cursor ->
                        val idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                        val nameCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                        val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)

                        while (cursor.moveToNext()) {
                            val name = cursor.getString(nameCol) ?: continue
                            val vaultItem = syncedAssets[name] ?: continue
                            evaluated++
                            val quorumConfirmed = runCatching {
                                handle.verifyMediaQuorumBackedUp(vaultItem.id)
                            }.getOrDefault(false)
                            if (quorumConfirmed) {
                                val target = ContentUris.withAppendedId(collection, cursor.getLong(idCol))
                                val deleted = runCatching {
                                    context.contentResolver.delete(target, null, null)
                                }.getOrDefault(0)
                                if (deleted > 0) {
                                    freed++
                                    freedBytes += cursor.getLong(sizeCol)
                                }
                            }
                        }
                    }
                }
                FreeSpaceReport(evaluated, freed, freedBytes)
            }
    }
}
