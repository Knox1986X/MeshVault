package ai.meshvault.media

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Base64
import androidx.documentfile.provider.DocumentFile
import ai.meshvault.data.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiMediaItem
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

data class ImportProgress(
    val currentName: String,
    val processedFiles: Int,
    val totalFiles: Int,
    val foldersCreated: Int
)

data class ImportBatchResult(
    val importedFiles: Int,
    val foldersCreated: Int,
    val deletedOriginals: Int,
    val pendingMediaStoreDeleteUris: List<Uri>,
    val undeletableNote: String? = null
)

/**
 * Encrypts photos, videos, and nested folders (+ subfolders) into MeshVault's FastCDC + XChaCha20 store,
 * generating encrypted micro-thumbnails locally and optionally removing phone originals after encryption.
 */
object MediaImporter {

    private data class QueuedDocFile(
        val doc: DocumentFile,
        val folderSegments: List<String>
    )

    suspend fun importSelectedUris(
        context: Context,
        uris: List<Uri>,
        targetParentId: String?,
        deleteOriginals: Boolean,
        onProgress: (ImportProgress) -> Unit
    ): ImportBatchResult = withContext(Dispatchers.IO) {
        var imported = 0
        var deletedDirect = 0
        val pendingDeleteUris = ArrayList<Uri>()
        var hadReadOnlyOriginal = false

        uris.forEachIndexed { idx, uri ->
            val (name, mime) = resolveDisplayNameAndMime(context, uri)
            onProgress(ImportProgress(name, idx, uris.size, 0))

            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                ?: return@forEachIndexed
            val thumb = generateMicroThumbDataUrl(context, uri, bytes, mime)

            VaultRepository.ingestMediaIntoFolder(
                name = name,
                mimeType = mime,
                bytes = bytes,
                microThumbB64 = thumb,
                parentId = targetParentId
            )
            imported++

            if (deleteOriginals) {
                if (tryDeleteUriDirectly(context, uri)) {
                    deletedDirect++
                } else if (isMediaStoreUri(uri)) {
                    pendingDeleteUris.add(uri)
                } else {
                    hadReadOnlyOriginal = true
                }
            }
        }

        val note = if (deleteOriginals && hadReadOnlyOriginal && pendingDeleteUris.isEmpty()) {
            "Часть выбранных источников доступна только для чтения (используйте «Выбрать папку» или «Файлы» для автоудаления оригиналов)"
        } else {
            null
        }
        ImportBatchResult(
            importedFiles = imported,
            foldersCreated = 0,
            deletedOriginals = deletedDirect,
            pendingMediaStoreDeleteUris = pendingDeleteUris,
            undeletableNote = note
        )
    }

    suspend fun importDirectoryTree(
        context: Context,
        treeUri: Uri,
        baseParentId: String?,
        deleteOriginals: Boolean,
        onProgress: (ImportProgress) -> Unit
    ): ImportBatchResult = withContext(Dispatchers.IO) {
        val rootDoc = DocumentFile.fromTreeUri(context, treeUri)
            ?: return@withContext ImportBatchResult(0, 0, 0, emptyList(), "Не удалось открыть папку")
        val rootName = rootDoc.name?.takeIf { it.isNotBlank() } ?: "Импорт"

        // Discover all files and nested folders recursively
        val filesToImport = ArrayList<QueuedDocFile>()
        val emptyFolderPaths = ArrayList<List<String>>()
        val dirsVisited = ArrayList<Pair<DocumentFile, List<String>>>()

        fun walk(dir: DocumentFile, relPath: List<String>) {
            dirsVisited.add(dir to relPath)
            val children = dir.listFiles()
            var hasChildren = false
            for (child in children) {
                if (child.isDirectory) {
                    val subName = child.name?.takeIf { it.isNotBlank() } ?: continue
                    hasChildren = true
                    walk(child, relPath + subName)
                } else if (child.isFile) {
                    val fileName = child.name ?: continue
                    val mime = resolveMime(child.type, fileName)
                    if (isSupportedMediaOrDoc(mime, fileName)) {
                        hasChildren = true
                        filesToImport.add(QueuedDocFile(child, relPath))
                    }
                }
            }
            if (!hasChildren) {
                emptyFolderPaths.add(relPath)
            }
        }

        onProgress(ImportProgress("Сканирование «$rootName»...", 0, 0, 0))
        walk(rootDoc, listOf(rootName))

        val folderCache = HashMap<List<String>, String?>()
        var foldersCreated = 0
        suspend fun getOrCreateFolderId(segments: List<String>): String? {
            if (segments.isEmpty()) return baseParentId
            folderCache[segments]?.let { return it }
            val created = VaultRepository.ensureMediaFolder(baseParentId, segments)
            if (created != null) {
                folderCache[segments] = created
                foldersCreated++
            }
            return created
        }

        // Ensure even empty nested folders exist inside MeshVault
        for (emptySegs in emptyFolderPaths) {
            getOrCreateFolderId(emptySegs)
        }

        var imported = 0
        var deletedDirect = 0
        for ((idx, item) in filesToImport.withIndex()) {
            val fileName = item.doc.name ?: "file_${idx + 1}"
            val mime = resolveMime(item.doc.type, fileName)
            onProgress(ImportProgress(fileName, idx, filesToImport.size, foldersCreated))

            val bytes = context.contentResolver.openInputStream(item.doc.uri)?.use { it.readBytes() }
                ?: continue
            val targetFolderId = getOrCreateFolderId(item.folderSegments)
            val thumb = generateMicroThumbDataUrl(context, item.doc.uri, bytes, mime)

            VaultRepository.ingestMediaIntoFolder(
                name = fileName,
                mimeType = mime,
                bytes = bytes,
                microThumbB64 = thumb,
                parentId = targetFolderId
            )
            imported++

            if (deleteOriginals) {
                val deleted = runCatching {
                    item.doc.delete() ||
                        DocumentsContract.deleteDocument(context.contentResolver, item.doc.uri)
                }.getOrDefault(false)
                if (deleted) {
                    deletedDirect++
                }
            }
        }

        // Clean up emptied subfolders bottom-up (never remove root folder if anything remained)
        if (deleteOriginals && imported > 0) {
            for ((dir, relPath) in dirsVisited.asReversed()) {
                if (relPath.size > 1 && dir.listFiles().isEmpty()) {
                    runCatching { dir.delete() }
                } else if (relPath.size == 1 && dir.listFiles().isEmpty()) {
                    runCatching { dir.delete() }
                }
            }
        }

        ImportBatchResult(
            importedFiles = imported,
            foldersCreated = foldersCreated,
            deletedOriginals = deletedDirect,
            pendingMediaStoreDeleteUris = emptyList()
        )
    }

    suspend fun exportMediaToUri(context: Context, item: FfiMediaItem, destUri: Uri): Boolean =
        withContext(Dispatchers.IO) {
            val bytes = VaultRepository.readMediaRange(
                assetId = item.id,
                offset = 0L,
                len = item.totalBytes.toLong()
            )
            context.contentResolver.openOutputStream(destUri)?.use { out ->
                out.write(bytes)
                out.flush()
                true
            } ?: false
        }

    private fun tryDeleteUriDirectly(context: Context, uri: Uri): Boolean {
        return runCatching {
            val singleDoc = DocumentFile.fromSingleUri(context, uri)
            if (singleDoc != null && singleDoc.exists() && singleDoc.delete()) {
                return@runCatching true
            }
            if (DocumentsContract.isDocumentUri(context, uri)) {
                return@runCatching DocumentsContract.deleteDocument(context.contentResolver, uri)
            }
            false
        }.getOrDefault(false)
    }

    private fun isMediaStoreUri(uri: Uri): Boolean {
        return uri.authority == MediaStore.AUTHORITY ||
            uri.toString().startsWith(MediaStore.Images.Media.EXTERNAL_CONTENT_URI.toString()) ||
            uri.toString().startsWith(MediaStore.Video.Media.EXTERNAL_CONTENT_URI.toString())
    }

    private fun resolveDisplayNameAndMime(context: Context, uri: Uri): Pair<String, String> {
        var name: String? = null
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) name = cursor.getString(idx)
                }
            }
        val cleanName = name?.takeIf { it.isNotBlank() }
            ?: uri.lastPathSegment?.substringAfterLast('/')
            ?: "media_${System.currentTimeMillis()}"
        val mime = resolveMime(context.contentResolver.getType(uri), cleanName)
        return cleanName to mime
    }

    private fun resolveMime(rawMime: String?, fileName: String): String {
        if (!rawMime.isNullOrBlank() && rawMime != "application/octet-stream") {
            return rawMime
        }
        val lower = fileName.lowercase()
        return when {
            lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
            lower.endsWith(".png") -> "image/png"
            lower.endsWith(".webp") -> "image/webp"
            lower.endsWith(".heic") || lower.endsWith(".heif") -> "image/heic"
            lower.endsWith(".gif") -> "image/gif"
            lower.endsWith(".dng") || lower.endsWith(".raw") -> "image/x-adobe-dng"
            lower.endsWith(".mp4") -> "video/mp4"
            lower.endsWith(".mov") -> "video/quicktime"
            lower.endsWith(".webm") -> "video/webm"
            lower.endsWith(".mkv") -> "video/x-matroska"
            lower.endsWith(".pdf") -> "application/pdf"
            else -> "application/octet-stream"
        }
    }

    private fun isSupportedMediaOrDoc(mime: String, fileName: String): Boolean {
        if (fileName.startsWith(".")) return false
        return mime.startsWith("image/") ||
            mime.startsWith("video/") ||
            mime == "application/pdf"
    }

    private fun generateMicroThumbDataUrl(
        context: Context,
        uri: Uri,
        bytes: ByteArray,
        mime: String
    ): String? {
        if (mime.startsWith("video/")) {
            val retriever = MediaMetadataRetriever()
            return runCatching {
                retriever.setDataSource(context, uri)
                val frame = retriever.getFrameAtTime(400_000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                    ?: return null
                bitmapToWebpDataUrl(frame)
            }.also {
                runCatching { retriever.release() }
            }.getOrNull()
        }
        if (!mime.startsWith("image/")) return null

        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val maxSide = maxOf(bounds.outWidth, bounds.outHeight).coerceAtLeast(1)
        var sample = 1
        while (maxSide / sample > 480) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val rawBmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts) ?: return null
        val oriented = applyExifRotation(bytes, rawBmp)
        return bitmapToWebpDataUrl(oriented)
    }

    fun decodeOrientedBitmap(bytes: ByteArray, maxDimPx: Int = 2048): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val maxSide = maxOf(bounds.outWidth, bounds.outHeight).coerceAtLeast(1)
        var sample = 1
        while (maxSide / sample > maxDimPx) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val rawBmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts) ?: return null
        return applyExifRotation(bytes, rawBmp)
    }

    private fun applyExifRotation(bytes: ByteArray, bmp: Bitmap): Bitmap {
        val orientation = runCatching {
            ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,
                ExifInterface.ORIENTATION_NORMAL
            )
        }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)

        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.preScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.preScale(1f, -1f)
            else -> return bmp
        }
        return runCatching {
            val rotated = Bitmap.createBitmap(bmp, 0, 0, bmp.width, bmp.height, matrix, true)
            if (rotated !== bmp) bmp.recycle()
            rotated
        }.getOrDefault(bmp)
    }

    private fun bitmapToWebpDataUrl(bmp: Bitmap): String {
        val targetMax = 240
        val w = bmp.width.coerceAtLeast(1)
        val h = bmp.height.coerceAtLeast(1)
        val scale = minOf(targetMax.toFloat() / w, targetMax.toFloat() / h, 1f)
        val sw = (w * scale).toInt().coerceAtLeast(1)
        val sh = (h * scale).toInt().coerceAtLeast(1)
        val scaled = if (sw != w || sh != h) Bitmap.createScaledBitmap(bmp, sw, sh, true) else bmp

        val out = ByteArrayOutputStream()
        val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Bitmap.CompressFormat.WEBP_LOSSY
        } else {
            @Suppress("DEPRECATION")
            Bitmap.CompressFormat.WEBP
        }
        scaled.compress(format, 74, out)
        if (scaled !== bmp) scaled.recycle()
        bmp.recycle()
        val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
        return "data:image/webp;base64,$b64"
    }
}
