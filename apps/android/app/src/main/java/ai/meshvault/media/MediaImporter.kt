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
import java.io.File
import java.util.UUID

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
    val undeletableNote: String? = null,
    val failedCount: Int = 0,
    val errors: List<String> = emptyList()
)

/**
 * Encrypts photos, videos, documents, and nested folders (+ subfolders) into MeshVault's
 * FastCDC + XChaCha20 store via streaming temp files (avoiding JVM heap spikes and JNI ByteArray copies).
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
        VaultRepository.ensureLocalBackend(context)

        var imported = 0
        var deletedDirect = 0
        var failed = 0
        val errors = ArrayList<String>()
        val pendingDeleteUris = ArrayList<Uri>()
        var hadReadOnlyOriginal = false

        uris.forEachIndexed { idx, uri ->
            val (name, mime) = resolveDisplayNameAndMime(context, uri)
            onProgress(ImportProgress(name, idx, uris.size, 0))

            var tempFile: File? = null
            try {
                tempFile = copyUriToTempFile(context, uri)
                if (tempFile == null) {
                    failed++
                    errors.add("$name: не удалось открыть файл для чтения")
                    return@forEachIndexed
                }

                val thumb = generateMicroThumbFromFile(context, tempFile, uri, mime)
                VaultRepository.ingestMediaFromFile(
                    name = name,
                    mimeType = mime,
                    filePath = tempFile.absolutePath,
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
            } catch (t: Throwable) {
                failed++
                errors.add("$name: ${t.message ?: t.javaClass.simpleName}")
            } finally {
                runCatching { tempFile?.delete() }
            }
        }

        val note = if (deleteOriginals && hadReadOnlyOriginal && pendingDeleteUris.isEmpty() && imported > 0) {
            "Зашифровано: $imported. Оригиналы этого провайдера защищены системой от автоудаления (используйте «Папку» или удалите вручную)"
        } else {
            null
        }

        ImportBatchResult(
            importedFiles = imported,
            foldersCreated = 0,
            deletedOriginals = deletedDirect,
            pendingMediaStoreDeleteUris = pendingDeleteUris,
            undeletableNote = note,
            failedCount = failed,
            errors = errors
        )
    }

    suspend fun importDirectoryTree(
        context: Context,
        treeUri: Uri,
        baseParentId: String?,
        deleteOriginals: Boolean,
        onProgress: (ImportProgress) -> Unit
    ): ImportBatchResult = withContext(Dispatchers.IO) {
        VaultRepository.ensureLocalBackend(context)

        val rootDoc = runCatching { DocumentFile.fromTreeUri(context, treeUri) }.getOrNull()
            ?: return@withContext ImportBatchResult(
                importedFiles = 0,
                foldersCreated = 0,
                deletedOriginals = 0,
                pendingMediaStoreDeleteUris = emptyList(),
                undeletableNote = "Не удалось открыть выбранную папку",
                failedCount = 1,
                errors = listOf("DocumentFile.fromTreeUri returned null")
            )
        val rootName = runCatching { rootDoc.name }.getOrNull()?.takeIf { it.isNotBlank() } ?: "Импорт"

        val filesToImport = ArrayList<QueuedDocFile>()
        val emptyFolderPaths = ArrayList<List<String>>()
        val dirsVisited = ArrayList<Pair<DocumentFile, List<String>>>()
        val errors = ArrayList<String>()

        fun walk(dir: DocumentFile, relPath: List<String>) {
            dirsVisited.add(dir to relPath)
            val children = runCatching { dir.listFiles() }.getOrElse { err ->
                errors.add("${relPath.lastOrNull() ?: rootName}: ${err.message ?: err.javaClass.simpleName}")
                emptyArray()
            }
            var hasChildren = false
            for (child in children) {
                val isDir = runCatching { child.isDirectory }.getOrDefault(false)
                val isFile = runCatching { child.isFile }.getOrDefault(false)
                if (isDir) {
                    val subName = runCatching { child.name }.getOrNull()?.takeIf { it.isNotBlank() } ?: continue
                    if (subName.startsWith(".")) continue
                    hasChildren = true
                    walk(child, relPath + subName)
                } else if (isFile) {
                    val fileName = runCatching { child.name }.getOrNull() ?: continue
                    if (fileName.startsWith(".") || fileName.equals("thumbs.db", ignoreCase = true)) {
                        continue
                    }
                    hasChildren = true
                    filesToImport.add(QueuedDocFile(child, relPath))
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

        for (emptySegs in emptyFolderPaths) {
            runCatching { getOrCreateFolderId(emptySegs) }
                .onFailure { errors.add("Папка ${emptySegs.joinToString("/")}: ${it.message}") }
        }

        var imported = 0
        var deletedDirect = 0
        var failed = 0
        for ((idx, item) in filesToImport.withIndex()) {
            val fileName = runCatching { item.doc.name }.getOrNull() ?: "file_${idx + 1}"
            val rawType = runCatching { item.doc.type }.getOrNull()
            val mime = resolveMime(rawType, fileName)
            onProgress(ImportProgress(fileName, idx, filesToImport.size, foldersCreated))

            var tempFile: File? = null
            try {
                tempFile = copyUriToTempFile(context, item.doc.uri)
                if (tempFile == null) {
                    failed++
                    errors.add("$fileName: не удалось прочитать поток")
                    continue
                }
                val targetFolderId = getOrCreateFolderId(item.folderSegments)
                val thumb = generateMicroThumbFromFile(context, tempFile, item.doc.uri, mime)

                VaultRepository.ingestMediaFromFile(
                    name = fileName,
                    mimeType = mime,
                    filePath = tempFile.absolutePath,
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
            } catch (t: Throwable) {
                failed++
                errors.add("$fileName: ${t.message ?: t.javaClass.simpleName}")
            } finally {
                runCatching { tempFile?.delete() }
            }
        }

        if (deleteOriginals && imported > 0 && failed == 0) {
            for ((dir, relPath) in dirsVisited.asReversed()) {
                val remaining = runCatching { dir.listFiles().size }.getOrDefault(1)
                if (remaining == 0 && relPath.isNotEmpty()) {
                    runCatching { dir.delete() }
                }
            }
        }

        ImportBatchResult(
            importedFiles = imported,
            foldersCreated = foldersCreated,
            deletedOriginals = deletedDirect,
            pendingMediaStoreDeleteUris = emptyList(),
            failedCount = failed,
            errors = errors
        )
    }

    suspend fun exportMediaToUri(context: Context, item: FfiMediaItem, destUri: Uri): Boolean =
        withContext(Dispatchers.IO) {
            val total = item.totalBytes.toLong().coerceAtLeast(0L)
            context.contentResolver.openOutputStream(destUri)?.use { out ->
                var offset = 0L
                val chunkLen = 4L * 1024 * 1024
                while (offset < total) {
                    val take = minOf(chunkLen, total - offset)
                    val slice = VaultRepository.readMediaRange(
                        assetId = item.id,
                        offset = offset,
                        len = take
                    )
                    if (slice.isEmpty()) break
                    out.write(slice)
                    offset += slice.size
                }
                out.flush()
                true
            } ?: false
        }

    private fun copyUriToTempFile(context: Context, uri: Uri): File? {
        val tempFile = File(context.cacheDir, "mv_import_${UUID.randomUUID()}.tmp")
        return try {
            val opened = context.contentResolver.openInputStream(uri) ?: return null
            opened.use { input ->
                tempFile.outputStream().use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        output.write(buf, 0, read)
                    }
                    output.flush()
                }
            }
            tempFile
        } catch (t: Throwable) {
            runCatching { tempFile.delete() }
            null
        }
    }

    private fun tryDeleteUriDirectly(context: Context, uri: Uri): Boolean {
        return runCatching {
            if (DocumentsContract.isDocumentUri(context, uri)) {
                val singleDoc = DocumentFile.fromSingleUri(context, uri)
                if (singleDoc != null && singleDoc.exists() && singleDoc.delete()) {
                    return@runCatching true
                }
                return@runCatching DocumentsContract.deleteDocument(context.contentResolver, uri)
            }
            false
        }.getOrDefault(false)
    }

    private fun isMediaStoreUri(uri: Uri): Boolean {
        val raw = uri.toString()
        if (raw.contains("/picker")) return false
        return raw.startsWith(MediaStore.Images.Media.EXTERNAL_CONTENT_URI.toString()) ||
            raw.startsWith(MediaStore.Video.Media.EXTERNAL_CONTENT_URI.toString())
    }

    private fun resolveDisplayNameAndMime(context: Context, uri: Uri): Pair<String, String> {
        var name: String? = null
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) name = cursor.getString(idx)
                    }
                }
        }
        val cleanName = name?.takeIf { it.isNotBlank() }
            ?: runCatching { uri.lastPathSegment?.substringAfterLast('/') }.getOrNull()
                ?.takeIf { it.isNotBlank() }
            ?: "file_${System.currentTimeMillis()}"
        val rawMime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
        val mime = resolveMime(rawMime, cleanName)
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
            lower.endsWith(".txt") -> "text/plain"
            else -> "application/octet-stream"
        }
    }

    private fun generateMicroThumbFromFile(
        context: Context,
        file: File,
        uri: Uri,
        mime: String
    ): String? {
        if (mime.startsWith("video/")) {
            val retriever = MediaMetadataRetriever()
            return try {
                val pathOk = runCatching {
                    retriever.setDataSource(file.absolutePath)
                    true
                }.getOrDefault(false)
                if (!pathOk) {
                    retriever.setDataSource(context, uri)
                }
                val frame = retriever.getFrameAtTime(400_000L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                    ?: retriever.getFrameAtTime(0L)
                    ?: return null
                bitmapToWebpDataUrl(frame)
            } catch (_: Throwable) {
                null
            } finally {
                runCatching { retriever.release() }
            }
        }
        if (!mime.startsWith("image/")) return null

        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(file.absolutePath, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null
            val maxSide = maxOf(bounds.outWidth, bounds.outHeight).coerceAtLeast(1)
            var sample = 1
            while (maxSide / sample > 480) {
                sample *= 2
            }
            val opts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val rawBmp = BitmapFactory.decodeFile(file.absolutePath, opts) ?: return@runCatching null
            val oriented = applyExifRotationFile(file.absolutePath, rawBmp)
            bitmapToWebpDataUrl(oriented)
        }.getOrNull()
    }

    fun decodeOrientedBitmap(bytes: ByteArray, maxDimPx: Int = 2048): Bitmap? {
        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            val maxSide = maxOf(bounds.outWidth, bounds.outHeight).coerceAtLeast(1)
            var sample = 1
            while (maxSide / sample > maxDimPx) {
                sample *= 2
            }
            val opts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val rawBmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts) ?: return@runCatching null
            applyExifRotationBytes(bytes, rawBmp)
        }.getOrNull()
    }

    private fun applyExifRotationFile(filePath: String, bmp: Bitmap): Bitmap {
        val orientation = runCatching {
            ExifInterface(filePath).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,
                ExifInterface.ORIENTATION_NORMAL
            )
        }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
        return rotateBitmapByExifOrientation(orientation, bmp)
    }

    private fun applyExifRotationBytes(bytes: ByteArray, bmp: Bitmap): Bitmap {
        val orientation = runCatching {
            ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,
                ExifInterface.ORIENTATION_NORMAL
            )
        }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
        return rotateBitmapByExifOrientation(orientation, bmp)
    }

    private fun rotateBitmapByExifOrientation(orientation: Int, bmp: Bitmap): Bitmap {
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

    private fun bitmapToWebpDataUrl(bmp: Bitmap): String? {
        return runCatching {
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
            "data:image/webp;base64,$b64"
        }.getOrNull()
    }
}
