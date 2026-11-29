package ai.meshvault.ui

import android.app.Activity
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.AddPhotoAlternate
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.DriveFileMove
import androidx.compose.material.icons.filled.DriveFolderUpload
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Photo
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import ai.meshvault.data.VaultRepository
import ai.meshvault.media.ImportBatchResult
import ai.meshvault.media.ImportProgress
import ai.meshvault.media.MediaImporter
import ai.meshvault.media.ThumbnailCache
import ai.meshvault.media.VaultMediaDataSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.meshvault_ffi.FfiMediaItem

@Composable
fun EncryptedGalleryTab(
    media: List<FfiMediaItem>,
    onChanged: () -> Unit,
    onMessage: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var currentFolderId by remember { mutableStateOf<String?>(null) }
    var searchQuery by remember { mutableStateOf("") }
    var kindFilter by remember { mutableStateOf("Все") }
    var hideOriginalsOnImport by remember { mutableStateOf(true) }

    var importProgress by remember { mutableStateOf<ImportProgress?>(null) }
    var lastImportError by remember { mutableStateOf<String?>(null) }
    var selectedItem by remember { mutableStateOf<FfiMediaItem?>(null) }
    var folderToDelete by remember { mutableStateOf<FfiMediaItem?>(null) }
    var nodeToMoveOrRename by remember { mutableStateOf<FfiMediaItem?>(null) }
    var showCreateFolderDialog by remember { mutableStateOf(false) }

    val byId = remember(media) { media.associateBy { it.id } }

    // Keep currentFolderId valid if deleted or moved
    LaunchedEffect(media) {
        if (currentFolderId != null && currentFolderId !in byId) {
            currentFolderId = null
        }
    }

    val breadcrumbs = remember(media, currentFolderId) {
        val list = ArrayList<FfiMediaItem>()
        val seen = HashSet<String>()
        var cur = currentFolderId
        while (cur != null && seen.add(cur)) {
            val node = byId[cur] ?: break
            list.add(0, node)
            cur = node.parentId
        }
        list
    }

    BackHandler(enabled = currentFolderId != null && selectedItem == null) {
        currentFolderId = breadcrumbs.lastOrNull()?.parentId
    }

    val mediaStoreDeleteLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartIntentSenderForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            onMessage("Оригиналы удалены с телефона — фото теперь только в зашифрованном сейфе MeshVault")
        } else {
            onMessage("Оригиналы сохранены в телефоне; зашифрованные копии добавлены в MeshVault")
        }
    }

    fun finishImport(res: ImportBatchResult) {
        importProgress = null
        if (res.errors.isNotEmpty()) {
            lastImportError = res.errors.take(4).joinToString("\n")
        }
        onChanged()
        val parts = buildList {
            add("Зашифровано: ${res.importedFiles}")
            if (res.foldersCreated > 0) add("папок: ${res.foldersCreated}")
            if (res.deletedOriginals > 0) add("удалено оригиналов: ${res.deletedOriginals}")
            if (res.failedCount > 0) add("ошибок: ${res.failedCount}")
        }
        onMessage(res.undeletableNote ?: parts.joinToString(" • "))
        if (res.pendingMediaStoreDeleteUris.isNotEmpty() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val pendingIntent = MediaStore.createDeleteRequest(
                    context.contentResolver,
                    res.pendingMediaStoreDeleteUris
                )
                mediaStoreDeleteLauncher.launch(
                    IntentSenderRequest.Builder(pendingIntent.intentSender).build()
                )
            }
        }
    }

    fun runUriImport(uris: List<Uri>) {
        if (uris.isEmpty()) return
        lastImportError = null
        scope.launch {
            try {
                val res = MediaImporter.importSelectedUris(
                    context = context,
                    uris = uris,
                    targetParentId = currentFolderId,
                    deleteOriginals = hideOriginalsOnImport,
                    onProgress = { importProgress = it }
                )
                finishImport(res)
            } catch (t: Throwable) {
                val msg = "Ошибка импорта: ${t.message ?: t.javaClass.simpleName}"
                lastImportError = msg
                onMessage(msg)
            } finally {
                importProgress = null
            }
        }
    }

    fun runTreeImport(treeUri: Uri?) {
        if (treeUri == null) return
        lastImportError = null
        scope.launch {
            try {
                val res = MediaImporter.importDirectoryTree(
                    context = context,
                    treeUri = treeUri,
                    baseParentId = currentFolderId,
                    deleteOriginals = hideOriginalsOnImport,
                    onProgress = { importProgress = it }
                )
                finishImport(res)
            } catch (t: Throwable) {
                val msg = "Ошибка импорта папки: ${t.message ?: t.javaClass.simpleName}"
                lastImportError = msg
                onMessage(msg)
            } finally {
                importProgress = null
            }
        }
    }

    val pickVisualMediaLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(safeMaxPickItems())
    ) { uris ->
        runUriImport(uris)
    }

    val pickDocumentsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        runUriImport(uris)
    }

    val pickFallbackContentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetMultipleContents()
    ) { uris ->
        runUriImport(uris)
    }

    val pickFolderTreeLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        runTreeImport(treeUri)
    }

    val visibleItems = remember(media, currentFolderId, searchQuery, kindFilter) {
        val q = searchQuery.trim().lowercase()
        val base = if (q.isNotEmpty()) {
            media.filter {
                it.name.lowercase().contains(q) || it.folderPath.lowercase().contains(q)
            }
        } else {
            media.filter { it.parentId == currentFolderId }
        }
        base.filter { item ->
            when (kindFilter) {
                "Папки" -> item.kind == "Folder"
                "Фото" -> item.kind == "Photo"
                "Видео" -> item.kind == "Video"
                else -> true
            }
        }
    }

    val viewableSiblings = remember(visibleItems) {
        visibleItems.filter { it.kind != "Folder" }
    }

    LazyVerticalGrid(
        columns = GridCells.Fixed(2),
        contentPadding = PaddingValues(top = 8.dp, bottom = 92.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize()
    ) {
        // 1. Import & Privacy Control Panel
        item(span = { GridItemSpan(2) }) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF111927)),
                border = BorderStroke(1.dp, Color(0xFF1E2D42))
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                lastImportError = null
                                runCatching {
                                    pickVisualMediaLauncher.launch(
                                        PickVisualMediaRequest(
                                            ActivityResultContracts.PickVisualMedia.ImageAndVideo
                                        )
                                    )
                                }.onFailure { err ->
                                    runCatching {
                                        pickFallbackContentLauncher.launch("*/*")
                                    }.onFailure { err2 ->
                                        val msg = "Не удалось открыть выбор фото/видео: ${err2.message ?: err.message ?: err.javaClass.simpleName}"
                                        lastImportError = msg
                                        onMessage(msg)
                                    }
                                }
                            },
                            enabled = importProgress == null,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Default.AddPhotoAlternate, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Фото / Видео", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }

                        OutlinedButton(
                            onClick = {
                                lastImportError = null
                                runCatching {
                                    pickFolderTreeLauncher.launch(null)
                                }.onFailure { err ->
                                    val msg = "Выбор папок недоступен в этой прошивке (${err.message ?: err.javaClass.simpleName}). Используйте «Файлы» и «Новая папка»."
                                    lastImportError = msg
                                    onMessage(msg)
                                }
                            },
                            enabled = importProgress == null,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Default.DriveFolderUpload, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Папку (с подпап.)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                lastImportError = null
                                runCatching {
                                    pickDocumentsLauncher.launch(arrayOf("*/*"))
                                }.onFailure { err ->
                                    runCatching {
                                        pickFallbackContentLauncher.launch("*/*")
                                    }.onFailure { err2 ->
                                        val msg = "Не удалось открыть выбор файлов: ${err2.message ?: err.message ?: err.javaClass.simpleName}"
                                        lastImportError = msg
                                        onMessage(msg)
                                    }
                                }
                            },
                            enabled = importProgress == null,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Файлы (перенос)", style = MaterialTheme.typography.labelMedium)
                        }
                        OutlinedButton(
                            onClick = { showCreateFolderDialog = true },
                            enabled = importProgress == null,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.CreateNewFolder, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Новая папка", style = MaterialTheme.typography.labelMedium)
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF0C1320))
                            .clickable { hideOriginalsOnImport = !hideOriginalsOnImport }
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                Icons.Default.Lock,
                                contentDescription = null,
                                tint = if (hideOriginalsOnImport) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                            Column {
                                Text(
                                    "Только в приложении (удалять оригиналы)",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    "Шифрует FastCDC и убирает копии из галереи телефона",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Switch(
                            checked = hideOriginalsOnImport,
                            onCheckedChange = { hideOriginalsOnImport = it }
                        )
                    }
                }
            }
        }

        // 2. Live Import Progress & Error Banner
        lastImportError?.let { errText ->
            item(span = { GridItemSpan(2) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF2B1218)),
                    border = BorderStroke(1.dp, Color(0xFFFCA5A5).copy(alpha = 0.55f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = Color(0xFFFCA5A5))
                        Text(
                            errText,
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFFEE2E2),
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { lastImportError = null }) { Text("✕") }
                    }
                }
            }
        }

        importProgress?.let { prog ->
            item(span = { GridItemSpan(2) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF0E2228)),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.5f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            if (prog.totalFiles > 0) {
                                "Шифрование: ${prog.processedFiles + 1} / ${prog.totalFiles} • ${prog.currentName}"
                            } else {
                                prog.currentName
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (prog.totalFiles > 0) {
                            LinearProgressIndicator(
                                progress = {
                                    (prog.processedFiles.toFloat() / prog.totalFiles.toFloat()).coerceIn(0f, 1f)
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }
        }

        // 3. Breadcrumb & Search & Filter
        item(span = { GridItemSpan(2) }) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    FilterChip(
                        selected = currentFolderId == null,
                        onClick = { currentFolderId = null },
                        label = { Text("Галерея") },
                        leadingIcon = { Icon(Icons.Default.Folder, contentDescription = null, modifier = Modifier.size(16.dp)) }
                    )
                    breadcrumbs.forEach { crumb ->
                        Icon(
                            Icons.Default.ChevronRight,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                        FilterChip(
                            selected = currentFolderId == crumb.id,
                            onClick = { currentFolderId = crumb.id },
                            label = { Text(crumb.name, maxLines = 1) }
                        )
                    }
                }

                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    placeholder = { Text("Поиск по фото, видео и папкам...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf("Все", "Папки", "Фото", "Видео").forEach { chip ->
                        FilterChip(
                            selected = kindFilter == chip,
                            onClick = { kindFilter = chip },
                            label = { Text(chip) }
                        )
                    }
                }
            }
        }

        // 4. Empty state
        if (visibleItems.isEmpty()) {
            item(span = { GridItemSpan(2) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF0E1522)),
                    border = BorderStroke(1.dp, Color(0xFF1E293B)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            if (currentFolderId != null) Icons.Default.Folder else Icons.Default.Photo,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(42.dp)
                        )
                        Text(
                            if (currentFolderId != null) "Эта зашифрованная папка пуста" else "Зашифрованная галерея пуста",
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "Нажмите «Фото / Видео» или «Папку (с подпап.)», чтобы зашифровать снимки и хранить их только внутри MeshVault.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // 5. Folder & Media Tiles
        items(visibleItems, key = { it.id }) { item ->
            if (item.kind == "Folder") {
                EncryptedFolderTile(
                    folder = item,
                    onOpen = {
                        searchQuery = ""
                        currentFolderId = item.id
                    },
                    onMoveOrRename = { nodeToMoveOrRename = item },
                    onDelete = { folderToDelete = item }
                )
            } else {
                EncryptedMediaTile(
                    item = item,
                    onClick = { selectedItem = item }
                )
            }
        }
    }

    if (showCreateFolderDialog) {
        var folderName by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showCreateFolderDialog = false },
            title = { Text("Новая зашифрованная папка") },
            text = {
                OutlinedTextField(
                    value = folderName,
                    onValueChange = { folderName = it },
                    label = { Text("Название папки") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(
                    enabled = folderName.isNotBlank(),
                    onClick = {
                        val clean = folderName.trim()
                        showCreateFolderDialog = false
                        scope.launch {
                            runCatching {
                                VaultRepository.ensureMediaFolder(currentFolderId, listOf(clean))
                                onChanged()
                                onMessage("Создана папка «$clean»")
                            }.onFailure { err ->
                                val msg = "Ошибка создания папки: ${err.message ?: err.javaClass.simpleName}"
                                lastImportError = msg
                                onMessage(msg)
                            }
                        }
                    }
                ) { Text("Создать") }
            },
            dismissButton = {
                TextButton(onClick = { showCreateFolderDialog = false }) { Text("Отмена") }
            }
        )
    }

    folderToDelete?.let { dir ->
        AlertDialog(
            onDismissRequest = { folderToDelete = null },
            title = { Text("Удалить папку «${dir.name}»?") },
            text = {
                Text(
                    "Папка и все вложенные фото/подпапки (${dir.mediaCount} файлов) будут помечены удалёнными в CRDT-сейфе."
                )
            },
            confirmButton = {
                Button(onClick = {
                    folderToDelete = null
                    scope.launch {
                        runCatching {
                            val deleted = VaultRepository.deleteMediaNode(dir.id)
                            onChanged()
                            onMessage("Удалено объектов из сейфа: $deleted")
                        }.onFailure { err ->
                            val msg = "Ошибка удаления: ${err.message ?: err.javaClass.simpleName}"
                            lastImportError = msg
                            onMessage(msg)
                        }
                    }
                }) { Text("Удалить") }
            },
            dismissButton = {
                TextButton(onClick = { folderToDelete = null }) { Text("Отмена") }
            }
        )
    }

    selectedItem?.let { current ->
        FullscreenMediaViewerDialog(
            initialItem = current,
            siblings = viewableSiblings,
            onDismiss = { selectedItem = null },
            onRequestMoveOrRename = { node ->
                selectedItem = null
                nodeToMoveOrRename = node
            },
            onDeleted = { _ ->
                selectedItem = null
                ThumbnailCache.clear()
                onChanged()
                onMessage("Удалено из зашифрованного сейфа")
            },
            onExportResult = onMessage
        )
    }

    nodeToMoveOrRename?.let { target ->
        MoveMediaNodeDialog(
            target = target,
            allMedia = media,
            onDismiss = { nodeToMoveOrRename = null },
            onConfirmed = { newParentId, newName ->
                val nodeId = target.id
                nodeToMoveOrRename = null
                scope.launch {
                    runCatching {
                        VaultRepository.moveMediaNode(nodeId, newParentId, newName)
                        onChanged()
                        onMessage("Обновлено в CRDT-дереве: ${newName ?: target.name}")
                    }.onFailure { err ->
                        val msg = "Ошибка перемещения: ${err.message ?: err.javaClass.simpleName}"
                        lastImportError = msg
                        onMessage(msg)
                    }
                }
            }
        )
    }
}

/**
 * Folder tile clearly distinguishable from standalone photos:
 * - Top notched folder tab + stacked card depth layer behind it
 * - Cyan accent border + translucent folder badge with item & subfolder counts
 * - Cover thumbnail automatically shows the first photo inside this folder or its subfolders
 */
@Composable
private fun EncryptedFolderTile(
    folder: FfiMediaItem,
    onOpen: () -> Unit,
    onMoveOrRename: () -> Unit,
    onDelete: () -> Unit
) {
    val coverThumb = remember(folder.id, folder.coverThumbB64) {
        ThumbnailCache.getOrDecode("cover:${folder.id}:${folder.coverAssetId}", folder.coverThumbB64)
    }

    Box(modifier = Modifier.padding(top = 10.dp)) {
        // Stacked depth layer + top folder tab
        Box(
            modifier = Modifier
                .align(Alignment.TopStart)
                .offset(y = (-9).dp, x = 10.dp)
                .width(74.dp)
                .height(14.dp)
                .clip(RoundedCornerShape(topStart = 8.dp, topEnd = 8.dp))
                .background(Color(0xFF22D3EE).copy(alpha = 0.42f))
        )
        Box(
            modifier = Modifier
                .matchParentSize()
                .offset(y = (-4).dp)
                .padding(horizontal = 6.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(Color(0xFF16253A))
        )

        Card(
            onClick = onOpen,
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.5.dp, Color(0xFF22D3EE).copy(alpha = 0.65f)),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF111C2D)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(142.dp)
                        .background(Color(0xFF0C1524)),
                    contentAlignment = Alignment.Center
                ) {
                    if (coverThumb != null) {
                        Image(
                            bitmap = coverThumb,
                            contentDescription = folder.name,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize()
                        )
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .background(
                                    Brush.verticalGradient(
                                        listOf(Color.Transparent, Color.Black.copy(alpha = 0.72f))
                                    )
                                )
                        )
                    } else {
                        Icon(
                            Icons.Default.Folder,
                            contentDescription = null,
                            tint = Color(0xFF22D3EE),
                            modifier = Modifier.size(54.dp)
                        )
                    }

                    // Top-left explicit FOLDER pill so it's unmistakable from a single photo
                    Surface(
                        color = Color(0xCC09111E),
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, Color(0xFF22D3EE).copy(alpha = 0.55f)),
                        modifier = Modifier
                            .align(Alignment.TopStart)
                            .padding(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                Icons.Default.Folder,
                                contentDescription = null,
                                tint = Color(0xFF22D3EE),
                                modifier = Modifier.size(13.dp)
                            )
                            Text(
                                "ПАПКА",
                                style = MaterialTheme.typography.labelSmall,
                                color = Color(0xFFE0F2FE),
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    Row(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        IconButton(
                            onClick = onMoveOrRename,
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(Color(0x9909111E))
                        ) {
                            Icon(
                                Icons.Default.Edit,
                                contentDescription = "Переименовать / переместить",
                                tint = Color(0xFFE0F2FE),
                                modifier = Modifier.size(15.dp)
                            )
                        }
                        IconButton(
                            onClick = onDelete,
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(Color(0x9909111E))
                        ) {
                            Icon(
                                Icons.Default.Delete,
                                contentDescription = "Удалить папку",
                                tint = Color(0xFFFCA5A5),
                                modifier = Modifier.size(15.dp)
                            )
                        }
                    }

                    // Bottom item/subfolder counter pill
                    Surface(
                        color = Color(0xBF080E1A),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier
                            .align(Alignment.BottomStart)
                            .padding(8.dp)
                    ) {
                        val subLabel = if (folder.subfolderCount > 0u) " • ${folder.subfolderCount} папок" else ""
                        Text(
                            "${folder.mediaCount} эл.$subLabel",
                            style = MaterialTheme.typography.labelSmall,
                            color = Color.White,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                }

                Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                    Text(
                        folder.name,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        if (folder.folderPath.isBlank()) "Папка в сейфе" else folder.folderPath,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun EncryptedMediaTile(
    item: FfiMediaItem,
    onClick: () -> Unit
) {
    val thumbBitmap = remember(item.id, item.microThumbB64) {
        ThumbnailCache.getOrDecode(item.id, item.microThumbB64)
    }
    val isVideo = item.mimeType.startsWith("video/")
    val isImage = item.mimeType.startsWith("image/")

    Card(
        onClick = onClick,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, Color(0xFF1E293B)),
        colors = CardDefaults.cardColors(containerColor = Color(0xFF101827)),
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 10.dp)
    ) {
        Column {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(142.dp)
                    .background(Color(0xFF0A101D)),
                contentAlignment = Alignment.Center
            ) {
                if (thumbBitmap != null) {
                    Image(
                        bitmap = thumbBitmap,
                        contentDescription = item.name,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize()
                    )
                } else {
                    Icon(
                        when {
                            isVideo -> Icons.Default.PlayCircle
                            isImage -> Icons.Default.Photo
                            else -> Icons.Default.Description
                        },
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(40.dp)
                    )
                }

                if (isVideo) {
                    Surface(
                        color = Color(0xB309111E),
                        shape = CircleShape,
                        modifier = Modifier.size(44.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                Icons.Default.PlayCircle,
                                contentDescription = "Воспроизвести видео",
                                tint = Color.White,
                                modifier = Modifier.size(30.dp)
                            )
                        }
                    }
                }
            }

            Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                Text(
                    item.name,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    "${formatKiB(item.totalBytes.toLong())} • ${item.chunkCount} чанк.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@OptIn(UnstableApi::class)
@Composable
private fun FullscreenMediaViewerDialog(
    initialItem: FfiMediaItem,
    siblings: List<FfiMediaItem>,
    onDismiss: () -> Unit,
    onRequestMoveOrRename: (FfiMediaItem) -> Unit,
    onDeleted: (String) -> Unit,
    onExportResult: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var currentItem by remember(initialItem) { mutableStateOf(initialItem) }
    val currentIndex = siblings.indexOfFirst { it.id == currentItem.id }
    val isVideo = currentItem.mimeType.startsWith("video/")
    val isImage = currentItem.mimeType.startsWith("image/")

    var decodedFullBitmap by remember(currentItem.id) { mutableStateOf<ImageBitmap?>(null) }
    var loadingFull by remember(currentItem.id) { mutableStateOf(false) }
    var loadError by remember(currentItem.id) { mutableStateOf<String?>(null) }
    var zoomScale by remember(currentItem.id) { mutableFloatStateOf(1f) }
    var panOffset by remember(currentItem.id) { mutableStateOf(Offset.Zero) }
    var confirmDelete by remember { mutableStateOf(false) }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { destUri: Uri? ->
        if (destUri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = runCatching { MediaImporter.exportMediaToUri(context, currentItem, destUri) }.getOrDefault(false)
            onExportResult(if (ok) "Копия сохранена" else "Ошибка экспорта файла")
        }
    }

    LaunchedEffect(currentItem.id) {
        if (isImage) {
            loadingFull = true
            loadError = null
            decodedFullBitmap = null
            val bmp = withContext(Dispatchers.IO) {
                runCatching {
                    val bytes = VaultRepository.readMediaRange(
                        assetId = currentItem.id,
                        offset = 0L,
                        len = currentItem.totalBytes.toLong().coerceAtMost(64L * 1024 * 1024)
                    )
                    MediaImporter.decodeOrientedBitmap(bytes)?.asImageBitmap()
                }.onFailure { loadError = it.message }.getOrNull()
            }
            decodedFullBitmap = bmp
            loadingFull = false
        }
    }

    val exoPlayer = remember(currentItem.id, isVideo) {
        if (!isVideo) null
        else {
            val factory = VaultMediaDataSource.Factory()
            val mediaSource = ProgressiveMediaSource.Factory(factory)
                .createMediaSource(MediaItem.fromUri(Uri.parse("mvmedia://asset/${currentItem.id}")))
            ExoPlayer.Builder(context).build().apply {
                setMediaSource(mediaSource)
                prepare()
                playWhenReady = true
            }
        }
    }

    DisposableEffect(exoPlayer) {
        onDispose { exoPlayer?.release() }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            color = Color(0xFF05080F),
            modifier = Modifier.fillMaxSize()
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Top Overlay Bar
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFF0A101C))
                        .padding(horizontal = 8.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = Color.White)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            currentItem.name,
                            color = Color.White,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            "${formatKiB(currentItem.totalBytes.toLong())} • ${currentItem.chunkCount} чанк. • ${currentItem.mimeType}",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFF94A3B8)
                        )
                    }
                    IconButton(onClick = { onRequestMoveOrRename(currentItem) }) {
                        Icon(Icons.Default.DriveFileMove, contentDescription = "Переместить или переименовать", tint = Color.White)
                    }
                    IconButton(onClick = {
                        runCatching { exportLauncher.launch(currentItem.name) }
                            .onFailure { onExportResult("Не удалось открыть выбор сохранения: ${it.message}") }
                    }) {
                        Icon(Icons.Default.Download, contentDescription = "Экспорт копии", tint = Color.White)
                    }
                    IconButton(onClick = { confirmDelete = true }) {
                        Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = Color(0xFFFCA5A5))
                    }
                }

                // Content Stage
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentAlignment = Alignment.Center
                ) {
                    when {
                        exoPlayer != null -> {
                            AndroidView(
                                factory = { ctx ->
                                    PlayerView(ctx).apply {
                                        player = exoPlayer
                                        useController = true
                                    }
                                },
                                modifier = Modifier.fillMaxSize()
                            )
                        }
                        isImage -> {
                            val showBmp = decodedFullBitmap ?: ThumbnailCache.getOrDecode(
                                currentItem.id,
                                currentItem.microThumbB64
                            )
                            if (showBmp != null) {
                                Image(
                                    bitmap = showBmp,
                                    contentDescription = currentItem.name,
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .pointerInput(currentItem.id) {
                                            detectTransformGestures { _, pan, zoom, _ ->
                                                val nextZoom = (zoomScale * zoom).coerceIn(1f, 5f)
                                                zoomScale = nextZoom
                                                panOffset = if (nextZoom <= 1.02f) Offset.Zero else panOffset + pan
                                            }
                                        }
                                        .graphicsLayer(
                                            scaleX = zoomScale,
                                            scaleY = zoomScale,
                                            translationX = panOffset.x,
                                            translationY = panOffset.y
                                        )
                                )
                            }
                            if (loadingFull) {
                                CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                            }
                            loadError?.let { err ->
                                Text("Ошибка расшифровки: $err", color = Color(0xFFFCA5A5))
                            }
                        }
                        else -> {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.padding(24.dp)
                            ) {
                                Icon(
                                    Icons.Default.Description,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.secondary,
                                    modifier = Modifier.size(56.dp)
                                )
                                Text(currentItem.name, color = Color.White, fontWeight = FontWeight.Bold)
                                Text(
                                    "Файл зашифрован (${currentItem.chunkCount} чанков). Используйте кнопку «Скачать» для экспорта.",
                                    color = Color(0xFF94A3B8),
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }

                // Bottom Prev / Next Bar
                if (siblings.size > 1 && currentIndex >= 0) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(Color(0xFF0A101C))
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            enabled = currentIndex > 0,
                            onClick = { currentItem = siblings[currentIndex - 1] }
                        ) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null)
                            Spacer(Modifier.width(4.dp))
                            Text("Назад")
                        }
                        Text(
                            "${currentIndex + 1} / ${siblings.size}",
                            color = Color(0xFF94A3B8),
                            fontFamily = FontFamily.Monospace
                        )
                        OutlinedButton(
                            enabled = currentIndex < siblings.lastIndex,
                            onClick = { currentItem = siblings[currentIndex + 1] }
                        ) {
                            Text("Далее")
                            Spacer(Modifier.width(4.dp))
                            Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = null)
                        }
                    }
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Удалить из сейфа?") },
            text = { Text("Объект «${currentItem.name}» будет удалён из зашифрованной галереи MeshVault.") },
            confirmButton = {
                Button(onClick = {
                    confirmDelete = false
                    scope.launch {
                        runCatching {
                            VaultRepository.deleteMediaNode(currentItem.id)
                            onDeleted(currentItem.id)
                        }.onFailure { err ->
                            onExportResult("Ошибка удаления: ${err.message ?: err.javaClass.simpleName}")
                        }
                    }
                }) { Text("Удалить") }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text("Отмена") }
            }
        )
    }
}

@Composable
private fun MoveMediaNodeDialog(
    target: FfiMediaItem,
    allMedia: List<FfiMediaItem>,
    onDismiss: () -> Unit,
    onConfirmed: (newParentId: String?, newName: String?) -> Unit
) {
    var editedName by remember(target.id) { mutableStateOf(target.name) }
    var selectedParentId by remember(target.id) { mutableStateOf(target.parentId) }

    val validDestinations = remember(target.id, allMedia) {
        val blocked = HashSet<String>().apply { add(target.id) }
        var added = true
        while (added) {
            added = false
            for (item in allMedia) {
                val pid = item.parentId
                if (pid != null && pid in blocked && blocked.add(item.id)) {
                    added = true
                }
            }
        }
        allMedia.filter { it.kind == "Folder" && it.id !in blocked }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (target.kind == "Folder") "Изменить / перенести папку" else "Переименовать / перенести") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = editedName,
                    onValueChange = { editedName = it },
                    label = { Text("Название") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("Папка назначения:", style = MaterialTheme.typography.labelMedium)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = selectedParentId == null,
                        onClick = { selectedParentId = null },
                        label = { Text("/ Корень") }
                    )
                    validDestinations.forEach { folder ->
                        FilterChip(
                            selected = selectedParentId == folder.id,
                            onClick = { selectedParentId = folder.id },
                            label = { Text(folder.name, maxLines = 1) }
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = editedName.isNotBlank(),
                onClick = {
                    val clean = editedName.trim()
                    val nameArg = clean.takeIf { it != target.name }
                    onConfirmed(selectedParentId, nameArg)
                }
            ) { Text("Применить") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Отмена") }
        }
    )
}

private fun safeMaxPickItems(): Int {
    return runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU ||
            (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                android.os.ext.SdkExtensions.getExtensionVersion(Build.VERSION_CODES.R) >= 2)
        ) {
            MediaStore.getPickImagesMaxLimit().coerceAtLeast(2)
        } else {
            50
        }
    }.getOrDefault(50)
}

private fun formatKiB(bytes: Long): String {
    if (bytes < 1024L) return "$bytes Б"
    val kib = bytes / 1024.0
    if (kib < 1024.0) return String.format("%.1f КБ", kib)
    val mib = kib / 1024.0
    if (mib < 1024.0) return String.format("%.1f МБ", mib)
    return String.format("%.2f ГБ", mib / 1024.0)
}
