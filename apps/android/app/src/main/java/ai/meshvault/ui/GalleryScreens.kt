package ai.meshvault.ui

import android.net.Uri
import androidx.annotation.OptIn
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Photo
import androidx.compose.material.icons.filled.PlayCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import ai.meshvault.media.ThumbnailCache
import ai.meshvault.media.VaultMediaDataSource
import uniffi.meshvault_ffi.FfiMediaItem

@Composable
fun EncryptedGalleryTab(media: List<FfiMediaItem>) {
    var selected by remember { mutableStateOf<FfiMediaItem?>(null) }

    if (media.isEmpty()) {
        Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text("Encrypted Gallery Ready", fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text(
                "WorkManager incrementally deduplicates & encrypts DCIM photos and videos over Wi-Fi.",
                style = MaterialTheme.typography.bodySmall
            )
        }
        return
    }

    LazyVerticalGrid(
        columns = GridCells.Fixed(2),
        contentPadding = PaddingValues(vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        items(media, key = { it.id }) { item ->
            val thumbBitmap = remember(item.id, item.microThumbB64) {
                ThumbnailCache.getOrDecode(item.id, item.microThumbB64)
            }
            val isVideo = item.mimeType.startsWith("video/")

            Card(onClick = { selected = item }) {
                Column {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(145.dp)
                            .background(Color(0xFF0E1624)),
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
                                if (isVideo) Icons.Default.PlayCircle else Icons.Default.Photo,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.secondary
                            )
                        }

                        if (isVideo) {
                            Icon(
                                Icons.Default.PlayCircle,
                                contentDescription = "Play encrypted video",
                                tint = Color.White,
                                modifier = Modifier.align(Alignment.Center)
                            )
                        }
                    }

                    Column(Modifier.padding(10.dp)) {
                        Text(item.name, maxLines = 1, fontWeight = FontWeight.Medium)
                        Text(
                            "${formatKiB(item.totalBytes.toLong())} • ${item.chunkCount} MVCH chunks",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }

    selected?.let { item ->
        MediaInspectorAndPlayerDialog(item = item, onDismiss = { selected = null })
    }
}

@OptIn(UnstableApi::class)
@Composable
private fun MediaInspectorAndPlayerDialog(
    item: FfiMediaItem,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val isVideo = item.mimeType.startsWith("video/")
    var streamActive by remember { mutableStateOf(false) }

    val exoPlayer = remember(item.id, streamActive) {
        if (!isVideo || !streamActive) null
        else {
            val factory = VaultMediaDataSource.Factory()
            val mediaSource = ProgressiveMediaSource.Factory(factory)
                .createMediaSource(MediaItem.fromUri(Uri.parse("mvmedia://asset/${item.id}")))
            ExoPlayer.Builder(context).build().apply {
                setMediaSource(mediaSource)
                prepare()
                playWhenReady = true
            }
        }
    }

    DisposableEffect(exoPlayer) {
        onDispose {
            exoPlayer?.release()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(item.name) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("MIME: ${item.mimeType}", fontFamily = FontFamily.Monospace)
                Text(
                    "Encrypted Size: ${formatKiB(item.totalBytes.toLong())} across ${item.chunkCount} FastCDC MVCH chunks",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    "Streaming uses O(log N) byte-range chunk decryption — zero plaintext written to storage.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (exoPlayer != null) {
                    AndroidView(
                        factory = { ctx ->
                            PlayerView(ctx).apply {
                                player = exoPlayer
                                useController = true
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(220.dp)
                    )
                }
            }
        },
        confirmButton = {
            if (isVideo && !streamActive) {
                Button(onClick = { streamActive = true }) {
                    Text("Stream via Media3")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

private fun formatKiB(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kib = bytes / 1024.0
    if (kib < 1024.0) return String.format("%.1f KiB", kib)
    val mib = kib / 1024.0
    if (mib < 1024.0) return String.format("%.1f MiB", mib)
    return String.format("%.2f GiB", mib / 1024.0)
}
