package ai.meshvault.media

import android.graphics.BitmapFactory
import android.util.Base64
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap

/**
 * Bounded in-memory LRU cache for decrypted micro-thumbnails so scrolling thousands of
 * gallery items stays at a smooth 60fps with zero network or disk hits.
 */
object ThumbnailCache {

    private val cache = object : LruCache<String, ImageBitmap>(256) {}

    fun getOrDecode(assetId: String, dataUrl: String?): ImageBitmap? {
        cache.get(assetId)?.let { return it }
        if (dataUrl.isNullOrBlank()) return null
        val b64 = dataUrl.substringAfter("base64,", "")
        if (b64.isEmpty()) return null
        return runCatching {
            val bytes = Base64.decode(b64, Base64.DEFAULT)
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
            bmp.asImageBitmap().also { cache.put(assetId, it) }
        }.getOrNull()
    }

    fun clear() {
        cache.evictAll()
    }
}
