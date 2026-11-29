package ai.meshvault.qr

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.core.content.FileProvider
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.io.File
import java.net.URI
import java.net.URLDecoder

data class ParsedTotpUri(
    val secretBase32: String,
    val issuer: String?,
    val account: String?,
    val period: Long = 30L,
    val digits: Int = 6
)

/**
 * Pure-JVM `otpauth://totp/...` URI + raw Base32 parser for instant 2FA autofill after QR scan.
 */
object OtpAuthParser {
    private val BASE32_RE = Regex("^[A-Z2-7]+$")

    fun parse(raw: String): ParsedTotpUri? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        if (!trimmed.lowercase().startsWith("otpauth://totp/")) {
            val clean = trimmed.filter { !it.isWhitespace() && it != '-' && it != '=' }.uppercase()
            if (clean.length >= 8 && BASE32_RE.matches(clean)) {
                return ParsedTotpUri(secretBase32 = clean, issuer = null, account = null)
            }
            return null
        }

        return runCatching {
            val uri = URI(trimmed)
            val labelRaw = uri.path.orEmpty().removePrefix("/")
            val colonIdx = labelRaw.indexOf(':')
            var issuer = if (colonIdx >= 0) labelRaw.substring(0, colonIdx).trim().ifEmpty { null } else null
            val account = if (colonIdx >= 0) {
                labelRaw.substring(colonIdx + 1).trim().ifEmpty { null }
            } else {
                labelRaw.trim().ifEmpty { null }
            }

            val params = (uri.rawQuery ?: "")
                .split("&")
                .filter { it.isNotEmpty() }
                .associate { pair ->
                    val idx = pair.indexOf('=')
                    if (idx < 0) {
                        URLDecoder.decode(pair, "UTF-8").lowercase() to ""
                    } else {
                        URLDecoder.decode(pair.substring(0, idx), "UTF-8").lowercase() to
                            URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                    }
                }

            val cleanSecret = (params["secret"] ?: "")
                .filter { !it.isWhitespace() && it != '-' && it != '=' }
                .uppercase()
            if (cleanSecret.length < 8 || !BASE32_RE.matches(cleanSecret)) {
                return@runCatching null
            }

            val qIssuer = params["issuer"]?.trim()?.ifEmpty { null }
            if (qIssuer != null) issuer = qIssuer
            val period = params["period"]?.trim()?.toLongOrNull()?.takeIf { it > 0L } ?: 30L
            val digits = params["digits"]?.trim()?.toIntOrNull()?.takeIf { it in 6..8 } ?: 6

            ParsedTotpUri(
                secretBase32 = cleanSecret,
                issuer = issuer,
                account = account,
                period = period,
                digits = digits
            )
        }.getOrNull()
    }
}

object QrTools {

    fun createCaptureUri(context: Context): Pair<File, Uri> {
        val dir = File(context.cacheDir, "qr_capture").apply { mkdirs() }
        val file = File.createTempFile("qr_", ".jpg", dir)
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        return file to uri
    }

    fun decodeQrFromFile(file: File): String? {
        if (!file.exists()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.absolutePath, bounds)
        val sample = computeInSampleSize(bounds.outWidth, bounds.outHeight, 1600)
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bmp = BitmapFactory.decodeFile(file.absolutePath, opts) ?: return null
        return try {
            decodeQrFromBitmap(bmp)
        } finally {
            bmp.recycle()
        }
    }

    fun decodeQrFromUri(context: Context, uri: Uri): String? {
        val resolver = context.contentResolver
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        val sample = computeInSampleSize(bounds.outWidth, bounds.outHeight, 1600)
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bmp = resolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, opts)
        } ?: return null
        return try {
            decodeQrFromBitmap(bmp)
        } finally {
            bmp.recycle()
        }
    }

    fun decodeQrFromBitmap(bitmap: Bitmap): String? {
        val w = bitmap.width
        val h = bitmap.height
        if (w <= 0 || h <= 0) return null
        val pixels = IntArray(w * h)
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        return decodeQrFromArgbPixels(pixels, w, h)
    }

    fun decodeQrFromArgbPixels(pixels: IntArray, width: Int, height: Int): String? {
        val source = RGBLuminanceSource(width, height, pixels)
        val hints = mapOf(DecodeHintType.TRY_HARDER to true)
        val qrReader = QRCodeReader()
        runCatching { qrReader.decode(BinaryBitmap(HybridBinarizer(source)), hints)?.text }
            .getOrNull()?.let { return it }
        runCatching { qrReader.decode(BinaryBitmap(GlobalHistogramBinarizer(source)), hints)?.text }
            .getOrNull()?.let { return it }
        return runCatching {
            MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(source)), hints)?.text
        }.getOrNull()
    }

    private fun computeInSampleSize(width: Int, height: Int, maxDim: Int): Int {
        if (width <= 0 || height <= 0) return 1
        var sample = 1
        var w = width
        var h = height
        while (w / 2 >= maxDim && h / 2 >= maxDim) {
            sample *= 2
            w /= 2
            h /= 2
        }
        return sample
    }
}
