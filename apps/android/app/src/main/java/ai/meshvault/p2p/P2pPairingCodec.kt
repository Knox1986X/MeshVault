package ai.meshvault.p2p

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest

data class P2pPairingPayload(
    val vaultId: String,
    val deviceId: String,
    val deviceName: String,
    val verifyingKeyHex: String,
    val endpoint: String
)

/**
 * Parses and builds `mvpair://v1?...` QR / deep-link pairing payloads and computes
 * deterministic 6-digit Short Authentication Strings (SAS) to prevent MITM on local Wi-Fi.
 * Pure JDK URL parsing allows deterministic JVM unit testing without Android framework stubs.
 */
object P2pPairingCodec {

    fun encode(payload: P2pPairingPayload): String {
        fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")
        return "mvpair://v1?" +
            "vault=${enc(payload.vaultId)}&" +
            "dev=${enc(payload.deviceId)}&" +
            "name=${enc(payload.deviceName)}&" +
            "vk=${enc(payload.verifyingKeyHex.lowercase())}&" +
            "ep=${enc(payload.endpoint)}"
    }

    fun decode(rawUri: String): Result<P2pPairingPayload> = runCatching {
        val uri = URI(rawUri.trim())
        require(uri.scheme == "mvpair" && uri.host == "v1") {
            "Invalid pairing scheme (expected mvpair://v1)"
        }
        val params = (uri.rawQuery ?: "")
            .split("&")
            .filter { it.isNotEmpty() }
            .associate { pair ->
                val idx = pair.indexOf('=')
                if (idx < 0) {
                    URLDecoder.decode(pair, "UTF-8") to ""
                } else {
                    URLDecoder.decode(pair.substring(0, idx), "UTF-8") to
                        URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                }
            }

        val vault = params["vault"]?.takeIf { it.isNotBlank() }
            ?: error("Missing vault id")
        val dev = params["dev"]?.takeIf { it.isNotBlank() }
            ?: error("Missing device id")
        val name = params["name"]?.takeIf { it.isNotBlank() } ?: "MeshVault Peer"
        val vk = params["vk"]?.lowercase()?.takeIf {
            it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' }
        } ?: error("Invalid Ed25519 verifying key hex")
        val ep = params["ep"]?.takeIf { it.contains(":") }
            ?: error("Missing host:port endpoint")

        P2pPairingPayload(
            vaultId = vault,
            deviceId = dev,
            deviceName = name,
            verifyingKeyHex = vk,
            endpoint = ep
        )
    }

    /**
     * Symmetric 6-digit Short Authentication String computed over vault_id + lexicographically
     * sorted Ed25519 verifying keys so both CachyOS and Android display identical SAS digits.
     */
    fun computeSasDigits(vaultId: String, vkHexA: String, vkHexB: String): String {
        val a = vkHexA.lowercase()
        val b = vkHexB.lowercase()
        val (first, second) = if (a <= b) a to b else b to a
        val digest = MessageDigest.getInstance("SHA-256").apply {
            update("MVP2P-SAS-V1:".toByteArray(Charsets.UTF_8))
            update(vaultId.lowercase().toByteArray(Charsets.UTF_8))
            update(":".toByteArray(Charsets.UTF_8))
            update(first.toByteArray(Charsets.UTF_8))
            update(":".toByteArray(Charsets.UTF_8))
            update(second.toByteArray(Charsets.UTF_8))
        }.digest()
        val num = ((digest[0].toInt() and 0x7F) shl 24) or
            ((digest[1].toInt() and 0xFF) shl 16) or
            ((digest[2].toInt() and 0xFF) shl 8) or
            (digest[3].toInt() and 0xFF)
        val six = (num % 1_000_000).toString().padStart(6, '0')
        return "${six.substring(0, 3)} ${six.substring(3, 6)}"
    }

    fun renderQrBitmap(content: String, sizePx: Int = 512): Bitmap {
        val hints = mapOf(EncodeHintType.MARGIN to 1)
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val pixels = IntArray(sizePx * sizePx)
        for (y in 0 until sizePx) {
            val rowOffset = y * sizePx
            for (x in 0 until sizePx) {
                pixels[rowOffset + x] = if (matrix[x, y]) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
        }
    }
}
