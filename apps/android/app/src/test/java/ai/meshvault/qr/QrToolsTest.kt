package ai.meshvault.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class QrToolsTest {

    @Test
    fun parsesOtpauthTotpUriAndBase32() {
        val parsed = OtpAuthParser.parse(
            "otpauth://totp/GitHub:knox%40meshvault.ai?secret=jbswy3dpehpk3pxp&issuer=GitHub&digits=6&period=30"
        )
        assertNotNull(parsed)
        assertEquals("JBSWY3DPEHPK3PXP", parsed?.secretBase32)
        assertEquals("GitHub", parsed?.issuer)
        assertEquals("knox@meshvault.ai", parsed?.account)
        assertEquals(6, parsed?.digits)
        assertEquals(30L, parsed?.period)

        val bare = OtpAuthParser.parse("jbsw-y3dp ehpk 3pxp")
        assertEquals("JBSWY3DPEHPK3PXP", bare?.secretBase32)

        assertNull(OtpAuthParser.parse("not-valid-secret!"))
    }

    @Test
    fun decodesDenseMvpairQrFromArgbPixels() {
        val payload =
            "mvpair://v1?vault=7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f&dev=cachyos-01&name=CachyOS&vk=" +
                "a1".repeat(32) + "&ep=192.168.1.50:47890"
        val size = 320
        val matrix = QRCodeWriter().encode(
            payload,
            BarcodeFormat.QR_CODE,
            size,
            size,
            mapOf(EncodeHintType.MARGIN to 2)
        )
        val pixels = IntArray(size * size)
        for (y in 0 until size) {
            for (x in 0 until size) {
                pixels[y * size + x] = if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            }
        }

        val decoded = QrTools.decodeQrFromArgbPixels(pixels, size, size)
        assertEquals(payload, decoded)
    }
}
