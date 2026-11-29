package ai.meshvault.p2p

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class P2pPairingCodecTest {

    @Test
    fun pairingUriRoundTrip() {
        val vk = "a".repeat(64)
        val orig = P2pPairingPayload(
            vaultId = "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f",
            deviceId = "deadbeef-cafe-babe-1234-567890abcdef",
            deviceName = "CachyOS Workstation",
            verifyingKeyHex = vk,
            endpoint = "192.168.1.42:47890"
        )
        val encoded = P2pPairingCodec.encode(orig)
        val decoded = P2pPairingCodec.decode(encoded).getOrThrow()
        assertEquals(orig, decoded)
    }

    @Test
    fun symmetricSasMatchesBothPeers() {
        val vault = "7b9c1f2e-3a4b-5c6d-8e9f-0a1b2c3d4e5f"
        val vkAndroid = "11".repeat(32)
        val vkCachy = "ab".repeat(32)
        val sasOnAndroid = P2pPairingCodec.computeSasDigits(vault, vkAndroid, vkCachy)
        val sasOnCachy = P2pPairingCodec.computeSasDigits(vault, vkCachy, vkAndroid)
        assertEquals(sasOnAndroid, sasOnCachy)
        assertEquals(7, sasOnAndroid.length) // "XXX YYY"
    }

    @Test
    fun rejectsMalformedKey() {
        val bad = P2pPairingCodec.decode("mvpair://v1?vault=v&dev=d&vk=short&ep=1.2.3.4:1234")
        assertTrue(bad.isFailure)
    }
}
