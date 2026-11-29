package ai.meshvault.p2p

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import ai.meshvault.data.VaultRepository
import java.net.Inet4Address

data class P2pSessionStatus(
    val listenerRunning: Boolean = false,
    val listeningPort: Int = 0,
    val localIp: String? = null,
    val lastSyncSummary: String? = null
)

/**
 * Coordinates direct encrypted LAN / Hotspot P2P sync between Android and CachyOS PC.
 * Uses Android NsdManager for discovery and Rust core (`meshvault-ffi`) for mutual Ed25519
 * + XChaCha20-Poly1305 encrypted snapshot & CAS chunk exchange.
 */
class P2pSyncManager(private val context: Context) {

    val discovery = P2pNsdDiscovery(context)

    private val _status = MutableStateFlow(P2pSessionStatus())
    val status: StateFlow<P2pSessionStatus> = _status.asStateFlow()

    fun startListenerAndDiscovery(port: Int = 47890) {
        val handle = VaultRepository.currentHandle() ?: return
        val startedPort = handle.startP2pListener(port.toUShort()).toInt()
        val info = handle.localPairingInfo()
        val vaultPrefix = info.vaultId.take(8)
        discovery.registerService(info.deviceName, vaultPrefix, startedPort)
        discovery.startDiscovery()
        _status.value = _status.value.copy(
            listenerRunning = true,
            listeningPort = startedPort,
            localIp = findLocalIpv4()
        )
    }

    fun stopAll() {
        discovery.unregisterService()
        discovery.stopDiscovery()
        VaultRepository.currentHandle()?.stopP2pListener()
        _status.value = _status.value.copy(listenerRunning = false, listeningPort = 0)
    }

    fun buildLocalPairingUri(): String? {
        val handle = VaultRepository.currentHandle() ?: return null
        val info = handle.localPairingInfo()
        val ip = _status.value.localIp ?: findLocalIpv4() ?: "0.0.0.0"
        val port = _status.value.listeningPort.takeIf { it > 0 } ?: 47890
        return P2pPairingCodec.encode(
            P2pPairingPayload(
                vaultId = info.vaultId,
                deviceId = info.deviceId,
                deviceName = info.deviceName,
                verifyingKeyHex = info.verifyingKeyHex,
                endpoint = "$ip:$port"
            )
        )
    }

    fun computeSasForPeer(peerVerifyingKeyHex: String): String? {
        val info = VaultRepository.currentHandle()?.localPairingInfo() ?: return null
        return P2pPairingCodec.computeSasDigits(
            vaultId = info.vaultId,
            vkHexA = info.verifyingKeyHex,
            vkHexB = peerVerifyingKeyHex
        )
    }

    suspend fun enrollAndSyncPeer(payload: P2pPairingPayload): String = withContext(Dispatchers.IO) {
        val handle = requireNotNull(VaultRepository.currentHandle()) { "Vault is locked" }
        handle.enrollTrustedDevice(
            deviceId = payload.deviceId,
            deviceName = payload.deviceName,
            verifyingKeyHex = payload.verifyingKeyHex
        )
        val (host, portStr) = payload.endpoint.split(":", limit = 2)
        val port = portStr.toUShort()
        val report = handle.syncWithP2pPeer(host, port, payload.verifyingKeyHex)
        val msg = "P2P Sync w/ ${payload.deviceName}: sent=${report.sentSnapshots}, " +
            "merged=${report.appliedRemoteSnapshots}, chunks=${report.transferredChunks}"
        _status.value = _status.value.copy(lastSyncSummary = msg)
        msg
    }

    suspend fun syncWithDiscoveredPeer(host: String, port: Int, expectedVkHex: String): String =
        withContext(Dispatchers.IO) {
            val handle = requireNotNull(VaultRepository.currentHandle()) { "Vault is locked" }
            val report = handle.syncWithP2pPeer(host, port.toUShort(), expectedVkHex)
            val msg = "P2P Sync ($host:$port): sent=${report.sentSnapshots}, " +
                "merged=${report.appliedRemoteSnapshots}, chunks=${report.transferredChunks}"
            _status.value = _status.value.copy(lastSyncSummary = msg)
            msg
        }

    private fun findLocalIpv4(): String? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val net = cm.activeNetwork ?: return null
        val props: LinkProperties = cm.getLinkProperties(net) ?: return null
        return props.linkAddresses
            .map { it.address }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { !it.isLoopbackAddress }
            ?.hostAddress
    }
}
