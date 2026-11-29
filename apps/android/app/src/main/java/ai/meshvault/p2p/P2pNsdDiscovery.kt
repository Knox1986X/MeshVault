package ai.meshvault.p2p

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

data class DiscoveredPeer(
    val serviceName: String,
    val host: String,
    val port: Int,
    val vaultIdHint: String?,
    val deviceNameHint: String?
)

/**
 * Android NsdManager (mDNS / DNS-SD) discovery & registration for `_meshvault._tcp.`
 * Discovers CachyOS PCs and other MeshVault devices on local Wi-Fi or phone hotspot
 * with serialized resolve queue (avoiding Android NsdManager FAILURE_ALREADY_ACTIVE).
 */
class P2pNsdDiscovery(context: Context) {

    companion object {
        const val SERVICE_TYPE = "_meshvault._tcp."
    }

    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val resolveQueue = Channel<NsdServiceInfo>(Channel.UNLIMITED)
    private val resolveMutex = Mutex()

    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    private val _peers = MutableStateFlow<List<DiscoveredPeer>>(emptyList())
    val peers: StateFlow<List<DiscoveredPeer>> = _peers.asStateFlow()

    private val _advertising = MutableStateFlow(false)
    val advertising: StateFlow<Boolean> = _advertising.asStateFlow()

    init {
        scope.launch {
            for (info in resolveQueue) {
                resolveOneSerialized(info)
            }
        }
    }

    fun startDiscovery() {
        if (discoveryListener != null) return

        runCatching {
            multicastLock = wifiManager.createMulticastLock("meshvault_nsd").apply {
                setReferenceCounted(false)
                acquire()
            }
        }

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stopDiscovery()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}

            override fun onServiceFound(service: NsdServiceInfo) {
                if (service.serviceType.contains("_meshvault")) {
                    resolveQueue.trySend(service)
                }
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                _peers.value = _peers.value.filterNot { it.serviceName == service.serviceName }
            }
        }

        discoveryListener = listener
        runCatching {
            nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    fun stopDiscovery() {
        discoveryListener?.let { listener ->
            runCatching { nsdManager.stopServiceDiscovery(listener) }
        }
        discoveryListener = null
        runCatching {
            if (multicastLock?.isHeld == true) multicastLock?.release()
        }
        multicastLock = null
    }

    fun registerService(deviceName: String, vaultIdPrefix: String, port: Int) {
        unregisterService()
        val info = NsdServiceInfo().apply {
            serviceName = "MeshVault-$deviceName-$vaultIdPrefix".take(60)
            serviceType = SERVICE_TYPE
            setPort(port)
            setAttribute("vault", vaultIdPrefix)
            setAttribute("dev", deviceName)
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(nsdServiceInfo: NsdServiceInfo) {
                _advertising.value = true
            }

            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                _advertising.value = false
            }

            override fun onServiceUnregistered(arg0: NsdServiceInfo) {
                _advertising.value = false
            }

            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        registrationListener = listener
        runCatching {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    fun unregisterService() {
        registrationListener?.let { listener ->
            runCatching { nsdManager.unregisterService(listener) }
        }
        registrationListener = null
        _advertising.value = false
    }

    @Suppress("DEPRECATION")
    private suspend fun resolveOneSerialized(service: NsdServiceInfo) {
        resolveMutex.withLock {
            val done = Channel<Unit>(1)
            nsdManager.resolveService(
                service,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        done.trySend(Unit)
                    }

                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val hostAddr = resolved.host?.hostAddress
                        if (!hostAddr.isNullOrBlank()) {
                            val peer = DiscoveredPeer(
                                serviceName = resolved.serviceName,
                                host = hostAddr,
                                port = resolved.port,
                                vaultIdHint = resolved.attributes["vault"]?.toString(Charsets.UTF_8),
                                deviceNameHint = resolved.attributes["dev"]?.toString(Charsets.UTF_8)
                            )
                            val updated = _peers.value
                                .filterNot { it.serviceName == peer.serviceName } + peer
                            _peers.value = updated
                        }
                        done.trySend(Unit)
                    }
                }
            )
            done.receive()
        }
    }
}
