package diw.wallet.app.desktop

import diw.wallet.core.zk.native.bindings.BleCentralInterface
import diw.wallet.core.zk.native.bindings.BleEvent
import diw.wallet.core.zk.native.bindings.ZkException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.transport.BleCentralHal
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportFactory
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.mdoc.transport.createBleMdocTransport
import org.multipaz.util.UUID

/**
 * ISO/IEC 18013-5 transports on a computer. Bluetooth runs Multipaz's own central manager and transports over
 * [DesktopBleCentralHal], so only the modes where the computer is the GATT central exist: as reader, mdoc peripheral
 * server mode; as holder, mdoc central client mode. Every other connection method is Multipaz's default.
 */
class DesktopMdocTransportFactory(private val opener: () -> BleCentralInterface = { DesktopBluetooth.open() }) : MdocTransportFactory {
    override fun createTransport(connectionMethod: MdocConnectionMethod, role: MdocRole, options: MdocTransportOptions): MdocTransport {
        if (connectionMethod !is MdocConnectionMethod.Ble) return MdocTransportFactory.Default.createTransport(connectionMethod, role, options)
        require(supports(connectionMethod, role)) { "A computer is only the Bluetooth central in ISO/IEC 18013-5" }
        return createBleMdocTransport(
            connectionMethod = connectionMethod,
            role = role,
            options = options,
            centralHalFactory = { DesktopBleCentralHal(opener) },
            peripheralHalFactory = { throw UnsupportedOperationException("A computer is not a Bluetooth peripheral here") },
        )
    }

    companion object {
        /** Whether the computer can take [role] over [method]: GATT only (no L2CAP), and always as the central. */
        fun supports(method: MdocConnectionMethod.Ble, role: MdocRole): Boolean = when (role) {
            MdocRole.MDOC_READER -> method is MdocConnectionMethod.Ble.GattPeripheral
            MdocRole.MDOC -> method is MdocConnectionMethod.Ble.GattCentral
        }
    }
}

/**
 * Multipaz's GATT central hardware layer over the native library. Each call starts the native step on a worker and
 * answers through the callback; the steps run one at a time in the order Multipaz asks for them, and notifications
 * and the disconnection arrive from a reader started with the connection. L2CAP is not offered.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DesktopBleCentralHal(private val opener: () -> BleCentralInterface = { DesktopBluetooth.open() }) : BleCentralHal {
    private lateinit var callback: BleCentralHal.Callback
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))
    private val events = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var central: BleCentralInterface? = null

    @Volatile
    private var connected = false

    @Volatile
    private var closed = false
    private var service: String? = null
    private var scan: Job? = null

    override val isConnected: Boolean get() = connected

    override fun setCallback(callback: BleCentralHal.Callback) {
        this.callback = callback
    }

    private fun ble(): BleCentralInterface = central ?: throw IllegalStateException("Bluetooth is not open")

    private fun failure(e: Throwable): Throwable =
        if (e is ZkException) IllegalStateException("Bluetooth: " + DesktopBluetooth.detail(e), e) else e

    /** Runs [step] after the earlier ones; a failure goes to [onFailure], or to onError when it gives none. */
    private fun run(onFailure: ((Throwable) -> Unit)? = null, step: () -> Unit) {
        scope.launch {
            try {
                step()
            } catch (e: Exception) {
                if (closed) return@launch
                val error = failure(e)
                if (onFailure != null) onFailure(error) else callback.onError(error)
            }
        }
    }

    override fun waitForPowerOn() = run({ callback.onPowerOn(it) }) {
        if (central == null) central = opener()
        callback.onPowerOn(null)
    }

    override fun startScan(serviceUuid: UUID) {
        service = serviceUuid.toString()
        scan = scope.launch {
            try {
                DesktopBluetooth.scan(ble(), serviceUuid.toString())
                callback.onPeripheralDiscovered()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!closed) callback.onScanFailed(failure(e))
            }
        }
    }

    override fun stopScan() {
        scan?.cancel()
        scan = null
    }

    override fun onScanStoppedAfterDiscovery() {}

    override fun connectToPeripheral() = run({ callback.onDisconnected() }) {
        ble().connect(DesktopBluetooth.STEP_MS)
        connected = true
        val b = ble()
        events.launch { readEvents(b) }
        callback.onConnected()
    }

    /** Hands notifications and the disconnection to Multipaz until the link or this layer ends. */
    private fun readEvents(b: BleCentralInterface) {
        while (events.isActive && !closed) {
            when (val e = runCatching { b.nextEvent(250u) }.getOrNull() ?: continue) {
                is BleEvent.Disconnected -> {
                    connected = false
                    if (!closed) callback.onDisconnected()
                    return
                }
                is BleEvent.Notification -> callback.onCharacteristicChanged(UUID.fromString(e.characteristic), e.value)
            }
        }
    }

    // The platform stack negotiates the MTU itself; Multipaz takes the write size from what it settled on.
    override fun requestMtu(mtu: Int) = run({ callback.onMtuChanged(0, it) }) {
        callback.onMtuChanged(ble().mtu().toInt(), null)
    }

    override fun discoverServices(serviceUuid: UUID) = run({ callback.onServicesDiscovered(false, it) }) {
        service = serviceUuid.toString()
        val found = ble().discover(DesktopBluetooth.STEP_MS).any { DesktopBluetooth.same(it.service, serviceUuid.toString()) }
        callback.onServicesDiscovered(found, null)
    }

    override fun discoverCharacteristics(
        stateCharacteristicUuid: UUID,
        client2ServerCharacteristicUuid: UUID,
        server2ClientCharacteristicUuid: UUID,
        identCharacteristicUuid: UUID?,
        l2capCharacteristicUuid: UUID?,
    ) = run({ callback.onCharacteristicsDiscovered(null, false, it, false) }) {
        val service = service ?: throw IllegalStateException("No service")
        val list = ble().discover(DesktopBluetooth.STEP_MS).filter { DesktopBluetooth.same(it.service, service) }
        fun has(uuid: UUID) = list.any { DesktopBluetooth.same(it.uuid, uuid.toString()) }
        val missing = listOf(stateCharacteristicUuid, client2ServerCharacteristicUuid, server2ClientCharacteristicUuid).filterNot { has(it) }
        if (missing.isNotEmpty()) throw IllegalStateException("Characteristics not found: " + missing.joinToString())
        callback.onCharacteristicsDiscovered(ble().mtu().toInt() - 3, false, null, identCharacteristicUuid?.let { has(it) } == true)
    }

    override fun readCharacteristic(characteristicUuid: UUID) = run({ callback.onCharacteristicRead(characteristicUuid, null, it) }) {
        val value = ble().read(service!!, characteristicUuid.toString(), DesktopBluetooth.STEP_MS)
        callback.onCharacteristicRead(characteristicUuid, value, null)
    }

    override fun enableNotifications(characteristicUuid: UUID) = run({ callback.onDescriptorWrite(characteristicUuid, it) }) {
        ble().subscribe(service!!, characteristicUuid.toString(), DesktopBluetooth.STEP_MS)
        callback.onDescriptorWrite(characteristicUuid, null)
    }

    // ISO/IEC 18013-5 writes State and Client2Server without response.
    override fun writeCharacteristic(characteristicUuid: UUID, value: ByteArray) = run({ callback.onCharacteristicWrite(characteristicUuid, it) }) {
        ble().write(service!!, characteristicUuid.toString(), value, false, DesktopBluetooth.STEP_MS)
        callback.onCharacteristicWrite(characteristicUuid, null)
    }

    override fun connectL2cap(psm: Int) {
        callback.onL2capConnected(null, UnsupportedOperationException("L2CAP is not available on this computer"))
    }

    override fun closeConnectedL2capAttempt() {}

    override fun close() {
        if (closed) return
        closed = true
        connected = false
        scope.cancel()
        events.cancel()
        central?.let { b ->
            // Closing waits for the native stack; it must not hold up the caller's thread.
            Thread({
                runCatching { b.disconnect() }
                runCatching { DesktopBluetooth.release(b) }
            }, "diw-ble-close").apply { isDaemon = true }.start()
        }
        central = null
    }
}
