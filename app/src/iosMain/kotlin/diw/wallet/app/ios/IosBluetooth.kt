package diw.wallet.app.ios

import diw.wallet.app.BondsLinkCentral
import diw.wallet.app.BondsLinkPeripheral
import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.app.tr
import diw.wallet.core.profile.bonds.BondsLinkCollector
import diw.wallet.core.profile.bonds.BondsLinkTransport
import diw.wallet.core.profile.bonds.BondsOfflinePresentation
import diw.wallet.core.profile.bonds.BondsReception
import diw.wallet.core.profile.bonds.BondsTransportException
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ObjCSignatureOverride
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import platform.CoreBluetooth.CBATTErrorSuccess
import platform.CoreBluetooth.CBATTRequest
import platform.CoreBluetooth.CBAdvertisementDataServiceUUIDsKey
import platform.CoreBluetooth.CBAttributePermissionsReadable
import platform.CoreBluetooth.CBAttributePermissionsWriteable
import platform.CoreBluetooth.CBCentral
import platform.CoreBluetooth.CBCentralManager
import platform.CoreBluetooth.CBCentralManagerDelegateProtocol
import platform.CoreBluetooth.CBCharacteristic
import platform.CoreBluetooth.CBCharacteristicPropertyNotify
import platform.CoreBluetooth.CBCharacteristicPropertyWrite
import platform.CoreBluetooth.CBCharacteristicPropertyWriteWithoutResponse
import platform.CoreBluetooth.CBCharacteristicWriteWithResponse
import platform.CoreBluetooth.CBManagerStatePoweredOff
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBManagerStateResetting
import platform.CoreBluetooth.CBManagerStateUnauthorized
import platform.CoreBluetooth.CBManagerStateUnknown
import platform.CoreBluetooth.CBManagerStateUnsupported
import platform.CoreBluetooth.CBMutableCharacteristic
import platform.CoreBluetooth.CBMutableService
import platform.CoreBluetooth.CBPeripheral
import platform.CoreBluetooth.CBPeripheralDelegateProtocol
import platform.CoreBluetooth.CBPeripheralManager
import platform.CoreBluetooth.CBPeripheralManagerDelegateProtocol
import platform.CoreBluetooth.CBService
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSError
import platform.Foundation.NSNumber
import platform.darwin.NSObject
import platform.darwin.dispatch_get_main_queue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Bluetooth on iOS through CoreBluetooth: the state checks for the proximity transports (Multipaz's own CoreBluetooth
 * transports carry ISO/IEC 18013-5) and both sides of the Bonds link. Every manager runs its delegate on the main
 * queue, so the coroutines here run on the main dispatcher too.
 */
@OptIn(ExperimentalForeignApi::class)
internal object IosBluetooth {
    private val STATE_TIMEOUT = 5.seconds

    /** Why Bluetooth cannot be used in [state], or null when it is on; [peripheral] for a role that advertises. */
    fun reason(state: Long, peripheral: Boolean): String? = when (state) {
        CBManagerStatePoweredOn -> null
        CBManagerStatePoweredOff -> tr(Res.string.ble_off)
        CBManagerStateUnauthorized -> tr(Res.string.ble_permission_retry)
        CBManagerStateUnsupported -> if (peripheral) tr(Res.string.blep_no_peripheral) else tr(Res.string.ble_none)
        else -> tr(Res.string.ble_none)
    }

    private fun settled(state: Long) = state != CBManagerStateUnknown && state != CBManagerStateResetting

    /**
     * A Core Bluetooth manager holds its delegate weakly, and a suspended coroutine keeps only the locals it reads
     * later; calling this after the last suspension keeps [delegate] reachable until then.
     */
    fun retain(delegate: Any) {
        delegate.hashCode()
    }

    /** Waits until [current] reports a settled state; the first manager of the app also asks for the permission. */
    suspend fun awaitState(states: Channel<Long>, current: () -> Long): Long {
        if (settled(current())) return current()
        return withTimeoutOrNull(STATE_TIMEOUT) {
            var s = current()
            while (!settled(s)) s = states.receive()
            s
        } ?: current()
    }

    /** The state as a central sees it: the proximity check for both roles of ISO/IEC 18013-5. */
    suspend fun centralReason(): String? = withContext(Dispatchers.Main) {
        val states = Channel<Long>(Channel.UNLIMITED)
        val delegate = StateDelegate(states)
        val manager = CBCentralManager(delegate, dispatch_get_main_queue())
        try {
            reason(awaitState(states) { manager.state }, peripheral = false)
        } finally {
            manager.delegate = null
            retain(delegate)
            states.close()
        }
    }

    private class StateDelegate(private val states: Channel<Long>) : NSObject(), CBCentralManagerDelegateProtocol {
        override fun centralManagerDidUpdateState(central: CBCentralManager) {
            states.trySend(central.state)
        }
    }

    fun uuid(s: String): CBUUID = CBUUID.UUIDWithString(s)

    fun same(a: CBUUID, b: String): Boolean = a.UUIDString.equals(b, ignoreCase = true)

    fun code(error: NSError?): String = error?.code?.toString() ?: "-"
}

/**
 * Bonds BLE link on iOS: a GATT service with the verifier's one-time UUID, advertised while the app is in front. When
 * the verifier subscribes to the frames characteristic, the frames (sized to what the central can take in one
 * notification) are notified one after another; the verifier writes 0x01 to the state characteristic when it has the
 * payload and, for a nearby age proof, its framed verdict to the reply characteristic.
 */
@OptIn(ExperimentalForeignApi::class)
class IosBondsLink : BondsLinkPeripheral {
    private sealed interface Event {
        data class State(val state: Long) : Event
        data class ServiceAdded(val error: NSError?) : Event
        data class Advertising(val error: NSError?) : Event
        class Subscribed(val central: CBCentral) : Event
        class Unsubscribed(val central: CBCentral) : Event
        data object Ready : Event
        data object Received : Event
        data object Hello : Event
        class Reply(val frame: ByteArray) : Event
    }

    private class Delegate(
        private val events: Channel<Event>,
        private val state: CBMutableCharacteristic,
        private val reply: CBMutableCharacteristic,
    ) : NSObject(), CBPeripheralManagerDelegateProtocol {
        override fun peripheralManagerDidUpdateState(peripheral: CBPeripheralManager) {
            events.trySend(Event.State(peripheral.state))
        }

        override fun peripheralManager(peripheral: CBPeripheralManager, didAddService: CBService, error: NSError?) {
            events.trySend(Event.ServiceAdded(error))
        }

        override fun peripheralManagerDidStartAdvertising(peripheral: CBPeripheralManager, error: NSError?) {
            events.trySend(Event.Advertising(error))
        }

        @ObjCSignatureOverride
        override fun peripheralManager(peripheral: CBPeripheralManager, central: CBCentral, didSubscribeToCharacteristic: CBCharacteristic) {
            if (IosBluetooth.same(didSubscribeToCharacteristic.UUID, BondsLinkTransport.FRAMES_CHARACTERISTIC)) events.trySend(Event.Subscribed(central))
        }

        @ObjCSignatureOverride
        override fun peripheralManager(peripheral: CBPeripheralManager, central: CBCentral, didUnsubscribeFromCharacteristic: CBCharacteristic) {
            if (IosBluetooth.same(didUnsubscribeFromCharacteristic.UUID, BondsLinkTransport.FRAMES_CHARACTERISTIC)) events.trySend(Event.Unsubscribed(central))
        }

        override fun peripheralManagerIsReadyToUpdateSubscribers(peripheral: CBPeripheralManager) {
            events.trySend(Event.Ready)
        }

        override fun peripheralManager(peripheral: CBPeripheralManager, didReceiveWriteRequests: List<*>) {
            val requests = didReceiveWriteRequests.filterIsInstance<CBATTRequest>()
            val first = requests.firstOrNull() ?: return
            // One answer for the whole batch; a long write arrives as several requests with growing offsets.
            peripheral.respondToRequest(first, CBATTErrorSuccess)
            val byCharacteristic = requests.groupBy { it.characteristic.UUID.UUIDString.uppercase() }
            for ((id, parts) in byCharacteristic) {
                val value = parts.sortedBy { it.offset }.fold(ByteArray(0)) { acc, r -> acc + (r.value?.toByteArray() ?: ByteArray(0)) }
                if (value.isEmpty()) continue
                when (id) {
                    state.UUID.UUIDString.uppercase() -> if (value[0] == BondsLinkTransport.RECEIVED) events.trySend(Event.Received)
                    reply.UUID.UUIDString.uppercase() -> when {
                        value.size > BondsLinkTransport.REPLY_MAX_PAYLOAD + BondsLinkTransport.HEADER_BYTES -> {}
                        value.size == 1 && value[0] == BondsLinkTransport.REPLY_HELLO -> events.trySend(Event.Hello)
                        else -> events.trySend(Event.Reply(value))
                    }
                }
            }
        }

        override fun peripheralManager(peripheral: CBPeripheralManager, didReceiveReadRequest: CBATTRequest) {
            peripheral.respondToRequest(didReceiveReadRequest, CBATTErrorSuccess)
        }
    }

    override suspend fun unavailableReason(): String? = withContext(Dispatchers.Main) {
        val events = Channel<Event>(Channel.UNLIMITED)
        val delegate = StateOnly(events)
        val manager = CBPeripheralManager(delegate, dispatch_get_main_queue())
        try {
            IosBluetooth.reason(waitState(events, manager), peripheral = true)
        } finally {
            manager.delegate = null
            IosBluetooth.retain(delegate)
            events.close()
        }
    }

    private class StateOnly(private val events: Channel<Event>) : NSObject(), CBPeripheralManagerDelegateProtocol {
        override fun peripheralManagerDidUpdateState(peripheral: CBPeripheralManager) {
            events.trySend(Event.State(peripheral.state))
        }
    }

    /** Waits for the manager's first settled state from the delegate's events. */
    private suspend fun waitState(events: Channel<Event>, manager: CBPeripheralManager): Long = withTimeoutOrNull(STATE_TIMEOUT) {
        var s = manager.state
        while (s == CBManagerStateUnknown || s == CBManagerStateResetting) {
            val e = events.receive()
            if (e is Event.State) s = e.state
        }
        s
    } ?: manager.state

    override suspend fun send(serviceUuid: String, presentationJws: String, onProgress: (String) -> Unit): Boolean =
        serve(serviceUuid, { BondsOfflinePresentation.linkFrames(presentationJws, it) }, awaitReply = false, onProgress) != null

    override suspend fun exchange(serviceUuid: String, payload: ByteArray, onProgress: (String) -> Unit): ByteArray? =
        serve(serviceUuid, { BondsLinkTransport.frames(payload, it) }, awaitReply = true, onProgress)

    private suspend fun serve(
        serviceUuid: String,
        chunks: (Int) -> List<ByteArray>,
        awaitReply: Boolean,
        onProgress: (String) -> Unit,
    ): ByteArray? = withContext(Dispatchers.Main) {
        val events = Channel<Event>(Channel.UNLIMITED)
        val frames = CBMutableCharacteristic(IosBluetooth.uuid(BondsLinkTransport.FRAMES_CHARACTERISTIC), CBCharacteristicPropertyNotify, null, CBAttributePermissionsReadable)
        val state = CBMutableCharacteristic(
            IosBluetooth.uuid(BondsLinkTransport.STATE_CHARACTERISTIC),
            CBCharacteristicPropertyWrite or CBCharacteristicPropertyWriteWithoutResponse, null, CBAttributePermissionsWriteable,
        )
        val reply = CBMutableCharacteristic(IosBluetooth.uuid(BondsLinkTransport.REPLY_CHARACTERISTIC), CBCharacteristicPropertyWrite, null, CBAttributePermissionsWriteable)
        val delegate = Delegate(events, state, reply)
        val manager = CBPeripheralManager(delegate, dispatch_get_main_queue())
        try {
            val s = waitState(events, manager)
            IosBluetooth.reason(s, peripheral = true)?.let { onProgress(it); return@withContext null }
            val service = CBMutableService(IosBluetooth.uuid(serviceUuid), true)
            service.setCharacteristics(listOf(frames, state, reply))
            manager.addService(service)
            // Advertising before the service is added lets a fast verifier find an empty server.
            val added = withTimeoutOrNull(SERVICE_TIMEOUT) {
                var result: Event.ServiceAdded? = null
                while (result == null) result = events.receive() as? Event.ServiceAdded
                result
            }
            if (added == null) { onProgress(tr(Res.string.blep_service_timeout)); return@withContext null }
            added.error?.let { onProgress(tr(Res.string.blep_service_status, IosBluetooth.code(it))); return@withContext null }
            manager.startAdvertising(mapOf<Any?, Any?>(CBAdvertisementDataServiceUUIDsKey to listOf(IosBluetooth.uuid(serviceUuid))))
            withTimeoutOrNull(if (awaitReply) EXCHANGE_TIMEOUT else SEND_TIMEOUT) {
                drive(manager, frames, events, chunks, awaitReply, onProgress)
            }
        } finally {
            runCatching { manager.stopAdvertising() }
            runCatching { manager.removeAllServices() }
            manager.delegate = null
            IosBluetooth.retain(delegate)
            events.close()
        }
    }

    private suspend fun drive(
        manager: CBPeripheralManager,
        frames: CBMutableCharacteristic,
        events: Channel<Event>,
        chunksFor: (Int) -> List<ByteArray>,
        awaitReply: Boolean,
        onProgress: (String) -> Unit,
    ): ByteArray? {
        var central: CBCentral? = null
        // Our verifier announces its verdict before it subscribes.
        var hello = false
        while (central == null) {
            when (val e = events.receive()) {
                Event.Hello -> hello = true
                is Event.Subscribed -> central = e.central
                is Event.Advertising -> e.error?.let { onProgress(tr(Res.string.blep_advertise_failed, IosBluetooth.code(it))); return null }
                else -> {}
            }
        }
        // The MTU exchange may still be under way right after the subscription.
        delay(MTU_GRACE)
        val replies = BondsLinkCollector(BondsLinkTransport.REPLY_MAX_PAYLOAD)
        var received = false
        var done = false
        var result: ByteArray? = null
        fun settle(e: Event) {
            when (e) {
                Event.Hello -> hello = true
                Event.Received -> {
                    received = true
                    if (awaitReply && hello) onProgress(tr(Res.string.blep_received)) else { done = true; result = ByteArray(0) }
                }
                is Event.Reply -> if (awaitReply) {
                    val r = runCatching { replies.accept(e.frame) }.getOrNull()
                    if (r is BondsReception.Completed) { done = true; result = r.payload }
                }
                is Event.Unsubscribed -> if (e.central == central) {
                    // iOS reports no disconnects to a peripheral; the verifier leaving ends its subscription.
                    if (!received) onProgress(tr(Res.string.blep_disconnected))
                    done = true
                    if (received) result = ByteArray(0)
                }
                else -> {}
            }
        }
        val size = central.maximumUpdateValueLength.toInt().coerceIn(MIN_NOTIFICATION, MAX_NOTIFICATION)
        val chunks = chunksFor(size)
        for ((i, chunk) in chunks.withIndex()) {
            onProgress(tr(Res.string.blep_sending, i + 1, chunks.size))
            val data = chunk.toNSData()
            // updateValue returns false while the transmit queue is full; the manager says when it has room again.
            while (!manager.updateValue(data, frames, listOf(central))) {
                while (true) {
                    val e = withTimeoutOrNull(QUEUE_TIMEOUT) { events.receive() } ?: run { onProgress(tr(Res.string.blep_send_failed)); return null }
                    if (e == Event.Ready) break
                    settle(e)
                    if (done) return result
                }
            }
            while (true) settle(events.tryReceive().getOrNull() ?: break)
            if (done) return result
        }
        onProgress(if (awaitReply) tr(Res.string.blep_wait_result) else tr(Res.string.blep_wait_ack))
        while (!done) settle(events.receive())
        return result
    }

    companion object {
        private const val MIN_NOTIFICATION = 20
        private const val MAX_NOTIFICATION = 512
        private val MTU_GRACE = 500.milliseconds
        private val STATE_TIMEOUT = 5.seconds
        private val SERVICE_TIMEOUT = 5.seconds
        private val QUEUE_TIMEOUT = 10.seconds
        private val SEND_TIMEOUT = 2.minutes

        /** The verifier also checks the proofs before it replies. */
        private val EXCHANGE_TIMEOUT = 4.minutes
    }
}

/**
 * The verifier side of the Bonds BLE link on iOS: scans for the holder advertising the request's one-time service,
 * connects, subscribes to the frames, writes "received" and then, to a holder that can take it (not Bonds), the framed
 * reply. Up to [ATTEMPTS] connections are tried, since a phone that is still proving or a dropped link is common.
 */
@OptIn(ExperimentalForeignApi::class)
class IosBondsLinkCentral : BondsLinkCentral {
    private sealed interface Event {
        data class State(val state: Long) : Event
        class Found(val peripheral: CBPeripheral) : Event
        data object Connected : Event
        class ConnectFailed(val error: NSError?) : Event
        class Disconnected(val error: NSError?) : Event
        class Discovered(val error: NSError?) : Event
        class CharacteristicsFound(val error: NSError?) : Event
        class Subscribed(val error: NSError?) : Event
        class Written(val error: NSError?) : Event
        class Frame(val value: ByteArray) : Event
    }

    private class Delegate(private val events: Channel<Event>) : NSObject(), CBCentralManagerDelegateProtocol, CBPeripheralDelegateProtocol {
        override fun centralManagerDidUpdateState(central: CBCentralManager) {
            events.trySend(Event.State(central.state))
        }

        override fun centralManager(central: CBCentralManager, didDiscoverPeripheral: CBPeripheral, advertisementData: Map<Any?, *>, RSSI: NSNumber) {
            events.trySend(Event.Found(didDiscoverPeripheral))
        }

        override fun centralManager(central: CBCentralManager, didConnectPeripheral: CBPeripheral) {
            events.trySend(Event.Connected)
        }

        @ObjCSignatureOverride
        override fun centralManager(central: CBCentralManager, didFailToConnectPeripheral: CBPeripheral, error: NSError?) {
            events.trySend(Event.ConnectFailed(error))
        }

        @ObjCSignatureOverride
        override fun centralManager(central: CBCentralManager, didDisconnectPeripheral: CBPeripheral, error: NSError?) {
            events.trySend(Event.Disconnected(error))
        }

        override fun peripheral(peripheral: CBPeripheral, didDiscoverServices: NSError?) {
            events.trySend(Event.Discovered(didDiscoverServices))
        }

        @ObjCSignatureOverride
        override fun peripheral(peripheral: CBPeripheral, didDiscoverCharacteristicsForService: CBService, error: NSError?) {
            events.trySend(Event.CharacteristicsFound(error))
        }

        @ObjCSignatureOverride
        override fun peripheral(peripheral: CBPeripheral, didUpdateValueForCharacteristic: CBCharacteristic, error: NSError?) {
            if (error != null) return
            if (!IosBluetooth.same(didUpdateValueForCharacteristic.UUID, BondsLinkTransport.FRAMES_CHARACTERISTIC)) return
            didUpdateValueForCharacteristic.value?.let { events.trySend(Event.Frame(it.toByteArray())) }
        }

        @ObjCSignatureOverride
        override fun peripheral(peripheral: CBPeripheral, didWriteValueForCharacteristic: CBCharacteristic, error: NSError?) {
            events.trySend(Event.Written(error))
        }

        @ObjCSignatureOverride
        override fun peripheral(peripheral: CBPeripheral, didUpdateNotificationStateForCharacteristic: CBCharacteristic, error: NSError?) {
            events.trySend(Event.Subscribed(error))
        }
    }

    /** The link dropped or a step failed; another connection may still succeed. */
    private class Dropped(message: String) : Exception(message)

    override suspend fun unavailableReason(): String? = IosBluetooth.centralReason()

    override suspend fun receive(
        serviceUuid: String,
        maxPayload: Int,
        onProgress: (String) -> Unit,
        answer: (suspend (ByteArray) -> ByteArray)?,
    ): ByteArray = withContext(Dispatchers.Main) {
        val events = Channel<Event>(Channel.UNLIMITED)
        val delegate = Delegate(events)
        val manager = CBCentralManager(delegate, dispatch_get_main_queue())
        try {
            val state = withTimeoutOrNull(STEP_TIMEOUT) {
                var s = manager.state
                while (s == CBManagerStateUnknown || s == CBManagerStateResetting) (events.receive() as? Event.State)?.let { s = it.state }
                s
            } ?: manager.state
            IosBluetooth.reason(state, peripheral = false)?.let { throw BondsTransportException(it) }
            val service = IosBluetooth.uuid(serviceUuid)
            var last: String? = null
            repeat(ATTEMPTS) {
                var peripheral: CBPeripheral? = null
                try {
                    onProgress(if (last == null) tr(Res.string.blec_waiting) else tr(Res.string.blec_searching_again, last))
                    manager.scanForPeripheralsWithServices(listOf(service), null)
                    val found = await(events, null) { (it as? Event.Found)?.peripheral }
                    manager.stopScan()
                    peripheral = found
                    found.delegate = delegate
                    onProgress(tr(Res.string.blec_found))
                    manager.connectPeripheral(found, null)
                    return@withContext exchange(found, events, service, maxPayload, onProgress, answer)
                } catch (e: Dropped) {
                    last = e.message
                } finally {
                    runCatching { manager.stopScan() }
                    peripheral?.let { p -> runCatching { manager.cancelPeripheralConnection(p) }; p.delegate = null }
                    // Events of this attempt must not reach the next one.
                    while (events.tryReceive().isSuccess) Unit
                }
            }
            throw BondsTransportException(tr(Res.string.blec_keeps_dropping, last))
        } finally {
            manager.delegate = null
            IosBluetooth.retain(delegate)
            events.close()
        }
    }

    private suspend fun exchange(
        peripheral: CBPeripheral,
        events: Channel<Event>,
        service: CBUUID,
        maxPayload: Int,
        onProgress: (String) -> Unit,
        answer: (suspend (ByteArray) -> ByteArray)?,
    ): ByteArray {
        await(events, STEP_TIMEOUT) {
            when (it) {
                Event.Connected -> true
                is Event.ConnectFailed -> throw Dropped(tr(Res.string.blec_connect_failed, IosBluetooth.code(it.error)))
                else -> null
            }
        }
        peripheral.discoverServices(listOf(service))
        await(events, STEP_TIMEOUT) { (it as? Event.Discovered)?.let { d -> d.error?.let { e -> throw Dropped(tr(Res.string.blec_services_failed, IosBluetooth.code(e))) } ?: true } }
        val s = peripheral.services?.filterIsInstance<CBService>()?.firstOrNull { IosBluetooth.same(it.UUID, service.UUIDString) }
            ?: throw Dropped(tr(Res.string.blec_no_service))
        peripheral.discoverCharacteristics(null, s)
        await(events, STEP_TIMEOUT) { (it as? Event.CharacteristicsFound)?.let { d -> d.error?.let { e -> throw Dropped(tr(Res.string.blec_services_failed, IosBluetooth.code(e))) } ?: true } }
        val characteristics = s.characteristics?.filterIsInstance<CBCharacteristic>().orEmpty()
        fun find(id: String) = characteristics.firstOrNull { IosBluetooth.same(it.UUID, id) }
        val frames = find(BondsLinkTransport.FRAMES_CHARACTERISTIC)
        val state = find(BondsLinkTransport.STATE_CHARACTERISTIC)
        val reply = answer?.let { find(BondsLinkTransport.REPLY_CHARACTERISTIC) }
        if (frames == null || state == null) throw BondsTransportException(tr(Res.string.blec_not_bonds))
        if (frames.properties and CBCharacteristicPropertyNotify == 0uL) throw BondsTransportException(tr(Res.string.blec_no_notify))
        // A holder with the reply characteristic (this wallet) is told a verdict follows; Bonds has none.
        reply?.let { write(peripheral, events, it, byteArrayOf(BondsLinkTransport.REPLY_HELLO)) }
        peripheral.setNotifyValue(true, frames)
        await(events, STEP_TIMEOUT) { (it as? Event.Subscribed)?.let { d -> d.error?.let { e -> throw Dropped(tr(Res.string.blec_subscribe_failed, IosBluetooth.code(e))) } ?: true } }

        val collector = BondsLinkCollector(maxPayload, BondsLinkTransport.AGE_MAX_CHUNKS)
        val payload = await(events, FRAME_TIMEOUT) {
            (it as? Event.Frame)?.let { f ->
                when (val r = collector.accept(f.value)) {
                    is BondsReception.Completed -> r.payload
                    is BondsReception.Accepted -> { onProgress(tr(Res.string.blec_receiving, r.received, r.total)); null }
                    is BondsReception.Duplicate -> null
                }
            }
        }
        write(peripheral, events, state, byteArrayOf(BondsLinkTransport.RECEIVED))
        if (answer == null) return payload
        onProgress(tr(Res.string.blec_received))
        val verdict = answer(payload)
        if (reply != null) {
            // The verdict is a courtesy to the holder: this device already has the result, so a lost link is no failure.
            try {
                val size = peripheral.maximumWriteValueLengthForType(CBCharacteristicWriteWithResponse).toInt().coerceAtLeast(20)
                for (frame in BondsLinkTransport.frames(verdict, size, BondsLinkTransport.REPLY_MAX_PAYLOAD)) write(peripheral, events, reply, frame)
                delay(300.milliseconds)
            } catch (_: Dropped) {
            } catch (_: BondsTransportException) {
            }
        }
        return payload
    }

    /** Receives events until [pick] returns a value; a disconnect is [Dropped], silence for [timeout] (when given) as well. */
    private suspend fun <T : Any> await(events: Channel<Event>, timeout: Duration?, pick: (Event) -> T?): T {
        while (true) {
            val e = if (timeout == null) events.receive() else withTimeoutOrNull(timeout) { events.receive() } ?: throw Dropped(tr(Res.string.blec_no_answer))
            if (e is Event.Disconnected) throw Dropped(tr(Res.string.blec_dropped, IosBluetooth.code(e.error)))
            pick(e)?.let { return it }
        }
    }

    private suspend fun write(peripheral: CBPeripheral, events: Channel<Event>, c: CBCharacteristic, value: ByteArray) {
        peripheral.writeValue(value.toNSData(), c, CBCharacteristicWriteWithResponse)
        await(events, STEP_TIMEOUT) { (it as? Event.Written)?.let { w -> w.error?.let { e -> throw Dropped(tr(Res.string.blec_write_status, IosBluetooth.code(e))) } ?: true } }
    }

    companion object {
        private const val ATTEMPTS = 3
        private val STEP_TIMEOUT = 10.seconds
        private val FRAME_TIMEOUT = 20.seconds
    }
}
