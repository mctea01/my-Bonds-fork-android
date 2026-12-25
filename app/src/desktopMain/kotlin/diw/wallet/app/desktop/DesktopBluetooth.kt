package diw.wallet.app.desktop

import diw.wallet.app.BondsLinkCentral
import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.app.tr
import diw.wallet.core.profile.bonds.BondsLinkCollector
import diw.wallet.core.profile.bonds.BondsLinkTransport
import diw.wallet.core.profile.bonds.BondsReception
import diw.wallet.core.profile.bonds.BondsTransportException
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.BleAdapterState
import diw.wallet.core.zk.native.bindings.BleCentral
import diw.wallet.core.zk.native.bindings.BleCentralInterface
import diw.wallet.core.zk.native.bindings.BleEvent
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.bleCentralOpen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Bluetooth Low Energy on the computer through the native library (btleplug: BlueZ on Linux, WinRT on Windows,
 * CoreBluetooth on macOS). The computer is only ever the GATT central: the verifier side of the Bonds link, and in
 * ISO/IEC 18013-5 the reader of an mdoc peripheral server or the holder connecting to a reader peripheral.
 */
internal object DesktopBluetooth {
    /**
     * macOS stops a process that touches CoreBluetooth without NSBluetoothAlwaysUsageDescription in its bundle, which a
     * plain `java -jar` does not have; there Bluetooth is only used when this system property is true (an app bundle
     * that declares the key).
     */
    const val MACOS_PROPERTY = "diw.bluetooth.macos"

    private val macBlocked: Boolean
        get() = System.getProperty("os.name").orEmpty().startsWith("Mac") && System.getProperty(MACOS_PROPERTY) != "true"

    /** Opens the first adapter; the exception says why it cannot be used. */
    fun open(): BleCentral {
        if (macBlocked || !ZkNative.ensureLoaded()) throw BondsTransportException(tr(Res.string.ble_none))
        val central = try {
            bleCentralOpen()
        } catch (e: ZkException.Unsupported) {
            throw BondsTransportException(if (e.reason == "permission") tr(Res.string.blec_scan_failed, e.reason) else tr(Res.string.ble_none))
        } catch (e: ZkException) {
            throw BondsTransportException(tr(Res.string.blec_scan_failed, detail(e)))
        } catch (_: LinkageError) {
            throw BondsTransportException(tr(Res.string.ble_none))
        }
        if (central.state() == BleAdapterState.POWERED_OFF) {
            central.close()
            throw BondsTransportException(tr(Res.string.ble_off))
        }
        return central
    }

    /** Null when Bluetooth can be used now, otherwise why not. */
    suspend fun unavailableReason(): String? = withContext(Dispatchers.IO) {
        try {
            open().close()
            null
        } catch (e: BondsTransportException) {
            e.message
        }
    }

    /** A short reason for a failed call, for the progress and error lines. */
    fun detail(e: Exception): String = when (e) {
        is ZkException.InvalidInput -> e.reason.removePrefix("ble: ")
        is ZkException.ResourceExhausted -> e.reason
        is ZkException.Unsupported -> e.reason
        else -> e.message ?: e.javaClass.simpleName
    }

    /**
     * Scans for a peripheral advertising [service] until one is found; the native scan runs in short steps so that a
     * cancelled coroutine stops it.
     */
    suspend fun scan(central: BleCentralInterface, service: String) {
        try {
            while (true) {
                coroutineContext.ensureActive()
                if (central.scan(service, SCAN_STEP_MS)) return
            }
        } finally {
            central.stopScan()
        }
    }

    /** The next notification or disconnection, waiting at most [timeout] (null: until cancelled). */
    suspend fun nextEvent(central: BleCentralInterface, timeout: Duration?): BleEvent? {
        val deadline = timeout?.let { System.nanoTime() + it.inWholeNanoseconds }
        while (true) {
            coroutineContext.ensureActive()
            central.nextEvent(EVENT_STEP_MS)?.let { return it }
            if (deadline != null && System.nanoTime() >= deadline) return null
        }
    }

    fun same(a: String, b: String) = a.equals(b, ignoreCase = true)

    /** Lets the native central go; a test's stand-in has nothing to free. */
    fun release(central: BleCentralInterface) {
        (central as? AutoCloseable)?.close()
    }

    private const val SCAN_STEP_MS = 500u
    private const val EVENT_STEP_MS = 250u
    const val STEP_MS = 10_000u
}

/**
 * The verifier side of the Bonds BLE link on a computer: finds the holder advertising the request's one-time service,
 * connects, subscribes to the frames, writes "received" and then, to a holder that can take it (not Bonds), the framed
 * reply. Up to [ATTEMPTS] connections are tried, like on a phone.
 */
class DesktopBondsLinkCentral(private val opener: () -> BleCentralInterface = { DesktopBluetooth.open() }) : BondsLinkCentral {
    override suspend fun unavailableReason(): String? = DesktopBluetooth.unavailableReason()

    /** The link dropped or a step failed; another connection may still succeed. */
    private class Dropped(message: String) : Exception(message)

    override suspend fun receive(
        serviceUuid: String,
        maxPayload: Int,
        onProgress: (String) -> Unit,
        answer: (suspend (ByteArray) -> ByteArray)?,
    ): ByteArray = withContext(Dispatchers.IO) {
        val central = opener()
        try {
            var last: String? = null
            repeat(ATTEMPTS) {
                try {
                    onProgress(if (last == null) tr(Res.string.blec_waiting) else tr(Res.string.blec_searching_again, last))
                    try {
                        DesktopBluetooth.scan(central, serviceUuid)
                    } catch (e: ZkException) {
                        throw BondsTransportException(tr(Res.string.blec_scan_failed, DesktopBluetooth.detail(e)))
                    }
                    onProgress(tr(Res.string.blec_found))
                    return@withContext exchange(central, serviceUuid, maxPayload, onProgress, answer)
                } catch (e: Dropped) {
                    last = e.message
                } finally {
                    central.disconnect()
                }
            }
            throw BondsTransportException(tr(Res.string.blec_keeps_dropping, last))
        } finally {
            DesktopBluetooth.release(central)
        }
    }

    private suspend fun exchange(
        central: BleCentralInterface,
        service: String,
        maxPayload: Int,
        onProgress: (String) -> Unit,
        answer: (suspend (ByteArray) -> ByteArray)?,
    ): ByteArray {
        step({ tr(Res.string.blec_connect_failed, it) }) { central.connect(DesktopBluetooth.STEP_MS) }
        val characteristics = step({ tr(Res.string.blec_services_failed, it) }) { central.discover(DesktopBluetooth.STEP_MS) }
            .filter { DesktopBluetooth.same(it.service, service) }
        if (characteristics.isEmpty()) throw Dropped(tr(Res.string.blec_no_service))
        fun has(uuid: String) = characteristics.any { DesktopBluetooth.same(it.uuid, uuid) }
        val frames = BondsLinkTransport.FRAMES_CHARACTERISTIC
        val state = BondsLinkTransport.STATE_CHARACTERISTIC
        val reply = BondsLinkTransport.REPLY_CHARACTERISTIC.takeIf { answer != null && has(it) }
        if (!has(frames) || !has(state)) throw BondsTransportException(tr(Res.string.blec_not_bonds))
        if (characteristics.first { DesktopBluetooth.same(it.uuid, frames) }.properties.toInt() and NOTIFY_OR_INDICATE == 0) {
            throw BondsTransportException(tr(Res.string.blec_no_notify))
        }
        // A holder with the reply characteristic (this wallet) is told a verdict follows; Bonds has none and only waits for "received".
        reply?.let { write(central, service, it, byteArrayOf(BondsLinkTransport.REPLY_HELLO)) }
        step({ tr(Res.string.blec_subscribe_failed, it) }) { central.subscribe(service, frames, DesktopBluetooth.STEP_MS) }

        val collector = BondsLinkCollector(maxPayload, BondsLinkTransport.AGE_MAX_CHUNKS)
        var payload: ByteArray? = null
        while (payload == null) {
            when (val e = DesktopBluetooth.nextEvent(central, FRAME_TIMEOUT) ?: throw Dropped(tr(Res.string.blec_no_answer))) {
                is BleEvent.Disconnected -> throw Dropped(tr(Res.string.blec_dropped, "-"))
                is BleEvent.Notification -> if (DesktopBluetooth.same(e.characteristic, frames)) {
                    when (val r = collector.accept(e.value)) {
                        is BondsReception.Completed -> payload = r.payload
                        is BondsReception.Accepted -> onProgress(tr(Res.string.blec_receiving, r.received, r.total))
                        is BondsReception.Duplicate -> {}
                    }
                }
            }
        }
        write(central, service, state, byteArrayOf(BondsLinkTransport.RECEIVED))
        if (answer == null) return payload
        onProgress(tr(Res.string.blec_received))
        val verdict = answer(payload)
        if (reply != null) {
            // The verdict is a courtesy to the holder: this computer already has the result, so a lost link is not a failure.
            try {
                for (frame in BondsLinkTransport.frames(verdict, central.mtu().toInt() - 3, BondsLinkTransport.REPLY_MAX_PAYLOAD)) {
                    write(central, service, reply, frame)
                }
                delay(300.milliseconds)
            } catch (_: Dropped) {
            } catch (_: BondsTransportException) {
            }
        }
        return payload
    }

    private fun write(central: BleCentralInterface, service: String, characteristic: String, value: ByteArray) =
        step({ tr(Res.string.blec_write_status, it) }) { central.write(service, characteristic, value, true, DesktopBluetooth.STEP_MS) }

    /** Runs one native call; a failure is [Dropped] with the message [what] makes of its reason. */
    private inline fun <T> step(what: (String) -> String, call: () -> T): T = try {
        call()
    } catch (e: ZkException) {
        throw Dropped(what(DesktopBluetooth.detail(e)))
    }

    private companion object {
        const val ATTEMPTS = 3
        const val NOTIFY_OR_INDICATE = 0x10 or 0x20
        val FRAME_TIMEOUT = 20.seconds
    }
}
