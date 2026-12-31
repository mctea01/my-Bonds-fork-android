package diw.wallet.app.desktop

import diw.wallet.core.profile.bonds.BondsLinkTransport
import diw.wallet.core.zk.native.bindings.BleAdapterState
import diw.wallet.core.zk.native.bindings.BleCentralInterface
import diw.wallet.core.zk.native.bindings.BleCharacteristicInfo
import diw.wallet.core.zk.native.bindings.BleEvent
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.util.UUID
import java.io.ByteArrayOutputStream
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The desktop Bluetooth layers against an in-process GATT peripheral standing in for the native central: Multipaz's
 * ISO/IEC 18013-5 central manager over [DesktopBleCentralHal], and the Bonds verifier [DesktopBondsLinkCentral].
 */
class DesktopBluetoothTest {
    /** A peripheral advertising [service]; [onWrite] plays the other side and answers with [notify]. */
    private class FakePeripheral(
        val service: String,
        characteristics: List<Pair<String, Int>>,
        private val onSubscribe: (FakePeripheral, String) -> Unit = { _, _ -> },
        private val onWrite: (FakePeripheral, String, ByteArray) -> Unit,
    ) : BleCentralInterface {
        private val list = characteristics.map { (uuid, props) -> BleCharacteristicInfo(service, uuid, props.toUByte()) }
        private val events = LinkedBlockingQueue<BleEvent>()
        val writes = mutableListOf<Pair<String, ByteArray>>()

        fun notify(characteristic: String, value: ByteArray) {
            events.add(BleEvent.Notification(characteristic, value))
        }

        override fun state() = BleAdapterState.POWERED_ON
        override fun scan(service: String, timeoutMs: UInt) = service.equals(this.service, ignoreCase = true)
        override fun stopScan() {}
        override fun connect(timeoutMs: UInt) {}
        override fun isConnected() = true
        override fun discover(timeoutMs: UInt) = list
        override fun mtu(): UShort = MTU.toUShort()
        override fun read(service: String, characteristic: String, timeoutMs: UInt): ByteArray = ByteArray(16)
        override fun subscribe(service: String, characteristic: String, timeoutMs: UInt) = onSubscribe(this, characteristic.lowercase())
        override fun nextEvent(timeoutMs: UInt): BleEvent? = events.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        override fun disconnect() {}
        override fun write(service: String, characteristic: String, value: ByteArray, withResponse: Boolean, timeoutMs: UInt) {
            synchronized(writes) { writes += characteristic.lowercase() to value }
            onWrite(this, characteristic.lowercase(), value)
        }
    }

    /** The mdoc side of peripheral server mode: echoes each message reversed, in chunks behind the "more" byte. */
    private fun mdocPeripheral(uuid: UUID): FakePeripheral {
        val message = ByteArrayOutputStream()
        return FakePeripheral(
            uuid.toString(),
            listOf(STATE to 0x14, CLIENT2SERVER to 0x04, SERVER2CLIENT to 0x10),
        ) { p, c, v ->
            if (c == CLIENT2SERVER) {
                message.write(v, 1, v.size - 1)
                if (v[0].toInt() == 0) {
                    val reply = message.toByteArray().reversedArray()
                    message.reset()
                    val chunk = MTU - 3 - 1
                    for (offset in reply.indices step chunk) {
                        val end = minOf(offset + chunk, reply.size)
                        p.notify(SERVER2CLIENT, byteArrayOf(if (end < reply.size) 1 else 0) + reply.copyOfRange(offset, end))
                    }
                    // Then the transport-specific termination.
                    p.notify(STATE, byteArrayOf(0x02))
                }
            }
        }
    }

    @Test
    fun readerCentralExchangesMessagesThroughMultipaz() = runBlocking<Unit> {
        val uuid = UUID.randomUUID()
        val peripheral = mdocPeripheral(uuid)
        val transport = DesktopMdocTransportFactory { peripheral }
            .createTransport(MdocConnectionMethod.Ble.GattPeripheral(uuid), MdocRole.MDOC_READER, MdocTransportOptions())
        withTimeout(30.seconds) {
            transport.open(ByteString(ByteArray(65) { it.toByte() }))
            assertEquals(MdocTransport.State.CONNECTED, transport.state.value)
            assertTrue(peripheral.writes.any { it.first == STATE && it.second.contentEquals(byteArrayOf(0x01)) }, "start written to State")
            val message = ByteArray(1500) { (it * 7).toByte() }
            transport.sendMessage(message)
            assertContentEquals(message.reversedArray(), transport.waitForMessage())
            assertEquals(0, transport.waitForMessage().size, "State 0x02 ends the session")
            transport.close()
        }
        // Every Client2Server write fits the write size the MTU allows.
        assertTrue(peripheral.writes.filter { it.first == CLIENT2SERVER }.all { it.second.size <= MTU - 3 })
    }

    @Test
    fun computerIsOnlyTheCentral() {
        val uuid = UUID.randomUUID()
        assertTrue(DesktopMdocTransportFactory.supports(MdocConnectionMethod.Ble.GattPeripheral(uuid), MdocRole.MDOC_READER))
        assertTrue(DesktopMdocTransportFactory.supports(MdocConnectionMethod.Ble.GattCentral(uuid), MdocRole.MDOC))
        assertFalse(DesktopMdocTransportFactory.supports(MdocConnectionMethod.Ble.GattCentral(uuid), MdocRole.MDOC_READER))
        assertFalse(DesktopMdocTransportFactory.supports(MdocConnectionMethod.Ble.GattPeripheral(uuid), MdocRole.MDOC))
    }

    @Test
    fun bondsVerifierReceivesFramesAndAnswers() = runBlocking<Unit> {
        val service = UUID.randomUUID().toString()
        val payload = ByteArray(4000) { (it % 251).toByte() }
        val frames = BondsLinkTransport.FRAMES_CHARACTERISTIC.lowercase()
        val state = BondsLinkTransport.STATE_CHARACTERISTIC.lowercase()
        val reply = BondsLinkTransport.REPLY_CHARACTERISTIC.lowercase()
        val holder = FakePeripheral(
            service,
            listOf(frames to 0x10, state to 0x08, reply to 0x08),
            onSubscribe = { p, c ->
                if (c == frames) BondsLinkTransport.frames(payload, MTU - 3, BondsLinkTransport.AGE_MAX_PAYLOAD).forEach { p.notify(frames, it) }
            },
        ) { _, _, _ -> }
        val verdict = "ok".encodeToByteArray()
        val progress = mutableListOf<String>()
        val received = withTimeout(30.seconds) {
            DesktopBondsLinkCentral { holder }.receive(service, BondsLinkTransport.AGE_MAX_PAYLOAD, { progress += it }) { verdict }
        }
        assertContentEquals(payload, received)
        val writes = holder.writes.map { it.first to it.second.toList() }
        assertEquals(reply to listOf(BondsLinkTransport.REPLY_HELLO), writes.first(), "the holder is told a verdict follows")
        assertTrue(state to listOf(BondsLinkTransport.RECEIVED) in writes)
        assertTrue(writes.count { it.first == reply } > 1, "the verdict went out on the reply characteristic")
        assertTrue(progress.isNotEmpty())
    }

    private companion object {
        const val MTU = 185
        const val STATE = "00000001-a123-48ce-896b-4c76973373e6"
        const val CLIENT2SERVER = "00000002-a123-48ce-896b-4c76973373e6"
        const val SERVER2CLIENT = "00000003-a123-48ce-896b-4c76973373e6"
    }
}
