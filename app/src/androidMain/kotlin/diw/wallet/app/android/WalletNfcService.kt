package diw.wallet.app.android

import android.content.Context
import android.content.Intent
import android.os.VibrationEffect
import android.os.Vibrator
import kotlinx.coroutines.delay
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.mdoc.nfc.MdocNfcCceEngagementHelper
import org.multipaz.mdoc.nfc.MdocNfcDataTransferService
import org.multipaz.mdoc.nfc.MdocNfcEngagementHelper
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcApduRouter
import org.multipaz.nfc.NfcApduService
import org.multipaz.nfc.NfcDeactivationReason
import org.multipaz.nfc.ResponseApdu
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * Host card emulation for ISO/IEC 18013-5 proximity presentation: the CCE application carries NFC Concurrent Channel
 * Engagement of the second edition (and the data when it stays on NFC), the NDEF application the 2021 engagement, and
 * the mdoc data transfer application the data when a 2021 reader chose NFC over BLE. All route to the shared
 * [diw.wallet.app.ProximityModel], which only engages while the wallet's 感應出示 screen is open.
 */
class WalletNfcService : NfcApduRouter() {
    override fun buildServices(): Map<ByteString, NfcApduService> = mapOf(
        Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID to CceEngagementService(applicationContext),
        Nfc.NDEF_APPLICATION_ID to NdefEngagementService(applicationContext),
        Nfc.ISO_MDOC_NFC_DATA_TRANSFER_APPLICATION_ID to DataTransferService(applicationContext),
    )
}

/** The reader completed the engagement: a short vibration, and the wallet comes to the front for the consent. */
private fun engaged(context: Context) {
    context.getSystemService(Vibrator::class.java)?.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 100, 50, 100), -1))
    // A service bound by the system for card emulation may start an activity from the background.
    context.startActivity(
        Intent(context, MainActivity::class.java)
            .setAction(MainActivity.ACTION_PROXIMITY)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
    )
}

/**
 * NFC Concurrent Channel Engagement (ISO/IEC 18013-5 second edition clause 8.5), after Multipaz's MdocNfcCceService
 * (Apache-2.0) but handing the transaction to the wallet's own consent screen. As for NDEF, SELECT is answered at once
 * with the APDU sizes (the same the engagement helper gives) and replayed to the helper. Each tap has its own helper;
 * [diw.wallet.app.ProximityModel] keeps an NFC-only presentation going across taps.
 */
private class CceEngagementService(private val context: Context) : NfcApduService() {
    private val app get() = context as WalletApplication

    @Volatile private var engagement: MdocNfcCceEngagementHelper? = null
    private var first: CommandApdu? = null
    private var received = 0

    override suspend fun processCommandApdu(commandApdu: CommandApdu): ResponseApdu {
        val proximity = app.model.proximity
        // A new SELECT starts a new engagement on the same tap.
        if (commandApdu.isApplicationSelect && received > 0) end(NfcDeactivationReason.DESELECTED)
        if (received == 0) {
            if (!proximity.listening.value) return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            received = 1
            first = commandApdu
            return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS, SELECT_RESPONSE)
        }
        val helper = engagement ?: proximity.nfcCceEngagement(onEngaged = { engaged(context) })?.also { engagement = it }
            ?: return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
        if (received++ == 1) first?.let { helper.processApdu(it) }
        return helper.processApdu(commandApdu)
    }

    override suspend fun processDeactivated(reason: NfcDeactivationReason) = end(reason)

    private fun end(reason: NfcDeactivationReason) {
        engagement?.let {
            it.processDeactivated(reason)
            app.model.proximity.nfcCceDeactivated(it, reason)
        }
        engagement = null
        first = null
        received = 0
    }

    private companion object {
        /** CCE select response: maximum command and response data lengths (extended APDUs). */
        val SELECT_RESPONSE = ByteString(Cbor.encode(buildCborMap {
            put(0, 65535L)
            put(1, 65536L)
        }))
    }
}

/**
 * NFC data transfer. Multipaz answers 6A82 at once while no NFC transport is open, but the wallet opens its transport
 * just after the handover, so a SELECT that comes first waits for it while the 感應出示 screen is open.
 */
private class DataTransferService(private val context: Context) : MdocNfcDataTransferService() {
    override suspend fun processCommandApdu(commandApdu: CommandApdu): ResponseApdu {
        var response = super.processCommandApdu(commandApdu)
        if (!commandApdu.isApplicationSelect) return response
        val proximity = (context as WalletApplication).model.proximity
        val deadline = TimeSource.Monotonic.markNow() + 2.seconds
        while (response.status == Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND && proximity.listening.value && deadline.hasNotPassedNow()) {
            delay(100.milliseconds)
            response = super.processCommandApdu(commandApdu)
        }
        return response
    }
}

/**
 * NFC engagement over the NDEF Type 4 Tag application, after Multipaz's MdocNdefService (Apache-2.0) but handing the
 * transaction to the wallet's own consent screen, key unlock and history instead of Multipaz's presentment activity.
 * [NfcApduService] handles APDUs one at a time on a coroutine; SELECT is answered at once, since Android gives the
 * tap to another wallet when the first answer is slow, and replayed to the engagement helper.
 */
private class NdefEngagementService(private val context: Context) : NfcApduService() {
    private val app get() = context as WalletApplication

    @Volatile private var engagement: MdocNfcEngagementHelper? = null
    private var first: CommandApdu? = null
    private var received = 0

    override suspend fun processCommandApdu(commandApdu: CommandApdu): ResponseApdu = process(commandApdu)

    override suspend fun processDeactivated(reason: NfcDeactivationReason) {
        engagement?.processDeactivated(reason)
        reset()
    }

    private suspend fun process(apdu: CommandApdu): ResponseApdu {
        val proximity = app.model.proximity
        if (received == 0) {
            // Not listening: tell the reader there is no mdoc here, so it moves on.
            if (!proximity.listening.value) return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            received = 1
            first = apdu
            return ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
        }
        val helper = engagement ?: proximity.nfcEngagement(onEngaged = { engaged(context) })?.also { engagement = it }
            ?: return ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
        if (received++ == 1) first?.let { helper.processApdu(it) }
        return helper.processApdu(apdu)
    }

    private fun reset() {
        engagement = null
        first = null
        received = 0
    }
}
