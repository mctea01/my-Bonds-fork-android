package diw.wallet.app

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import org.jetbrains.compose.resources.StringResource
import diw.wallet.core.credential.ClaimReader
import diw.wallet.core.credential.ClaimSensitivity
import diw.wallet.core.oid4vci.CredentialDomains
import diw.wallet.core.oid4vci.issuanceRecord
import diw.wallet.core.status.RiskLevel
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.x509.displaySubject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.JsonObject
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.multipaz.asn1.OID
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.X509CertChain
import diw.wallet.core.oid4vp.AttestationVerdict
import diw.wallet.core.oid4vp.VerifierAttestation
import diw.wallet.core.verifier.declaration.ProximityDeclaration
import diw.wallet.core.verifier.declaration.VerifierDeclaration
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.nfc.MdocNfcEngagementHelper
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.transport.MdocTransport
import org.multipaz.mdoc.transport.MdocTransportClosedException
import org.multipaz.mdoc.transport.MdocTransportFactory
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.mdoc.transport.advertise
import org.multipaz.mdoc.transport.waitForConnection
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.EngagementParams
import org.multipaz.presentment.Iso18013Presentment
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.Requester
import org.multipaz.util.UUID
import org.multipaz.util.toBase64Url
import kotlin.time.Duration.Companion.minutes

/** How an ISO mdoc presentation was started. */
enum class ProximityChannel(private val titleRes: StringResource?, val spec: String) {
    NFC(Res.string.proximity_nfc, "ISO/IEC 18013-5"),
    QR(null, "ISO/IEC 18013-5"),
    /** A web page or app through the Digital Credentials API, protocol org-iso-mdoc. */
    DC_API(Res.string.proximity_dc_api, "ISO/IEC 18013-7 Annex C");

    val title: String get() = titleRes?.let { tr(it) } ?: "QR Code"
}

/** What the proximity presentation screen shows. */
sealed class ProximityUi {
    /** Listening: an NFC tap engages; [qr] is the device engagement shown as a QR code once the user asks for it. */
    data class Ready(val qr: String? = null) : ProximityUi()
    data class Working(val message: String) : ProximityUi()

    /** The reader's request, waiting for the user. */
    data class Consent(
        val channel: ProximityChannel,
        val verifier: String,
        val trust: TrustDecision,
        /** The reader's certificate chain (reader authentication), empty when it did not authenticate. */
        val chain: List<X509Cert>,
        val items: List<ConsentItem>,
        /** Claim names the reader says it will keep (intent to retain). */
        val retained: List<String>,
        val risk: RiskLevel,
        internal val answer: CompletableDeferred<Boolean>,
        /** The reader's registration certificate and verifier declaration as checked, from the request's requestInfo. */
        val attestations: List<VerifierAttestation> = emptyList(),
        /** Why a declaration the reader sent could not be checked; null when there was none or it was checked. */
        val declarationNote: String? = null,
    ) : ProximityUi()

    data class Done(val verifier: String, val documents: List<String>, val channel: ProximityChannel = ProximityChannel.NFC) : ProximityUi()
    data class Failed(val message: String, val channel: ProximityChannel = ProximityChannel.NFC) : ProximityUi()
}

/**
 * Presents documents in person according to ISO/IEC 18013-5: the reader engages by an NFC tap (NDEF, static or
 * negotiated handover) or by scanning the wallet's QR code, the data goes over BLE or NFC, and the request is shown
 * on the wallet's own consent screen. Keys are unlocked with the App PIN or the platform prompt as for any other
 * presentation, and the presentation is recorded in the history.
 *
 * An NFC tap only engages while the proximity screen is open ([listening]), so a reader never gets an answer
 * without the user having asked to present.
 */
class ProximityModel(private val model: WalletModel) {
    val state = MutableStateFlow<ProximityUi>(ProximityUi.Ready())

    /** True while the proximity screen is open. */
    val listening = MutableStateFlow(false)

    /** Creates BLE and NFC transports; the platform default unless a test replaces it. */
    var transportFactory: MdocTransportFactory = MdocTransportFactory.Default
    var transportOptions = MdocTransportOptions()

    private var job: Job? = null

    /** Opens the proximity screen and starts listening for an NFC tap. */
    fun open() {
        cancel()
        state.value = ProximityUi.Ready()
        listening.value = true
        model.platform.setNfcPresentationActive(true)
        model.screen.value = Screen.Proximity
    }

    /** Leaves the screen: a pending request is refused and the connection closed. */
    fun close() {
        listening.value = false
        model.platform.setNfcPresentationActive(false)
        cancel()
    }

    /** Back to listening after a presentation ended. */
    fun again() {
        cancel()
        state.value = ProximityUi.Ready()
    }

    private fun cancel() {
        (state.value as? ProximityUi.Consent)?.answer?.complete(false)
        job?.cancel()
        job = null
    }

    fun approve(consent: ProximityUi.Consent) {
        consent.answer.complete(true)
    }

    fun decline(consent: ProximityUi.Consent) {
        consent.answer.complete(false)
    }

    /**
     * The NFC engagement for one tap (ISO/IEC 18013-5 clause 8.2.2.1), fed with the reader's APDUs by the platform
     * NFC service; null when the screen is not open. [onEngaged] runs when the reader completed the handover.
     */
    suspend fun nfcEngagement(staticHandover: Boolean = model.settings.nfcStaticHandover, onEngaged: () -> Unit = {}): MdocNfcEngagementHelper? {
        if (!listening.value) return null
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val bleUuid = UUID.randomUUID()
        val static = if (staticHandover) listOf(
            MdocConnectionMethod.Ble.GattCentral(uuid = bleUuid),
            MdocConnectionMethod.Ble.GattPeripheral(uuid = bleUuid),
            MdocConnectionMethod.Nfc(commandDataFieldMaxLength = 0xffff, responseDataFieldMaxLength = 0x10000),
        ) else null
        return MdocNfcEngagementHelper(
            eDeviceKey = eDeviceKey.publicKey,
            onHandoverComplete = { methods, encodedDeviceEngagement, handover ->
                onEngaged()
                start(ProximityChannel.NFC) {
                    val transports = methods.advertise(MdocRole.MDOC, transportFactory, transportOptions)
                    Engaged(eDeviceKey, Cbor.decode(encodedDeviceEngagement.toByteArray()), handover, transports)
                }
            },
            // Anything that is not an mdoc reader (another phone reading NDEF, a payment terminal) is ignored quietly.
            onError = {},
            staticHandoverMethods = static,
            negotiatedHandoverPicker = if (staticHandover) null else { methods -> pick(methods) },
        )
    }

    /** Shows the device engagement as a QR code (ISO/IEC 18013-5 clause 8.2.2.3) and waits for the reader over BLE. */
    fun showQr() {
        start(ProximityChannel.QR) {
            model.platform.proximityTransportUnavailableReason()?.let { throw Unavailable(it) }
            val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val methods = listOf<MdocConnectionMethod>(
                MdocConnectionMethod.Ble.GattCentral(uuid = UUID.randomUUID()),
                MdocConnectionMethod.Ble.GattPeripheral(uuid = UUID.randomUUID()),
            )
            val transports = methods.advertise(MdocRole.MDOC, transportFactory, transportOptions)
            val engagement = buildDeviceEngagement(eDeviceKey = eDeviceKey.publicKey) {
                transports.forEach { t -> t.connectionMethods.forEach { addConnectionMethod(it) } }
            }.toDataItem()
            state.value = ProximityUi.Ready(qr = "mdoc:" + Cbor.encode(engagement).toBase64Url())
            Engaged(eDeviceKey, engagement, Simple.NULL, transports)
        }
    }

    /** Negotiated handover: BLE with the wallet as central first (fastest on Android), then as peripheral, then NFC. */
    private fun pick(methods: List<MdocConnectionMethod>): MdocConnectionMethod =
        methods.firstOrNull { it is MdocConnectionMethod.Ble.GattCentral }
            ?: methods.firstOrNull { it is MdocConnectionMethod.Ble.GattPeripheral }
            ?: methods.firstOrNull { it is MdocConnectionMethod.Nfc }
            ?: methods.first()

    /** The platform cannot carry the presentation now; the message says why. */
    private class Unavailable(message: String) : Exception(message)

    private class Engaged(val eDeviceKey: EcPrivateKey, val deviceEngagement: DataItem, val handover: DataItem, val transports: List<MdocTransport>)

    /** The encoded SessionTranscript of [engaged] with the reader's encoded EReaderKey [eReaderKey]. */
    private fun sessionTranscript(engaged: Engaged, eReaderKey: ByteArray): ByteArray = Cbor.encode(buildCborArray {
        add(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(engaged.deviceEngagement))))
        add(Tagged(Tagged.ENCODED_CBOR, Bstr(eReaderKey)))
        add(engaged.handover)
    })

    /** Passes [inner] through and keeps the encoded EReaderKey of the reader's SessionEstablishment message. */
    private class TranscriptTap(private val inner: MdocTransport) : MdocTransport() {
        var eReaderKey: ByteArray? = null
            private set
        override val state get() = inner.state
        override val role get() = inner.role
        override val connectionMethod get() = inner.connectionMethod
        override val connectionMethods get() = inner.connectionMethods
        override val stats get() = inner.stats
        override val scanningTime get() = inner.scanningTime
        override suspend fun advertise() = inner.advertise()
        override suspend fun open(eSenderKeyBytes: ByteString) = inner.open(eSenderKeyBytes)
        override suspend fun sendMessage(message: ByteArray) = inner.sendMessage(message)
        override suspend fun close() = inner.close()
        override suspend fun waitForMessage(): ByteArray = inner.waitForMessage().also { m ->
            if (eReaderKey == null && m.isNotEmpty()) {
                eReaderKey = runCatching { (Cbor.decode(m)["eReaderKey"] as Tagged).taggedItem.asBstr }.getOrNull()
            }
        }
    }

    /** What the user agreed to, for the history once the response is sent. */
    private class Shared(val verifier: String, val trust: TrustDecision, val items: List<ConsentItem>)

    private fun start(channel: ProximityChannel, engage: suspend () -> Engaged) {
        job?.cancel()
        job = model.scope.launch { transact(channel, engage) }
    }

    private suspend fun transact(channel: ProximityChannel, engage: suspend () -> Engaged) {
        var engaged: Engaged? = null
        var transport: MdocTransport? = null
        var shared: Shared? = null
        var sent = false
        var refused: Shared? = null
        var zkRequired = false
        fun finish() {
            if (state.value is ProximityUi.Done) return
            val s = shared ?: return
            state.value = ProximityUi.Done(s.verifier, s.items.map { it.documentName }, channel)
            model.record(HistoryKind.PRESENTED, s.verifier, s.trust, s.items.map { it.documentName }, s.items.flatMap { it.claims }, note(channel))
        }
        try {
            if (channel == ProximityChannel.NFC) state.value = ProximityUi.Working(tr(Res.string.prox_tapped))
            engaged = engage()
            val connected = withTimeout(CONNECT_TIMEOUT) { engaged.transports.waitForConnection(eSenderKeyBytes = DeviceEngagement.fromDataItem(engaged.deviceEngagement).eDeviceKeyBytes) }
            // Over Bluetooth the reader's EReaderKey is read from its first message, so that a declaration can be
            // checked against this SessionTranscript. NFC data transfer is handed over untouched.
            val tap = if (connected.connectionMethod is MdocConnectionMethod.Ble) TranscriptTap(connected) else null
            transport = tap ?: connected
            state.value = ProximityUi.Working(tr(Res.string.prox_waiting))
            val transcript = { tap?.eReaderKey?.let { sessionTranscript(engaged, it) } }
            val source = source(channel, onShared = { shared = it }, onRefused = { refused = it }, transcript = transcript)
            withContext(model.unlockProvider) {
                Iso18013Presentment(
                    transport = transport,
                    engagementParams = MutableStateFlow(EngagementParams(engaged.eDeviceKey, engaged.deviceEngagement, engaged.handover)),
                    source = source,
                    keyAgreementPossible = listOf(engaged.eDeviceKey.curve),
                    onDeviceRequest = { request -> zkRequired = request.docRequests.any { it.docRequestInfo?.zkRequest?.zkRequired == true } },
                    // A response was sent when the presentation waits for the reader again.
                    onWaitingForRequest = { if (sent) finish() },
                    onSendingResponse = {
                        sent = true
                        state.value = ProximityUi.Working(tr(Res.string.prox_sending))
                    },
                )
            }
            if (sent) finish() else state.value = ProximityUi.Failed(tr(Res.string.prox_no_request), channel)
        } catch (e: CancellationException) {
            throw e
        } catch (e: PresentmentCanceledException) {
            refused?.let { model.record(HistoryKind.DECLINED, it.verifier, it.trust, it.items.map { i -> i.documentName }, it.items.flatMap { i -> i.claims }, note(channel)) }
            state.value = ProximityUi.Failed(tr(Res.string.msg_share_declined), channel)
        } catch (e: PresentmentCannotSatisfyRequestException) {
            // Multipaz offers no document for a request that requires a ZK proof when no circuit can make it.
            val zkReason = if (zkRequired) longfellow.unavailableReason else null
            state.value = ProximityUi.Failed(zkReason ?: tr(Res.string.prox_no_document), channel)
        } catch (e: NotImplementedError) {
            // A transport the platform does not implement (Bluetooth on the desktop).
            state.value = ProximityUi.Failed(tr(Res.string.prox_unsupported), channel)
        } catch (e: Exception) {
            // Readers often close the connection or stop talking once they have the response.
            if (sent) finish() else state.value = ProximityUi.Failed(failure(e), channel)
        } finally {
            runCatching { transport?.close() }
            engaged?.transports?.forEach { t -> if (t !== transport) runCatching { t.close() } }
            model.endOperation()
            model.refreshDocuments()
        }
    }

    private fun failure(e: Exception): String = when (e) {
        is diw.wallet.core.zk.LongfellowZk.ProofException ->
            tr(Res.string.prox_zk_failed) + (e.cause?.message?.takeIf { it.isNotBlank() }?.let { tr(Res.string.prox_reason, it) } ?: "")
        is Unavailable -> e.message.orEmpty()
        is kotlinx.coroutines.TimeoutCancellationException -> tr(Res.string.prox_no_connection)
        is MdocTransportClosedException -> tr(Res.string.prox_link_lost)
        else -> tr(Res.string.prox_failed) + model.describe(e)
    }

    private fun note(channel: ProximityChannel) =
        if (channel == ProximityChannel.DC_API) tr(Res.string.prox_note_dc, channel.title, channel.spec) else tr(Res.string.prox_note, channel.spec, channel.title)

    /**
     * A Digital Credentials API request in the ISO mdoc protocol (ISO/IEC 18013-7 Annex C): the DeviceRequest is
     * answered on the same consent screen as in person, and the DeviceResponse is HPKE-encrypted to the page's key,
     * bound to its origin. Returns the response object ({protocol, data}), or null when the user declines or the
     * request cannot be answered; a failure stays on screen until the user leaves it.
     */
    suspend fun presentDcApi(
        protocol: String,
        data: JsonObject,
        origin: String,
        appId: String?,
        selectedDocumentIds: List<String> = emptyList(),
    ): JsonObject? {
        // As for OpenID4VP: nothing is handled before the first-start pages are done.
        model.legal.awaitComplete()
        cancel()
        listening.value = false
        state.value = ProximityUi.Working(tr(Res.string.flow_checking_request))
        model.screen.value = Screen.Proximity
        var shared: Shared? = null
        var refused: Shared? = null
        val channel = ProximityChannel.DC_API
        return try {
            // The documents the system selector chose answer the request; a chosen document that no longer exists fails.
            val preselected = model.resolveSelectedDocuments(selectedDocumentIds)
            val response = withContext(model.unlockProvider) {
                digitalCredentialsPresentment(
                    protocol = protocol,
                    data = data,
                    appId = appId,
                    origin = origin,
                    preselectedDocuments = preselected,
                    source = source(channel, onShared = { shared = it }, onRefused = { refused = it }),
                )
            }
            shared?.let { s ->
                state.value = ProximityUi.Done(s.verifier, s.items.map { it.documentName }, channel)
                model.record(HistoryKind.PRESENTED, s.verifier, s.trust, s.items.map { it.documentName }, s.items.flatMap { it.claims }, note(channel))
            }
            response
        } catch (e: CancellationException) {
            state.value = ProximityUi.Ready()
            throw e
        } catch (e: PresentmentCanceledException) {
            refused?.let { model.record(HistoryKind.DECLINED, it.verifier, it.trust, it.items.map { i -> i.documentName }, it.items.flatMap { i -> i.claims }, note(channel)) }
            null
        } catch (e: PresentmentCannotSatisfyRequestException) {
            failAndWait(tr(Res.string.prox_no_requested))
        } catch (e: Exception) {
            failAndWait(if (e is diw.wallet.core.zk.LongfellowZk.ProofException) failure(e) else tr(Res.string.prox_request_failed) + model.describe(e))
        } finally {
            model.endOperation()
        }
    }

    /** Shows why a DC API request failed and waits until the user leaves the screen (a DC API request cannot be retried in the wallet). */
    private suspend fun failAndWait(message: String): JsonObject? {
        state.value = ProximityUi.Failed(message, ProximityChannel.DC_API)
        model.screen.first { it != Screen.Proximity }
        return null
    }

    val longfellow by lazy { diw.wallet.core.zk.LongfellowZk(model.platform.platformName) }

    /** The presentment source: the wallet's documents, with the wallet's consent screen in place of Multipaz's prompt. */
    private fun source(
        channel: ProximityChannel,
        onShared: (Shared) -> Unit,
        onRefused: (Shared) -> Unit,
        transcript: () -> ByteArray? = { null },
    ) = SimplePresentmentSource(
        documentStore = model.documentStore,
        documentTypeRepository = model.documentTypes,
        zkSystemRepository = longfellow.repository,
        showConsentPromptFn = { requester, _, presentmentData, preselected, onDocumentsInFocus ->
            consent(channel, requester, presentmentData, preselected, onDocumentsInFocus, onShared, onRefused, transcript())
        },
        preferSignatureToKeyAgreement = true,
        domainsMdocSignature = listOf(CredentialDomains.MDOC),
        domainsKeyBoundSdJwt = listOf(CredentialDomains.SD_JWT),
        domainsKeylessSdJwt = listOf(CredentialDomains.SD_JWT_KEYLESS),
    )

    private suspend fun consent(
        channel: ProximityChannel,
        requester: Requester,
        presentmentData: PresentmentData,
        preselected: List<org.multipaz.document.Document>,
        onDocumentsInFocus: (List<org.multipaz.document.Document>) -> Unit,
        onShared: (Shared) -> Unit,
        onRefused: (Shared) -> Unit,
        transcript: ByteArray?,
    ): PresentmentSelection? {
        val selection = presentmentData.select(preselected)
        // Multipaz 0.101 can otherwise fall back to ordinary mdoc when no ZK circuit matches.
        // Enforce zkRequired before consent and before any private document is constructed.
        selection.matches.forEach { match ->
            val request = (match.source as? org.multipaz.presentment.PresentmentCredentialMatchSourceIso18013)
                ?.docRequest?.docRequestInfo?.zkRequest
            if (request?.zkRequired == true) {
                val supported = request.systemSpecs.any { spec ->
                    longfellow.repository?.lookup(spec.system)
                        ?.getMatchingSystemSpec(request.systemSpecs, match.claims.keys.toList()) != null
                }
                check(supported) { longfellow.unavailableReason ?: tr(Res.string.prox_no_circuit) }
            }
        }
        onDocumentsInFocus(selection.matches.map { it.credential.document })
        val items = selection.matches.map { m ->
            val doc = m.credential.document
            ConsentItem(
                documentName = doc.displayName ?: tr(Res.string.credential_fallback),
                claims = m.claims.values.map { model.claimLabel(ClaimReader.pathOf(it), it.displayName, doc.issuanceRecord) },
                documentTrust = null,
                documentId = doc.identifier,
                sensitivity = ClaimSensitivity.ofAll(m.claims.values.map { ClaimReader.pathOf(it) }),
            )
        }
        val retained = selection.matches.flatMap { m ->
            m.claims.filterKeys { (it as? MdocRequestedClaim)?.intentToRetain == true }.values
                .map { model.claimLabel(ClaimReader.pathOf(it), it.displayName, m.credential.document.issuanceRecord) }
        }.distinct()
        val chain = requester.requesterIdentities.firstOrNull()?.certChain?.certificates.orEmpty()
        val trust = if (chain.isEmpty()) {
            TrustDecision.unknown("The reader did not authenticate (no readerAuth)", labels = setOf(TrustLabel.UNSIGNED_REQUEST))
        } else {
            // The reader's signature over the request was verified against this chain before the prompt.
            model.trust.decide(TrustRole.VERIFIER, chain)
        }
        val verifier = chain.firstOrNull()?.let { c -> c.subject.components[OID.COMMON_NAME.oid]?.value ?: c.displaySubject() }
            ?: requester.origin ?: requester.appId ?: tr(Res.string.prox_anonymous_reader)
        val sources = selection.matches.mapNotNull { it.source as? org.multipaz.presentment.PresentmentCredentialMatchSourceIso18013 }
        val (attestations, declarationNote) = declarations(sources, chain, trust, verifier, transcript)
        // A failed declaration or one the request goes beyond makes the request high risk, as online.
        val attestationRisk = if (attestations.any { it.verdict == AttestationVerdict.INVALID || !it.outsideRegistration.isNullOrEmpty() }) RiskLevel.HIGH else RiskLevel.LOW
        val risk = RiskLevel.max(WalletModel.requestRisk(items, trust.tier), attestationRisk)
        model.status.refreshFor(items.mapNotNull { it.documentId }, risk)
        val answer = CompletableDeferred<Boolean>()
        state.value = ProximityUi.Consent(channel, verifier, trust, chain, items, retained, risk, answer, attestations, declarationNote)
        val s = Shared(verifier, trust, items)
        return if (answer.await()) {
            onShared(s)
            state.value = ProximityUi.Working(tr(Res.string.step_respond))
            selection
        } else {
            onRefused(s)
            null
        }
    }

    /**
     * The registration certificate and declaration in the requestInfo of [sources], checked against the reader
     * certificate [chain] and the SessionTranscript; a note instead when they cannot be checked here.
     */
    private suspend fun declarations(
        sources: List<org.multipaz.presentment.PresentmentCredentialMatchSourceIso18013>,
        chain: List<X509Cert>,
        trust: TrustDecision,
        verifier: String,
        transcript: ByteArray?,
    ): Pair<List<VerifierAttestation>, String?> {
        val entries = sources.flatMap { ProximityDeclaration.entries(it.docRequest.docRequestInfo?.otherInfo.orEmpty()) }.distinct()
        if (entries.isEmpty()) return emptyList<VerifierAttestation>() to null
        if (chain.isEmpty()) return emptyList<VerifierAttestation>() to tr(Res.string.prox_declaration_unsigned)
        if (transcript == null) return emptyList<VerifierAttestation>() to tr(Res.string.prox_declaration_nfc)
        val dcql = ProximityDeclaration.dcql(sources.map { s -> s.docRequest.docType to s.docRequest.nameSpaces.mapValues { (_, e) -> e.keys.toList() } })
        val checked = runCatching {
            model.verifierInfoChecker().check(
                entries, ProximityDeclaration.verifier(X509CertChain(chain), trust, verifier), VerifierDeclaration.proximityNonce(transcript), dcql,
            )
        }.getOrElse { return emptyList<VerifierAttestation>() to tr(Res.string.prox_declaration_failed) + model.describe(it) }
        return checked to null
    }

    companion object {
        private val CONNECT_TIMEOUT = 1.minutes
    }
}
