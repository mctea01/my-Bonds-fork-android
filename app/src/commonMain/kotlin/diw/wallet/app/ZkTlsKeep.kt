package diw.wallet.app

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.document.derived.SelfIssuedSignature
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderIdentities
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.oid4vci.CredentialDomains
import diw.wallet.core.oid4vci.IssuanceRecord
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.zktls.WebProofCredentials
import diw.wallet.core.zktls.ZkTlsOutcome
import diw.wallet.core.zktls.ZkTlsProved
import diw.wallet.core.zktls.ZkTlsSessionRequest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonObject
import org.multipaz.document.Document
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import kotlin.time.Clock

/**
 * Keeps a zkTLS result in the documents list (WebProofCredentials). Before proving, a credential key is made in a
 * pending document; its public key goes to the verifier as the receipt binding. After a passed proof the pending
 * document is certified with the verifier's receipt (a web-proof), or, when the verifier gave none or it did not
 * check out, with this wallet's own statement of what it read (a web-record, not a zero-knowledge proof). On any
 * other end it is deleted.
 */
class ZkTlsKeep(private val model: WalletModel) {
    class Pending(val document: Document, val credential: KeyBoundSdJwtVcCredential, val jwk: JsonObject, val keyStorage: String?)

    /** What was kept, for the result screen. */
    data class Kept(val documentId: String, val receipt: Boolean, val note: String?)

    suspend fun prepare(): Pending = unlocked {
        val keys = model.keyRequest()
        val record = IssuanceRecord(
            credentialIssuer = "", configurationId = CONFIGURATION, format = "dc+sd-jwt", vct = WebProofCredentials.VCT_RECORD,
            tier = TrustTier.T3.name, issuedAt = Clock.System.now().epochSeconds, keyStorage = keys.keyStorage, profile = PROFILE,
        )
        val created = model.documentStore.createDocument(displayName = tr(Res.string.files_web_result), typeDisplayName = TYPE_NAME, appData = record.encode())
        try {
            val credential = KeyBoundSdJwtVcCredential.create(
                created, null, CredentialDomains.SD_JWT, keys.secureArea, WebProofCredentials.VCT_RECORD,
                keys.createKeySettings(ByteString(PlatformCrypto.randomBytes(16))),
            )
            val jwk = credential.secureArea.getKeyInfo(credential.alias).publicKey.toJwk()
            Pending(created, credential, WebProofCredentials.publicJwk(jwk), keys.keyStorage)
        } catch (e: Exception) {
            runCatching { model.documentStore.deleteDocument(created.identifier) }
            throw e
        }
    }

    suspend fun discard(p: Pending) {
        runCatching { model.documentStore.deleteDocument(p.document.identifier) }
    }

    /**
     * Certifies [p] with what [proved] read from the page of [session]. [verifierName] and [verifierTrust] describe
     * who signed the request; a receipt from them is as trusted as they are, never T1.
     */
    suspend fun keep(
        p: Pending,
        session: ZkTlsSessionRequest.Verified,
        proved: ZkTlsProved,
        verifierName: String,
        verifierTrust: TrustDecision?,
        issuer: IssuerChoice = IssuerChoice.Wallet,
    ): Kept = unlocked {
        val outcome = proved.outcome
        val title = outcome.profile.title
        var note: String? = null
        val receipt = proved.receipt?.let { r ->
            runCatching { WebProofCredentials.checkReceipt(r, session, model.didResolver(), p.jwk, outcome); r }
                .onFailure { note = tr(Res.string.zkk_receipt_bad, model.describe(it)) }
                .getOrNull()
        }
        if (proved.receipt == null) note = tr(Res.string.zkk_no_receipt)
        if (receipt == null) return@unlocked model.files.signingOutside { writeRecord(p, outcome, proved.time, proved.certChainDer, proved.cipherSuite, note, issuer) }
        val tier = when (verifierTrust?.tier) {
            TrustTier.T1, TrustTier.T2 -> TrustTier.T2
            else -> TrustTier.T3
        }
        val record = IssuanceRecord(
            credentialIssuer = session.did ?: verifierName, configurationId = CONFIGURATION, format = "dc+sd-jwt",
            vct = WebProofCredentials.VCT_PROOF, tier = tier.name,
            environment = (verifierTrust?.environment ?: TrustEnvironment.USER).id, official = false,
            anchorName = verifierName, labels = verifierTrust?.labels.orEmpty().map { it.name },
            issuedAt = Clock.System.now().epochSeconds, keyStorage = p.keyStorage,
            specs = listOf("IETF SD-JWT VC", "TLSNotary"), claimNames = WebProofCredentials.claimLabels(outcome.profile),
            profile = PROFILE, displayDescription = tr(Res.string.zkk_receipt_desc, outcome.profile.host),
        )
        certify(p, receipt, record, title)
        model.record(HistoryKind.ISSUED, verifierName, verifierTrust, listOf(title), WebProofCredentials.claims(outcome).map { it.label ?: it.name })
        Kept(p.document.identifier, true, note)
    }

    /**
     * Certifies [p] with this wallet's own statement of what it read ([outcome], from a connection at [time] to a site
     * presenting [chain]): a web-record, a device record and not a zero-knowledge proof.
     */
    suspend fun record(
        p: Pending, outcome: ZkTlsOutcome, time: Long, chain: List<ByteArray>, cipherSuite: String?, note: String? = null,
        issuer: IssuerChoice = IssuerChoice.Wallet,
    ): Kept = unlocked { model.files.signingOutside { writeRecord(p, outcome, time, chain, cipherSuite, note, issuer) } }

    /**
     * The web-record, signed by the wallet's issuer key (with its key attestation) or, when [issuer] says so, by the
     * holder's own X.509 or OpenPGP key (docs/design/self-issued-keys.md); the trust recorded is that key's.
     */
    private suspend fun writeRecord(
        p: Pending, outcome: ZkTlsOutcome, time: Long, chain: List<ByteArray>, cipherSuite: String?, note: String?, issuer: IssuerChoice,
    ): Kept {
        val title = outcome.profile.title
        val now = Clock.System.now()
        val wallet = if (issuer == IssuerChoice.Wallet) issuerKey() else null
        val chosen = if (wallet != null) {
            SelfIssuerKey(SelfIssuedSignature.wallet(wallet),
                TrustDecision(TrustTier.T3, TrustEnvironment.USER, official = false, anchorName = tr(Res.string.zkk_self_anchor), labels = setOf(TrustLabel.SELF_ISSUED)),
                tr(Res.string.zkk_self_anchor))
        } else model.files.selfIssuer(issuer, title)
        val compact = WebProofCredentials.issueRecord(
            chosen.signer, p.jwk,
            WebProofCredentials.source(outcome.profile, time, chain, cipherSuite),
            WebProofCredentials.METHOD_DEVICE, WebProofCredentials.claims(outcome),
            attestation = wallet?.keyInfo?.attestation?.certChain?.certificates?.map { it.encoded.toByteArray() },
            now = now,
        )
        val signer = model.files.confirmSelfIssued(chosen, compact)
        val notAttested = wallet != null && wallet.keyInfo.attestation.certChain == null
        val record = IssuanceRecord(
            credentialIssuer = signer.issuer, configurationId = CONFIGURATION, format = "dc+sd-jwt",
            vct = WebProofCredentials.VCT_RECORD, tier = signer.trust.tier.name, environment = (signer.trust.environment ?: TrustEnvironment.USER).id,
            official = false, anchorName = signer.anchorName,
            labels = signer.trust.labels.map { it.name } + if (notAttested) listOf(TrustLabel.KEY_NOT_ATTESTED.name) else emptyList(),
            issuedAt = now.epochSeconds, keyStorage = p.keyStorage,
            specs = listOf("IETF SD-JWT VC") + if (issuer is IssuerChoice.OpenPgp) listOf("OpenPGP (RFC 9580)") else emptyList(),
            claimNames = WebProofCredentials.claimLabels(outcome.profile),
            profile = PROFILE, displayDescription = tr(Res.string.zkk_device_desc, outcome.profile.host),
        )
        certify(p, compact, record, title)
        model.record(HistoryKind.ISSUED, signer.anchorName, null, listOf(title), WebProofCredentials.claims(outcome).map { it.label ?: it.name })
        return Kept(p.document.identifier, false, note)
    }

    private suspend fun certify(p: Pending, compact: String, record: IssuanceRecord, title: String) {
        try {
            p.credential.certify(compact.encodeToByteString())
            p.document.edit {
                displayName = title
                appData = record.encode()
                provisioned = true
            }
        } catch (e: Exception) {
            discard(p)
            throw e
        }
        model.documents.value = model.documentStore.listDocuments()
        model.platform.registerDigitalCredentials(model)
    }

    private suspend fun issuerKey(): HolderKey {
        val backend = model.backends.first()
        val userAuth = model.settings.requireUserAuth || !backend.protection.hardware
        return model.holderIdentities.getOrCreate(HolderIdentities.DOCUMENT_ISSUER, "did:key", backend.secureArea,
            backend.settings(ByteString(PlatformCrypto.randomBytes(16)), userAuth))
    }

    private suspend fun <T> unlocked(block: suspend () -> T): T = try {
        withContext(model.unlockProvider) { block() }
    } finally {
        model.endOperation()
    }

    companion object {
        const val PROFILE = "web-proof"
        const val CONFIGURATION = "zktls-web"
        val TYPE_NAME: String get() = tr(Res.string.files_web_result)
    }
}
