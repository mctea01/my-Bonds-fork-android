package diw.wallet.core.document.derived

import diw.wallet.core.did.DidKeys
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.pgp.OpenPgpPackets
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.i18n.ct
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.verifier.declaration.DidJwsSigner
import diw.wallet.core.verifier.declaration.InspectorOpenPgpEvidenceVerifier
import diw.wallet.core.verifier.declaration.JwsSigner
import diw.wallet.core.verifier.declaration.signCompact
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.crypto.X509Cert
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Signs with the signature key of the holder's OpenPGP key (an OpenPGP card) instead of a JOSE key: the JWS signature
 * value is an OpenPGP v4 detached signature (binary document) over the JWS signing input, so anyone with the holder's
 * certificate can check it with GnuPG or Sequoia (docs/design/self-issued-keys.md). The header names the key by its
 * fingerprint and carries [certificate] (the holder's certificate, or the card's key packets) for verifiers that do not
 * list the key yet. [signDetached] returns the detached signature, binary or ASCII armored.
 */
class OpenPgpJwsSigner(
    fingerprint: String,
    private val certificate: ByteArray?,
    private val signDetached: suspend (ByteArray) -> ByteArray,
) : JwsSigner {
    val fingerprint: String = fingerprint.filterNot { it.isWhitespace() }.uppercase()

    override val alg: String get() = SelfIssuedSignature.ALG_OPENPGP
    override val keyHeader: Map<String, JsonElement>
        get() = buildMap {
            put("kid", JsonPrimitive(fingerprint))
            certificate?.let { put(SelfIssuedSignature.HEADER_OPENPGP, JsonPrimitive(it.toBase64())) }
        }
    override val certificateChain: List<ByteArray> get() = emptyList()
    override val clientId: String get() = SelfIssuedSignature.openPgpIssuer(fingerprint)

    override suspend fun sign(input: ByteArray): ByteArray = OpenPgpPackets.dearmor(signDetached(input))
}

/**
 * Who signs a credential the wallet issues to itself (a credential derived from a document or a passport, a Photo ID,
 * a web record) and how a verifier checks it. By default the wallet's own document issuer key (a did:key) signs; the
 * holder may sign with their own X.509 certificate (any [diw.wallet.core.document.sign.DocumentSigner]: citizen
 * certificate card, PIV, PKCS#12, system or PKCS#11 key, CSC, an OpenPGP card's X.509 form) or their own OpenPGP key.
 *
 * - Wallet key: `iss` is the DID, the header names the verification method (kid), ES256.
 * - X.509: `iss` is [x509Issuer] of the leaf, the header carries x5c, RS256 or ES256.
 * - OpenPGP: `iss` is `openpgp4fpr:` and the signing key's fingerprint, alg [ALG_OPENPGP] (see [OpenPgpJwsSigner]).
 *
 * The claims stay the holder's own statement, so a verifier never rates such a credential T1: a signer whose identity
 * a trust root confirms is T2 (labelled [TrustLabel.SELF_ISSUED]), an unconfirmed one T3, a failed one T4.
 */
object SelfIssuedSignature {
    const val ALG_OPENPGP = "OpenPGP"
    /** JWS header member with the signer's OpenPGP certificate (base64 of the binary certificate). */
    const val HEADER_OPENPGP = "openpgp"
    const val X509_ISSUER_PREFIX = "urn:diw-wallet:issuer:x509:sha256:"
    const val OPENPGP_ISSUER_PREFIX = "openpgp4fpr:"

    enum class Kind { WALLET, X509, OPENPGP }

    /** The wallet's own issuer key as a signer. */
    fun wallet(key: HolderKey): JwsSigner {
        val did = key.did ?: throw ProtocolException("unsupported_key", "The wallet issuer key has no DID")
        return DidJwsSigner(key.signingKey("ES256"), did, DidKeys.verificationMethod(did))
    }

    /** `iss` of a credential signed with the X.509 certificate [leafDer]: its SHA-256, base64url. */
    fun x509Issuer(leafDer: ByteArray): String = X509_ISSUER_PREFIX + PlatformCrypto.sha256(leafDer).toBase64Url()

    fun openPgpIssuer(fingerprint: String): String = OPENPGP_ISSUER_PREFIX + fingerprint.uppercase()

    /** `iss` for [signer]. */
    fun issuerOf(signer: JwsSigner): String = when (signer) {
        is DidJwsSigner -> signer.did
        is OpenPgpJwsSigner -> openPgpIssuer(signer.fingerprint)
        else -> x509Issuer(signer.certificateChain.firstOrNull() ?: throw ProtocolException("unsupported_key", "The signer has no certificate"))
    }

    fun kindOf(signer: JwsSigner): Kind = when (signer) {
        is DidJwsSigner -> Kind.WALLET
        is OpenPgpJwsSigner -> Kind.OPENPGP
        else -> Kind.X509
    }

    /** Signs [payload] (its iss must be [issuerOf] the signer) as a compact JWS with [typ]. */
    suspend fun sign(signer: JwsSigner, typ: String, payload: JsonObject): String {
        require(payload["iss"]?.jsonPrimitive?.content == issuerOf(signer)) { "iss does not name the signer" }
        return signer.signCompact(typ, payload)
    }

    /** Which signer the issuer-signed JWT [header] and [payload] name, or null when it is none of the three. */
    fun kindOf(header: JsonObject, payload: JsonObject): Kind? {
        val iss = (payload["iss"] as? JsonPrimitive)?.content ?: return null
        return when {
            (header["alg"] as? JsonPrimitive)?.content == ALG_OPENPGP -> Kind.OPENPGP
            "x5c" in header -> Kind.X509
            iss.startsWith("did:") -> Kind.WALLET
            else -> null
        }
    }

    /**
     * Whether the issuer-signed JWT of [token] (an SD-JWT, with or without key binding) says it is signed by the
     * holder's own key: OpenPGP, or x5c with an `iss` of [X509_ISSUER_PREFIX] (an issuer's own x5c names its URL).
     */
    fun ownKey(token: String): Boolean = runCatching {
        val (header, payload) = parts(token.substringBefore('~'))
        when (kindOf(header, payload)) {
            Kind.OPENPGP -> true
            Kind.X509 -> (payload["iss"] as? JsonPrimitive)?.content?.startsWith(X509_ISSUER_PREFIX) == true
            else -> false
        }
    }.getOrDefault(false)

    /** The checked signature of an issuer-signed JWT: the key that verified it (null for OpenPGP), who signed and how far that is trusted. */
    class Checked(
        val kind: Kind,
        val key: VerificationKey?,
        val signer: String,
        val trust: TrustDecision,
        val detail: String,
    )

    /**
     * Checks the signature of [issuerJwt] (header.payload.signature) when the holder's own X.509 or OpenPGP key made
     * it: the x5c leaf must be the key [x509Issuer] names, the OpenPGP signature must verify for the fingerprint `iss`
     * names. Trust comes from [trust]: the chain as a document signer ([TrustRole.DOCUMENT]), the OpenPGP key by the
     * holder's OpenPGP list (a certificate the header carries and the list lacks counts as unverified). Throws a
     * [ProtocolException] when the signature does not hold.
     */
    suspend fun check(issuerJwt: String, trust: DocumentTrustSource?, now: Instant = Clock.System.now()): Checked {
        val (header, payload) = parts(issuerJwt)
        val iss = (payload["iss"] as? JsonPrimitive)?.content ?: bad(ct("core_sis_no_iss"))
        return when (kindOf(header, payload)) {
            Kind.X509 -> checkX509(issuerJwt, header, iss, trust, now)
            Kind.OPENPGP -> checkOpenPgp(issuerJwt, header, iss, trust)
            else -> bad(ct("core_sis_not_own"))
        }
    }

    private suspend fun checkX509(jwt: String, header: JsonObject, iss: String, trust: DocumentTrustSource?, now: Instant): Checked {
        val alg = (header["alg"] as? JsonPrimitive)?.content
        if (alg != "RS256" && alg != "ES256") bad(ct("core_sis_alg", alg ?: "-"))
        val chain = (header["x5c"] as? JsonArray)?.map { (it as JsonPrimitive).content.fromBase64() }
            ?.takeIf { it.isNotEmpty() } ?: bad(ct("core_sis_no_x5c"))
        if (iss != x509Issuer(chain.first())) bad(ct("core_sis_iss_mismatch"))
        val certs = chain.map { X509Cert(ByteString(it)) }
        val key = runCatching { VerificationKey.fromCertificate(certs.first()) }.getOrElse { bad(ct("core_sis_key_unreadable")) }
        runCatching { Jws.parse(jwt).verify(key) }.getOrElse { bad(ct("core_sis_signature_bad")) }
        val name = PlatformCrypto.certificateSubjectCn(chain.first()) ?: ct("core_sis_x509_signer")
        val decided = trust?.decide(TrustRole.DOCUMENT, certs, now) ?: TrustDecision.unknown(ct("core_sis_no_trust_source"))
        return Checked(Kind.X509, key, name, decision(decided, name), ct("core_sis_x509_detail", name))
    }

    private suspend fun checkOpenPgp(jwt: String, header: JsonObject, iss: String, trust: DocumentTrustSource?): Checked {
        if (!iss.startsWith(OPENPGP_ISSUER_PREFIX)) bad(ct("core_sis_iss_mismatch"))
        val fingerprint = iss.removePrefix(OPENPGP_ISSUER_PREFIX).uppercase()
        val kid = (header["kid"] as? JsonPrimitive)?.content?.uppercase()
        if (kid != null && kid != fingerprint) bad(ct("core_sis_iss_mismatch"))
        val source = trust ?: bad(ct("core_sis_pgp_no_list"))
        val input = jwt.substringBeforeLast('.').encodeToByteArray()
        val signature = runCatching { jwt.substringAfterLast('.').fromBase64Url() }.getOrElse { bad(ct("core_sis_signature_bad")) }
        val certificate = (header[HEADER_OPENPGP] as? JsonPrimitive)?.content?.let { runCatching { it.fromBase64() }.getOrNull() }
        val result = InspectorOpenPgpEvidenceVerifier(source).verify(input, OpenPgpPackets.armor("SIGNATURE", signature).encodeToByteArray(), certificate)
        if (!result.valid) bad(result.problems.firstOrNull() ?: ct("core_sis_signature_bad"))
        if (result.fingerprint?.uppercase() != fingerprint) bad(ct("core_sis_iss_mismatch"))
        val name = result.userId ?: OpenPgpPackets.fingerprintText(diw.wallet.core.document.DocCryptoUtil.unhex(fingerprint))
        val decided = result.trust ?: TrustDecision.unknown(ct("core_sis_pgp_unlisted"))
        return Checked(Kind.OPENPGP, null, name, decision(decided, name), ct("core_sis_pgp_detail", name))
    }

    /**
     * The tier of a credential the holder signed with their own key: the signer's identity as [decided] rates it, but
     * never official and never above T2, since the content is still the holder's own statement. A signer that is
     * merely unconfirmed (T3) stays usable as the wallet's own key is.
     */
    fun decision(decided: TrustDecision, signer: String): TrustDecision {
        val labels = decided.labels + TrustLabel.SELF_ISSUED
        return when (decided.tier) {
            TrustTier.T4 -> TrustDecision(TrustTier.T4, null, official = false, anchorName = signer, labels = labels, reasons = decided.reasons)
            TrustTier.T3 -> TrustDecision(TrustTier.T3, decided.environment ?: TrustEnvironment.USER, official = false,
                anchorName = ct("core_sis_anchor_unconfirmed", signer), labels = labels, reasons = decided.reasons)
            TrustTier.T1, TrustTier.T2 -> TrustDecision(TrustTier.T2, decided.environment ?: TrustEnvironment.USER, official = false,
                anchorName = ct("core_sis_anchor_confirmed", signer, decided.anchorName ?: "-"), labels = labels, reasons = decided.reasons)
        }
    }

    private fun parts(jwt: String): Pair<JsonObject, JsonObject> {
        val p = jwt.split('.')
        if (p.size != 3) bad(ct("core_sis_malformed"))
        val header = runCatching { DiwJson.parseToJsonElement(p[0].fromBase64Url().decodeToString()) as JsonObject }.getOrElse { bad(ct("core_sis_malformed")) }
        val payload = runCatching { DiwJson.parseToJsonElement(p[1].fromBase64Url().decodeToString()) as JsonObject }.getOrElse { bad(ct("core_sis_malformed")) }
        return header to payload
    }

    private fun bad(why: String): Nothing = throw ProtocolException("invalid_credential", why)
}
