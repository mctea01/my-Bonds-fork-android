package diw.wallet.core.verifier

import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.util.str
import diw.wallet.core.verifier.declaration.JwsSigner
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity

/** A Digital Credentials API request: the entries for navigator.credentials.get and what the verifier keeps. */
data class DcApiRequest(
    /** `[{"protocol": ..., "data": ...}]`, in the order the wallet should prefer them. */
    val requests: JsonArray,
    val session: VerifierSession,
)

/**
 * Builds W3C Digital Credentials API requests of a web verifier for one DCQL query: OpenID4VP 1.0 signed
 * (`openid4vp-v1-signed`, with expected_origins) and unsigned (`openid4vp-v1-unsigned`), and ISO/IEC 18013-7 Annex C
 * (`org-iso-mdoc`, mdoc queries only). Every protocol shares one nonce and one P-256 key the response is encrypted
 * to, so [PresentationVerifier.verifyDcApiResponse] checks whichever the wallet answered.
 */
object DcApiRequests {
    const val OPENID4VP_SIGNED = "openid4vp-v1-signed"
    const val OPENID4VP_UNSIGNED = "openid4vp-v1-unsigned"
    const val ISO_MDOC = "org-iso-mdoc"
    val PROTOCOLS = listOf(OPENID4VP_SIGNED, OPENID4VP_UNSIGNED, ISO_MDOC)

    /**
     * [dcql] for Annex C, which carries mdoc only: the query itself when every credential it asks for is an mdoc,
     * otherwise null, so a mixed query never offers a protocol that cannot answer all of it.
     */
    fun mdocOnly(dcql: JsonObject): JsonObject? {
        val queries = (dcql["credentials"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        if (queries.isEmpty() || queries.any { it.str("format") != "mso_mdoc" }) return null
        return dcql
    }

    /**
     * The request entries for [protocols] (unknown ones and Annex C without mdoc queries are left out). [signer] signs
     * the OpenID4VP request (required for the signed protocol); [readerKey] adds ISO reader authentication to Annex C.
     */
    suspend fun build(
        protocols: List<String>,
        dcql: JsonObject,
        origin: String,
        signer: JwsSigner? = null,
        readerKey: AsymmetricKey.X509Certified? = null,
        /** The key responses are encrypted to; an openid_federation client's metadata names it. A new one when null. */
        encryptionKey: EcPrivateKey? = null,
    ): DcApiRequest {
        val nonceBytes = PlatformCrypto.randomBytes(32)
        val nonce = nonceBytes.toBase64Url()
        val key = encryptionKey ?: Crypto.createEcPrivateKey(EcCurve.P256)
        val spec = VerifierRequestSpec(
            clientId = signer?.clientId ?: "origin:$origin",
            responseMode = "dc_api.jwt",
            nonce = nonce,
            dcqlQuery = dcql,
            encryptionKey = key,
            expectedOrigins = listOf(origin),
            audience = null,
        )
        val entries = mutableListOf<JsonObject>()
        for (p in protocols.distinct()) when (p) {
            OPENID4VP_SIGNED -> if (signer != null) entries += buildJsonObject {
                put("protocol", p)
                put("data", buildJsonObject { put("request", RequestObjectBuilder.sign(spec, signer)) })
            }
            OPENID4VP_UNSIGNED -> entries += buildJsonObject {
                put("protocol", p)
                put("data", JsonObject(RequestObjectBuilder.claims(spec).filterKeys { it != "client_id" && it != "expected_origins" }))
            }
            ISO_MDOC -> mdocOnly(dcql)?.let { mdoc ->
                val generated = VerificationUtil.generateDcRequestDcql(
                    exchangeProtocols = listOf(ISO_MDOC),
                    dcql = mdoc,
                    nonce = ByteString(nonceBytes),
                    origin = origin,
                    responseEncryptionKey = key.publicKey,
                    verifierIdentities = listOfNotNull(readerKey?.let { VerifierIdentity(it) }),
                )
                (generated["requests"] as? JsonArray)?.firstOrNull()?.let { entries += it as JsonObject }
            }
        }
        val session = VerifierSession(nonce, spec.clientId, "dc_api.jwt", dcql, null, null, key, origin)
        return DcApiRequest(JsonArray(entries), session)
    }

    /** The JSON a page passes to navigator.credentials.get: `{"digital": {"requests": [...]}}`. */
    fun credentialRequestOptions(request: DcApiRequest): JsonObject =
        JsonObject(mapOf("digital" to JsonObject(mapOf("requests" to request.requests))))

    /** True when [response] names one of [PROTOCOLS]. */
    fun known(response: JsonObject): Boolean = (response["protocol"] as? JsonPrimitive)?.content in PROTOCOLS
}
