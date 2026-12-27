package diw.wallet.core.verifier

import org.multipaz.crypto.PrivateKey
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.Jwe
import diw.wallet.core.jose.ContentEncryption
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.webtoken.buildJwt
import diw.wallet.core.verifier.declaration.signCompact

/** Parameters of an OpenID4VP 1.0 authorization request created by a Verifier. */
data class VerifierRequestSpec(
    val clientId: String,
    val responseMode: String,
    val nonce: String,
    val dcqlQuery: JsonObject,
    val responseUri: String? = null,
    val state: String? = null,
    val encryptionKey: PrivateKey? = null,
    val encryptionKid: String = "enc-1",
    val encValues: List<String> = ContentEncryption.offered,
    val expectedOrigins: List<String> = emptyList(),
    val verifierInfo: JsonArray? = null,
    val transactionData: List<String> = emptyList(),
    val walletNonce: String? = null,
    val audience: String? = "https://self-issued.me/v2",
    val extra: Map<String, JsonElement> = emptyMap(),
)

/** Creates request parameters and signed request objects (oauth-authz-req+jwt). Shared by the test Verifier and the wallet's verifier mode. */
object RequestObjectBuilder {
    suspend fun claims(spec: VerifierRequestSpec): JsonObject {
        val encJwk = spec.encryptionKey?.publicKey?.toJwk(buildJsonObject {
            put("kid", spec.encryptionKid)
            put("use", "enc")
            put("alg", (Jwe.methodOf(spec.encryptionKey) ?: throw IllegalArgumentException("Not an encryption key")).alg)
        })
        return buildJsonObject {
        put("response_type", "vp_token")
        put("client_id", spec.clientId)
        put("response_mode", spec.responseMode)
        spec.responseUri?.let { put("response_uri", it) }
        put("nonce", spec.nonce)
        spec.state?.let { put("state", it) }
        put("dcql_query", spec.dcqlQuery)
        spec.audience?.let { put("aud", it) }
        spec.walletNonce?.let { put("wallet_nonce", it) }
        if (spec.expectedOrigins.isNotEmpty()) putJsonArray("expected_origins") { spec.expectedOrigins.forEach { add(it) } }
        if (spec.transactionData.isNotEmpty()) putJsonArray("transaction_data") { spec.transactionData.forEach { add(it) } }
        spec.verifierInfo?.let { put("verifier_info", it) }
        putJsonObject("client_metadata") {
            putJsonObject("vp_formats_supported") {
                putJsonObject("mso_mdoc") {
                    putJsonArray("issuerauth_alg_values") { KeyAlgorithm.coseIdentifiers.forEach { add(it) } }
                    putJsonArray("deviceauth_alg_values") { KeyAlgorithm.coseIdentifiers.forEach { add(it) } }
                }
                putJsonObject("dc+sd-jwt") {
                    putJsonArray("sd-jwt_alg_values") { KeyAlgorithm.joseNames.forEach { add(it) } }
                    putJsonArray("kb-jwt_alg_values") { KeyAlgorithm.joseNames.forEach { add(it) } }
                }
                // W3C formats only when the query asks for them, so mdoc and SD-JWT VC requests stay as they were.
                val formats = (spec.dcqlQuery["credentials"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.get("format")?.let { f -> (f as? kotlinx.serialization.json.JsonPrimitive)?.content } }.toSet()
                for (f in formats.filter { it in PresentationVerifier.JWT_VC_FORMATS }) putJsonObject(f) {
                    putJsonArray("alg_values") { KeyAlgorithm.verifiableJoseNames.forEach { add(it) } }
                }
                for (f in formats.filter { it in PresentationVerifier.LDP_FORMATS }) putJsonObject(f) {
                    putJsonArray("proof_type_values") { add("DataIntegrityProof"); add("Ed25519Signature2020"); add("JsonWebSignature2020") }
                    putJsonArray("cryptosuite_values") { add("ecdsa-rdfc-2019"); add("ecdsa-jcs-2019"); add("eddsa-rdfc-2022"); add("eddsa-jcs-2022"); add("bbs-2023") }
                }
            }
            encJwk?.let { jwk ->
                putJsonObject("jwks") {
                    putJsonArray("keys") { add(jwk) }
                }
                putJsonArray("encrypted_response_enc_values_supported") { spec.encValues.forEach { add(it) } }
            }
        }
        for ((k, v) in spec.extra) put(k, v)
        }
    }

    /** Signs the request with a verifier identity's [signer] (a DID key or an X.509 certificate from any document signer). */
    suspend fun sign(spec: VerifierRequestSpec, signer: diw.wallet.core.verifier.declaration.JwsSigner): String =
        signer.signCompact("oauth-authz-req+jwt", claims(spec))

    /** Signs the request with [key]: X.509 keys produce an x5c header, named keys a kid header. */
    suspend fun sign(spec: VerifierRequestSpec, key: AsymmetricKey, extraHeader: Map<String, JsonElement> = emptyMap()): String {
        val claims = claims(spec)
        return buildJwt(
            type = "oauth-authz-req+jwt",
            key = key,
            header = { for ((k, v) in extraHeader) put(k, v) },
        ) {
            for ((k, v) in claims) put(k, v)
        }
    }

    /**
     * Verifier metadata for an OpenID Federation entity (`openid_credential_verifier`): exactly what `client_metadata`
     * says in a request for [formats], with the public JWK of [encryptionKey] as its only key.
     */
    suspend fun metadata(formats: Set<String>, encryptionKey: org.multipaz.crypto.EcPrivateKey, encryptionKid: String): JsonObject {
        val query = buildJsonObject {
            putJsonArray("credentials") { formats.forEach { f -> add(buildJsonObject { put("format", f) }) } }
        }
        val request = VerifierRequestSpec("", "direct_post.jwt", "", query, encryptionKey = encryptionKey, encryptionKid = encryptionKid)
        return claims(request).getValue("client_metadata") as JsonObject
    }
}
