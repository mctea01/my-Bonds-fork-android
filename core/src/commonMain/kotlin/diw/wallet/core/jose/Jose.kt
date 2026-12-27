package diw.wallet.core.jose

import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url

/**
 * A public key usable for signature verification. Each key type knows how its signatures are checked and what it is in
 * Multipaz terms, so callers handle every type alike; a new type is a subclass plus its entry in [fromJwk], [of] and
 * [JWK_MEMBERS].
 */
sealed class VerificationKey {
    /** The key as Multipaz has it; null for the types it does not implement. */
    open val publicKey: PublicKey? get() = null

    /** Whether [signature] over [data] is valid under the JOSE algorithm [alg]; false when [alg] is not one of this key type. */
    abstract suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean

    data class Ec(val key: EcPublicKey) : VerificationKey() {
        override val publicKey: PublicKey get() = key
        override suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean = try {
            Crypto.checkSignature(key, data, ecAlgorithmFor(alg), EcSignature.fromCoseEncoded(signature))
            true
        } catch (e: ProtocolException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    /** ML-DSA (FIPS 204), JWK key type AKP (RFC 9964). The key names its parameter set, so [alg] must be exactly that. */
    data class MlDsa(val key: MlDsaPublicKey) : VerificationKey() {
        override val publicKey: PublicKey get() = key
        override suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean {
            if (alg != key.algorithm.joseAlgorithmIdentifier) return false
            if (key.algorithm !in Crypto.supportedMlDsaAlgorithms) throw ProtocolException("unsupported_alg", "$alg is not supported on this device")
            return try {
                Crypto.checkSignature(key, data, key.algorithm, MlDsaSignature(signature))
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    data class Rsa(val modulus: ByteArray, val exponent: ByteArray) : VerificationKey() {
        override val publicKey: PublicKey get() = RsaPublicKey(modulus, exponent)
        override suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean =
            (alg.startsWith("RS") || alg.startsWith("PS")) && PlatformCrypto.verifyRsa(alg, this, data, signature)
        override fun equals(other: Any?) = other is Rsa && modulus.contentEquals(other.modulus) && exponent.contentEquals(other.exponent)
        override fun hashCode() = modulus.contentHashCode() * 31 + exponent.contentHashCode()
    }

    /** secp256k1 (ES256K), which Multipaz does not implement; only used to verify older credentials. */
    data class Secp256k1(val x: ByteArray, val y: ByteArray) : VerificationKey() {
        override suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean =
            alg == "ES256K" && PlatformCrypto.verifyEcdsaRaw("secp256k1", x, y, data, signature)
        override fun equals(other: Any?) = other is Secp256k1 && x.contentEquals(other.x) && y.contentEquals(other.y)
        override fun hashCode() = x.contentHashCode() * 31 + y.contentHashCode()
    }

    /** A BLS12-381 G2 public key (compressed, 96 bytes), used only by the bbs-2023 cryptosuite. */
    data class Bls12381G2(val encoded: ByteArray) : VerificationKey() {
        init { if (encoded.size != 96) throw ProtocolException("invalid_key", "BLS12-381 G2 public key must be 96 bytes") }
        /** BBS signatures are not JWS signatures; only the bbs-2023 cryptosuite verifies them. */
        override suspend fun verify(alg: String, data: ByteArray, signature: ByteArray): Boolean = false
        override fun equals(other: Any?) = other is Bls12381G2 && encoded.contentEquals(other.encoded)
        override fun hashCode() = encoded.contentHashCode()
    }

    companion object {
        private fun member(jwk: JsonObject, name: String): ByteArray =
            (jwk.str(name) ?: throw ProtocolException("invalid_key", "${jwk.str("kty")} JWK without $name")).fromBase64Url()

        fun fromJwk(jwk: JsonObject): VerificationKey = when (jwk.str("crv")) {
            "BLS12381G2", "Bls12381G2" -> Bls12381G2(member(jwk, "x"))
            "secp256k1" -> Secp256k1(member(jwk, "x"), member(jwk, "y"))
            else -> when (val kty = jwk.str("kty")) {
                "EC", "OKP" -> Ec(EcPublicKey.fromJwk(jwk))
                "RSA" -> Rsa(modulus = member(jwk, "n"), exponent = member(jwk, "e"))
                "AKP" -> try {
                    MlDsa(MlDsaPublicKey.fromJwk(jwk))
                } catch (e: Exception) {
                    throw ProtocolException("invalid_key", "Unsupported AKP key '${jwk.str("alg")}'", e)
                }
                else -> throw ProtocolException("invalid_key", "Unsupported JWK kty '$kty'")
            }
        }

        fun of(key: PublicKey): VerificationKey = when (key) {
            is EcPublicKey -> Ec(key)
            is MlDsaPublicKey -> MlDsa(key)
            is RsaPublicKey -> Rsa(key.modulus, key.publicExponent)
            else -> throw ProtocolException("invalid_key", "Unsupported public key type")
        }

        fun fromCertificate(cert: X509Cert): VerificationKey =
            runCatching { cert.publicKey }.getOrNull()?.takeIf { it is EcPublicKey || it is MlDsaPublicKey }?.let { of(it) }
                ?: PlatformCrypto.rsaPublicKeyFromCertificate(cert.encoded.toByteArray())
                ?: throw ProtocolException("invalid_key", "Unsupported certificate public key type")
    }
}

/** Platform crypto that Multipaz common code does not offer (RSA, PKIX helpers). */
expect object PlatformCrypto {
    fun rsaPublicKeyFromCertificate(der: ByteArray): VerificationKey.Rsa?
    fun verifyRsa(alg: String, key: VerificationKey.Rsa, data: ByteArray, signature: ByteArray): Boolean
    fun sha256(data: ByteArray): ByteArray
    fun randomBytes(size: Int): ByteArray
    /** Decompresses a SEC1 compressed point for a named curve (secp256r1, secp384r1, secp521r1, secp256k1). */
    fun decompressEcPoint(curveName: String, compressed: ByteArray): ByteArray
    /** Verifies an ECDSA signature (raw r||s) with SHA-256 on a named curve given affine coordinates. */
    fun verifyEcdsaRaw(curveName: String, x: ByteArray, y: ByteArray, data: ByteArray, signature: ByteArray): Boolean
    /** RFC 1952 gzip. */
    fun gzip(data: ByteArray): ByteArray
    fun gunzip(data: ByteArray, maxBytes: Int = 16 * 1024 * 1024): ByteArray
    /** RFC 1950 zlib (or raw RFC 1951 DEFLATE with [raw]). */
    fun deflate(data: ByteArray, raw: Boolean = false): ByteArray
    fun inflate(data: ByteArray, raw: Boolean = false, maxBytes: Int = 16 * 1024 * 1024): ByteArray
    /** True when [childDer] is signed by the key of [issuerDer] (any key type the platform supports). */
    fun certificateSignedBy(childDer: ByteArray, issuerDer: ByteArray): Boolean
    /** Common name of a certificate subject, any key type. */
    fun certificateSubjectCn(der: ByteArray): String?
}

/** A parsed compact JWS. */
class Jws private constructor(
    val compact: String,
    val header: JsonObject,
    val payloadBytes: ByteArray,
    val signingInput: ByteArray,
    val signature: ByteArray,
) {
    val alg: String get() = header.str("alg") ?: throw ProtocolException("invalid_request", "JWS without alg")
    val typ: String? get() = header.str("typ")
    val kid: String? get() = header.str("kid")

    val payload: JsonObject by lazy {
        try {
            DiwJson.parseToJsonElement(payloadBytes.decodeToString()) as JsonObject
        } catch (e: Exception) {
            throw ProtocolException("invalid_request", "JWS payload is not a JSON object", e)
        }
    }

    val x5c: X509CertChain? by lazy {
        (header["x5c"] as? JsonArray)?.let { X509CertChain.fromX5c(it) }
    }

    val jwk: JsonObject? get() = header["jwk"] as? JsonObject

    suspend fun verify(key: VerificationKey) {
        if (!verifySignature(alg, key, signingInput, signature)) {
            throw ProtocolException("invalid_signature", "JWS signature verification failed (alg=$alg)")
        }
    }

    companion object {
        fun parse(compact: String): Jws {
            val parts = compact.trim().split('.')
            if (parts.size != 3) throw ProtocolException("invalid_request", "Not a compact JWS (${parts.size} parts)")
            val header = try {
                DiwJson.parseToJsonElement(parts[0].fromBase64Url().decodeToString()) as JsonObject
            } catch (e: Exception) {
                throw ProtocolException("invalid_request", "Malformed JWS header", e)
            }
            if (header.str("alg") == "none") throw ProtocolException("invalid_request", "alg=none is not accepted")
            return Jws(
                compact = compact.trim(),
                header = header,
                payloadBytes = parts[1].fromBase64Url(),
                signingInput = "${parts[0]}.${parts[1]}".encodeToByteArray(),
                signature = parts[2].fromBase64Url(),
            )
        }

        /** Parses an unverified JWT payload (used where the signature is checked by another layer). */
        fun unverifiedPayload(compact: String): JsonObject = parse(compact).payload
    }
}

/** Maps a JOSE alg to a Multipaz algorithm for EC/OKP keys. */
fun ecAlgorithmFor(alg: String): Algorithm = when (alg) {
    "ES256", "ESP256" -> Algorithm.ES256
    "ES384", "ESP384" -> Algorithm.ES384
    "ES512", "ESP512" -> Algorithm.ES512
    "EdDSA" -> Algorithm.EDDSA
    "Ed25519" -> Algorithm.ED25519
    "Ed448" -> Algorithm.ED448
    "ESB256" -> Algorithm.ESB256
    "ESB320" -> Algorithm.ESB320
    "ESB384" -> Algorithm.ESB384
    "ESB512" -> Algorithm.ESB512
    "ES256K" -> throw ProtocolException("unsupported_alg", "ES256K keys are verified as VerificationKey.Secp256k1")
    else -> try {
        Algorithm.fromJoseAlgorithmIdentifier(alg)
    } catch (e: Exception) {
        throw ProtocolException("unsupported_alg", "Unsupported JWS alg '$alg'", e)
    }
}

suspend fun verifySignature(alg: String, key: VerificationKey, data: ByteArray, signature: ByteArray): Boolean =
    key.verify(alg, data, signature)

/** The members that identify a public JWK of each key type, in lexicographic order (RFC 7638 and RFC 9964, Section 6). */
private val JWK_MEMBERS = mapOf(
    "EC" to listOf("crv", "kty", "x", "y"),
    "OKP" to listOf("crv", "kty", "x"),
    "RSA" to listOf("e", "kty", "n"),
    "AKP" to listOf("alg", "kty", "pub"),
)

/** [jwk] with only the members that identify the key, ordered as RFC 7638 and RFC 8785 need them. */
fun identifyingJwk(jwk: JsonObject): JsonObject {
    val members = JWK_MEMBERS[jwk.str("kty")] ?: throw ProtocolException("invalid_key", "Unsupported kty '${jwk.str("kty")}'")
    return buildJsonObject { members.forEach { put(it, jwk.str(it)) } }
}

/** RFC 7638 JWK thumbprint (SHA-256, base64url). */
fun jwkThumbprint(jwk: JsonObject): String =
    PlatformCrypto.sha256(identifyingJwk(jwk).toString().encodeToByteArray()).toBase64Url()

/** Strips private members from a JWK. */
fun publicJwk(jwk: JsonObject): JsonObject = JsonObject(jwk.filterKeys { it !in PRIVATE_JWK_MEMBERS })

private val PRIVATE_JWK_MEMBERS = setOf("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv")

fun JsonPrimitive.contentOrNull(): String? = if (isString) content else null

/** Signs a compact JWS with exactly [header] (alg must match [key]) and [payload]. */
suspend fun signJws(header: JsonObject, payload: JsonObject, key: org.multipaz.crypto.AsymmetricKey): String {
    val input = header.toString().encodeToByteArray().toBase64Url() + "." + payload.toString().encodeToByteArray().toBase64Url()
    val sig = key.sign(input.encodeToByteArray())
    return input + "." + sig.toCoseEncoded().toBase64Url()
}
