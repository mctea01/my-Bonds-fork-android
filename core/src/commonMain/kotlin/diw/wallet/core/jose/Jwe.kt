package diw.wallet.core.jose

import diw.wallet.core.util.str
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SecretKey
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url

/** JWE content encryption (enc) this wallet offers and accepts. */
enum class ContentEncryption(val jose: String, val algorithm: Algorithm, val keyBits: Int) {
    A128GCM("A128GCM", Algorithm.A128GCM, 128),
    A192GCM("A192GCM", Algorithm.A192GCM, 192),
    A256GCM("A256GCM", Algorithm.A256GCM, 256);

    companion object {
        /** The value a party that lists none expects (OpenID4VP 1.0, Section 5.1). */
        val DEFAULT = A128GCM

        val names: List<String> = entries.map { it.jose }

        /** What the wallet names in its own requests and metadata. */
        val offered: List<String> = listOf(A128GCM, A256GCM).map { it.jose }

        fun of(name: String?): ContentEncryption? = entries.firstOrNull { it.jose == name }

        /** The first of [listed] that is implemented, [DEFAULT] when nothing is listed, null when nothing listed is implemented. */
        fun select(listed: List<String>): ContentEncryption? = if (listed.isEmpty()) DEFAULT else listed.firstNotNullOfOrNull { of(it) }
    }
}

/**
 * How the recipient of a JWE obtains the content encryption key (the JWE alg). Requests, responses and metadata reach
 * the implementations only through [Jwe], so a new method, such as ML-KEM once its JOSE registration is final, is one
 * implementation added to [Jwe.methods].
 */
interface JweKeyManagement {
    val alg: String

    /** Whether [jwk] is a public key this method can encrypt to. */
    fun accepts(jwk: JsonObject): Boolean

    /** A new recipient key. */
    suspend fun createKey(): PrivateKey

    /** [key] ready for decryption; null when it belongs to another method. */
    fun decryptionKey(key: PrivateKey): AsymmetricKey?

    /** A compact JWE of [claims] for [recipient]. */
    suspend fun encrypt(
        claims: JsonObject,
        recipient: PublicKey,
        enc: Algorithm,
        apu: ByteString,
        apv: ByteString,
        kid: String?,
        compressionLevel: Int?,
    ): String

    suspend fun decrypt(jwe: String, key: AsymmetricKey): JsonObject

    /** A content key for [recipient], for content [encrypt] cannot carry (a Nested JWT). */
    suspend fun wrap(recipient: PublicKey, enc: ContentEncryption): WrappedContentKey

    /** The content key of a JWE with this [header] and [encryptedKey]. */
    suspend fun unwrap(header: JsonObject, encryptedKey: ByteArray, key: AsymmetricKey, enc: ContentEncryption): SecretKey
}

/** A content key and what the JWE carries for the recipient to obtain it. */
class WrappedContentKey(val headerMembers: JsonObject, val encryptedKey: ByteArray, val contentKey: SecretKey)

/** A public key to encrypt to, with the method that fits it. */
class JweRecipient(val method: JweKeyManagement, val jwk: JsonObject) {
    val key: PublicKey by lazy { PublicKey.fromJwk(jwk) }
    val kid: String? get() = jwk.str("kid")

    suspend fun encrypt(claims: JsonObject, enc: Algorithm, apu: ByteString, apv: ByteString, compressionLevel: Int? = null): String =
        method.encrypt(claims, key, enc, apu, apv, kid, compressionLevel)
}

/** The JWE methods of this wallet, the preferred one first. */
object Jwe {
    val methods: List<JweKeyManagement> = listOf(EcdhEs)

    /** For a party that names no method: the one every OpenID4VC profile requires. */
    val default: JweKeyManagement get() = EcdhEs

    val algorithms: List<String> get() = methods.map { it.alg }

    /** The preferred method among [listed]; the default when none of them is implemented. */
    fun methodFor(listed: List<String>): JweKeyManagement = methods.firstOrNull { it.alg in listed } ?: default

    fun byAlg(alg: String?): JweKeyManagement? = methods.firstOrNull { it.alg == alg }

    /** The method [key] is for; null for a key of another kind. */
    fun methodOf(key: PrivateKey): JweKeyManagement? = methods.firstOrNull { it.decryptionKey(key) != null }

    /** The key to use among [keys] (a JWKS keys array): usable for encryption, by the preferred method. */
    fun recipient(keys: List<JsonElement>): JweRecipient? {
        val usable = keys.filterIsInstance<JsonObject>().filter { it.str("use") == null || it.str("use") == "enc" }
        return methods.firstNotNullOfOrNull { m ->
            usable.firstOrNull { (it.str("alg") == null || it.str("alg") == m.alg) && m.accepts(it) }?.let { JweRecipient(m, it) }
        }
    }

    /** Claims of a compact JWE for [key]. */
    suspend fun decrypt(jwe: String, key: PrivateKey): JsonObject {
        val method = methodOf(key) ?: throw IllegalArgumentException("Not a decryption key")
        return method.decrypt(jwe, method.decryptionKey(key)!!)
    }
}

/** Direct key agreement (alg ECDH-ES, RFC 7518 section 4.6) on the NIST curves, Brainpool, X25519 and X448. */
object EcdhEs : JweKeyManagement {
    override val alg = "ECDH-ES"

    override fun accepts(jwk: JsonObject): Boolean = (jwk.str("kty") == "EC" || jwk.str("kty") == "OKP") &&
        runCatching { EcCurve.fromJwkName(jwk.str("crv")!!).supportsKeyAgreement }.getOrDefault(false)

    override suspend fun createKey(): PrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)

    override fun decryptionKey(key: PrivateKey): AsymmetricKey? =
        (key as? EcPrivateKey)?.takeIf { it.curve.supportsKeyAgreement }?.let { AsymmetricKey.anonymous(it, it.curve.defaultKeyAgreementAlgorithm) }

    override suspend fun encrypt(
        claims: JsonObject,
        recipient: PublicKey,
        enc: Algorithm,
        apu: ByteString,
        apv: ByteString,
        kid: String?,
        compressionLevel: Int?,
    ): String = JsonWebEncryption.encrypt(
        claimsSet = claims,
        recipientPublicKey = recipient as EcPublicKey,
        encAlg = enc,
        apu = apu,
        apv = apv,
        kid = kid,
        compressionLevel = compressionLevel,
    )

    override suspend fun decrypt(jwe: String, key: AsymmetricKey): JsonObject = JsonWebEncryption.decrypt(jwe, key)

    override suspend fun wrap(recipient: PublicKey, enc: ContentEncryption): WrappedContentKey {
        recipient as EcPublicKey
        val ephemeral = Crypto.createEcPrivateKey(recipient.curve)
        val apu = PlatformCrypto.randomBytes(16)
        val header = buildJsonObject {
            put("epk", ephemeral.publicKey.toJwk())
            put("apu", apu.toBase64Url())
        }
        val shared = Crypto.keyAgreement(ephemeral, recipient)
        val contentKey = try {
            concatKdf(shared.toByteArray(), enc, apu, ByteArray(0))
        } finally {
            shared.close()
        }
        return WrappedContentKey(header, ByteArray(0), contentKey)
    }

    override suspend fun unwrap(header: JsonObject, encryptedKey: ByteArray, key: AsymmetricKey, enc: ContentEncryption): SecretKey {
        require(encryptedKey.isEmpty()) { "ECDH-ES must not carry an encrypted key" }
        val epkJwk = header["epk"] as? JsonObject ?: throw IllegalArgumentException("JWE epk is missing")
        require("d" !in epkJwk) { "JWE epk must be a public key" }
        val epk = EcPublicKey.fromJwk(epkJwk)
        val apu = header.str("apu")?.fromBase64Url() ?: ByteArray(0)
        val apv = header.str("apv")?.fromBase64Url() ?: ByteArray(0)
        val shared = key.keyAgreement(epk)
        return try {
            concatKdf(shared.toByteArray(), enc, apu, apv)
        } finally {
            shared.close()
        }
    }

    /** Concat KDF of RFC 7518 section 4.6.2 with SHA-256; AlgorithmID is the enc value for direct key agreement. */
    private suspend fun concatKdf(z: ByteArray, enc: ContentEncryption, apu: ByteArray, apv: ByteArray): SecretKey {
        val bits = enc.keyBits
        val otherInfo = lengthPrefixed(enc.jose.encodeToByteArray()) + lengthPrefixed(apu) + lengthPrefixed(apv) + int32(bits)
        val out = ArrayList<Byte>()
        var round = 1
        try {
            while (out.size < bits / 8) {
                out.addAll(Crypto.digest(Algorithm.SHA256, int32(round) + z + otherInfo).toList())
                round++
            }
            val keyBytes = out.take(bits / 8).toByteArray()
            return SecretKey(keyBytes).also { keyBytes.fill(0) }
        } finally {
            z.fill(0)
        }
    }

    private fun int32(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun lengthPrefixed(data: ByteArray) = int32(data.size) + data
}
