package diw.wallet.core.oid4vp

import diw.wallet.core.jose.ContentEncryption
import diw.wallet.core.jose.Jwe
import diw.wallet.core.jose.JweKeyManagement
import diw.wallet.core.jose.publicJwk
import org.multipaz.crypto.PublicKey
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url

/**
 * A wallet-controlled key that a Verifier may encrypt a Request Object to (JAR, RFC 9101 section 4). The public half
 * is registered with the Verifier through wallet_metadata.jwks under request_uri_method=post (OpenID4VP 1.0 section
 * 5.10). The private half never leaves the wallet.
 */
class RequestDecryptionKey(val kid: String?, val key: AsymmetricKey, private val method: JweKeyManagement = Jwe.default) {
    /** The public JWK as it goes into wallet_metadata.jwks. */
    suspend fun publicJwk(): JsonObject = key.publicKey.toJwk(buildJsonObject {
        kid?.let { put("kid", it) }
        put("use", "enc")
        put("alg", method.alg)
    })

    companion object {
        /** A fresh key for one request_uri retrieval; it is not reused, so it cannot link requests. */
        suspend fun ephemeral(): RequestDecryptionKey {
            val method = Jwe.default
            return RequestDecryptionKey(PlatformCrypto.randomBytes(12).toBase64Url(), method.decryptionKey(method.createKey())!!, method)
        }
    }
}

/** The content of a decrypted Request Object: claims of an unsigned JWT, or the compact JWS of a Nested JWT. */
sealed class DecryptedRequestObject {
    data class Claims(val claims: JsonObject) : DecryptedRequestObject()
    data class Signed(val compactJws: String) : DecryptedRequestObject()
}

/**
 * Compact JWE with AES-GCM content encryption for Request Objects; [Jwe] supplies the key management. Unlike Multipaz JsonWebEncryption the payload may be a Nested JWT (sign then encrypt, RFC 7519
 * section 11.2), which JAR requires when a Request Object is both signed and encrypted.
 */
object RequestObjectEncryption {
    val ENC_VALUES = ContentEncryption.names

    /** Request object encryption parameters of wallet_metadata (named as in OpenID Connect Discovery 1.0). */
    suspend fun metadata(keys: List<RequestDecryptionKey>): JsonObject {
        val jwks = keys.map { it.publicJwk() }
        return buildJsonObject {
        put("jwks", buildJsonObject { put("keys", JsonArray(jwks)) })
        putJsonArray("request_object_encryption_alg_values_supported") { Jwe.algorithms.forEach { add(it) } }
        putJsonArray("request_object_encryption_enc_values_supported") { ENC_VALUES.forEach { add(it) } }
        }
    }

    /** True for the five-part compact serialization of a JWE. */
    fun isCompactJwe(value: String): Boolean = value.count { it == '.' } == 4

    /**
     * Encrypts [plaintext] to [recipient] (a Verifier using wallet_metadata.jwks). [contentType] is "JWT" for a
     * signed Request Object (Nested JWT) and null for an unsigned claims set.
     */
    suspend fun encrypt(
        plaintext: ByteArray,
        recipient: PublicKey,
        enc: String = "A256GCM",
        kid: String? = null,
        contentType: String? = null,
    ): String {
        val content = contentEncryption(enc)
        val method = Jwe.methods.firstOrNull { it.accepts(recipient.toJwk()) } ?: throw IllegalArgumentException("Not an encryption key")
        val wrapped = method.wrap(recipient, content)
        val header = buildJsonObject {
            put("alg", method.alg)
            put("enc", enc)
            kid?.let { put("kid", it) }
            contentType?.let { put("cty", it) }
            wrapped.headerMembers.forEach { (k, v) -> put(k, v) }
        }
        val headerB64 = header.toString().encodeToByteArray().toBase64Url()
        val iv = PlatformCrypto.randomBytes(12)
        val sealed = try {
            Crypto.encrypt(algorithm = content.algorithm, key = wrapped.contentKey, nonce = iv, messagePlaintext = plaintext, aad = headerB64.encodeToByteArray())
        } finally {
            wrapped.contentKey.close()
        }
        val ciphertext = sealed.copyOfRange(0, sealed.size - TAG_BYTES)
        val tag = sealed.copyOfRange(sealed.size - TAG_BYTES, sealed.size)
        return headerB64 + "." + wrapped.encryptedKey.toBase64Url() + "." + iv.toBase64Url() + "." + ciphertext.toBase64Url() + "." + tag.toBase64Url()
    }

    /** Encrypts a signed Request Object (compact JWS) as a Nested JWT. */
    suspend fun encryptSigned(compactJws: String, recipientJwk: JsonObject, enc: String = "A256GCM"): String =
        encrypt(compactJws.encodeToByteArray(), PublicKey.fromJwk(recipientJwk), enc, recipientJwk.str("kid"), "JWT")

    /**
     * The first usable encryption key in a wallet_metadata [walletMetadata] ("use" and "alg" may be absent, but must not
     * say otherwise), or null when the wallet registered none.
     */
    fun recipientKey(walletMetadata: JsonObject?): JsonObject? {
        val keys = ((walletMetadata?.get("jwks") as? JsonObject)?.get("keys") as? JsonArray) ?: return null
        return Jwe.recipient(keys.filterIsInstance<JsonObject>().filter { it == publicJwk(it) })?.jwk
    }

    /**
     * Decrypts [compact] with a wallet-controlled [key]. A kid in the JWE header must name the key when the key has
     * one. Compression (zip), critical headers, key wrapping and other algorithms are refused.
     */
    suspend fun decrypt(compact: String, key: AsymmetricKey, kid: String? = null): DecryptedRequestObject {
        val parts = compact.split('.')
        require(parts.size == 5) { "Not a compact JWE" }
        val (headerB64, encryptedKey, ivB64, ciphertextB64, tagB64) = parts
        val header = DiwJson.parseToJsonElement(headerB64.fromBase64Url().decodeToString()) as? JsonObject
            ?: throw IllegalArgumentException("JWE header is not a JSON object")
        val method = Jwe.byAlg(header.str("alg")) ?: throw IllegalArgumentException("Unsupported JWE alg ${header.str("alg")}")
        val enc = header.str("enc") ?: throw IllegalArgumentException("JWE enc is missing")
        val content = contentEncryption(enc)
        require("zip" !in header) { "Compressed request objects are not accepted" }
        require("crit" !in header) { "Critical JWE header parameters are not supported" }
        val headerKid = header.str("kid")
        if (kid != null && headerKid != null) require(headerKid == kid) { "JWE kid names another key" }
        val iv = ivB64.fromBase64Url()
        val tag = tagB64.fromBase64Url()
        require(iv.size == 12 && tag.size == TAG_BYTES) { "Unexpected AES-GCM IV or tag length" }
        val cek = method.unwrap(header, encryptedKey.fromBase64Url(), key, content)
        val plaintext = try {
            Crypto.decrypt(algorithm = content.algorithm, key = cek, nonce = iv, messageCiphertext = ciphertextB64.fromBase64Url() + tag, aad = headerB64.encodeToByteArray())
        } finally {
            cek.close()
        }
        val text = plaintext.decodeToString().trim()
        val cty = header.str("cty")
        return when {
            text.startsWith("{") && cty == null -> DecryptedRequestObject.Claims(
                DiwJson.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("Payload is not a JSON object")
            )
            text.count { it == '.' } == 2 -> DecryptedRequestObject.Signed(text)
            else -> throw IllegalArgumentException("Encrypted payload is neither a claims set nor a signed JWT")
        }
    }

    private const val TAG_BYTES = 16

    private fun contentEncryption(enc: String): ContentEncryption =
        ContentEncryption.of(enc) ?: throw IllegalArgumentException("Unsupported JWE enc $enc")
}
