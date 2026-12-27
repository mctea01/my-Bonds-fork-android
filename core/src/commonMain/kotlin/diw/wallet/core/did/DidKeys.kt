package diw.wallet.core.did

import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.jose.identifyingJwk
import diw.wallet.core.util.Jcs
import diw.wallet.core.util.ProtocolException
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.PublicKey
import org.multipaz.util.toBase64Url

/** Holder identifiers derived from a public key: did:jwk, did:key (multicodec of the key type, or jwk_jcs-pub). */
object DidKeys {
    /** JWK with only the members that identify the key, in RFC 8785 order. */
    fun canonicalJwk(jwk: JsonObject): JsonObject = identifyingJwk(jwk)

    suspend fun didJwk(key: PublicKey): String = "did:jwk:" + Jcs.canonicalBytes(canonicalJwk(key.toJwk())).toBase64Url()

    /** did:key with multicodec 0xEB51 (jwk_jcs-pub): the JCS form of the JWK, as TWDIW uses. */
    suspend fun didKeyJwkJcs(key: PublicKey): String =
        "did:key:z" + Base58.encode(varint(0xeb51) + Jcs.canonicalBytes(canonicalJwk(key.toJwk())))

    /** did:key with the key type's own multicodec ([KeyAlgorithm.multicodec]). */
    fun didKey(key: PublicKey): String {
        val algorithm = KeyAlgorithm.of(key) ?: throw ProtocolException("invalid_key", "No did:key multicodec for this key type")
        return "did:key:z" + Base58.encode(varint(algorithm.multicodec) + algorithm.encodePublicKey(key))
    }

    /** did:key of a BLS12-381 G2 public key (multicodec bls12_381-g2-pub 0xeb), as bbs-2023 issuers use. */
    fun didKeyBls12381G2(publicKey: ByteArray): String {
        if (publicKey.size != 96) throw ProtocolException("invalid_key", "BLS12-381 G2 public keys are 96 bytes")
        return "did:key:z" + Base58.encode(varint(0xeb) + publicKey)
    }

    /** Verification method id of a single-key DID (did:jwk uses #0, did:key repeats the multibase value). */
    fun verificationMethod(did: String): String = when {
        did.startsWith("did:jwk:") -> "$did#0"
        did.startsWith("did:key:") -> did + "#" + did.removePrefix("did:key:")
        else -> did
    }

    internal fun varint(value: Int): ByteArray {
        val out = mutableListOf<Byte>()
        var v = value
        while (true) {
            val b = v and 0x7f
            v = v ushr 7
            if (v == 0) { out += b.toByte(); break }
            out += (b or 0x80).toByte()
        }
        return out.toByteArray()
    }
}
