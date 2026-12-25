package diw.wallet.core.zk.native

import diw.wallet.core.crypto.CryptoBackend
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.cryptoBlockCipher
import diw.wallet.core.zk.native.bindings.cryptoDigest
import diw.wallet.core.zk.native.bindings.cryptoEcPublicKey
import diw.wallet.core.zk.native.bindings.cryptoEcUncompress
import diw.wallet.core.zk.native.bindings.cryptoEcdsaSign
import diw.wallet.core.zk.native.bindings.cryptoEcdsaVerify
import diw.wallet.core.zk.native.bindings.cryptoEd25519Verify
import diw.wallet.core.zk.native.bindings.cryptoMlDsaVerify
import diw.wallet.core.zk.native.bindings.cryptoRsaPkcs1Verify
import diw.wallet.core.zk.native.bindings.cryptoRsaPssVerify
import diw.wallet.core.zk.native.bindings.cryptoSecp256k1Recover
import diw.wallet.core.zk.native.bindings.cryptoSm2Sign
import diw.wallet.core.zk.native.bindings.cryptoSm2Verify

/**
 * The Rust library's crypto exports (RustCrypto crates, native/diw-zk-ffi/src/crypto.rs), first in the chain once
 * [ZkNative] has loaded the library. An unsupported input, and any failure of the library itself, is no answer.
 */
object NativeCrypto : CryptoBackend {
    override val name: String = "Rust (RustCrypto)"

    private inline fun <T> call(block: () -> T): T? = try {
        block()
    } catch (_: ZkException) {
        null
    } catch (_: LinkageError) {
        null
    }

    override fun digest(algorithm: String, data: ByteArray): ByteArray? = call { cryptoDigest(algorithm, data) }

    override fun rsaPkcs1Verify(modulus: ByteArray, exponent: ByteArray, digest: String, message: ByteArray?, hash: ByteArray, signature: ByteArray): Boolean? =
        call { cryptoRsaPkcs1Verify(modulus, exponent, digest, hash, signature) }

    override fun rsaPssVerify(
        modulus: ByteArray, exponent: ByteArray, digest: String, mgfDigest: String, saltLength: Int,
        message: ByteArray?, hash: ByteArray, signature: ByteArray,
    ): Boolean? = if (saltLength < 0) null else call { cryptoRsaPssVerify(modulus, exponent, digest, mgfDigest, saltLength.toUInt(), hash, signature) }

    override fun ecdsaVerify(curve: String, point: ByteArray, hash: ByteArray, signature: ByteArray): Boolean? =
        call { cryptoEcdsaVerify(curve, point, hash, signature) }

    override fun sm2Verify(point: ByteArray, id: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        call { cryptoSm2Verify(point, id, message, signature) }

    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        call { cryptoEd25519Verify(publicKey, message, signature) }

    override fun mlDsaVerify(level: Int, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean? =
        call { cryptoMlDsaVerify(level.toUInt(), publicKey, message, signature) }

    override fun ecUncompress(curve: String, point: ByteArray): ByteArray? = call { cryptoEcUncompress(curve, point) }

    override fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? =
        call { cryptoEcdsaSign(curve, scalar, cryptoDigest(digest, message)) }

    override fun sm2Sign(scalar: ByteArray, id: ByteArray, message: ByteArray): ByteArray? = call { cryptoSm2Sign(scalar, id, message) }

    override fun ecPublicKey(curve: String, scalar: ByteArray): ByteArray? = call { cryptoEcPublicKey(curve, scalar) }

    override fun secp256k1Recover(hash: ByteArray, signature: ByteArray): ByteArray? =
        call { cryptoSecp256k1Recover(hash, signature) ?: ByteArray(0) }

    override fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? =
        call { cryptoBlockCipher(cipher, mode, encrypt, key, iv, data) }
}
