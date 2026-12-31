package diw.wallet.core.zk.native

import diw.wallet.core.crypto.CryptoBackend
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.cryptoAesGcm
import diw.wallet.core.zk.ffi.cryptoBlockCipher
import diw.wallet.core.zk.ffi.cryptoDigest
import diw.wallet.core.zk.ffi.cryptoEcMultiply
import diw.wallet.core.zk.ffi.cryptoEcPublicKey
import diw.wallet.core.zk.ffi.cryptoEcUncompress
import diw.wallet.core.zk.ffi.cryptoEcdsaSign
import diw.wallet.core.zk.ffi.cryptoEcdsaVerify
import diw.wallet.core.zk.ffi.cryptoMlDsaSign
import diw.wallet.core.zk.ffi.cryptoEd25519Verify
import diw.wallet.core.zk.ffi.cryptoMlDsaVerify
import diw.wallet.core.zk.ffi.cryptoRsaPkcs1Verify
import diw.wallet.core.zk.ffi.cryptoRsaPssVerify
import diw.wallet.core.zk.ffi.cryptoSecp256k1Recover
import diw.wallet.core.zk.ffi.cryptoSm2Sign
import diw.wallet.core.zk.ffi.cryptoSm2Verify

/** Whether [e] says the native library itself is missing or incomplete (the JVM's LinkageError). */
internal expect fun isLinkageError(e: Throwable): Boolean

/**
 * The Rust library's crypto exports (RustCrypto crates, native/diw-zk-ffi/src/crypto.rs) through the common native
 * interface, first in the chain once the library is in (ZkNative on the JVM, IosZkNative on iOS). An unsupported
 * input, and any failure of the library itself, is no answer.
 */
object NativeCrypto : CryptoBackend {
    override val name: String = "Rust (RustCrypto)"

    private inline fun <T> call(block: () -> T): T? = try {
        block()
    } catch (_: ZkException) {
        null
    } catch (e: Error) {
        if (isLinkageError(e)) null else throw e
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

    override fun mlDsaSign(level: Int, seed: ByteArray, message: ByteArray, sign: Boolean): ByteArray? =
        call { cryptoMlDsaSign(level.toUInt(), seed, message, sign) }

    override fun ecUncompress(curve: String, point: ByteArray): ByteArray? = call { cryptoEcUncompress(curve, point) }

    override fun ecdsaSign(curve: String, scalar: ByteArray, digest: String, message: ByteArray): ByteArray? =
        call { cryptoEcdsaSign(curve, scalar, cryptoDigest(digest, message)) }

    override fun sm2Sign(scalar: ByteArray, id: ByteArray, message: ByteArray): ByteArray? = call { cryptoSm2Sign(scalar, id, message) }

    override fun ecPublicKey(curve: String, scalar: ByteArray): ByteArray? = call { cryptoEcPublicKey(curve, scalar) }

    override fun ecMultiply(curve: String, scalar: ByteArray, point: ByteArray): ByteArray? = call { cryptoEcMultiply(curve, scalar, point) }

    override fun secp256k1Recover(hash: ByteArray, signature: ByteArray): ByteArray? =
        call { cryptoSecp256k1Recover(hash, signature) ?: ByteArray(0) }

    override fun blockCipher(cipher: String, mode: String, encrypt: Boolean, key: ByteArray, iv: ByteArray?, data: ByteArray): ByteArray? =
        call { cryptoBlockCipher(cipher, mode, encrypt, key, iv, data) }

    override fun aesGcm(encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? =
        call { cryptoAesGcm(encrypt, key, nonce, aad, data) }
}
