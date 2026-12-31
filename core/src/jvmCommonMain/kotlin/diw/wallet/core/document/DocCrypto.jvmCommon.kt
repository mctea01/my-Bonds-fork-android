package diw.wallet.core.document

import diw.wallet.core.crypto.CryptoChain
import java.security.SecureRandom

/** Digests, block ciphers and key recovery through the crypto chain ([CryptoChain]); certificates through Bouncy Castle. */
actual object DocCrypto {
    private val random = SecureRandom()

    actual fun digest(algorithm: String, data: ByteArray): ByteArray = CryptoChain.digest(algorithm, data)

    actual fun aesCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        CryptoChain.blockCipher("AES", "CBC", encrypt, key, iv, data)

    actual fun aesEcb(encrypt: Boolean, key: ByteArray, block: ByteArray): ByteArray =
        CryptoChain.blockCipher("AES", "ECB", encrypt, key, null, block)

    actual fun desEdeCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        CryptoChain.blockCipher("DESede", "CBC", encrypt, key, iv, data)

    actual fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    actual fun keccak256(data: ByteArray): ByteArray = CryptoChain.digest("KECCAK-256", data)

    actual fun ecRecoverAddress(hash: ByteArray, signature: ByteArray): ByteArray? = DocCryptoUtil.ecRecoverAddress(hash, signature)

    actual fun certificatesIn(data: ByteArray): List<ByteArray> = Bc.certificates(data)

    actual fun caIssuerUrls(der: ByteArray): List<String> = Bc.holder(der)?.let { Bc.caIssuers(it) }.orEmpty()

    actual fun certificatePolicies(der: ByteArray): List<String> = runCatching {
        val ext = Bc.holder(der)?.extensions ?: return emptyList()
        org.bouncycastle.asn1.x509.CertificatePolicies.fromExtensions(ext)?.policyInformation?.map { it.policyIdentifier.id }.orEmpty()
    }.getOrDefault(emptyList())
}
