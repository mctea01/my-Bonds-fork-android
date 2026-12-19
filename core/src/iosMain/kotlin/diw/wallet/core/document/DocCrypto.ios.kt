package diw.wallet.core.document

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.ios.secureRandomBytes
import diw.wallet.core.x509.Der
import diw.wallet.core.x509.X509Details
import diw.wallet.core.x509.X509Names
import kotlin.io.encoding.Base64

/** iOS: digests, block ciphers and key recovery through the crypto chain ([CryptoChain]). */
actual object DocCrypto {
    actual fun digest(algorithm: String, data: ByteArray): ByteArray = CryptoChain.digest(algorithm, data)

    actual fun aesCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        CryptoChain.blockCipher("AES", "CBC", encrypt, key, iv, data)

    actual fun aesEcb(encrypt: Boolean, key: ByteArray, block: ByteArray): ByteArray =
        CryptoChain.blockCipher("AES", "ECB", encrypt, key, null, block)

    actual fun desEdeCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        CryptoChain.blockCipher("DESede", "CBC", encrypt, key, iv, data)

    actual fun randomBytes(size: Int): ByteArray = secureRandomBytes(size)

    actual fun keccak256(data: ByteArray): ByteArray = CryptoChain.digest("KECCAK-256", data)

    actual fun ecRecoverAddress(hash: ByteArray, signature: ByteArray): ByteArray? = DocCryptoUtil.ecRecoverAddress(hash, signature)

    actual fun certificatesIn(data: ByteArray): List<ByteArray> {
        val text = runCatching { data.decodeToString() }.getOrNull()
        if (text != null && "-----BEGIN CERTIFICATE-----" in text) {
            return Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----").findAll(text)
                .mapNotNull { m -> runCatching { Base64.Mime.decode(m.groupValues[1].filterNot { it.isWhitespace() }) }.getOrNull() }.toList()
        }
        if (runCatching { X509Details.parse(data) }.isSuccess) return listOf(data)
        // PKCS #7 / CMS SignedData: ContentInfo { contentType, [0] SignedData { ..., [0] certificates } }.
        return runCatching {
            val signedData = Der.parse(data).children()[1].children().first()
            signedData.children().firstOrNull { it.isContext(0) && it.constructed }?.children()?.map { it.encoded }.orEmpty()
        }.getOrDefault(emptyList())
    }

    actual fun caIssuerUrls(der: ByteArray): List<String> = runCatching {
        val ext = X509Details.parse(der).extension(X509Names.AUTHORITY_INFO_ACCESS) ?: return emptyList()
        Der.parse(ext.value).children().mapNotNull { d ->
            val (method, location) = d.children().let { it[0].oid() to it[1] }
            // id-ad-caIssuers with a uniformResourceIdentifier ([6] IA5String).
            if (method == "1.3.6.1.5.5.7.48.2" && location.isContext(6)) location.content.decodeToString() else null
        }.filter { it.startsWith("http://") || it.startsWith("https://") }
    }.getOrDefault(emptyList())

    actual fun certificatePolicies(der: ByteArray): List<String> =
        runCatching { X509Details.parse(der).policies.orEmpty() }.getOrDefault(emptyList())
}
