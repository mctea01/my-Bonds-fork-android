package diw.wallet.core.document.pgp

import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.i18n.ct

/** iOS: OpenPGP (Bouncy Castle on the JVM) is not available yet. */
actual object OpenPgp {
    private fun unsupported(): Nothing = throw SigningException(ct("core_ios_unsupported", "OpenPGP"))

    actual fun certificates(data: ByteArray, cardKeys: Set<String>): List<Pair<OpenPgpKeyInfo, ByteArray>> = unsupported()
    actual fun merge(old: ByteArray, update: ByteArray): ByteArray = unsupported()
    actual fun keyBodies(certificate: ByteArray): List<ByteArray> = emptyList()
    actual fun literal(message: ByteArray): OpenPgpPlaintext? = null
    actual fun verifyDetached(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean = false
    actual fun encrypt(data: ByteArray, fileName: String, recipients: List<ByteArray>, armor: Boolean, cardKeys: Set<String>): ByteArray = unsupported()
    actual fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext = unsupported()
}
