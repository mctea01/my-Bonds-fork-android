package diw.wallet.core.zkpassport

import diw.wallet.core.x509.Der

/**
 * CSCA public keys in the form zkPassport's certificate packages use (`publicKeyToBytes`): the RSA modulus, or
 * the EC point's x then y. Read from the certificate's own encoding, so curves no provider knows (brainpool P-224,
 * explicit parameters) still compare. Numbers are lowercase hex without leading zeros.
 */
object ZkPassportCsca {
    private val RSA_KEYS = setOf("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10")
    private const val EC_KEY = "1.2.840.10045.2.1"

    /** The key of a DER certificate as numbers: the modulus, or x and y; null for other or compressed keys. */
    fun publicKey(der: ByteArray): List<String>? = runCatching {
        val tbs = Der.parse(der).children()[0].children()
        // version [0], serial, signature algorithm, issuer, validity, subject, then the key.
        val spki = tbs[(if (tbs[0].isContext(0)) 1 else 0) + 5].children()
        val algorithm = spki[0].children()[0].oid()
        val bits = spki[1].bitStringBytes()
        when {
            algorithm in RSA_KEYS -> listOf(number(Der.parse(bits).children()[0].content))
            algorithm == EC_KEY -> {
                if (bits.size < 3 || bits[0] != 4.toByte() || bits.size % 2 == 0) null
                else {
                    val half = (bits.size - 1) / 2
                    listOf(number(bits.copyOfRange(1, 1 + half)), number(bits.copyOfRange(1 + half, bits.size)))
                }
            }
            else -> null
        }
    }.getOrNull()

    /** Whether a package key (hex of the modulus, or of x then y in two equal halves) is [key]. */
    fun same(key: List<String>, packaged: String): Boolean {
        val hex = packaged.removePrefix("0x").lowercase()
        if (hex.isEmpty() || hex.any { it.digitToIntOrNull(16) == null }) return false
        return when (key.size) {
            1 -> normal(hex) == key[0]
            2 -> hex.length % 2 == 0 && hex.length >= 4 &&
                normal(hex.substring(0, hex.length / 2)) == key[0] && normal(hex.substring(hex.length / 2)) == key[1]
            else -> false
        }
    }

    private fun number(b: ByteArray): String = normal(b.toHexString())

    private fun normal(hex: String): String = hex.trimStart('0').ifEmpty { "0" }
}
