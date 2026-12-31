package diw.wallet.core.document.sign

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.GmSignedData
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Names
import diw.wallet.core.x509.Der
import kotlin.time.Instant

/**
 * Electronic seals (GB/T 38540-2020, GM/T 0031): reading an SESeal (versions 1 to 5), making one for the signer's
 * own SM2 key, and the SES_Signature that stamps a document with it. Version 4 and 5 seals give a version 4
 * signature (the signer certificate and algorithm outside TBS_Sign, an optional time stamp); version 1 to 3 seals
 * give the GM/T 0031-2014 form (both inside TBS_Sign). The ASN.1 is read and written by the common DER code.
 */
internal object OfdSeals {
    const val SM3_WITH_SM2 = "1.2.156.10197.1.501"
    private const val VENDOR = "DIW"

    /** A seal read from its DER: what it says, its authorised signer list (certificates or digests) and its own DER. */
    class Parsed(val der: ByteArray, val info: OfdSealInfo, val certs: List<ByteArray>)

    fun info(der: ByteArray): OfdSealInfo? = parse(der)?.info

    fun parse(der: ByteArray): Parsed? = runCatching {
        val sealEl = GmSignedData.read(der)
        val seal = sealEl.children()
        val sealInfo = seal[0].children()
        val header = sealInfo[0].children()
        if (header[0].string() != "ES") return null
        val version = header[1].long().toInt()
        val esId = sealInfo[1].string()
        val property = sealInfo[2].children()
        val picture = sealInfo[3].children()
        val type = property[0].long().toInt()
        val name = property[1].also { require(it.isString) }.string()
        val times = property.mapNotNull { time(it) }
        val list = property.firstOrNull { it.isUniversal(Der.SEQUENCE) || it.tagClass == Der.CONTEXT }?.let { certList(it) }.orEmpty()
        val makerDer = if (seal.size >= 4) octets(seal[1]) else octets(seal[1].children()[0])
        val maker = Cert.orNull(makerDer)?.let { c -> Names.cn(c.subject) ?: Names.text(c.subject) }
        val info = OfdSealInfo(
            version = version, id = esId, name = name, personal = type == 2,
            validFrom = times.getOrNull(times.size - 2), validTo = times.lastOrNull(),
            pictureType = picture[0].string().lowercase(),
            picture = octets(picture[1]),
            widthMm = runCatching { picture[2].long().toDouble() }.getOrDefault(0.0),
            heightMm = runCatching { picture[3].long().toDouble() }.getOrDefault(0.0),
            maker = maker, signers = list.size,
        )
        Parsed(sealEl.encoded, info, list)
    }.getOrNull()

    private fun octets(e: Der): ByteArray {
        require(e.isUniversal(Der.OCTET_STRING)) { "Expected an OCTET STRING" }
        return e.content
    }

    private fun time(e: Der): Long? =
        if (e.isUniversal(Der.GENERALIZED_TIME) || e.isUniversal(Der.UTC_TIME)) runCatching { e.time().epochSeconds }.getOrNull() else null

    /** Certificates (type 1) or certificate digests (type 2) of the signers a seal allows. */
    private fun certList(e: Der): List<ByteArray> = runCatching {
        val seq = if (e.tagClass == Der.CONTEXT) e.children().singleOrNull()?.takeIf { it.isUniversal(Der.SEQUENCE) } ?: e else e
        seq.children().flatMap { item ->
            when {
                item.isUniversal(Der.OCTET_STRING) -> listOf(item.content)
                item.isUniversal(Der.SEQUENCE) -> item.children().filter { it.isUniversal(Der.OCTET_STRING) }.map { it.content }
                else -> emptyList()
            }
        }
    }.getOrDefault(emptyList())

    /** True when [seal] lets the holder of [cert] (DER) sign with it: listed by certificate or digest, or no list at all. */
    fun allows(seal: Parsed, cert: ByteArray): Boolean = seal.certs.isEmpty() || seal.certs.any {
        it.contentEquals(cert) || it.contentEquals(DocCrypto.digest("SM3", cert)) || it.contentEquals(DocCrypto.digest("SHA-256", cert))
    }

    /** Width and height of a PNG from its header, or null for another file. */
    fun pngSize(png: ByteArray): Pair<Int, Int>? {
        if (png.size < 24 || png[0] != 0x89.toByte() || png[1] != 'P'.code.toByte() || png[12] != 'I'.code.toByte()) return null
        fun u32(o: Int) = ((png[o].toInt() and 0xFF) shl 24) or ((png[o + 1].toInt() and 0xFF) shl 16) or ((png[o + 2].toInt() and 0xFF) shl 8) or (png[o + 3].toInt() and 0xFF)
        return (u32(16) to u32(20)).takeIf { it.first > 0 && it.second > 0 }
    }

    private fun gt(seconds: Long) = DerWriter.generalizedTime(Instant.fromEpochSeconds(seconds))

    private fun ia5(s: String) = DerWriter.tlv(0x16, s.encodeToByteArray())

    /** GM/T 0031-2014 signing time: yyyyMMddHHmmssZ in UTC. */
    internal fun compactTime(epochSeconds: Long): String =
        Instant.fromEpochSeconds(epochSeconds).toString().take(19).filter { it.isDigit() } + "Z"

    /**
     * A version 4 SESeal for the signer's own key: the signer is both the seal maker and the one signer it allows.
     * Valid from now until the signer certificate expires.
     */
    suspend fun make(signer: DocumentSigner, name: String, personal: Boolean, picture: ByteArray, widthMm: Int, heightMm: Int, nowSeconds: Long): ByteArray {
        val cert = signer.certificateChain.firstOrNull() ?: throw SigningException(ct("core_key_no_certificate"))
        val parsed = Cert.orNull(cert) ?: throw SigningException(ct("core_key_no_certificate"))
        val until = parsed.notAfter.epochSeconds
        if (until <= nowSeconds) throw SigningException(ct("core_ofd_seal_cert_expired"))
        val header = DerWriter.sequence(ia5("ES"), DerWriter.integer(4), ia5(VENDOR))
        val property = DerWriter.sequence(
            DerWriter.integer(if (personal) 2L else 1L), DerWriter.utf8(name), DerWriter.integer(1),
            DerWriter.sequence(DerWriter.octetString(cert)), gt(nowSeconds), gt(nowSeconds - 60), gt(until),
        )
        val pic = DerWriter.sequence(ia5("PNG"), DerWriter.octetString(picture), DerWriter.integer(widthMm.toLong()), DerWriter.integer(heightMm.toLong()))
        val esId = VENDOR + DocCrypto.randomBytes(8).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        val sealInfo = DerWriter.sequence(header, ia5(esId), property, pic)
        val signature = signer.sign(sealInfo)
        if (!GmSignedData.verifySignature(parsed, SM3_WITH_SM2, null, sealInfo, signature)) throw SigningException(ct("core_jds_mismatch"))
        return DerWriter.sequence(sealInfo, DerWriter.octetString(cert), DerWriter.oid(SM3_WITH_SM2), DerWriter.bitString(signature))
    }

    /**
     * The SES_Signature stamping [signed] (the Signature.xml bytes) with [seal]: TBS_Sign with the SM3 digest of
     * [signed] and [property] (the Signature.xml path), signed by [signer]; a version 4 signature carries an RFC 3161
     * token over the signature value when [timestamper] gives one ([token] takes the token out of the response).
     * Checked before it is returned.
     */
    suspend fun signature(seal: Parsed, signer: DocumentSigner, signed: ByteArray, property: String, nowSeconds: Long, timestamper: Timestamper?, token: (ByteArray) -> ByteArray): ByteArray {
        val cert = signer.certificateChain.firstOrNull() ?: throw SigningException(ct("core_key_no_certificate"))
        val parsed = Cert.orNull(cert) ?: throw SigningException(ct("core_key_no_certificate"))
        val hash = DerWriter.bitString(DocCrypto.digest("SM3", signed))
        val v4 = seal.info.version >= 4
        val tbs = if (v4) {
            DerWriter.sequence(DerWriter.integer(4), seal.der, gt(nowSeconds), hash, ia5(property))
        } else {
            DerWriter.sequence(
                DerWriter.integer(seal.info.version.toLong()), seal.der, DerWriter.bitString(compactTime(nowSeconds).encodeToByteArray()), hash, ia5(property),
                DerWriter.octetString(cert), DerWriter.oid(SM3_WITH_SM2),
            )
        }
        val value = signer.sign(tbs)
        if (!GmSignedData.verifySignature(parsed, SM3_WITH_SM2, null, tbs, value)) throw SigningException(ct("core_jds_mismatch"))
        if (!v4) return DerWriter.sequence(tbs, DerWriter.bitString(value))
        val parts = mutableListOf(tbs, DerWriter.octetString(cert), DerWriter.oid(SM3_WITH_SM2), DerWriter.bitString(value))
        timestamper?.timestamp(value)?.let { parts += DerWriter.context(0, DerWriter.bitString(token(it))) }
        return DerWriter.sequenceOf(parts)
    }
}
