package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der
import kotlin.time.Instant

/**
 * SignedData under the Chinese national OIDs (GM/T 0010, used by GB/T 35275 and OFD digital signatures):
 * 1.2.156.10197.6.1.4.2.2 instead of 1.2.840.113549.1.7.2, SM2 with SM3, with or without signed attributes. The
 * structure is read directly (BER is accepted) and the signature checked through the crypto chain, so every platform
 * reports the same.
 */
internal class GmSignedData private constructor(
    val certificates: List<Cert>,
    val signers: List<Signer>,
    val content: ByteArray?,
    /** True for the national OIDs (GB/T 35275), false for a PKCS#7 SignedData. */
    val isGmOids: Boolean,
) {
    class Signer(
        /** The issuer name (DER) and serial number of the signer's certificate, when the signer names it so. */
        val issuer: ByteArray?,
        val serial: ByteArray?,
        val digestOid: String,
        val signatureOid: String,
        /** The signed attributes as the DER SET they are signed as, or null when the content is signed directly. */
        val signedAttributes: ByteArray?,
        val signature: ByteArray,
        /** An RFC 3161 token over the signature value (unsigned attribute id-aa-signatureTimeStampToken). */
        val timestampToken: ByteArray? = null,
    )

    /** Verifies [signer] over [data] (the detached or encapsulated content) with [cert]. */
    fun verify(signer: Signer, cert: Cert, data: ByteArray): Check {
        val attrs = signer.signedAttributes
        val toVerify = if (attrs != null) {
            val md = runCatching {
                Der.parse(attrs).children().firstOrNull { it.children()[0].oid() == MESSAGE_DIGEST }?.children()?.get(1)?.children()?.get(0)?.content
            }.getOrNull() ?: return Check.FAIL
            val expected = DocCrypto.digest(AlgorithmNames.jcaDigest(signer.digestOid), data)
            if (!md.contentEquals(expected)) return Check.FAIL
            attrs
        } else data
        return if (verifySignature(cert, signer.signatureOid, signer.digestOid, toVerify, signer.signature)) Check.PASS else Check.FAIL
    }

    fun signerCertificate(signer: Signer): Cert? = certificates.firstOrNull { c ->
        signer.issuer == null || signer.serial == null || (Names.equal(c.issuer, signer.issuer) && Names.sameSerial(c.serial, signer.serial))
    }

    companion object {
        const val GM_SIGNED_DATA = "1.2.156.10197.6.1.4.2.2"
        const val GM_DATA = "1.2.156.10197.6.1.4.2.1"
        const val TIMESTAMP_TOKEN = "1.2.840.113549.1.9.16.2.14"
        private const val MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
        private const val SHA256 = "2.16.840.1.101.3.4.2.1"

        /** The first object of [der] in DER, BER (indefinite lengths, constructed strings) converted; trailing bytes ignored. */
        fun read(der: ByteArray): Der = Der.parse(Ber.normalize(der))

        /** The report of a GM/T 0010 SignedData file: each signer checked over the encapsulated or [detached] content. */
        suspend fun report(bytes: ByteArray, detached: ByteArray?, fileName: String?, base: DocumentReport, checks: CmsCore, now: Instant): DocumentReport {
            val gm = parse(bytes)
            val content = gm.content ?: detached
            val sigs = gm.signers.mapIndexed { i, s ->
                val cert = gm.signerCertificate(s)
                val problems = ArrayList<String>()
                val integrity = when {
                    cert == null -> { problems.add(ct("core_sig_no_signer_cert")); Check.NOT_CHECKED }
                    content == null -> Check.NOT_CHECKED
                    else -> gm.verify(s, cert, content).also { if (it == Check.FAIL) problems.add(ct("core_sig_value_mismatch")) }
                }
                val n = if (content == null) mutableListOf(ct("core_sig_detached_needs_content")) else mutableListOf()
                checks.evaluate(SignatureFormat.CADES, fileName ?: ct("core_signer_n", i + 1), AlgorithmNames.signature(s.signatureOid, s.digestOid), cert,
                    gm.certificates, integrity, null, null, emptyList(), emptyList(), now, problems, n, coversWhole = content != null)
            }
            return base.copy(format = DocumentFormat.CMS_SIGNED, signatures = sigs, notes = listOf(ct("core_gm_signed_data")))
        }

        fun isGm(der: ByteArray): Boolean = runCatching { read(der).children()[0].oid() == GM_SIGNED_DATA }.getOrDefault(false)

        /** Parses a ContentInfo holding SignedData (GM or PKCS#7 OIDs). */
        fun parse(der: ByteArray): GmSignedData {
            val ci = read(der).children()
            val sd = ci[1].inner().children()
            var certs = emptyList<Cert>()
            var signerInfos: List<Der>? = null
            var content: ByteArray? = null
            for (e in sd) {
                when {
                    e.isContext(0) -> certs = e.children().mapNotNull { Cert.orNull(it.encoded) }
                    e.tagClass == Der.CONTEXT -> {}
                    e.isUniversal(Der.SEQUENCE) && e.children().firstOrNull()?.isUniversal(Der.OID) == true -> {
                        content = e.children().getOrNull(1)?.takeIf { it.tagClass == Der.CONTEXT }?.let { t ->
                            runCatching { t.inner().takeIf { it.isUniversal(Der.OCTET_STRING) }?.content }.getOrNull()
                        }
                    }
                    e.isUniversal(Der.SET) -> signerInfos = e.children()
                }
            }
            val signers = signerInfos?.map { parseSigner(it.children()) }.orEmpty()
            return GmSignedData(certs, signers, content, ci[0].oid() == GM_SIGNED_DATA)
        }

        private fun parseSigner(s: List<Der>): Signer {
            var i = 1
            val sid = s[i++].takeIf { it.isUniversal(Der.SEQUENCE) }?.children()?.takeIf { it.size == 2 && it[1].isUniversal(Der.INTEGER) }
            val digestOid = s[i++].children()[0].oid()
            var attrs: ByteArray? = null
            if (s[i].isContext(0)) {
                attrs = DerWriter.tlv(0x31, s[i].content)
                i++
            }
            val sigOid = s[i++].children()[0].oid()
            val value = s[i++].content
            val unsigned = s.getOrNull(i)?.takeIf { it.isContext(1) }?.children()
            val token = unsigned?.firstOrNull { it.children()[0].oid() == TIMESTAMP_TOKEN }?.children()?.get(1)?.children()?.get(0)?.encoded
            return Signer(sid?.get(0)?.encoded, sid?.get(1)?.content, digestOid, sigOid, attrs, value, token)
        }

        /**
         * Verifies a raw signature (SM2 with SM3, RSA, ECDSA) over [data] with [cert]; [digestOid] is the digest of the
         * algorithms that do not name one (SHA-256 when absent). False when it does not verify or cannot be checked.
         */
        fun verifySignature(cert: Cert, signatureOid: String, digestOid: String?, data: ByteArray, signature: ByteArray): Boolean = runCatching {
            if (signatureOid !in SIGNATURE_OIDS) return false
            Signatures.verify(cert.spki, DerWriter.algorithm(signatureOid), data, signature, digestOid ?: SHA256) == true
        }.getOrDefault(false)

        /** SM2 with SM3, RSA PKCS #1 v1.5 and ECDSA, as GM/T 0010 and OFD signers use them. */
        private val SIGNATURE_OIDS = setOf(
            "1.2.156.10197.1.501", "1.2.156.10197.1.301.1", "1.2.156.10197.1.301",
            "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.1",
            "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4", "1.2.840.10045.2.1",
        )
    }
}
