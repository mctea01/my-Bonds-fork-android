package diw.wallet.core.pki

import diw.wallet.core.x509.Der
import kotlin.time.Instant

/** One CMS attribute (RFC 5652 5.3): its type, the type's encoding and the values. */
class CmsAttribute(val type: String, val typeEncoded: ByteArray, val values: List<Der>) {
    val first: Der? get() = values.firstOrNull()
}

/**
 * A CMS SignedData (RFC 5652 5) read from a ContentInfo in DER or BER. Only the first object of the input counts, so
 * the zero padding of a PDF /Contents and stray end-of-contents octets after a BER encoding are ignored.
 */
class CmsSignedData private constructor(
    val encoded: ByteArray,
    val contentType: String,
    /** The encapsulated content (eContent), null when detached. */
    val content: ByteArray?,
    val digestAlgorithms: List<String>,
    val certificates: List<ByteArray>,
    val crls: List<ByteArray>,
    /** OCSP responses carried as otherRevocationInfo (RFC 5940, id-ri-ocsp-response). */
    val ocsps: List<ByteArray>,
    val signers: List<CmsSigner>,
    /** Every CertificateChoices element of certificates as encoded (for the CAdES ats-hash-index). */
    val certificateChoices: List<ByteArray>,
    /** Every RevocationInfoChoice element of crls as encoded. */
    val revocationChoices: List<ByteArray>,
    /** The encapContentInfo eContentType as encoded. */
    val contentTypeEncoded: ByteArray,
) {
    companion object {
        const val SIGNED_DATA = "1.2.840.113549.1.7.2"
        const val DATA = "1.2.840.113549.1.7.1"
        const val TST_INFO = "1.2.840.113549.1.9.16.1.4"

        fun parse(bytes: ByteArray): CmsSignedData {
            val der = Ber.normalize(bytes)
            val ci = Der.parse(der).children()
            require(ci[0].oid() == SIGNED_DATA) { "Not a SignedData: ${ci[0].oid()}" }
            val sd = ci[1].inner().children()
            var i = 1
            val digests = sd[i++].children().map { it.children()[0].oid() }
            val encap = sd[i++].children()
            val contentType = encap[0].oid()
            val content = encap.getOrNull(1)?.inner()?.let { if (it.isUniversal(Der.OCTET_STRING)) it.content else it.encoded }
            val certs = ArrayList<ByteArray>()
            val crls = ArrayList<ByteArray>()
            val ocsps = ArrayList<ByteArray>()
            val certChoices = ArrayList<ByteArray>()
            val revChoices = ArrayList<ByteArray>()
            while (i < sd.size && !sd[i].isUniversal(Der.SET)) {
                val e = sd[i++]
                when {
                    // CertificateChoices: only certificate (a SEQUENCE); attribute and other certificates are skipped.
                    e.isContext(0) -> e.children().forEach { c ->
                        certChoices.add(c.encoded)
                        if (c.isUniversal(Der.SEQUENCE)) certs.add(c.encoded)
                    }
                    e.isContext(1) -> for (r in e.children()) {
                        revChoices.add(r.encoded)
                        if (r.isUniversal(Der.SEQUENCE)) crls.add(r.encoded)
                        else if (r.isContext(1)) {
                            // OtherRevocationInfoFormat { otherRevInfoFormat, otherRevInfo } in IMPLICIT [1].
                            val f = r.children()
                            if (f.size == 2 && f[0].oid() == "1.3.6.1.5.5.7.16.2") ocsps.add(f[1].encoded)
                        }
                    }
                }
            }
            val signers = if (i < sd.size) sd[i].children().map { CmsSigner.parse(it) } else emptyList()
            return CmsSignedData(der, contentType, content, digests, certs, crls, ocsps, signers, certChoices, revChoices, encap[0].encoded)
        }

        fun orNull(bytes: ByteArray): CmsSignedData? = runCatching { parse(bytes) }.getOrNull()
    }
}

/** One SignerInfo (RFC 5652 5.3). */
class CmsSigner private constructor(
    val encoded: ByteArray,
    val version: Int,
    /** IssuerAndSerialNumber: the issuer Name DER and the serial INTEGER content. */
    val issuer: ByteArray?,
    val serial: ByteArray?,
    /** SubjectKeyIdentifier form of the signer identifier. */
    val subjectKeyId: ByteArray?,
    val digestAlgorithm: String,
    /** The signed attributes as they are encoded, with the [0] tag (null when absent). */
    val signedAttributesEncoded: ByteArray?,
    val signedAttributes: List<CmsAttribute>,
    val signatureAlgorithm: ByteArray,
    val signature: ByteArray,
    val unsignedAttributes: List<CmsAttribute>,
    /** The version, sid, digestAlgorithm and signature fields as encoded (for the CAdES archive time stamp input). */
    val versionEncoded: ByteArray,
    val sidEncoded: ByteArray,
    val digestAlgorithmEncoded: ByteArray,
    val signatureEncoded: ByteArray,
) {
    val signatureAlgorithmOid: String get() = Der.parse(signatureAlgorithm).children()[0].oid()

    fun signed(oid: String): CmsAttribute? = signedAttributes.firstOrNull { it.type == oid }
    fun unsigned(oid: String): CmsAttribute? = unsignedAttributes.firstOrNull { it.type == oid }

    /** Whether [cert] is the one the signer identifier names; without a SKI extension the key id is SHA-1 of the SPKI, as Bouncy Castle matches it. */
    fun matches(cert: Cert): Boolean = when {
        subjectKeyId != null -> (cert.subjectKeyId ?: Digests.digest(Digests.SHA1, cert.spki))?.contentEquals(subjectKeyId) == true
        issuer != null && serial != null -> Names.sameSerial(serial, cert.serial) && Names.equal(issuer, cert.issuer)
        else -> false
    }

    /** The signingTime attribute (RFC 5652 11.3). */
    val signingTime: Instant? get() = signed(SIGNING_TIME)?.first?.let { runCatching { it.time() }.getOrNull() }

    /** The messageDigest attribute value. */
    val messageDigest: ByteArray? get() = signed(MESSAGE_DIGEST)?.first?.takeIf { it.isUniversal(Der.OCTET_STRING) }?.content

    /** What the signature value covers: the signed attributes re-tagged as a SET (RFC 5652 5.4), or null without them. */
    val signedAttributesForSignature: ByteArray?
        get() = signedAttributesEncoded?.let { byteArrayOf(0x31) + it.copyOfRange(1, it.size) }

    enum class Outcome { VALID, DIGEST_MISMATCH, DIGEST_MISSING, CONTENT_TYPE_MISMATCH, CONTENT_TYPE_MISSING, SIGNATURE_MISMATCH, UNSUPPORTED }

    /**
     * Checks this signer with [cert]'s key over [content] (or its precomputed [contentDigest], made with this
     * signer's digest algorithm). [contentType] is the eContentType the contentType attribute must name.
     */
    fun verify(cert: Cert, content: ByteArray?, contentDigest: ByteArray? = null, contentType: String = CmsSignedData.DATA): Outcome {
        val attrs = signedAttributesForSignature
        if (attrs != null) {
            val digest = contentDigest ?: content?.let { Digests.digest(digestAlgorithm, it) } ?: return Outcome.UNSUPPORTED
            // RFC 5652 5.3: with signed attributes, content-type and message-digest must both be present.
            val ct = signed(CONTENT_TYPE)?.first ?: return Outcome.CONTENT_TYPE_MISSING
            if (runCatching { ct.oid() }.getOrNull() != contentType) return Outcome.CONTENT_TYPE_MISMATCH
            val md = messageDigest ?: return Outcome.DIGEST_MISSING
            if (!md.contentEquals(digest)) return Outcome.DIGEST_MISMATCH
            return when (Signatures.verify(cert.spki, signatureAlgorithm, attrs, signature, digestAlgorithm)) {
                true -> Outcome.VALID
                false -> Outcome.SIGNATURE_MISMATCH
                null -> Outcome.UNSUPPORTED
            }
        }
        val result = if (content != null) Signatures.verify(cert.spki, signatureAlgorithm, content, signature, digestAlgorithm)
        else if (contentDigest != null) Signatures.verifyDigest(cert.spki, signatureAlgorithm, digestAlgorithm, contentDigest, signature)
        else null
        return when (result) {
            true -> Outcome.VALID
            false -> Outcome.SIGNATURE_MISMATCH
            null -> Outcome.UNSUPPORTED
        }
    }

    companion object {
        const val CONTENT_TYPE = "1.2.840.113549.1.9.3"
        const val MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
        const val SIGNING_TIME = "1.2.840.113549.1.9.5"
        const val SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12"
        const val SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"
        const val SIGNATURE_TIME_STAMP = "1.2.840.113549.1.9.16.2.14"
        const val ADOBE_REVOCATION = "1.2.840.113583.1.1.8"

        fun parse(d: Der): CmsSigner {
            val f = d.children()
            var i = 0
            val version = f[i++].long().toInt()
            val sid = f[i++]
            var issuer: ByteArray? = null
            var serial: ByteArray? = null
            var ski: ByteArray? = null
            if (sid.isContext(0)) ski = sid.content else {
                val p = sid.children()
                issuer = p[0].encoded
                serial = p[1].content
            }
            val digestField = f[i++]
            val digest = digestField.children()[0].oid()
            var signedEncoded: ByteArray? = null
            var signed = emptyList<CmsAttribute>()
            if (f[i].isContext(0)) {
                signedEncoded = f[i].encoded
                signed = attributes(f[i])
                i++
            }
            val sigAlg = f[i++].encoded
            val signatureField = f[i++]
            val unsigned = if (i < f.size && f[i].isContext(1)) attributes(f[i]) else emptyList()
            return CmsSigner(d.encoded, version, issuer, serial, ski, digest, signedEncoded, signed, sigAlg, signatureField.content, unsigned,
                f[0].encoded, sid.encoded, digestField.encoded, signatureField.encoded)
        }

        private fun attributes(set: Der): List<CmsAttribute> = set.children().map { a ->
            val p = a.children()
            CmsAttribute(p[0].oid(), p[0].encoded, p[1].children())
        }
    }
}

/** ESS signing certificate attributes (RFC 2634 5.4, RFC 5035): the hash of the signer certificate the signature binds. */
object EssCertId {
    /** Hash algorithm and hash of the first ESSCertID(v2) in a SigningCertificate(V2) attribute value. */
    fun first(value: Der, v2: Boolean): Pair<String, ByteArray>? = runCatching {
        val certs = value.children()[0].children()
        val id = certs[0].children()
        if (v2) {
            if (id[0].isUniversal(Der.SEQUENCE)) id[0].children()[0].oid() to id[1].content
            else Digests.SHA256 to id[0].content
        } else Digests.SHA1 to id[0].content
    }.getOrNull()

    /** The IssuerSerial of the first ESSCertID(v2), when present: the issuer GeneralNames and serial content. */
    fun issuerSerial(value: Der, v2: Boolean): Pair<Der, ByteArray>? = runCatching {
        val id = value.children()[0].children()[0].children()
        val rest = id.drop(if (v2 && id[0].isUniversal(Der.SEQUENCE)) 2 else 1)
        val isr = rest.firstOrNull { it.isUniversal(Der.SEQUENCE) } ?: return null
        val p = isr.children()
        p[0] to p[1].content
    }.getOrNull()
}
