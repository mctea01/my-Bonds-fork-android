package diw.wallet.core.pki

import diw.wallet.core.x509.Der
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/** CRL reason codes (RFC 5280 5.3.1). */
object CrlReason {
    const val UNSPECIFIED = 0
    const val KEY_COMPROMISE = 1
    const val CA_COMPROMISE = 2
    const val AFFILIATION_CHANGED = 3
    const val SUPERSEDED = 4
    const val CESSATION_OF_OPERATION = 5
    const val CERTIFICATE_HOLD = 6
}

/** An X.509 CRL (RFC 5280 5). */
class Crl private constructor(
    val der: ByteArray,
    val tbs: ByteArray,
    val signatureAlgorithm: ByteArray,
    val signature: ByteArray,
    val issuer: ByteArray,
    val thisUpdate: Instant,
    val nextUpdate: Instant?,
    private val revoked: Map<String, Entry>,
) {
    class Entry(val date: Instant, val reason: Int?)

    /** The entry for the serial INTEGER content [serial], or null when it is not listed. */
    fun entry(serial: ByteArray): Entry? = revoked[Names.serialHex(serial)]

    val size: Int get() = revoked.size

    /** Whether [issuer] signed this CRL. */
    fun signedBy(issuer: Cert): Boolean = Signatures.verify(issuer.spki, signatureAlgorithm, tbs, signature) == true

    companion object {
        fun parse(raw: ByteArray): Crl {
            val der = if (raw.size > 10 && raw.copyOfRange(0, 10).decodeToString().startsWith("-----BEGIN")) {
                val text = raw.decodeToString()
                Base64.Mime.decode(text.substringAfter("-----BEGIN X509 CRL-----").substringBefore("-----END"))
            } else raw
            val parts = Der.parse(der).children()
            val tbs = parts[0].children()
            var i = if (tbs[0].isUniversal(Der.INTEGER)) 1 else 0
            i++ // signature algorithm
            val issuer = tbs[i++].encoded
            val thisUpdate = tbs[i++].time()
            var nextUpdate: Instant? = null
            if (i < tbs.size && (tbs[i].isUniversal(Der.UTC_TIME) || tbs[i].isUniversal(Der.GENERALIZED_TIME))) nextUpdate = tbs[i++].time()
            val revoked = HashMap<String, Entry>()
            if (i < tbs.size && tbs[i].isUniversal(Der.SEQUENCE)) {
                for (r in tbs[i].children()) {
                    val f = r.children()
                    var reason: Int? = null
                    if (f.size > 2) {
                        for (ext in f[2].children()) {
                            val e = ext.children()
                            if (e[0].oid() == "2.5.29.21") reason = runCatching { Der.parse(e.last().content).long().toInt() }.getOrNull()
                        }
                    }
                    revoked[Names.serialHex(f[0].content)] = Entry(f[1].time(), reason)
                }
            }
            return Crl(der, parts[0].encoded, parts[1].encoded, parts[2].bitStringBytes(), issuer, thisUpdate, nextUpdate, revoked)
        }

        fun orNull(raw: ByteArray): Crl? = runCatching { parse(raw) }.getOrNull()
    }
}

/** A BasicOCSPResponse (RFC 6960 4.2.1). */
class OcspResponse private constructor(
    val tbs: ByteArray,
    val producedAt: Instant,
    val responses: List<Single>,
    val signatureAlgorithm: ByteArray,
    val signature: ByteArray,
    val certificates: List<ByteArray>,
) {
    sealed class Status {
        data object Good : Status()
        class Revoked(val time: Instant, val reason: Int?) : Status()
        data object Unknown : Status()
    }

    class Single(
        val hashAlgorithm: String,
        val issuerNameHash: ByteArray,
        val issuerKeyHash: ByteArray,
        val serial: ByteArray,
        val status: Status,
        val thisUpdate: Instant,
        val nextUpdate: Instant?,
    ) {
        /** Whether this response is about [cert] issued by [issuer] (RFC 6960 4.1.1 CertID). */
        fun matches(cert: Cert, issuer: Cert): Boolean {
            if (!Names.sameSerial(serial, cert.serial)) return false
            val name = Digests.digest(hashAlgorithm, issuer.subject) ?: return false
            val key = Digests.digest(hashAlgorithm, issuer.publicKeyBits) ?: return false
            return name.contentEquals(issuerNameHash) && key.contentEquals(issuerKeyHash)
        }
    }

    fun signedBy(cert: Cert): Boolean = Signatures.verify(cert.spki, signatureAlgorithm, tbs, signature) == true

    companion object {
        /** An OCSPResponse wrapping a basic response, or a BasicOCSPResponse itself. */
        fun parse(raw: ByteArray): OcspResponse {
            val root = Der.parse(raw)
            val f = root.children()
            val basic = if (f[0].isUniversal(Der.ENUMERATED)) {
                require(f[0].long() == 0L) { "OCSP response status ${f[0].long()}" }
                val rb = f[1].inner().children()
                require(rb[0].oid() == "1.3.6.1.5.5.7.48.1.1") { "Not a basic OCSP response" }
                Der.parse(rb[1].content)
            } else root
            val b = basic.children()
            val tbs = b[0]
            val t = tbs.children()
            var i = if (t[0].isContext(0)) 1 else 0
            i++ // responderID
            val producedAt = t[i++].time()
            val singles = t[i].children().map { s ->
                val p = s.children()
                val id = p[0].children()
                val status = when {
                    p[1].isContext(0) -> Status.Good
                    p[1].isContext(1) -> {
                        val r = p[1].children()
                        val reason = r.getOrNull(1)?.let { runCatching { it.inner().long().toInt() }.getOrNull() }
                        Status.Revoked(r[0].time(), reason)
                    }
                    else -> Status.Unknown
                }
                val next = p.drop(3).firstOrNull { it.isContext(0) }?.let { runCatching { it.inner().time() }.getOrNull() }
                Single(id[0].children()[0].oid(), id[1].content, id[2].content, id[3].content, status, p[2].time(), next)
            }
            val certs = b.getOrNull(3)?.takeIf { it.isContext(0) }?.inner()?.children()?.map { it.encoded }.orEmpty()
            return OcspResponse(tbs.encoded, producedAt, singles, b[1].encoded, b[2].bitStringBytes(), certs)
        }

        fun orNull(raw: ByteArray): OcspResponse? = runCatching { parse(raw) }.getOrNull()
    }
}
