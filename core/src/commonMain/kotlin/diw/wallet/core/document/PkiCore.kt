package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.CmsSignedData
import diw.wallet.core.pki.Crl
import diw.wallet.core.pki.CrlReason
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.OcspResponse
import diw.wallet.core.pki.Signatures
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.x509.CertificateConstraints
import diw.wallet.core.x509.Der
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import io.ktor.http.takeFrom
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.X509Cert
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/**
 * Certificate chains, trust decisions and revocation for document signatures, in common code for every platform:
 * chains are built from the signature's certificates, the trust source's known certificates and AIA caIssuers
 * downloads; revocation comes from embedded OCSP responses and CRLs, or the CRL distribution points when asked.
 */
class PkiCore(private val trust: DocumentTrustSource) {
    private val fetched = HashMap<String, List<Cert>>()
    private var known: List<Cert>? = null

    private suspend fun known(): List<Cert> = known
        ?: runCatching { trust.knownCertificates() }.getOrDefault(emptyList()).mapNotNull { Cert.orNull(it) }.also { known = it }

    fun certInfo(c: Cert): CertInfo = CertInfo(
        subject = Names.text(c.subject),
        issuer = Names.text(c.issuer),
        commonName = Names.cn(c.subject),
        serialHex = c.serialHex,
        notBefore = c.notBefore.epochSeconds,
        notAfter = c.notAfter.epochSeconds,
        der = Base64.encode(c.der),
        publicKey = keyDescription(c),
    )

    fun cn(c: Cert): String? = Names.cn(c.subject)

    fun keyDescription(c: Cert): String = runCatching {
        val alg = Der.parse(c.spki).children()[0].children()
        val param = alg.getOrNull(1)?.takeIf { it.isUniversal(Der.OID) }?.oid()
        when (val oid = alg[0].oid()) {
            Signatures.RSA, Signatures.RSA_PSS -> "RSA " + rsaBits(c) + ct("core_bits_suffix")
            Signatures.EC_PUBLIC_KEY -> when (param) {
                "1.2.840.10045.3.1.7" -> "ECDSA P-256"
                "1.3.132.0.34" -> "ECDSA P-384"
                "1.3.132.0.35" -> "ECDSA P-521"
                "1.2.156.10197.1.301" -> "SM2"
                else -> "ECDSA"
            }
            Signatures.SM2_KEY -> "SM2"
            Signatures.ED25519 -> "Ed25519"
            else -> oid
        }
    }.getOrDefault("")

    fun rsaBits(c: Cert): Int = runCatching { (Signatures.key(c.spki) as? Signatures.Key.Rsa)?.bits ?: 0 }.getOrDefault(0)

    /**
     * The chain from [leaf] towards a root: issuers from [pool] first, then the known intermediates and importable
     * roots of the trust source, then AIA caIssuers links (at most three downloads per chain).
     */
    suspend fun buildChain(leaf: Cert, pool: List<Cert>): List<Cert> {
        val known = known()
        val chain = arrayListOf(leaf)
        var downloads = 0
        while (chain.size < 10) {
            val cur = chain.last()
            if (cur.selfSigned) break
            var next = pool.firstOrNull { it != cur && it !in chain && cur.issuedBy(it) }
                ?: known.firstOrNull { it != cur && it !in chain && cur.issuedBy(it) }
            if (next == null && downloads < 3) {
                for (url in cur.caIssuers) {
                    downloads++
                    val certs = fetched.getOrPut(url) {
                        runCatching { trust.fetchIssuerCertificates(url) }.getOrDefault(emptyList()).flatMap { Cert.allIn(it) }.mapNotNull { Cert.orNull(it) }
                    }
                    next = certs.firstOrNull { it !in chain && cur.issuedBy(it) }
                    if (next != null) break
                }
            }
            if (next == null) break
            chain.add(next)
        }
        return chain
    }

    suspend fun decide(role: TrustRole, chain: List<Cert>, at: Instant): TrustDecision =
        trust.decide(role, chain.map { X509Cert(ByteString(it.der)) }, at)

    /** Embedded revocation data for [cert] (issued by [issuer]): revoked (with when) or good, from OCSP or a CRL. */
    fun revocation(cert: Cert, issuer: Cert?, ocsps: List<ByteArray>, crls: List<ByteArray>): Revocation? {
        if (issuer == null) return null
        for (raw in ocsps) {
            val basic = OcspResponse.orNull(raw) ?: continue
            val single = basic.responses.firstOrNull { runCatching { it.matches(cert, issuer) }.getOrDefault(false) } ?: continue
            // The response must be signed by the issuer or by a responder it delegated to (RFC 6960 4.2.2.2:
            // issued by the issuer with extKeyUsage id-kp-OCSPSigning).
            val signers = listOf(issuer) + basic.certificates.mapNotNull { Cert.orNull(it) }
                .filter { it.issuedBy(issuer) && CertificateConstraints.ocspResponderAllowed(X509Cert(ByteString(it.der))) }
            if (signers.none { s -> runCatching { basic.signedBy(s) }.getOrDefault(false) }) continue
            return when (val st = single.status) {
                OcspResponse.Status.Good -> Revocation(false, null, "OCSP", basic.producedAt.epochSeconds)
                is OcspResponse.Status.Revoked -> Revocation(true, st.time.epochSeconds, "OCSP", basic.producedAt.epochSeconds, st.reason?.let { reasonName(it) })
                OcspResponse.Status.Unknown -> null
            }
        }
        for (raw in crls) {
            val crl = Crl.orNull(raw) ?: continue
            if (!Names.equal(crl.issuer, issuer.subject)) continue
            if (!runCatching { crl.signedBy(issuer) }.getOrDefault(false)) continue
            val entry = crl.entry(cert.serial)
            return if (entry != null) Revocation(true, entry.date.epochSeconds, "CRL", crl.thisUpdate.epochSeconds)
            else Revocation(false, null, "CRL", crl.thisUpdate.epochSeconds)
        }
        return null
    }

    /** OCSP responses and CRLs carried by a CMS SignedData (crls and otherRevocationInfo). */
    fun cmsRevocation(sd: CmsSignedData): Pair<List<ByteArray>, List<ByteArray>> = sd.ocsps to sd.crls

    /**
     * Adobe revocationInfoArchival (1.2.840.113583.1.1.8), a signed attribute holding CRLs [0] and OCSP responses
     * [1] that the signer collected at signing time.
     */
    fun adobeRevocation(value: Der): Pair<List<ByteArray>, List<ByteArray>> {
        val ocsps = ArrayList<ByteArray>()
        val crls = ArrayList<ByteArray>()
        runCatching {
            for (t in value.children()) {
                if (t.tagClass != Der.CONTEXT) continue
                val inner = runCatching { t.inner().children() }.getOrNull() ?: continue
                when (t.tag) {
                    0 -> inner.forEach { crls.add(it.encoded) }
                    1 -> inner.forEach { ocsps.add(it.encoded) }
                }
            }
        }
        return ocsps to crls
    }

    class Revocation(val revoked: Boolean, val at: Long?, val source: String, val producedAt: Long, val reason: String? = null)

    /** What an online CRL check found: a [revocation] from a CRL a trusted issuer signed, or a [notes] on why there is none. */
    class OnlineCrl(val revocation: Revocation?, val notes: List<String>)

    /**
     * The status of [cert] in the CRL its distribution points publish (HTTP or HTTPS), downloaded through the trust
     * source. The CRL must name the issuer of [cert] and be signed by [issuer] or by a trusted [role] certificate with
     * that name (a CSCA signs its CRL with its newest key). A distribution point that is a web page is searched for
     * links to CRL files. Without any certificate to check the signature, nothing is downloaded.
     */
    suspend fun onlineCrl(cert: Cert, issuer: Cert?, role: TrustRole, now: Instant): OnlineCrl? {
        val urls = cert.crlUrls
        if (urls.isEmpty()) return null
        val anchors = runCatching { trust.revocationSigners(role) }.getOrDefault(emptyList()).mapNotNull { Cert.orNull(it) }
        val signers = (listOfNotNull(issuer) + anchors).filter { Names.equal(it.subject, cert.issuer) }.distinct()
        if (signers.isEmpty()) return OnlineCrl(null, listOf(ct("core_crl_online_no_issuer")))
        val notes = ArrayList<String>()
        var downloaded = false
        var fetches = 0
        for (url in urls.take(3)) {
            val raw = runCatching { trust.fetchRevocationList(url) }.getOrNull().also { fetches++ } ?: continue
            val crls = ArrayList<Pair<String, Crl>>()
            val direct = Crl.orNull(raw)
            if (direct != null) crls.add(url to direct)
            else if (html(raw)) {
                val links = crlLinks(raw.decodeToString(), url)
                for (link in links.take(3)) {
                    if (fetches >= 6) break
                    val linked = runCatching { trust.fetchRevocationList(link) }.getOrNull().also { fetches++ }?.let { Crl.orNull(it) } ?: continue
                    crls.add(link to linked)
                }
                if (crls.isEmpty()) notes.add(ct("core_crl_online_page_none", url))
            }
            for ((from, crl) in crls) {
                downloaded = true
                if (!Names.equal(crl.issuer, cert.issuer)) continue
                val signer = signers.firstOrNull { runCatching { crl.signedBy(it) }.getOrDefault(false) } ?: continue
                val entry = crl.entry(cert.serial)
                val produced = crl.thisUpdate.epochSeconds
                val source = ct("core_crl_online_source")
                val revocation = if (entry != null) Revocation(true, entry.date.epochSeconds, source, produced, entry.reason?.let { reasonName(it) })
                else Revocation(false, null, source, produced)
                val out = ArrayList<String>()
                if (from != url) out.add(ct("core_crl_online_page", url, from))
                crl.nextUpdate?.let { if (it.epochSeconds < now.epochSeconds) out.add(ct("core_crl_online_stale", day(it.epochSeconds))) }
                if (signer != issuer && issuer != null) out.add(ct("core_crl_online_other_key", cn(signer) ?: Names.text(signer.subject)))
                return OnlineCrl(revocation, out)
            }
        }
        if (downloaded) notes.add(ct("core_crl_online_unverified"))
        else if (notes.isEmpty()) notes.add(ct("core_crl_online_unavailable", urls.joinToString(", ")))
        return OnlineCrl(null, notes)
    }

    companion object {
        private val LINK = Regex("<a\\b([^>]*)>(.*?)</a>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
        private val HREF = Regex("href\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s>]+)", RegexOption.IGNORE_CASE)

        const val ADOBE_REVOCATION = "1.2.840.113583.1.1.8"

        /** The UTC date of [epochSeconds], as YYYY-MM-DD. */
        fun day(epochSeconds: Long): String = Instant.fromEpochSeconds(epochSeconds).toString().substringBefore('T')

        /** Whether [raw] looks like an HTML page rather than a CRL. */
        fun html(raw: ByteArray): Boolean {
            val head = raw.copyOfRange(0, minOf(raw.size, 512)).decodeToString().trimStart().lowercase()
            return head.startsWith("<!doctype html") || head.startsWith("<html") || "<html" in head
        }

        /**
         * Links on the web page [html] at [base] that name a CRL (in the address, title or text), on the same host,
         * most likely first: addresses ending in .crl, then links that mention ".crl", then the rest.
         */
        fun crlLinks(html: String, base: String): List<String> {
            val baseUrl = runCatching { Url(base) }.getOrNull() ?: return emptyList()
            return LINK.findAll(html).mapNotNull { m ->
                val attrs = m.groupValues[1]
                val text = attrs + " " + m.groupValues[2]
                if (!text.contains("crl", ignoreCase = true)) return@mapNotNull null
                val href = HREF.find(attrs)?.groupValues?.get(1)?.trim('"', '\'')?.replace("&amp;", "&") ?: return@mapNotNull null
                val uri = runCatching { URLBuilder(baseUrl).takeFrom(href.trim()).build() }.getOrNull() ?: return@mapNotNull null
                val url = uri.toString().substringBefore('#')
                if (uri.protocol.name !in setOf("http", "https") || !uri.host.equals(baseUrl.host, ignoreCase = true) || url == base) return@mapNotNull null
                val rank = when {
                    uri.encodedPath.endsWith(".crl", ignoreCase = true) -> 0
                    text.contains(".crl", ignoreCase = true) -> 1
                    else -> 2
                }
                rank to url
            }.distinctBy { it.second }.sortedBy { it.first }.map { it.second }.toList()
        }

        fun validAt(c: Cert, at: Instant): Boolean = c.validAt(at)

        /** A chain that reaches no enabled anchor is reported with the UNKNOWN_ANCHOR label (tier T3, unidentified). */
        fun unknownAnchor(d: TrustDecision) = TrustLabel.UNKNOWN_ANCHOR in d.labels || d.tier == TrustTier.T4

        fun reasonName(code: Int): String? = when (code) {
            CrlReason.KEY_COMPROMISE -> ct("core_crl_key_compromise")
            CrlReason.CA_COMPROMISE -> ct("core_crl_ca_compromise")
            CrlReason.AFFILIATION_CHANGED -> ct("core_crl_affiliation")
            CrlReason.SUPERSEDED -> ct("core_crl_superseded")
            CrlReason.CESSATION_OF_OPERATION -> ct("core_crl_cessation")
            CrlReason.CERTIFICATE_HOLD -> ct("core_crl_hold")
            else -> null
        }
    }
}

/** Display names of signature and digest algorithms by OID. */
object AlgorithmNames {
    fun digest(oid: String): String = when (oid) {
        "1.3.14.3.2.26" -> "SHA-1"
        "2.16.840.1.101.3.4.2.1" -> "SHA-256"
        "2.16.840.1.101.3.4.2.2" -> "SHA-384"
        "2.16.840.1.101.3.4.2.3" -> "SHA-512"
        "2.16.840.1.101.3.4.2.4" -> "SHA-224"
        "1.2.840.113549.2.5" -> "MD5"
        "1.2.156.10197.1.401" -> "SM3"
        else -> oid
    }

    fun signature(encOid: String, digestOid: String): String {
        val d = digest(digestOid)
        return when (encOid) {
            "1.2.840.113549.1.1.1" -> "RSA $d"
            "1.2.840.113549.1.1.5" -> "RSA SHA-1"
            "1.2.840.113549.1.1.11" -> "RSA SHA-256"
            "1.2.840.113549.1.1.12" -> "RSA SHA-384"
            "1.2.840.113549.1.1.13" -> "RSA SHA-512"
            "1.2.840.113549.1.1.10" -> "RSA-PSS $d"
            "1.2.840.10045.2.1" -> "ECDSA $d"
            "1.2.840.10045.4.3.2" -> "ECDSA SHA-256"
            "1.2.840.10045.4.3.3" -> "ECDSA SHA-384"
            "1.2.840.10045.4.3.4" -> "ECDSA SHA-512"
            "1.2.156.10197.1.501" -> "SM2 SM3"
            "1.2.156.10197.1.301.1", "1.2.156.10197.1.301" -> "SM2 $d"
            else -> "$encOid $d"
        }
    }

    /** Weak algorithms the report warns about. */
    fun weak(digestOid: String): Boolean = digest(digestOid) in setOf("SHA-1", "MD5")

    fun jcaDigest(oid: String): String = when (val d = digest(oid)) {
        "SM3" -> "SM3"
        else -> d
    }
}
