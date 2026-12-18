package diw.wallet.core.document.sign

import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.Crl
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Digests
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.OcspResponse
import diw.wallet.core.x509.CertificateConstraints
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.X509Cert
import kotlin.io.encoding.Base64
import kotlin.time.Clock

/**
 * Collects the validation data of a certificate chain for long-term signatures (PAdES B-LT, CAdES and XAdES
 * baseline LT, time stamps kept with their revocation data): completes the chain through AIA caIssuers links (and
 * [known] certificates such as the built-in intermediates), then for every certificate below the root asks its
 * OCSP responder and falls back to the CRL distribution points. Responses are checked with the issuer (or the
 * responder certificate the issuer delegated to) before they are kept.
 */
internal object ValidationCollector {
    private const val MAX_DEPTH = 6
    private const val OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1"

    suspend fun collect(chainDer: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray> = emptyList()): ValidationData {
        val chain = complete(chainDer.mapNotNull { Cert.orNull(it) }, known.mapNotNull { Cert.orNull(it) }, fetch)
        val certs = LinkedHashMap<String, ByteArray>()
        chain.forEach { certs[b64(it.der)] = it.der }
        val ocsps = ArrayList<ByteArray>()
        val crls = ArrayList<ByteArray>()
        val statuses = ArrayList<RevocationStatus>()
        for ((i, cert) in chain.withIndex()) {
            if (cert.selfSigned) continue
            val subject = Names.cn(cert.subject) ?: Names.text(cert.subject)
            val issuer = chain.getOrNull(i + 1)?.takeIf { issued(cert, it) }
            if (issuer == null) {
                statuses.add(RevocationStatus(subject, "NONE", "UNAVAILABLE", ct("core_vc_no_issuer_cert")))
                continue
            }
            val ocsp = ocsp(cert, issuer, fetch)
            if (ocsp != null) {
                ocsps.add(ocsp.response)
                ocsp.responderCerts.forEach { certs[b64(it)] = it }
                statuses.add(RevocationStatus(subject, "OCSP", ocsp.status, ocsp.detail))
                continue
            }
            val crl = crl(cert, issuer, fetch)
            if (crl != null) {
                crls.add(crl.first)
                statuses.add(RevocationStatus(subject, "CRL", crl.second, crl.third))
            } else {
                statuses.add(RevocationStatus(subject, "NONE", "UNAVAILABLE", ct("core_vc_no_responder")))
            }
        }
        return ValidationData(
            certificates = certs.keys.toList(),
            ocsps = ocsps.map { b64(it) },
            crls = crls.map { b64(it) },
            statuses = statuses,
            collectedAt = Clock.System.now().epochSeconds,
        )
    }

    /** [chain] followed by its issuers up to a self-signed root, from [known] or through AIA caIssuers. */
    private suspend fun complete(chain: List<Cert>, known: List<Cert>, fetch: HttpFetch): List<Cert> {
        if (chain.isEmpty()) return chain
        val out = ArrayList<Cert>()
        // Order what was given from the leaf up.
        out.add(chain.first())
        val pool = (chain.drop(1) + known).toMutableList()
        while (out.size < MAX_DEPTH && !out.last().selfSigned) {
            val cur = out.last()
            var next = pool.firstOrNull { issued(cur, it) && it !in out }
            if (next == null) {
                for (url in cur.caIssuers) {
                    val got = fetch.fetch(url, null, null)?.let { Cert.allIn(it) }.orEmpty().mapNotNull { Cert.orNull(it) }
                    pool.addAll(got)
                    next = got.firstOrNull { issued(cur, it) }
                    if (next != null) break
                }
            }
            if (next == null) break
            out.add(next)
        }
        return out
    }

    /**
     * An OCSP request (RFC 6960 4.1.1) for [cert] issued by [issuer]: one CertID with SHA-1 hashes of the issuer's
     * name and key, no nonce and no signature, as the responders of certification authorities expect.
     */
    fun ocspRequest(cert: Cert, issuer: Cert): ByteArray {
        val certId = DerWriter.sequence(
            DerWriter.algorithm(Digests.SHA1, DerWriter.NULL),
            DerWriter.octetString(Digests.digest(Digests.SHA1, issuer.subject)!!),
            DerWriter.octetString(Digests.digest(Digests.SHA1, issuer.publicKeyBits)!!),
            DerWriter.integerContent(cert.serial),
        )
        val request = DerWriter.sequence(certId)
        val tbs = DerWriter.sequence(DerWriter.sequence(request))
        return DerWriter.sequence(tbs)
    }

    private class OcspResult(val response: ByteArray, val status: String, val detail: String?, val responderCerts: List<ByteArray>)

    private suspend fun ocsp(cert: Cert, issuer: Cert, fetch: HttpFetch): OcspResult? {
        val urls = cert.ocspUrls
        if (urls.isEmpty()) return null
        val request = ocspRequest(cert, issuer)
        for (url in urls) {
            val raw = fetch.fetch(url, request, "application/ocsp-request") ?: continue
            val der = runCatching { Ber.normalize(raw) }.getOrNull() ?: continue
            if (!successfulBasic(der)) continue
            val basic = OcspResponse.orNull(der) ?: continue
            val single = basic.responses.firstOrNull { it.matches(cert, issuer) } ?: continue
            // The response is signed by the issuer or by a responder certificate the issuer issued for OCSP signing
            // (RFC 6960 4.2.2.2: extKeyUsage id-kp-OCSPSigning).
            val responder = (listOf(issuer) + basic.certificates.mapNotNull { Cert.orNull(it) }).firstOrNull { r ->
                basic.signedBy(r) && (r == issuer || (issued(r, issuer) && CertificateConstraints.ocspResponderAllowed(X509Cert(ByteString(r.der)))))
            } ?: continue
            val (status, detail) = when (val s = single.status) {
                OcspResponse.Status.Good -> "GOOD" to null
                is OcspResponse.Status.Revoked -> "REVOKED" to ct("core_vc_revoked_at", s.time)
                OcspResponse.Status.Unknown -> "UNKNOWN" to ct("core_vc_ocsp_unknown")
            }
            return OcspResult(der, status, detail, listOfNotNull(responder.takeIf { it != issuer }?.der))
        }
        return null
    }

    /** Whether [der] is an OCSPResponse with status successful and a basic response (RFC 6960 4.2.1). */
    private fun successfulBasic(der: ByteArray): Boolean = runCatching {
        val f = diw.wallet.core.x509.Der.parse(der).children()
        f[0].isUniversal(diw.wallet.core.x509.Der.ENUMERATED) && f[0].long() == 0L && f[1].inner().children()[0].oid() == OCSP_BASIC
    }.getOrDefault(false)

    /** The CRL (DER), the status of [cert] in it and a note; null when no CRL could be fetched and checked. */
    private suspend fun crl(cert: Cert, issuer: Cert, fetch: HttpFetch): Triple<ByteArray, String, String?>? {
        for (url in cert.crlUrls) {
            val raw = fetch.fetch(url, null, null) ?: continue
            val crl = Crl.orNull(raw) ?: continue
            if (!Names.equal(crl.issuer, issuer.subject) || !crl.signedBy(issuer)) continue
            val entry = crl.entry(cert.serial)
            return if (entry != null) Triple(crl.der, "REVOKED", ct("core_vc_revoked_at", entry.date))
            else Triple(crl.der, "GOOD", null)
        }
        return null
    }

    private fun issued(child: Cert, issuer: Cert): Boolean = child.issuedBy(issuer)

    private fun b64(b: ByteArray): String = Base64.Default.encode(b)
}
