package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.CmsSignedData
import diw.wallet.core.pki.CmsSigner
import diw.wallet.core.pki.Digests
import diw.wallet.core.pki.EssCertId
import diw.wallet.core.pki.Names
import diw.wallet.core.pki.TimeStampToken
import diw.wallet.core.pki.TimeStamps
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.util.ByteSink
import kotlin.time.Instant

/**
 * CMS signature and RFC 3161 time-stamp verification in common code: signature and digest, the signing certificate
 * attributes (ESS v1 and v2), the signature time stamp (CAdES-T), embedded revocation data (SignedData crls and
 * OCSP, Adobe revocationInfoArchival, the PDF DSS), CAdES archive time stamps, the chain to an enabled anchor, and
 * the certificate's validity at the trusted time.
 */
class CmsCore(val pki: PkiCore) {

    /**
     * Verifies every signer of [cms]. [content] is the detached content (null when encapsulated or not available).
     * [extraCerts], [extraOcsps] and [extraCrls] come from the document (PDF DSS).
     */
    suspend fun verify(
        cms: ByteArray,
        content: ByteArray?,
        format: SignatureFormat,
        label: String,
        now: Instant,
        extraCerts: List<ByteArray> = emptyList(),
        extraOcsps: List<ByteArray> = emptyList(),
        extraCrls: List<ByteArray> = emptyList(),
        claimedTimeOverride: Long? = null,
        fallbackClaimed: Long? = null,
        /** SHA-256 of detached content that is not available itself (a zkPDF masked file, whose digest is proven). */
        contentSha256: ByteArray? = null,
        /** The role whose anchors the signer must chain to. */
        role: TrustRole = TrustRole.DOCUMENT,
    ): List<SignatureInfo> {
        val sd = try { CmsSignedData.parse(cms) } catch (e: Exception) {
            return listOf(failed(format, label, ct("core_cms_unparsable") + (e.message ?: e::class.simpleName)))
        }
        val certs = (sd.certificates + extraCerts.flatMap { Cert.allIn(it) }).mapNotNull { Cert.orNull(it) }
        val (cmsOcsps, cmsCrls) = pki.cmsRevocation(sd)
        val signers = sd.signers
        if (signers.isEmpty()) return listOf(failed(format, label, ct("core_cms_no_signers")))
        val detachedMissing = content == null && contentSha256 == null && sd.content == null
        return signers.mapIndexed { i, si ->
            check(si, certs, format, if (signers.size > 1) ct("core_cms_signer_n", label, i + 1) else label, now, detachedMissing,
                cmsOcsps + extraOcsps, cmsCrls + extraCrls, claimedTimeOverride, fallbackClaimed, sd, content, contentSha256, role)
        }
    }

    private suspend fun check(
        si: CmsSigner,
        certs: List<Cert>,
        format: SignatureFormat,
        label: String,
        now: Instant,
        detachedMissing: Boolean,
        ocsps: List<ByteArray>,
        crls: List<ByteArray>,
        claimedTimeOverride: Long?,
        fallbackClaimed: Long?,
        sd: CmsSignedData,
        content: ByteArray?,
        contentSha256: ByteArray?,
        role: TrustRole,
    ): SignatureInfo {
        val problems = ArrayList<String>()
        val notes = ArrayList<String>()
        val signer = certs.firstOrNull { si.matches(it) }
        val sigOid = runCatching { si.signatureAlgorithmOid }.getOrDefault("")
        val algorithm = AlgorithmNames.signature(sigOid, si.digestAlgorithm)
        if (AlgorithmNames.weak(si.digestAlgorithm)) notes.add(ct("core_cms_weak_digest", AlgorithmNames.digest(si.digestAlgorithm)))
        val integrity = when {
            signer == null -> { problems.add(ct("core_cms_no_signer_cert")); Check.NOT_CHECKED }
            detachedMissing -> { notes.add(ct("core_sig_detached_needs_content")); Check.NOT_CHECKED }
            else -> {
                // Verified with the bare key: signers set signingTime wrongly (an e-sign service writes 2010), so the
                // certificate's validity is checked below against the trusted time instead.
                val signed = content ?: sd.content
                val digest = contentSha256?.takeIf { content == null && sd.content == null }
                val outcome = if (digest != null && si.digestAlgorithm != Digests.SHA256) null
                else runCatching { si.verify(signer, if (digest != null) null else signed, digest, sd.contentType) }.getOrNull()
                when (outcome) {
                    CmsSigner.Outcome.VALID -> Check.PASS
                    CmsSigner.Outcome.DIGEST_MISMATCH -> { problems.add(ct("core_cms_digest_mismatch")); Check.FAIL }
                    CmsSigner.Outcome.SIGNATURE_MISMATCH -> { problems.add(ct("core_sig_value_mismatch")); Check.FAIL }
                    CmsSigner.Outcome.DIGEST_MISSING -> { problems.add(ct("core_cms_verify_failed") + "the message-digest signed attribute type MUST be present when there are any signed attributes present"); Check.FAIL }
                    CmsSigner.Outcome.CONTENT_TYPE_MISSING -> { problems.add(ct("core_cms_verify_failed") + "The content-type attribute type MUST be present whenever signed attributes are present in signed-data"); Check.FAIL }
                    CmsSigner.Outcome.CONTENT_TYPE_MISMATCH -> { problems.add(ct("core_cms_verify_failed") + "content-type attribute value does not match eContentType"); Check.FAIL }
                    CmsSigner.Outcome.UNSUPPORTED, null -> { problems.add(ct("core_cms_verify_failed") + "unsupported algorithm $algorithm"); Check.NOT_CHECKED }
                }
            }
        }
        val claimed = claimedTimeOverride ?: si.signingTime?.epochSeconds ?: fallbackClaimed
        // ESS signing certificate attributes bind the signer certificate into the signature (CAdES, PAdES).
        var essBound = false
        if (signer != null) {
            si.signed(CmsSigner.SIGNING_CERTIFICATE_V2)?.first?.let { v ->
                val (alg, hash) = EssCertId.first(v, true) ?: return@let
                val expected = Digests.digest(alg, signer.der) ?: return@let
                if (expected.contentEquals(hash)) essBound = true else problems.add(ct("core_cms_signing_cert_mismatch"))
            }
            si.signed(CmsSigner.SIGNING_CERTIFICATE)?.first?.let { v ->
                val (_, hash) = EssCertId.first(v, false) ?: return@let
                if (Digests.digest(Digests.SHA1, signer.der)!!.contentEquals(hash)) essBound = true
                else problems.add(ct("core_cms_signing_cert_mismatch"))
            }
        }
        if (!essBound && format == SignatureFormat.PADES) problems.add(ct("core_cms_pades_no_signing_cert"))
        // Signature time stamp (CAdES-T): an RFC 3161 token over the signature value.
        val tst = si.unsigned(CmsSigner.SIGNATURE_TIME_STAMP)?.first?.encoded
        val timestamp = tst?.let { timestamp(it, si.signature) }
        // Adobe revocationInfoArchival in the signed attributes.
        val adobe = si.signed(PkiCore.ADOBE_REVOCATION)?.first?.let { pki.adobeRevocation(it) }
        val allOcsps = ocsps + adobe?.first.orEmpty()
        val allCrls = crls + adobe?.second.orEmpty()
        // CAdES baseline level, and the archive time stamps of B-LTA rebuilt from their hash index.
        if (format == SignatureFormat.CADES || format == SignatureFormat.ASIC_CADES) {
            val signed = content ?: sd.content
            val archives = runCatching { CadesArchiveCheck.find(sd, si, signed) }.getOrDefault(emptyList())
            notes.add(ct("core_cms_cades_level") + SignatureLevels.baselineLevel(timestamp != null, allOcsps.isNotEmpty() || allCrls.isNotEmpty(), archives.isNotEmpty()))
            for (a in archives) {
                a.problem?.let { if (a.input == null) notes.add(it) else problems.add(it) }
                val ts = a.input?.let { timestamp(a.token, it) } ?: continue
                notes.add(SignatureLevels.archiveNote(ts))
                if (ts.imprint == Check.FAIL || ts.signature == Check.FAIL) problems.add(ct("core_cms_archive_invalid") + ts.problems.joinToString(ct("core_sep_semicolon")))
            }
        }
        return evaluate(
            format = format,
            label = label,
            algorithm = algorithm,
            signer = signer,
            pool = certs,
            integrity = integrity,
            claimed = claimed,
            timestamp = timestamp,
            ocsps = allOcsps,
            crls = allCrls,
            now = now,
            problems = problems,
            notes = notes,
            role = role,
        )
    }

    /** Trust, validity and revocation of a signer whose signature has been checked. */
    suspend fun evaluate(
        format: SignatureFormat,
        label: String,
        algorithm: String?,
        signer: Cert?,
        pool: List<Cert>,
        integrity: Check,
        claimed: Long?,
        timestamp: TimestampInfo?,
        ocsps: List<ByteArray>,
        crls: List<ByteArray>,
        now: Instant,
        problems: MutableList<String>,
        notes: MutableList<String>,
        coversWhole: Boolean? = null,
        role: TrustRole = TrustRole.DOCUMENT,
    ): SignatureInfo {
        if (signer == null) {
            return SignatureInfo(format, label, algorithm, null, emptyList(), integrity, coversWhole, claimedTime = claimed,
                timestamp = timestamp, trust = null, certificateValidity = Check.NOT_CHECKED, problems = problems, notes = notes)
        }
        val chain = pki.buildChain(signer, pool)
        val trustedTime = timestamp?.takeIf { it.trusted }?.time?.let { Instant.fromEpochSeconds(it) }
        val validNow = signer.validAt(now)
        val validity = when {
            trustedTime != null -> if (signer.validAt(trustedTime)) Check.PASS else {
                problems.add(ct("core_cms_tst_outside_validity")); Check.FAIL
            }
            validNow -> Check.PASS
            claimed != null && signer.validAt(Instant.fromEpochSeconds(claimed)) -> {
                notes.add(ct("core_cms_cert_expired_claimed")); Check.WARN
            }
            else -> { problems.add(ct("core_cms_cert_not_valid")); Check.FAIL }
        }
        val at = trustedTime ?: if (validNow) now else claimed?.let { Instant.fromEpochSeconds(it) } ?: now
        val decision = pki.decide(role, chain, at)
        // A signer certificate that may not be used for this (keyUsage, extKeyUsage, path constraints) is a problem of
        // the signature, named by the rule; a weak algorithm is a note.
        if (TrustLabel.CERTIFICATE_CONSTRAINT in decision.labels) problems.addAll(decision.reasons.map { ct("core_x509_c_signer", it) })
        else if (TrustLabel.WEAK_ALGORITHM in decision.labels) notes.addAll(decision.reasons.map { ct("core_x509_c_signer", it) })
        if (TrustLabel.CERTIFICATE_CONSTRAINT !in decision.labels && PkiCore.unknownAnchor(decision)) {
            val root = chain.last()
            notes.add(if (root.selfSigned) ct("core_cms_root_untrusted", Names.cn(root.subject) ?: Names.text(root.subject))
            else ct("core_cms_chain_incomplete", Names.cn(root.issuer) ?: Names.text(root.issuer)))
        }
        // Embedded revocation data first; travel documents carry none, so their signer's CRL is fetched when online.
        // A revocation before the trusted time (or now) invalidates the signature.
        val embedded = pki.revocation(signer, chain.getOrNull(1), ocsps, crls)
        val online = if (embedded == null && role == TrustRole.TRAVEL_DOCUMENT) pki.onlineCrl(signer, chain.getOrNull(1), role, now) else null
        val revocation = embedded ?: online?.revocation
        online?.notes?.let { notes.addAll(it) }
        var finalValidity = validity
        if (revocation != null) {
            if (revocation.revoked) {
                val revokedAt = revocation.at
                val reference = (trustedTime ?: now).epochSeconds
                if (revokedAt == null || revokedAt <= reference) {
                    problems.add(ct("core_cms_cert_revoked", revocation.source, revocation.reason?.let { ct("core_comma_value", it) } ?: ""))
                    finalValidity = Check.FAIL
                } else {
                    notes.add(ct("core_cms_revoked_after_tst", revocation.source))
                }
            } else {
                notes.add(if (revocation === online?.revocation) ct("core_crl_online_good", PkiCore.day(revocation.producedAt))
                else ct("core_cms_revocation_good", revocation.source))
            }
        } else if (online == null) {
            notes.add(ct("core_cms_no_revocation"))
        }
        if (pki.keyDescription(signer).startsWith("RSA ") && pki.rsaBits(signer) in 1..2047) notes.add(ct("core_cms_short_key"))
        return SignatureInfo(
            format = format,
            label = label,
            algorithm = algorithm,
            signer = pki.certInfo(signer),
            chain = chain.map { pki.certInfo(it) },
            integrity = integrity,
            coversWholeDocument = coversWhole,
            claimedTime = claimed,
            timestamp = timestamp,
            trust = TrustSummary.of(decision),
            certificateValidity = finalValidity,
            revocationData = revocation != null,
            signerName = Names.cn(signer.subject),
            problems = problems,
            notes = notes,
        )
    }

    /**
     * Verifies an RFC 3161 token whose message imprint should be the hash of [covered]; [coveredSha256], when given,
     * stands for the covered data (which is then not hashed).
     */
    suspend fun timestamp(token: ByteArray, covered: ByteArray, coveredSha256: ByteArray? = null): TimestampInfo {
        val problems = ArrayList<String>()
        val tst = try {
            TimeStampToken.parse(token).also {
                if (it.signer.signed(CmsSigner.SIGNING_CERTIFICATE) == null && it.signer.signed(CmsSigner.SIGNING_CERTIFICATE_V2) == null) {
                    throw IllegalArgumentException("no signing certificate attribute found, time stamp invalid.")
                }
            }
        } catch (e: Exception) {
            return TimestampInfo(0, null, Check.FAIL, Check.FAIL, null, problems = listOf(ct("core_cms_tst_unparsable") + (e.message ?: "")))
        }
        val info = tst.info
        val algOid = info.hashAlgorithm
        val imprint = if (coveredSha256 != null) coveredSha256.takeIf { algOid == Digests.SHA256 } else Digests.digest(algOid, covered)
        val imprintOk = if (imprint != null && imprint.contentEquals(info.imprint)) Check.PASS else {
            problems.add(ct("core_tst_data_mismatch")); Check.FAIL
        }
        val certs = tst.signedData.certificates.mapNotNull { Cert.orNull(it) }
        val tsa = certs.firstOrNull { tst.signer.matches(it) }
        val signatureOk = when {
            tsa == null -> { problems.add(ct("core_cms_tst_no_cert")); Check.NOT_CHECKED }
            else -> when (val reason = runCatching { tst.validate(tsa) }.getOrElse { it.message ?: "" }) {
                null -> Check.PASS
                else -> { problems.add(ct("core_cms_tst_invalid") + reason); Check.FAIL }
            }
        }
        val genTime = info.genTime
        val chain = tsa?.let { pki.buildChain(it, certs) }.orEmpty()
        val decision = if (tsa != null && signatureOk == Check.PASS) pki.decide(TrustRole.TSA, chain, genTime) else null
        val name = tsa?.let { Names.cn(it.subject) } ?: info.tsaName
        if (decision != null && TrustLabel.CERTIFICATE_CONSTRAINT in decision.labels) problems.addAll(decision.reasons.map { ct("core_x509_c_tsa", it) })
        else if (decision != null && PkiCore.unknownAnchor(decision)) problems.add(ct("core_cms_tsa_untrusted", name ?: ct("core_unknown")))
        if (decision != null && TrustLabel.WEAK_ALGORITHM in decision.labels) problems.addAll(decision.reasons.map { ct("core_x509_c_tsa", it) })
        return TimestampInfo(
            time = genTime.epochSeconds,
            tsa = name,
            imprint = imprintOk,
            signature = signatureOk,
            trust = decision?.let { TrustSummary.of(it) },
            chain = chain.map { pki.certInfo(it) },
            hashAlgorithm = AlgorithmNames.digest(algOid),
            problems = problems,
        )
    }

    fun failed(format: SignatureFormat, label: String, problem: String) = SignatureInfo(
        format, label, null, null, emptyList(), Check.FAIL, null, trust = null, certificateValidity = Check.NOT_CHECKED, problems = listOf(problem),
    )

    companion object {
        /** The token inside a TimeStampResp, or the token itself. */
        fun tokenOf(bytes: ByteArray): ByteArray = TimeStamps.tokenOf(bytes)
    }
}

/** CAdES and XAdES baseline levels and the report line of an archive time stamp. */
object SignatureLevels {
    fun baselineLevel(timestamp: Boolean, revocation: Boolean, archive: Boolean): String = when {
        timestamp && revocation && archive -> "B-LTA"
        timestamp && revocation -> "B-LT"
        timestamp -> "B-T"
        else -> "B-B"
    }

    /** One line on an archive time stamp for the report. */
    fun archiveNote(ts: TimestampInfo): String {
        val ok = ts.imprint == Check.PASS && ts.signature == Check.PASS
        val time = Instant.fromEpochSeconds(ts.time).toString().replace('T', ' ').removeSuffix("Z") + " UTC"
        return ct("core_archive_tst", ts.tsa ?: ct("core_tsa"), time) + if (ok) ct("core_archive_tst_ok") else ct("core_check_failed")
    }
}

/**
 * CAdES archive-time-stamp-v3 checking (ETSI EN 319 122-1 5.5.2 and 5.5.3), the time stamp of baseline B-LTA: the
 * token covers the content, the signature and an ats-hash-index-v3 that lists the hash of every certificate,
 * revocation value and unsigned attribute value present when it was made; the index rides in the token's own
 * unsigned attributes.
 */
object CadesArchiveCheck {
    const val ATS_V3 = "0.4.0.1733.2.4"
    const val HASH_INDEX_V3 = "0.4.0.19122.1.5"

    /** One archive time stamp found on a signer. */
    class Found(val token: ByteArray, val input: ByteArray?, val problem: String?)

    private fun hashes(items: List<ByteArray>, alg: String): List<ByteArray>? = items.map { Digests.digest(alg, it) ?: return null }

    /** For each value of each unsigned attribute: attrType DER followed by the value's DER. */
    private fun attributeItems(si: CmsSigner): List<ByteArray> = si.unsignedAttributes.flatMap { a -> a.values.map { a.typeEncoded + it.encoded } }

    /** The data an archive time stamp's imprint is the hash of (EN 319 122-1 5.5.2); [contentDigest] uses that hash too. */
    fun imprintInput(sd: CmsSignedData, si: CmsSigner, contentDigest: ByteArray, index: ByteArray): ByteArray {
        val out = ByteSink()
        out.write(sd.contentTypeEncoded)
        out.write(contentDigest)
        out.write(si.versionEncoded)
        out.write(si.sidEncoded)
        out.write(si.digestAlgorithmEncoded)
        si.signedAttributesEncoded?.let { out.write(it) }
        out.write(si.signatureAlgorithm)
        out.write(si.signatureEncoded)
        out.write(index)
        return out.toByteArray()
    }

    /**
     * The archive-time-stamp-v3 tokens on [si] of [sd] with the data each should cover, rebuilt from the hash index
     * the token carries; [content] is the signed content (null when it is not available).
     */
    fun find(sd: CmsSignedData, si: CmsSigner, content: ByteArray?): List<Found> =
        si.unsignedAttributes.filter { it.type == ATS_V3 }.flatMap { a -> a.values.map { found(sd, si, content, it.encoded) } }

    private fun found(sd: CmsSignedData, si: CmsSigner, content: ByteArray?, token: ByteArray): Found {
        val parsed = runCatching {
            val tst = TimeStampToken.parse(token)
            tst.signer.unsigned(HASH_INDEX_V3)?.first to tst.info.hashAlgorithm
        }.getOrNull() ?: return Found(token, null, ct("core_ats_unparsable"))
        val (index, imprintAlg) = parsed
        if (index == null) return Found(token, null, ct("core_ats_no_index"))
        if (content == null) return Found(token, null, ct("core_ats_needs_content"))
        val seq = index.children()
        // hashIndAlgorithm is present only when it is not SHA-256.
        val offset = if (seq.size == 4) 1 else 0
        val indexAlg = if (offset == 1) seq[0].children()[0].oid() else Digests.SHA256
        val listed = (0 until 3).map { i -> seq[offset + i].children().map { it.content } }
        val present = listOf(sd.certificateChoices, sd.revocationChoices, attributeItems(si)).map { hashes(it, indexAlg) }
        val missing = present.any { it == null } || listed.indices.any { i -> listed[i].any { h -> present[i]!!.none { it.contentEquals(h) } } }
        val problem = if (missing) ct("core_ats_changed") else null
        val contentDigest = Digests.digest(imprintAlg, content) ?: return Found(token, null, ct("core_ats_unparsable"))
        return Found(token, imprintInput(sd, si, contentDigest, index.encoded), problem)
    }
}
