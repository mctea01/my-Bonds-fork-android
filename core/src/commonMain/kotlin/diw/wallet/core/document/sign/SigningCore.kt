package diw.wallet.core.document.sign

import diw.wallet.core.document.AsicManifest
import diw.wallet.core.document.CadesArchiveCheck
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.document.SignedFileInspection
import diw.wallet.core.document.XmlDsig
import diw.wallet.core.document.pdf.PdfException
import diw.wallet.core.document.pdf.PdfFile
import diw.wallet.core.document.pdf.PdfIncrementalSigner
import diw.wallet.core.document.pdf.PdfSignOptions
import diw.wallet.core.document.pdf.PdfSignatures
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.CmsSignedData
import diw.wallet.core.pki.CmsSigner
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Digests
import diw.wallet.core.pki.Signatures
import diw.wallet.core.pki.TimeStampToken
import diw.wallet.core.pki.TimeStamps
import diw.wallet.core.x509.Der
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * The signing side of the document formats in common code: CMS SignedData with CAdES attributes (B-B to B-LTA),
 * PAdES through incremental updates, ASiC-E containers, XAdES with validation data, the collection of OCSP
 * responses and CRLs, and the wallet's self-issued certificates. Every platform's [DocumentSigning] calls these, so a
 * signature made on one platform is the same as on another.
 */
internal object SigningCore {
    private const val RSA_SHA256 = "1.2.840.113549.1.1.11"
    private const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
    private const val ID_RI_OCSP = "1.3.6.1.5.5.7.16.2"
    private const val SIGNATURE_TIME_STAMP = CmsSigner.SIGNATURE_TIME_STAMP

    private val SHA256_ALG = DerWriter.algorithm(Digests.SHA256, DerWriter.NULL)

    private fun signatureAlgorithm(type: SignerKeyType): ByteArray =
        if (type == SignerKeyType.RSA) DerWriter.algorithm(RSA_SHA256, DerWriter.NULL) else DerWriter.algorithm(ECDSA_SHA256)

    private fun attribute(type: String, vararg values: ByteArray): ByteArray = DerWriter.sequence(DerWriter.oid(type), DerWriter.setOf(values.toList()))

    private fun sha256(data: ByteArray): ByteArray = Digests.digest(Digests.SHA256, data)!!

    private fun b64(b: ByteArray): String = Base64.Default.encode(b)

    private fun unb64(s: String): ByteArray = Base64.Default.decode(s)

    /** SM2 keys sign OFD digital signatures only; the other formats name SHA-256 with RSA or ECDSA. */
    fun notSm2(signer: DocumentSigner) {
        if (signer.keyType == SignerKeyType.SM2) throw SigningException(ct("core_sm2_key_only_ofd"))
    }

    /** ESS signing-certificate-v2 (RFC 5035) naming [leaf] by its SHA-256 hash, issuer and serial number. */
    private fun signingCertificateV2(leaf: Cert): ByteArray {
        val issuerSerial = DerWriter.sequence(
            DerWriter.sequence(DerWriter.context(4, leaf.issuer)),
            DerWriter.integerContent(leaf.serial),
        )
        val essCertId = DerWriter.sequence(SHA256_ALG, DerWriter.octetString(sha256(leaf.der)), issuerSerial)
        return DerWriter.sequence(DerWriter.sequence(essCertId))
    }

    /**
     * CMS SignedData with one signer: content type, message digest and ESS signing-certificate-v2 attributes (plus
     * signing time unless [pades]), and a signature time stamp when [timestamper] is given. [validation] adds the
     * chains and revocation data (baseline LT) and [archive] then an archive-time-stamp-v3 over all of it (B-LTA).
     */
    suspend fun cms(
        content: ByteArray, signer: DocumentSigner, encapsulate: Boolean, pades: Boolean, timestamper: Timestamper?,
        validation: HttpFetch? = null, archive: Boolean = false, now: Instant = Clock.System.now(),
    ): ByteArray {
        if (archive && (timestamper == null || validation == null)) throw SigningException(ct("core_lta_needs_tsa_revocation"))
        val chain = signer.certificateChain.map { der ->
            Cert.orNull(der) ?: throw SigningException(ct("core_sign_key_mismatch"))
        }
        val leaf = chain.first()
        val attrs = ArrayList<ByteArray>()
        attrs.add(attribute(CmsSigner.CONTENT_TYPE, DerWriter.oid(CmsSignedData.DATA)))
        if (!pades) attrs.add(attribute(CmsSigner.SIGNING_TIME, DerWriter.time(now)))
        attrs.add(attribute(CmsSigner.MESSAGE_DIGEST, DerWriter.octetString(sha256(content))))
        attrs.add(attribute(CmsSigner.SIGNING_CERTIFICATE_V2, signingCertificateV2(leaf)))
        val signedAttrsContent = DerWriter.sortedContent(attrs)
        val signedAttrs = DerWriter.tlv(0x31, signedAttrsContent)
        val sigAlg = signatureAlgorithm(signer.keyType)
        val signature = signer.sign(signedAttrs)
        if (Signatures.verify(leaf.spki, sigAlg, signedAttrs, signature) != true) throw SigningException(ct("core_sign_key_mismatch"))
        val token = timestamper?.timestamp(signature)?.let { Ber.normalize(it) }
        // CAdES baseline LT: the chains of the signer and the time-stamp authority with their revocation data go in
        // SignedData.certificates and SignedData.crls (OCSP as other revocation info), outside the signed attributes.
        val lt = validation?.let { f ->
            collectValidation(signer.certificateChain, f).plus(token?.let { timestampValidation(it, f) } ?: ValidationData())
        }
        val signerInfo = DerWriter.sequenceOf(listOfNotNull(
            DerWriter.integer(1),
            DerWriter.sequence(leaf.issuer, DerWriter.integerContent(leaf.serial)),
            SHA256_ALG,
            DerWriter.context(0, signedAttrsContent),
            sigAlg,
            DerWriter.octetString(signature),
            token?.let { DerWriter.context(1, attribute(SIGNATURE_TIME_STAMP, it)) },
        ))
        val certDers = (chain.map { it.der } + lt?.certificates.orEmpty().map { unb64(it) }).distinctBy { it.contentHashCode() }
        val revocation = lt?.takeIf { !it.empty }?.let { v ->
            v.crls.map { Ber.normalize(unb64(it)) } +
                v.ocsps.map { DerWriter.context(1, DerWriter.oid(ID_RI_OCSP) + Ber.normalize(unb64(it))) }
        }
        val encap = DerWriter.sequenceOf(listOfNotNull(
            DerWriter.oid(CmsSignedData.DATA),
            if (encapsulate) DerWriter.context(0, DerWriter.octetString(content)) else null,
        ))
        // RFC 5652 5.1: version 5 with other revocation info formats (OCSP), 1 otherwise.
        val version = if (lt?.ocsps?.isNotEmpty() == true) 5L else 1L
        val signedData = DerWriter.sequenceOf(listOfNotNull(
            DerWriter.integer(version),
            DerWriter.set(SHA256_ALG),
            encap,
            DerWriter.context(0, DerWriter.sortedContent(certDers)),
            revocation?.let { DerWriter.context(1, DerWriter.sortedContent(it)) },
            DerWriter.set(signerInfo),
        ))
        var der = DerWriter.sequence(DerWriter.oid(CmsSignedData.SIGNED_DATA), DerWriter.context(0, signedData))
        if (archive) {
            if (lt?.empty != false) throw SigningException(ct("core_lta_no_revocation") + (lt?.summary() ?: ""))
            der = addArchiveTimestamp(der, content) { timestamper!!.timestamp(it) }
        }
        // The result must verify like any third party would verify it.
        val parsed = runCatching { CmsSignedData.parse(der) }.getOrNull()
        val si = parsed?.signers?.firstOrNull()
        if (si == null || si.verify(leaf, content) != CmsSigner.Outcome.VALID) throw SigningException(ct("core_sign_self_check_failed"))
        return der
    }

    /**
     * Checks a CMS SignedData made elsewhere (such as by a CSC service through signDoc) before it goes into a file:
     * one signer, identified as [certificate], whose signature verifies over the detached [content], with the
     * certificate valid at the signing time when one is given (as Bouncy Castle checks it).
     */
    fun verifyDetached(cms: ByteArray, content: ByteArray, certificate: ByteArray) {
        val cert = Cert.orNull(certificate) ?: throw SigningException(ct("core_csc_wrong_cert"))
        val parsed = CmsSignedData.orNull(cms) ?: throw SigningException(ct("core_csc_bad_cms"))
        val signer = parsed.signers.singleOrNull() ?: throw SigningException(ct("core_csc_not_single"))
        if (!signer.matches(cert)) throw SigningException(ct("core_csc_wrong_cert"))
        val outcome = runCatching { signer.verify(cert, content) }.getOrNull()
        val timeOk = signer.signingTime?.let { cert.validAt(it) } ?: true
        if (outcome != CmsSigner.Outcome.VALID || !timeOk) throw SigningException(ct("core_csc_sig_invalid"))
    }

    // ---- CAdES archive time stamp (B-LTA) ----

    /**
     * ATSHashIndexV3 (ETSI EN 319 122-1 5.5.3) over what [sd] and [si] hold now, with SHA-256. The algorithm is
     * written out: EN 319 122-1 lists a default, but EU DSS rebuilds the index with it when absent, so an omitted one
     * would not match its imprint.
     */
    fun hashIndex(sd: CmsSignedData, si: CmsSigner): ByteArray {
        fun seq(items: List<ByteArray>) = DerWriter.sequenceOf(items.map { DerWriter.octetString(sha256(it)) })
        val attributes = si.unsignedAttributes.flatMap { a -> a.values.map { a.typeEncoded + it.encoded } }
        return DerWriter.sequence(DerWriter.algorithm(Digests.SHA256), seq(sd.certificateChoices), seq(sd.revocationChoices), seq(attributes))
    }

    /**
     * Adds an archive-time-stamp-v3 to the first signer of [signedData] (a ContentInfo) over [content], the signed
     * content; [timestamp] returns an RFC 3161 token for data it hashes with SHA-256. The hash index goes in the
     * token's own unsigned attributes, outside what the time-stamp authority signed.
     */
    suspend fun addArchiveTimestamp(signedData: ByteArray, content: ByteArray, timestamp: suspend (ByteArray) -> ByteArray): ByteArray {
        val sd = CmsSignedData.parse(signedData)
        val si = sd.signers.first()
        val index = hashIndex(sd, si)
        val token = timestamp(CadesArchiveCheck.imprintInput(sd, si, sha256(content), index))
        val withIndex = addUnsignedAttribute(Ber.normalize(token), attribute(CadesArchiveCheck.HASH_INDEX_V3, index))
        return addUnsignedAttribute(sd.encoded, attribute(CadesArchiveCheck.ATS_V3, withIndex))
    }

    /**
     * [contentInfo] (a SignedData in definite-length form) with [attribute] added to its first signer's unsigned
     * attributes. Every other element keeps its bytes, so the signatures inside stay valid.
     */
    fun addUnsignedAttribute(contentInfo: ByteArray, attribute: ByteArray): ByteArray {
        val ci = Der.parse(contentInfo).children()
        val sd = ci[1].inner().children()
        val signerSet = sd.last()
        val signers = signerSet.children()
        val fields = signers[0].children()
        val existing = fields.last().takeIf { it.isContext(1) }
        val kept = if (existing != null) fields.dropLast(1) else fields
        val unsigned = existing?.children()?.map { it.encoded }.orEmpty() + listOf(attribute)
        val newSigner = DerWriter.sequenceOf(kept.map { it.encoded } + DerWriter.context(1, DerWriter.sortedContent(unsigned)))
        val newSet = DerWriter.tlv(0x31, DerWriter.concat(listOf(newSigner) + signers.drop(1).map { it.encoded }))
        val newSd = DerWriter.sequenceOf(sd.dropLast(1).map { it.encoded } + newSet)
        return DerWriter.sequence(ci[0].encoded, DerWriter.context(0, newSd))
    }

    // ---- Reading signatures for validation data ----

    /** The signer's certificate of a CMS signature first, then the other certificates it carries. */
    fun signerChain(cms: ByteArray): List<ByteArray> = runCatching {
        val sd = CmsSignedData.parse(cms)
        val certs = sd.certificates.mapNotNull { Cert.orNull(it) }
        val own = certs.firstOrNull { sd.signers.first().matches(it) } ?: return@runCatching emptyList()
        (listOf(own) + certs.filter { it != own }).map { it.der }
    }.getOrDefault(emptyList())

    /** The certificates of a time-stamp token (or a whole time-stamp response holding one), the authority's own first. */
    fun timestampChain(token: ByteArray): List<ByteArray> = runCatching {
        val tst = TimeStampToken.parse(TimeStamps.tokenOf(token))
        val certs = tst.signedData.certificates.mapNotNull { Cert.orNull(it) }
        val own = tst.tsaCertificate()
        (listOfNotNull(own) + certs.filter { it != own }).map { it.der }
    }.getOrDefault(emptyList())

    /** The signature time-stamp token of a CMS signature, when it has one. */
    fun signatureTimestamp(cms: ByteArray): ByteArray? = runCatching {
        CmsSignedData.parse(cms).signers.first().unsigned(SIGNATURE_TIME_STAMP)?.first?.encoded
    }.getOrNull()

    suspend fun collectValidation(chain: List<ByteArray>, fetch: HttpFetch, known: List<ByteArray> = emptyList()): ValidationData =
        ValidationCollector.collect(chain, fetch, known)

    suspend fun timestampValidation(token: ByteArray, fetch: HttpFetch, known: List<ByteArray> = emptyList()): ValidationData {
        val chain = timestampChain(token)
        if (chain.isEmpty()) return ValidationData(statuses = listOf(RevocationStatus(ct("core_tsa"), "NONE", "UNAVAILABLE", ct("core_cms_tst_no_cert"))))
        return ValidationCollector.collect(chain, fetch, known)
    }

    // ---- Formats ----

    private fun vriKey(cms: ByteArray): String = DocCryptoUtil.hex(DocCrypto.digest("SHA-1", cms)).uppercase()

    suspend fun signPdf(pdf: ByteArray, signer: DocumentSigner, options: PdfSignOptions, timestamper: Timestamper?): ByteArray {
        notSm2(signer)
        val prepared = PdfIncrementalSigner.prepare(pdf, options)
        val cms = cms(prepared.signedData(), signer, encapsulate = false, pades = options.subFilter == "ETSI.CAdES.detached", timestamper = timestamper)
        var out = prepared.finish(cms)
        // B-LT: the signer's and the time-stamp authority's chains with OCSP responses or CRLs in the DSS.
        options.validation?.let { fetch ->
            val token = signatureTimestamp(cms)
            val v = collectValidation(signer.certificateChain, fetch).plus(token?.let { timestampValidation(it, fetch) } ?: ValidationData())
            if (v.empty && options.requireValidation) throw SigningException(ct("core_revocation_unavailable") + v.summary())
            out = PdfIncrementalSigner.addValidationData(
                out, v.certificates.map { unb64(it) }, v.ocsps.map { unb64(it) }, v.crls.map { unb64(it) }, listOf(vriKey(cms)),
            )
        }
        // B-LTA: a document time stamp over everything, the validation data included.
        if (options.documentTimestamp) out = documentTimestamp(out, timestamper ?: throw SigningException(ct("core_lta_needs_tsa")))
        return out
    }

    /**
     * A document time stamp (/DocTimeStamp) after everything in [pdf]. ISO 32000-2 12.8.2.2 lets DSS and document
     * time stamps follow any certification, P=1 included, so the certification check does not apply.
     */
    private suspend fun documentTimestamp(pdf: ByteArray, timestamper: Timestamper): ByteArray {
        val docTs = PdfIncrementalSigner.prepare(pdf, PdfSignOptions(subFilter = "ETSI.RFC3161", reserve = 20 * 1024, allowBreakingCertification = true))
        return docTs.finish(timestamper.timestamp(docTs.signedData()))
    }

    suspend fun extendPdf(pdf: ByteArray, validation: HttpFetch, timestamper: Timestamper?): PdfExtension {
        val file = try { PdfFile(pdf) } catch (e: PdfException) { throw SigningException(ct("core_pdf_unreadable") + e.message, e) }
        val sigs = PdfSignatures(file)
        val fields = sigs.fields().filter { it.contents.isNotEmpty() }
        if (fields.isEmpty()) throw SigningException(ct("core_pdf_nothing_to_extend"))
        val known = sigs.dss()?.certificates.orEmpty()
        var v = ValidationData()
        val vriKeys = ArrayList<String>()
        for (f in fields) {
            val contents = SignedFileInspection.trimDer(f.contents)
            vriKeys.add(vriKey(contents))
            if (f.subFilter == "ETSI.RFC3161") {
                v = v.plus(timestampValidation(contents, validation, known))
                continue
            }
            val chain = signerChain(contents)
            if (chain.isNotEmpty()) v = v.plus(collectValidation(chain, validation, known))
            signatureTimestamp(contents)?.let { v = v.plus(timestampValidation(it, validation, known)) }
        }
        if (v.empty) throw SigningException(ct("core_revocation_unavailable") + v.summary())
        var out = PdfIncrementalSigner.addValidationData(pdf, v.certificates.map { unb64(it) }, v.ocsps.map { unb64(it) }, v.crls.map { unb64(it) }, vriKeys)
        if (timestamper != null) out = documentTimestamp(out, timestamper)
        return PdfExtension(out, fields.size, v, timestamper != null)
    }

    suspend fun signCades(content: ByteArray, signer: DocumentSigner, detached: Boolean, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray {
        notSm2(signer)
        return cms(content, signer, encapsulate = !detached, pades = false, timestamper = timestamper, validation = validation, archive = archive)
    }

    /**
     * The entries of an ASiC-E container (ETSI EN 319 162-1) for [files]: mimetype first (to be stored, not
     * compressed), the files, the ASiCManifest and the CAdES detached signature over it. [zip] writes the archive
     * with the names in its set stored.
     */
    suspend fun buildAsic(
        files: List<Pair<String, ByteArray>>, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean,
        zip: (List<Pair<String, ByteArray>>, Set<String>) -> ByteArray,
    ): ByteArray {
        require(files.isNotEmpty())
        notSm2(signer)
        val names = files.map { it.first }
        if (names.toSet().size != names.size || names.any { it.startsWith("META-INF/") || it == "mimetype" || it.contains("..") }) {
            throw SigningException(ct("core_asic_bad_name"))
        }
        val sigPath = "META-INF/signature001.p7s"
        val manifest = AsicManifest.manifest(files, sigPath)
        val signature = cms(manifest, signer, encapsulate = false, pades = false, timestamper = timestamper, validation = validation, archive = archive)
        val entries = ArrayList<Pair<String, ByteArray>>()
        entries.add("mimetype" to AsicManifest.MIME_E.encodeToByteArray())
        entries.addAll(files)
        entries.add("META-INF/ASiCManifest001.xml" to manifest)
        entries.add(sigPath to signature)
        return zip(entries, setOf("mimetype"))
    }

    suspend fun signXml(xml: ByteArray, signer: DocumentSigner, timestamper: Timestamper?, validation: HttpFetch?, archive: Boolean): ByteArray {
        if (archive && (timestamper == null || validation == null)) throw SigningException(ct("core_lta_needs_tsa_revocation"))
        notSm2(signer)
        return XmlDsig.signEnveloped(
            xml, signer, Clock.System.now(), timestamper?.let { t -> { data: ByteArray -> t.timestamp(data) } },
            validation?.let { f -> { token: ByteArray? -> collectValidation(signer.certificateChain, f).plus(token?.let { timestampValidation(it, f) } ?: ValidationData()) } },
            archive,
        )
    }

    // ---- Self-issued certificates ----

    private const val CN = "2.5.4.3"
    private const val O = "2.5.4.10"

    /** A Name of RDNs (attribute OID, value) in order, values as UTF8String (as Bouncy Castle writes CN and O). */
    fun name(vararg rdns: Pair<String, String>): ByteArray =
        DerWriter.sequenceOf(rdns.map { (oid, value) -> DerWriter.set(DerWriter.sequence(DerWriter.oid(oid), DerWriter.utf8(value))) })

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        DerWriter.sequenceOf(listOfNotNull(DerWriter.oid(oid), if (critical) DerWriter.boolean(true) else null, DerWriter.octetString(value)))

    /**
     * DER of a self-issued certificate for the key [publicKeyDer] (SubjectPublicKeyInfo) signed by that key through
     * [sign]: basicConstraints cA false and keyUsage digitalSignature and nonRepudiation (both critical), extKeyUsage
     * [purposes] when given, and key identifiers (SHA-1 of the key, RFC 5280 4.2.1.2 method 1) so another wallet can
     * import it as a trust anchor.
     */
    suspend fun selfIssuedCertificate(
        publicKeyDer: ByteArray,
        subjectName: String,
        sign: suspend (ByteArray) -> ByteArray,
        keyType: SignerKeyType,
        validDays: Int,
        purposes: List<String>,
        now: Instant = Clock.System.now(),
    ): ByteArray {
        val name = name(CN to subjectName.replace(",", " ").replace("=", " "), O to "DIW MY WALLET self-issued")
        val alg = signatureAlgorithm(keyType)
        val spki = Der.parse(publicKeyDer)
        val keyId = Digests.digest(Digests.SHA1, spki.children()[1].bitStringBytes())!!
        val extensions = listOfNotNull(
            extension("2.5.29.19", true, DerWriter.sequence()),
            extension("2.5.29.15", true, DerWriter.bitString(byteArrayOf(0xC0.toByte()), 6)),
            if (purposes.isNotEmpty()) extension("2.5.29.37", false, DerWriter.sequenceOf(purposes.map { DerWriter.oid(it) })) else null,
            extension("2.5.29.14", false, DerWriter.octetString(keyId)),
            extension("2.5.29.35", false, DerWriter.sequence(DerWriter.contextPrimitive(0, keyId))),
        )
        val tbs = DerWriter.sequence(
            DerWriter.context(0, DerWriter.integer(2)),
            DerWriter.integer(DocCrypto.randomBytes(16)),
            alg,
            name,
            DerWriter.sequence(DerWriter.time(Instant.fromEpochSeconds(now.epochSeconds - 60)), DerWriter.time(Instant.fromEpochSeconds(now.epochSeconds + validDays * 86_400L))),
            name,
            spki.encoded,
            DerWriter.context(3, DerWriter.sequenceOf(extensions)),
        )
        val signature = sign(tbs)
        val cert = DerWriter.sequence(tbs, alg, DerWriter.bitString(signature))
        if (Signatures.verify(spki.encoded, alg, tbs, signature) != true) throw SigningException(ct("core_wallet_cert_invalid"))
        return cert
    }
}
