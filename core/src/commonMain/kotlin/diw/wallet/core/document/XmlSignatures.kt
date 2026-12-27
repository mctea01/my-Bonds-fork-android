package diw.wallet.core.document

import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.ValidationData
import diw.wallet.core.document.xml.DomDocument
import diw.wallet.core.document.xml.DomElement
import diw.wallet.core.document.xml.DomNode
import diw.wallet.core.i18n.ct
import diw.wallet.core.pki.Ber
import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.DerWriter
import diw.wallet.core.pki.Digests
import diw.wallet.core.pki.Signatures
import diw.wallet.core.x509.Der
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Instant

/** XML Signature (XMLDSig 1.0/1.1) and XAdES (ETSI EN 319 132) verification and enveloped signing, on every platform. */
object XmlDsig {
    const val DS = "http://www.w3.org/2000/09/xmldsig#"
    const val XADES = "http://uri.etsi.org/01903/v1.3.2#"
    const val XADES141 = "http://uri.etsi.org/01903/v1.4.1#"
    const val ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
    const val BASE64 = "http://www.w3.org/2000/09/xmldsig#base64"
    const val FILTER2 = "http://www.w3.org/2002/06/xmldsig-filter2"
    const val SIGNED_PROPERTIES_TYPE = "http://uri.etsi.org/01903#SignedProperties"
    const val SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
    const val RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    const val ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"

    fun digestName(uri: String?): String? = when (uri) {
        "http://www.w3.org/2000/09/xmldsig#sha1" -> "SHA-1"
        "http://www.w3.org/2001/04/xmldsig-more#sha224" -> "SHA-224"
        // The online approval files (.si) of Taiwan's official documents write SHA-256 under the xmldsig-more namespace.
        SHA256, "http://www.w3.org/2001/04/xmldsig-more#sha256" -> "SHA-256"
        "http://www.w3.org/2001/04/xmldsig-more#sha384" -> "SHA-384"
        "http://www.w3.org/2001/04/xmlenc#sha512" -> "SHA-512"
        "http://www.w3.org/2007/05/xmldsig-more#sm3", "http://www.w3.org/2001/04/xmldsig-more#sm3" -> "SM3"
        else -> null
    }

    /** The digest of [data] with the algorithm [name] gives ([digestName]). */
    fun digest(name: String, data: ByteArray): ByteArray? = when (name) {
        "SHA-1" -> Digests.SHA1
        "SHA-224" -> Digests.SHA224
        "SHA-256" -> Digests.SHA256
        "SHA-384" -> Digests.SHA384
        "SHA-512" -> Digests.SHA512
        "SM3" -> Digests.SM3
        else -> null
    }?.let { Digests.digest(it, data) }

    /** JCA-style signature name and whether the value is raw r||s (XML ECDSA) for a SignatureMethod URI. */
    fun signatureName(uri: String?): Pair<String, Boolean>? = when (uri) {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" -> "SHA1withRSA" to false
        RSA_SHA256 -> "SHA256withRSA" to false
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" -> "SHA384withRSA" to false
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" -> "SHA512withRSA" to false
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" -> "SHA1withECDSA" to true
        ECDSA_SHA256 -> "SHA256withECDSA" to true
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" -> "SHA384withECDSA" to true
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" -> "SHA512withECDSA" to true
        // RSASSA-PSS with MGF1 of the same digest and a salt of the digest length (RFC 6931 2.3.10).
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" -> "SHA256withRSAandMGF1" to false
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" -> "SHA384withRSAandMGF1" to false
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" -> "SHA512withRSAandMGF1" to false
        "http://www.w3.org/2007/05/xmldsig-more#sm2-sm3", "http://www.w3.org/2001/04/xmldsig-more#sm2-sm3" -> "SM3withSM2" to false
        else -> null
    }

    /** The DER AlgorithmIdentifier [Signatures.verify] takes for a SignatureMethod URI. */
    private fun algorithmIdentifier(uri: String?): ByteArray? = when (uri) {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" -> algId("1.2.840.113549.1.1.5", NULL)
        RSA_SHA256 -> algId("1.2.840.113549.1.1.11", NULL)
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" -> algId("1.2.840.113549.1.1.12", NULL)
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" -> algId("1.2.840.113549.1.1.13", NULL)
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" -> algId("1.2.840.10045.4.1")
        ECDSA_SHA256 -> algId("1.2.840.10045.4.3.2")
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" -> algId("1.2.840.10045.4.3.3")
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" -> algId("1.2.840.10045.4.3.4")
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" -> pss(Digests.SHA256, 32)
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" -> pss(Digests.SHA384, 48)
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" -> pss(Digests.SHA512, 64)
        "http://www.w3.org/2007/05/xmldsig-more#sm2-sm3", "http://www.w3.org/2001/04/xmldsig-more#sm2-sm3" -> algId(Signatures.SM2_SM3)
        else -> null
    }

    private val NULL = DerWriter.NULL

    private fun tlv(tag: Int, content: ByteArray): ByteArray = DerWriter.tlv(tag, content)

    private fun algId(oid: String, params: ByteArray? = null): ByteArray = DerWriter.algorithm(oid, params)

    private fun integer(magnitude: ByteArray): ByteArray = DerWriter.integer(magnitude)

    private fun pss(hash: String, salt: Int): ByteArray = algId(
        Signatures.RSA_PSS,
        tlv(0x30, tlv(0xA0, algId(hash, NULL)) + tlv(0xA1, algId("1.2.840.113549.1.1.8", algId(hash, NULL))) + tlv(0xA2, integer(byteArrayOf(salt.toByte())))),
    )

    /** Raw r||s (XML ECDSA) as a DER Ecdsa-Sig-Value. */
    fun rawToDer(raw: ByteArray): ByteArray {
        val half = raw.size / 2
        return tlv(0x30, integer(raw.copyOfRange(0, half)) + integer(raw.copyOfRange(half, raw.size)))
    }

    /** A DER Ecdsa-Sig-Value as raw r||s of [size] bytes each. */
    fun derToRaw(der: ByteArray, size: Int = 32): ByteArray {
        val parts = Der.parse(der).children()
        fun fixed(v: ByteArray): ByteArray {
            val b = v.dropWhile { it == 0.toByte() }.toByteArray()
            require(b.size <= size) { "ECDSA value too long" }
            return ByteArray(size - b.size) + b
        }
        return fixed(parts[0].content) + fixed(parts[1].content)
    }

    /**
     * Verifies every ds:Signature in [bytes]. [resolve] returns the content of a detached reference (a file in the
     * same container), or null when it is not available.
     */
    suspend fun verify(
        bytes: ByteArray,
        label: String,
        core: CmsCore,
        now: Instant,
        resolve: (String) -> ByteArray? = { null },
    ): List<SignatureInfo> {
        val doc = XmlParsing.parse(bytes)
        val sigs = XmlParsing.descendants(doc, DS, "Signature").filter { XmlParsing.child(it, DS, "SignedInfo") != null }
        return sigs.mapIndexed { i, s -> verifyOne(doc, s, if (sigs.size > 1) ct("core_xml_sig_n", label, i + 1) else label, core, now, resolve) }
    }

    private suspend fun verifyOne(
        doc: DomDocument,
        sig: DomElement,
        label: String,
        core: CmsCore,
        now: Instant,
        resolve: (String) -> ByteArray?,
    ): SignatureInfo {
        val checked = integrity(doc, sig, resolve)
        val problems = checked.problems
        val notes = checked.notes
        val qp = checked.qualifyingProperties
        val format = if (qp != null) SignatureFormat.XADES else SignatureFormat.XMLDSIG
        val signer = checked.signer
        val method = checked.method
        val alg = signatureName(method)

        // XAdES properties: signing time, signing certificate, signature time stamp, validation data.
        var claimed: Long? = null
        var timestamp: TimestampInfo? = null
        val ocsps = ArrayList<ByteArray>()
        val crls = ArrayList<ByteArray>()
        val extra = ArrayList<Cert>()
        val archives = ArrayList<TimestampInfo>()
        if (qp != null) {
            XmlParsing.descendants(qp, null, "SigningTime").firstOrNull()?.let { claimed = runCatching { Instant.parse(it.textContent.trim()).epochSeconds }.getOrNull() }
            val certDigests = XmlParsing.descendants(qp, null, "CertDigest")
            if (signer != null && certDigests.isNotEmpty()) {
                val bound = certDigests.any { cd ->
                    val a = digestName(XmlParsing.child(cd, DS, "DigestMethod")?.getAttribute("Algorithm")) ?: return@any false
                    val v = XmlParsing.base64(XmlParsing.text(XmlParsing.child(cd, DS, "DigestValue")))
                    v != null && digest(a, signer.der)?.contentEquals(v) == true
                }
                if (!bound) problems.add(ct("core_xades_signing_cert_mismatch"))
            } else if (signer != null) notes.add(ct("core_xades_no_signing_cert"))
            XmlParsing.descendants(qp, null, "SignatureTimeStamp").firstOrNull()?.let { ts ->
                val token = XmlParsing.base64(XmlParsing.descendants(ts, null, "EncapsulatedTimeStamp").firstOrNull()?.textContent)
                val sv = XmlParsing.child(sig, DS, "SignatureValue")
                if (token != null && sv != null) {
                    val alg2 = XmlParsing.child(ts, DS, "CanonicalizationMethod")?.getAttribute("Algorithm")?.takeIf { it in XmlC14n.supported } ?: XmlC14n.C14N
                    timestamp = core.timestamp(token, XmlC14n.canonicalize(sv, alg2))
                }
            }
            // Archive time stamps (B-LTA), each over the signature and the unsigned properties before it.
            XmlParsing.descendants(qp, null, "ArchiveTimeStamp").forEach { ats ->
                val token = XmlParsing.base64(XmlParsing.descendants(ats, null, "EncapsulatedTimeStamp").firstOrNull()?.textContent) ?: return@forEach
                val alg2 = XmlParsing.child(ats, DS, "CanonicalizationMethod")?.getAttribute("Algorithm")?.takeIf { it in XmlC14n.supported } ?: XmlC14n.C14N
                val input = archiveInput(doc, sig, ats, alg2, resolve)
                if (input == null) notes.add(ct("core_archive_file_missing"))
                else archives.add(core.timestamp(token, input))
            }
            XmlParsing.descendants(qp, null, "EncapsulatedOCSPValue").forEach { e -> XmlParsing.base64(e.textContent)?.let { ocsps.add(it) } }
            XmlParsing.descendants(qp, null, "EncapsulatedCRLValue").forEach { e -> XmlParsing.base64(e.textContent)?.let { crls.add(it) } }
            XmlParsing.descendants(qp, null, "EncapsulatedX509Certificate").forEach { e ->
                XmlParsing.base64(e.textContent)?.let { Cert.orNull(it) }?.let { extra.add(it) }
            }
        }
        if (method == "http://www.w3.org/2000/09/xmldsig#rsa-sha1") notes.add(ct("core_weak_rsa_sha1"))
        if (qp != null) {
            notes.add(ct("core_xades_level") + baselineLevel(timestamp != null, ocsps.isNotEmpty() || crls.isNotEmpty(), archives.isNotEmpty()))
            archives.forEach { notes.add(archiveNote(it)) }
            archives.filter { it.imprint == Check.FAIL || it.signature == Check.FAIL }.forEach { problems.add(ct("core_cms_archive_invalid") + it.problems.joinToString(ct("core_sep_semicolon"))) }
        }
        return core.evaluate(
            format = format,
            label = label,
            algorithm = alg?.first?.replace("with", " ")?.replace("SHA", "SHA-"),
            signer = signer,
            pool = checked.certificates + extra,
            integrity = checked.integrity,
            claimed = claimed,
            timestamp = timestamp,
            ocsps = ocsps,
            crls = crls,
            now = now,
            problems = problems,
            notes = notes,
            coversWhole = checked.coversWhole,
        )
    }

    /** The baseline level a signature reaches: B-B, B-T (signature time stamp), B-LT (revocation data), B-LTA (archive time stamp). */
    fun baselineLevel(timestamp: Boolean, revocation: Boolean, archive: Boolean): String = SignatureLevels.baselineLevel(timestamp, revocation, archive)

    /** One line on an archive time stamp for the report. */
    fun archiveNote(ts: TimestampInfo): String = SignatureLevels.archiveNote(ts)

    /** What the integrity check of one signature found; [integrity] covers every reference and the signature value. */
    class Integrity(
        val integrity: Check,
        val problems: MutableList<String>,
        val notes: MutableList<String>,
        val signer: Cert?,
        val certificates: List<Cert>,
        val coversWhole: Boolean,
        val method: String?,
        val qualifyingProperties: DomElement?,
        /** Something matched only without the layout whitespace: the file was laid out again after signing. */
        val reformatted: Boolean = false,
    )

    /**
     * Checks [sig] of [doc] for integrity only: each reference digest (detached references through [resolve]) and the
     * signature value over the canonical SignedInfo with the first certificate in KeyInfo.
     *
     * With [layout] (the layout text of [doc], [XmlParsing.layoutText]) a part of the document itself, or SignedInfo,
     * that does not match as it stands is compared once more without that text. A match then counts as [Check.WARN]:
     * the content is what was signed, the bytes are not. Files outside the document always have to match as they are.
     */
    fun integrity(
        doc: DomDocument, sig: DomElement, resolve: (String) -> ByteArray? = { null }, ns: String? = DS, layout: Lazy<List<DomNode>>? = null,
    ): Integrity {
        val problems = ArrayList<String>()
        val notes = ArrayList<String>()
        val signedInfo = XmlParsing.child(sig, ns, "SignedInfo")!!
        val c14nEl = XmlParsing.child(signedInfo, ns, "CanonicalizationMethod")
        val c14n = c14nEl?.getAttribute("Algorithm").orEmpty()
        val method = XmlParsing.child(signedInfo, ns, "SignatureMethod")?.getAttribute("Algorithm")
        val qp = XmlParsing.descendants(sig, null, "QualifyingProperties").firstOrNull { it.namespaceURI?.startsWith("http://uri.etsi.org/01903") == true }
        val certs = XmlParsing.descendants(sig, ns, "X509Certificate").mapNotNull { e -> XmlParsing.base64(e.textContent)?.let { Cert.orNull(it) } }
        val signer = certs.firstOrNull()

        // References.
        var integrity = Check.PASS
        var reformatted = false
        var coversWhole = false
        var signedPropsCovered = false
        val signedProps = qp?.let { XmlParsing.descendants(it, null, "SignedProperties").firstOrNull() }
        for (ref in XmlParsing.childrenNamed(signedInfo, ns, "Reference")) {
            val uri = if (ref.hasAttribute("URI")) ref.getAttribute("URI") else null
            val transforms = XmlParsing.child(ref, ns, "Transforms")?.let { XmlParsing.childrenNamed(it, ns, "Transform") }.orEmpty()
            val digestAlg = digestName(XmlParsing.child(ref, ns, "DigestMethod")?.getAttribute("Algorithm"))
            val expected = XmlParsing.base64(XmlParsing.text(XmlParsing.child(ref, ns, "DigestValue")))
            if (digestAlg == null || expected == null) { problems.add(ct("core_ref_digest_unsupported", uri ?: "")); integrity = worst(integrity, Check.NOT_CHECKED); continue }
            val data: ByteArray? = try {
                referenceData(doc, sig, uri, transforms, resolve)
            } catch (e: UnsupportedOperationException) {
                problems.add(e.message ?: ct("core_transform_unsupported")); integrity = worst(integrity, Check.NOT_CHECKED); continue
            }
            if (data == null) {
                notes.add(ct("core_ref_file_missing", uri ?: ""))
                integrity = worst(integrity, Check.NOT_CHECKED)
                continue
            }
            val actual = digest(digestAlg, data)
            if (actual == null) { problems.add(ct("core_ref_digest_unsupported", uri ?: "")); integrity = worst(integrity, Check.NOT_CHECKED); continue }
            if (!actual.contentEquals(expected)) {
                val laidOut = layout != null && uri != null && (uri.isEmpty() || uri.startsWith("#")) &&
                    referenceData(doc, sig, uri, transforms, resolve, layout.value)?.let { digest(digestAlg, it)?.contentEquals(expected) } == true
                if (laidOut) {
                    reformatted = true
                    integrity = worst(integrity, Check.WARN)
                } else {
                    problems.add(ct("core_ref_modified", uri?.ifEmpty { ct("core_whole_document") } ?: ct("core_whole_document")))
                    integrity = Check.FAIL
                }
            }
            if (uri == "" && transforms.any { it.getAttribute("Algorithm") in setOf(ENVELOPED, FILTER2) }) coversWhole = true
            if (uri != null && uri.startsWith("#") && signedProps != null && signedProps.getAttribute("Id") == uri.removePrefix("#")) signedPropsCovered = true
            if (uri != null && uri.startsWith("#")) {
                val target = XmlParsing.byId(doc, uri.removePrefix("#"))
                if (target != null && target === doc.documentElement) coversWhole = true
            }
        }
        if (qp != null && signedProps != null && !signedPropsCovered) problems.add(ct("core_xades_props_unsigned"))

        // Signature value over the canonical SignedInfo.
        val alg = signatureName(method)
        val algId = algorithmIdentifier(method)
        val value = XmlParsing.base64(XmlParsing.text(XmlParsing.child(sig, ns, "SignatureValue")))
        when {
            signer == null -> { problems.add(ct("core_sig_no_signer_cert")); integrity = worst(integrity, Check.NOT_CHECKED) }
            alg == null || algId == null || value == null -> { problems.add(ct("core_sig_alg_unsupported", method)); integrity = worst(integrity, Check.NOT_CHECKED) }
            c14n !in XmlC14n.supported -> { problems.add(ct("core_c14n_unsupported", c14n)); integrity = worst(integrity, Check.NOT_CHECKED) }
            else -> {
                val prefixes = inclusivePrefixes(c14nEl)
                val sigBytes = if (alg.second) runCatching { rawToDer(value) }.getOrDefault(value) else value
                fun holds(canonical: ByteArray): Boolean? = runCatching { Signatures.verify(signer.spki, algId, canonical, sigBytes) }.getOrDefault(false)
                when (holds(XmlC14n.canonicalize(signedInfo, c14n, inclusivePrefixes = prefixes))) {
                    true -> {}
                    null -> { problems.add(ct("core_sig_alg_unsupported", method)); integrity = worst(integrity, Check.NOT_CHECKED) }
                    false -> if (layout != null && holds(XmlC14n.canonicalize(signedInfo, c14n, layout.value, prefixes)) == true) {
                        reformatted = true
                        integrity = worst(integrity, Check.WARN)
                    } else {
                        problems.add(ct("core_sig_value_mismatch"))
                        integrity = Check.FAIL
                    }
                }
            }
        }

        return Integrity(integrity, problems, notes, signer, certs, coversWhole, method, qp, reformatted)
    }

    /**
     * The certificate that signed [bytes] with an enveloped signature covering the whole document (a trusted list),
     * when the signature is intact; null otherwise. The certificate's trust is for the caller to decide.
     */
    fun envelopedSigner(bytes: ByteArray): Cert? {
        val doc = XmlParsing.parse(bytes)
        val sig = XmlParsing.childrenNamed(doc.documentElement ?: return null, DS, "Signature").firstOrNull() ?: return null
        val r = integrity(doc, sig)
        return r.signer.takeIf { r.integrity == Check.PASS && r.coversWhole }
    }

    private fun withoutComments(alg: String): String = when (alg) {
        XmlC14n.EXC_COMMENTS -> XmlC14n.EXC
        XmlC14n.C14N_COMMENTS -> XmlC14n.C14N
        XmlC14n.C14N11_COMMENTS -> XmlC14n.C14N11
        else -> alg
    }

    /** The graver of two results: a failure, then something that could not be checked, then a caveat. */
    private fun worst(a: Check, b: Check): Check = listOf(Check.FAIL, Check.NOT_CHECKED, Check.WARN).firstOrNull { it == a || it == b } ?: Check.PASS

    private fun inclusivePrefixes(method: DomElement?): Set<String> = method?.let {
        XmlParsing.descendants(it, null, "InclusiveNamespaces").firstOrNull()?.getAttribute("PrefixList")
    }?.split(' ', '\t', '\n')?.filter { it.isNotBlank() }?.toSet().orEmpty()

    /** %XX escapes as UTF-8, as java.net.URLDecoder reads them ("+" becomes a space); null when malformed. */
    internal fun urlDecode(s: String): String? {
        val bytes = ArrayList<Byte>()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '+' -> { bytes.add(' '.code.toByte()); i++ }
                c == '%' -> {
                    if (i + 2 >= s.length) return null
                    bytes.add((s.substring(i + 1, i + 3).toIntOrNull(16) ?: return null).toByte())
                    i += 3
                }
                else -> { c.toString().encodeToByteArray().forEach { bytes.add(it) }; i++ }
            }
        }
        return bytes.toByteArray().decodeToString()
    }

    /** The octets a reference covers; [omit] are nodes of [doc] left out of what is canonicalized. */
    private fun referenceData(
        doc: DomDocument, sig: DomElement, uri: String?, transforms: List<DomElement>, resolve: (String) -> ByteArray?, omit: List<DomNode> = emptyList(),
    ): ByteArray? {
        // Same-document references are node sets; detached ones are octets.
        var nodeSet: DomNode? = null
        var octets: ByteArray? = null
        when {
            uri == null -> return resolve("")
            uri == "" -> nodeSet = doc
            uri.startsWith("#xpointer(id(") -> nodeSet = XmlParsing.byId(doc, uri.substringAfter("id(").trim('\'', '"', ')', ' ').substringBefore("'").substringBefore("\"")) ?: return null
            uri == "#xpointer(/)" -> nodeSet = doc
            uri.startsWith("#") -> nodeSet = XmlParsing.byId(doc, uri.removePrefix("#")) ?: return null
            // A file name as written first (official document names may hold "+" or "%"), then URI-decoded.
            else -> octets = resolve(uri) ?: urlDecode(uri)?.let(resolve) ?: return null
        }
        val exclude = ArrayList<DomNode>(omit)
        for (t in transforms) {
            val alg = t.getAttribute("Algorithm")
            when {
                alg == ENVELOPED -> exclude.add(sig)
                alg == FILTER2 -> {
                    // XPath Filter 2.0 as signers use it: subtract this signature or every signature.
                    for (x in XmlParsing.children(t)) {
                        val expr = x.textContent.trim()
                        when {
                            x.getAttribute("Filter") != "subtract" -> throw UnsupportedOperationException(ct("core_xpath_unsupported", x.getAttribute("Filter")))
                            expr.matches(Regex("/descendant::\\w*:?Signature")) -> exclude.addAll(XmlParsing.descendants(doc, DS, "Signature"))
                            expr.matches(Regex("here\\(\\)/ancestor::\\w*:?Signature\\[1]")) -> exclude.add(sig)
                            else -> throw UnsupportedOperationException(ct("core_xpath_unsupported", expr))
                        }
                    }
                }
                alg in XmlC14n.supported -> {
                    val node = nodeSet ?: octets?.let { XmlParsing.parse(it) } ?: return null
                    // URI="" and bare-name references never keep comments (XMLDSig 4.4.3.3).
                    val sameDocument = uri == "" || (uri.startsWith("#") && !uri.startsWith("#xpointer"))
                    octets = XmlC14n.canonicalize(node, if (sameDocument) withoutComments(alg) else alg, exclude, inclusivePrefixes(t))
                    nodeSet = null
                }
                alg == BASE64 -> {
                    val text = nodeSet?.textContent ?: octets?.decodeToString() ?: return null
                    octets = XmlParsing.base64(text) ?: throw UnsupportedOperationException(ct("core_transform_unsupported_n", alg))
                    nodeSet = null
                }
                else -> throw UnsupportedOperationException(ct("core_transform_unsupported_n", alg))
            }
        }
        if (nodeSet != null) octets = XmlC14n.canonicalize(nodeSet, XmlC14n.C14N, exclude)
        return octets
    }

    /**
     * The data an xadesv141:ArchiveTimeStamp covers (ETSI EN 319 132-1 5.5.2.2): the processed data of each reference
     * in order, then SignedInfo, SignatureValue and KeyInfo, the unsigned signature properties before [ats] (all of
     * them when it is null), and any ds:Object other than the one with the qualifying properties, each canonicalized
     * with [c14n]. Null when a reference cannot be read.
     */
    fun archiveInput(doc: DomDocument, sig: DomElement, ats: DomElement?, c14n: String, resolve: (String) -> ByteArray? = { null }): ByteArray? {
        val parts = ArrayList<ByteArray>()
        val signedInfo = XmlParsing.child(sig, DS, "SignedInfo") ?: return null
        for (ref in XmlParsing.childrenNamed(signedInfo, DS, "Reference")) {
            val uri = if (ref.hasAttribute("URI")) ref.getAttribute("URI") else null
            val transforms = XmlParsing.child(ref, DS, "Transforms")?.let { XmlParsing.childrenNamed(it, DS, "Transform") }.orEmpty()
            parts.add(runCatching { referenceData(doc, sig, uri, transforms, resolve) }.getOrNull() ?: return null)
        }
        parts.add(XmlC14n.canonicalize(signedInfo, c14n))
        XmlParsing.child(sig, DS, "SignatureValue")?.let { parts.add(XmlC14n.canonicalize(it, c14n)) }
        XmlParsing.child(sig, DS, "KeyInfo")?.let { parts.add(XmlC14n.canonicalize(it, c14n)) }
        XmlParsing.descendants(sig, null, "UnsignedSignatureProperties").firstOrNull()?.let { usp ->
            for (c in XmlParsing.children(usp)) {
                if (c === ats) break
                parts.add(XmlC14n.canonicalize(c, c14n))
            }
        }
        for (o in XmlParsing.childrenNamed(sig, DS, "Object")) {
            if (XmlParsing.descendants(o, null, "QualifyingProperties").isEmpty()) parts.add(XmlC14n.canonicalize(o, c14n))
        }
        val out = ByteArray(parts.sumOf { it.size })
        var at = 0
        for (p in parts) { p.copyInto(out, at); at += p.size }
        return out
    }

    /**
     * Signs [xml] with an enveloped XAdES baseline signature (B-B, or B-T when [timestamper] is given): exclusive
     * canonicalization, SHA-256, the signer certificate chain in KeyInfo, SigningTime and SigningCertificateV2.
     * The signature is inserted as the last child of the root element, without touching the rest of the file.
     */
    suspend fun signEnveloped(
        xml: ByteArray,
        signer: DocumentSigner,
        now: Instant = Clock.System.now(),
        timestamper: (suspend (ByteArray) -> ByteArray)? = null,
        /** Validation data for the signer and the time-stamp authority of the token (baseline LT), when wanted. */
        validation: (suspend (ByteArray?) -> ValidationData)? = null,
        /** Add an ArchiveTimeStamp over the signature and its validation data (B-LTA); needs [timestamper]. */
        archive: Boolean = false,
    ): ByteArray {
        if (archive && timestamper == null) throw IllegalArgumentException(ct("core_lta_needs_tsa"))
        val text = xml.decodeToString().removePrefix("\uFEFF")
        val declared = Regex("<\\?xml[^>]*encoding=[\"']([^\"']+)[\"']").find(text.take(200))?.groupValues?.get(1)
        if (declared != null && !declared.equals("UTF-8", true) && !declared.equals("UTF8", true)) throw IllegalArgumentException(ct("core_xml_utf8_only", declared))
        val doc0 = XmlParsing.parse(xml)
        val root = doc0.documentElement ?: throw IllegalArgumentException(ct("core_xml_no_root"))
        val endTag = "</" + root.name
        val insertAt = text.lastIndexOf(endTag)
        if (insertAt < 0) throw IllegalArgumentException(ct("core_xml_root_unclosed"))
        val id = DocCryptoUtil.hex(DocCrypto.randomBytes(8))
        val certs = signer.certificateChain
        val leaf = certs.first()
        val method = if (signer.keyType == SignerKeyType.RSA) RSA_SHA256 else ECDSA_SHA256
        fun b64(b: ByteArray) = Base64.encode(b)
        fun sha256(b: ByteArray) = b64(Digests.digest(Digests.SHA256, b)!!)
        val time = Instant.fromEpochSeconds(now.epochSeconds).toString()
        fun signature(docDigest: String, propDigest: String, value: String, unsigned: String) = buildString {
            append("<ds:Signature xmlns:ds=\"$DS\" Id=\"sig-$id\">")
            append("<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"${XmlC14n.EXC}\"/><ds:SignatureMethod Algorithm=\"$method\"/>")
            append("<ds:Reference Id=\"ref-$id\" URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"$ENVELOPED\"/><ds:Transform Algorithm=\"${XmlC14n.EXC}\"/></ds:Transforms>")
            append("<ds:DigestMethod Algorithm=\"$SHA256\"/><ds:DigestValue>$docDigest</ds:DigestValue></ds:Reference>")
            append("<ds:Reference Type=\"$SIGNED_PROPERTIES_TYPE\" URI=\"#xades-$id\"><ds:Transforms><ds:Transform Algorithm=\"${XmlC14n.EXC}\"/></ds:Transforms>")
            append("<ds:DigestMethod Algorithm=\"$SHA256\"/><ds:DigestValue>$propDigest</ds:DigestValue></ds:Reference></ds:SignedInfo>")
            append("<ds:SignatureValue Id=\"value-$id\">$value</ds:SignatureValue>")
            append("<ds:KeyInfo><ds:X509Data>")
            certs.forEach { append("<ds:X509Certificate>" + b64(it) + "</ds:X509Certificate>") }
            append("</ds:X509Data></ds:KeyInfo>")
            append("<ds:Object><xades:QualifyingProperties xmlns:xades=\"$XADES\" Target=\"#sig-$id\"><xades:SignedProperties Id=\"xades-$id\"><xades:SignedSignatureProperties>")
            append("<xades:SigningTime>$time</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest>")
            append("<ds:DigestMethod Algorithm=\"$SHA256\"/><ds:DigestValue>" + sha256(leaf) + "</ds:DigestValue>")
            append("</xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>")
            // XAdES baseline B requires a DataObjectFormat for each signed data object (EN 319 132-1 6.3 k).
            append("<xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference=\"#ref-$id\"><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties></xades:SignedProperties>")
            append(unsigned)
            append("</xades:QualifyingProperties></ds:Object></ds:Signature>")
        }
        fun assemble(sigXml: String) = (text.substring(0, insertAt) + sigXml + text.substring(insertAt)).encodeToByteArray()
        fun signatureIn(d: DomDocument) = XmlParsing.descendants(d, DS, "Signature").first { it.getAttribute("Id") == "sig-$id" }

        // Digests of the document (signature excluded) and of the signed properties.
        val draft = XmlParsing.parse(assemble(signature("", "", "", "")))
        val docDigest = sha256(XmlC14n.canonicalize(draft, XmlC14n.EXC, listOf(signatureIn(draft))))
        val propDigest = sha256(XmlC14n.canonicalize(XmlParsing.byId(draft, "xades-$id")!!, XmlC14n.EXC))

        // Signature over the canonical SignedInfo.
        val withDigests = XmlParsing.parse(assemble(signature(docDigest, propDigest, "", "")))
        val si = XmlParsing.child(signatureIn(withDigests), DS, "SignedInfo")!!
        val raw = signer.sign(XmlC14n.canonicalize(si, XmlC14n.EXC))
        val value = b64(if (signer.keyType == SignerKeyType.EC_P256) derToRaw(raw) else raw)
        if (timestamper == null && validation == null) return assemble(signature(docDigest, propDigest, value, ""))

        // XAdES-T: a time stamp over the canonical SignatureValue element.
        val token = timestamper?.let { ts ->
            val signed = XmlParsing.parse(assemble(signature(docDigest, propDigest, value, "")))
            ts(XmlC14n.canonicalize(XmlParsing.byId(signed, "value-$id")!!, XmlC14n.EXC))
        }
        val unsigned = StringBuilder("<xades:UnsignedProperties><xades:UnsignedSignatureProperties>")
        token?.let {
            unsigned.append("<xades:SignatureTimeStamp><ds:CanonicalizationMethod Algorithm=\"${XmlC14n.EXC}\"/><xades:EncapsulatedTimeStamp>")
                .append(b64(it)).append("</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>")
        }
        // XAdES baseline LT: the certificates and revocation values of the signer and the time-stamp authority.
        validation?.invoke(token)?.let { v ->
            if (v.certificates.isNotEmpty()) {
                unsigned.append("<xades:CertificateValues>")
                v.certificates.forEach { unsigned.append("<xades:EncapsulatedX509Certificate>").append(it).append("</xades:EncapsulatedX509Certificate>") }
                unsigned.append("</xades:CertificateValues>")
            }
            if (!v.empty) {
                unsigned.append("<xades:RevocationValues>")
                if (v.crls.isNotEmpty()) {
                    unsigned.append("<xades:CRLValues>")
                    v.crls.forEach { unsigned.append("<xades:EncapsulatedCRLValue>").append(it).append("</xades:EncapsulatedCRLValue>") }
                    unsigned.append("</xades:CRLValues>")
                }
                if (v.ocsps.isNotEmpty()) {
                    unsigned.append("<xades:OCSPValues>")
                    v.ocsps.forEach { unsigned.append("<xades:EncapsulatedOCSPValue>").append(it).append("</xades:EncapsulatedOCSPValue>") }
                    unsigned.append("</xades:OCSPValues>")
                }
                unsigned.append("</xades:RevocationValues>")
            }
        }
        // An empty UnsignedSignatureProperties is not allowed; without a token or data nothing is added.
        if (unsigned.endsWith("<xades:UnsignedSignatureProperties>")) return assemble(signature(docDigest, propDigest, value, ""))
        val close = "</xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
        // XAdES baseline LTA: an archive time stamp over the signature and everything before it.
        if (archive) {
            val draftLt = XmlParsing.parse(assemble(signature(docDigest, propDigest, value, unsigned.toString() + close)))
            val input = archiveInput(draftLt, signatureIn(draftLt), null, XmlC14n.EXC) ?: throw IllegalStateException(ct("core_archive_data_failed"))
            unsigned.append("<xadesv141:ArchiveTimeStamp xmlns:xadesv141=\"$XADES141\"><ds:CanonicalizationMethod Algorithm=\"${XmlC14n.EXC}\"/><xades:EncapsulatedTimeStamp>")
                .append(b64(timestamper!!(input))).append("</xades:EncapsulatedTimeStamp></xadesv141:ArchiveTimeStamp>")
        }
        unsigned.append(close)
        return assemble(signature(docDigest, propDigest, value, unsigned.toString()))
    }
}
