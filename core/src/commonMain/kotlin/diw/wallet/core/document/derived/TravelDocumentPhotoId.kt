package diw.wallet.core.document.derived

import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdCrypto
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.i18n.ct
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * An ISO/IEC 23220-2 Photo ID mdoc made from an electronic passport (docs/design/zkpassport.md 5.4 item 3): the
 * person fields come from DG1 (and the portrait from DG2), and `org.iso.23220.datagroups.1` carries DG1, DG2 and the
 * security object as the chip returned them, so a verifier can repeat passive authentication to the issuing state's
 * CSCA. The issuer is the wallet's document issuer key under a self-signed certificate (T3); this is the standard
 * presentation of a passport, apart from the zkPassport dialect.
 */
object TravelDocumentPhotoId {
    const val DOCTYPE = "org.iso.23220.photoid.1"
    const val NAMESPACE = "org.iso.23220.1"
    const val PHOTO_ID_NAMESPACE = "org.iso.23220.photoid.1"
    const val DATAGROUPS_NAMESPACE = "org.iso.23220.datagroups.1"

    /** Age thresholds stated at issuance; a false can only become true later, so a stale value never overstates age. */
    val AGE_THRESHOLDS = listOf(13, 15, 16, 18, 21, 25, 60, 65)

    /** Validity of one issuance, cut at the passport's expiry. */
    val VALIDITY = 365.days

    /** ICAO 9303 part 4 key purpose of a document signer of mdocs (ISO/IEC 18013-5 B.1.4): id-mdl-kp-mdlDS. */
    private val MDL_DS_EKU = byteArrayOf(0x30, 0x09, 0x06, 0x07, 0x28, 0x81.toByte(), 0x8C.toByte(), 0x5D, 0x05, 0x01, 0x02)
    private const val OID_EXTENDED_KEY_USAGE = "2.5.29.37"

    /** The data elements of [dump] by namespace, for the holder to review before issuance; null without a readable DG1. */
    fun elements(dump: MrtdDump, now: Instant = Clock.System.now()): Map<String, Map<String, DataItem>>? {
        val dg1 = dump.file(LdsFile.DG1) ?: return null
        val mrz = Lds.dg1(dg1) ?: return null
        val sod = dump.file(LdsFile.SOD)
        val dg2 = dump.file(LdsFile.DG2)
        val portrait = dg2?.let { Lds.dg2(it).firstOrNull() }
        return buildMap {
            put(NAMESPACE, person(mrz, portrait?.data, now))
            put(DATAGROUPS_NAMESPACE, buildMap {
                put("dg1", Bstr(dg1))
                dg2?.let { put("dg2", Bstr(it)) }
                sod?.let { put("sod", Bstr(it)) }
            })
        }
    }

    private fun person(mrz: Mrz, portrait: ByteArray?, now: Instant): Map<String, DataItem> = buildMap {
        val year = now.toLocalDateTime(TimeZone.UTC).year
        mrz.primaryIdentifier.takeIf { it.isNotBlank() }?.let { put("family_name", Tstr(it)) }
        mrz.secondaryIdentifier.takeIf { it.isNotBlank() }?.let { put("given_name", Tstr(it)) }
        val birth = date(TravelDocumentFields.date(mrz.birthDate, false, year))
        birth?.let { b ->
            put("birth_date", b.toDataItemFullDate())
            put("age_birth_year", Uint(b.year.toULong()))
            val today = now.toLocalDateTime(TimeZone.UTC).date
            val age = today.year - b.year - (if (today.month.ordinal < b.month.ordinal || (today.month == b.month && today.day < b.day)) 1 else 0)
            AGE_THRESHOLDS.forEach { put("age_over_${it.toString().padStart(2, '0')}", if (age >= it) Simple.TRUE else Simple.FALSE) }
        }
        portrait?.let { put("portrait", Bstr(it)) }
        expiry(mrz, year)?.let { put("expiry_date", it.toDataItemFullDate()) }
        MrtdCrypto.alpha2(mrz.issuingState)?.let { put("issuing_country", Tstr(it)) }
        MrtdCrypto.alpha2(mrz.nationality)?.let { put("nationality", Tstr(it)) }
        put("sex", Uint(sex(mrz.sex).toULong()))
        mrz.documentNumber.takeIf { it.isNotBlank() }?.let { put("document_number", Tstr(it)) }
    }

    /** ISO/IEC 5218: 1 male, 2 female, 0 not known (the zone's X and filler). */
    fun sex(zone: String): Int = when (zone.trim().uppercase()) {
        "M" -> 1
        "F" -> 2
        else -> 0
    }

    private fun date(iso: String): LocalDate? = runCatching { LocalDate.parse(iso) }.getOrNull()

    fun expiry(mrz: Mrz, currentYear: Int): LocalDate? = date(TravelDocumentFields.date(mrz.expiryDate, true, currentYear))

    /** When an issuance made [now] ends: [VALIDITY] later, or at the end of the passport's last valid day if sooner. */
    fun validUntil(dump: MrtdDump, now: Instant): Instant {
        val year = now.toLocalDateTime(TimeZone.UTC).year
        val expiry = dump.file(LdsFile.DG1)?.let { Lds.dg1(it) }?.let { expiry(it, year) }
            ?.let { Instant.parse("${it}T23:59:59Z") }
        return listOfNotNull(now + VALIDITY, expiry).min()
    }

    /** A self-signed document signer certificate for [issuer], valid over the credential's validity. */
    suspend fun certificate(issuer: HolderKey, validFrom: Instant, validUntil: Instant): X509Cert {
        val name = X500Name.fromName(WALLET_SUBJECT)
        return X509Cert.Builder(
            publicKey = issuer.publicKey,
            signingKey = issuer.signingKey(),
            serialNumber = ASN1Integer.fromRandom(128),
            subject = name,
            issuer = name,
            validFrom = validFrom,
            validUntil = validUntil,
        )
            .includeSubjectKeyIdentifier(true)
            .includeAuthorityKeyIdentifierAsSubjectKeyIdentifier(true)
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .addExtension(OID_EXTENDED_KEY_USAGE, true, MDL_DS_EKU)
            .build()
    }

    fun namespaces(elements: Map<String, Map<String, DataItem>>): IssuerNamespaces = buildIssuerNamespaces {
        elements.forEach { (ns, values) -> addNamespace(ns) { values.forEach { (name, value) -> addDataElement(name, value) } } }
    }

    /**
     * The IssuerSigned structure (ISO/IEC 18013-5 8.3.2.1.2.2) of [elements] bound to [deviceKey], as the bytes an
     * mdoc credential is certified with.
     */
    suspend fun issuerSigned(
        issuer: HolderKey,
        elements: Map<String, Map<String, DataItem>>,
        deviceKey: EcPublicKey,
        now: Instant,
        validUntil: Instant,
    ): ByteString {
        val signedAt = Instant.fromEpochSeconds(now.epochSeconds)
        val (ns, tagged) = mso(elements, deviceKey, signedAt, validUntil)
        val cert = certificate(issuer, signedAt, validUntil)
        val prot = mapOf<CoseLabel, DataItem>(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem())
        val unprot = mapOf<CoseLabel, DataItem>(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to X509CertChain(listOf(cert)).toDataItem())
        val issuerAuth = Cbor.encode(Cose.coseSign1Sign(issuer.signingKey("ES256"), tagged, true, prot, unprot).toDataItem())
        return issuerSignedBytes(ns, issuerAuth)
    }

    /**
     * [issuerSigned] signed by the holder's own X.509 key instead of the wallet's: [signer] must hold an EC P-256 key
     * (ISO/IEC 18013-5 allows ECDSA and EdDSA only), and [chain] (leaf first, as completed for sending) goes in
     * x5chain. A verifier rates the Photo ID by that chain as a document signer, never above T2.
     */
    suspend fun issuerSigned(
        signer: DocumentSigner,
        chain: List<ByteArray>,
        elements: Map<String, Map<String, DataItem>>,
        deviceKey: EcPublicKey,
        now: Instant,
        validUntil: Instant,
    ): ByteString {
        if (signer.keyType != SignerKeyType.EC_P256) throw SigningException(ct("core_photo_id_p256_only"))
        if (chain.isEmpty() || !chain.first().contentEquals(signer.certificateChain.first())) throw SigningException(ct("core_photo_id_chain"))
        val signedAt = Instant.fromEpochSeconds(now.epochSeconds)
        val (ns, tagged) = mso(elements, deviceKey, signedAt, validUntil)
        val prot = mapOf<CoseLabel, DataItem>(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem())
        val protBytes = Cbor.encode(buildCborMap { prot.forEach { (label, value) -> put(label.toDataItem(), value) } })
        val toBeSigned = Cbor.encode(buildCborArray {
            add("Signature1")
            add(Bstr(protBytes))
            add(Bstr(ByteArray(0)))
            add(Bstr(tagged))
        })
        val signature = EcSignature.fromDerEncoded(256, signer.sign(toBeSigned)).toCoseEncoded()
        val unprot = mapOf<CoseLabel, DataItem>(
            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to X509CertChain(chain.map { X509Cert(ByteString(it)) }).toDataItem(),
        )
        val issuerAuth = Cbor.encode(CoseSign1(prot, unprot, signature, tagged).toDataItem())
        return issuerSignedBytes(ns, issuerAuth)
    }

    private suspend fun mso(elements: Map<String, Map<String, DataItem>>, deviceKey: EcPublicKey, signedAt: Instant, validUntil: Instant): Pair<IssuerNamespaces, ByteArray> {
        val ns = namespaces(elements)
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = DOCTYPE,
            signedAt = signedAt,
            validFrom = signedAt,
            validUntil = Instant.fromEpochSeconds(validUntil.epochSeconds),
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = ns.getValueDigests(Algorithm.SHA256),
            deviceKey = deviceKey,
        )
        return ns to Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
    }

    private fun issuerSignedBytes(ns: IssuerNamespaces, issuerAuth: ByteArray): ByteString = ByteString(Cbor.encode(buildCborMap {
        put("nameSpaces", ns.toDataItem())
        put("issuerAuth", RawCbor(issuerAuth))
    }))

    /** Whether [chain] (the x5chain of a Photo ID) is the wallet's own self-signed Photo ID certificate rather than the holder's own. */
    fun walletCertificate(chain: List<X509Cert>): Boolean =
        chain.size == 1 && chain.first().subject == X500Name.fromName(WALLET_SUBJECT) && chain.first().issuer == X500Name.fromName(WALLET_SUBJECT)

    private const val WALLET_SUBJECT = "C=TW,O=DIW MY WALLET,CN=DIW MY WALLET Photo ID (self-issued)"

    const val EVIDENCE = "TravelDocumentPhotoIdPassiveAuthentication"

    /**
     * Verifier side: with DG1 and the security object disclosed, passive authentication is repeated (DG2 too when
     * disclosed) and every disclosed person field must equal what the chip files say. The holder binding is still the
     * issuing wallet's statement: passive authentication shows the data is the issuing state's, not that the chip
     * was read by this holder.
     */
    suspend fun verify(disclosed: Map<String, Map<String, DataItem>>, trust: DocumentTrustSource?, now: Instant = Clock.System.now()): List<EvidenceResult> {
        val title = ct("core_photo_id_pa_title")
        val groups = disclosed[DATAGROUPS_NAMESPACE].orEmpty()
        fun bytes(name: String): ByteArray? = runCatching { groups[name]?.asBstr }.getOrNull()
        val dg1 = bytes("dg1")
        val sod = bytes("sod")
        val dg2 = bytes("dg2")
        if (dg1 == null || sod == null) {
            return listOf(EvidenceResult(EVIDENCE, title, Check.NOT_CHECKED, ct("core_photo_id_no_files")))
        }
        if (trust == null) return listOf(EvidenceResult(EVIDENCE, title, Check.NOT_CHECKED, ct("core_photo_id_pa_not_here")))
        val result = TravelDocumentFields.passiveAuthentication(title, dg1, sod, dg2, trust, now).copy(type = EVIDENCE)
        if (result.check == Check.FAIL) return listOf(result)
        val mrz = Lds.dg1(dg1) ?: return listOf(EvidenceResult(EVIDENCE, title, Check.FAIL, ct("core_mrtd_dg1_unreadable")))
        val expected = person(mrz, dg2?.let { Lds.dg2(it).firstOrNull()?.data }, now)
        val shown = disclosed[NAMESPACE].orEmpty()
        val differing = shown.filter { (name, value) ->
            when {
                name.startsWith("age_over_") -> value == Simple.TRUE && expected[name] != Simple.TRUE
                name == "age_birth_year" || name in expected -> expected[name] != value
                else -> false
            }
        }.keys.map { labels[it] ?: it }
        val unchecked = shown.keys.filter { it !in expected && !it.startsWith("age_over_") && it != "age_birth_year" }.map { labels[it] ?: it }
        val fields = when {
            differing.isNotEmpty() -> EvidenceResult(EVIDENCE, ct("core_photo_id_fields_title"), Check.FAIL, ct("core_photo_id_fields_differ") + differing.joinToString(ct("core_sep_list")))
            unchecked.isNotEmpty() -> EvidenceResult(EVIDENCE, ct("core_photo_id_fields_title"), Check.WARN, ct("core_photo_id_fields_unchecked") + unchecked.joinToString(ct("core_sep_list")))
            else -> EvidenceResult(EVIDENCE, ct("core_photo_id_fields_title"), Check.PASS, ct("core_photo_id_fields_match"))
        }
        val binding = EvidenceResult(EVIDENCE, ct("core_photo_id_binding_title"), Check.NOT_CHECKED,
            ct("core_photo_id_binding"))
        // The state's signature covers the shown values only when they all sit in the person namespace and each one
        // equals, in type and value, what the chip files give (an age_over_ answer included, true or false).
        val covered = fields.check == Check.PASS && disclosed.keys.all { it == NAMESPACE || it == DATAGROUPS_NAMESPACE } &&
            shown.all { (name, value) -> expected[name] == value }
        return listOf(if (covered) result else result.copy(authority = false), fields, binding)
    }

    /** Names of the data elements, for the cards that list the credential's claims. */
    val labels: Map<String, String> get() = mapOf(
        "family_name" to ct("core_mrtd_surname"), "given_name" to ct("core_photo_id_given_name"), "birth_date" to ct("core_mrtd_birth_date"), "age_birth_year" to ct("core_photo_id_birth_year"),
        "portrait" to ct("core_mrtd_photo"), "expiry_date" to ct("core_mrtd_expiry"), "issuing_country" to ct("core_mrtd_issuing_state"), "nationality" to ct("core_mrtd_nationality"),
        "sex" to ct("core_mrtd_sex"), "document_number" to ct("core_mrtd_document_number"), "dg1" to ct("core_mrtd_dg1"), "dg2" to ct("core_photo_id_dg2"), "sod" to ct("core_mrtd_sod"),
    ) + AGE_THRESHOLDS.associate { "age_over_${it.toString().padStart(2, '0')}" to ct("core_photo_id_age_over", it) }
}
