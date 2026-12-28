package diw.wallet.app

import diw.wallet.core.document.c2pa.secureExternalFetch
import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.i18n.CoreText
import diw.wallet.core.document.official.BundleEvidence
import diw.wallet.core.document.official.BundleMatch
import diw.wallet.core.document.image.ImageConversion
import diw.wallet.core.util.TextEncodings
import diw.wallet.core.document.image.ImageKind
import diw.wallet.core.document.image.TiffDecoder
import diw.wallet.core.document.official.ApprovalFile
import diw.wallet.core.document.official.ApprovalPoint
import diw.wallet.core.document.sign.HttpFetch
import diw.wallet.core.document.sign.SignedDataFetch
import diw.wallet.core.document.sign.SignatureLevel
import diw.wallet.core.document.sign.ValidationData
import diw.wallet.core.profile.bonds.HouseholdTranscript
import diw.wallet.core.profile.bonds.HouseholdTranscripts
import diw.wallet.core.document.official.OfficialBundles
import diw.wallet.core.profile.bonds.MyDataText
import diw.wallet.core.document.sign.CscService
import androidx.compose.ui.graphics.ImageBitmap
import diw.wallet.core.document.Check
import diw.wallet.core.document.c2pa.C2paAuthoring
import diw.wallet.core.document.c2pa.C2paBinding
import diw.wallet.core.document.c2pa.C2paContainers
import diw.wallet.core.document.c2pa.C2paFormat
import diw.wallet.core.document.c2pa.C2paLive
import diw.wallet.core.document.c2pa.C2paLiveMethod
import diw.wallet.core.document.c2pa.C2paSignRequest
import diw.wallet.core.document.c2pa.C2paWriter
import diw.wallet.core.document.c2pa.C2paIdentityAggregation
import diw.wallet.core.document.c2pa.CawgAggregation
import diw.wallet.core.document.c2pa.CawgVerifiedIdentity
import diw.wallet.core.document.c2pa.IcaSigner
import diw.wallet.core.credential.ClaimReader
import diw.wallet.core.oid4vci.issuanceRecord
import diw.wallet.core.status.StatusFinding
import diw.wallet.core.status.StatusVerdict
import diw.wallet.core.document.c2pa.SignerPayloadOrder
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.document.DocumentFormat
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.card.GpkiTapSigner
import diw.wallet.core.document.card.NfcCardChannel
import diw.wallet.core.document.card.PivCard
import diw.wallet.core.document.card.PivTapSigner
import diw.wallet.core.document.card.OpenPgpKeySlot
import diw.wallet.core.document.pgp.OpenPgp
import diw.wallet.core.document.pgp.OpenPgpCards
import diw.wallet.core.document.pgp.OpenPgpKind
import diw.wallet.core.document.pgp.OpenPgpPackets
import diw.wallet.core.document.pgp.OpenPgpPlaintext
import diw.wallet.core.document.pgp.OpenPgpTapSigner
import diw.wallet.core.document.pgp.OpenPgpTrust
import diw.wallet.core.document.pgp.OpenPgpTrustedKey
import diw.wallet.core.document.pdf.PdfException
import diw.wallet.core.document.zkpdf.ZkPdfCreated
import diw.wallet.core.document.zkpdf.ZkPdfEvidence
import diw.wallet.core.document.zkpdf.ZkPdfPlan
import diw.wallet.core.document.zkpdf.ZkPdfPlanner
import diw.wallet.core.document.zkpdf.ZkPdfPredicate
import diw.wallet.core.document.zkpdf.ZkPdfProfile
import diw.wallet.core.document.zkpdf.ZkPdfProfiles
import diw.wallet.core.document.zkpdf.ZkPdfProofs
import diw.wallet.core.zk.RemoteZkPdfEngine
import diw.wallet.core.zk.ZkPdfRemote
import diw.wallet.core.zk.ZkPdfWitness
import diw.wallet.core.zk.ZkPdfCost
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPdfStatement
import diw.wallet.core.zk.ZkPairedProver
import diw.wallet.core.zk.ZkProverHost
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.document.derived.DerivedClaim
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.DerivedNames
import diw.wallet.core.document.derived.MovementRecord
import diw.wallet.core.document.derived.ParsedCertificate
import diw.wallet.core.document.derived.ChinaInvoice
import diw.wallet.core.document.ofd.OfdMedia
import diw.wallet.core.document.ofd.OfdPackage
import diw.wallet.core.document.ofd.OfdStamp
import diw.wallet.core.document.ofd.OfdText
import diw.wallet.core.document.ofd.OfdShading
import diw.wallet.core.document.sign.OfdSealOptions
import diw.wallet.core.document.derived.DerivedDocument
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.document.derived.TravelDocumentPhotoId
import diw.wallet.core.document.derived.TravelDocumentLinks
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.mrtd.Lds
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.XmlTree
import diw.wallet.core.document.official.DeclaredFile
import diw.wallet.core.document.official.DeclaredRole
import diw.wallet.core.document.official.OfficialEntry
import diw.wallet.core.document.official.OfficialMessage
import diw.wallet.core.document.official.OfficialDocument
import diw.wallet.core.document.official.OfficialDocuments
import diw.wallet.core.document.opencerts.OaAttachment
import diw.wallet.core.document.opencerts.OpenAttestationDocument
import diw.wallet.core.document.opencerts.OpenAttestationOnline
import diw.wallet.core.document.opencerts.OpenCertOffline
import diw.wallet.core.document.opencerts.OpenCertRenderer
import diw.wallet.core.document.opencerts.OpenCertView
import diw.wallet.core.document.pdf.PdfFile
import diw.wallet.core.document.pdf.PdfPlain
import diw.wallet.app.ui.compositionTitle
import diw.wallet.app.ui.localTime
import diw.wallet.core.document.pdf.PdfAppearanceImage
import diw.wallet.core.document.pdf.PdfSignOptions
import diw.wallet.core.document.pdf.PdfIncrementalSigner
import diw.wallet.core.document.sign.CscSigner
import diw.wallet.core.document.pdf.PdfSignatureAppearance
import diw.wallet.core.document.pdf.PdfTextExtractor
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.DocumentSigning
import diw.wallet.core.document.sign.selfIssuedNeedsRenewal
import diw.wallet.core.document.sign.MobileMoicaCredentials
import diw.wallet.core.document.sign.MobileMoicaEnvironment
import diw.wallet.core.document.sign.MobileMoicaMode
import diw.wallet.core.document.sign.MobileMoicaService
import diw.wallet.core.document.sign.MobileMoicaSigner
import diw.wallet.core.document.sign.ServerMobileMoicaClient
import diw.wallet.core.document.sign.TwFidoClient
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.document.sign.Timestamper
import diw.wallet.core.document.sign.TsaClient
import diw.wallet.core.document.sign.TsaServices
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderIdentities
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.oid4vci.CredentialDomains
import diw.wallet.core.oid4vci.IssuanceRecord
import diw.wallet.core.profile.bonds.BondsNationalId
import diw.wallet.core.profile.bonds.HolderDerivedException
import diw.wallet.core.profile.bonds.HolderDerivedSource
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.profile.bonds.MoicaSignedCredential
import diw.wallet.core.profile.bonds.NationalIdFields
import diw.wallet.core.profile.bonds.TwPkiAnchors
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.DiwJson
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import org.multipaz.crypto.EcPublicKey
import org.multipaz.securearea.SecureArea
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.X509Cert
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64

/** A time stamp the wallet obtained for a stored file (RFC 3161 over its SHA-256). */
@Serializable
data class StoredTimestamp(
    val token: String,
    val time: Long,
    val tsa: String? = null,
    val trusted: Boolean = false,
    /** The time-stamp authority's chain and revocation data (OCSP first), fetched when the stamp was made. */
    val validation: ValidationData? = null,
)

/** How a file came into the vault. */
@Serializable
enum class FileOrigin(private val titleRes: org.jetbrains.compose.resources.StringResource) {
    IMPORTED(Res.string.origin_imported),
    DOWNLOADED(Res.string.origin_downloaded),
    EXTRACTED(Res.string.origin_extracted),
    SIGNED(Res.string.origin_signed),
    COMPOSED(Res.string.origin_composed),
    LETTER(Res.string.origin_letter),
    ENCRYPTED(Res.string.origin_encrypted),
    DECRYPTED(Res.string.origin_decrypted),
    UNWRAPPED(Res.string.origin_unwrapped),
    /** Read from a document chip (an electronic passport) over NFC. */
    CHIP(Res.string.origin_chip),
    ;

    val title: String get() = tr(titleRes)
}

/** A file in the vault: its fingerprint, the last inspection, time stamps, and the credential derived from it. */
@Serializable
data class StoredFile(
    val id: String,
    val name: String,
    val mediaType: String,
    val size: Long,
    /** SHA-256 of the stored bytes, hex. */
    val sha256: String,
    val addedAt: Long,
    val origin: FileOrigin,
    /** Where it came from, short: "MyData・現戶全戶戶籍資料", a source site, the file it was signed from. */
    val source: String? = null,
    val report: DocumentReport? = null,
    val timestamps: List<StoredTimestamp> = emptyList(),
    /** The file a detached signature (.p7s) signs. */
    val contentId: String? = null,
    val parentId: String? = null,
    /** The derived SD-JWT VC (a document in the documents list); cleared when that credential is deleted. */
    val derivedDocumentId: String? = null,
    /** The ISO/IEC 23220 Photo ID mdoc made from this electronic passport; cleared when that credential is deleted. */
    val photoIdDocumentId: String? = null,
    /** Web query results kept as evidence of this file (web-proof or web-record credentials in the documents list). */
    val webProofIds: List<String> = emptyList(),
    /** The Bonds national ID card (vc+moica NationalIDCredential) made from this MyData national ID PDF. */
    val nationalId: String? = null,
    /** The archive (ZIP) the file was unpacked from, by name; the archive itself may be gone. */
    val archive: String? = null,
    /** The official document whose container holds this file (an exchange form, approval file or attachment). */
    val bundleOf: String? = null,
    /** The period the content covers, read from it ("113 年度"), for telling yearly files apart. */
    val period: String? = null,
    /**
     * Chains and revocation data (OCSP first, else CRL) of the signers in the file and of their signature time-stamp
     * authorities, collected by the wallet so the signatures can be checked after the certificates expire.
     */
    val signatureValidation: ValidationData? = null,
    /** A zkPDF proof request exported for the desktop wallet, waiting for its proof file. */
    val zkPdfPending: ZkPdfPending? = null,
    /**
     * The user asked to download the external data of this file's content credentials (C2PA 14.10.5) and the
     * manifests its live segments name (manifestUri): each check of the file downloads them again.
     */
    val fetchExternal: Boolean = false,
)

/**
 * What finishing a derived credential needs once the desktop wallet returns the zkPDF proof: the request it answers,
 * the credential key the proof is bound to (by its secure area and alias), the template, conditions, composition
 * and field salts the request was built with, and the choices made on the derive screen.
 */
@Serializable
data class ZkPdfPending(
    val requestId: String,
    val keyAlias: String,
    val secureArea: String,
    val profileId: String,
    val predicates: List<Predicate>,
    val composition: String,
    /** Field salts, base64url; they open the committed values, so they stay with the file. */
    val salts: List<String>,
    val claims: List<Claim>,
    val timestamp: Boolean,
    val validDays: Int? = null,
    val createdAt: Long,
) {
    @Serializable
    data class Predicate(val kind: Int, val claim: String, val cutoff: Int)

    /** [json] is the structured value of a claim that has one (the rows of an entry and exit record). */
    @Serializable
    data class Claim(val name: String, val value: String, val label: String? = null, val json: JsonElement? = null)
}

/** What the file screen shows of a file's content. */
sealed class FilePreview {
    /**
     * Rendered pages (as many as [PREVIEW_PAGES]) of [total], the text layer when there is one, and the record read
     * from it when the PDF is an entry and exit certificate.
     */
    class Pages(
        val pages: List<ImageBitmap>, val total: Int, val text: String?, val entryExit: MovementRecord? = null,
        /** A household transcript read person by person, the holder first. */
        val household: HouseholdTranscript? = null,
        /** A certificate laid out as its parts (a proof of student status, a mainland permit association, an invoice). */
        val certificate: ParsedCertificate? = null,
        /** Some text of the pages (an OFD) has no embedded font and was drawn with system fonts, so its glyph shapes can differ. */
        val systemFonts: Boolean = false,
    ) : FilePreview()
    class Picture(val image: ImageBitmap) : FilePreview()
    /** A travel document read from its chip, laid out as its data page. */
    class Passport(val view: PassportView) : FilePreview()
    class Text(val text: String, val truncated: Boolean) : FilePreview()
    /** An official document (公文) laid out as a reader sees it; [source] is the XML, shown only on request. */
    class Official(val document: OfficialDocument, val source: String, val truncated: Boolean) : FilePreview()
    /** The PDF needs its open password; [wrong] after a password that did not open it. */
    class NeedsPassword(val wrong: Boolean) : FilePreview()
    class Unavailable(val reason: String) : FilePreview()
    data object Loading : FilePreview()

    companion object {
        const val PREVIEW_PAGES = 10
        const val TEXT_LIMIT = 20_000
    }
}

/** The fields read from a national ID PDF, shown for confirmation before the card signs them. */
data class NationalIdDraft(val fileId: String, val fields: NationalIdFields, val over18: String?)

/**
 * A site where a holder gets an official document (opened in the app on Android, downloads go to the vault).
 * [myData] marks MyData pages, whose ZIP downloads are unpacked at once; [nationalId] is the national ID item, whose
 * PDF goes straight to making the Bonds national ID card.
 */
class DocumentSource(
    val id: String,
    val name: String,
    val detail: String,
    val url: String,
    val myData: Boolean = false,
    val nationalId: Boolean = false,
)

object DocumentSources {
    private const val MYDATA = "https://mydata.nat.gov.tw/"

    /** MyData items, by the item paths Bonds uses (personal/detail/API.<code>). */
    val myData: List<DocumentSource> get() = listOf(
        DocumentSource("mydata-id", tr(Res.string.src_mydata_id), tr(Res.string.src_mydata_id_text), MYDATA + "personal/detail/API.idPhotoRev", myData = true, nationalId = true),
        DocumentSource("mydata", tr(Res.string.src_mydata), tr(Res.string.src_mydata_text), MYDATA + "signin", myData = true),
        DocumentSource("mydata-household", tr(Res.string.src_household), tr(Res.string.src_household_by), MYDATA + "personal/detail/API.UDauDOLyZg", myData = true),
        DocumentSource("mydata-income", tr(Res.string.src_income), tr(Res.string.src_income_by), MYDATA + "personal/detail/API.syWqjr4flJ", myData = true),
        DocumentSource("mydata-tax-cert", tr(Res.string.src_tax_cert), tr(Res.string.src_tax_cert_by), MYDATA + "personal/detail/API.TeV2Md7SIx", myData = true),
        DocumentSource("mydata-labor-insurance", tr(Res.string.src_labor), tr(Res.string.src_labor_by), MYDATA + "personal/detail/API.UZQkKbsOpz", myData = true),
        DocumentSource("mydata-labor-pension", tr(Res.string.src_pension), tr(Res.string.src_labor_by), MYDATA + "personal/detail/API.yqkllwwTYl", myData = true),
        DocumentSource("mydata-health-insurance", tr(Res.string.src_nhi), tr(Res.string.src_nhi_by), MYDATA + "personal/detail/API.zH584wn59r", myData = true),
        DocumentSource("mydata-nhi-premium", tr(Res.string.src_nhi_premium), tr(Res.string.src_nhi_by), MYDATA + "personal/detail/API.1qIr0nM0BT", myData = true),
        DocumentSource("mydata-land", tr(Res.string.src_land), tr(Res.string.src_land_by), MYDATA + "personal/detail/API.KvvyRZSc5K", myData = true),
    )

    val others: List<DocumentSource> get() = listOf(
        DocumentSource("mydoc", tr(Res.string.src_mydoc), tr(Res.string.src_mydoc_text), "https://mydoc.gov.taipei/"),
        DocumentSource("moe", tr(Res.string.src_moe), tr(Res.string.src_moe_text), "https://dcert.moe.gov.tw/"),
        DocumentSource("dcert", tr(Res.string.src_dcert), tr(Res.string.src_dcert_text), "https://dcmc.csie.ncku.edu.tw/"),
        DocumentSource("ris", tr(Res.string.src_ris), tr(Res.string.src_ris_text), "https://www.ris.gov.tw/app/portal/"),
        DocumentSource("land", tr(Res.string.src_land_transcript), tr(Res.string.src_land_transcript_text), "https://ep.land.nat.gov.tw/"),
        DocumentSource("etax", tr(Res.string.src_etax), tr(Res.string.src_etax_text), "https://www.etax.nat.gov.tw/etwmain"),
        DocumentSource("nia", tr(Res.string.src_nia), tr(Res.string.src_nia_text), "https://ncp.immigration.gov.tw/niaweb/entryExitQuery"),
    )

    val all = myData + others

    fun byId(id: String) = all.firstOrNull { it.id == id }
}

/** A MyData item recognised by the official file name of its download. */
class MyDataItem(val title: String, val nationalId: Boolean = false)

/**
 * MyData downloads by their official file names (as Bonds matches them): the national ID item, and the vault
 * documents. A name alone is not proof of origin; files recognised this way are labelled as such.
 */
object MyDataFiles {
    private val items = listOf(
        listOf("國民身分證資料", "idPhotoRev") to MyDataItem("國民身分證資料", nationalId = true),
        listOf("現戶全戶戶籍資料", "全戶戶籍", "UDauDOLyZg") to MyDataItem("現戶全戶戶籍資料"),
        listOf("個人所得資料", "所得資料表", "syWqjr4flJ") to MyDataItem("個人所得資料"),
        listOf("綜合所得稅納稅證明", "納稅證明", "TeV2Md7SIx") to MyDataItem("綜合所得稅納稅證明書"),
        listOf("被保險人投保資料", "勞保投保", "就保投保", "災保投保", "UZQkKbsOpz") to MyDataItem("被保險人投保資料"),
        listOf("勞工提繳異動資料", "勞退提繳", "提繳異動", "yqkllwwTYl") to MyDataItem("勞工提繳異動資料"),
        listOf("個人投退保資料", "健保投退保", "zH584wn59r") to MyDataItem("個人投退保資料（健保）"),
        listOf("保費繳納紀錄", "健保保費", "1qIr0nM0BT") to MyDataItem("保費繳納紀錄（健保）"),
        listOf("地籍及實價資料", "地籍資料", "實價資料", "KvvyRZSc5K") to MyDataItem("地籍及實價資料"),
        listOf("personal-data.zip", "MyData") to MyDataItem("MyData 個人文件"),
    )

    fun recognize(name: String): MyDataItem? = items.firstOrNull { (keys, _) -> keys.any { name.contains(it, ignoreCase = true) } }?.second

    /** Whether a file is the national ID item, by its [name] or its [source] label; null when neither names an item. */
    fun isNationalId(name: String, source: String?): Boolean? =
        listOfNotNull(name, source).firstNotNullOfOrNull { s -> recognize(s)?.takeIf { it.title != "MyData 個人文件" } }?.nationalId

    /** Mark of a source known only from a file name. */
    const val BY_NAME = "（依檔名判斷）"

    /** The short source of a MyData file: "MyData・item", marked when only the file name says it is from MyData. */
    fun label(item: MyDataItem?, byName: Boolean): String =
        "MyData" + (item?.title?.takeIf { it != "MyData 個人文件" }?.let { "・$it" } ?: "") + if (byName) BY_NAME else ""

    fun isMyData(source: String?): Boolean = source?.startsWith("MyData") == true

    /** The Bonds holder-derived document type of a MyData item, when one is defined for it. */
    fun holderDerivedType(item: MyDataItem): String? = when (item.title) {
        "個人所得資料" -> HolderDerivedTypes.INCOME
        "被保險人投保資料" -> HolderDerivedTypes.LABOR_INSURANCE
        "現戶全戶戶籍資料" -> HolderDerivedTypes.HOUSEHOLD
        else -> null
    }

    /**
     * The source of a file stored before labels were shortened ("MyData（App 內下載：X）；解自 Y.zip（X）"), in the
     * short form, with the archive it named; null when it is not such a label.
     */
    fun legacy(source: String?, name: String): Pair<String, String?>? {
        if (source == null || !source.startsWith("MyData（")) return null
        val byName = "依檔名判斷" in source
        val item = recognize(name) ?: recognize(source.substringAfter("；解自", source))
        val archive = Regex("解自 (.+?\\.zip)").find(source)?.groupValues?.get(1)
        return label(item, byName) to archive
    }
}

/** Who signs a document. */
/**
 * A visible PDF signature chosen on the signing screen: the page (0-based, -1 for the last page), a preset position
 * and an optional picture such as a handwritten signature. The text lines are filled in at signing time.
 */
class VisibleSignature(val page: Int, val position: PdfSignatureAppearance.Position, val image: PdfAppearanceImage? = null)

/**
 * Content credentials (C2PA) for a file: how it was made ([sourceType], an IPTC digital source type when the signer
 * made the content; null signs the file as it was with c2pa.opened), a CAWG identity assertion by the chosen key,
 * the named actor's [roles], the AI training and data mining choice, which key signs the claim, the optional
 * c2pa-rs field order of signer_payload (not the standard encoding), an update manifest instead of a standard one
 * for a file that already has content credentials, Brotli compression of the manifest, and the held credentials
 * the wallet vouches for as CAWG identity claims aggregator.
 */
data class C2paChoice(
    val sourceType: String? = null,
    val identity: Boolean = true,
    val roles: List<String> = listOf("cawg.creator"),
    val allowTraining: Boolean? = null,
    /** The wallet's own key signs the claim as the claim generator; the chosen key signs the identity assertion. */
    val walletClaim: Boolean = false,
    val c2paRsOrder: Boolean = false,
    /** An update manifest (C2PA 11.2.3): c2pa.opened, no hard binding and no identity assertion. */
    val update: Boolean = false,
    /** The manifest is stored Brotli-compressed where the binding allows it (JPEG, PNG and GIF switch to a box hash). */
    val compress: Boolean = false,
    /**
     * Held credentials (document id to CAWG verified identity type) the wallet lists in an identity claims
     * aggregation (cawg.identity_claims_aggregation) it issues with its own did:jwk; empty adds none.
     */
    val aggregation: Map<String, String> = emptyMap(),
    /** The aggregator signs with an Ed25519 software key (EdDSA, the only algorithm c2pa-rs verifies) instead of P-256. */
    val aggregationEdDsa: Boolean = false,
    /**
     * Sign a fragmented BMFF file as a live media stream (C2PA 2.5 chapter 15): the initialization segment and each
     * media segment by the chosen method. Null signs the file as a whole.
     */
    val live: C2paLiveMethod? = null,
    /** EC keys sign with ESP256, ESP384 or ESP512 (RFC 9864) instead of ES256, ES384 or ES512. */
    val esp: Boolean = false,
)

/**
 * A held credential the wallet can vouch for as identity claims aggregator: [name] as its highly trusted issuer
 * ([providerId], [providerName]) stated it, verified when the wallet received it ([verifiedAt]).
 */
data class IcaCandidate(
    val documentId: String,
    val title: String,
    val name: String?,
    val providerId: String,
    val providerName: String,
    val verifiedAt: Instant,
    val tier: TrustTier,
)

/**
 * An electronic seal for an OFD signature: an issued seal file ([file], .esl) or, without one, a seal the wallet
 * makes for the signing key, named [name] (blank: the certificate's name), round for an organisation or square for a
 * person, with [image] or else the drawn seal, [widthMm] wide; stamped on [page] (negative from the end) at [position].
 */
class OfdSealChoice(
    val page: Int = -1,
    val position: PdfSignatureAppearance.Position = PdfSignatureAppearance.Position.BOTTOM_RIGHT,
    val file: ByteArray? = null,
    val fileName: String? = null,
    val name: String = "",
    val personal: Boolean = false,
    val widthMm: Double = 40.0,
    val image: PdfAppearanceImage? = null,
) {
    fun copy(
        page: Int = this.page, position: PdfSignatureAppearance.Position = this.position, file: ByteArray? = this.file, fileName: String? = this.fileName,
        name: String = this.name, personal: Boolean = this.personal, widthMm: Double = this.widthMm, image: PdfAppearanceImage? = this.image,
    ) = OfdSealChoice(page, position, file, fileName, name, personal, widthMm, image)
}

sealed class SignerChoice {
    /** The citizen digital certificate (or another GPKI) card on [reader]; the PIN is used for this signing only. */
    class Card(val reader: NfcReaderOption, val pin: String) : SignerChoice()
    /**
     * A PIV card (NIST SP 800-73-4) on [reader]; [slot] chooses which key slot's certificate signs (null lets the
     * card's first usable slot answer). The PIN is used for this signing only.
     */
    class Piv(val reader: NfcReaderOption, val pin: String, val slot: Int? = null) : SignerChoice()
    /** A PKCS#12 file opened with its password. */
    class Pkcs12(val file: ByteArray, val password: String) : SignerChoice()
    /** The wallet's own key with a self-issued certificate in [name]. */
    class Wallet(val name: String) : SignerChoice()
    /** A key in the system store; [id] null opens the platform's own picker (Android KeyChain). */
    class System(val id: String?) : SignerChoice()
    /** A key on a PKCS#11 token loaded from [library]; the PIN is used for this signing only. */
    class Token(val library: String, val pin: String, val id: String) : SignerChoice()
    /**
     * The mobile citizen certificate, through [sp] (built in, or a licence holder's entered for this run) or, with
     * [server] set, through the SP account of that production server.
     */
    class MobileMoica(val sp: MobileMoicaSp?, val idNumber: String, val mode: MobileMoicaMode, val server: String? = null) : SignerChoice()
    /** A remote signing service (CSC API); the holder signs in and approves each signature with the service. */
    class Csc(val service: CscService) : SignerChoice()
    /**
     * The signature key of an OpenPGP card (OpenPGP card, YubiKey, Nitrokey) on [reader]; PW1 is used for this signing
     * only. Signs OpenPGP signatures, and the X.509 formats with an RSA or P-256 key.
     */
    class OpenPgp(val reader: NfcReaderOption, val pin: String) : SignerChoice()
}

/**
 * Who signs a credential the wallet issues itself (a document-derived credential, a Photo ID, a web record): the
 * wallet's own issuer key, or instead the holder's own X.509 certificate ([signer], any key the signing screen offers)
 * or OpenPGP key (the signature key of an OpenPGP card). See docs/design/self-issued-keys.md.
 */
sealed class IssuerChoice {
    data object Wallet : IssuerChoice()
    class X509(val signer: SignerChoice) : IssuerChoice()
    class OpenPgp(val card: SignerChoice.OpenPgp) : IssuerChoice()
}

/** The signer of a self-issued credential and how the wallet records it: the issuer identifier and the trust of the signing key. */
class SelfIssuerKey(val signer: diw.wallet.core.verifier.declaration.JwsSigner, val trust: TrustDecision, val anchorName: String) {
    val issuer: String get() = diw.wallet.core.document.derived.SelfIssuedSignature.issuerOf(signer)
    val ownKey: Boolean get() = signer !is diw.wallet.core.verifier.declaration.DidJwsSigner
}

/** An SP account entered for this run; kept in memory only, never stored. */
data class MobileMoicaSp(val environment: MobileMoicaEnvironment, val serviceId: String, val aesKeyBase64: String, val builtIn: Boolean = false)

/** The signature a file gets. */
enum class SignForm(private val titleRes: org.jetbrains.compose.resources.StringResource, private val detailRes: org.jetbrains.compose.resources.StringResource) {
    PADES(Res.string.sign_form_pades, Res.string.sign_form_pades_text),
    XADES(Res.string.sign_form_xades, Res.string.sign_form_xades_text),
    APPROVAL(Res.string.sign_form_approval, Res.string.sign_form_approval_text),
    CADES_DETACHED(Res.string.sign_form_detached, Res.string.sign_form_detached_text),
    CADES_ENVELOPING(Res.string.sign_form_enveloping, Res.string.sign_form_enveloping_text),
    ASIC(Res.string.sign_form_asic, Res.string.sign_form_asic_text),
    OPENPGP_DETACHED(Res.string.sign_form_pgp, Res.string.sign_form_pgp_text),
    OFD(Res.string.sign_form_ofd, Res.string.sign_form_ofd_text),
    C2PA(Res.string.sign_form_c2pa, Res.string.sign_form_c2pa_text),
    ;

    val title: String get() = tr(titleRes)
    val detail: String get() = tr(detailRes)
}

/**
 * The document vault behind the Files tab: stored files with their inspection reports and time stamps, signing
 * (citizen certificate card, PKCS#12 or the wallet's own key), composing documents and official letters, and
 * deriving credentials from documents. Files never leave the device except when the user exports them; time
 * stamps send only the SHA-256 of a file.
 */
class FilesModel(private val model: WalletModel) {
    val files = MutableStateFlow<List<StoredFile>>(emptyList())
    /** What the vault is doing now, shown as a progress line; null when idle. */
    val busy = MutableStateFlow<String?>(null)
    /** The last failure of a vault action, shown on the screen it came from. */
    val error = MutableStateFlow<String?>(null)

    val trustSource = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = model.trust.decide(role, chain, at)

        override suspend fun knownCertificates(): List<ByteArray> = model.trust.chainCertificates().map { it.encoded.toByteArray() }

        override suspend fun openPgpKeys(): List<OpenPgpTrustedKey> = model.openPgp.trustedKeys()

        override suspend fun resolveDid(did: String): diw.wallet.core.did.DidDocument = model.didResolver().resolve(did)

        override suspend fun decideDid(did: String, role: TrustRole): TrustDecision? = model.didTrust.decide(did, role)

        override suspend fun w3cStatus(credential: kotlinx.serialization.json.JsonObject, issuer: String): diw.wallet.core.status.CredentialStatus? =
            diw.wallet.core.status.W3cStatusChecker(model.http, model.trust, model.didTrust).check(credential, issuer)

        override suspend fun fetchRevocationList(url: String): ByteArray? = try {
            if (!url.startsWith("http://") && !url.startsWith("https://")) null
            else {
                val r = model.signedDataHttp.exchange(url, null, null, null)
                r.body.takeIf { r.success && it.isNotEmpty() && it.size <= MAX_CRL_BYTES }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }

        override suspend fun revocationSigners(role: TrustRole): List<ByteArray> =
            if (role != TrustRole.TRAVEL_DOCUMENT) emptyList()
            else TrustEnvironment.entries.flatMap { env -> runCatching { model.trust.travelDocumentAnchors(env) }.getOrDefault(emptyList()) }
                .map { it.encoded.toByteArray() }

        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = try {
            if (!url.startsWith("http://") && !url.startsWith("https://")) emptyList()
            else {
                val r = model.signedDataHttp.exchange(url, null, null, null)
                val bytes = if (r.success) r.body else ByteArray(0)
                if (bytes.isEmpty() || bytes.size > MAX_AIA_BYTES) emptyList() else listOf(bytes)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            emptyList()
        }
    }

    suspend fun load() {
        val t = model.storage.getTable(metaTable)
        val loaded = t.enumerate().mapNotNull { key ->
            t.get(key)?.let { runCatching { DiwJson.decodeFromString(StoredFile.serializer(), it.decodeToString()) }.getOrNull() }
        }
        // Files stored before source labels were shortened get the short label and their archive name.
        files.value = loaded.map { f ->
            val (source, archive) = MyDataFiles.legacy(f.source, f.name) ?: return@map f
            f.copy(source = source, archive = f.archive ?: archive).also { t.update(it.id, DiwJson.encodeToString(StoredFile.serializer(), it).encodeToByteString()) }
        }.sortedByDescending { it.addedAt }
    }

    fun file(id: String): StoredFile? = files.value.firstOrNull { it.id == id }

    suspend fun data(id: String): ByteArray =
        Blobs.get(model.storage.getTable(dataTable), id) ?: throw IllegalStateException(tr(Res.string.msg_file_no_content))

    /** Serializes writes of file records, so [patch] never writes back a record older than one saved meanwhile. */
    private val saving = Mutex()

    internal suspend fun save(f: StoredFile) = saving.withLock { write(f) }

    private suspend fun write(f: StoredFile) {
        val t = model.storage.getTable(metaTable)
        val bytes = DiwJson.encodeToString(StoredFile.serializer(), f).encodeToByteString()
        if (t.get(f.id) == null) t.insert(f.id, bytes) else t.update(f.id, bytes)
        files.value = (files.value.filter { it.id != f.id } + f).sortedByDescending { it.addedAt }
    }

    /** Changes the current record of [id] (for work that finishes in the background); null when it is gone. */
    private suspend fun patch(id: String, change: (StoredFile) -> StoredFile): StoredFile? = saving.withLock {
        val current = file(id) ?: return@withLock null
        change(current).also { write(it) }
    }

    /** Inspects [bytes] and stores them; the same content stored before is returned instead, unless it needs a record of its own ([separate]). */
    suspend fun store(
        givenName: String,
        bytes: ByteArray,
        origin: FileOrigin,
        source: String? = null,
        parentId: String? = null,
        contentId: String? = null,
        archive: String? = null,
        separate: Boolean = false,
    ): StoredFile {
        // Names that went through the wrong decoder on the way (a server's raw header, a percent-encoded link) are repaired.
        val name = TextEncodings.repairName(givenName)
        if (bytes.isEmpty()) throw SigningException(tr(Res.string.msg_file_empty))
        if (bytes.size > MAX_FILE_BYTES) throw SigningException(tr(Res.string.msg_file_too_large, MAX_FILE_BYTES / 1024 / 1024))
        val detached = contentId?.let { data(it) }
        val report = DocumentInspector.inspect(bytes, name, trustSource, detached, related = relatedFor(bytes))
        if (!separate) files.value.firstOrNull { it.sha256 == report.sha256 }?.let { return it }
        val f = StoredFile(
            id = WalletModel.randomId(),
            name = name.ifBlank { tr(Res.string.msg_unnamed_file) },
            mediaType = mediaTypeOf(report, name),
            size = bytes.size.toLong(),
            sha256 = report.sha256,
            addedAt = Clock.System.now().epochSeconds,
            origin = origin,
            source = source,
            report = report,
            contentId = contentId,
            parentId = parentId,
            archive = archive,
        )
        // Content and record together: a cancelled action never leaves one without the other.
        withContext(NonCancellable) {
            Blobs.put(model.storage.getTable(dataTable), f.id, bytes)
            save(f)
        }
        if (model.settings.timestampOnSave) runCatching { addTimestampNow(f) }
        if (model.settings.timestampRevocation && report.signatures.isNotEmpty()) {
            model.scope.launch { runCatching { storeSignatureValidation(f.id) } }
        }
        if (report.openCert != null) model.scope.launch { runCatching { verifyOpenCertNow(f, force = false) } }
        return file(f.id) ?: f
    }

    /**
     * A vault action and the screen it started on. It travels in the action's coroutine context, so [show] judges by
     * the action that calls it, not by whichever action started last.
     */
    private class Operation(val from: Screen) : kotlin.coroutines.AbstractCoroutineContextElement(Key) {
        companion object Key : kotlin.coroutines.CoroutineContext.Key<Operation>
        lateinit var job: Job
        @kotlin.concurrent.Volatile var cancelled = false
    }

    @kotlin.concurrent.Volatile private var running: Operation? = null

    /** Whether an action is in progress that [cancel] can stop. */
    val cancellable = MutableStateFlow(false)

    /**
     * Runs a vault action: [progress] shows while it runs, a failure stays on screen as [error], and a step the person
     * closed (a card or PIN prompt) is reported as cancelled rather than as an error. The busy line can [cancel] it.
     */
    private fun run(progress: String, block: suspend () -> Unit): Job {
        val op = Operation(model.screen.value)
        val job = model.scope.launch(op, start = CoroutineStart.LAZY) {
            busy.value = progress
            error.value = null
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (model.cancelledByUser(e)) model.message.value = model.describe(e) else error.value = model.describe(e)
            } finally {
                if (running === op) {
                    running = null
                    cancellable.value = false
                }
                // A cancelled action that went on to store its signature may end after a newer one: the busy line
                // clears once nothing runs.
                if (running == null) busy.value = null
                model.endOperation()
            }
        }
        op.job = job
        running = op
        cancellable.value = true
        job.start()
        return job
    }

    /**
     * Stops the action in progress (the busy line's Cancel, or leaving the screen of a signing): a card stops being
     * read, a remote approval stops being waited for, and nothing is stored. A signature already made is still kept.
     */
    fun cancel() {
        val op = running?.takeUnless { it.cancelled } ?: return
        op.cancelled = true
        cancellable.value = false
        op.job.cancel()
        busy.value = null
        model.message.value = tr(Res.string.msg_operation_cancelled)
    }

    /** The person left [screen]: an action that needs them there (a card tap, a PIN, an approval) stops. */
    fun left(screen: Screen) {
        if (running?.takeUnless { it.cancelled }?.from == screen) cancel()
        error.value = null
    }

    /** Opens [screen] at the end of an action, unless the person has since moved on from the screen it started on. */
    private suspend fun show(screen: Screen) {
        val op = currentCoroutineContext()[Operation]
        if (op != null && (op.cancelled || model.screen.value != op.from)) return
        model.screen.value = screen
    }

    /** Lets the user pick a file and stores it. */
    fun pickAndImport() = run(tr(Res.string.step_read_check)) {
        val picked = model.platform.pickFiles()
        when (picked.size) {
            0 -> return@run
            1 -> importNow(picked.single(), FileOrigin.IMPORTED, null)
            else -> {
                // The initialization segment and media segments of one live stream become one stream file, with the
                // segments in order; each segment stays byte for byte as it was.
                liveStream(picked)?.let { importNow(it, FileOrigin.IMPORTED, null); return@run }
                val before = files.value.size
                val stored = ingestAll(picked)
                val added = files.value.size - before
                model.message.value = tr(Res.string.msg_saved_files, added) +
                    (if (added < stored.size) tr(Res.string.msg_saved_before, stored.size - added) else "") + skippedText()
                if (proposeBundles(stored)) return@run
                model.showTab(HomeTab.FILES)
            }
        }
    }

    /** The picked files as one live stream file (C2PA 2.5 live media), or null when they are not one stream. */
    private fun liveStream(picked: List<PickedFile>): PickedFile? {
        val stream = runCatching { C2paLive.assemble(picked.map { it.bytes }) }.getOrNull() ?: return null
        val first = stream.init?.let { i -> picked.first { it.bytes === i } } ?: picked.first { it.bytes === stream.segments.first() }
        val base = first.name.substringBeforeLast('.')
        val ext = first.name.substringAfterLast('.', "mp4").lowercase().let { if (it in setOf("m4s", "cmfv", "cmfa", "cmft")) "mp4" else it }
        model.message.value = tr(Res.string.msg_live_joined, stream.segments.size)
        return PickedFile("$base-live.$ext", stream.bytes(), "video/mp4")
    }

    /** Names of the empty files the running import left out: they hold nothing to keep, and must not stop the others. */
    private val skipped = ArrayList<String>()

    /** The records the running import stored or took, by id, with the archive folder each serves: one record serves one folder. */
    private val taken = HashMap<String, String?>()

    private fun startImport() {
        skipped.clear()
        taken.clear()
    }

    /**
     * Stores a file that may belong to an official document. A message form holds little more than a code and an
     * exchange form often one recipient, so files of two documents can have the same content, and a document sent
     * again can have the same attachments: each document then gets its own record under the name it uses. [homes] are
     * the documents that came with the file; without any, those that wait for a file of this name.
     */
    private suspend fun storeRelated(
        givenName: String, bytes: ByteArray, origin: FileOrigin, source: String?, homes: List<StoredFile>,
        parentId: String? = null, archive: String? = null, forced: Boolean = false,
    ): StoredFile {
        val name = TextEncodings.repairName(givenName)
        val same = if (bytes.isEmpty()) emptyList() else DocCryptoUtil.hex(DocCrypto.digest("SHA-256", bytes)).let { sha -> files.value.filter { it.sha256 == sha } }
        val named = same.filter { it.name.equals(name, ignoreCase = true) }
        val owners = homes.ifEmpty { if (same.isEmpty()) emptyList() else waitingFor(name) }
        val ext = name.substringAfterLast('.', "").lowercase()
        val declaring = owners.filter { h -> declaredBy(h).any { it.names(name) } }
        val related = ext == "sw" || ext == "dm" || declaring.isNotEmpty()
        // A document that still lacks the file needs a record of its own, also when another one here has it already.
        val lacking = declaring.any { h -> members(h).none { it.name.equals(name, ignoreCase = true) } }
        val reused = when {
            same.isEmpty() -> null
            // Picked for one document ([forced]), a file another document holds is copied for it all the same.
            !related || same.any { isOfficialMain(it) } -> same.firstOrNull { it.bundleOf == null } ?: same.firstOrNull { s -> owners.any { h -> members(h).any { it.id == s.id } } }
                ?: same.first().takeIf { !forced || isOfficialMain(it) }
            else -> (if (lacking) null else named.firstOrNull { n -> declaring.ifEmpty { owners }.any { h -> members(h).any { it.id == n.id } } })
                ?: named.firstOrNull { it.bundleOf == null && (it.id !in taken || taken[it.id] == archive) }
                ?: named.firstOrNull().takeIf { owners.isEmpty() }
        }
        return (reused ?: store(givenName, bytes, origin, source, parentId = parentId, archive = archive, separate = same.isNotEmpty()))
            .also { if (it.bundleOf == null) taken[it.id] = archive }
    }

    private fun skippedText(): String =
        if (skipped.isEmpty()) "" else tr(Res.string.msg_empty_skipped, skipped.distinct().joinToString(tr(Res.string.sep_list)))

    /**
     * Stores the [picked] files one after another; empty ones are left out and named in [skipped]. [into] is the
     * document they are picked for.
     */
    private suspend fun ingestAll(picked: List<PickedFile>, into: List<StoredFile> = emptyList()): List<StoredFile> {
        startImport()
        val stored = arrayOfNulls<List<StoredFile>>(picked.size)
        val homes = ArrayList(into)
        // Official documents first, so the files that belong to them are stored for them.
        val order = picked.indices.sortedBy { !OfficialBundles.isMain(picked[it].name, picked[it].bytes) }
        order.forEachIndexed { n, i ->
            val p = picked[i]
            busy.value = tr(Res.string.step_read_check_n, n + 1, picked.size)
            stored[i] = if (p.bytes.isEmpty()) emptyList<StoredFile>().also { skipped.add(p.name) } else ingest(p, FileOrigin.IMPORTED, null, homes, forced = into.isNotEmpty())
            homes.addAll(stored[i].orEmpty().filter { isOfficialMain(it) })
        }
        return stored.flatMap { it.orEmpty() }
    }

    /**
     * Stores one incoming file without opening anything: a MyData ZIP and a ZIP of official document files are
     * unpacked at once (their files replace the archive). Returns the files that now stand for it.
     */
    private suspend fun ingest(picked: PickedFile, origin: FileOrigin, source: String?, homes: List<StoredFile>, forced: Boolean): List<StoredFile> {
        val item = MyDataFiles.recognize(picked.name)
        val f = if (item != null) store(picked.name, picked.bytes, origin, MyDataFiles.label(item, byName = true))
        else storeRelated(picked.name, picked.bytes, origin, source, homes, forced = forced)
        return when {
            f.report?.format != DocumentFormat.ZIP -> listOf(annotatePeriod(f))
            item != null -> extractNow(f).first
            hasExchangeFiles(f) -> extractNow(f, unpackOfficial = true).first
            else -> listOf(f)
        }
    }

    /**
     * Reads a travel document chip on [reader] with [secret] (the zone's access key or the card access number) and
     * stores what it read as a file; passive authentication runs as for any file, and the file screen opens.
     */
    fun readPassport(reader: NfcReaderOption, secret: diw.wallet.core.document.mrtd.AccessSecret) = run(tr(Res.string.mrtd_stage_access)) {
        val dump = Passports.read(reader, secret) { busy.value = it }
        busy.value = tr(Res.string.step_read_check)
        val f = store(Passports.fileName(dump), dump.encode(), FileOrigin.CHIP, tr(Res.string.mrtd_source))
        model.message.value = tr(Res.string.msg_saved_name, f.name)
        show(Screen.FileDetail(f.id))
    }

    /** A file handed over by another app or downloaded from a source site. */
    fun import(picked: PickedFile, origin: FileOrigin, source: String?) = run(tr(Res.string.step_read_check)) { importNow(picked, origin, source) }

    private suspend fun importNow(picked: PickedFile, origin: FileOrigin, source: String?) = receive(picked, origin, source, null)

    /**
     * Stores a file that came in (picked, shared by another app, or downloaded from [site]) and carries on with it:
     * a MyData ZIP, whether downloaded here or recognised by its file name, is unpacked at once; the national ID PDF
     * opens the national ID card screen; anything else opens its detail screen. The recorded source is short
     * ("MyData・現戶全戶戶籍資料") and marked when only the file name says the file is from MyData. A MyData ZIP is
     * removed once its files are stored, as Bonds does.
     */
    private suspend fun receive(picked: PickedFile, origin: FileOrigin, source: String?, site: DocumentSource?) {
        startImport()
        val known = files.value.size
        val item = MyDataFiles.recognize(picked.name)
        val myData = site?.myData == true || item != null
        val label = when {
            site?.myData == true -> MyDataFiles.label(item ?: myDataItemOf(site), byName = false)
            site != null -> site.name
            item != null -> MyDataFiles.label(item, byName = true)
            else -> source
        }
        val f = if (myData || site != null) store(picked.name, picked.bytes, origin, label) else storeRelated(picked.name, picked.bytes, origin, label, emptyList())
        val children = when {
            f.report?.format != DocumentFormat.ZIP -> emptyList()
            myData -> {
                busy.value = tr(Res.string.step_extract_mydata)
                extractNow(f).first
            }
            hasExchangeFiles(f) -> {
                busy.value = tr(Res.string.step_extract_official)
                extractNow(f, unpackOfficial = true).first
            }
            else -> emptyList()
        }
        if (children.isEmpty()) annotatePeriod(f)
        val pdfs = children.ifEmpty { listOf(f) }.filter { it.report?.format == DocumentFormat.PDF }
        val nationalId = site?.nationalId == true || item?.nationalId == true || pdfs.any { MyDataFiles.recognize(it.name)?.nationalId == true }
        if (nationalId && pdfs.isNotEmpty()) {
            val pdf = pdfs.firstOrNull { MyDataFiles.recognize(it.name)?.nationalId == true } ?: pdfs.first()
            model.message.value = if (unlock(pdf, data(pdf.id), null) != null) tr(Res.string.msg_mydata_confirm_id) else tr(Res.string.msg_mydata_enter_id)
            show(Screen.NationalIdCreate(pdf.id))
            return
        }
        model.message.value = null
        if (proposeBundles(children.ifEmpty { listOf(f) })) {
            if (children.isNotEmpty()) model.message.value = tr(Res.string.msg_extracted_n, children.size) + (model.message.value ?: tr(Res.string.msg_confirm_container)) + skippedText()
            return
        }
        val target = when {
            children.size == 1 -> children.first()
            pdfs.size == 1 && children.isNotEmpty() -> pdfs.first()
            else -> f
        }
        model.message.value = when {
            children.isNotEmpty() && myData -> tr(Res.string.msg_extracted_mydata, children.size)
            children.isNotEmpty() -> tr(Res.string.msg_extracted_files, children.size) + skippedText()
            files.value.size == known -> tr(Res.string.msg_already_saved)
            else -> tr(Res.string.msg_saved_name, f.name)
        }
        show(Screen.FileDetail(target.id))
    }

    /** Checks the file again with the current time and trust anchors and stores the new report. */
    suspend fun refreshed(f: StoredFile): StoredFile {
        val data = data(f.id)
        val external = if ((file(f.id) ?: f).fetchExternal) secureExternalFetch() else null
        val report = DocumentInspector.inspect(data, f.name, trustSource, f.contentId?.let { data(it) }, related = relatedFor(data), externalData = external)
        // Apply the report to the latest copy so changes made meanwhile (a new time stamp) are kept; the time stamps
        // are checked again too, since the trusted authorities may have changed.
        val latest = file(f.id) ?: f
        val stamps = latest.timestamps.map { t ->
            runCatching { t.copy(trusted = DocumentInspector.verifyTimestamp(t.token.fromBase64(), data, trustSource).trusted) }.getOrDefault(t)
        }
        // The online check of an OpenCerts certificate is not part of the inspection; it stays until checked again.
        val online = latest.report?.openCert?.online
        val kept = report.openCert?.takeIf { online != null }?.let { report.copy(openCert = it.copy(online = online)) } ?: report
        return latest.copy(report = kept, timestamps = stamps).also { save(it) }
    }

    /** Re-checks a file when it is opened; the stored report stays if the check cannot run. */
    fun refresh(id: String) = model.scope.launch {
        val f = file(id) ?: return@launch
        try {
            val r = refreshed(f)
            if (r.report?.openCert != null) verifyOpenCertNow(r, force = false)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        }
    }

    /**
     * ID numbers the holder's MyData PDFs open with, as Bonds asks for them: those on the holder's national ID cards
     * and the one saved for MyData sign-in, when the holder saved it.
     */
    private fun knownPasswords(): List<String> =
        (nationalIdCards().mapNotNull { (_, c) -> runCatching { TaiwanModel.nationalIdClaims(c).toMap()["unifiedNo"] }.getOrNull() } +
            listOfNotNull(savedMyDataId()) + savedBirthPasswords()).distinct()

    /**
     * The birth date saved with the MyData ID number, as the ROC date (yyyMMdd) and the Gregorian date (yyyyMMdd):
     * some agencies' MyData files open with it instead of the ID number. Only while the ID number is in use.
     */
    private fun savedBirthPasswords(): List<String> {
        if (savedMyDataId() == null) return emptyList()
        val birth = model.settings.myDataBirthDate?.takeIf { it.length == 8 && it.all(Char::isDigit) } ?: return emptyList()
        val roc = (birth.take(4).toInt() - 1911).toString().padStart(3, '0') + birth.drop(4)
        return listOf(roc, birth)
    }

    /**
     * Opens again the previews that waited for a password, after the holder saved or changed the MyData ID number,
     * so a MyData PDF opened before shows without typing the number.
     */
    fun retryLockedPreviews() {
        previews.value.filterValues { it is FilePreview.NeedsPassword }.keys.forEach { id -> file(id)?.let { preview(it) } }
    }

    /** Open passwords of PDFs entered in this session, by file id; never stored. */
    private val passwords = HashMap<String, String>()
    val previews = MutableStateFlow<Map<String, FilePreview>>(emptyMap())

    /** The PDF opened with the password entered for it in this session (or none). */
    fun openPdf(f: StoredFile, bytes: ByteArray): PdfFile = PdfFile(bytes, passwords[f.id] ?: "")

    /**
     * Makes the preview of [f]: PDF pages (an encrypted PDF is decrypted in memory with [password], also tried
     * trimmed and in upper case, as MyData's ID number passwords are), images, and the text of text formats.
     */
    fun preview(f: StoredFile, password: String? = null) = model.scope.launch {
        previews.value = previews.value + (f.id to FilePreview.Loading)
        val result = try {
            withContext(Dispatchers.Default) { makePreview(f, password) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            FilePreview.Unavailable(tr(Res.string.msg_no_preview) + model.describe(e))
        }
        previews.value = previews.value + (f.id to result)
        (result as? FilePreview.Pages)?.text?.let { text -> runCatching { annotatePeriod(file(f.id) ?: f, text) } }
    }

    /**
     * [bytes] of the PDF [f] opened with [password] (also trimmed and in upper case), the password entered earlier in
     * this session, or none; null while it stays locked. A password that opens it is kept for this session.
     */
    private fun unlock(f: StoredFile, bytes: ByteArray, password: String?): PdfFile? {
        val tries = (listOfNotNull(password, password?.let { BondsNationalId.normalizePassword(it) }, passwords[f.id], "") + knownPasswords()).distinct()
        for (pw in tries) {
            val p = PdfFile(bytes, pw)
            if (!p.passwordRequired) {
                if (pw.isNotEmpty()) passwords[f.id] = pw
                return p
            }
        }
        return null
    }

    /**
     * The text of [f] for reading values out of it (a check number to fill in): a PDF's text layer when it opens
     * without asking (no password, or one already known), or a text or XML file. Null for anything else.
     */
    suspend fun documentText(f: StoredFile): String? = withContext(Dispatchers.Default) {
        when (f.report?.format) {
            DocumentFormat.PDF -> unlock(f, data(f.id), null)?.takeIf { it.encryptionProblem == null }?.let { pdf ->
                runCatching { PdfTextExtractor.extract(pdf, FilePreview.PREVIEW_PAGES) }.getOrNull()
            }
            DocumentFormat.TEXT, DocumentFormat.XML -> data(f.id).takeIf { it.size <= FilePreview.TEXT_LIMIT * 4 }?.decodeToString()
            DocumentFormat.OFD -> ofdPackage(data(f.id))?.let { OfdText.extract(it, FilePreview.PREVIEW_PAGES) }
            else -> null
        }?.takeIf { it.isNotBlank() }
    }

    /** What a stored file can be made into besides a derived credential, which every file can be. */
    data class FileProofs(val nationalId: Boolean = false, val zkPdf: Boolean = false)

    /**
     * What the content of [f] supports: a Bonds national ID card for the national ID data of MyData, and a zkPDF proof
     * when an installed template fits. A PDF that stays locked is told by its MyData name alone.
     */
    suspend fun proofsOf(f: StoredFile): FileProofs = withContext(Dispatchers.Default) {
        if (f.report?.format != DocumentFormat.PDF) return@withContext FileProofs()
        val text = try {
            documentText(f)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
        FileProofs(isNationalIdData(f, text), zkPdfMatches(data(f.id)).isNotEmpty())
    }

    /** Whether [f] with the text layer [text] holds the national ID data; other records name the same fields too. */
    private fun isNationalIdData(f: StoredFile, text: String?): Boolean {
        val named = MyDataFiles.isNationalId(f.name, f.source)
        if (named == false) return false
        if (text == null) return named == true
        val fields = BondsNationalId.parse(text) ?: return false
        if (fields.unifiedNo == null || fields.name == null) return false
        return named == true || (fields.birthdate != null && fields.addressOfHousehold != null && HouseholdTranscripts.parse(text) == null)
    }

    /** Another stored file that names the passport [f]: by number, and by surname as well when [sameName]. */
    class TravelDocumentLink(val file: StoredFile, val number: String, val sameName: Boolean)

    /**
     * The stored documents that carry the passport number of the electronic passport [f] (an entry and exit
     * certificate, a mainland China entry and exit record and the like), read locally from their text.
     */
    suspend fun travelDocumentLinks(f: StoredFile): List<TravelDocumentLink> {
        if (f.report?.format != DocumentFormat.EMRTD) return emptyList()
        val mrz = withContext(Dispatchers.Default) {
            MrtdDump.decode(data(f.id))?.file(LdsFile.DG1)?.let { Lds.dg1(it) }
        } ?: return emptyList()
        return files.value.filter { it.id != f.id && it.report?.format in LINKABLE }.mapNotNull { other ->
            val text = runCatching { documentText(other) }.getOrNull() ?: return@mapNotNull null
            TravelDocumentLinks.mention(mrz, text)?.let { TravelDocumentLink(other, it.number, it.sameName) }
        }
    }

    /**
     * What the stored file [f] says about its holder as identity bundle sources, read locally: a chip, the Bonds
     * national ID card made from it (checked with its citizen certificate) and its content (the text the wallet can
     * read without asking for a password). A file may give two.
     */
    private suspend fun identitySources(f: StoredFile, year: Int): List<IdentityBundle.Source> {
        val title = f.report?.title ?: f.name
        val card = f.nationalId?.let { runCatching { MoicaSignedCredential.parse(it) }.getOrNull() }?.let { c ->
            val checked = runCatching { c.verify(model.didResolver()) }.getOrNull()
            IdentityBundle.fromNationalIdCard(f.id + "#id", title, f.sha256, c, checked, Clock.System.now().epochSeconds)
        }
        val content = when (f.report?.format) {
            DocumentFormat.EMRTD -> MrtdDump.decode(data(f.id))?.let { IdentityBundle.fromChip(f.id, title, f.sha256, it, f.report, year) }
            in LINKABLE, DocumentFormat.OFD -> runCatching { documentText(f) }.getOrNull()?.let { IdentityBundle.fromText(f.id, title, f.sha256, it, f.report, holderHints()) }
            else -> null
        }
        return listOfNotNull(content, card)
    }

    /** Status findings that do not confirm a credential is valid, even where a use of low risk accepts them. */
    private val unconfirmedStatus = setOf(StatusFinding.NOT_CHECKED, StatusFinding.UNKNOWN, StatusFinding.VALID_UNVERIFIED, StatusFinding.VALID_TLS_ONLY)

    /**
     * The credentials the wallet holds as identity bundle sources: every issued credential except those the wallet
     * made itself (derived credentials and identity bundles), with its issuer's trust as judged now and its status:
     * revoked, suspended, expired or not yet valid (beyond the five minutes of clock skew WalletCredentials allows) counts as INVALID (so T4),
     * by the status itself whatever the use risk would allow,
     * and a status that is not confirmed counts as PARTIAL (at most T3) even where the use risk accepts it: not checked,
     * unreadable, a list whose signature is unverified or rests on TLS only, a stale pass or a test pass. Only a fresh
     * pass by a trusted list, or a credential whose issuer gives no status, counts as VALID.
     */
    private suspend fun credentialSources(): List<IdentityBundle.Source> {
        val now = Clock.System.now()
        return model.documents.value.mapNotNull { doc ->
            val record = doc.issuanceRecord ?: return@mapNotNull null
            if (record.pendingTransactionId != null || DerivedCredentials.isDerived(record.vct)) return@mapNotNull null
            val credential = runCatching { doc.getCertifiedCredentials().firstOrNull() }.getOrNull() ?: return@mapNotNull null
            val claims = runCatching { ClaimReader.read(credential, model.documentTypes) }.getOrNull().orEmpty()
                .filter { it.picture == null && it.table == null }
                .map { IdentityBundle.CredentialClaim(it.path, it.value, model.claimLabel(it.path, it.label, record)) }
            val status = model.status.decision(doc, now)
            val verdict = when {
                credential.validUntil < now || credential.validFrom > now + 5.minutes || status.verdict == StatusVerdict.REJECT -> "INVALID"
                status.finding == StatusFinding.REVOKED || status.finding == StatusFinding.SUSPENDED -> "INVALID"
                status.finding in unconfirmedStatus || status.verdict == StatusVerdict.CAUTION -> "PARTIAL"
                else -> "VALID"
            }
            val sha = PlatformCrypto.sha256(credential.issuerProvidedData.toByteArray()).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
            IdentityBundle.fromCredential("cred:" + doc.identifier, doc.displayName ?: doc.typeDisplayName ?: record.credentialIssuer, sha,
                claims, verdict, record.trustTier.name, now.epochSeconds)
        }
    }

    /**
     * Every source an identity bundle based on [person] can take: the held credentials and the stored files (signed
     * or not). The files that can link to [person] (every one confirmed, so all that might be offered) are checked
     * again against the trust settings of now, as a stored file is whenever it is opened, so a source is never offered
     * or recommended by an old report.
     */
    suspend fun bundleSources(person: IdentityBundle.Source): List<IdentityBundle.Source> = withContext(Dispatchers.Default) {
        val year = Clock.System.now().toString().take(4).toInt()
        val stored = files.value.filter { it.report != null || it.nationalId != null }
        val fileSources = stored.flatMap { f -> runCatching { identitySources(f, year) }.getOrDefault(emptyList()) }
        val held = credentialSources()
        val all = held + fileSources
        val reach = IdentityBundle.link(person, all, all.map { it.id }.toSet())
        val involved = reach.flatMap { c -> c.path + c.source }.map { it.id.substringBefore('#') }.filter { !it.startsWith("cred:") }.toSet()
        val fresh = stored.filter { it.id in involved }.flatMap { f -> runCatching { identitySources(refreshed(f), year) }.getOrDefault(emptyList()) }
        held + fileSources.filter { it.id.substringBefore('#') !in involved } + fresh
    }

    /** The holder's personal information as the wallet knows it: from the national ID cards and the settings. */
    fun bundlePerson(): BundlePerson {
        val cards = nationalIdCards().mapNotNull { (_, c) -> runCatching { TaiwanModel.nationalIdClaims(c).toMap() }.getOrNull() }
        val card = cards.firstOrNull()
        val birth = card?.get("birthdate")?.let { diw.wallet.core.profile.bonds.RocDate.parse(it)?.gregorian?.toString() } ?: model.settings.myDataBirthDate
        val number = card?.get("unifiedNo") ?: savedMyDataId()
        return BundlePerson(card?.get("name").orEmpty(), birth.orEmpty(), number.orEmpty())
    }

    /** The personal information an identity bundle is based on, as the holder states it on the screen. */
    data class BundlePerson(val name: String, val birthDate: String, val numbers: String) {
        /**
         * The base of the bundle; several numbers may be written, separated by commas or spaces, and several names
         * (in the holder's own script and in Latin letters) separated by 、 or semicolons, since a comma may be part
         * of a Latin name (SURNAME, GIVEN).
         */
        fun source(): IdentityBundle.Source =
            IdentityBundle.person(name.split('、', ';', '；', '\n').map { it.trim() }, birthDate.takeIf { it.isNotBlank() }, numbers.split(',', '，', ' ', '、', ';').filter { it.isNotBlank() })
    }

    /** The first page of a PDF (opened with the session password) or the image of [f], for card art; null otherwise. */
    suspend fun firstPage(f: StoredFile): ImageBitmap? = withContext(Dispatchers.Default) {
        val bytes = data(f.id)
        when (f.report?.format) {
            DocumentFormat.PDF -> unlock(f, bytes, null)?.let { pdf ->
                if (pdf.encryptionProblem != null) null
                else model.platform.renderPdf(if (pdf.encrypted) PdfPlain.of(pdf) else bytes, 1, CardArtSpec.WIDTH).firstOrNull()
            }
            DocumentFormat.IMAGE -> model.platform.decodeImage(bytes)
            DocumentFormat.OFD -> ofdPackage(bytes)?.let { renderOfd(it, bytes, 1, CardArtSpec.WIDTH).firstOrNull() }
            else -> null
        }
    }

    /** Claims a derived credential of [f] can carry, and whether the PDF's content stays locked without its password. */
    class DeriveFields(
        val claims: List<DerivedClaim>,
        val locked: Boolean,
        val notice: String? = null,
        /** The entry and exit record the PDF holds (Taiwan or mainland China), for claims about a day the holder picks. */
        val entryExit: MovementRecord? = null,
        /** zkPDF templates that fit the PDF, each with at least one field it can prove. */
        val zkPdf: List<ZkPdfMatch> = emptyList(),
    )

    /** A zkPDF template that fits a PDF: the values it can prove (read from its proven pages) and the fields it cannot, with why. */
    class ZkPdfMatch(val profile: ZkPdfProfile, val fields: List<DerivedClaim>, val unavailable: List<Pair<String, String>>)

    /**
     * A zkPDF proof to add to a derived credential: the template, the date conditions (at most two), the circuit
     * composition, and [extended] when the user chose to prove here against the device advice (longer time limit).
     * [place] SELF_HOSTED or PAIRED proves on the self-hosted prover of the settings or the paired temporary prover
     * instead, in the largest composition it offers that this device can verify.
     */
    class ZkPdfChoice(
        val profileId: String,
        val predicates: List<ZkPdfPredicate>,
        val composition: String,
        val extended: Boolean,
        val place: ZkChoiceKind = ZkChoiceKind.ON_DEVICE,
    ) {
        val remote: Boolean get() = place == ZkChoiceKind.SELF_HOSTED || place == ZkChoiceKind.PAIRED
    }

    /** The templates that fit [pdf] (unencrypted, or encrypted with an empty open password; one document signature). */
    private fun zkPdfMatches(pdf: ByteArray): List<ZkPdfMatch> = ZkPdfProfiles.latest(model.settings.testEnvironment).mapNotNull { profile ->
        val plan = try { ZkPdfPlanner.plan(pdf, profile) } catch (_: PdfException) { return@mapNotNull null }
        if (plan.slots.isEmpty()) return@mapNotNull null
        ZkPdfMatch(
            profile,
            plan.slots.map { DerivedClaim(it.claim, it.value, profile.field(it.claim)?.label) },
            plan.unavailable.map { (claim, why) -> (profile.field(claim)?.label ?: claim) to why },
        )
    }

    /**
     * The claims of a derived credential of [f], read from the document rather than typed: its report, its source,
     * the text layer of a PDF (opened with [password] when it is encrypted), an official letter or OpenCerts data.
     */
    suspend fun deriveFields(f: StoredFile, password: String? = null): DeriveFields = withContext(Dispatchers.Default) {
        val report = f.report ?: return@withContext DeriveFields(emptyList(), false)
        val bytes = data(f.id)
        var locked = false
        var text: String? = null
        var xml: ByteArray? = null
        var structured: ParsedCertificate? = null
        when (report.format) {
            DocumentFormat.PDF -> {
                val pdf = unlock(f, bytes, password)
                if (pdf == null) locked = true
                else text = runCatching { PdfTextExtractor.extract(pdf, FilePreview.PREVIEW_PAGES) }.getOrNull()?.takeIf { it.isNotBlank() }
            }
            DocumentFormat.XML -> xml = bytes.takeIf { OfficialDocuments.parse(it) != null }
            DocumentFormat.OFD -> ofdPackage(bytes)?.let { pkg ->
                text = OfdText.extract(pkg, FilePreview.PREVIEW_PAGES).takeIf { it.isNotBlank() }
                structured = ofdStructure(pkg, text)
            }
            else -> {}
        }
        if (report.format == DocumentFormat.EMRTD) {
            // A travel document's claims are its zone, never the file name or a typed value.
            val dump = MrtdDump.decode(bytes) ?: return@withContext DeriveFields(emptyList(), false)
            return@withContext DeriveFields(TravelDocumentFields.claims(dump, Clock.System.now().toString().take(4).toInt()), false)
        }
        val suggested = DerivedCredentials.suggested(report, f.name, f.source, text, xml, holderHints(), structured)
        val zk = if (report.format == DocumentFormat.PDF) zkPdfMatches(bytes) else emptyList()
        DeriveFields(suggested.claims, locked, suggested.notice, text?.let { MovementRecord.parse(it) }, zk)
    }

    private suspend fun makePreview(f: StoredFile, password: String?): FilePreview {
        val bytes = data(f.id)
        return when (f.report?.format) {
            DocumentFormat.PDF -> {
                val pdf = unlock(f, bytes, password) ?: return FilePreview.NeedsPassword(wrong = password != null)
                pdf.encryptionProblem?.let { return FilePreview.Unavailable(tr(Res.string.msg_pdf_decrypt_failed, it)) }
                val plain = if (pdf.encrypted) PdfPlain.of(pdf) else bytes
                val pages = model.platform.renderPdf(plain, FilePreview.PREVIEW_PAGES, PREVIEW_WIDTH)
                val text = runCatching { PdfTextExtractor.extract(pdf, FilePreview.PREVIEW_PAGES) }.getOrNull()?.trim()?.ifEmpty { null }
                val total = runCatching { PdfTextExtractor.pages(pdf).size }.getOrDefault(pages.size)
                if (pages.isEmpty() && text == null) FilePreview.Unavailable(tr(Res.string.msg_pdf_no_render))
                else FilePreview.Pages(
                    pages, total, text, text?.let { MovementRecord.parse(it) },
                    text?.let { runCatching { HouseholdTranscripts.parse(it, holderHints()) }.getOrNull() },
                    text?.let { runCatching { ParsedCertificate.parse(it) }.getOrNull() },
                )
            }
            DocumentFormat.IMAGE -> when (val kind = ImageKind.of(bytes)) {
                // A TIFF can hold several pages (official document page images); each is shown like a PDF page.
                ImageKind.TIFF -> {
                    val pages = ImageConversion.tiffPages(bytes, FilePreview.PREVIEW_PAGES, PREVIEW_WIDTH).mapNotNull { model.platform.decodeImage(it) }
                    if (pages.isEmpty()) FilePreview.Unavailable(tr(Res.string.msg_tiff_unreadable))
                    else FilePreview.Pages(pages, TiffDecoder.pageCount(bytes), null)
                }
                else -> model.platform.decodeImage(bytes)?.let { FilePreview.Picture(it) }
                    ?: FilePreview.Unavailable(tr(Res.string.msg_image_no_render, kind?.title?.let { " $it " } ?: " "))
            }
            DocumentFormat.XML -> {
                val text = XmlTree.text(bytes)
                val official = OfficialDocuments.parse(bytes)
                if (official != null) FilePreview.Official(official, text.take(FilePreview.TEXT_LIMIT), text.length > FilePreview.TEXT_LIMIT)
                else FilePreview.Text(text.take(FilePreview.TEXT_LIMIT), text.length > FilePreview.TEXT_LIMIT)
            }
            DocumentFormat.JSON, DocumentFormat.TEXT, DocumentFormat.OPENCERTS -> {
                val text = bytes.decodeToString()
                FilePreview.Text(text.take(FilePreview.TEXT_LIMIT), text.length > FilePreview.TEXT_LIMIT)
            }
            DocumentFormat.OPENPGP -> {
                val pgp = f.report?.openPgp
                val clear = pgp?.clearText
                when {
                    clear != null -> FilePreview.Text(clear.take(FilePreview.TEXT_LIMIT), clear.length > FilePreview.TEXT_LIMIT)
                    pgp?.kind == OpenPgpKind.ENCRYPTED -> FilePreview.Unavailable(tr(Res.string.msg_pgp_encrypted))
                    pgp?.kind == OpenPgpKind.SIGNED_MESSAGE || pgp?.kind == OpenPgpKind.LITERAL ->
                        FilePreview.Unavailable(tr(Res.string.msg_pgp_wrapped))
                    else -> FilePreview.Unavailable(tr(Res.string.msg_pgp_no_preview))
                }
            }
            DocumentFormat.OFD -> {
                val pkg = ofdPackage(bytes) ?: return FilePreview.Unavailable(tr(Res.string.msg_ofd_unreadable))
                val pages = renderOfd(pkg, bytes, FilePreview.PREVIEW_PAGES, PREVIEW_WIDTH)
                val text = OfdText.extract(pkg, FilePreview.PREVIEW_PAGES).trim().ifEmpty { null }
                if (pages.isEmpty() && text == null) FilePreview.Unavailable(tr(Res.string.msg_ofd_empty))
                else FilePreview.Pages(
                    pages, pkg.pageCount, text, text?.let { MovementRecord.parse(it) },
                    text?.let { runCatching { HouseholdTranscripts.parse(it, holderHints()) }.getOrNull() },
                    ofdStructure(pkg, text),
                    systemFonts = pages.isNotEmpty() && pkg.pages.take(FilePreview.PREVIEW_PAGES).any { pg ->
                        pg.objects.any { it is diw.wallet.core.document.ofd.OfdObject.Text && it.font?.file == null }
                    },
                )
            }
            DocumentFormat.EMRTD -> diw.wallet.core.document.mrtd.MrtdDump.decode(bytes)
                ?.let { FilePreview.Passport(Passports.view(it) { b -> model.platform.decodeImage(b) }) }
                ?: FilePreview.Unavailable(tr(Res.string.core_mrtd_unreadable))
            DocumentFormat.ZIP, DocumentFormat.ASIC_E -> FilePreview.Unavailable(tr(Res.string.msg_archive_preview))
            DocumentFormat.OFFICE -> FilePreview.Unavailable(tr(Res.string.msg_office_preview))
            DocumentFormat.CMS_ENVELOPED -> FilePreview.Unavailable(tr(Res.string.msg_envelope_preview))
            else -> {
                // A signature with its content inside (.p7m) previews the content when it is a known kind.
                val inner = runCatching { DocumentInspector.encapsulatedContent(bytes) }.getOrNull()
                when {
                    inner != null && PdfFile.isPdf(inner) -> model.platform.renderPdf(inner, FilePreview.PREVIEW_PAGES, PREVIEW_WIDTH)
                        .takeIf { it.isNotEmpty() }?.let { FilePreview.Pages(it, it.size, null) } ?: FilePreview.Unavailable(tr(Res.string.msg_wrapped_pdf))
                    inner != null && runCatching { inner.decodeToString(throwOnInvalidSequence = true) }.isSuccess ->
                        inner.decodeToString().let { FilePreview.Text(it.take(FilePreview.TEXT_LIMIT), it.length > FilePreview.TEXT_LIMIT) }
                    else -> FilePreview.Unavailable(tr(Res.string.msg_no_format_preview))
                }
            }
        }
    }

    // ---------------------------------------------------------------- OFD

    private fun ofdPackage(bytes: ByteArray): OfdPackage? = runCatching { OfdPackage.read(DocumentSigning.unzip(bytes)) }.getOrNull()

    /** What an OFD is as a structure: an invoice from its custom tags or text, else what its text is read as. */
    private fun ofdStructure(pkg: OfdPackage, text: String?): ParsedCertificate? =
        runCatching { ChinaInvoice.parse(text, pkg.documents.firstOrNull()?.tagValues().orEmpty()) }.getOrNull()
            ?: text?.let { t -> runCatching { ParsedCertificate.parse(t) }.getOrNull() }

    /**
     * The first [maxPages] pages of an OFD (every document of the package in order) drawn [width] pixels wide, with
     * each signature's seal where it was stamped. A seal belongs to the document whose folder holds its signature,
     * or to the first document when none does.
     */
    private fun renderOfd(pkg: OfdPackage, bytes: ByteArray, maxPages: Int, width: Int): List<ImageBitmap> {
        val renderer = OfdRenderer(model.platform.fontFamilyResolver) { media -> ofdImage(media, width) }
        val stamps = runCatching { DocumentInspector.ofdStamps(bytes) }.getOrDefault(emptyList())
        val seals = HashMap<OfdStamp, ImageBitmap?>()
        val docs = pkg.documents
        fun folder(d: Int) = docs[d].root.substringBeforeLast('/', "").let { if (it.isEmpty()) "" else "$it/" }
        fun owner(st: OfdStamp): Int {
            val path = st.signature.trimStart('/')
            return docs.indices.firstOrNull { d -> folder(d).isNotEmpty() && path.startsWith(folder(d)) } ?: 0
        }
        val pages = docs.indices.flatMap { d -> docs[d].pages.map { d to it } }.take(maxPages)
        return pages.mapNotNull { (d, page) ->
            val overlays = stamps.filter { it.pageId == page.id && owner(it) == d }.mapNotNull { st ->
                val picture = seals.getOrPut(st) { sealPicture(st) } ?: return@mapNotNull null
                OfdRenderer.Overlay(picture, st.boundary.x - page.box.x, st.boundary.y - page.box.y, st.boundary.w, st.boundary.h)
            }
            runCatching { renderer.render(page, width, overlays) }.getOrNull()
        }
    }

    /** An image resource of an OFD, decoded by the platform (TIFF and JBIG2 converted first); null for formats it cannot show. */
    private fun ofdImage(media: OfdMedia, width: Int): ImageBitmap? = when (media.format) {
        "TIFF" -> ImageConversion.tiffPages(media.bytes, 1, width).firstOrNull()?.let { model.platform.decodeImage(it) }
        "JB2", "JBIG2" -> ImageConversion.jbig2(media.bytes, width)?.let { model.platform.decodeImage(it) }
        "OFD", "UNKNOWN" -> null
        else -> model.platform.decodeImage(media.bytes)
    }

    /** The picture of a seal: an image, or the first page of the OFD the seal carries as its picture (drawn without a background). */
    private fun sealPicture(st: OfdStamp): ImageBitmap? {
        val bytes = st.picture ?: return null
        return when (st.pictureFormat?.lowercase()) {
            "ofd" -> ofdPackage(bytes)?.let { seal ->
                val page = seal.pages.firstOrNull() ?: return null
                OfdRenderer(model.platform.fontFamilyResolver) { m -> ofdImage(m, SEAL_WIDTH) }.render(page, SEAL_WIDTH, background = false)
            }
            else -> model.platform.decodeImage(bytes)
        }
    }

    /** Checks the file again with the current trust anchors. */
    fun reinspect(f: StoredFile) = run(tr(Res.string.step_recheck)) { refreshed(f) }

    /**
     * Turns the download of [f]'s external content credential data on or off (C2PA 14.10.5: only at the user's
     * request) and checks the file again.
     */
    fun setFetchExternal(f: StoredFile, on: Boolean) = run(tr(if (on) Res.string.step_c2pa_external else Res.string.step_recheck)) {
        val latest = (file(f.id) ?: f).copy(fetchExternal = on)
        save(latest)
        refreshed(latest)
    }

    /** Pairs a detached signature (.p7s) with the file it signs and checks it again. */
    fun attachContent(signature: StoredFile, content: StoredFile) = run(tr(Res.string.step_check_detached)) {
        val report = DocumentInspector.inspect(data(signature.id), signature.name, trustSource, data(content.id))
        save(signature.copy(report = report, contentId = content.id))
    }

    /** Stores every file of a ZIP archive as its own entry; a MyData archive is removed afterwards. */
    fun extract(f: StoredFile) = run(tr(Res.string.step_extract)) {
        val (stored, added) = extractNow(f)
        model.message.value = tr(Res.string.msg_extracted_files, added)
        if (file(f.id) == null) {
            val only = stored.singleOrNull()
            if (only != null) show(Screen.FileDetail(only.id)) else model.showTab(HomeTab.FILES)
        }
    }

    /**
     * Opens one file of a container (ASiC-E, OFD or ZIP) on its own: it is stored as a file taken from [f], which
     * keeps the container and its signatures as they are, and its detail screen opens.
     */
    fun openEntry(f: StoredFile, entry: String) = run(tr(Res.string.step_open_member)) {
        val files = DocumentSigning.unzip(data(f.id))
        val bytes = files[entry] ?: files.entries.firstOrNull { it.key.endsWith("/$entry") }?.value
            ?: throw SigningException(tr(Res.string.msg_member_missing, entry))
        val name = OfficialBundles.decodeZipName(entry.substringAfterLast('/'))
        val stored = store(name, bytes, FileOrigin.EXTRACTED, f.source ?: f.name, parentId = f.id, archive = f.name)
        show(Screen.FileDetail(stored.id))
    }

    // ---------------------------------------------------------------- official document containers

    /** True when the ZIP [f] holds files of the official document exchange (.di, .sw, .si, .dm, .co). */
    private suspend fun hasExchangeFiles(f: StoredFile): Boolean = runCatching {
        DocumentSigning.unzip(data(f.id)).keys.any { OfficialBundles.isExchangeFile(OfficialBundles.decodeZipName(it)) }
    }.getOrDefault(false)

    private val mains = HashMap<String, Boolean>()

    /** True when [f] is an official document that can hold related files. */
    suspend fun isOfficialMain(f: StoredFile): Boolean = mains[f.id] ?: run {
        f.report?.format == DocumentFormat.XML && runCatching { OfficialBundles.isMain(f.name, data(f.id)) }.getOrDefault(false)
    }.also { mains[f.id] = it }

    /** The files in the container of the official document [main], its own and those [inherited] from what it was signed from. */
    fun members(main: StoredFile): List<StoredFile> = (files.value.filter { it.bundleOf == main.id } + inherited(main)).sortedBy { it.name }

    /**
     * A signed official document keeps the container of the document it was signed from: those members still count,
     * except the ones it holds a signed copy of. The original keeps its own container unchanged.
     */
    fun inherited(main: StoredFile, depth: Int = 0): List<StoredFile> {
        if (main.origin != FileOrigin.SIGNED || depth > 8) return emptyList()
        val parent = main.parentId?.let { file(it) }?.takeIf { it.id != main.id } ?: return emptyList()
        val own = files.value.filter { it.bundleOf == main.id }
        return (files.value.filter { it.bundleOf == parent.id } + inherited(parent, depth + 1))
            .filter { m -> own.none { it.parentId == m.id } }
    }

    /**
     * The files an online approval file (.si) in [bytes] signed, found in the vault by name or by content (its
     * SHA-256): for each name, the stored file with a digest the approval lists, else the latest one of that name.
     * Empty for any other file.
     */
    suspend fun relatedFor(bytes: ByteArray): Map<String, ByteArray> {
        val refs = runCatching { OfficialBundles.approvalReferences(bytes) }.getOrDefault(emptyList())
        if (refs.isEmpty()) return emptyMap()
        val out = HashMap<String, ByteArray>()
        for ((uri, group) in refs.groupBy { it.uri }) {
            val hashes = group.filter { it.algorithm == "SHA-256" }.map { DocCryptoUtil.hex(it.digest) }.toSet()
            val candidates = files.value.filter { it.name == uri || it.sha256 in hashes }.sortedByDescending { it.sha256 in hashes }
            var chosen: ByteArray? = null
            for (c in candidates) {
                val d = runCatching { data(c.id) }.getOrNull() ?: continue
                if (group.any { it.matches(d) }) { chosen = d; break }
                if (chosen == null && c.name == uri) chosen = d
            }
            chosen?.let { out[uri] = it }
        }
        return out
    }

    /** True when [f] is an online approval file (線上簽核, .si). */
    fun isApproval(f: StoredFile): Boolean = f.report?.format == DocumentFormat.XML &&
        (f.name.endsWith(".si", ignoreCase = true) || f.report.notes.any { n -> OFFICIAL_NOTES.any { n.startsWith(it) } && "線上簽核" in n })

    /** The start of the core note on an official document, in the app language and in Chinese (reports saved before). */
    private val OFFICIAL_NOTES: List<String>
        get() = listOf(CoreText.prefix("core_official_note"), CoreText.chinese("core_official_note").substringBefore("（"))

    /** True when [f] is a file of the official document exchange (公文, .sw, .si...), signed with an approval point. */
    fun isOfficialFile(f: StoredFile): Boolean = f.report?.format == DocumentFormat.XML &&
        (OfficialBundles.isExchangeFile(f.name) || f.report.notes.any { n -> OFFICIAL_NOTES.any { n.startsWith(it) } })

    /** What an approval point on [f] covers: the approval it is added to (null for a new one) and the case files. */
    class ApprovalCase(val main: StoredFile?, val approval: StoredFile?, val files: List<StoredFile>, val missing: List<String>)

    /**
     * The case of [f]: an official document (or a file in its container) takes the document and every file of its
     * container except the approval files, and the latest approval file in it; an approval file on its own takes
     * the files it names, found in the vault.
     */
    suspend fun approvalCase(f: StoredFile): ApprovalCase {
        val main = f.bundleOf?.let { file(it) } ?: f.takeIf { !isApproval(it) }
        if (main != null) {
            val members = members(main)
            val approvals = members.filter { isApproval(it) } + listOfNotNull(f.takeIf { isApproval(it) && it.bundleOf == main.id })
            val approval = approvals.distinctBy { it.id }.maxByOrNull { it.addedAt }
            return ApprovalCase(main, approval, listOf(main) + members.filter { !isApproval(it) }, emptyList())
        }
        val refs = OfficialBundles.approvalReferences(data(f.id)).map { it.uri }.distinct()
        val related = relatedFor(data(f.id))
        val found = refs.mapNotNull { uri -> files.value.firstOrNull { it.name == uri && related[uri]?.let { b -> DocCryptoUtil.hex(DocCrypto.digest("SHA-256", b)) } == it.sha256 } ?: files.value.firstOrNull { it.name == uri } }
        return ApprovalCase(null, f, found, refs.filter { r -> found.none { it.name == r } })
    }

    /**
     * One signing point of a container's online approval: the files it signed first ([files]), the ones an earlier
     * point already signed and this one signed again unchanged ([repeated]), names whose stored content differs
     * from what it signed ([changed]) and names not in the container ([missing]).
     */
    class ContainerPoint(
        val index: Int,
        val signer: String?,
        val action: String?,
        val time: Long?,
        val signature: diw.wallet.core.document.SignatureInfo?,
        val files: List<StoredFile>,
        val repeated: List<StoredFile>,
        val changed: List<String>,
        val missing: List<String>,
    ) {
        val title: String get() = tr(Res.string.approval_point_n, index + 1) + (signer?.let { tr(Res.string.colon_value, it) } ?: "") + (action?.let { tr(Res.string.parenthesized, it) } ?: "")
    }

    /** A container laid out by the signing points of its online approval [approval]; [others] are files it does not list. */
    class ContainerLayout(val approval: StoredFile, val points: List<ContainerPoint>, val others: List<StoredFile>) {
        val missing: Int get() = points.flatMap { it.missing }.distinct().size
        val changed: Int get() = points.flatMap { it.changed }.distinct().size
    }

    /**
     * The container of [main] in two levels, by the signing points of the approval file in it with the most points:
     * each file goes under the first point whose signature covers its content. Null when the container holds no
     * online approval listing files.
     */
    suspend fun containerLayout(main: StoredFile): ContainerLayout? = withContext(Dispatchers.Default) {
        val all = (listOf(main) + members(main)).distinctBy { it.id }
        val approvals = all.filter { isApproval(it) }
        val parsed = approvals.mapNotNull { a ->
            runCatching { OfficialBundles.approvalPoints(data(a.id)) }.getOrNull()?.takeIf { p -> p.any { it.references.isNotEmpty() } }?.let { a to it }
        }
        val (approval, points) = parsed.maxWithOrNull(compareBy({ it.second.size }, { it.first.addedAt })) ?: return@withContext null
        val content = all.filter { !isApproval(it) }
        val cache = HashMap<String, ByteArray>()
        suspend fun covers(f: StoredFile, refs: List<diw.wallet.core.document.official.ApprovalReference>): Boolean = refs.any { r ->
            if (r.algorithm == "SHA-256") DocCryptoUtil.hex(r.digest) == f.sha256
            else r.matches(cache.getOrPut(f.id) { runCatching { data(f.id) }.getOrDefault(ByteArray(0)) })
        }
        val placed = HashSet<String>()
        // The approval's check lists one signature per signed point, in order.
        var signedBefore = 0
        val out = points.map { p ->
            val first = ArrayList<StoredFile>()
            val again = ArrayList<StoredFile>()
            val changed = ArrayList<String>()
            val missing = ArrayList<String>()
            for (name in p.names) {
                val refs = p.references.filter { it.uri == name }
                val match = content.filter { covers(it, refs) }.let { m -> m.firstOrNull { it.name == name } ?: m.firstOrNull() }
                when {
                    match != null -> if (placed.add(match.id)) first.add(match) else again.add(match)
                    content.any { it.name == name } -> changed.add(name)
                    else -> missing.add(name)
                }
            }
            ContainerPoint(
                index = p.index, signer = p.signer, action = p.action,
                time = ApprovalPoint.parseRocTime(p.time)?.epochSeconds,
                signature = if (p.signed) approval.report?.signatures?.getOrNull(signedBefore++) else null,
                files = first, repeated = again, changed = changed, missing = missing,
            )
        }
        ContainerLayout(approval, out, content.filter { it.id !in placed } + approvals.filter { it.id != approval.id })
    }

    /**
     * How a file the document declares stands: [file] in the container with that name, null when none is; then
     * [elsewhere] is a file of that name in another place of the wallet, which may belong to another document.
     */
    class DeclaredStatus(val declared: DeclaredFile, val file: StoredFile?, val elsewhere: StoredFile?)

    /**
     * What the official document says about the files that travel with it, compared with its container: the declared
     * attachments, the container's files it does not mention ([extra]), the PDFs to read it by ([readable]), the
     * recipients its exchange form lists, the message sent with it, and stored documents with the same number.
     */
    class OfficialFiles(
        val attachments: List<DeclaredStatus>,
        val extra: List<StoredFile>,
        val readable: List<StoredFile>,
        /** The declared exchange form when it is not in the container. */
        val missingForm: String?,
        val recipients: List<OfficialEntry.Field>,
        val message: OfficialMessage?,
        /** The declared message form when it is not in the container: it may say the document was sent by mistake. */
        val missingMessage: String?,
        val attachmentsElsewhere: Boolean,
        val sameNumber: List<StoredFile>,
    ) {
        val missing: List<DeclaredStatus> get() = attachments.filter { it.file == null }
        val isEmpty: Boolean
            get() = attachments.isEmpty() && readable.isEmpty() && missingForm == null && recipients.isEmpty() && message == null && missingMessage == null && !attachmentsElsewhere && sameNumber.isEmpty()
    }

    /** What the official document [main] says about its files; null when it cannot be read as one. */
    suspend fun officialFiles(main: StoredFile): OfficialFiles? = withContext(Dispatchers.Default) {
        val bytes = runCatching { data(main.id) }.getOrNull() ?: return@withContext null
        val doc = OfficialDocuments.parse(bytes) ?: return@withContext null
        val members = members(main).distinctBy { it.id }
        val declared = OfficialBundles.declared(bytes)
        fun find(d: DeclaredFile): StoredFile? = members.firstOrNull { d.names(it.name) }
        val attachments = declared.filter { it.role == DeclaredRole.ATTACHMENT }.map { d ->
            val here = find(d)
            DeclaredStatus(d, here, if (here != null) null else files.value.firstOrNull { it.id != main.id && it.nationalId == null && d.names(it.name) })
        }
        val declaredForm = declared.firstOrNull { it.role == DeclaredRole.EXCHANGE_FORM }
        // The form the document names, else the only one in the container.
        val forms = members.filter { it.name.endsWith(".sw", ignoreCase = true) }
        val form = declaredForm?.let { find(it) } ?: forms.singleOrNull().takeIf { declaredForm == null }
        val formBytes = form?.let { runCatching { data(it.id) }.getOrNull() }
        val recipients = formBytes?.takeIf { doc.recipientsByForm }?.let { OfficialDocuments.parse(it) }?.takeIf { it.kind == "交換表單" }
            ?.sections.orEmpty().flatMap { it.entries }.filterIsInstance<OfficialEntry.Field>()
        // The message form the document names decides; another one is only heard while that one is missing, or when
        // the document names none, and then a warning counts before "sent again unchanged".
        suspend fun messageOf(m: StoredFile) = runCatching { OfficialDocuments.parse(data(m.id))?.message }.getOrNull()
        val declaredMessage = declared.firstOrNull { it.role == DeclaredRole.MESSAGE }
        val messageFile = declaredMessage?.let { find(it) }
        val missingMessage = declaredMessage?.name?.takeIf { messageFile == null }
        val message = if (messageFile != null) messageOf(messageFile) else {
            val others = members.filter { it.name.endsWith(".dm", ignoreCase = true) }.mapNotNull { messageOf(it) }
            others.firstOrNull { it != OfficialMessage.RESENT_UNCHANGED } ?: others.firstOrNull().takeIf { missingMessage == null }
        }
        val merged = OfficialBundles.mergedFiles(bytes) + formBytes?.let { OfficialBundles.mergedFiles(it) }.orEmpty()
        val listed = attachments.mapNotNull { it.file?.id }.toSet()
        val readable = members.filter { m -> m.id !in listed && (OfficialBundles.isRendering(main.name, m.name) || merged.any { it.equals(m.name, ignoreCase = true) }) }
        val extra = if (attachments.isEmpty()) emptyList()
        else members.filter { m -> m.id !in listed && m !in readable && !OfficialBundles.isExchangeFile(m.name) }
        val number = OfficialDocuments.numberOf(bytes)
        val same = if (number == null) emptyList() else files.value.filter { f ->
            f.id != main.id && f.sha256 != main.sha256 && f.parentId != main.id && f.id != main.parentId && isOfficialMain(f) && numberOf(f) == number
        }
        OfficialFiles(
            attachments, extra, readable, declaredForm?.name?.takeIf { form == null && doc.recipientsByForm }, recipients, message, missingMessage, doc.attachmentsElsewhere, same,
        )
    }

    private val declarations = HashMap<String, List<DeclaredFile>>()

    /** The files the official document [main] declares, kept since a stored file never changes. */
    private suspend fun declaredBy(main: StoredFile): List<DeclaredFile> =
        declarations[main.id] ?: runCatching { OfficialBundles.declared(data(main.id)) }.getOrDefault(emptyList()).also { declarations[main.id] = it }

    /**
     * The stored official document that still misses the most of [incoming] by the names it declares (the latest one
     * when several do), for files that come in after their document; null when none declares any of them.
     */
    private suspend fun awaiting(incoming: List<StoredFile>): StoredFile? =
        files.value.filter { it.bundleOf == null && isOfficialMain(it) }.map { m ->
            val here = members(m)
            val open = declaredBy(m).filter { d -> here.none { d.names(it.name) } }
            m to incoming.count { f -> open.any { it.names(f.name) } }
        }.filter { it.second > 0 }.maxWithOrNull(compareBy({ it.second }, { it.first.addedAt }))?.first

    /** The stored official documents that declare a file called [name] and do not have one. */
    private suspend fun waitingFor(name: String): List<StoredFile> = files.value.filter { m ->
        m.bundleOf == null && isOfficialMain(m) && declaredBy(m).any { it.names(name) } && members(m).none { it.name.equals(name, ignoreCase = true) }
    }

    private val numbers = HashMap<String, Pair<String, String>?>()

    private suspend fun numberOf(f: StoredFile): Pair<String, String>? {
        if (f.id !in numbers) numbers[f.id] = runCatching { OfficialDocuments.numberOf(data(f.id)) }.getOrNull()
        return numbers[f.id]
    }

    /** Re-checks the approval files in the container of [main] (after files joined it). */
    private suspend fun recheckApprovals(main: StoredFile) {
        members(main).filter { isApproval(it) }.forEach { runCatching { refreshed(it) } }
    }

    /**
     * After files came in together: when an official document is among them, opens the confirmation of which of the
     * other files go into its container. False when there is nothing to confirm.
     */
    private suspend fun proposeBundles(stored: List<StoredFile>): Boolean {
        val incoming = stored.distinctBy { it.id }
        // The online approvals that came in decide their containers first: the files each signed join it at once.
        val made = placeByApprovals(incoming)
        if (made.isNotEmpty()) {
            val mains = made.keys.mapNotNull { file(it) }
            mains.forEach { recheckApprovals(it) }
            confirmAfterApprovals(incoming, mains, made.values.sum())
            return true
        }
        // Files saved earlier that an online approval ties to these: an approval that came in brings the files it
        // names, and an approval saved earlier that names a file that came in joins with its files.
        val pool = files.value.filter { it.bundleOf == null && it.nationalId == null && incoming.none { s -> s.id == it.id } }
        val incomingApprovals = approvalsAmong(incoming)
        val savedApprovals = approvalsAmong(pool.filter { isApproval(it) }).filter { a -> incoming.any { a.lists(it.name, data(it.id)) == true } }
        // Files saved earlier that a document that came in declares by name are offered with it.
        val declared = incoming.filter { it.bundleOf == null && isOfficialMain(it) }.flatMap { declaredBy(it) }
        val linked = (incomingApprovals + savedApprovals).let { approvals ->
            val names = approvals.flatMap { it.names }.toSet()
            pool.filter { p ->
                (isApproval(p) && savedApprovals.any { it.name == p.name }) || declared.any { it.names(p.name) } ||
                    (p.name in names && approvals.any { it.lists(p.name, data(p.id)) == true })
            }
        }
        val distinct = incoming + linked
        val docs = distinct.filter { it.bundleOf == null && isOfficialMain(it) }
        val others = distinct.filter { it.bundleOf == null && it !in docs }
        if (docs.isEmpty() && others.isNotEmpty()) {
            // The approval names files already in a container, or a stored document declares the new files: offer
            // them to that container.
            val home = incomingApprovals.firstNotNullOfOrNull { a ->
                files.value.firstOrNull { m -> m.bundleOf != null && m.name in a.names && a.lists(m.name, data(m.id)) == true }?.bundleOf?.let { file(it) }
            } ?: awaiting(others) ?: return false
            show(Screen.OfficialBundle(home.id, others.map { it.id }, emptyList()))
            return true
        }
        if (docs.isEmpty() || others.isEmpty()) return false
        // An online approval that signed several documents (a case's incoming letter, drafts and their versions) puts
        // them in one container: the first document it lists holds it, the others are offered as its members.
        val approvals = incomingApprovals + savedApprovals
        val approved = approvals.flatMap { a ->
            a.names.mapNotNull { n -> docs.firstOrNull { it.name == n && a.lists(it.name, data(it.id)) == true } }
        }.distinctBy { it.id }
        val main = approved.firstOrNull { d -> files.value.any { it.bundleOf == d.id } } ?: approved.firstOrNull() ?: docs.first()
        // A document that already holds the container of its own case stays out of this one.
        val (settled, grouped) = approved.filter { it != main }.partition { members(it).isNotEmpty() }
        // Next to approved cases, another document is asked about only when a file looks like its own.
        val rest = docs.filter { it != main && it !in grouped && it !in settled && (approvals.isEmpty() || wants(it, others)) }
        show(Screen.OfficialBundle(main.id, (grouped + others).map { it.id }, rest.map { it.id }))
        return true
    }

    /**
     * After the approvals among [incoming] made or filled the containers of [mains] with [placed] files, opens the
     * confirmation of what is left: first the containers it may belong to, then the other documents that came in
     * with files of their own, each in turn. With nothing left to place, the first container opens.
     */
    private suspend fun confirmAfterApprovals(incoming: List<StoredFile>, mains: List<StoredFile>, placed: Int) {
        val loose = incoming.mapNotNull { file(it.id) }.filter { f -> f.bundleOf == null && f.nationalId == null && mains.none { it.id == f.id } }
        // Documents that came in again and have a container from before take files; they do not go into another one.
        val (holders, left) = loose.partition { isOfficialMain(it) && members(it).isNotEmpty() }
        val (documents, others) = left.partition { isOfficialMain(it) }
        // A single container is asked about whatever is left; several containers and the other documents only when a
        // file looks like theirs, and files that look like nobody's are offered to the first container.
        val containers = (mains + holders).let { all -> if (all.size == 1) all else all.filter { wants(it, left) } }
        val asked = if (left.isEmpty()) emptyList()
        else (containers + documents.filter { wants(it, others) }).ifEmpty { if (others.isEmpty()) emptyList() else mains.take(1) }
        model.message.value = when {
            mains.size == 1 && asked.isEmpty() -> tr(Res.string.msg_container_made, placed)
            mains.size == 1 -> tr(Res.string.msg_container_partial, placed, left.size)
            asked.isEmpty() -> tr(Res.string.msg_containers_made, mains.size, placed)
            else -> tr(Res.string.msg_containers_partial, mains.size, placed, left.size)
        }
        val first = asked.firstOrNull()
        if (first == null) show(Screen.FileDetail(mains.first().id))
        else show(Screen.OfficialBundle(first.id, (if (first in documents) others else left).map { it.id }, asked.drop(1).map { it.id }))
    }

    /** Whether any of [files] is suggested for the container of [main]. */
    private suspend fun wants(main: StoredFile, files: List<StoredFile>): Boolean =
        files.isNotEmpty() && bundleCandidates(main, files.map { it.id }).any { it.match.suggested }

    /**
     * Builds a container from each online approval among [incoming], the one that lists the most files first: the
     * first official document it lists (with the content it signed) holds the container, and the approval and every
     * other file it signed (by name and digest, among the files that came in and those saved outside a container)
     * join it without asking, since the approval's signatures name them. Approvals of the same document share its
     * container; a file that approvals of two cases signed gets a record in each. Returns how many files joined each
     * container, by the id of its document; approvals that list no official document that is here are left alone.
     */
    private suspend fun placeByApprovals(incoming: List<StoredFile>): Map<String, Int> {
        val approvals = incoming.filter { isApproval(it) && it.bundleOf == null }.mapNotNull { f ->
            runCatching { ApprovalFile.of(f.name, data(f.id)) }.getOrNull()?.let { f to it }
        }.sortedByDescending { it.second.references.size }
        val made = LinkedHashMap<String, Int>()
        for ((siFile, si) in approvals) {
            val pool = (incoming.mapNotNull { file(it.id) } + files.value.filter { it.bundleOf == null && it.nationalId == null })
                .distinctBy { it.id }.filter { it.id != siFile.id }
            // Of files with the same content: the name it signed, then what came with it, from its own folder, still free.
            fun beside(f: StoredFile): Boolean = f.archive == siFile.archive || siFile.archive?.let { a -> f.archive?.startsWith("$a/") } == true
            val found = LinkedHashMap<String, StoredFile>()
            for (name in si.names) {
                val refs = si.references.filter { it.uri == name }
                val own = ownName(name)
                pool.filter { c -> refs.any { r -> if (r.algorithm == "SHA-256") DocCryptoUtil.hex(r.digest) == c.sha256 else r.matches(data(c.id)) } }
                    .minWithOrNull(compareBy<StoredFile>({ it.name != own }, { c -> incoming.none { it.id == c.id } }, { !beside(it) }, { it.bundleOf != null }))
                    ?.let { hit -> if (found.values.none { it.id == hit.id }) found[name] = hit }
            }
            val main = containerOf(found.values.filter { isOfficialMain(it) }, made.keys) ?: continue
            var placed = 0
            for ((name, f) in found.toList() + (siFile.name to siFile)) {
                val latest = file(f.id) ?: continue
                when {
                    latest.id == main.id || latest.bundleOf == main.id -> continue
                    // Taken by another case of this import, as its document or one of its files.
                    latest.id in made || latest.bundleOf in made -> {
                        val copy = store(ownName(name), data(latest.id), latest.origin, latest.source, archive = siFile.archive, separate = true)
                        save(copy.copy(bundleOf = main.id))
                    }
                    latest.bundleOf != null -> continue
                    else -> save(latest.copy(bundleOf = main.id))
                }
                placed++
            }
            made[main.id] = (made[main.id] ?: 0) + placed
        }
        return made
    }

    /** The file name in a reference of an approval, which may give the folder of the file too. */
    private fun ownName(reference: String): String = reference.substringAfterLast('\\').substringAfterLast('/')

    /**
     * Which of the [documents] an approval lists, in its order, holds its container: one that already holds a
     * container from before; else the first, also when another approval of this import ([made]) gave it one; else the
     * first that is free. When all are files of containers, the document of the first one's container.
     */
    private fun containerOf(documents: List<StoredFile>, made: Set<String>): StoredFile? {
        fun holds(d: StoredFile) = files.value.any { it.bundleOf == d.id }
        return documents.firstOrNull { it.id !in made && holds(it) }
            ?: documents.firstOrNull()?.takeIf { it.id in made }
            ?: documents.firstOrNull { it.bundleOf == null && it.id !in made }
            ?: documents.firstOrNull()?.let { d -> d.bundleOf?.let { file(it) } ?: d }
    }

    /** The online approval files (.si) among [files], with the files their signatures cover. */
    private suspend fun approvalsAmong(files: List<StoredFile>): List<ApprovalFile> = files.mapNotNull { f ->
        if (f.report?.format != DocumentFormat.XML) null else runCatching { ApprovalFile.of(f.name, data(f.id)) }.getOrNull()
    }

    /** A file that may go into the container of [main], with the hints for and against it. */
    class BundleCandidate(val file: StoredFile, val match: BundleMatch)

    /**
     * Files that may go into the container of [main]: [only] when given (files that just came in), else every file
     * outside a container that is not an official document itself. Suggested files come first.
     */
    suspend fun bundleCandidates(main: StoredFile, only: List<String>?): List<BundleCandidate> = withContext(Dispatchers.Default) {
        val mainBytes = data(main.id)
        val pool = (only?.mapNotNull { file(it) } ?: files.value).filter { it.id != main.id && it.bundleOf == null && it.nationalId == null }
            // Content the document already has under the same name was stored for another document.
            .filter { f -> members(main).none { it.sha256 == f.sha256 && it.name.equals(f.name, ignoreCase = true) } }
        // Approvals that came with the files or are already in the container.
        val approvals = approvalsAmong(pool + members(main))
        val declared = declaredBy(main)
        val here = pool + members(main)
        val neighbours = files.value.filter { it.id != main.id && it.archive != null && isOfficialMain(it) }
        pool.filter { !isOfficialMain(it) || only != null }.map { f ->
            val bytes = runCatching { data(f.id) }.getOrDefault(ByteArray(0))
            val match = OfficialBundles.match(main.name, mainBytes, f.name, bytes, approvals)
            // Of two files with one name, the one from the document's own archive and folder is the likely one.
            val twin = main.archive != null && f.archive != main.archive && pool.any { it.id != f.id && it.name.equals(f.name, ignoreCase = true) && it.archive == main.archive }
            // Forms of two documents can list the same recipient; the one the document names is its own.
            val ext = f.name.substringAfterLast('.', "").lowercase()
            val other = if (ext != "sw" && ext != "dm" || declared.any { it.names(f.name) }) null
            else declared.firstOrNull { d -> d.name.endsWith(".$ext", ignoreCase = true) && here.any { d.names(it.name) } }?.name
            // A file next to another document that names it, in the archive both came in, is that document's.
            val foreign = approvals.isEmpty() && f.archive != null && f.archive != main.archive && neighbours.any { n -> n.archive == f.archive && declaredBy(n).any { it.names(f.name) } }
            val against = listOfNotNull(
                if (foreign) BundleEvidence(tr(Res.string.files_pick_foreign), false) else null,
                if (twin) BundleEvidence(tr(Res.string.files_pick_twin), false) else null,
                other?.let { BundleEvidence(tr(Res.string.files_pick_other, it), false) },
            )
            BundleCandidate(f, if (against.isEmpty()) match else BundleMatch(match.evidence + against))
        }.sortedWith(compareByDescending<BundleCandidate> { it.match.suggested }.thenByDescending { it.match.supported }.thenBy { it.file.name })
    }

    /**
     * Puts [ids] into the container of [main] after the holder confirmed them, then goes on with the next document
     * of the same import, if any.
     */
    fun confirmBundle(main: StoredFile, ids: Collection<String>, only: List<String>?, next: List<String>) = run(tr(Res.string.step_put_container)) {
        ids.mapNotNull { file(it) }.forEach { save(it.copy(bundleOf = main.id)) }
        if (ids.isNotEmpty()) model.message.value = tr(Res.string.msg_put_container, ids.size, main.name)
        recheckApprovals(main)
        val waiting = next.mapNotNull { file(it) }.filter { it.bundleOf == null }
        val following = waiting.firstOrNull()
        // The documents that wait for their own turn are only offered to a container that is already there.
        val offerWaiting = following != null && members(following).isNotEmpty()
        val left = only?.filter { id -> id !in ids && id != following?.id && file(id)?.bundleOf == null && (offerWaiting || waiting.none { it.id == id }) }
        if (following != null && left?.isEmpty() != true) {
            show(Screen.OfficialBundle(following.id, left, waiting.drop(1).map { it.id }))
        } else {
            show(Screen.FileDetail(main.id))
        }
    }

    /** Takes [member] out of its container; it is listed on its own again. */
    fun leaveBundle(member: StoredFile) = run(tr(Res.string.step_move_out)) {
        save(member.copy(bundleOf = null))
        model.message.value = tr(Res.string.msg_moved_out, member.name)
    }

    /** Picks related files from the device for the container of [main]; the holder confirms them next. */
    fun importIntoBundle(main: StoredFile) = run(tr(Res.string.step_read_check)) {
        val picked = model.platform.pickFiles()
        if (picked.isEmpty()) return@run
        val stored = ingestAll(picked, listOf(main))
        if (skipped.isNotEmpty()) model.message.value = skippedText().trimStart('；', ';', ' ')
        show(Screen.OfficialBundle(main.id, stored.filter { it.id != main.id }.map { it.id }.distinct(), emptyList()))
    }

    // ---------------------------------------------------------------- periods

    /**
     * Reads the period a MyData file covers ("113 年度" for income records) and puts it in the file's name, so files
     * of several years stand apart; files it cannot read (still locked) are returned as they are.
     */
    private suspend fun annotatePeriod(f: StoredFile, known: String? = null): StoredFile {
        if (f.period != null || !MyDataFiles.isMyData(f.source)) return f
        val text = known ?: runCatching { sourceText(f) }.getOrNull() ?: return f
        val period = periodOf(text) ?: return f
        val dot = f.name.lastIndexOf('.')
        val name = if (period in f.name) f.name else if (dot > 0) f.name.substring(0, dot) + "（$period）" + f.name.substring(dot) else "${f.name}（$period）"
        return f.copy(period = period, name = name).also { save(it) }
    }

    private fun periodOf(text: String): String? {
        val t = MyDataText.halfWidth(text)
        Regex("所得年度\\s*:?\\s*(\\d{2,4})").find(t)?.let { return it.groupValues[1] + " 年度" }
        Regex("(?<!\\d)(\\d{2,3})\\s*年度").find(t)?.let { return it.groupValues[1] + " 年度" }
        return null
    }

    /** The MyData item a source site downloads, by its name; null for the generic sign-in page. */
    private fun myDataItemOf(site: DocumentSource): MyDataItem? =
        if (site.nationalId) MyDataFiles.recognize("idPhotoRev") else if (site.id == "mydata") null else MyDataFiles.recognize(site.url) ?: MyDataItem(site.name)

    /**
     * The files of the archive [f] as stored (new or already there), and how many were new. A file of a MyData
     * archive is named after its item (MyData's own file names are opaque numbers and may carry the holder's name)
     * and has the archive's short source; once every file is stored the MyData archive itself is removed, keeping
     * only its name on the files.
     */
    private suspend fun extractNow(f: StoredFile, unpackOfficial: Boolean = false): Pair<List<StoredFile>, Int> {
        val all = DocumentSigning.unzip(data(f.id)).filter { !it.key.endsWith("/") }
        val entries = all.filter { it.value.isNotEmpty() }
        skipped.addAll((all.keys - entries.keys).map { OfficialBundles.decodeZipName(it.substringAfterLast('/')) })
        val myData = MyDataFiles.isMyData(f.source) || MyDataFiles.recognize(f.name) != null
        val replaces = myData || unpackOfficial
        val byName = f.source?.endsWith(MyDataFiles.BY_NAME) == true
        val stored = ArrayList<StoredFile>()
        val used = HashMap<String, Int>()
        // The official documents by their folder in the archive.
        val homes = ArrayList<Pair<String, StoredFile>>()
        var added = 0
        // Official documents first, so the files that belong to them are stored for them.
        val ordered = if (unpackOfficial) entries.entries.sortedBy { (path, bytes) -> !OfficialBundles.isMain(OfficialBundles.decodeZipName(path), bytes) } else entries.entries.toList()
        for ((path, bytes) in ordered) {
            val before = files.value.size
            val original = OfficialBundles.decodeZipName(path.substringAfterLast('/'))
            val own = MyDataFiles.recognize(original)
            val item = own ?: MyDataFiles.recognize(f.name) ?: f.source?.let { MyDataFiles.recognize(it) }
            val name = if (myData && own == null && item != null) {
                val ext = original.substringAfterLast('.', "").let { if (it.isEmpty()) "" else ".$it" }
                val n = (used[ext] ?: 0) + 1
                used[ext] = n
                item.title + (if (n > 1) "-$n" else "") + ext
            } else original
            val label = if (myData) MyDataFiles.label(item, byName) else f.source
            // The folder stays on record: an archive of several documents may use one file name in each folder.
            val folder = path.substringBeforeLast('/', "").takeIf { unpackOfficial && it.isNotEmpty() }?.let { "/" + OfficialBundles.decodeZipName(it) } ?: ""
            val parent = if (replaces) null else f.id
            val s = if (unpackOfficial) storeRelated(name, bytes, FileOrigin.EXTRACTED, label, nearest(homes, folder), parent, f.name + folder)
            else store(name, bytes, FileOrigin.EXTRACTED, label, parentId = parent, archive = f.name)
            if (unpackOfficial && isOfficialMain(s)) homes.add(folder to s)
            stored.add(if (myData) annotatePeriod(s) else s)
            if (files.value.size > before) added++
        }
        if (replaces && stored.size == entries.size && stored.isNotEmpty()) remove(f)
        return stored to added
    }

    /** The documents of [homes] a file in [folder] can belong to: those in its folder, else in the closest one above, else all. */
    private fun nearest(homes: List<Pair<String, StoredFile>>, folder: String): List<StoredFile> {
        var at = folder
        while (true) {
            homes.filter { it.first == at }.ifEmpty { null }?.let { found -> return found.map { it.second } }
            if (at.isEmpty()) return homes.map { it.second }
            at = at.substringBeforeLast('/', "")
        }
    }

    private suspend fun remove(f: StoredFile) {
        Blobs.delete(model.storage.getTable(dataTable), f.id)
        model.storage.getTable(metaTable).delete(f.id)
        files.value = files.value.filter { it.id != f.id }
        previews.value = previews.value - f.id
    }

    /** A download from a source site in the app. */
    fun importDownload(picked: PickedFile, src: DocumentSource) = run(tr(Res.string.step_save_download)) {
        receive(picked, FileOrigin.DOWNLOADED, src.name, src)
    }

    fun timestamper(): Timestamper = TsaClient(model.signedDataHttp, TsaServices.byId(model.settings.tsaId).url)

    /** Gets an RFC 3161 time stamp over the file from the chosen authority (only the hash is sent). */
    fun addTimestamp(f: StoredFile) = run(tr(Res.string.step_get_timestamp)) { addTimestampNow(f) }

    private suspend fun addTimestampNow(f: StoredFile) {
        val data = data(f.id)
        val token = timestamper().timestamp(data)
        val info = DocumentInspector.verifyTimestamp(token, data, trustSource)
        // The authority's revocation data is kept with the stamp, so it can be checked after its certificate expires.
        val validation = if (model.settings.timestampRevocation) timestampValidation(token) else null
        val stamp = StoredTimestamp(token.toBase64(), info.time, info.tsa, info.trusted, validation)
        save((file(f.id) ?: f).let { it.copy(timestamps = it.timestamps + stamp) })
        model.message.value = (if (info.trusted) tr(Res.string.msg_timestamped, info.tsa ?: tr(Res.string.tsa_fallback)) else tr(Res.string.msg_timestamped_untrusted)) +
            (validation?.let { tr(Res.string.sep_semicolon) + it.summary() } ?: "")
    }

    /** Revocation data of the authority of [token]; null when nothing could be fetched at all. */
    private suspend fun timestampValidation(token: ByteArray): ValidationData? = runCatching {
        DocumentSigning.timestampValidation(token, revocationFetch, trustSource.knownCertificates())
    }.getOrNull()

    /** Fetches OCSP responses, CRLs and issuer certificates for long-term signatures and time stamps. */
    val revocationFetch: HttpFetch by lazy { SignedDataFetch(model.signedDataHttp) }

    /** Fetches the authority's revocation data for a stamp made before it was kept, or again. */
    fun refreshTimestampValidation(f: StoredFile, index: Int) = run(tr(Res.string.step_tsa_revocation)) {
        val t = f.timestamps.getOrNull(index) ?: return@run
        val v = timestampValidation(t.token.fromBase64()) ?: throw SigningException(tr(Res.string.msg_no_revocation))
        val latest = file(f.id) ?: f
        save(latest.copy(timestamps = latest.timestamps.mapIndexed { i, s -> if (i == index) s.copy(validation = v) else s }))
        model.message.value = v.summary()
    }

    /** Removes the time stamp at [index] of [f] (a stamp made without revocation data can be replaced by a new one). */
    fun removeTimestamp(f: StoredFile, index: Int) = run(tr(Res.string.step_remove_timestamp)) {
        val latest = file(f.id) ?: return@run
        if (index !in latest.timestamps.indices) return@run
        save(latest.copy(timestamps = latest.timestamps.filterIndexed { i, _ -> i != index }))
        model.message.value = tr(Res.string.msg_timestamp_removed)
    }

    /**
     * Chains and revocation data of every signature in [f] (the signer's chain and its signature time stamp's), OCSP
     * first; null when the file has no signature with a certificate.
     */
    private suspend fun signatureValidationOf(f: StoredFile): ValidationData? {
        val sigs = f.report?.signatures.orEmpty()
        val known = trustSource.knownCertificates()
        var out: ValidationData? = null
        for (s in sigs) {
            val chains = listOf(s.chain, s.timestamp?.chain.orEmpty())
            for (c in chains) {
                val der = c.mapNotNull { runCatching { it.der.fromBase64() }.getOrNull() }
                if (der.isEmpty()) continue
                val v = DocumentSigning.collectValidation(der, revocationFetch, known)
                out = out?.plus(v) ?: v
            }
        }
        return out
    }

    /** Collects and stores the revocation data of the signatures in the file [id]; null when it has none. */
    private suspend fun storeSignatureValidation(id: String): ValidationData? {
        val f = file(id) ?: return null
        val v = signatureValidationOf(f) ?: return null
        patch(id) { it.copy(signatureValidation = v) } ?: return null
        return v
    }

    /** Fetches and keeps the revocation data of the signatures in [f] (OCSP first, else CRL). */
    fun collectSignatureValidation(f: StoredFile) = run(tr(Res.string.step_signature_revocation)) {
        val v = storeSignatureValidation(f.id) ?: throw SigningException(tr(Res.string.msg_no_revocable))
        model.message.value = v.summary()
    }

    /**
     * Fetches and keeps revocation data for every file in the container of [main] that has signatures, and for their
     * time stamps that were made without it.
     */
    fun collectContainerValidation(main: StoredFile) = run(tr(Res.string.files_container_revocation)) {
        val all = (listOf(main) + members(main)).distinctBy { it.id }
        var done = 0
        var bad = 0
        all.forEachIndexed { i, m ->
            busy.value = tr(Res.string.step_container_revocation_n, i + 1, all.size)
            storeSignatureValidation(m.id)?.let { done++; if (!it.allGood) bad++ }
            val latest = file(m.id) ?: return@forEachIndexed
            if (latest.timestamps.any { it.validation == null }) {
                val stamps = latest.timestamps.map { t -> if (t.validation != null) t else t.copy(validation = timestampValidation(t.token.fromBase64())) }
                save(latest.copy(timestamps = stamps))
            }
        }
        model.message.value = if (done == 0) tr(Res.string.msg_container_no_signed) else tr(Res.string.msg_container_revocation_done, done) + if (bad > 0) tr(Res.string.msg_container_revocation_bad, bad) else ""
    }

    // ---------------------------------------------------------------- OpenCerts

    /** What the OpenCerts certificate [f] shows; null when the file is not one. */
    suspend fun openCertView(f: StoredFile): OpenCertView? = withContext(Dispatchers.Default) {
        runCatching { OpenAttestationDocument.parse(data(f.id))?.view() }.getOrNull()
    }

    /** The page that shows [f] with the issuer's own renderer; null when the certificate has no https renderer. */
    suspend fun openCertRendererPage(f: StoredFile): String? = withContext(Dispatchers.Default) {
        runCatching { OpenAttestationDocument.parse(data(f.id))?.let { OpenCertRenderer.hostPage(it) } }.getOrNull()
    }

    /** The page that shows [f] without the network (built-in demo templates, or the wallet's own layout). */
    suspend fun openCertOfflinePage(f: StoredFile): OpenCertOffline.Page? = withContext(Dispatchers.Default) {
        runCatching { OpenAttestationDocument.parse(data(f.id))?.let { OpenCertOffline.page(it) } }.getOrNull()
    }

    /**
     * Checks online whether the issuer published the certificate [f] and has not revoked it, and whether the issuer's
     * identity holds. Without [force] a result younger than [OPENCERT_RECHECK_SECONDS] is kept. When nothing can be
     * queried (offline), the last meaningful result stays; the return value is false then.
     */
    suspend fun verifyOpenCertNow(f: StoredFile, force: Boolean): Boolean {
        val previous = (file(f.id) ?: f).report?.openCert?.online
        val now = Clock.System.now().epochSeconds
        if (!force && previous != null && now - previous.checkedAt < OPENCERT_RECHECK_SECONDS) return true
        val doc = OpenAttestationDocument.parse(data(f.id)) ?: return false
        val result = OpenAttestationOnline(model.http).verify(doc)
        val unreachable = result.issuance == Check.NOT_CHECKED && result.identity == Check.NOT_CHECKED
        val meaningful = previous != null && (previous.issuance != Check.NOT_CHECKED || previous.identity != Check.NOT_CHECKED)
        if (unreachable && meaningful) return false
        val current = file(f.id) ?: return false
        val report = current.report ?: return false
        val info = report.openCert ?: return false
        save(current.copy(report = report.copy(openCert = info.copy(online = result))))
        return !unreachable
    }

    fun recheckOpenCert(f: StoredFile) = run(tr(Res.string.step_oa_check)) {
        if (!verifyOpenCertNow(f, force = true)) model.message.value = tr(Res.string.msg_oa_offline)
    }

    /** Stores an attachment of the certificate [f] as its own file in the vault. */
    fun storeOpenCertAttachment(f: StoredFile, a: OaAttachment) = run(tr(Res.string.step_save_attachment)) {
        val known = files.value.size
        val stored = store(a.name, a.bytes, FileOrigin.EXTRACTED, source = tr(Res.string.oa_attachment_source), parentId = f.id, archive = f.name)
        model.message.value = if (files.value.size == known) tr(Res.string.msg_attachment_saved) else tr(Res.string.msg_saved_name, stored.name)
        show(Screen.FileDetail(stored.id))
    }

    fun exportOpenCertAttachment(a: OaAttachment, share: Boolean = false) = run(if (share) tr(Res.string.step_share_attachment) else tr(Res.string.step_export_attachment)) {
        deliver(a.name, a.type ?: "application/octet-stream", a.bytes, share)
    }

    fun export(f: StoredFile, share: Boolean = false) = run(if (share) tr(Res.string.step_share_file) else tr(Res.string.step_export_file)) {
        deliver(f.name, f.mediaType, data(f.id), share)
    }

    /**
     * Saves a travel document picture: a JPEG as the chip stores it; a JPEG 2000 as PNG (few apps open JPEG 2000)
     * unless [original] asks for the chip's own bytes. Named by its place on the chip, never by the holder.
     */
    fun exportPicture(picture: PassportPicture, number: Int, original: Boolean = false) = run(tr(Res.string.step_export_file)) {
        val img = picture.image
        val jp2 = img.mediaType == "image/jp2" || img.mediaType == "image/j2k"
        val png = if (jp2 && !original) picture.bitmap?.let { encodePng(it) } else null
        val name = tr(Res.string.mrtd_picture_file, number)
        when {
            png != null -> deliver("$name.png", "image/png", png, false)
            jp2 -> deliver(name + (if (img.mediaType == "image/j2k") ".j2k" else ".jp2"), img.mediaType, img.data, false)
            else -> deliver("$name.jpg", "image/jpeg", img.data, false)
        }
    }

    /** Saves [bytes] through the platform save dialog, or hands them to another app when [share]. */
    private suspend fun deliver(name: String, mediaType: String, bytes: ByteArray, share: Boolean): Boolean {
        val done = if (share) model.platform.shareFile(name, mediaType, bytes) else model.platform.saveFile(name, mediaType, bytes)
        if (!done) model.message.value = if (share) tr(Res.string.msg_not_shared) else tr(Res.string.msg_not_exported)
        return done
    }

    /** True when [f] has something to export besides the file: time stamps or collected revocation data. */
    fun hasEvidence(f: StoredFile): Boolean = f.timestamps.isNotEmpty() || f.signatureValidation != null

    /** Exports [f] with its time stamps and revocation data as a ZIP, for checking elsewhere. */
    fun exportWithEvidence(f: StoredFile, share: Boolean = false) = run(if (share) tr(Res.string.files_share_evidence) else tr(Res.string.files_export_evidence)) {
        val entries = ArrayList<Pair<String, ByteArray>>()
        entries.add(f.name to data(f.id))
        entries.addAll(evidenceEntries(f, ""))
        entries.add(tr(Res.string.export_readme_name) to evidenceReadme(listOf(f), null).encodeToByteArray())
        val name = f.name.substringBeforeLast('.').ifBlank { f.name } + tr(Res.string.export_evidence_suffix)
        deliver(name, "application/zip", DocumentSigning.zip(entries), share)
    }

    /**
     * Exports the container of [main] as a ZIP: every file under its own name at the top (as the online approval
     * names them, so other systems can check it), their evidence under 證據/, and a list of the files by signing
     * point with what the wallet found.
     */
    fun exportContainer(main: StoredFile, share: Boolean = false) = run(if (share) tr(Res.string.files_container_share) else tr(Res.string.files_container_export)) {
        val all = (listOf(main) + members(main)).distinctBy { it.id }
        val entries = ArrayList<Pair<String, ByteArray>>()
        val used = HashSet<String>()
        for (f in all) {
            // Two versions of one name (a file changed between signing points) cannot share it; the later one is kept
            // under the name and the other gets its digest added.
            val name = if (used.add(f.name)) f.name else f.name.substringBeforeLast('.') + "-" + f.sha256.take(8) +
                (f.name.substringAfterLast('.', "").let { if (it.isEmpty()) "" else ".$it" })
            used.add(name)
            entries.add(name to data(f.id))
            entries.addAll(evidenceEntries(f, tr(Res.string.export_evidence_dir, name)))
        }
        entries.add(tr(Res.string.export_readme_name) to evidenceReadme(all, containerLayout(main)).encodeToByteArray())
        val name = main.name.substringBeforeLast('.').ifBlank { main.name } + tr(Res.string.export_container_suffix)
        if (deliver(name, "application/zip", DocumentSigning.zip(entries), share)) {
            model.message.value = (if (share) tr(Res.string.msg_shared_prefix) else tr(Res.string.msg_exported_prefix)) + tr(Res.string.msg_files_with_evidence, all.size)
        }
    }

    /** Time stamps (.tsr) and validation data (certificates, OCSP responses, CRLs) of [f], under [dir]. */
    private fun evidenceEntries(f: StoredFile, dir: String): List<Pair<String, ByteArray>> = buildList {
        val prefix = dir.ifEmpty { f.name.substringBeforeLast('.').ifBlank { f.name } + "." }
        f.timestamps.forEachIndexed { i, t ->
            add(tr(Res.string.export_tsr_name, prefix, i + 1) to t.token.fromBase64())
            t.validation?.let { addAll(validationEntries(it, tr(Res.string.export_tsr_prefix, prefix, i + 1))) }
        }
        f.signatureValidation?.let { addAll(validationEntries(it, tr(Res.string.export_signature_prefix, prefix))) }
    }

    private fun validationEntries(v: ValidationData, prefix: String): List<Pair<String, ByteArray>> = buildList {
        v.certificates.forEachIndexed { i, c -> add(tr(Res.string.export_cert_name, prefix, i + 1) to c.fromBase64()) }
        v.ocsps.forEachIndexed { i, o -> add("${prefix}OCSP${i + 1}.der" to o.fromBase64()) }
        v.crls.forEachIndexed { i, c -> add("${prefix}CRL${i + 1}.crl" to c.fromBase64()) }
    }

    /** The text that goes with an export: each file's digest and check, its evidence and, for a container, the points. */
    private fun evidenceReadme(list: List<StoredFile>, layout: ContainerLayout?): String = buildString {
        append(tr(Res.string.export_readme_intro)).append(Instant.fromEpochSeconds(Clock.System.now().epochSeconds)).append(tr(Res.string.export_readme_utc))
        append(tr(Res.string.export_readme_formats))
        for (f in list) {
            append(tr(Res.string.export_readme_file)).append(f.name).append("\n")
            append(tr(Res.string.export_readme_sha)).append(f.sha256).append("\n")
            f.report?.let { r ->
                append(tr(Res.string.export_readme_check)).append(r.verdict.name).append(tr(Res.string.paren_open)).append(Instant.fromEpochSeconds(r.checkedAt)).append(tr(Res.string.export_readme_paren_close))
                r.signatures.forEach { sig -> append(tr(Res.string.export_readme_signature)).append(sig.label).append(tr(Res.string.sep_space)).append(sig.verdict.name).append("\n") }
            }
            f.timestamps.forEachIndexed { i, t ->
                append(tr(Res.string.export_readme_timestamp)).append(i + 1).append(tr(Res.string.label_colon_sep)).append(t.tsa ?: tr(Res.string.tsa_fallback)).append(tr(Res.string.sep_space)).append(Instant.fromEpochSeconds(t.time)).append("\n")
                t.validation?.let { append("    ").append(it.summary()).append("\n") }
            }
            f.signatureValidation?.let { append(tr(Res.string.export_readme_revocation)).append(it.summary()).append("\n") }
        }
        if (layout != null) {
            append(tr(Res.string.export_readme_approval)).append(layout.approval.name).append("\n")
            layout.points.forEach { p ->
                append(p.title).append(p.signature?.let { tr(Res.string.sep_space) + it.verdict.name } ?: "").append("\n")
                p.files.forEach { append("  ").append(it.name).append("\n") }
                p.changed.forEach { append("  ").append(it).append(tr(Res.string.export_readme_changed)) }
                p.missing.forEach { append("  ").append(it).append(tr(Res.string.export_readme_absent)) }
            }
            if (layout.others.isNotEmpty()) {
                append(tr(Res.string.export_readme_unlisted))
                layout.others.forEach { append("  ").append(it.name).append("\n") }
            }
        }
    }

    /**
     * Deletes [f]. The files in its container go back to being files of their own, or are deleted with it when
     * [withMembers] (files inherited from the document it was signed from stay with that document).
     */
    fun delete(f: StoredFile, withMembers: Boolean = false) = run(tr(Res.string.step_delete_file)) {
        val members = files.value.filter { it.bundleOf == f.id }
        if (withMembers) members.forEach { remove(it) } else members.forEach { save(it.copy(bundleOf = null)) }
        remove(f)
        if (withMembers && members.isNotEmpty()) model.message.value = tr(Res.string.msg_deleted_container, members.size)
        model.showTab(HomeTab.FILES)
    }

    // ---------------------------------------------------------------- signing

    /** Forms that apply to [f]: PAdES for PDF, XAdES for XML, and CAdES and ASiC-E for any file. */
    fun formsFor(f: StoredFile): List<SignForm> = buildList {
        when (f.report?.format) {
            DocumentFormat.PDF -> if (f.report.encrypted != true) add(SignForm.PADES)
            // Official documents are signed with an approval point (線上簽核); XAdES would change the files the
            // approval names by their digests.
            DocumentFormat.XML -> add(if (isOfficialFile(f)) SignForm.APPROVAL else SignForm.XADES)
            DocumentFormat.OFD -> add(SignForm.OFD)
            else -> if (f.bundleOf != null) add(SignForm.APPROVAL)
        }
        add(SignForm.CADES_DETACHED)
        add(SignForm.CADES_ENVELOPING)
        add(SignForm.ASIC)
        // Content credentials: embedded in every container C2PA defines (pictures, audio, video, PDF, ZIP and Office
        // files, SVG), a sidecar manifest (.c2pa) for any other file and for files that cannot take one.
        if (f.report?.encrypted != true) add(SignForm.C2PA)
        add(SignForm.OPENPGP_DETACHED)
    }

    /**
     * Signs [f] as [form]; the signed result is stored as a new file. An official document is signed with an
     * approval point ([point]) in its case's online approval file, which becomes a new version in the container.
     */
    fun sign(
        f: StoredFile, choice: SignerChoice, form: SignForm, reason: String, location: String, timestamp: Boolean,
        allowBreakingCertification: Boolean = false,
        point: ApprovalPoint? = null,
        /** The baseline level of a PAdES, CAdES, ASiC-E or XAdES signature; [timestamp] applies to approval files. */
        level: SignatureLevel = SignatureLevel.B_T,
        /** Make a PDF signature certify the document with this DocMDP permission (1 to 3); first signature only. */
        certification: Int? = null,
        /** Show the PDF signature on a page; null keeps it invisible. */
        visible: VisibleSignature? = null,
        /** Stamp an OFD with an electronic seal instead of a digital signature. */
        seal: OfdSealChoice? = null,
        /** What the C2PA manifest records. */
        c2pa: C2paChoice? = null,
    ) = run(tr(Res.string.step_prepare_sign)) {
        if (form == SignForm.OPENPGP_DETACHED) {
            signOpenPgp(f, choice as? SignerChoice.OpenPgp ?: throw SigningException(tr(Res.string.msg_pgp_needs_card)))
            return@run
        }
        val case = if (form == SignForm.APPROVAL) approvalCase(f).also { c ->
            if (c.missing.isNotEmpty()) throw SigningException(tr(Res.string.msg_approval_missing) + c.missing.joinToString(tr(Res.string.sep_list)) + tr(Res.string.msg_approval_import))
            if (c.files.isEmpty()) throw SigningException(tr(Res.string.msg_approval_none))
        } else null
        val data = data(f.id)
        val signer = withContext(model.unlockProvider) { signer(choice, tr(Res.string.sign_reason_prefix) + f.name) }
        // A CSC service that offers signatures/timestamp time-stamps its own signatures (falling back to the chosen authority).
        val cscTs = (signer as? CscSigner)?.let { runCatching { it.timestamper() }.getOrNull() }
        if (signer.keyType == SignerKeyType.SM2 && form != SignForm.OFD) throw SigningException(tr(Res.string.msg_sm2_ofd_only))
        if (!signer.keyType.general && form != SignForm.C2PA) throw SigningException(tr(Res.string.core_key_c2pa_only))
        // OFD signatures and C2PA manifests carry a time stamp when asked ([timestamp]); they have no long-term levels.
        val ts = if (form == SignForm.OFD || form == SignForm.C2PA) (if (timestamp) cscTs?.let { remote -> fallbackTimestamper(remote, timestamper()) } ?: timestamper() else null)
        else if (form != SignForm.APPROVAL && level.timestamp) cscTs?.let { remote -> fallbackTimestamper(remote, timestamper()) } ?: timestamper() else null
        // A CSC service without signatures/signHash but with signatures/signDoc builds the PAdES CMS itself.
        val viaSignDoc = form == SignForm.PADES && signer is CscSigner && !signer.supportsSignHash() && signer.supportsSignDoc()
        if (signer is CscSigner && !viaSignDoc && !signer.supportsSignHash()) {
            throw SigningException(if (signer.supportsSignDoc()) tr(Res.string.msg_csc_signdoc_only) else tr(Res.string.msg_csc_no_sign))
        }
        val levelled = form != SignForm.APPROVAL && form != SignForm.OFD && form != SignForm.C2PA
        val validation = if (levelled && level.revocation) revocationFetch else null
        val archive = levelled && level.archive
        if (levelled) model.updateSettings { it.copy(padesLevel = level.name) }
        busy.value = signingStep(choice)
        val signerName = DocumentSigning.certificateSummary(signer.certificateChain.first())?.first
        if (case != null) {
            signApprovalPoint(f, case, signer, (point ?: ApprovalPoint()).copy(time = Clock.System.now()), timestamp, signerName)
            return@run
        }
        val base = f.name.substringBeforeLast('.')
        val now = Clock.System.now()
        val appearance = visible?.let { v ->
            PdfSignatureAppearance.preset(v.position, v.page, appearanceLines(signerName ?: signer.source.title, now.epochSeconds, reason, location), v.image)
        }
        val (bytes, name) = withContext(model.unlockProvider) {
            when (form) {
                SignForm.PADES -> {
                    val options = PdfSignOptions(
                        reason = reason.ifBlank { null }, location = location.ifBlank { null }, signerName = signerName,
                        allowBreakingCertification = allowBreakingCertification,
                        validation = validation, requireValidation = level.revocation, documentTimestamp = archive,
                        certification = certification, time = now, appearance = appearance,
                    )
                    (if (viaSignDoc) signPdfViaSignDoc(data, signer as CscSigner, options, level, ts) else DocumentSigning.signPdf(data, signer, options, ts)) to "$base-signed.pdf"
                }
                SignForm.XADES -> DocumentSigning.signXml(data, signer, ts, validation, archive) to (base + "-signed." + f.name.substringAfterLast('.', "xml"))
                SignForm.CADES_DETACHED -> DocumentSigning.signCades(data, signer, true, ts, validation, archive) to "${f.name}.p7s"
                SignForm.CADES_ENVELOPING -> DocumentSigning.signCades(data, signer, false, ts, validation, archive) to "${f.name}.p7m"
                SignForm.ASIC -> DocumentSigning.buildAsic(listOf(f.name to data), signer, ts, validation, archive) to "$base.asice"
                SignForm.OFD -> if (seal != null) DocumentSigning.signOfd(data, signer, ts, sealOptions(seal, signerName)) to "$base-sealed.ofd"
                    else DocumentSigning.signOfd(data, signer, ts) to "$base-signed.ofd"
                SignForm.C2PA -> signC2pa(f, data, signer, c2pa ?: C2paChoice(), ts)
                SignForm.APPROVAL -> throw IllegalStateException("approval handled above")
                SignForm.OPENPGP_DETACHED -> throw IllegalStateException("OpenPGP handled above")
            }
        }
        // The card or service has signed: what is left is kept even when the action is cancelled now.
        withContext(NonCancellable) {
            busy.value = tr(Res.string.step_check_save_signed)
            // A detached CAdES signature and a sidecar manifest are checked against the file they were made for.
            val detached = form == SignForm.CADES_DETACHED || (form == SignForm.C2PA && name.endsWith(".c2pa"))
            val stored = store(name, bytes, FileOrigin.SIGNED, f.name, parentId = f.id, contentId = if (detached) f.id else null)
            // The level the inspection of the result reached, which can be lower than asked when revocation data was missing.
            val reached = reachedLevel(file(stored.id) ?: stored)
            val levelNote = if (form == SignForm.C2PA) (if (ts != null) tr(Res.string.sep_comma) + tr(Res.string.c2pa_with_timestamp) else "")
                else if (form == SignForm.OFD) tr(Res.string.sep_comma) + (if (ts != null) "B-T" else "B-B")
                else tr(Res.string.sep_comma) + (reached ?: level.short) + (certification?.let { tr(Res.string.msg_certify_level, it) } ?: "")
            model.record(HistoryKind.SIGNED, signerName ?: signer.source.title, null, listOf(f.name), note = tr(Res.string.history_signed_note, form.title, levelNote, signer.source.title))
            val lower = form != SignForm.OFD && form != SignForm.C2PA && SignatureLevel.entries.firstOrNull { it.short == reached?.substringAfterLast(' ') }?.let { it.ordinal < level.ordinal } == true
            model.message.value = tr(Res.string.msg_signed_saved, stored.name) + (reached?.takeIf { form != SignForm.OFD && form != SignForm.C2PA }?.let { tr(Res.string.msg_level_open, it) + if (lower) tr(Res.string.msg_level_lower, level.short) else tr(Res.string.paren_close) } ?: "") +
                (c2paNote.takeIf { form == SignForm.C2PA } ?: "")
            show(Screen.FileDetail(stored.id))
        }
    }

    /**
     * What the last C2PA signing did differently from what was asked, as message text: a sidecar for a file whose
     * format can hold a manifest (an encrypted PDF...), or an uncompressed manifest where the binding allows none.
     */
    private var c2paNote: String? = null

    /**
     * A C2PA manifest for [f]: embedded in its container (named "-c2pa" with the same extension), a sidecar store
     * (.c2pa) for any other file and for a file of a container that cannot take one ([c2paNote]). The chosen key signs the claim and, with [C2paChoice.identity], the CAWG identity assertion; with
     * [C2paChoice.walletClaim] the wallet's own key signs the claim as the claim generator instead. A file that
     * already carries content credentials keeps them, and its active manifest becomes the parent ingredient.
     */
    private suspend fun signC2pa(f: StoredFile, data: ByteArray, signer: DocumentSigner, c: C2paChoice, ts: Timestamper?): Pair<ByteArray, String> {
        val update = c.update && f.report?.c2pa != null
        val identity = c.identity && !update
        val aggregation = if (update || c.aggregation.isEmpty()) null else identityAggregation(c)
        val claimSigner = if (c.walletClaim && identity) walletSigner(C2PA_GENERATOR) else signer
        val previous = f.report?.c2pa?.manifests?.firstOrNull { it.active }?.statuses.orEmpty()
        // Text, models and archives of C2PA 2.5 are told apart by their file name as well as their content.
        val named = C2paContainers.mediaTypeFor(f.name)
        val format = C2paContainers.detect(data, named)
        val request = C2paSignRequest(
            title = f.name,
            authoring = c.sourceType?.takeUnless { update }?.let { C2paAuthoring.Created(it) } ?: C2paAuthoring.Opened,
            identity = identity,
            roles = c.roles,
            allowTraining = c.allowTraining,
            payloadOrder = if (c.c2paRsOrder) SignerPayloadOrder.C2PA_RS else SignerPayloadOrder.DETERMINISTIC,
            generatorName = C2PA_GENERATOR,
            generatorVersion = AppBuild.version,
            time = Clock.System.now(),
            previousResults = previous,
            // A data hash cannot take a compressed manifest: these containers switch to a box hash.
            binding = if (c.compress && !update && format in BOX_HASH_FORMATS) C2paBinding.BOXES else null,
            update = update,
            compress = c.compress,
            aggregation = aggregation,
            esp = c.esp,
        )
        // The container's own media type (SVG, audio and video are not told apart by the document format).
        val type = format?.let { if (it in NAMED_TEXT_FORMATS && named != null) named else C2paContainers.mediaType(data, it) }
            ?: named ?: f.report?.let { mediaTypeOf(it, f.name) }
        val base = f.name.substringBeforeLast('.')
        val ext = f.name.substringAfterLast('.', "")
        c.live?.takeUnless { update }?.let { method ->
            val stream = C2paLive.split(data)?.takeIf { it.segments.isNotEmpty() } ?: throw SigningException(tr(Res.string.msg_c2pa_live_not_stream))
            val out = C2paLive.sign(stream, request, claimSigner, if (identity) signer else null, ts, method)
            c2paNote = tr(Res.string.msg_c2pa_live_signed, out.stream.segments.size)
            return out.stream.bytes() to if (ext.isEmpty()) "$base-c2pa" else "$base-c2pa.$ext"
        }
        val out = C2paWriter.sign(data, request, claimSigner, if (identity) signer else null, ts, type)
        c2paNote = listOfNotNull(
            out.sidecarReason?.let { tr(Res.string.msg_c2pa_sidecar_reason, it) },
            tr(Res.string.msg_c2pa_not_compressed).takeIf { c.compress && !out.compressed },
        ).joinToString("").ifEmpty { null }
        return out.bytes to if (out.sidecar) "$base.c2pa" else if (ext.isEmpty()) "$base-c2pa" else "$base-c2pa.$ext"
    }

    /** What the core needs for [seal]: the issued seal file, or the picture of the seal to make (the chosen image or the drawn one). */
    private fun sealOptions(seal: OfdSealChoice, signerName: String?): OfdSealOptions {
        if (seal.file != null) return OfdSealOptions(page = seal.page, position = seal.position, sealFile = seal.file)
        val name = seal.name.trim().ifEmpty { signerName.orEmpty() }
        val picture = seal.image?.let { OfdShading.png(it.width, it.height, it.argb) }
            ?: model.platform.fontFamilyResolver?.let { encodePng(SealPicture.draw(name, seal.personal, it)) }
            ?: throw SigningException(tr(Res.string.msg_seal_no_picture))
        return OfdSealOptions(page = seal.page, position = seal.position, picture = picture, name = name, personal = seal.personal, widthMm = seal.widthMm)
    }

    /**
     * Makes a PKCS#12 file with a new SM2 key and a self-issued certificate in [name], protected by [password], and
     * lets the holder save it; it then signs OFD documents as a PKCS#12 signer. Nothing is kept in the wallet.
     */
    fun createSm2Pkcs12(name: String, password: String) = run(tr(Res.string.step_make_sm2)) {
        val bytes = withContext(Dispatchers.Default) { DocumentSigning.sm2Pkcs12(name.ifBlank { tr(Res.string.sm2_default_name) }, password, SM2_VALID_DAYS) }
        val file = "sm2-" + name.ifBlank { "self" }.replace(Regex("[^\\p{L}\\p{N}_-]+"), "_").take(40) + ".p12"
        if (!model.platform.saveFile(file, "application/x-pkcs12", bytes)) throw SigningException(tr(Res.string.msg_sm2_not_saved))
        model.message.value = tr(Res.string.msg_sm2_saved, file)
    }

    /** Tries [first]; when it fails, [second], so a missing remote time stamp never stops a signature. */
    private fun fallbackTimestamper(first: Timestamper, second: Timestamper) = Timestamper { data ->
        try { first.timestamp(data) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { second.timestamp(data) }
    }

    /**
     * PAdES through CSC signatures/signDoc: the wallet prepares the incremental update, the service returns the CMS
     * for its digest at AdES-B-B or AdES-B-T, and B-LT and B-LTA are reached by extending the signed file locally
     * (DSS and a document time stamp, as 延長保存 does).
     */
    private suspend fun signPdfViaSignDoc(pdf: ByteArray, signer: CscSigner, options: PdfSignOptions, level: SignatureLevel, ts: Timestamper?): ByteArray {
        val prepared = PdfIncrementalSigner.prepare(pdf, PdfSignOptions(
            reason = options.reason, location = options.location, signerName = options.signerName,
            allowBreakingCertification = options.allowBreakingCertification, certification = options.certification,
            time = options.time, appearance = options.appearance, reserve = 64 * 1024,
        ))
        val cms = signer.signPadesDigest(prepared.signedData(), if (level.timestamp) "AdES-B-T" else "AdES-B-B")
        DocumentSigning.verifyDetached(cms, prepared.signedData(), signer.certificateChain.first())
        val signed = prepared.finish(cms)
        return if (level.revocation) DocumentSigning.extendPdf(signed, revocationFetch, ts ?: timestamper()).pdf else signed
    }

    /** The text of a visible signature: who signed, when (local time), and the reason and location when given. */
    fun appearanceLines(signerName: String, epochSeconds: Long, reason: String, location: String): List<String> = buildList {
        add(tr(Res.string.appearance_signed) + signerName.take(40))
        add(tr(Res.string.appearance_time) + localTime(epochSeconds))
        reason.trim().takeIf { it.isNotEmpty() }?.let { add(tr(Res.string.appearance_reason) + it.take(40)) }
        location.trim().takeIf { it.isNotEmpty() }?.let { add(tr(Res.string.appearance_location) + it.take(40)) }
    }

    /**
     * A picture for a visible signature from an image file (PNG, JPEG and what the platform decodes), reduced so the
     * longer side is at most [maxSide] pixels; transparency is kept. Null when the file is not a picture.
     */
    fun signatureImage(bytes: ByteArray, maxSide: Int = 480): PdfAppearanceImage? {
        val bitmap = model.platform.decodeImage(bytes) ?: return null
        val w = bitmap.width
        val h = bitmap.height
        if (w <= 0 || h <= 0) return null
        val pixels = IntArray(w * h)
        bitmap.readPixels(pixels)
        val scale = minOf(1.0, maxSide.toDouble() / maxOf(w, h))
        val tw = maxOf(1, (w * scale).toInt())
        val th = maxOf(1, (h * scale).toInt())
        if (tw == w && th == h) return PdfAppearanceImage(w, h, pixels)
        // Box filter: each target pixel averages the source pixels it covers (straight alpha weighted by alpha).
        val out = IntArray(tw * th)
        for (ty in 0 until th) {
            val y0 = ty * h / th; val y1 = maxOf(y0 + 1, (ty + 1) * h / th)
            for (tx in 0 until tw) {
                val x0 = tx * w / tw; val x1 = maxOf(x0 + 1, (tx + 1) * w / tw)
                var a = 0L; var r = 0L; var g = 0L; var b = 0L; var n = 0L
                for (y in y0 until y1) for (x in x0 until x1) {
                    val p = pixels[y * w + x]
                    val pa = (p ushr 24).toLong()
                    a += pa; r += ((p shr 16) and 0xFF) * pa; g += ((p shr 8) and 0xFF) * pa; b += (p and 0xFF) * pa; n++
                }
                out[ty * tw + tx] = if (a == 0L) 0 else
                    ((a / n).toInt() shl 24) or ((r / a).toInt() shl 16) or ((g / a).toInt() shl 8) or (b / a).toInt()
            }
        }
        return PdfAppearanceImage(tw, th, out)
    }

    /** The baseline level the inspection of [f] found, such as "PAdES B-LT"; null when the report does not say. */
    private fun reachedLevel(f: StoredFile): String? {
        val r = f.report ?: return null
        // Notes of either language ("PAdES 等級：B-LT", "PAdES level: B-LT"), so reports saved before a language change work.
        val level = Regex("([A-Z][A-Za-z]*AdES)[^B]*(B-(?:LTA|LT|T|B))")
        val match = (r.notes + r.signatures.lastOrNull()?.notes.orEmpty()).mapNotNull { level.find(it) }.lastOrNull() ?: return null
        return match.groupValues[1] + " " + match.groupValues[2]
    }

    /** A signed PDF whose signatures can be extended: it has a signature or time stamp and is not encrypted. */
    fun canExtend(f: StoredFile): Boolean =
        f.report?.format == DocumentFormat.PDF && f.report.encrypted != true && f.report.signatures.isNotEmpty()

    /**
     * Extends every signature of a signed PDF (延長保存): their chains and revocation data go into the DSS and a
     * document time stamp covers it all (PAdES B-LTA). The result is a new file; the original stays as it is.
     */
    fun extendPdf(f: StoredFile) = run(tr(Res.string.step_extend)) {
        val result = DocumentSigning.extendPdf(data(f.id), revocationFetch, timestamper())
        busy.value = tr(Res.string.step_check_save_extended)
        val stored = store(f.name.substringBeforeLast('.') + "-ltv.pdf", result.pdf, FileOrigin.SIGNED, f.name, parentId = f.id)
        val reached = reachedLevel(file(stored.id) ?: stored)
        model.record(HistoryKind.SIGNED, TsaServices.byId(model.settings.tsaId).name, null, listOf(f.name),
            note = tr(Res.string.history_extend_note, result.signatures) + (reached?.let { tr(Res.string.cert_path_len_sep, it) } ?: ""))
        model.message.value = tr(Res.string.msg_extended_saved, stored.name) + result.validation.summary()
        show(Screen.FileDetail(stored.id))
    }

    /**
     * Adds an approval point to the case of [f] and stores the new approval file: in the official document's
     * container, replacing the earlier version there (which stays in the vault), with a file time stamp when
     * [timestamp] is set (the approval format has no place for one).
     */
    private suspend fun signApprovalPoint(f: StoredFile, case: ApprovalCase, signer: DocumentSigner, point: ApprovalPoint, timestamp: Boolean, signerName: String?) {
        val previous = case.approval
        val bytes = withContext(model.unlockProvider) {
            DocumentSigning.signApproval(previous?.let { data(it.id) }, case.files.map { it.name to data(it.id) }, signer, point)
        }
        withContext(NonCancellable) {
            busy.value = tr(Res.string.step_check_save_approval)
            val owner = case.main ?: f
            val name = previous?.name ?: (owner.name.substringBeforeLast('.') + tr(Res.string.approval_file_suffix))
            var stored = store(name, bytes, FileOrigin.SIGNED, previous?.name ?: owner.name, parentId = previous?.id ?: owner.id)
            case.main?.let { main ->
                stored = (file(stored.id) ?: stored).copy(bundleOf = main.id).also { save(it) }
                previous?.takeIf { it.bundleOf == main.id }?.let { old -> save((file(old.id) ?: old).copy(bundleOf = null)) }
            }
            if (timestamp) runCatching { addTimestampNow(file(stored.id) ?: stored) }
            model.record(HistoryKind.SIGNED, signerName ?: signer.source.title, null, case.files.map { it.name }, note = tr(Res.string.history_approval_note, SignForm.APPROVAL.title, point.action, signer.source.title))
            model.message.value = tr(Res.string.msg_approval_added, stored.name, case.files.size) + if (previous != null && case.main != null) tr(Res.string.msg_approval_previous) else ""
            show(Screen.FileDetail(stored.id))
        }
    }

    /** The signer [choice] names, with its certificate read (a card is tapped once here). */
    internal suspend fun signer(choice: SignerChoice, hint: String = tr(Res.string.sign_default_reason)): DocumentSigner = when (choice) {
        is SignerChoice.Card -> cardSigner(choice)
        is SignerChoice.Piv -> pivSigner(choice)
        is SignerChoice.Pkcs12 -> DocumentSigning.pkcs12Signer(choice.file, choice.password)
        is SignerChoice.Wallet -> walletSigner(choice.name)
        is SignerChoice.System -> withMoicaChain(model.platform.externalKeys.systemSigner(choice.id))
        is SignerChoice.Token -> withMoicaChain(model.platform.externalKeys.tokenSigner(choice.library, choice.pin, choice.id))
        is SignerChoice.MobileMoica -> mobileMoicaSigner(choice, hint)
        is SignerChoice.Csc -> model.csc.signer(choice.service, hint.take(60)) { busy.value = it }
        is SignerChoice.OpenPgp -> openPgpSigner(choice, x509 = true)
    }

    /**
     * An OpenPGP card signer with the card read (first tap). For the X.509 formats the key gets the card's cardholder
     * certificate, the certificate the card signed for itself before, or a new self-issued one (kept for next time).
     */
    internal suspend fun openPgpSigner(choice: SignerChoice.OpenPgp, x509: Boolean): OpenPgpTapSigner {
        busy.value = OpenPgpModel.tapMessage(choice.reader, tr(Res.string.step_read_card))
        val signer = OpenPgpTapSigner(
            choice.reader.reader, choice.pin, model.openPgp.knownBodies(), { model.openPgp.selfIssuedCertificate(it) },
            tapMessage = OpenPgpModel.tapMessage(choice.reader, tr(Res.string.step_read_card)),
            signMessage = OpenPgpModel.tapMessage(choice.reader, tr(Res.string.step_same_card)),
        )
        signer.load(x509)
        val made = signer.selfIssued
        val fpr = signer.signatureKey.fingerprint?.let { DocCryptoUtil.hex(it).uppercase() }
        if (made != null && fpr != null) model.openPgp.keepSelfIssued(fpr, made)
        return signer
    }

    /**
     * Signs [f] with an OpenPGP card as an armored detached signature and stores it beside [f]. The card read by this
     * wallet is the holder's own, so its keys join the OpenPGP list as such when they are not listed yet.
     */
    private suspend fun signOpenPgp(f: StoredFile, choice: SignerChoice.OpenPgp) {
        val data = data(f.id)
        val signer = openPgpSigner(choice, x509 = false)
        val info = signer.info ?: throw SigningException(tr(Res.string.msg_pgp_not_read))
        val key = signer.signatureKey
        val fpr = key.fingerprint?.let { DocCryptoUtil.hex(it).uppercase() }
        val listed = fpr?.let { model.openPgp.holder(it) }
        val added = if (listed == null || (listed.trust == OpenPgpTrust.UNVERIFIED)) runCatching { model.openPgp.addCard(info) }.isSuccess else false
        busy.value = OpenPgpModel.tapMessage(choice.reader, tr(Res.string.step_same_card))
        val bytes = signer.signDetached(data)
        withContext(NonCancellable) {
            busy.value = tr(Res.string.step_check_save_signed)
            val stored = store("${f.name}.asc", bytes, FileOrigin.SIGNED, f.name, parentId = f.id, contentId = f.id)
            val name = model.openPgp.holder(fpr ?: "")?.info?.name ?: info.cardholder ?: info.label
            model.record(HistoryKind.SIGNED, name, null, listOf(f.name), note = tr(Res.string.history_pgp_note, SignForm.OPENPGP_DETACHED.title, SignerSource.OPENPGP.title, key.algorithm))
            model.message.value = tr(Res.string.msg_signed_saved, stored.name) + if (added) tr(Res.string.msg_pgp_key_added) else ""
            show(Screen.FileDetail(stored.id))
        }
    }

    // ---------------------------------------------------------------- OpenPGP messages

    /** Checks again the files with a signature or time stamp whose chain led to no anchor, after an anchor was added. */
    suspend fun reinspectUnanchored() {
        files.value.filter { f ->
            val r = f.report ?: return@filter false
            r.signatures.any { s -> s.trust?.labels?.contains("UNKNOWN_ANCHOR") == true || s.timestamp?.trust?.labels?.contains("UNKNOWN_ANCHOR") == true } ||
                f.timestamps.any { !it.trusted }
        }.forEach { runCatching { refreshed(it) } }
    }

    /**
     * Checks the OpenPGP files again after the key list or the user's trust changed, and judges again the credentials
     * the holder signed with their own OpenPGP key, since their tier comes from the same list.
     */
    suspend fun reinspectOpenPgp() {
        files.value.filter { it.report?.format == DocumentFormat.OPENPGP }.forEach { runCatching { refreshed(it) } }
        model.status.reevaluateIssuers(
            tr(Res.string.pin_reason_openpgp_list),
            affected = { it.credentialIssuer.startsWith(diw.wallet.core.document.derived.SelfIssuedSignature.OPENPGP_ISSUER_PREFIX) },
        )
    }

    /** Decrypts the OpenPGP message [f] with the card on [reader] and stores the content (and the signatures inside). */
    fun decryptOpenPgp(f: StoredFile, reader: NfcReaderOption, pin: String) = run(tr(Res.string.pgp_decrypt)) {
        val bytes = data(f.id)
        busy.value = OpenPgpModel.tapMessage(reader, tr(Res.string.step_decrypt))
        val (info, session) = OpenPgpCards.sessionKey(
            reader.reader, OpenPgpModel.tapMessage(reader, tr(Res.string.step_decrypt)), pin, bytes, model.openPgp.knownBodies(),
        )
        busy.value = tr(Res.string.step_decrypt_check)
        val plain = withContext(Dispatchers.Default) { OpenPgp.decrypt(bytes, session.first, session.second) }
        val dec = info.key(OpenPgpKeySlot.DECRYPTION)?.fingerprint?.let { DocCryptoUtil.hex(it).uppercase() }
        if (dec != null && model.openPgp.holder(dec) == null) runCatching { model.openPgp.addCard(info) }
        val stored = storePlain(f, plain, FileOrigin.DECRYPTED)
        model.message.value = tr(Res.string.msg_decrypted_saved, stored.name) + if (plain.detachedSignature != null) tr(Res.string.msg_decrypted_sig) else ""
        show(Screen.FileDetail(stored.id))
    }

    /** Takes the content out of a signed (or plain) OpenPGP message [f], keeping its signatures as a detached signature. */
    fun unwrapOpenPgp(f: StoredFile) = run(tr(Res.string.step_unwrap)) {
        val plain = withContext(Dispatchers.Default) { OpenPgp.literal(data(f.id)) } ?: throw SigningException(tr(Res.string.msg_unwrap_none))
        val stored = storePlain(f, plain, FileOrigin.UNWRAPPED)
        model.message.value = tr(Res.string.msg_unwrapped_saved, stored.name)
        show(Screen.FileDetail(stored.id))
    }

    private suspend fun storePlain(f: StoredFile, plain: OpenPgpPlaintext, origin: FileOrigin): StoredFile {
        val fallback = f.name.removeSuffix(".gpg").removeSuffix(".pgp").removeSuffix(".asc").removeSuffix(".sig")
            .takeIf { it != f.name && it.isNotBlank() } ?: (f.name + ".out")
        val name = plain.fileName?.substringAfterLast('/')?.substringAfterLast('\\')?.let { safeName(it) } ?: fallback
        val stored = store(name, plain.data, origin, f.name, parentId = f.id)
        plain.detachedSignature?.let { sig ->
            store("${stored.name}.asc", OpenPgpPackets.armor("SIGNATURE", sig).encodeToByteArray(), origin, f.name, parentId = f.id, contentId = stored.id)
        }
        return stored
    }

    /**
     * Encrypts [f] to the listed keys [fingerprints] (AES-256 with integrity protection) and stores the message as
     * `.asc` when [armor], else `.gpg`.
     */
    fun encryptOpenPgp(f: StoredFile, fingerprints: List<String>, armor: Boolean) = run(tr(Res.string.pgp_encrypt_title)) {
        if (fingerprints.isEmpty()) throw SigningException(tr(Res.string.msg_choose_recipient))
        val entries = fingerprints.mapNotNull { model.openPgp.entry(it) }
        val certs = entries.map { it.certificate.fromBase64() }
        val cardKeys = entries.flatMap { it.cardKeySet }.toSet()
        val bytes = withContext(Dispatchers.Default) { OpenPgp.encrypt(data(f.id), f.name, certs, armor, cardKeys) }
        val stored = store(f.name + if (armor) ".asc" else ".gpg", bytes, FileOrigin.ENCRYPTED, f.name, parentId = f.id)
        model.message.value = tr(Res.string.msg_encrypted_saved, entries.size, stored.name)
        show(Screen.FileDetail(stored.id))
    }

    /** SP account entered on the signing screen during this run (developer option); never written to storage. */
    var mobileMoicaSp: MobileMoicaSp? = null

    /** The SP account this build was made with, or null when the build has none. */
    val builtInMobileMoicaSp: MobileMoicaSp? = run {
        val id = BuiltInSp.serviceId ?: return@run null
        val key = BuiltInSp.aesKeyBase64 ?: return@run null
        MobileMoicaSp(MobileMoicaEnvironment.valueOf(BuiltInSp.ENVIRONMENT), id, key, builtIn = true)
    }

    /** Holder certificates already read through the mobile citizen certificate, so later signings need one approval. */
    private val mobileMoicaCerts = mutableMapOf<String, ByteArray>()

    private suspend fun mobileMoicaSigner(choice: SignerChoice.MobileMoica, hint: String): MobileMoicaSigner {
        if (!model.legal.enabled(diw.wallet.app.legal.Integration.MOBILE_MOICA)) {
            throw SigningException(model.legal.disabledMessage(diw.wallet.app.legal.Integration.MOBILE_MOICA))
        }
        val server = choice.server
        val sp = choice.sp
        val client: MobileMoicaService
        val cacheKey: String
        var fromServer: Pair<ServerMobileMoicaClient, MobileMoicaEnvironment>? = null
        if (server != null) {
            // Asked again right before the ID number goes out: the server must still say it holds an SP account.
            val environment = try {
                model.server.mobileMoica(server)
            } catch (e: Exception) {
                throw SigningException(tr(Res.string.moica_server_unknown) + model.describe(e), e)
            } ?: throw SigningException(tr(Res.string.msg_moica_server_none))
            val serverClient = ServerMobileMoicaClient(model.http, server, model.server.tokenFor(server))
            fromServer = serverClient to environment
            client = serverClient
            cacheKey = "server:" + server + ":" + choice.idNumber
        } else {
            if (sp == null) throw SigningException(tr(Res.string.msg_moica_no_sp))
            if (!sp.builtIn) mobileMoicaSp = sp
            client = TwFidoClient(model.http, sp.environment, MobileMoicaCredentials(sp.serviceId.trim(), sp.aesKeyBase64.trim()))
            cacheKey = sp.environment.name + ":" + sp.serviceId + ":" + choice.idNumber
        }
        val returnUrl = model.platform.mobileMoicaReturnUrl ?: ""
        val signer = MobileMoicaSigner(
            client, choice.idNumber, choice.mode, hint.take(60),
            openApp = { model.platform.openExternal(it) }, returnUrl = returnUrl,
            onStatus = { busy.value = it }, certificate = mobileMoicaCerts[cacheKey],
        )
        val moica = TwPkiAnchors.moicaG3.encoded.toByteArray()
        val cert = mobileMoicaCerts[cacheKey] ?: run {
            busy.value = tr(Res.string.step_moica_first)
            val c = signer.load()
            fromServer?.let { (serverClient, environment) -> checkServerCertificate(serverClient, environment, c, moica) }
            c.also { mobileMoicaCerts[cacheKey] = it }
        }
        return if (PlatformCrypto.certificateSignedBy(cert, moica)) signer.withIntermediates(listOf(moica)) else signer
    }

    /**
     * A server could answer with any key pair, so its first answer must show that the request really went through
     * the Ministry of the Interior: the environment the sign request ran in is the one `/info` named, and in the
     * production environment the certificate is issued by MOICA G3. Test-environment certificates come from the
     * UAT CA, which this app does not carry, so they are only marked.
     */
    private fun checkServerCertificate(client: ServerMobileMoicaClient, expected: MobileMoicaEnvironment, cert: ByteArray, moica: ByteArray) {
        val ran = client.environment
        if (ran != null && ran != expected) {
            throw SigningException(tr(Res.string.msg_moica_env_mismatch, ran.title, expected.title))
        }
        when (expected) {
            MobileMoicaEnvironment.PRODUCTION -> if (!PlatformCrypto.certificateSignedBy(cert, moica)) {
                throw SigningException(tr(Res.string.msg_moica_not_g3))
            }
            MobileMoicaEnvironment.UAT -> busy.value = tr(Res.string.msg_moica_uat)
        }
    }

    /** Adds MOICA G3 after a citizen certificate that a store or token returned without its issuer. */
    private fun withMoicaChain(signer: DocumentSigner): DocumentSigner {
        val chain = signer.certificateChain
        if (chain.size != 1) return signer
        val moica = TwPkiAnchors.moicaG3.encoded.toByteArray()
        if (!PlatformCrypto.certificateSignedBy(chain.first(), moica)) return signer
        return object : DocumentSigner by signer {
            override val certificateChain = chain + listOf(moica)
        }
    }

    /** A card signer with its certificate read (first tap); MOICA G3 is added to the chain when it issued the card. */
    private suspend fun cardSigner(choice: SignerChoice.Card): GpkiTapSigner {
        busy.value = if (choice.reader.external) tr(Res.string.step_insert_moica, choice.reader.name) else tr(Res.string.step_tap_moica)
        val moica = TwPkiAnchors.moicaG3.encoded.toByteArray()
        val probe = GpkiTapSigner(choice.reader.reader, choice.pin)
        val cert = probe.load()
        val intermediates = if (PlatformCrypto.certificateSignedBy(cert, moica)) listOf(moica) else emptyList()
        return if (intermediates.isEmpty()) probe else GpkiTapSigner(choice.reader.reader, choice.pin, intermediates).also { it.load() }
    }

    /**
     * A PIV card signer with its certificate read (first tap). A PIV card does not carry its issuer chain in a fixed
     * slot, so only the leaf certificate is used; the verifier builds the chain from its trust store.
     */
    private suspend fun pivSigner(choice: SignerChoice.Piv): PivTapSigner {
        busy.value = if (choice.reader.external) tr(Res.string.step_keep_piv, choice.reader.name) else tr(Res.string.step_tap_piv)
        val signer = PivTapSigner(choice.reader.reader, choice.pin, choice.slot)
        signer.load()
        return signer
    }

    /**
     * Reads every usable certificate on a PIV card in one tap (no PIN), so the signing screen can list all the
     * certificates and let the user pick a slot instead of the wallet choosing one.
     */
    suspend fun pivCertificates(reader: NfcReaderOption): List<PivCard.KeyInfo> {
        val message = if (reader.external) tr(Res.string.step_keep_piv_list, reader.name)
            else tr(Res.string.step_tap_piv_list)
        return reader.reader.scan(message, tagInteractionFunc = { tag ->
            val card = PivCard(NfcCardChannel(tag))
            card.connect()
            card.allSigningKeys()
        })
    }

    /** The wallet's own P-256 key (document-signer identity) with a self-issued certificate in [name]. */
    private suspend fun walletSigner(name: String): DocumentSigner {
        val key = identity(HolderIdentities.DOCUMENT_SIGNER)
        val subject = name.trim().ifEmpty { tr(Res.string.wallet_user) }
        val certKey = "wallet-cert:" + key.alias + ":" + subject
        val t = model.storage.getTable(metaTable)
        // A certificate kept from before self-issued certificates named their extKeyUsage is made again, since C2PA
        // claim signatures require one (C2PA 14.5.1).
        val kept = t.get(certKey)?.toByteArray()
        val cert = kept?.takeIf { !selfIssuedNeedsRenewal(it) } ?: DocumentSigning.selfIssuedCertificate(
            spki(key.ecPublicKey), subject, { data -> key.signingKey("ES256").sign(data).toDerEncoded() }, SignerKeyType.EC_P256, 3650,
        ).also { if (kept == null) t.insert(certKey, ByteString(it)) else t.update(certKey, ByteString(it)) }
        return object : DocumentSigner {
            override val certificateChain = listOf(cert)
            override val keyType = SignerKeyType.EC_P256
            override val source = SignerSource.WALLET
            override suspend fun sign(data: ByteArray): ByteArray = key.signingKey("ES256").sign(data).toDerEncoded()
        }
    }

    /**
     * Held credentials of highly trusted issuers (T1, T2) that the wallet did not issue itself and whose status the
     * shared status policy does not reject at the credential's risk (revoked, or suspended or unchecked where the risk
     * forbids it), with the holder's name where a claim gives it: what an identity claims aggregation may list.
     */
    suspend fun icaCandidates(): List<IcaCandidate> = model.documents.value.mapNotNull { doc ->
        val record = doc.issuanceRecord ?: return@mapNotNull null
        val tier = runCatching { TrustTier.valueOf(record.tier) }.getOrNull() ?: return@mapNotNull null
        if (tier != TrustTier.T1 && tier != TrustTier.T2) return@mapNotNull null
        if (TrustLabel.SELF_ISSUED.name in record.labels || record.profile == PROFILE) return@mapNotNull null
        if (model.status.decision(doc).verdict == StatusVerdict.REJECT) return@mapNotNull null
        val credential = runCatching { doc.getCertifiedCredentials().firstOrNull() }.getOrNull() ?: return@mapNotNull null
        val claims = runCatching { ClaimReader.read(credential, model.documentTypes) }.getOrDefault(emptyList())
        val issuer = record.credentialIssuer
        IcaCandidate(
            documentId = doc.identifier,
            title = doc.displayName ?: record.configurationId,
            name = holderName(claims.map { Triple(it.path, it.label, it.value) }),
            providerId = issuer,
            providerName = record.anchorName?.takeIf { it.isNotBlank() } ?: Regex("^https?://([^/:]+)").find(issuer)?.groupValues?.get(1) ?: issuer,
            verifiedAt = Instant.fromEpochSeconds(record.issuedAt),
            tier = tier,
        )
    }

    /** The identity claims aggregation of [c]: the chosen held credentials, signed by the wallet's aggregator key. */
    private suspend fun identityAggregation(c: C2paChoice): C2paIdentityAggregation {
        val candidates = icaCandidates().associateBy { it.documentId }
        val identities = c.aggregation.map { (id, type) ->
            val k = candidates[id] ?: throw SigningException(tr(Res.string.msg_ica_credential_gone))
            if (type == CawgAggregation.DOCUMENT_VERIFICATION && k.name == null) throw SigningException(tr(Res.string.msg_ica_no_name, k.title))
            CawgVerifiedIdentity(type = type, name = k.name, verifiedAt = k.verifiedAt, providerId = k.providerId, providerName = k.providerName)
        }
        return C2paIdentityAggregation(aggregatorSigner(c.aggregationEdDsa), identities)
    }

    /**
     * The wallet's identity claims aggregator key: P-256 in the platform's secure area (ES256), or an Ed25519 key in
     * the software secure area (EdDSA) for validators built on c2pa-rs, which verify no other algorithm.
     */
    private suspend fun aggregatorSigner(edDsa: Boolean): IcaSigner {
        if (!edDsa) {
            val key = identity(HolderIdentities.IDENTITY_AGGREGATOR)
            return IcaSigner.of(key.ecPublicKey) { data -> key.signingKey("ES256").signEc(data).toCoseEncoded() }
        }
        val backend = model.backends.firstOrNull { !it.protection.hardware && KeyAlgorithm.EDDSA in it.algorithms } ?: throw SigningException(tr(Res.string.msg_ica_no_ed25519))
        val key = model.holderIdentities.getOrCreate(HolderIdentities.IDENTITY_AGGREGATOR_EDDSA, "did:jwk", backend.secureArea,
            backend.settings(ByteString(PlatformCrypto.randomBytes(16)), true, KeyAlgorithm.EDDSA))
        return IcaSigner.of(key.ecPublicKey) { data -> key.signingKey().signEc(data).toCoseEncoded() }
    }

    /** The progress line while [choice] signs (a card asks to be held to the reader again). */
    private fun signingStep(choice: SignerChoice): String = when (choice) {
        is SignerChoice.Card -> tr(Res.string.step_sign_moica)
        is SignerChoice.Piv -> tr(Res.string.step_sign_piv)
        is SignerChoice.OpenPgp -> if (choice.reader.external) tr(Res.string.step_sign_pgp_usb) else tr(Res.string.step_sign_pgp_nfc)
        is SignerChoice.MobileMoica -> tr(Res.string.step_sign_mobile)
        is SignerChoice.Csc -> tr(Res.string.step_sign_csc)
        else -> tr(Res.string.step_signing)
    }

    /**
     * The key that signs a credential the wallet issues itself ([choice]; docs/design/self-issued-keys.md). The
     * wallet's own issuer key is T3; the holder's own X.509 key is rated as a document signer and the OpenPGP key by
     * the OpenPGP list, never above T2 since the content stays the holder's statement. A card is read here (its first
     * tap) and signs on a further tap; [what] names the credential where a signing service shows a reason. A key whose
     * trust fails (T4) or that cannot sign a JWS is refused, since every verifier would reject the credential.
     */
    internal suspend fun selfIssuer(choice: IssuerChoice, what: String): SelfIssuerKey = when (choice) {
        IssuerChoice.Wallet -> {
            val name = tr(Res.string.derive_issuer_name)
            SelfIssuerKey(
                diw.wallet.core.document.derived.SelfIssuedSignature.wallet(identity(HolderIdentities.DOCUMENT_ISSUER)),
                TrustDecision(TrustTier.T3, TrustEnvironment.USER, official = false, anchorName = name, labels = setOf(TrustLabel.SELF_ISSUED)),
                name,
            )
        }
        is IssuerChoice.X509 -> {
            val (signer, chain, trust) = selfIssuerX509(choice.signer, what)
            if (signer.keyType != SignerKeyType.RSA && signer.keyType != SignerKeyType.EC_P256) throw SigningException(tr(Res.string.msg_issuer_key_type))
            SelfIssuerKey(diw.wallet.core.verifier.declaration.CertificateJwsSigner(signer, chain), trust, trust.anchorName ?: signer.source.title)
        }
        is IssuerChoice.OpenPgp -> selfIssuerOpenPgp(choice.card)
    }

    /**
     * The holder's own X.509 signer for a self-issued credential: the key with its certificate read, the chain to send
     * (completed with the intermediates the wallet knows) and the signer's trust as a document signer. The returned
     * signer shows the signing step before each signature.
     */
    private suspend fun selfIssuerX509(choice: SignerChoice, what: String): Triple<DocumentSigner, List<ByteArray>, TrustDecision> {
        val read = signer(choice, what)
        if (read.certificateChain.isEmpty()) throw SigningException(tr(Res.string.msg_issuer_no_certificate))
        val leaf = read.certificateChain.first()
        val certs = read.certificateChain.map { X509Cert(ByteString(it)) }
        val sent = model.trust.chainToSend(certs).map { it.encoded.toByteArray() }
        val chain = sent.takeIf { it.firstOrNull()?.contentEquals(leaf) == true } ?: read.certificateChain
        val name = DocumentSigning.certificateSummary(leaf)?.first ?: read.source.title
        val decided = model.trust.decide(TrustRole.DOCUMENT, chain.map { X509Cert(ByteString(it)) }, Clock.System.now())
        val trust = diw.wallet.core.document.derived.SelfIssuedSignature.decision(decided, name)
        if (trust.tier == TrustTier.T4) throw SigningException(tr(Res.string.msg_issuer_untrusted, name, decided.reasons.joinToString(tr(Res.string.sep_list)).ifEmpty { "-" }))
        val step = signingStep(choice)
        val signer = object : DocumentSigner by read {
            override suspend fun sign(data: ByteArray): ByteArray {
                busy.value = step
                return read.sign(data)
            }
        }
        return Triple(signer, chain, trust)
    }

    /**
     * The signature key of the holder's OpenPGP card for a self-issued credential: the card is read (first tap) and its
     * keys join the OpenPGP list as the holder's own when they are not listed yet; the credential names the signing
     * key's fingerprint and carries the listed certificate, and each signature is an OpenPGP detached signature made
     * on a further tap.
     */
    private suspend fun selfIssuerOpenPgp(choice: SignerChoice.OpenPgp): SelfIssuerKey {
        val signer = openPgpSigner(choice, x509 = false)
        val info = signer.info ?: throw SigningException(tr(Res.string.msg_pgp_not_read))
        val key = signer.signatureKey
        val body = key.packet ?: throw SigningException(tr(Res.string.core_pgpc_rebuild_sign, key.fingerprintText ?: tr(Res.string.core_none)))
        val fpr = DocCryptoUtil.hex(OpenPgpPackets.fingerprint(body)).uppercase()
        val listed = model.openPgp.holder(fpr)
        if (listed == null || listed.trust == OpenPgpTrust.UNVERIFIED) runCatching { model.openPgp.addCard(info) }
        val entry = model.openPgp.holder(fpr)
        val name = entry?.info?.name ?: info.cardholder ?: info.label
        val tier = when (entry?.trust) {
            OpenPgpTrust.OWN_CARD, OpenPgpTrust.VERIFIED -> TrustTier.T2
            OpenPgpTrust.DISTRUSTED -> throw SigningException(tr(Res.string.msg_issuer_pgp_distrusted, name))
            else -> TrustTier.T3
        }
        val trust = diw.wallet.core.document.derived.SelfIssuedSignature.decision(
            TrustDecision(tier, TrustEnvironment.USER, official = false, anchorName = name + " (" + (entry?.trust ?: OpenPgpTrust.UNVERIFIED).title + ")", labels = setOf(TrustLabel.USER_ANCHOR)),
            name,
        )
        val step = OpenPgpModel.tapMessage(choice.reader, tr(Res.string.step_same_card))
        val jws = diw.wallet.core.document.derived.OpenPgpJwsSigner(fpr, entry?.certificate?.fromBase64()) { data ->
            busy.value = step
            signer.signDetached(data)
        }
        return SelfIssuerKey(jws, trust, trust.anchorName ?: name)
    }

    /**
     * The trust of a credential just signed with the holder's own key, by the same check a verifier runs
     * ([diw.wallet.core.document.derived.SelfIssuedSignature.check] with this wallet's sources): an OpenPGP key that is
     * revoked or expired, or a certificate the sources reject, is refused here instead of being saved with the tier read
     * before signing. The wallet key keeps its fixed T3.
     */
    internal suspend fun confirmSelfIssued(signer: SelfIssuerKey, compact: String): SelfIssuerKey {
        if (!signer.ownKey) return signer
        val checked = try {
            diw.wallet.core.document.derived.SelfIssuedSignature.check(compact.substringBefore('~'), trustSource)
        } catch (e: diw.wallet.core.util.ProtocolException) {
            throw SigningException(tr(Res.string.msg_issuer_untrusted, signer.anchorName, e.message ?: "-"))
        }
        if (checked.trust.tier == TrustTier.T4) throw SigningException(
            tr(Res.string.msg_issuer_untrusted, checked.signer, checked.trust.reasons.joinToString(tr(Res.string.sep_list)).ifEmpty { "-" }),
        )
        return SelfIssuerKey(signer.signer, checked.trust, checked.trust.anchorName ?: signer.anchorName)
    }

    /**
     * Runs [block], which signs with the holder's own key from outside this tab's actions (a web record kept from the
     * zkTLS screens): the signing steps show on this tab's busy line and the CSC prompt, so the line is cleared when the
     * block ends, unless one of this tab's own actions is running.
     */
    internal suspend fun <T> signingOutside(block: suspend () -> T): T = try {
        block()
    } finally {
        if (running == null) busy.value = null
    }

    /** The IssuanceRecord fields that say who signed a self-issued credential. */
    private fun SelfIssuerKey.recordTrust(): Triple<String, String, List<String>> =
        Triple(trust.tier.name, (trust.environment ?: TrustEnvironment.USER).id, trust.labels.map { it.name })

    private suspend fun identity(profile: String): HolderKey {
        val backend = model.backends.first()
        val userAuth = model.settings.requireUserAuth || !backend.protection.hardware
        return model.holderIdentities.getOrCreate(profile, "did:key", backend.secureArea, backend.settings(ByteString(PlatformCrypto.randomBytes(16)), userAuth))
    }

    // ---------------------------------------------------------------- derived credentials

    /**
     * Derives a credential from [f]: an SD-JWT VC with [claims] in the documents list, issued by the wallet's
     * document issuer key, with the document check and a time stamp as evidence. Signing the document itself is a
     * separate step (PAdES, CAdES, XAdES); a signature made before deriving is part of the document check.
     */
    fun derive(
        f: StoredFile,
        claims: List<DerivedClaim>,
        timestamp: Boolean,
        validDays: Int?,
        zk: ZkPdfChoice? = null,
        /** Who signs the credential: the wallet's issuer key, or the holder's own X.509 or OpenPGP key. */
        issuer: IssuerChoice = IssuerChoice.Wallet,
    ) = run(tr(Res.string.step_derive)) {
        val data = data(f.id)
        // A zkPDF proof is planned first, so a file the template does not fit fails before anything is created.
        val zkPlan = zk?.let { choice ->
            val plan = zkPdfPlan(data, choice.profileId, choice.predicates)
            val local = model.zk.pdf() ?: throw SigningException(tr(Res.string.msg_no_zkpdf))
            if (choice.remote) {
                val (remote, composition) = remoteProver(local, choice.place)
                // A remote proof waits on the host's queue as well, so it gets the longer time limit.
                Triple(ZkPdfChoice(choice.profileId, choice.predicates, composition, extended = true, place = choice.place), plan, remote)
            } else {
                if (!local.ready(choice.composition, true)) throw SigningException(tr(Res.string.msg_zkpdf_circuits))
                Triple(choice, plan, local)
            }
        }
        issueDerived(f, data, claims, timestamp, validDays, zkPlan?.second, key = null, issuer = issuer) { holderKey ->
            zkPlan?.let { (choice, plan, engine) -> provePdf(f, data, plan, holderKey, choice, engine) }
        }
    }

    /**
     * Issues an ISO/IEC 23220 Photo ID mdoc from the electronic passport [f] (docs/design/zkpassport.md 5.4 item 3):
     * the person fields from DG1, the portrait from DG2, and DG1, DG2 and the security object in the data groups
     * namespace, signed by the wallet's document issuer key under a self-signed certificate. A Photo ID made from the
     * same file earlier is replaced.
     */
    fun issuePhotoId(f: StoredFile, issuer: IssuerChoice = IssuerChoice.Wallet) = run(tr(Res.string.step_photo_id)) {
        val dump = MrtdDump.decode(data(f.id)) ?: throw SigningException(tr(Res.string.msg_photo_id_no_dg1))
        val now = Clock.System.now()
        val elements = TravelDocumentPhotoId.elements(dump, now) ?: throw SigningException(tr(Res.string.msg_photo_id_no_dg1))
        val validUntil = TravelDocumentPhotoId.validUntil(dump, now)
        if (validUntil <= now) throw SigningException(tr(Res.string.msg_photo_id_expired))
        val doc = withContext(model.unlockProvider) {
            // The wallet's issuer key, or the holder's own EC P-256 certificate (mdoc accepts no RSA and no OpenPGP key).
            val own = when (issuer) {
                IssuerChoice.Wallet -> null
                is IssuerChoice.X509 -> selfIssuerX509(issuer.signer, tr(Res.string.photo_id_title)).also { (signer, _, _) ->
                    if (signer.keyType != SignerKeyType.EC_P256) throw SigningException(tr(Res.string.core_photo_id_p256_only))
                }
                is IssuerChoice.OpenPgp -> throw SigningException(tr(Res.string.msg_photo_id_no_openpgp))
            }
            val issuerKey = if (own == null) identity(HolderIdentities.DOCUMENT_ISSUER) else null
            val ownName = own?.third?.anchorName
            busy.value = tr(Res.string.step_photo_id)
            val keys = model.keyRequest()
            val person = elements[TravelDocumentPhotoId.NAMESPACE].orEmpty()
            val name = listOfNotNull(person["given_name"], person["family_name"]).joinToString(" ") { it.asTstr }
            val record = IssuanceRecord(
                credentialIssuer = issuerKey?.did ?: diw.wallet.core.document.derived.SelfIssuedSignature.x509Issuer(own!!.second.first()),
                configurationId = PHOTO_ID_CONFIGURATION,
                format = "mso_mdoc",
                docType = TravelDocumentPhotoId.DOCTYPE,
                tier = own?.third?.tier?.name ?: TrustTier.T3.name,
                environment = (own?.third?.environment ?: TrustEnvironment.USER).id,
                official = false,
                anchorName = ownName ?: tr(Res.string.derive_issuer_name),
                labels = own?.third?.labels?.map { it.name } ?: listOf(TrustLabel.SELF_ISSUED.name),
                issuedAt = now.epochSeconds,
                keyStorage = keys.keyStorage,
                specs = listOf("ISO/IEC 23220-2", "ISO/IEC 18013-5"),
                claimNames = TravelDocumentPhotoId.labels,
                profile = PROFILE,
            )
            // Named by the document, not the holder: two Photo IDs of the same person differ by their passports.
            val documentName = DerivedNames.travelDocument(dump, now.toString().take(4).toInt())
            val created = model.documentStore.createDocument(
                displayName = tr(Res.string.photo_id_title) + (documentName ?: name.takeIf { it.isNotBlank() })?.let { "・$it" }.orEmpty(),
                typeDisplayName = tr(Res.string.photo_id_type),
                appData = record.encode(),
            )
            try {
                val credential = KeyBoundMdocCredential.create(
                    created, null, CredentialDomains.MDOC, keys.secureArea, TravelDocumentPhotoId.DOCTYPE,
                    keys.createKeySettings(ByteString(PlatformCrypto.randomBytes(16))),
                )
                val deviceKey = credential.secureArea.getKeyInfo(credential.alias).ecPublicKey
                credential.certify(
                    if (own != null) TravelDocumentPhotoId.issuerSigned(own.first, own.second, elements, deviceKey, now, validUntil)
                    else TravelDocumentPhotoId.issuerSigned(issuerKey!!, elements, deviceKey, now, validUntil),
                )
                created.edit { provisioned = true }
            } catch (e: Exception) {
                model.documentStore.deleteDocument(created.identifier)
                throw e
            }
            (file(f.id) ?: f).photoIdDocumentId?.let { old -> runCatching { model.documentStore.deleteDocument(old) } }
            save((file(f.id) ?: f).copy(photoIdDocumentId = created.identifier))
            created
        }
        model.documents.value = model.documentStore.listDocuments()
        model.platform.registerDigitalCredentials(model)
        val labels = elements.values.flatMap { it.keys }.map { TravelDocumentPhotoId.labels[it] ?: it }
        model.record(HistoryKind.ISSUED, doc.issuanceRecord?.anchorName ?: tr(Res.string.derive_issuer_name), null, listOf(doc.displayName ?: f.name), labels)
        model.message.value = tr(Res.string.msg_photo_id_issued)
    }

    /** The zkPDF plan of [data] for the template [profileId]; fails when the template does not fit or proves nothing. */
    private suspend fun zkPdfPlan(data: ByteArray, profileId: String, predicates: List<ZkPdfPredicate>): ZkPdfPlan {
        val profile = ZkPdfProfiles.find(profileId, model.settings.testEnvironment) ?: throw SigningException(tr(Res.string.msg_no_layout))
        val plan = withContext(Dispatchers.Default) {
            try { ZkPdfPlanner.plan(data, profile, predicates) } catch (_: PdfException) { null }
        } ?: throw SigningException(tr(Res.string.msg_layout_mismatch, profile.title))
        if (plan.slots.isEmpty()) throw SigningException(tr(Res.string.msg_layout_no_fields, profile.title))
        return plan
    }

    /** A credential key made before its credential: the desktop route binds the proof to it before anything is issued. */
    private class HeldKey(val secureArea: SecureArea, val alias: String)

    /**
     * Issues the derived credential of [f] and stores it. [prove] runs once the credential key exists (a key in
     * [key] when the proof was made for it earlier) and before signing, so a proof is always bound to the key of the
     * credential that carries it.
     */
    private suspend fun issueDerived(
        f: StoredFile,
        data: ByteArray,
        claims: List<DerivedClaim>,
        timestamp: Boolean,
        validDays: Int?,
        plan: ZkPdfPlan?,
        key: HeldKey?,
        issuer: IssuerChoice = IssuerChoice.Wallet,
        prove: suspend (EcPublicKey) -> ZkPdfCreated?,
    ) {
        val zkNames = plan?.slots?.map { it.claim }.orEmpty().toSet()
        // A proven field replaces a field of the same name read from the text layer.
        val textClaims = claims.filter { it.name !in zkNames && !DerivedCredentials.isProofClaim(it.name) }
        if (textClaims.isEmpty() && plan == null) throw SigningException(tr(Res.string.derive_choose_one))
        // The evidence states the result as of now, never a report cached from an earlier check.
        val report = refreshed(f).report ?: DocumentInspector.inspect(data, f.name, trustSource)
        val now = Clock.System.now()
        val validUntil = validDays?.let { now + it.days }
        val document = DerivedDocument(f.sha256, f.mediaType, f.size)
        val travel = if (report.format == DocumentFormat.EMRTD) MrtdDump.decode(data) else null
        val vct = if (travel != null) TravelDocumentFields.VCT else DerivedCredentials.VCT
        val evidence = buildList {
            if (travel != null) TravelDocumentFields.evidence(report, travel)?.let { add(it) }
            else add(DerivedCredentials.signatureEvidence(report))
            val stamp = f.timestamps.lastOrNull { it.trusted }?.let { it.token.fromBase64() }
                ?: if (timestamp) { busy.value = tr(Res.string.step_get_timestamp); timestamper().timestamp(data) } else null
            stamp?.let { add(DerivedCredentials.timestampEvidence(it, DocumentInspector.verifyTimestamp(it, data, trustSource))) }
        }
        val zkLabels = plan?.let { p ->
            p.slots.associate { s -> s.claim to (p.profile.field(s.claim)?.label ?: s.claim) } +
                p.slots.associate { s -> ZkPdfEvidence.OPEN_PREFIX + s.claim to tr(Res.string.derive_zk_opening, p.profile.field(s.claim)?.label ?: s.claim) } +
                (ZkPdfEvidence.CLAIM to tr(Res.string.derive_zk_claim))
        }.orEmpty()
        // Named by what the document is and what sets it apart, never by the file name.
        val title = derivedName(f, travel, report)
        val doc = withContext(model.unlockProvider) {
            busy.value = tr(Res.string.step_derive)
            // The holder's own key is read first (a card's first tap), so a refused key leaves nothing behind.
            val signer = selfIssuer(issuer, title)
            busy.value = tr(Res.string.step_derive)
            val keys = model.keyRequest()
            val (tier, environment, trustLabels) = signer.recordTrust()
            val record = IssuanceRecord(
                credentialIssuer = signer.issuer,
                configurationId = CONFIGURATION,
                format = "dc+sd-jwt",
                vct = vct,
                tier = tier,
                environment = environment,
                official = false,
                anchorName = signer.anchorName,
                labels = trustLabels,
                issuedAt = now.epochSeconds,
                keyStorage = keys.keyStorage,
                specs = listOf("IETF SD-JWT VC") + if (issuer is IssuerChoice.OpenPgp) listOf("OpenPGP (RFC 9580)") else emptyList(),
                claimNames = DerivedCredentials.claimLabels + (if (travel != null) TravelDocumentFields.labels else emptyMap()) + textClaims.filter { it.label != null }.associate { it.name to it.label!! } + zkLabels,
                profile = PROFILE,
            )
            val created = model.documentStore.createDocument(
                displayName = title,
                typeDisplayName = tr(if (travel != null) Res.string.files_derived_travel else Res.string.files_derived),
                appData = record.encode(),
            )
            try {
                val credential = if (key != null) {
                    KeyBoundSdJwtVcCredential.createForExistingAlias(created, null, CredentialDomains.SD_JWT, key.secureArea, vct, key.alias)
                } else {
                    KeyBoundSdJwtVcCredential.create(
                        created, null, CredentialDomains.SD_JWT, keys.secureArea, vct,
                        keys.createKeySettings(ByteString(PlatformCrypto.randomBytes(16))),
                    )
                }
                val holderKey = credential.secureArea.getKeyInfo(credential.alias).ecPublicKey
                val proven = prove(holderKey)
                val disclosures = DerivedCredentials.jsonDisclosures(
                    textClaims.map { it.name to it.element } + proven?.disclosures().orEmpty(),
                )
                val compact = DerivedCredentials.sdJwtVc(signer.signer, holderKey, document, evidence, disclosures, now, validUntil, vct)
                val confirmed = confirmSelfIssued(signer, compact)
                credential.certify(compact.encodeToByteString())
                created.edit {
                    if (confirmed !== signer) appData = record.withTrust(confirmed.trust).copy(environment = (confirmed.trust.environment ?: TrustEnvironment.USER).id).encode()
                    provisioned = true
                }
            } catch (e: Exception) {
                model.documentStore.deleteDocument(created.identifier)
                throw e
            }
            // A credential derived earlier from the same file is replaced, and a request waiting for the desktop is done.
            (file(f.id) ?: f).derivedDocumentId?.let { old -> runCatching { model.documentStore.deleteDocument(old) } }
            save((file(f.id) ?: f).copy(derivedDocumentId = created.identifier, zkPdfPending = null))
            created
        }
        model.documents.value = model.documentStore.listDocuments()
        model.platform.registerDigitalCredentials(model)
        val labels = textClaims.map { DerivedCredentials.labelOf(it) } +
            plan?.let { p -> p.slots.map { s -> (p.profile.field(s.claim)?.label ?: s.claim) + tr(Res.string.derive_zk_suffix) } }.orEmpty()
        model.record(HistoryKind.ISSUED, doc.issuanceRecord?.anchorName ?: tr(Res.string.derive_issuer_name), null, listOf(doc.displayName ?: f.name), labels)
        model.message.value = if (plan != null) tr(Res.string.msg_derived_zk) else tr(Res.string.msg_derived)
        show(Screen.FileDetail(f.id))
    }

    /**
     * The name of a credential derived from [f] ([DerivedNames]): a travel document by its kind, state and expiry,
     * any other document by what its content says it is.
     */
    private suspend fun derivedName(f: StoredFile, travel: MrtdDump?, report: DocumentReport?): String {
        val year = Clock.System.now().toString().take(4).toInt()
        travel?.let { DerivedNames.travelDocument(it, year) }?.let { return it }
        val text = if (travel == null) runCatching { documentText(f) }.getOrNull() else null
        return DerivedNames.document(text, report ?: f.report, f.source, f.period, f.addedAt)
    }

    /**
     * Gives the derived credentials and Photo IDs made before names were taken from the document (2026-12-24) the
     * name they would get now, once: they were named by the file name or by the document's first line, which told two
     * records of one office, or two passports, apart from nothing.
     */
    suspend fun renameDerived() {
        if (model.settings.derivedNames >= DERIVED_NAMES) return
        val year = Clock.System.now().toString().take(4).toInt()
        for (f in files.value) {
            val ids = listOfNotNull(f.derivedDocumentId, f.photoIdDocumentId)
            if (ids.isEmpty()) continue
            val travel = if (f.report?.format == DocumentFormat.EMRTD) runCatching { MrtdDump.decode(data(f.id)) }.getOrNull() else null
            val name = runCatching { derivedName(f, travel, null) }.getOrNull() ?: continue
            for (id in ids) {
                val doc = runCatching { model.documentStore.lookupDocument(id) }.getOrNull() ?: continue
                val wanted = if (id == f.photoIdDocumentId) {
                    tr(Res.string.photo_id_title) + (travel?.let { DerivedNames.travelDocument(it, year) } ?: continue).let { "・$it" }
                } else name
                if (doc.displayName != wanted) runCatching { doc.edit { displayName = wanted } }
            }
        }
        model.documents.value = model.documentStore.listDocuments()
        model.updateSettings { it.copy(derivedNames = DERIVED_NAMES) }.join()
    }

    // ---------------------------------------------------------------- identity bundle

    /**
     * Issues an identity bundle ([IdentityBundle.VCT]): a credential of its own, not derived from a file, issued by
     * the wallet's document issuer key or the holder's own X.509 or OpenPGP key ([issuer]) and bound to a new
     * credential key. It is based on the holder's personal
     * information [person] and carries the claims [names] of the sources the holder chose ([chosen]); the evidence
     * labels each claim with its source's trust. The sources are read and checked again first: if one no longer
     * links, or a claim would come from another source or with another value than on the screen, nothing is issued.
     */
    fun issueIdentityBundle(
        person: BundlePerson,
        chosen: List<IdentityBundle.Candidate>,
        names: Set<String>,
        validDays: Int?,
        issuer: IssuerChoice = IssuerChoice.Wallet,
        dropped: Set<String> = emptySet(),
    ) = run(tr(Res.string.step_bundle)) {
        if (names.isEmpty()) throw SigningException(tr(Res.string.derive_choose_one))
        val base = person.source()
        val shown = IdentityBundle.merge(emptyList(), chosen)
        val ids = chosen.map { it.source.id }.toSet()
        val confirmed = ids + chosen.flatMap { c -> c.path.map { it.id } }
        val fresh = IdentityBundle.link(base, bundleSources(base), confirmed).filter { it.source.id in ids }
        val merged = IdentityBundle.merge(emptyList(), fresh)
        val before = shown.claims.associate { it.name to it.value }
        val after = merged.claims.associate { it.name to it.value }
        val moved = names.any { n ->
            shown.sourceOf[n]?.id != merged.sourceOf[n]?.id || before[n] != after[n] || shown.giversOf(n).map { it.id } != merged.giversOf(n).map { it.id }
        }
        if (fresh.size != ids.size || fresh.any { !it.usable } || moved) throw SigningException(tr(Res.string.bundle_changed))
        val now = Clock.System.now()
        // Values the holder left out (or did not tick in) go before the evidence is written, so it matches the claims.
        val picked = IdentityBundle.pick(merged, dropped)
        val evidence = IdentityBundle.evidence(base, picked, names, now) ?: throw SigningException(tr(Res.string.derive_choose_one))
        val claims = picked.claims.filter { it.name in names }
        val validUntil = validDays?.let { now + it.days }
        val title = tr(Res.string.bundle_name)
        val doc = withContext(model.unlockProvider) {
            busy.value = tr(Res.string.step_bundle)
            // The holder's own key is read first (a card's first tap), so a refused key leaves nothing behind.
            val signer = selfIssuer(issuer, title)
            busy.value = tr(Res.string.step_bundle)
            val keys = model.keyRequest()
            val (tier, environment, trustLabels) = signer.recordTrust()
            val record = IssuanceRecord(
                credentialIssuer = signer.issuer,
                configurationId = BUNDLE_CONFIGURATION,
                format = "dc+sd-jwt",
                vct = IdentityBundle.VCT,
                tier = tier,
                environment = environment,
                official = false,
                anchorName = signer.anchorName,
                labels = trustLabels,
                issuedAt = now.epochSeconds,
                keyStorage = keys.keyStorage,
                specs = listOf("IETF SD-JWT VC") + if (issuer is IssuerChoice.OpenPgp) listOf("OpenPGP (RFC 9580)") else emptyList(),
                claimNames = IdentityBundle.labels + claims.filter { it.label != null }.associate { it.name to it.label!! },
                profile = PROFILE,
            )
            // The date tells one bundle from another made later from other sources; the type says what it is.
            val created = model.documentStore.createDocument(displayName = tr(Res.string.bundle_name_dated, title, now.toString().take(10)), typeDisplayName = title, appData = record.encode())
            try {
                val credential = KeyBoundSdJwtVcCredential.create(
                    created, null, CredentialDomains.SD_JWT, keys.secureArea, IdentityBundle.VCT,
                    keys.createKeySettings(ByteString(PlatformCrypto.randomBytes(16))),
                )
                val holderKey = credential.secureArea.getKeyInfo(credential.alias).ecPublicKey
                val compact = DerivedCredentials.sdJwtVc(signer.signer, holderKey, null, listOf(evidence), DerivedCredentials.disclosures(claims), now, validUntil, IdentityBundle.VCT)
                val confirmed = confirmSelfIssued(signer, compact)
                credential.certify(compact.encodeToByteString())
                created.edit {
                    if (confirmed !== signer) appData = record.withTrust(confirmed.trust).copy(environment = (confirmed.trust.environment ?: TrustEnvironment.USER).id).encode()
                    provisioned = true
                }
            } catch (e: Exception) {
                model.documentStore.deleteDocument(created.identifier)
                throw e
            }
            created
        }
        model.documents.value = model.documentStore.listDocuments()
        model.platform.registerDigitalCredentials(model)
        model.record(HistoryKind.ISSUED, doc.issuanceRecord?.anchorName ?: tr(Res.string.derive_issuer_name), null, listOf(title), claims.map { it.label ?: IdentityBundle.labelOf(it.name) })
        model.message.value = tr(Res.string.msg_bundle_issued)
        show(Screen.DocumentDetail(doc.identifier))
    }

    /**
     * Runs the zkPDF proof of [plan] for the credential key [holderKey] as a background proof (one at a time, with a
     * time limit and cancellation from the screen), showing the segment progress. Nothing unproven is returned.
     */
    private suspend fun provePdf(
        f: StoredFile,
        pdf: ByteArray,
        plan: ZkPdfPlan,
        holderKey: EcPublicKey,
        choice: ZkPdfChoice,
        engine: ZkPdfEngine,
    ): ZkPdfCreated {
        val jwk = holderKey.toJwk()
        val job = model.zk.prove(zkJobId(f.id), ZkProofKind.PDF, choice.extended, when (choice.place) {
            ZkChoiceKind.SELF_HOSTED -> tr(Res.string.zk_job_self_host, compositionTitle(choice.composition))
            ZkChoiceKind.PAIRED -> tr(Res.string.zk_job_paired, compositionTitle(choice.composition))
            else -> compositionTitle(choice.composition)
        }) { step ->
            step(tr(Res.string.step_prepare))
            ZkPdfProofs.create(pdf, plan, jwk, choice.composition, engine, { kind, done, total ->
                val text = tr(Res.string.step_zkpdf_progress, segmentName(kind), done, total)
                step(text)
                busy.value = text
            })
        }
        return proofResult(job)
    }

    private suspend fun <T> proofResult(job: kotlinx.coroutines.Deferred<ZkResult<T>>): T {
        val result = try {
            job.await()
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            ZkResult.Cancelled
        }
        return when (result) {
            is ZkResult.Ok -> result.value
            is ZkResult.Failed -> throw SigningException(result.reason)
            ZkResult.Cancelled -> throw SigningException(tr(Res.string.msg_zkpdf_cancelled))
        }
    }

    // ---------------------------------------------------------------- zkPDF made by the desktop wallet

    /**
     * Prepares a zkPDF proof of [f] for the desktop wallet: creates the credential key the proof binds to, keeps
     * what finishing needs with the file ([StoredFile.zkPdfPending]) and saves the proof request (the content of the
     * proven pages, the private images, the streams of the other pages and the field salts, never the whole PDF) for the holder to open in the desktop wallet. The
     * request is made for the desktop composition; an earlier request of the file is replaced.
     */
    fun exportZkPdfRequest(f: StoredFile, claims: List<DerivedClaim>, timestamp: Boolean, validDays: Int?, choice: ZkPdfChoice) =
        run(tr(Res.string.step_prepare_desktop)) {
            val data = data(f.id)
            val plan = zkPdfPlan(data, choice.profileId, choice.predicates)
            val local = model.zk.pdf() ?: throw SigningException(tr(Res.string.msg_no_zkpdf_verify))
            val composition = ZkPdfStatement.DESKTOP
            if (!local.ready(composition, false)) throw SigningException(tr(Res.string.msg_download_vk))
            val keys = model.keyRequest()
            val info = withContext(model.unlockProvider) {
                keys.secureArea.createKey(null, keys.createKeySettings(ByteString(PlatformCrypto.randomBytes(16))))
            }
            val salts = ZkPdfPlanner.salts(plan.slots.size)
            // One part per proven page; the salts are kept in the order of all the proven fields.
            val request = ZkPdfRemote.Request(ZkPdfRemote.newId(),
                ZkPdfProofs.requestParts(plan, composition, ZkPdfProofs.binding(info.ecPublicKey.toJwk()), salts))
            val bytes = ZkPdfRemote.encodeRequest(request).toString().encodeToByteArray()
            val name = f.name.substringBeforeLast('.') + ZkPdfRemote.REQUEST_EXTENSION
            val saved = if (model.platform.canShareFiles) model.platform.shareFile(name, ZkPdfRemote.MEDIA_TYPE, bytes)
                else model.platform.saveFile(name, ZkPdfRemote.MEDIA_TYPE, bytes)
            if (!saved) {
                runCatching { keys.secureArea.deleteKey(info.alias) }
                throw SigningException(tr(Res.string.msg_request_not_saved))
            }
            val current = file(f.id) ?: f
            current.zkPdfPending?.let { old -> dropPendingKey(old) }
            save(current.copy(zkPdfPending = ZkPdfPending(
                requestId = request.id,
                keyAlias = info.alias,
                secureArea = keys.secureArea.identifier,
                profileId = choice.profileId,
                predicates = choice.predicates.map { ZkPdfPending.Predicate(it.kind, it.claim, it.cutoff) },
                composition = composition,
                salts = salts.map { it.toBase64Url() },
                claims = claims.map { ZkPdfPending.Claim(it.name, it.value, it.label, it.json) },
                timestamp = timestamp,
                validDays = validDays,
                createdAt = Clock.System.now().epochSeconds,
            )))
            model.message.value = tr(Res.string.msg_request_saved, ZkPdfRemote.RESPONSE_EXTENSION)
        }

    /**
     * Finishes the request waiting on [f] with a proof file the desktop wallet made: the proof must answer that
     * request, every segment must verify here against the statement this device builds again from the PDF and the
     * waiting key, and the field openings must match; only then is the credential issued with that key.
     */
    fun importZkPdfProof(f: StoredFile, issuer: IssuerChoice = IssuerChoice.Wallet) = run(tr(Res.string.step_import_desktop)) {
        val pending = (file(f.id) ?: f).zkPdfPending ?: throw SigningException(tr(Res.string.msg_no_pending))
        val picked = model.platform.pickFile() ?: return@run
        if (picked.bytes.size > ZkPdfRemote.MAX_BYTES) throw SigningException(tr(Res.string.msg_proof_too_large))
        val response = try {
            ZkPdfRemote.parseResponse(ZkPdfRemote.parse(picked.bytes))
        } catch (_: IllegalArgumentException) {
            throw SigningException(tr(Res.string.msg_not_proof))
        }
        if (response.requestId != pending.requestId) throw SigningException(tr(Res.string.msg_proof_other_request))
        val secureArea = model.backends.map { it.secureArea }.firstOrNull { it.identifier == pending.secureArea }
            ?: throw SigningException(tr(Res.string.msg_request_key_missing))
        val holderKey = try {
            secureArea.getKeyInfo(pending.keyAlias).ecPublicKey
        } catch (_: Exception) {
            throw SigningException(tr(Res.string.msg_request_key_missing))
        }
        val data = data(f.id)
        val plan = zkPdfPlan(data, pending.profileId, pending.predicates.map { ZkPdfPredicate(it.kind, it.claim, it.cutoff) })
        val local = model.zk.pdf() ?: throw SigningException(tr(Res.string.msg_no_zkpdf))
        if (!local.ready(pending.composition, false)) throw SigningException(tr(Res.string.msg_download_vk_settings))
        val salts = pending.salts.map { it.fromBase64Url() }
        if (response.outputs.size != plan.parts.size) throw SigningException(tr(Res.string.msg_not_proof))
        // The imported outputs stand in for a prover, one per proven page in order: each is accepted only when it
        // verifies against the statement this device builds for that page.
        val imported = object : ZkPdfEngine by local {
            private var next = 0
            override suspend fun check(statement: ZkPdfStatement, witness: ZkPdfWitness): ZkResult<ZkPdfCost> =
                ZkResult.Failed("", false)
            override suspend fun prove(statement: ZkPdfStatement, witness: ZkPdfWitness, progress: (String, Int, Int) -> Unit) =
                RemoteZkPdfEngine.accept(statement, response.outputs[next++], local)
        }
        busy.value = tr(Res.string.step_verify_desktop)
        val job = model.zk.prove(zkJobId(f.id), ZkProofKind.PDF, true, tr(Res.string.zk_job_desktop_import, compositionTitle(pending.composition))) { step ->
            step(tr(Res.string.step_verify_proof))
            ZkPdfProofs.create(data, plan, holderKey.toJwk(), pending.composition, imported, { _, _, _ -> }, salts = salts)
        }
        val created = proofResult(job)
        issueDerived(f, data, pending.claims.map { DerivedClaim(it.name, it.value, it.label, it.json) }, pending.timestamp, pending.validDays,
            plan, HeldKey(secureArea, pending.keyAlias), issuer = issuer) { key ->
            if (!ZkPdfProofs.binding(key.toJwk()).contentEquals(created.evidence.binding)) throw SigningException(tr(Res.string.msg_proof_key_mismatch))
            created
        }
    }

    /** Drops the request waiting on [f] and its key. */
    fun cancelZkPdfRequest(f: StoredFile) = run(tr(Res.string.step_cancel_request)) {
        val current = file(f.id) ?: f
        current.zkPdfPending?.let { dropPendingKey(it) }
        save(current.copy(zkPdfPending = null))
    }

    private suspend fun dropPendingKey(p: ZkPdfPending) {
        model.backends.map { it.secureArea }.firstOrNull { it.identifier == p.secureArea }?.let { area ->
            runCatching { area.deleteKey(p.keyAlias) }
        }
    }

    /**
     * Proves a request a phone wallet exported (desktop wallet): checks it, proves it here with the local prover in
     * the background, checks the result like the phone will, and saves the proof file for the phone to import. The
     * request holds private page content; it is never stored, only proved and dropped.
     */
    fun proveForPhone() = run(tr(Res.string.zk_phone_requests)) {
        val picked = model.platform.pickFile() ?: return@run
        if (picked.bytes.size > ZkPdfRemote.MAX_BYTES) throw SigningException(tr(Res.string.msg_request_too_large))
        val request = try {
            ZkPdfRemote.parseRequest(ZkPdfRemote.parse(picked.bytes))
        } catch (_: IllegalArgumentException) {
            throw SigningException(tr(Res.string.msg_not_request))
        }
        val engine = model.zk.pdf() ?: throw SigningException(tr(Res.string.msg_no_zkpdf))
        val composition = request.composition
        if (!engine.ready(composition, true)) {
            throw SigningException(tr(Res.string.msg_circuits_missing, if (composition == ZkPdfStatement.DESKTOP) tr(Res.string.zk_desktop_spaced) else tr(Res.string.zk_phone_spaced)))
        }
        val job = model.zk.prove(PHONE_JOB, ZkProofKind.PDF, true, tr(Res.string.zk_job_for_phone, compositionTitle(composition))) { step ->
            step(tr(Res.string.step_prepare))
            // Every part (one per proven page) is proved and checked like the phone will check it.
            ZkPdfRemote.proveAll(engine, request) { kind, done, total ->
                val text = tr(Res.string.step_for_phone_progress, segmentName(kind), done, total)
                step(text)
                busy.value = text
            }
        }
        val output = proofResult(job)
        val bytes = ZkPdfRemote.encodeResponse(ZkPdfRemote.Response(request.id, output)).toString().encodeToByteArray()
        val name = picked.name.substringBeforeLast('.') + ZkPdfRemote.RESPONSE_EXTENSION
        if (!model.platform.saveFile(name, ZkPdfRemote.MEDIA_TYPE, bytes)) throw SigningException(tr(Res.string.msg_proof_not_saved))
        model.message.value = tr(Res.string.msg_proof_saved, name)
    }

    /**
     * The prover at [place] over [local]: the self-hosted one of the settings or the paired temporary one, and the
     * composition to prove in: the desktop one when it has it (fewer, larger segments), else the phone one; either
     * only when this device can verify it.
     */
    private suspend fun remoteProver(local: ZkPdfEngine, place: ZkChoiceKind): Pair<RemoteZkPdfEngine, String> {
        val remote = if (place == ZkChoiceKind.PAIRED) {
            RemoteZkPdfEngine(model.prover.offering(ZkPairedProver.ZKPDF) ?: throw SigningException(tr(Res.string.msg_prover_not_paired)), local)
        } else {
            val s = model.settings
            if (s.zkProverUrl.isEmpty()) throw SigningException(tr(Res.string.msg_no_self_host))
            ZkProverHost.problem(s.zkProverUrl, model.platform::cleartextPermitted)?.let { throw SigningException(tr(Res.string.msg_self_host_bad, it)) }
            RemoteZkPdfEngine(ZkProverHost(tr(Res.string.zk_self_host), s.zkProverUrl, s.zkProverToken), local, model.http)
        }
        busy.value = tr(Res.string.step_connect_host)
        val offered = when (val r = remote.compositions()) {
            is ZkResult.Ok -> r.value
            is ZkResult.Failed -> throw SigningException(r.reason)
            ZkResult.Cancelled -> throw SigningException(tr(Res.string.msg_zkpdf_cancelled))
        }
        if (offered.isEmpty()) throw SigningException(tr(Res.string.zk_prover_no_circuits_short))
        val composition = SELF_HOST_COMPOSITIONS.firstOrNull { it in offered && local.ready(it, false) }
            ?: throw SigningException(tr(Res.string.msg_self_host_vk))
        return remote to composition
    }

    /** Stops the zkPDF proof running for the file [fileId]. */
    fun cancelZkPdf(fileId: String) = model.zk.cancel(zkJobId(fileId))

    fun zkJobId(fileId: String) = "zkpdf:$fileId"

    private fun segmentName(kind: String): String = when (kind) {
        "sha_content", "sha_opaque" -> tr(Res.string.zk_segment_hash)
        "inflate0", "inflate" -> tr(Res.string.zk_segment_inflate)
        "lex" -> tr(Res.string.zk_segment_text)
        "claim" -> tr(Res.string.zk_segment_commit)
        "pred" -> tr(Res.string.zk_segment_dates)
        else -> tr(Res.string.zk_segment_proof)
    }

    /** Clears the link of every file to the derived credential [documentId], after that credential was deleted. */
    suspend fun forgetDerived(documentId: String) {
        files.value.filter { it.derivedDocumentId == documentId }.forEach { save(it.copy(derivedDocumentId = null)) }
        files.value.filter { it.photoIdDocumentId == documentId }.forEach { save(it.copy(photoIdDocumentId = null)) }
        files.value.filter { documentId in it.webProofIds }.forEach { save(it.copy(webProofIds = it.webProofIds - documentId)) }
    }

    /** Clears links to derived credentials and web query results that no longer exist (deleted while the link was not updated). */
    suspend fun reconcileDerived(existing: Set<String>) {
        files.value.filter { it.derivedDocumentId != null && it.derivedDocumentId !in existing }.forEach { save(it.copy(derivedDocumentId = null)) }
        files.value.filter { it.photoIdDocumentId != null && it.photoIdDocumentId !in existing }.forEach { save(it.copy(photoIdDocumentId = null)) }
        files.value.filter { f -> f.webProofIds.any { it !in existing } }.forEach { f -> save(f.copy(webProofIds = f.webProofIds.filter { it in existing })) }
    }

    /** Links the kept web query result [documentId] (ZkTlsKeep) to the file [fileId] as its evidence. */
    suspend fun attachWebProof(fileId: String, documentId: String) {
        val f = file(fileId) ?: return
        save(f.copy(webProofIds = (f.webProofIds + documentId).distinct()))
    }

    // ---------------------------------------------------------------- Bonds holder-derived credentials

    /**
     * Vault documents a Bonds holder-derived credential can be computed from at presentation time: MyData PDFs and
     * text exports, typed by their MyData item when the vault knows it. The text is read only for the document the
     * request selects; encrypted MyData PDFs open with the holder's ID number as for the preview.
     */
    fun holderDerivedSources(): List<HolderDerivedSource> = files.value.filter { f ->
        f.report?.format == DocumentFormat.PDF || f.mediaType.startsWith("text/")
    }.sortedByDescending { it.addedAt }.map { f ->
        val item = MyDataFiles.recognize(f.name) ?: f.source?.let { s -> MyDataFiles.recognize(s.substringAfter("・")) }
        HolderDerivedSource(
            id = f.id,
            name = f.name,
            documentType = item?.let { MyDataFiles.holderDerivedType(it) },
            sha256Hex = f.sha256,
            text = { sourceText(f) },
        )
    }

    /** The holder's ID number and name from the national ID cards, and the ID number saved for MyData. */
    fun holderHints(): List<HolderHint> =
        nationalIdCards().mapNotNull { (_, c) ->
            runCatching { TaiwanModel.nationalIdClaims(c).toMap() }.getOrNull()?.let { HolderHint(it["unifiedNo"], it["name"]) }
        } + listOfNotNull(savedMyDataId()?.let { HolderHint(it, null) })

    /** The ID number saved for MyData, used only while the MyData statement is accepted. */
    private fun savedMyDataId(): String? =
        model.settings.myDataIdNumber?.takeIf { model.legal.enabled(diw.wallet.app.legal.Integration.MYDATA) }

    private suspend fun sourceText(f: StoredFile): String = withContext(Dispatchers.Default) {
        val bytes = data(f.id)
        if (f.report?.format == DocumentFormat.PDF) {
            val pdf = unlock(f, bytes, null) ?: throw HolderDerivedException(tr(Res.string.msg_pdf_needs_id, f.name))
            PdfTextExtractor.extract(pdf, 50).takeIf { it.isNotBlank() } ?: throw HolderDerivedException(tr(Res.string.msg_pdf_no_text, f.name))
        } else bytes.decodeToString()
    }

    // ---------------------------------------------------------------- Bonds national ID card

    /** Fields read from a national ID PDF, waiting for the holder to confirm and sign them. */
    val nationalIdDraft = MutableStateFlow<NationalIdDraft?>(null)

    /** Vault files with a Bonds national ID card; the newest card first. */
    fun nationalIdCards(): List<Pair<StoredFile, MoicaSignedCredential>> =
        files.value.mapNotNull { f -> f.nationalId?.let { m -> runCatching { MoicaSignedCredential.parse(m) }.getOrNull()?.let { f to it } } }

    /**
     * Opens the MyData national ID PDF [f] with the holder's ID number (its user password) and reads the fields, as
     * Bonds does; [idNumber] is used for this only and never stored.
     */
    fun readNationalId(f: StoredFile, idNumber: String) = run(tr(Res.string.step_open_id)) {
        nationalIdDraft.value = null
        val bytes = data(f.id)
        val text = withContext(Dispatchers.Default) { BondsNationalId.readPdf(bytes, idNumber) }
        passwords[f.id] = listOf(idNumber, BondsNationalId.normalizePassword(idNumber)).first { !PdfFile(bytes, it).passwordRequired }
        val fields = BondsNationalId.parse(text) ?: throw SigningException(tr(Res.string.msg_not_id_pdf))
        if (fields.unifiedNo == null || fields.name == null) throw SigningException(tr(Res.string.msg_id_unreadable))
        nationalIdDraft.value = NationalIdDraft(f.id, fields, BondsNationalId.over18(fields.birthdate, Clock.System.now()))
    }

    /** Reads the national ID PDF [f] at once when an ID number the wallet knows opens it. */
    fun readNationalIdIfKnown(f: StoredFile) = model.scope.launch {
        if (nationalIdDraft.value?.fileId == f.id || busy.value != null) return@launch
        val bytes = data(f.id)
        val opened = withContext(Dispatchers.Default) { unlock(f, bytes, null) } ?: return@launch
        if (!opened.encrypted) return@launch
        passwords[f.id]?.let { readNationalId(f, it) }
    }

    /** Signs the confirmed fields with the citizen certificate card and stores the card with the file. */
    fun issueNationalId(draft: NationalIdDraft, card: SignerChoice.Card) =
        issueNationalId(draft, if (card.reader.external) tr(Res.string.step_signing) else tr(Res.string.step_sign_tap_again)) { cardSigner(card) }

    /**
     * Signs with the mobile citizen certificate through an SP account (the user's server, the built-in one or one typed
     * in): the certificate is read with one approval in the app, the card is signed with a second.
     */
    fun issueNationalId(draft: NationalIdDraft, mobile: SignerChoice.MobileMoica) =
        issueNationalId(draft, tr(Res.string.step_signing)) { mobileMoicaSigner(mobile, tr(Res.string.step_make_national_id)) }

    /** Signs with the RSA certificate [signer] gives (the card, read with its first tap); tests pass their own. */
    internal fun issueNationalId(draft: NationalIdDraft, signing: String, signer: suspend () -> DocumentSigner) = run(tr(Res.string.step_make_national_id)) {
        val f = file(draft.fileId) ?: throw SigningException(tr(Res.string.msg_id_file_missing))
        val cardSigner = signer()
        val issued = withContext(model.unlockProvider) {
            val self = identity(HolderIdentities.BONDS_SELF_ISSUED)
            busy.value = signing
            BondsNationalId.issue(draft.fields, self, cardSigner)
        }
        save((file(f.id) ?: f).copy(nationalId = issued.serialized()))
        nationalIdDraft.value = null
        model.record(
            HistoryKind.ISSUED, tr(Res.string.national_id_holder_self), null, listOf(tr(Res.string.national_id_bonds)),
            BondsNationalId.claims(draft.fields, Clock.System.now()).map { BondsNationalId.claimLabels[it.first] ?: it.first },
        )
        model.message.value = tr(Res.string.msg_id_made)
        show(Screen.NationalId(f.id))
    }

    /** Exports the national ID card as Bonds vc+moica JSON. */
    fun exportNationalId(f: StoredFile, share: Boolean = false) = run(if (share) tr(Res.string.step_share_id) else tr(Res.string.step_export_id)) {
        val card = f.nationalId ?: throw SigningException(tr(Res.string.msg_no_id_card))
        deliver("national-id.vc-moica.json", "application/vc+moica", card.encodeToByteArray(), share)
    }

    /** Removes the national ID card; the PDF it was made from stays in the vault. */
    fun deleteNationalId(f: StoredFile) = run(tr(Res.string.national_id_delete)) {
        save((file(f.id) ?: f).copy(nationalId = null))
        model.showTab(HomeTab.DOCUMENTS)
    }

    companion object {
        const val PROFILE = "document"
        const val CONFIGURATION = "document-derived"
        const val PHOTO_ID_CONFIGURATION = "travel-document-photo-id"
        const val BUNDLE_CONFIGURATION = "identity-bundle"

        /** The version of [renameDerived] the stored names follow. */
        const val DERIVED_NAMES = 1
        /** The formats whose text can name a passport. */
        val LINKABLE = setOf(DocumentFormat.PDF, DocumentFormat.TEXT, DocumentFormat.XML)
        const val MAX_FILE_BYTES = 64 * 1024 * 1024
        /** Width of rendered PDF pages, in pixels. */
        const val PREVIEW_WIDTH = 1080
        /** Days a self-issued SM2 certificate is valid. */
        const val SM2_VALID_DAYS = 365 * 3
        /** Width a seal picture kept as OFD is drawn at before it is placed on the page. */
        const val SEAL_WIDTH = 480
        private const val MAX_AIA_BYTES = 256 * 1024
        private const val MAX_CRL_BYTES = 8 * 1024 * 1024

        /** An OpenCerts certificate is checked online again when opened after this long. */
        const val OPENCERT_RECHECK_SECONDS = 12 * 3600L

        /** The background proof a desktop wallet runs for a phone's request. */
        const val PHONE_JOB = "zkpdf:phone-request"

        /** Compositions a self-hosted prover is asked for, the preferred first. */
        val SELF_HOST_COMPOSITIONS = listOf(ZkPdfStatement.DESKTOP, ZkPdfStatement.PHONE)

        /** What checking a proof from a self-hosted prover needs on this device, in either composition. */
        val SELF_HOST_ASSETS: List<String> =
            SELF_HOST_COMPOSITIONS.flatMap { diw.wallet.core.zk.ZkPdfAssets.required(it, prover = false) }.distinct()
        private val metaTable = StorageTableSpec(name = "DiwFiles", supportPartitions = false, supportExpiration = false)
        private val dataTable = StorageTableSpec(name = "DiwFileData", supportPartitions = false, supportExpiration = false)

        /** The claim generator named in C2PA manifests, and the subject of the wallet key's certificate that signs them. */
        const val C2PA_GENERATOR = "DIW MY WALLET"

        private val NAME_CLAIMS = setOf("name", "full_name", "fullname", "full_name_national_character", "name_national_character")
        private val NAME_LABELS = setOf("姓名", "名字", "全名", "name", "full name")

        /**
         * Whether [path] names a claim about the holder itself: a top-level SD-JWT VC claim, an mdoc element (namespace
         * and element), or a direct member of a W3C credentialSubject. Claims nested in other objects (a parent, an
         * address) and W3C envelope members such as vc.name (the credential's own title) are not.
         */
        private fun holderClaim(path: List<String>): Boolean = IdentityBundle.holderPath(path)

        /**
         * The holder's name from (path, label, value) claims about the holder ([holderClaim]): a whole-name claim, else
         * family and given name (written together for names in CJK characters, given name first otherwise); null when
         * none is given.
         */
        fun holderName(all: List<Triple<List<String>, String?, String>>): String? {
            fun last(t: Triple<List<String>, String?, String>) = t.first.lastOrNull()?.lowercase().orEmpty()
            val claims = all.filter { holderClaim(it.first) }
            claims.firstOrNull { (last(it) in NAME_CLAIMS || it.second?.trim()?.lowercase() in NAME_LABELS) && it.third.isNotBlank() }?.let { return it.third.trim() }
            val family = claims.firstOrNull { last(it) in setOf("family_name", "familyname", "surname", "last_name") }?.third?.trim()?.takeIf { it.isNotEmpty() }
            val given = claims.firstOrNull { last(it) in setOf("given_name", "givenname", "first_name") }?.third?.trim()?.takeIf { it.isNotEmpty() }
            if (family == null || given == null) return family ?: given
            val cjk = (family + given).any { it.code in 0x3040..0x9FFF || it.code in 0xAC00..0xD7AF }
            return if (cjk) family + given else "$given $family"
        }

        /** Containers whose default data hash becomes a box hash when the manifest is to be compressed. */
        private val BOX_HASH_FORMATS = setOf(C2paFormat.JPEG, C2paFormat.PNG, C2paFormat.GIF)

        /** Text containers whose media type (comment syntax, JSON Lines) comes from the file name. */
        private val NAMED_TEXT_FORMATS = setOf(C2paFormat.TEXT_STRUCTURED, C2paFormat.TEXT_UNSTRUCTURED, C2paFormat.APPEND_ONLY, C2paFormat.HTML, C2paFormat.TTML)

        fun mediaTypeOf(report: DocumentReport, name: String): String = when (report.format) {
            DocumentFormat.IMAGE -> ImageKind.ofExtension(name)?.mediaType ?: "image/*"
            DocumentFormat.OFFICE -> when (name.substringAfterLast('.', "").lowercase()) {
                "doc" -> "application/msword"
                "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                "xls" -> "application/vnd.ms-excel"
                "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                "ppt" -> "application/vnd.ms-powerpoint"
                "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                "odt" -> "application/vnd.oasis.opendocument.text"
                "ods" -> "application/vnd.oasis.opendocument.spreadsheet"
                "odp" -> "application/vnd.oasis.opendocument.presentation"
                else -> report.format.mediaType
            }
            else -> report.format.mediaType
        }

        fun safeName(s: String): String = s.map { if (it in "\\/:*?\"<>|" || it.code < 0x20) '_' else it }.joinToString("").trim().ifEmpty { "document" }

        /** SubjectPublicKeyInfo DER of a P-256 public key. */
        fun spki(key: EcPublicKey): ByteArray {
            val k = key as? EcPublicKeyDoubleCoordinate ?: throw SigningException(tr(Res.string.msg_wallet_key_not_p256))
            val prefix = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
            val head = ByteArray(prefix.length / 2) { prefix.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            return head + byteArrayOf(0x04) + k.x + k.y
        }
    }
}
