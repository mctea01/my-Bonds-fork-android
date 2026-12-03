package diw.wallet.core.document.c2pa

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.RsaPss
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.document.sign.Timestamper
import diw.wallet.core.i18n.ct
import diw.wallet.core.jose.PlatformCrypto
import kotlin.time.Instant

/** IPTC digital source types (http://cv.iptc.org/newscodes/digitalsourcetype/) used by C2PA actions and XMP. */
object DigitalSourceTypes {
    const val BASE = "http://cv.iptc.org/newscodes/digitalsourcetype/"

    /** Made by a generative model (trained on data), whole or in part. */
    val AI_GENERATED = setOf("trainedAlgorithmicMedia", "compositeWithTrainedAlgorithmicMedia")

    /** Made or changed by algorithms that are not described as trained models. */
    val SYNTHETIC = setOf("algorithmicMedia", "compositeSynthetic", "algorithmicallyEnhanced", "dataDrivenMedia")

    /** The codes a creator can declare when signing, in the order shown. */
    val DECLARABLE = listOf(
        "digitalCapture", "computationalCapture", "digitalCreation", "humanEdits", "compositeCapture", "screenCapture",
        "trainedAlgorithmicMedia", "compositeWithTrainedAlgorithmicMedia", "algorithmicallyEnhanced", "algorithmicMedia", "compositeSynthetic",
    )

    /** The code of a full IPTC URI or a bare code. */
    fun code(value: String): String = value.trim().substringAfterLast('/')
}

/** Key order of the CAWG signer_payload as signed. */
enum class SignerPayloadOrder {
    /** RFC 8949 core deterministic encoding, as CAWG identity assertion 1.3 section 8.2 requires. */
    DETERMINISTIC,

    /**
     * The field order of the c2pa-rs SDK (referenced_assertions, sig_type, role), which re-encodes the payload in that
     * order when it verifies. Not the standard encoding; an option for validators built on c2pa-rs.
     */
    C2PA_RS,
}

/** How the signer relates to the file: made it (with its digital source type), or signs it as it was. */
sealed class C2paAuthoring {
    /** c2pa.created with an IPTC digital source type code such as digitalCapture or trainedAlgorithmicMedia. */
    data class Created(val digitalSourceType: String) : C2paAuthoring()

    /** c2pa.opened of the file as it was (its earlier manifest, if any, becomes the parent ingredient). */
    data object Opened : C2paAuthoring()
}

/** What a new manifest records. */
data class C2paSignRequest(
    val title: String,
    val authoring: C2paAuthoring = C2paAuthoring.Opened,
    /** Add a CAWG identity assertion (cawg.x509.cose) signed by the identity signer. */
    val identity: Boolean = true,
    /** CAWG roles of the named actor (cawg.creator, cawg.contributor, cawg.editor...). */
    val roles: List<String> = emptyList(),
    /** cawg.training-mining: null leaves it out, true allows AI training and data mining, false does not. */
    val allowTraining: Boolean? = null,
    val payloadOrder: SignerPayloadOrder = SignerPayloadOrder.DETERMINISTIC,
    val generatorName: String = "DIW MY WALLET",
    val generatorVersion: String? = null,
    val time: Instant,
    /** The validation results of the file's active manifest (for the ingredient's validationResults). */
    val previousResults: List<C2paStatus> = emptyList(),
    /**
     * The hard binding to use where the format allows a choice: [C2paBinding.BOXES] for JPEG, PNG and GIF (JPEG XL
     * uses it by default), [C2paBinding.DATA] for JPEG XL. Null takes the format's default ([C2paFormat.binding]).
     */
    val binding: C2paBinding? = null,
    /**
     * Write an update manifest (C2PA 11.2.3) instead of a standard one: the file already has content credentials and
     * its content is unchanged, so the new manifest adds assertions (c2pa.opened, training and mining choices) without
     * a hard binding; validators follow its parentOf ingredient to the binding. It takes no CAWG identity assertion,
     * which must reference a hard binding of its own manifest.
     */
    val update: Boolean = false,
    /**
     * Store the new manifest Brotli-compressed (C2PA 11.2.4) where the binding allows it: an update manifest, or a
     * standard manifest with a box hash or a BMFF hash. A data hash, a collection hash and a multi-asset hash take
     * the manifest uncompressed ([C2paSigned.compressed] says what was done).
     */
    val compress: Boolean = false,
    /**
     * A JPEG with more images or a video after its primary image (CIPA MPF, Ultra HDR gain maps, Motion Photo) gets a
     * multi-asset hash (C2PA 18.9) with a hash of each part, so each part can be checked when another is changed or
     * removed. Data after the last MPF image (a Motion Photo video) is marked optional.
     */
    val multiAsset: Boolean = true,
    /**
     * An identity assertion of sig_type cawg.identity_claims_aggregation issued by the wallet as identity claims
     * aggregator ([CawgAggregation]). With [identity] as well, the X.509 assertion is cawg.identity and this one
     * cawg.identity__1; both reference the same assertions.
     */
    val aggregation: C2paIdentityAggregation? = null,
    /** More assertions of the manifest, as label and CBOR (the live media segment and session keys assertions). */
    val extraAssertions: List<Pair<String, ByteArray>> = emptyList(),
    /** Exclusions a BMFF hash adds to the standard ones (the verifiable segment info emsg box of a live media segment). */
    val bmffExclusions: List<C2paBmff.Exclusion> = emptyList(),
    /**
     * Sign EC keys with the fully specified ESP256, ESP384 and ESP512 (RFC 9864, C2PA 2.5 12.3.1) instead of ES256,
     * ES384 and ES512: the same signature, with the curve named by the algorithm. C2PA 2.4 and older validators (and
     * c2pa-rs today) do not know them.
     */
    val esp: Boolean = false,
)

/**
 * A signed result: the file with the manifest embedded, or a sidecar manifest store for files that cannot hold one.
 * [sidecarReason] says why a file of a supported container got a sidecar (an encrypted or certified PDF...).
 */
class C2paSigned(
    val bytes: ByteArray,
    val sidecar: Boolean,
    val manifestLabel: String,
    val container: String,
    val sidecarReason: String? = null,
    val update: Boolean = false,
    val compressed: Boolean = false,
    /** Number of parts of the multi-asset hash, 0 when none was written. */
    val parts: Int = 0,
)

/**
 * Writes C2PA 2.x manifests (claim v2, ES256/384/512 or ESP256/384/512, PS256 or ML-DSA COSE claim signature with an
 * optional sigTst2 time stamp) into
 * every container of [C2paContainers] (JPEG, PNG, WebP, WAV, AVI, GIF, TIFF, DNG, SVG, MP3, FLAC, JPEG XL, BMFF, PDF,
 * ZIP and the C2PA 2.5 containers: HTML, TTML, structured and unstructured text, append-only text, MIDI, Ogg, Parquet,
 * ONNX, SafeTensors, BlockFact, WARC) or as a sidecar store, with the hard binding of the format: a data hash, a box
 * hash (JPEG XL and Ogg, or on request JPEG, PNG and GIF), a v3 BMFF hash, a ZIP or WARC collection hash, or the
 * segment hash of a new checkpoint of append-only text. It adds a CAWG identity assertion 1.3
 * (cawg.x509.cose) signed by a person's X.509 key, and one of the wallet as identity claims aggregator
 * (cawg.identity_claims_aggregation, [CawgAggregation]). Space for the identity assertion and the claim signature is
 * reserved first and filled with zero padding (pad1/pad2, the COSE pad header), so the binding computed over the
 * final layout stays valid (CAWG 1.3 section 6.3, C2PA 10.4).
 */
object C2paWriter {
    private const val STORE = "6332706100110010800000aa00389b71"
    private const val MANIFEST = "63326d6100110010800000aa00389b71"
    private const val UPDATE_MANIFEST = "6332756d00110010800000aa00389b71"
    private const val COMPRESSED = "6332636d00110010800000aa00389b71"
    private const val ASSERTIONS = "6332617300110010800000aa00389b71"
    private const val CLAIM = "6332636c00110010800000aa00389b71"
    private const val SIGNATURE = "6332637300110010800000aa00389b71"
    private const val CBOR = "63626f7200110010800000aa00389b71"
    private const val COSE_OVERHEAD = 1024
    /** Room left in an identity claims aggregation assertion beyond its credential's exact size. */
    private const val ICA_SLACK = 64
    private const val TIMESTAMP_RESERVE = 12000
    private const val JPEG_SEGMENT_DATA = 65525
    const val IDENTITY_LABEL = "cawg.identity"
    const val X509_SIG_TYPE = "cawg.x509.cose"

    /**
     * Where a manifest for [bytes] goes: its container, or a sidecar store when it has none or cannot take one.
     * [mediaType] (from the file name) decides for text without a manifest ([C2paContainers.detect]).
     */
    fun formatOf(bytes: ByteArray, mediaType: String? = null): C2paFormat {
        val f = C2paContainers.detect(bytes, mediaType) ?: return C2paFormat.SIDECAR
        return if (C2paContainers.cannotEmbed(bytes, f, mediaType) == null) f else C2paFormat.SIDECAR
    }

    /** The containers added in C2PA 2.5, whose written binding is read back and checked before the file is returned. */
    private val CHECKED = setOf(
        C2paFormat.HTML, C2paFormat.TTML, C2paFormat.TEXT_STRUCTURED, C2paFormat.TEXT_UNSTRUCTURED, C2paFormat.APPEND_ONLY,
        C2paFormat.MIDI, C2paFormat.OGG, C2paFormat.PARQUET, C2paFormat.ONNX, C2paFormat.SAFETENSORS, C2paFormat.BLOCKFACT, C2paFormat.WARC,
    )

    /**
     * Signs [asset]: [claimSigner] signs the claim (the claim generator's signature), [identitySigner] the CAWG
     * identity assertion when [C2paSignRequest.identity] is set (the same key may sign both). [timestamper] adds a
     * v2 time stamp (sigTst2) to the claim signature, which CAWG validators also use for the identity assertion.
     * [mediaType] is the asset's type for the claim and the ingredient (the detected one when null or generic).
     */
    suspend fun sign(
        asset: ByteArray,
        request0: C2paSignRequest,
        claimSigner: DocumentSigner,
        identitySigner: DocumentSigner?,
        timestamper: Timestamper?,
        mediaType: String? = null,
    ): C2paSigned {
        val detected = C2paContainers.detect(asset, mediaType)
        val reason = detected?.let { C2paContainers.cannotEmbed(asset, it, mediaType) }
        val format = if (detected == null || reason != null) C2paFormat.SIDECAR else detected
        val sidecar = format == C2paFormat.SIDECAR
        if (request0.update) return signUpdate(asset, format, request0, claimSigner, timestamper, mediaType)
        // A new checkpoint of append-only text continues the content its earlier checkpoints describe, so it records
        // the file as opened with the previous checkpoint's manifest as its parent.
        val request = if (format == C2paFormat.APPEND_ONLY && request0.authoring !is C2paAuthoring.Opened && C2paSegment.last(asset) != null) {
            request0.copy(authoring = C2paAuthoring.Opened)
        } else request0
        val binding = when {
            sidecar -> C2paBinding.DATA
            request.binding == C2paBinding.BOXES && C2paBoxHash.supports(format) -> C2paBinding.BOXES
            request.binding == C2paBinding.DATA && format.binding == C2paBinding.BOXES -> C2paBinding.DATA
            else -> format.binding
        }
        val existing = if (sidecar) null else runCatching { C2paManifests.read(asset, mediaType) }.getOrNull()
        val base = if (sidecar) asset else C2paContainers.strip(asset, format)
        val oldManifests = existing?.root?.children.orEmpty().filter { m -> existing!!.manifests.any { it.box === m } }.map { it.rawBytes }
        val parent = existing?.active
        val label = "urn:c2pa:" + uuid()
        val claimKey = CoseKey(claimSigner, request.esp)
        val idKey = if (request.identity) CoseKey(identitySigner ?: claimSigner, request.esp) else null
        request.aggregation?.let { CawgAggregation.check(it, request.time) }
        val slots = identitySlots(request, idKey)
        val format0 = mediaType?.takeUnless { it.isBlank() || it == "application/octet-stream" }
            ?: detected?.let { C2paContainers.mediaType(asset, it) } ?: "application/octet-stream"
        // A multi-asset hash for a JPEG with data after its primary image, with a box or data hash.
        val multi = request.multiAsset && format == C2paFormat.JPEG && (binding == C2paBinding.DATA || binding == C2paBinding.BOXES) &&
            JpegParts.primaryEnd(base) < base.size
        val compress = request.compress && !multi && (binding == C2paBinding.BOXES || binding == C2paBinding.BMFF)

        // Assertions that do not depend on the layout.
        val ingredientBox = if (request.authoring is C2paAuthoring.Opened) assertionBox("c2pa.ingredient.v3", ingredient(request, format0, parent)) else null
        val actionsBox = assertionBox("c2pa.actions.v2", actions(request, ingredientBox))
        val trainingBox = request.allowTraining?.let { assertionBox("cawg.training-mining", training(it)) }
        val fixed = listOfNotNull(actionsBox, ingredientBox, trainingBox) + request.extraAssertions.map { (l, cbor) -> assertionBox(l, cbor) }
        val bmffExclusions = C2paBmff.STANDARD + request.bmffExclusions

        // The hard binding assertion: its size does not depend on the store, so a placeholder of that size goes in
        // first (the data hash's pad absorbs the widths of its integers).
        val hashLabel = when (binding) {
            C2paBinding.DATA -> "c2pa.hash.data"
            C2paBinding.BOXES -> "c2pa.hash.boxes"
            C2paBinding.BMFF -> "c2pa.hash.bmff.v3"
            C2paBinding.COLLECTION -> "c2pa.hash.collection.data"
            C2paBinding.SEGMENT -> C2paSegment.LABEL
        }
        fun bindingCbor(layout: C2paLayout, zero: Boolean): ByteArray = when (binding) {
            C2paBinding.DATA -> {
                val r = layout.region
                val digest = when {
                    zero -> ByteArray(32)
                    sidecar -> DocCrypto.digest("SHA-256", base)
                    else -> DocCrypto.digest("SHA-256", C2paBindings.hashInput(format, layout.bytes, listOf(r)))
                }
                dataHash(sidecar, r.start, r.length, digest, padFor(sidecar, r.start, r.length))
            }
            C2paBinding.BOXES -> C2paBoxHash.assertionCbor(layout.bytes, format, zero = zero)
            C2paBinding.BMFF -> C2paBmff.assertionCbor(if (zero) ByteArray(32) else C2paBmff.standardHash(layout.bytes, exclusions = bmffExclusions), exclusions = bmffExclusions)
            C2paBinding.COLLECTION -> if (format == C2paFormat.WARC) C2paWarc.assertionCbor(layout.bytes, zero = zero) else C2paZip.assertionCbor(layout.bytes, zero = zero)
            C2paBinding.SEGMENT -> C2paSegment.assertionCbor(base, zero = zero)
        }
        fun embed(store: ByteArray): C2paLayout = try {
            C2paContainers.embed(base, format, store, mediaType)
        } catch (e: C2paContainerException) {
            throw SigningException(ct("core_c2pa_embed_failed", format.title, e.message ?: ""), e)
        }
        val placeholderHash = if (binding == C2paBinding.DATA) assertionBox(hashLabel, dataHash(sidecar, PLACEHOLDER_INT, PLACEHOLDER_INT, ByteArray(32), HASH_PAD))
            else assertionBox(hashLabel, bindingCbor(embed(store(oldManifests, label, fixed, claim(request, label, fixed, emptyList()), ByteArray(0))), zero = true))
        val sigTarget = claimKey.chainSize + claimKey.maxSignature + COSE_OVERHEAD + if (timestamper != null) TIMESTAMP_RESERVE else 0

        // The multi-asset hash and its part hashes: the part locations depend on the size of the store, so the layout
        // is repeated until the assertion's size no longer changes (its integers only widen at fixed thresholds).
        fun partBoxes(layout: C2paLayout, zero: Boolean): List<ByteArray> = if (!multi) emptyList() else JpegParts.parts(layout.bytes).mapIndexed { k, part ->
            val bytes = layout.bytes.copyOfRange(part.start.toInt(), part.end.toInt())
            val name = if (k == 0) "$hashLabel.part" else "c2pa.hash.data.part__$k"
            when {
                k == 0 && binding == C2paBinding.BOXES -> assertionBox(name, C2paBoxHash.assertionCbor(bytes, C2paFormat.JPEG, zero = zero))
                k == 0 -> {
                    val r = layout.region
                    assertionBox(name, dataHash(false, r.start, r.length, if (zero) ByteArray(32) else DocCrypto.digest("SHA-256", C2paBindings.without(bytes, listOf(r))), padFor(false, r.start, r.length)))
                }
                else -> assertionBox(name, dataHash(true, 0, 0, if (zero) ByteArray(32) else DocCrypto.digest("SHA-256", bytes), HASH_PAD))
            }
        }
        fun multiBox(layout: C2paLayout, parts: List<ByteArray>): List<ByteArray> =
            if (!multi) emptyList() else listOf(assertionBox(C2paBindings.MULTI_ASSET, multiAssetCbor(JpegParts.parts(layout.bytes), parts)))
        var layout0: C2paLayout
        var idTargets: List<Int>
        var extra0: List<ByteArray> = emptyList()
        var rounds = 0
        while (true) {
            val created0 = fixed + placeholderHash + extra0
            idTargets = slots.map { identityPlaceholderSize(request, fixed + extra0, placeholderHash, it) }
            val idPlaceholders = slots.zip(idTargets).map { (slot, size) -> assertionBoxOfSize(slot.label, size) }
            val store0 = store(oldManifests, label, created0 + idPlaceholders, claim(request, label, created0, idPlaceholders), ByteArray(sigTarget))
            layout0 = embed(store0)
            if (!multi) break
            val parts0 = partBoxes(layout0, zero = true)
            val next = parts0 + multiBox(layout0, parts0)
            if (next.map { it.size } == extra0.map { it.size }) break
            if (++rounds > 6) throw SigningException(ct("core_c2pa_reserve_exceeded"))
            extra0 = next
        }

        // The binding over the final layout.
        val hashBox = assertionBox(hashLabel, bindingCbor(layout0, zero = false))
        if (hashBox.size != placeholderHash.size) throw SigningException(ct("core_c2pa_reserve_exceeded"))
        val parts = partBoxes(layout0, zero = false)
        val extra = parts + multiBox(layout0, parts)
        if (extra.map { it.size } != extra0.map { it.size }) throw SigningException(ct("core_c2pa_reserve_exceeded"))
        val created = fixed + hashBox + extra

        // The CAWG identity assertions over the hard binding and the other assertions of this manifest.
        val refs = (listOf(hashBox) + fixed + extra).map { hashedUri(it) }
        val idBoxes = slots.zip(idTargets).map { (slot, size) ->
            val payload = signerPayload(refs, request.roles, request.payloadOrder, slot.sigType)
            identityBoxOfSize(slot.label, payload, slot.sign(payload), size) ?: throw SigningException(ct("core_c2pa_reserve_exceeded"))
        }

        // The claim and its signature.
        val claimBytes = claim(request, label, created, idBoxes)
        val signatureCbor = coseSign1(claimKey, claimBytes, timestamper, sigTarget)
        val assertions = created + idBoxes
        val store = store(oldManifests, label, assertions, claimBytes, signatureCbor)
        val packed = if (compress) store(oldManifests, label, assertions, claimBytes, signatureCbor, compressed = true) else null
        if (packed != null && packed.size <= store.size) {
            // A box hash does not depend on where the boxes are; a BMFF store keeps its reserved size with zero padding
            // inside its uuid box (C2PA A.5.3), so no hashed offset moves.
            val out = if (binding == C2paBinding.BMFF) embed(packed + ByteArray(store.size - packed.size)) else embed(packed)
            if (binding == C2paBinding.BMFF) check(out.region == layout0.region && out.bytes.size == layout0.bytes.size) { "C2PA layout changed while signing" }
            verifyBinding(out.bytes, label, mediaType)
            return C2paSigned(out.bytes, sidecar, label, format.title, reason, compressed = true)
        }
        val out = embed(store)
        check(out.region == layout0.region && out.bytes.size == layout0.bytes.size) { "C2PA layout changed while signing" }
        if (binding == C2paBinding.DATA && !sidecar) {
            check(C2paBindings.without(out.bytes, listOf(out.region)).contentEquals(C2paBindings.without(layout0.bytes, listOf(layout0.region)))) { "C2PA layout changed while signing" }
        }
        if (multi || format in CHECKED) verifyBinding(out.bytes, label, mediaType)
        return C2paSigned(out.bytes, sidecar, label, format.title, reason, parts = if (multi) parts.size else 0)
    }

    /** Reads back [bytes] and checks the hard binding of the manifest [label] ([C2paBindings.check]). */
    private fun verifyBinding(bytes: ByteArray, label: String, mediaType: String?) {
        val store = C2paManifests.read(bytes, mediaType) ?: throw SigningException(ct("core_c2pa_written_unreadable"))
        val m = store.manifest(label) ?: throw SigningException(ct("core_c2pa_written_unreadable"))
        val first = C2paBindings.check(store, m).firstOrNull()
        // A checkpoint chain that reaches an external manifest is checked up to it: the part this signature added is.
        if (first != null && !first.success && first.code != "assertion.segmentHash.notChecked") throw SigningException(ct("core_c2pa_written_binding", first.code))
    }

    /**
     * An update manifest (C2PA 11.2.3) for a file that already has content credentials: the parentOf ingredient names
     * the active manifest and its claim signature, the actions are c2pa.opened only, and there is no hard binding. In
     * BMFF the store box becomes box_purpose original and the update store is appended at the end of the file (A.5.3);
     * elsewhere the store grows in place, which keeps the earlier data hash valid only while it starts where it did, so
     * the result is read back and its binding checked against the one the file had.
     */
    private suspend fun signUpdate(
        asset: ByteArray,
        format: C2paFormat,
        request: C2paSignRequest,
        claimSigner: DocumentSigner,
        timestamper: Timestamper?,
        mediaType: String?,
    ): C2paSigned {
        if (format == C2paFormat.SIDECAR) throw SigningException(ct("core_c2pa_update_needs_manifest"))
        // Each checkpoint of append-only text binds the segment before it; a new one is a standard manifest.
        if (format == C2paFormat.APPEND_ONLY) throw SigningException(ct("core_c2pa_update_append_only"))
        if (request.authoring !is C2paAuthoring.Opened) throw SigningException(ct("core_c2pa_update_created"))
        val existing = runCatching { C2paManifests.read(asset, mediaType) }.getOrNull()
        val parent = existing?.active ?: throw SigningException(ct("core_c2pa_update_needs_manifest"))
        val before = C2paBindings.check(existing, parent).firstOrNull()
        val label = "urn:c2pa:" + uuid()
        val claimKey = CoseKey(claimSigner, request.esp)
        val type = mediaType?.takeUnless { it.isBlank() || it == "application/octet-stream" } ?: C2paContainers.mediaType(asset, format)
        val ingredientBox = assertionBox("c2pa.ingredient.v3", ingredient(request, type, parent))
        val actionsBox = assertionBox("c2pa.actions.v2", actions(request, ingredientBox))
        val trainingBox = request.allowTraining?.let { assertionBox("cawg.training-mining", training(it)) }
        val assertions = listOfNotNull(actionsBox, ingredientBox, trainingBox)
        val claimBytes = claim(request, label, assertions, emptyList())
        val signatureCbor = coseSign1(claimKey, claimBytes, timestamper, targetSize = null)
        val manifest = manifestBox(label, assertions, claimBytes, signatureCbor, UPDATE_MANIFEST, request.compress)
        val kept = existing.root.children.filter { m -> existing.manifests.any { it.box === m } }
        val out = if (format == C2paFormat.BMFF) {
            // The update store holds update manifests only: those already appended, then the new one.
            val updates = C2paBmff.updateStore(asset)?.let { C2paManifests.storeChildren(it) }.orEmpty()
            try {
                C2paBmff.withUpdate(asset, superbox(STORE, "c2pa", updates.map { it.rawBytes } + manifest)).bytes
            } catch (e: C2paContainerException) {
                throw SigningException(ct("core_c2pa_embed_failed", format.title, e.message ?: ""), e)
            }
        } else {
            val store = superbox(STORE, "c2pa", kept.map { it.rawBytes } + manifest)
            val base = C2paContainers.strip(asset, format)
            val laid = try {
                C2paContainers.embed(base, format, store, mediaType)
            } catch (e: C2paContainerException) {
                throw SigningException(ct("core_c2pa_embed_failed", format.title, e.message ?: ""), e)
            }
            if (existing.region != null && laid.region.start != existing.region.start) throw SigningException(ct("core_c2pa_update_moved", format.title))
            laid.bytes
        }
        val after = C2paManifests.read(out, mediaType)?.let { s -> s.manifest(label)?.let { C2paBindings.check(s, it).firstOrNull() } }
        if (before?.success == true && after?.success != true) throw SigningException(ct("core_c2pa_update_binding", format.title, after?.code ?: "-"))
        return C2paSigned(out, false, label, format.title, update = true, compressed = request.compress)
    }

    // ---------------------------------------------------------------- COSE

    /**
     * The COSE algorithm and signing of a document key: ES256, ES384 or ES512 for P-256, P-384 or P-521 (ESP256,
     * ESP384 or ESP512 with [esp]), PS256 for RSA, ML-DSA-44, 65 or 87 for ML-DSA keys.
     */
    internal class CoseKey(private val signer: DocumentSigner, esp: Boolean = false) {
        val algorithm: Int = when (signer.keyType) {
            SignerKeyType.EC_P256 -> if (esp) -9 else -7
            SignerKeyType.EC_P384 -> if (esp) -51 else -35
            SignerKeyType.EC_P521 -> if (esp) -52 else -36
            SignerKeyType.RSA -> -37
            SignerKeyType.ML_DSA_44 -> -48
            SignerKeyType.ML_DSA_65 -> -49
            SignerKeyType.ML_DSA_87 -> -50
            SignerKeyType.SM2 -> throw SigningException(ct("core_key_sm2_unsupported"))
        }
        val chain: List<ByteArray> get() = signer.certificateChain
        val chainSize: Int get() = chain.sumOf { it.size }
        val maxSignature: Int get() = when (algorithm) {
            -7, -9 -> 64
            -35, -51 -> 96
            -36, -52 -> 132
            -48 -> 2420
            -49 -> 3309
            -50 -> 4627
            else -> ((chain.firstOrNull()?.let { RsaPss.modulusBits(it) } ?: 4096) + 7) / 8
        }

        suspend fun sign(data: ByteArray): ByteArray = when (algorithm) {
            -7, -9 -> signer.signCose(algorithm, data) ?: ecdsaRaw(signer.sign(data)) ?: throw SigningException(ct("core_c2pa_ecdsa_format"))
            -37 -> signer.signRsaPss(data) ?: throw SigningException(ct("core_c2pa_rsa_pss_unsupported"))
            else -> signer.signCose(algorithm, data) ?: throw SigningException(ct("core_c2pa_cose_unsupported", signer.source.title))
        }
    }

    /** Protected header {1: alg, 33: x5chain}: one certificate as a byte string, several as an array (C2PA 13.2). */
    private fun protectedHeader(key: CoseKey): ByteArray {
        val chain = key.chain
        val x5 = if (chain.size == 1) C2paCbor.bstr(chain.first()) else C2paCbor.array(chain.map { C2paCbor.bstr(it) })
        return C2paCbor.rawMap(listOf(C2paCbor.int(1) to C2paCbor.int(key.algorithm), C2paCbor.int(33) to x5))
    }

    /**
     * A tagged COSE_Sign1 with a detached [payload]. With [timestamper], a v2 time stamp over the countersignature
     * structure of the signature value goes into sigTst2; with [targetSize], zero padding (pad, pad2) makes the
     * encoding exactly that long.
     */
    private suspend fun coseSign1(key: CoseKey, payload: ByteArray, timestamper: Timestamper?, targetSize: Int?): ByteArray {
        val prot = protectedHeader(key)
        val signature = key.sign(C2paManifests.toBeSigned(prot, payload))
        val unprotected = ArrayList<Pair<String, ByteArray>>()
        if (timestamper != null) {
            val token = timestamper.timestamp(C2paManifests.counterSigned(prot, C2paCbor.bstr(signature)))
            unprotected += "sigTst2" to C2paCbor.map(listOf("tstTokens" to C2paCbor.array(listOf(C2paCbor.map(listOf("val" to C2paCbor.bstr(token)))))))
        }
        fun encode(pad: Int?, pad2: Int?) = C2paCbor.tag(18, C2paCbor.array(listOf(
            C2paCbor.bstr(prot),
            C2paCbor.map(unprotected + listOfNotNull(pad?.let { "pad" to C2paCbor.bstr(ByteArray(it)) }, pad2?.let { "pad2" to C2paCbor.bstr(ByteArray(it)) })),
            C2paCbor.NULL,
            C2paCbor.bstr(signature),
        )))
        if (targetSize == null) return encode(null, null)
        val pads = fitPads(targetSize) { p1, p2 -> encode(p1, p2).size } ?: throw SigningException(ct("core_c2pa_reserve_exceeded"))
        return encode(pads.first, pads.second).also { check(it.size == targetSize) }
    }

    /**
     * Pad lengths (first, optional second) that make [size] of the encoding equal [target]: the length of one byte
     * string cannot reach every size (the length header grows at 24 and 256 bytes), so a second one fills the gap.
     * [size] is called with candidate lengths and must grow by one per byte of padding within one header width.
     */
    private fun fitPads(target: Int, size: (Int, Int?) -> Int): Pair<Int, Int?>? {
        val base = size(0, null)
        if (base > target) return null
        // size(p) - base == bstrSize(p) - 1 for one pad.
        C2paCbor.bstrLengthFor(target - base + 1)?.let { p -> if (size(p, null) == target) return p to null }
        val withSecond = size(0, 0)
        for (p2 in 0..40) {
            val rest = target - withSecond - (C2paCbor.bstrSize(p2) - 1) + 1
            val p1 = C2paCbor.bstrLengthFor(rest) ?: continue
            if (size(p1, p2) == target) return p1 to p2
        }
        return null
    }

    private fun ecdsaRaw(der: ByteArray): ByteArray? {
        if (der.size == 64 && der[0] != 0x30.toByte()) return der
        var i = 0
        if (der.getOrNull(i++) != 0x30.toByte()) return null
        var len = der[i++].toInt() and 0xFF
        if (len and 0x80 != 0) { val n = len and 0x7F; len = 0; repeat(n) { len = (len shl 8) or (der[i++].toInt() and 0xFF) } }
        fun integer(): ByteArray? {
            if (der.getOrNull(i++) != 0x02.toByte()) return null
            val l = der[i++].toInt() and 0xFF
            var v = der.copyOfRange(i, i + l)
            i += l
            while (v.size > 32 && v[0] == 0.toByte()) v = v.copyOfRange(1, v.size)
            if (v.size > 32) return null
            return ByteArray(32 - v.size) + v
        }
        val r = integer() ?: return null
        val s = integer() ?: return null
        return r + s
    }

    // ---------------------------------------------------------------- assertions and claim

    private val PLACEHOLDER_INT = 0xFFFFFFFFL
    private const val HASH_PAD = 8

    /** Pad of the data hash: the placeholder's 8 bytes plus what the real integers save against 0xFFFFFFFF. */
    private fun padFor(sidecar: Boolean, start: Long, length: Long): Int =
        if (sidecar) HASH_PAD else HASH_PAD + 2 * C2paCbor.int(PLACEHOLDER_INT).size - C2paCbor.int(start).size - C2paCbor.int(length).size

    private fun dataHash(sidecar: Boolean, start: Long, length: Long, hash: ByteArray, pad: Int): ByteArray {
        if (!sidecar && (start > PLACEHOLDER_INT || length > PLACEHOLDER_INT)) throw SigningException(ct("core_c2pa_reserve_exceeded"))
        val exclusions = if (sidecar) C2paCbor.array(emptyList())
            else C2paCbor.array(listOf(C2paCbor.map(listOf("start" to C2paCbor.int(start), "length" to C2paCbor.int(length)))))
        return C2paCbor.map(listOf(
            "exclusions" to exclusions,
            "name" to C2paCbor.tstr("jumbf manifest"),
            "alg" to C2paCbor.tstr("sha256"),
            "hash" to C2paCbor.bstr(hash),
            "pad" to C2paCbor.bstr(ByteArray(pad)),
        ))
    }

    private fun softwareAgent(r: C2paSignRequest) =
        C2paCbor.map(listOfNotNull("name" to C2paCbor.tstr(r.generatorName), r.generatorVersion?.let { "version" to C2paCbor.tstr(it) }))

    private fun whenText(r: C2paSignRequest) = Instant.fromEpochSeconds(r.time.epochSeconds).toString()

    private fun actions(r: C2paSignRequest, ingredient: ByteArray?): ByteArray {
        val action = when (val a = r.authoring) {
            is C2paAuthoring.Created -> C2paCbor.map(listOf(
                "action" to C2paCbor.tstr("c2pa.created"),
                "digitalSourceType" to C2paCbor.tstr(DigitalSourceTypes.BASE + DigitalSourceTypes.code(a.digitalSourceType)),
                "softwareAgent" to softwareAgent(r),
                "when" to C2paCbor.tstr(whenText(r)),
            ))
            C2paAuthoring.Opened -> C2paCbor.map(listOfNotNull(
                "action" to C2paCbor.tstr("c2pa.opened"),
                ingredient?.let { "parameters" to C2paCbor.map(listOf("ingredients" to C2paCbor.array(listOf(hashedUriCbor(hashedUri(it)))))) },
                "softwareAgent" to softwareAgent(r),
                "when" to C2paCbor.tstr(whenText(r)),
            ))
        }
        // C2PA 2.5 requires allActionsIncluded: the manifest lists the only action taken.
        return C2paCbor.map(listOf("actions" to C2paCbor.array(listOf(action)), "allActionsIncluded" to byteArrayOf(0xF5.toByte())))
    }

    /** The file as it was, as the parent ingredient: its active manifest and that manifest's validation results. */
    private fun ingredient(r: C2paSignRequest, format: String, parent: C2paManifest?): ByteArray {
        val entries = ArrayList<Pair<String, ByteArray>>()
        entries += "dc:title" to C2paCbor.tstr(r.title)
        entries += "dc:format" to C2paCbor.tstr(format)
        entries += "relationship" to C2paCbor.tstr("parentOf")
        if (parent != null) {
            entries += "activeManifest" to hashedUriCbor("self#jumbf=/c2pa/${parent.label}" to DocCrypto.digest("SHA-256", parent.box.hashedBytes))
            parent.box.child("c2pa.signature")?.let { sig ->
                entries += "claimSignature" to hashedUriCbor("self#jumbf=/c2pa/${parent.label}/c2pa.signature" to DocCrypto.digest("SHA-256", sig.hashedBytes))
            }
            fun status(s: C2paStatus) = C2paCbor.map(listOfNotNull(
                "code" to C2paCbor.tstr(s.code), s.url?.let { "url" to C2paCbor.tstr(it) }, s.explanation?.let { "explanation" to C2paCbor.tstr(it) },
            ))
            entries += "validationResults" to C2paCbor.map(listOf("activeManifest" to C2paCbor.map(listOf(
                "success" to C2paCbor.array(r.previousResults.filter { it.success }.map(::status)),
                "informational" to C2paCbor.array(emptyList()),
                "failure" to C2paCbor.array(r.previousResults.filter { !it.success }.map(::status)),
            ))))
        }
        return C2paCbor.map(entries)
    }

    /** cawg.training-mining entries for AI inference, generative training, training and data mining. */
    private fun training(allowed: Boolean): ByteArray {
        val use = C2paCbor.map(listOf("use" to C2paCbor.tstr(if (allowed) "allowed" else "notAllowed")))
        return C2paCbor.map(listOf("entries" to C2paCbor.map(TRAINING_KEYS.map { it to use })))
    }

    /** The C2PA version the manifests this writer makes follow (claim_generator_info specVersion, C2PA 2.4). */
    const val SPEC_VERSION = "2.5.0"

    val TRAINING_KEYS = listOf("cawg.ai_inference", "cawg.ai_generative_training", "cawg.ai_training", "cawg.data_mining")

    private fun claim(r: C2paSignRequest, label: String, created: List<ByteArray>, gathered: List<ByteArray>): ByteArray =
        C2paCbor.map(listOfNotNull(
            "instanceID" to C2paCbor.tstr("xmp:iid:" + label.removePrefix("urn:c2pa:")),
            "claim_generator_info" to C2paCbor.map(listOfNotNull(
                "name" to C2paCbor.tstr(r.generatorName), r.generatorVersion?.let { "version" to C2paCbor.tstr(it) }, "specVersion" to C2paCbor.tstr(SPEC_VERSION),
            )),
            "signature" to C2paCbor.tstr("self#jumbf=c2pa.signature"),
            "created_assertions" to C2paCbor.array(created.map { hashedUriCbor(hashedUri(it)) }),
            gathered.takeIf { it.isNotEmpty() }?.let { g -> "gathered_assertions" to C2paCbor.array(g.map { hashedUriCbor(hashedUri(it)) }) },
            "dc:title" to C2paCbor.tstr(r.title),
            "alg" to C2paCbor.tstr("sha256"),
        ))

    /**
     * The CAWG signer_payload (1.3 section 5.2): referenced_assertions, sig_type and role, in RFC 8949 deterministic
     * order or in the c2pa-rs field order. Hashed URIs carry url and hash only (the claim's algorithm applies), so
     * both orders agree inside them.
     */
    fun signerPayload(refs: List<Pair<String, ByteArray>>, roles: List<String>, order: SignerPayloadOrder, sigType: String = X509_SIG_TYPE): ByteArray {
        val entries = listOfNotNull(
            "referenced_assertions" to C2paCbor.array(refs.map(::hashedUriCbor)),
            "sig_type" to C2paCbor.tstr(sigType),
            roles.takeIf { it.isNotEmpty() }?.let { "role" to C2paCbor.array(it.map(C2paCbor::tstr)) },
        )
        return if (order == SignerPayloadOrder.DETERMINISTIC) C2paCbor.deterministicMap(entries) else C2paCbor.map(entries)
    }

    private fun hashedUriCbor(u: Pair<String, ByteArray>) = C2paCbor.map(listOf("url" to C2paCbor.tstr(u.first), "hash" to C2paCbor.bstr(u.second)))

    /** The claim's hashed URI of an assertion superbox: its relative JUMBF URL and the SHA-256 of its content. */
    private fun hashedUri(box: ByteArray): Pair<String, ByteArray> {
        val label = labelOf(box)
        return "self#jumbf=c2pa.assertions/$label" to DocCrypto.digest("SHA-256", box.copyOfRange(8, box.size))
    }

    private fun labelOf(box: ByteArray): String {
        // jumb header (8), jumd header (8), uuid (16), toggles (1), label up to the NUL.
        val from = 8 + 8 + 16 + 1
        var end = from
        while (box[end] != 0.toByte()) end++
        return box.copyOfRange(from, end).decodeToString()
    }

    /**
     * One identity assertion to add: its [label], [sigType], the size of its signature for a signer_payload
     * ([reserve], which may exceed it) and how it is signed.
     */
    private class IdentitySlot(
        val label: String,
        val sigType: String,
        val reserve: suspend (ByteArray) -> Int,
        val sign: suspend (ByteArray) -> ByteArray,
    )

    /** The X.509 identity of [key] (cawg.identity) and the wallet's identity claims aggregation, in that order. */
    private fun identitySlots(r: C2paSignRequest, key: CoseKey?): List<IdentitySlot> = buildList {
        key?.let { k ->
            add(IdentitySlot(IDENTITY_LABEL, X509_SIG_TYPE, { k.chainSize + k.maxSignature + COSE_OVERHEAD }) { p -> coseSign1(k, p, timestamper = null, targetSize = null) })
        }
        r.aggregation?.let { a ->
            val label = if (isEmpty()) IDENTITY_LABEL else IDENTITY_LABEL + "__" + size
            // The credential's size is known from the placeholder references (same labels, hashes of the same length).
            add(IdentitySlot(label, CawgAggregation.SIG_TYPE, { p -> CawgAggregation.cose(a, p, r.time, sign = false).size + ICA_SLACK }) { p ->
                CawgAggregation.cose(a, p, r.time, sign = true)
            })
        }
    }

    /** Size of the identity assertion box reserved for [slot]'s signature (payload of the final references). */
    private suspend fun identityPlaceholderSize(r: C2paSignRequest, fixed: List<ByteArray>, hashBox: ByteArray, slot: IdentitySlot): Int {
        val refs = (listOf(hashBox) + fixed).map { hashedUri(it) }
        val payload = signerPayload(refs, r.roles, r.payloadOrder, slot.sigType)
        return identityBox(slot.label, payload, ByteArray(slot.reserve(payload)), 0, null).size
    }

    private fun identityCbor(payload: ByteArray, cose: ByteArray, pad1: Int, pad2: Int?): ByteArray = C2paCbor.map(listOfNotNull(
        "signer_payload" to payload,
        "signature" to C2paCbor.bstr(cose),
        "pad1" to C2paCbor.bstr(ByteArray(pad1)),
        pad2?.let { "pad2" to C2paCbor.bstr(ByteArray(it)) },
    ))

    private fun identityBox(label: String, payload: ByteArray, cose: ByteArray, pad1: Int, pad2: Int?) = assertionBox(label, identityCbor(payload, cose, pad1, pad2))

    /** The identity assertion padded (pad1, pad2 of zeros) to exactly [size] bytes, or null when it does not fit. */
    private fun identityBoxOfSize(label: String, payload: ByteArray, cose: ByteArray, size: Int): ByteArray? {
        val pads = fitPads(size) { p1, p2 -> identityBox(label, payload, cose, p1, p2).size } ?: return null
        return identityBox(label, payload, cose, pads.first, pads.second).also { check(it.size == size) }
    }

    /** A placeholder assertion box of exactly [size] bytes: a CBOR byte string of zeros under the final label. */
    private fun assertionBoxOfSize(label: String, size: Int): ByteArray {
        val empty = assertionBox(label, C2paCbor.bstr(ByteArray(0))).size
        val n = C2paCbor.bstrLengthFor(size - empty + 1) ?: throw SigningException(ct("core_c2pa_reserve_exceeded"))
        return assertionBox(label, C2paCbor.bstr(ByteArray(n))).also { check(it.size == size) }
    }

    // ---------------------------------------------------------------- JUMBF

    private fun box(type: String, body: ByteArray): ByteArray {
        val n = 8 + body.size
        return byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte()) + type.encodeToByteArray() + body
    }

    private fun description(uuid: String, label: String): ByteArray = box("jumd", DocCryptoUtil.unhex(uuid) + byteArrayOf(0x03) + label.encodeToByteArray() + 0)

    private fun superbox(uuid: String, label: String, contents: List<ByteArray>) = box("jumb", C2paCbor.concat(listOf(description(uuid, label)) + contents))

    private fun assertionBox(label: String, cbor: ByteArray) = superbox(CBOR, label, listOf(box("cbor", cbor)))

    private fun store(old: List<ByteArray>, label: String, assertions: List<ByteArray>, claim: ByteArray, signature: ByteArray, compressed: Boolean = false): ByteArray =
        superbox(STORE, "c2pa", old + manifestBox(label, assertions, claim, signature, MANIFEST, compressed))

    /**
     * A manifest superbox of type [type] (standard or update); [compressed] wraps it in a c2cm superbox of the same
     * label whose brob box holds the Brotli bytes of the whole manifest superbox (C2PA 11.2.4).
     */
    private fun manifestBox(label: String, assertions: List<ByteArray>, claim: ByteArray, signature: ByteArray, type: String, compressed: Boolean): ByteArray {
        val manifest = superbox(type, label, listOf(
            superbox(ASSERTIONS, "c2pa.assertions", assertions),
            superbox(CLAIM, "c2pa.claim.v2", listOf(box("cbor", claim))),
            superbox(SIGNATURE, "c2pa.signature", listOf(box("cbor", signature))),
        ))
        return if (compressed) superbox(COMPRESSED, label, listOf(box("brob", BrotliEncoder.encode(manifest)))) else manifest
    }

    /** The multi-asset hash (C2PA 18.9.3): each part's location and a hashed URI of its part hash assertion. */
    private fun multiAssetCbor(parts: List<JpegParts.Part>, boxes: List<ByteArray>): ByteArray = C2paCbor.map(listOf(
        "parts" to C2paCbor.array(parts.zip(boxes).map { (p, b) ->
            C2paCbor.map(listOfNotNull(
                "location" to C2paCbor.map(listOf("byteOffset" to C2paCbor.int(p.start), "length" to C2paCbor.int(p.length))),
                "hashAssertion" to hashedUriCbor(hashedUri(b)),
                if (p.optional) "optional" to byteArrayOf(0xF5.toByte()) else null,
            ))
        }),
    ))

    /** The asset with any C2PA manifest store it carries removed (the store's manifests are kept by the caller). */
    fun strip(b: ByteArray): ByteArray = C2paContainers.detect(b)?.let { C2paContainers.strip(b, it) } ?: b

    internal fun uuid(): String {
        val r = PlatformCrypto.randomBytes(16)
        r[6] = ((r[6].toInt() and 0x0F) or 0x40).toByte()
        r[8] = ((r[8].toInt() and 0x3F) or 0x80).toByte()
        val h = DocCryptoUtil.hex(r).lowercase()
        return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}"
    }
}

/**
 * The parts of a JPEG with data after its primary image (C2PA 18.9): the primary image up to its EOI, each further
 * image that the CIPA Multi-Picture Format index (APP2 "MPF") locates, the bytes between them, and what follows the
 * last image. That tail is optional when the XMP declares a Motion Photo (its video can be removed by tools).
 */
internal object JpegParts {
    class Part(val start: Long, val length: Long, val optional: Boolean) {
        val end: Long get() = start + length
    }

    /** The end of the primary image: after its EOI marker, or the end of the file without one. */
    fun primaryEnd(b: ByteArray): Int =
        C2paBoxHash.boxes(b, C2paFormat.JPEG).firstOrNull { it.name == "EOI" }?.end?.toInt() ?: b.size

    fun parts(b: ByteArray): List<Part> {
        val primary = primaryEnd(b).toLong()
        val size = b.size.toLong()
        val out = arrayListOf(Part(0, primary, false))
        var pos = primary
        for ((start, length) in mpfImages(b, primary)) {
            if (start < pos) continue
            if (start > pos) out.add(Part(pos, start - pos, false))
            out.add(Part(start, length, false))
            pos = start + length
        }
        if (pos < size) out.add(Part(pos, size - pos, motionPhoto(b, primary.toInt())))
        return out
    }

    /** Absolute (start, length) of the MPF images after the first, sorted, inside the file and after the primary image. */
    private fun mpfImages(b: ByteArray, primary: Long): List<Pair<Long, Long>> = runCatching {
        val seg = C2paContainers.Jpeg.segments(b).firstOrNull { it.first == 0xE2 && C2paBytes.at(b, it.second + 4, "MPF\u0000") } ?: return emptyList()
        val base = seg.second + 8
        val end = seg.third
        val little = C2paBytes.at(b, base, "II")
        fun u16(o: Int) = if (little) C2paBytes.le16(b, o) else C2paBytes.u16(b, o)
        fun u32(o: Int) = if (little) C2paBytes.le32(b, o) else C2paBytes.u32(b, o)
        val ifd = base + u32(base + 4).toInt()
        if (ifd + 2 > end) return emptyList()
        val n = u16(ifd)
        val entry = (0 until n).map { ifd + 2 + 12 * it }.firstOrNull { it + 12 <= end && u16(it) == 0xB002 } ?: return emptyList()
        val count = u32(entry + 4).toInt() / 16
        val at = base + u32(entry + 8).toInt()
        if (count <= 1 || at + 16 * count > end) return emptyList()
        (1 until count).map { k -> (base + u32(at + 16 * k + 8)) to u32(at + 16 * k + 4) }
            .filter { (s, l) -> l > 0 && s >= primary && s + l <= b.size }
            .sortedBy { it.first }
    }.getOrDefault(emptyList())

    private fun motionPhoto(b: ByteArray, primary: Int): Boolean =
        listOf("GCamera:MotionPhoto", "GCamera:MicroVideo", "Camera:MotionPhoto").any { C2paBytes.indexOf(b, it.encodeToByteArray(), 0, primary) >= 0 }
}

/** CRC-32 (ISO 3309, the PNG chunk checksum). */
internal object Crc32 {
    private val table = IntArray(256) { n ->
        var c = n
        repeat(8) { c = if (c and 1 != 0) (c ushr 1) xor 0xEDB88320.toInt() else c ushr 1 }
        c
    }

    fun of(data: ByteArray): Int {
        var c = -1
        for (b in data) c = table[(c xor b.toInt()) and 0xFF] xor (c ushr 8)
        return c.inv()
    }
}
