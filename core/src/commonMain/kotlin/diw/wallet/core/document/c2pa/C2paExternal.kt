package diw.wallet.core.document.c2pa

import diw.wallet.core.document.DocCrypto
import diw.wallet.core.i18n.ct
import kotlinx.coroutines.CancellationException
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr

/** Data retrieved for a reference: the retrieved representation (C2PA 14.10.5.3.5) and the Content-Type it came with. */
class C2paFetched(val bytes: ByteArray, val contentType: String?)

/**
 * A retrieval that failed or that a countermeasure of C2PA 14.10.5.3 aborted; [tooLarge] when the representation is
 * longer than the limit asked for (with a declared size, a size mismatch rather than an inaccessible resource).
 */
class C2paFetchException(message: String, val tooLarge: Boolean = false) : Exception(message)

/** Retrieves external data: at most [maxBytes] decoded bytes, or [C2paFetchException]. */
fun interface C2paFetch {
    suspend fun fetch(url: String, maxBytes: Long): C2paFetched
}

/** The platform's retrieval with the countermeasures of C2PA 14.10.5.3 (https only, public addresses, limits). */
expect fun secureExternalFetch(): C2paFetch

/**
 * The retrieval of the wallet's native library (native/diw-zk-ffi/src/fetch.rs: ureq over rustls with the platform's
 * trust store), with the countermeasures of C2PA 14.10.5.3; set when the library is loaded. Android's library does not
 * offer it, so there [fetch] answers null and the JVM client is used.
 */
interface C2paFetchEngine {
    /**
     * At most [maxBytes] decoded bytes of [url], null when the library does not offer retrieval on this platform, or
     * [C2paFetchException]. [allow] lists addresses the operator permits beyond the address policy; [roots] (DER) and
     * [resolve] (`host=address`) replace the trust store and the resolver, for tests.
     */
    suspend fun fetch(
        url: String,
        maxBytes: Long,
        deadlineMillis: Long,
        maxRedirects: Int,
        allow: List<String>,
        roots: List<ByteArray>,
        resolve: List<String>,
    ): C2paFetched?

    companion object {
        /** Set once the native library is loaded (ZkNative on the JVM, IosZkNative on iOS). */
        @kotlin.concurrent.Volatile
        var native: C2paFetchEngine? = null
    }
}

/**
 * Retrieval with [C2paFetchEngine.native]; [fallback] when the library is not loaded or does not offer it here, and
 * a refusal when there is no fallback either.
 */
class NativeC2paFetch(
    private val fallback: C2paFetch?,
    private val allow: List<String> = emptyList(),
    private val roots: List<ByteArray> = emptyList(),
    private val resolve: List<String> = emptyList(),
    private val deadlineMillis: Long = 30_000,
    private val maxRedirects: Int = 5,
) : C2paFetch {
    override suspend fun fetch(url: String, maxBytes: Long): C2paFetched =
        C2paFetchEngine.native?.fetch(url, maxBytes, deadlineMillis, maxRedirects, allow, roots, resolve)
            ?: fallback?.fetch(url, maxBytes)
            ?: throw C2paFetchException(ct("core_ios_unsupported", "C2PA external data"))
}

enum class C2paExternalKind { CLOUD_DATA, EXTERNAL_REFERENCE, LINKED_RESOURCE, HASHED_EXT_URI, MANIFEST_URI }

/** One reference to external data in a manifest: a hashed_ext_uri ([alg], [hash], [size], dc:[format]) and what holds it. */
class C2paExternalRef(
    val kind: C2paExternalKind,
    /** The manifest label, and the assertion label that holds the reference (empty for a live manifestUri). */
    val manifest: String,
    val assertion: String,
    val url: String,
    val alg: String?,
    val hash: ByteArray?,
    val size: Long?,
    val format: String?,
    /** The label the retrieved JUMBF box must have (cloud data, external reference with a label). */
    val label: String? = null,
)

/**
 * External data validation (C2PA 2.5 14.10.5), made only when the user asks: the references of cloud data, hashed
 * external reference and linked resource integrity assertions and the other hashed_ext_uri of standard assertions are
 * retrieved from manifests that validated, then the size, the media type and the hash are compared (14.10.5.2). The
 * hash is the JUMBF hash (9.4.2.3) for JUMBF data and of the whole representation otherwise; when the standard way
 * does not match, the other way is tried and a match is marked as such (generators that hash the other way).
 * Inability to retrieve never rejects a claim (14.10.5.1).
 */
object C2paExternal {
    const val JUMBF = "application/jumbf"

    /** The most retrieval operations made for one file (14.10.5.3.6). */
    const val MAX_OPERATIONS = 32

    /**
     * The most bytes one retrieval may decode, whatever size a reference declares: a larger declared size is reported
     * as inaccessible, so the file cannot set the memory budget (14.10.5.3.6).
     */
    const val DEFAULT_LIMIT = 64L * 1024 * 1024

    /** Statuses of the references, and the failures that reject the claim (cloud data label mismatch, retrieved assertion). */
    class Result(val statuses: List<C2paStatus>, val rejections: List<C2paStatus>, val fetched: Set<String>)

    /** What retrieving and comparing one reference gave: the matched data, or the step that failed. */
    class Outcome(val data: ByteArray?, val problem: Problem?, val detail: String, val otherHash: Boolean = false) {
        val box: JumbfSuperbox? by lazy { data?.let { C2paManifests.jumbfBox(it) } }
    }

    enum class Problem { INACCESSIBLE, SIZE, FORMAT, ALGORITHM, HASH }

    /** The external references of [m]'s signed, not redacted assertions, in store order. */
    fun references(m: C2paManifest): List<C2paExternalRef> {
        val out = ArrayList<C2paExternalRef>()
        for (b in C2paManifests.signedAssertions(m)) {
            val label = b.label ?: continue
            val item = b.content("cbor")?.let { runCatching { Cbor.decode(it) }.getOrNull() } ?: continue
            when (C2paValidation.base(label)) {
                "c2pa.cloud-data" -> item.getOrNullAny("location")?.let { loc ->
                    val r = ref(C2paExternalKind.CLOUD_DATA, m, label, loc) ?: return@let
                    out += C2paExternalRef(r.kind, r.manifest, r.assertion, r.url, r.alg, r.hash, r.size ?: long(item.getOrNullAny("size")),
                        r.format ?: JUMBF, text(item, "label"))
                }
                "c2pa.external-reference" -> item.getOrNullAny("location")?.let { loc ->
                    if (loc.getOrNullAny("hash") == null) return@let
                    val r = ref(C2paExternalKind.EXTERNAL_REFERENCE, m, label, loc) ?: return@let
                    out += C2paExternalRef(r.kind, r.manifest, r.assertion, r.url, r.alg, r.hash, r.size, r.format, text(item, "label"))
                }
                "c2pa.linked-resource-integrity" -> {
                    val list = (item.getOrNullAny("resources")?.getOrNullAny("externalResources") as? CborArray)?.items.orEmpty()
                    list.forEach { e -> ref(C2paExternalKind.LINKED_RESOURCE, m, label, e)?.let { out += it } }
                }
                else -> if (label.startsWith("c2pa.") || label.startsWith("cawg.")) walk(item, 0) { d -> ref(C2paExternalKind.HASHED_EXT_URI, m, label, d)?.let { out += it } }
            }
        }
        return out
    }

    /** Every map below [d] with an external url and a hash (a hashed_ext_uri). */
    private fun walk(d: DataItem, depth: Int, found: (DataItem) -> Unit) {
        if (depth > 32) return
        when (d) {
            is CborMap -> {
                val url = text(d, "url")
                if (url != null && !url.startsWith("self#") && d.getOrNullAny("hash") is Bstr) { found(d); return }
                d.items.values.forEach { walk(it, depth + 1, found) }
            }
            is CborArray -> d.items.forEach { walk(it, depth + 1, found) }
            is Tagged -> walk(d.taggedItem, depth + 1, found)
            else -> {}
        }
    }

    private fun ref(kind: C2paExternalKind, m: C2paManifest, label: String, d: DataItem): C2paExternalRef? {
        val url = text(d, "url") ?: return null
        val hash = (d.getOrNullAny("hash") as? Bstr)?.value ?: return null
        return C2paExternalRef(kind, m.label, label, url, text(d, "alg"), hash, long(d.getOrNullAny("size")), text(d, "dc:format"))
    }

    /** A live stream's manifestUri (C2PA 15.5.5): a hashed_ext_uri to a manifest store. */
    fun manifestUri(map: DataItem?, manifestId: String): C2paExternalRef? {
        val url = text(map, "url") ?: return null
        return C2paExternalRef(C2paExternalKind.MANIFEST_URI, manifestId, "", url, text(map, "alg"),
            (map?.getOrNullAny("hash") as? Bstr)?.value, long(map?.getOrNullAny("size")), text(map, "dc:format"))
    }

    /**
     * Retrieves and compares one reference (14.10.5.2): size, media type, algorithm (14.4.3: the alg of the
     * hashed_ext_uri is mandatory) and hash, in that order.
     */
    suspend fun obtain(ref: C2paExternalRef, fetch: C2paFetch): Outcome {
        if (ref.size != null && ref.size > DEFAULT_LIMIT) return Outcome(null, Problem.INACCESSIBLE, ct("core_c2pa_ext_too_large", ref.size, DEFAULT_LIMIT))
        val got = try {
            fetch.fetch(ref.url, ref.size ?: DEFAULT_LIMIT)
        } catch (e: CancellationException) {
            throw e
        } catch (e: C2paFetchException) {
            return if (e.tooLarge && ref.size != null) Outcome(null, Problem.SIZE, ct("core_c2pa_ext_size_larger", ref.size))
            else Outcome(null, Problem.INACCESSIBLE, ct("core_c2pa_ext_inaccessible", e.message ?: "-"))
        } catch (e: Exception) {
            return Outcome(null, Problem.INACCESSIBLE, ct("core_c2pa_ext_inaccessible", e.message ?: e::class.simpleName ?: "-"))
        }
        val data = got.bytes
        if (ref.size != null && data.size.toLong() != ref.size) return Outcome(null, Problem.SIZE, ct("core_c2pa_ext_size", data.size, ref.size))
        val declared = ref.format?.let(::mediaType)
        val actual = got.contentType?.let(::mediaType)
        if (declared != null && declared != actual) return Outcome(null, Problem.FORMAT, ct("core_c2pa_ext_format", actual ?: "-", declared))
        val alg = ref.alg
        if (!C2paValidation.hashAllowed(alg)) return Outcome(null, Problem.ALGORITHM, ct("core_c2pa_ext_alg", alg ?: "-"))
        val expected = ref.hash ?: return Outcome(null, Problem.HASH, ct("core_c2pa_ext_no_hash"))
        val jca = C2paManifests.jcaHash(alg)
        val box = C2paManifests.jumbfBox(data)
        val jumbf = declared == JUMBF || declared == "application/c2pa" || (declared == null && box != null)
        val standard = if (jumbf) box?.hashedBytes else data
        val other = if (jumbf) data else box?.hashedBytes
        return when {
            standard != null && DocCrypto.digest(jca, standard).contentEquals(expected) -> Outcome(data, null, ct("core_c2pa_ext_match", data.size))
            other != null && DocCrypto.digest(jca, other).contentEquals(expected) -> Outcome(data, null, ct("core_c2pa_ext_match_other", data.size), otherHash = true)
            else -> Outcome(null, Problem.HASH, ct("core_c2pa_ext_hash"))
        }
    }

    /**
     * Retrieves the external references of [m], a manifest that validated, within [budget] operations (decremented),
     * and gives the status codes of 14.10.4.2.1 to 14.10.4.2.3 and 14.10.5.2. Retrieved cloud data is checked as if it
     * were embedded ([C2paValidation.retrieved]); a failure there, or a cloud data label mismatch, rejects the claim.
     */
    suspend fun retrieve(store: C2paStore, m: C2paManifest, verified: Set<String>, fetch: C2paFetch, budget: IntArray): Result {
        val statuses = ArrayList<C2paStatus>()
        val rejections = ArrayList<C2paStatus>()
        val fetched = LinkedHashSet<String>()
        for (ref in references(m)) {
            val url = "self#jumbf=/c2pa/${m.label}/c2pa.assertions/${ref.assertion}"
            if (budget[0] <= 0) {
                if (ref.kind == C2paExternalKind.LINKED_RESOURCE) statuses += C2paStatus("assertion.linkedResourceIntegrity.skipped", url, false, ct("core_c2pa_ext_budget", MAX_OPERATIONS), informational = true, resourceUrl = ref.url)
                continue
            }
            budget[0]--
            fetched += ref.url
            val o = obtain(ref, fetch)
            fun status(code: String, success: Boolean, informational: Boolean = false) = C2paStatus(code, url, success, o.detail, informational, ref.url)
            when (ref.kind) {
                C2paExternalKind.LINKED_RESOURCE -> statuses += when (o.problem) {
                    null -> status("assertion.linkedResourceIntegrity.match", true)
                    Problem.INACCESSIBLE -> status("assertion.linkedResourceIntegrity.inaccessible", false, true)
                    Problem.SIZE -> status("assertion.linkedResourceIntegrity.sizeMismatch", false, true)
                    Problem.FORMAT -> status("assertion.linkedResourceIntegrity.formatMismatch", false, true)
                    Problem.ALGORITHM -> status("algorithm.unsupported", false)
                    Problem.HASH -> status("assertion.linkedResourceIntegrity.hashMismatch", false, true)
                }
                else -> {
                    statuses += when (o.problem) {
                        null -> status("assertion.hashedURI.match", true)
                        Problem.INACCESSIBLE -> status("assertion.inaccessible", false, true)
                        Problem.ALGORITHM -> status("algorithm.unsupported", false)
                        Problem.HASH -> if (ref.kind == C2paExternalKind.EXTERNAL_REFERENCE) status("assertion.external-reference.hashMismatch", false)
                            else status("assertion.hashedURI.mismatch", false)
                        else -> status("assertion.hashedURI.mismatch", false)
                    }
                    if (o.problem == null && ref.label != null) {
                        val got = o.box?.label
                        if (got != ref.label) {
                            val why = ct("core_c2pa_ext_label", got ?: "-", ref.label)
                            if (ref.kind == C2paExternalKind.CLOUD_DATA) rejections += C2paStatus("assertion.cloud-data.labelMismatch", url, false, why, resourceUrl = ref.url)
                            else statuses += C2paStatus("assertion.external-reference.labelMismatch", url, false, why, resourceUrl = ref.url)
                        } else if (ref.kind == C2paExternalKind.CLOUD_DATA) {
                            rejections += C2paValidation.retrieved(store, m, o.box!!, verified).map { it.copy(resourceUrl = ref.url) }
                        }
                    }
                }
            }
        }
        return Result(statuses, rejections, fetched)
    }

    /**
     * [info] with the number of external references of each manifest and, when [fetch] is given, the results of
     * retrieving them from the manifests that validated (14.10.5.1: never from a rejected claim), at most
     * [budget] retrievals (by default [MAX_OPERATIONS], shared by the caller across the parts of one file). A linked resource retrieved has its skipped code replaced by its result,
     * and the failures that reject a claim join its statuses.
     */
    suspend fun apply(store: C2paStore, info: C2paInfo, fetch: C2paFetch?, budget: IntArray = intArrayOf(MAX_OPERATIONS)): C2paInfo {
        val verified = info.manifests.filter { m -> m.statuses.any { it.code == "claimSignature.validated" } }.map { it.label }.toSet()
        return info.copy(manifests = info.manifests.map { mi ->
            val m = store.manifest(mi.label) ?: return@map mi
            val count = references(m).size
            if (fetch == null || count == 0 || mi.statuses.any { it.failsIntegrity }) return@map mi.copy(externalData = count)
            val r = retrieve(store, m, verified, fetch, budget)
            val kept = mi.statuses.filterNot { it.code == "assertion.linkedResourceIntegrity.skipped" && it.resourceUrl in r.fetched }
            mi.copy(externalData = count, external = r.statuses, statuses = kept + r.rejections)
        })
    }

    /** The media type of a Content-Type or dc:format value, without parameters, in lower case. */
    fun mediaType(s: String): String = s.substringBefore(';').trim().lowercase()

    private fun text(d: DataItem?, key: String): String? = (d?.getOrNullAny(key) as? Tstr)?.value
    private fun long(d: DataItem?): Long? = (d as? CborInt)?.asNumber
}
