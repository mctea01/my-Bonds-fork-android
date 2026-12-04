package diw.wallet.core.document.c2pa

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.DocCrypto
import diw.wallet.core.util.DiwJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import kotlin.time.Instant

/**
 * The checks of C2PA 2.5 chapter 14.10 that need neither a key nor the network: the assertions a standard manifest
 * must and may not have, redactions, undeclared assertions, well-formed CBOR and JSON, assertion metadata times,
 * the actions rules (created and opened, ingredients, redactions, related assertions, watermarks), references by
 * hashed URI, and the structure of the cloud data, external reference, linked resource integrity, time stamp and
 * alternative content representation assertions. External data is not fetched here: linked resources are reported as
 * skipped until the user asks [C2paExternal] to retrieve them. The hashed URIs of the claim and the hard binding are checked by [C2paManifests.assertionStatuses] and
 * [C2paBindings].
 */
object C2paValidation {
    /** The C2PA Redaction UUID of a redacted assertion's content box (14.10.3). */
    const val REDACTION_UUID = "caa98eee9d4df80e86ad4dffca263973"

    /** The allowed hash algorithms (12.1); the deprecated list is empty. */
    private val HASHES = setOf("sha256", "sha384", "sha512")

    private val ACTIONS = setOf("c2pa.actions", "c2pa.actions.v2")
    private val INGREDIENTS = setOf("c2pa.ingredient", "c2pa.ingredient.v2", "c2pa.ingredient.v3")

    /** Hard binding assertions (14.10.1.2), by base label. */
    private val HARD = setOf(
        "c2pa.hash.data", "c2pa.hash.boxes", "c2pa.hash.collection.data", "c2pa.hash.segment",
        "c2pa.hash.bmff", "c2pa.hash.bmff.v2", "c2pa.hash.bmff.v3",
    )

    /** Labels an external reference may not name (14.10.4.2.2); a cloud data assertion may not name the last six either. */
    private val NOT_EXTERNAL = HARD - "c2pa.hash.bmff" + setOf("c2pa.hash.multi-asset", "c2pa.cloud-data", "c2pa.external-reference") + ACTIONS + INGREDIENTS
    private val CLOUD_HARD = HARD - "c2pa.hash.bmff" + "c2pa.hash.multi-asset"

    /** The actions whose ingredients field 14.10.4.2.4 checks. */
    private val PARENT_ACTIONS = setOf("c2pa.transcoded", "c2pa.repackaged")

    /** Actions deprecated by 16.4.1.13: still read in existing manifests. */
    val DEPRECATED_ACTIONS = setOf(
        "c2pa.copied", "c2pa.formatted", "c2pa.version_updated", "c2pa.printed", "c2pa.managed", "c2pa.produced",
        "c2pa.saved", "c2pa.removed", "c2pa.watermarked", "c2pa.color_adjustments",
    )

    /** The base label of an assertion: without its instance suffix (__2). */
    fun base(label: String?): String = label.orEmpty().substringBefore("__")

    /** True for an allowed hash algorithm name (sha256, sha384, sha512; SHA-256 spelled with a hyphen is read too). */
    fun hashAllowed(alg: String?): Boolean = alg?.lowercase()?.replace("-", "") in HASHES

    fun isActions(label: String?): Boolean = base(label) in ACTIONS
    fun isHardBinding(label: String?): Boolean = base(label) in HARD

    /**
     * The assertions the claims of [store] redact (14.10.2): absolute JUMBF paths (/c2pa/manifest/c2pa.assertions/label).
     * A redaction counts only when its claim is the active manifest's or one of its ingredients' (reached through
     * hashed URIs that match), its claim signature is valid ([verified] manifest labels), and the assertion belongs to
     * a manifest in that claim's own ingredients: an earlier or unsigned claim can never redact a later one. A claim
     * listing its own assertions is assertion.selfRedacted instead.
     */
    fun redactions(store: C2paStore, verified: Set<String>): Set<String> {
        val active = store.active ?: return emptySet()
        val chain = reach(store, active) + active.label
        return store.manifests.filter { it.label in chain && it.label in verified }.flatMap { r ->
            val below = reach(store, r)
            redactedBy(r).filter { owner(it) in below }
        }.toSet()
    }

    /** The labels of the manifests [from] reaches through its ingredients, transitively, without [from] itself. */
    private fun reach(store: C2paStore, from: C2paManifest): Set<String> {
        val seen = LinkedHashSet<String>()
        val todo = ArrayDeque(ingredientManifests(store, from))
        while (todo.isNotEmpty()) {
            val m = todo.removeFirst()
            if (m.label == from.label || !seen.add(m.label)) continue
            todo += ingredientManifests(store, m)
        }
        return seen
    }

    /** The manifests [m]'s signed ingredient assertions name (activeManifest, or c2pa_manifest) with a matching hash. */
    fun ingredientManifests(store: C2paStore, m: C2paManifest): List<C2paManifest> =
        C2paManifests.signedAssertions(m).filter { base(it.label) in INGREDIENTS }.mapNotNull { b ->
            val d = b.content("cbor")?.let { runCatching { Cbor.decode(it) }.getOrNull() } ?: return@mapNotNull null
            val ref = C2paManifests.hashedUri(d.getOrNullAny("activeManifest") ?: d.getOrNullAny("c2pa_manifest") ?: return@mapNotNull null)
                ?: return@mapNotNull null
            val target = owner(path(m, ref.url))?.let { store.manifest(it) } ?: return@mapNotNull null
            target.takeIf { DocCrypto.digest(C2paManifests.jcaHash(ref.algorithm ?: m.algorithm), it.box.hashedBytes).contentEquals(ref.hash) }
        }

    private fun redactedBy(m: C2paManifest): List<String> =
        (m.claim["redacted_assertions"] as? JsonArray).orEmpty().mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
            .map { path(m, it) }

    /** The absolute JUMBF path of [url] seen from [m]. */
    fun path(m: C2paManifest, url: String): String = C2paManifests.absolute(m, url).substringAfter("jumbf=")

    /** The manifest label of an absolute JUMBF path. */
    fun owner(path: String): String? = path.trim('/').split('/').getOrNull(1)

    /** The labels of the assertions of [m]'s claim list [key] that point into [m] itself, in claim order. */
    private fun listed(m: C2paManifest, key: String): List<String> =
        (m.claim[key] as? JsonArray).orEmpty().mapNotNull { (it as? JsonObject)?.str("url") }
            .map { path(m, it) }.filter { owner(it) == m.label && it.contains("/c2pa.assertions/") }.map { it.substringAfterLast('/') }

    /**
     * Every check of this object for [m]; [active] for the active manifest, whose hard binding [C2paBindings] checks;
     * [verified] the labels of the manifests whose claim signature is valid ([redactions]).
     */
    fun check(store: C2paStore, m: C2paManifest, active: Boolean, verified: Set<String>): List<C2paStatus> {
        val ctx = Context(store, m, redactions(store, verified))
        val out = ArrayList<C2paStatus>()
        out += ctx.selfRedactions()
        out += ctx.undeclared()
        out += ctx.wellFormed()
        if (m.box.uuid == C2paManifests.STANDARD_UUID && !m.update) out += ctx.standard(active)
        for (b in ctx.boxes) {
            val label = b.label ?: continue
            val item = ctx.cbor(b)
            when (base(label)) {
                "c2pa.actions", "c2pa.actions.v2" -> out += ctx.actions(b, item)
                "c2pa.cloud-data" -> out += ctx.cloudData(label, item)
                "c2pa.external-reference" -> out += ctx.externalReference(label, item)
                "c2pa.linked-resource-integrity" -> out += ctx.linkedResources(label, item)
                "c2pa.time-stamp" -> out += ctx.timeStamp(label, item)
                "c2pa.alternative-content-representation" -> out += ctx.alternative(label, item, active)
            }
            item?.let { out += ctx.metadata(label, it) }
            if (label.startsWith("c2pa.") && item != null) out += ctx.references(label, item)
        }
        return out
    }

    /**
     * An assertion retrieved for a cloud data assertion of [m], checked as if it were embedded (14.10.5.1): well-formed
     * CBOR or JSON, its metadata times, its references by hashed URI, and the time stamp and alternative content
     * representation rules.
     */
    fun retrieved(store: C2paStore, m: C2paManifest, box: JumbfSuperbox, verified: Set<String>): List<C2paStatus> {
        val ctx = Context(store, m, redactions(store, verified))
        val label = box.label ?: return emptyList()
        val cbor = box.content("cbor")
        val json = box.content("json")
        if (cbor != null && runCatching { Cbor.decode(cbor) }.isFailure) return listOf(ctx.fail("assertion.cbor.invalid", label, ct("core_c2pa_cbor_invalid", label)))
        if (json != null && runCatching { DiwJson.parseToJsonElement(json.decodeToString()) }.isFailure) return listOf(ctx.fail("assertion.json.invalid", label, ct("core_c2pa_json_invalid", label)))
        val item = ctx.cbor(box)
        val out = ArrayList<C2paStatus>()
        when (base(label)) {
            "c2pa.time-stamp" -> out += ctx.timeStamp(label, item)
            "c2pa.alternative-content-representation" -> out += ctx.alternative(label, item, false)
        }
        item?.let { out += ctx.metadata(label, it) }
        if (label.startsWith("c2pa.") && item != null) out += ctx.references(label, item)
        return out
    }

    private class Ref(val url: String, val path: String, val hash: ByteArray?, val alg: String?)

    private class Context(val store: C2paStore, val m: C2paManifest, val redacted: Set<String>) {
        /** The assertion boxes the claim references with a matching hash, in store order. */
        val boxes: List<JumbfSuperbox> = C2paManifests.signedAssertions(m)
        val created: List<String> = if (m.claimVersion >= 2) listed(m, "created_assertions") else listed(m, "assertions")
        val gathered: List<String> = if (m.claimVersion >= 2) listed(m, "gathered_assertions") else emptyList()

        fun url(label: String) = "self#jumbf=/c2pa/${m.label}/c2pa.assertions/$label"
        fun fail(code: String, label: String, why: String) = C2paStatus(code, url(label), false, why)
        fun info(code: String, label: String, why: String, resource: String? = null) = C2paStatus(code, url(label), false, why, informational = true, resourceUrl = resource)

        fun cbor(b: JumbfSuperbox): DataItem? = b.content("cbor")?.let { runCatching { Cbor.decode(it) }.getOrNull() }

        fun selfRedactions(): List<C2paStatus> = redactedBy(m).filter { owner(it) == m.label }.map {
            C2paStatus("assertion.selfRedacted", "self#jumbf=$it", false, ct("core_c2pa_self_redacted", it.substringAfterLast('/')))
        }

        /** Assertions in the store that the claim does not reference (14.10.4.1). */
        fun undeclared(): List<C2paStatus> {
            val declared = (created + gathered).toSet()
            return m.box.child("c2pa.assertions")?.children.orEmpty().mapNotNull { it.label }.filter { it !in declared }
                .map { fail("assertion.undeclared", it, ct("core_c2pa_undeclared", it)) }
        }

        /** Standard assertions whose CBOR or JSON content does not parse (14.10.4.1). */
        fun wellFormed(): List<C2paStatus> = boxes.filter { it.label?.startsWith("c2pa.") == true && !redactedBox(it) }.mapNotNull { b ->
            val label = b.label!!
            val cbor = b.content("cbor")
            val json = b.content("json")
            when {
                cbor != null && runCatching { Cbor.decode(cbor) }.isFailure -> fail("assertion.cbor.invalid", label, ct("core_c2pa_cbor_invalid", label))
                json != null && runCatching { DiwJson.parseToJsonElement(json.decodeToString()) }.isFailure -> fail("assertion.json.invalid", label, ct("core_c2pa_json_invalid", label))
                else -> null
            }
        }

        /** A box kept with only the C2PA Redaction UUID content box. */
        fun redactedBox(b: JumbfSuperbox): Boolean = b.contents.singleOrNull()?.let { (type, data) ->
            type == "uuid" && data.size >= 16 && data.copyOfRange(0, 16).joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') } == REDACTION_UUID
        } == true

        /** The assertions a standard manifest must and may not have (14.10.1.2). */
        fun standard(active: Boolean): List<C2paStatus> {
            val out = ArrayList<C2paStatus>()
            val all = m.box.child("c2pa.assertions")?.children.orEmpty()
            val hard = boxes.filter { isHardBinding(it.label) }
            if (all.none { isHardBinding(it.label) }) {
                out += C2paStatus("claim.hardBindings.missing", url("").removeSuffix("/"), false, ct("core_c2pa_hard_binding_missing"))
            } else if (!active && hard.size > 1) {
                out += fail("assertion.multipleHardBindings", hard[1].label!!, ct("core_c2pa_hard_bindings_multiple", hard.joinToString(", ") { it.label.orEmpty() }))
            }
            val parents = boxes.filter { base(it.label) in INGREDIENTS }.filter { text(cbor(it), "relationship") == "parentOf" }
            if (parents.size > 1) out += fail("manifest.multipleParents", parents[1].label!!, ct("core_c2pa_multiple_parents", parents.size))
            if (m.claimVersion >= 2) {
                val first = listOfNotNull(created.firstOrNull(::isActions), gathered.firstOrNull(::isActions))
                if (first.isEmpty()) {
                    out += C2paStatus("claim.actions.missing", url("").removeSuffix("/"), false, ct("core_c2pa_actions_missing"))
                } else {
                    val starts = first.sumOf { label -> actionList(cbor(box(label) ?: return@sumOf 0)).count { text(it, "action") in START } }
                    if (starts != 1) out += fail("assertion.action.malformed", first.first(), if (starts == 0) ct("core_c2pa_no_start_action") else ct("core_c2pa_start_action_count", starts))
                }
            }
            return out
        }

        fun box(label: String): JumbfSuperbox? = boxes.firstOrNull { it.label == label }

        /** The actions assertion rules (14.10.4.2.4). */
        fun actions(b: JumbfSuperbox, item: DataItem?): List<C2paStatus> {
            val label = b.label!!
            val v2 = base(label) == "c2pa.actions.v2"
            val list = item?.getOrNullAny("actions") as? CborArray
                ?: return listOf(fail("assertion.action.malformed", label, ct("core_c2pa_actions_field_missing")))
            val out = ArrayList<C2paStatus>()
            val firstOfList = label == created.firstOrNull(::isActions) || label == gathered.firstOrNull(::isActions)
            val inCreated = label in created
            for ((i, a) in list.items.withIndex()) {
                val action = text(a, "action") ?: run { out += fail("assertion.action.malformed", label, ct("core_c2pa_action_unnamed", i + 1)); continue }
                if (v2) {
                    val start = time(a.getOrNullAny("whenStart"))
                    val end = time(a.getOrNullAny("whenEnd"))
                    if (a.getOrNullAny("when") != null && (a.getOrNullAny("whenStart") != null || a.getOrNullAny("whenEnd") != null)) {
                        out += fail("assertion.action.malformed", label, ct("core_c2pa_action_when_both", action))
                    } else if (start != null && end != null && start > end) {
                        out += fail("assertion.action.malformed", label, ct("core_c2pa_action_when_order", action))
                    }
                }
                if (action in START && !(firstOfList && i == 0)) out += fail("assertion.action.malformed", label, ct("core_c2pa_start_action_place", action))
                val params = a.getOrNullAny("parameters") as? CborMap
                val refs = ingredientRefs(params)
                when (action) {
                    "c2pa.opened", "c2pa.placed", "c2pa.removed" -> {
                        val ok = refs != null && refs.isNotEmpty() && when (action) {
                            "c2pa.opened" -> refs.size == 1 && ingredient(refs[0], current = true, "parentOf")
                            "c2pa.placed" -> refs.all { ingredient(it, current = true, "componentOf") }
                            else -> refs.all { ingredient(it, current = false, "componentOf") }
                        }
                        if (!ok) out += fail("assertion.action.ingredientMismatch", label, ct("core_c2pa_action_ingredients", action))
                        if (ok && v2 && m.claimVersion >= 2 && action != "c2pa.removed") {
                            refs!!.filter { it.path !in redacted }.map { it.path.substringAfterLast('/') }.filter { (it in created) != inCreated }.forEach {
                                out += info("assertion.action.ingredientLocationMismatch", label, ct("core_c2pa_ingredient_location", it))
                            }
                        }
                    }
                    "c2pa.deleted" -> if (refs != null && (refs.isEmpty() || !refs.all { ingredient(it, current = false, "componentOf") })) {
                        out += fail("assertion.action.ingredientMismatch", label, ct("core_c2pa_action_ingredients", action))
                    }
                    in PARENT_ACTIONS -> if (refs != null && !refs.all { ingredient(it, current = true, "parentOf") }) {
                        out += fail("assertion.action.ingredientMismatch", label, ct("core_c2pa_action_ingredients", action))
                    }
                    "c2pa.redacted" -> {
                        val target = text(params, "redacted")
                        val found = target != null && (path(m, target) in redactedBy(m).toSet() || store.resolve(target, m) != null)
                        if (!found) out += fail("assertion.action.redactionMismatch", label, ct("core_c2pa_redaction_mismatch"))
                    }
                    "c2pa.watermarked", "c2pa.watermarked.bound" -> if (boxes.none { base(it.label) == "c2pa.soft-binding" }) {
                        out += fail("assertion.action.softBindingMissing", label, ct("core_c2pa_soft_binding_missing", action))
                    }
                }
                params?.getOrNullAny("relatedAssertions")?.let { rel ->
                    val items = (rel as? CborArray)?.items
                    if (items.isNullOrEmpty()) {
                        out += fail("assertion.action.malformed", label, ct("core_c2pa_related_empty"))
                    } else for (r in items) {
                        val ref = ref(r)
                        val target = ref?.path?.substringAfterLast('/')
                        when {
                            ref == null || owner(ref.path) != m.label || !ref.path.contains("/c2pa.assertions/") ->
                                out += fail("assertion.action.malformed", label, ct("core_c2pa_related_outside"))
                            base(target) in INGREDIENTS || base(target) in ACTIONS ->
                                out += fail("assertion.action.malformed", label, ct("core_c2pa_related_kind", target))
                            ref.path in redacted -> out += info("assertion.redacted", label, ct("core_c2pa_related_redacted", target))
                            store.resolve(ref.url, m) == null -> out += fail("assertion.action.malformed", label, ct("core_c2pa_related_missing", target))
                        }
                    }
                }
            }
            return out
        }

        /** The ingredient hashed URIs of an action's parameters (ingredients; ingredient in c2pa.actions v1), or null when absent. */
        fun ingredientRefs(params: CborMap?): List<Ref>? {
            val v = params?.getOrNullAny("ingredients") ?: params?.getOrNullAny("ingredient") ?: return null
            val items = (v as? CborArray)?.items ?: if (v is CborMap) listOf(v) else return emptyList()
            return items.map { ref(it) ?: Ref("", "", null, null) }
        }

        fun ref(d: DataItem): Ref? {
            val url = text(d, "url") ?: return null
            return Ref(url, path(m, url), (d.getOrNullAny("hash") as? Bstr)?.value, text(d, "alg"))
        }

        /**
         * True when [r] is a valid hashed URI to an ingredient assertion with [relationship] in this manifest ([current])
         * or another one, or to a redacted ingredient assertion there.
         */
        fun ingredient(r: Ref, current: Boolean, relationship: String): Boolean {
            if (r.url.isEmpty() || (owner(r.path) == m.label) != current) return false
            if (r.path in redacted) return true
            val b = store.resolve(r.url, m) ?: return false
            if (base(b.label) !in INGREDIENTS || r.hash == null) return false
            val owner = store.manifest(owner(r.path).orEmpty()) ?: m
            if (!DocCrypto.digest(C2paManifests.jcaHash(r.alg ?: owner.algorithm ?: m.algorithm), b.hashedBytes).contentEquals(r.hash)) return false
            return text(cbor(b), "relationship") == relationship
        }

        /** References by hashed URI inside a standard assertion (14.10.4.3), except those with their own procedure. */
        fun references(label: String, item: DataItem): List<C2paStatus> {
            val out = ArrayList<C2paStatus>()
            val skip = when (base(label)) {
                in INGREDIENTS -> setOf("activeManifest", "c2pa_manifest", "claimSignature", "validationResults")
                "c2pa.linked-resource-integrity" -> setOf("resources")
                "c2pa.cloud-data", "c2pa.external-reference" -> setOf("location")
                else -> emptySet()
            }
            fun walk(d: DataItem, alg: String?, top: Boolean, depth: Int) {
                if (depth > 32) return
                when (d) {
                    is CborMap -> {
                        val here = text(d, "alg") ?: alg
                        val url = text(d, "url")
                        if (url != null && url.startsWith("self#jumbf=") && d.getOrNullAny("hash") != null) {
                            out += hashed(label, url, d, here)
                            return
                        }
                        for ((k, v) in d.items.entries) {
                            val key = (k as? Tstr)?.value
                            if (top && key in skip) continue
                            walk(v, here, false, depth + 1)
                        }
                    }
                    is CborArray -> d.items.forEach { walk(it, alg, false, depth + 1) }
                    is Tagged -> walk(d.taggedItem, alg, false, depth + 1)
                    else -> {}
                }
            }
            walk(item, null, true, 0)
            return out
        }

        fun hashed(label: String, url: String, d: DataItem, enclosing: String?): List<C2paStatus> {
            val path = path(m, url)
            if (path in redacted) return emptyList()
            val box = store.resolve(url, m) ?: return listOf(fail("hashedURI.missing", label, ct("core_c2pa_reference_missing", label, url)))
            val alg = text(d, "alg") ?: enclosing ?: m.algorithm
            if (!hashAllowed(alg)) return listOf(fail("algorithm.unsupported", label, ct("core_c2pa_reference_alg", label, alg ?: "-")))
            val hash = (d.getOrNullAny("hash") as? Bstr)?.value ?: return listOf(fail("hashedURI.mismatch", label, ct("core_c2pa_reference_no_hash", label, url)))
            return if (DocCrypto.digest(C2paManifests.jcaHash(alg), box.hashedBytes).contentEquals(hash)) emptyList()
            else listOf(fail("hashedURI.mismatch", label, ct("core_c2pa_reference_hash", label, url)))
        }

        /** processStart may not be later than processEnd in assertion metadata (14.10.4.1). */
        fun metadata(label: String, item: DataItem): List<C2paStatus> {
            val meta = item.getOrNullAny("metadata") ?: return emptyList()
            val start = time(meta.getOrNullAny("processStart")) ?: return emptyList()
            val end = time(meta.getOrNullAny("processEnd")) ?: return emptyList()
            return if (start > end) listOf(fail("assertion.metadata.malformed", label, ct("core_c2pa_process_order", label))) else emptyList()
        }

        /** c2pa.cloud-data (14.10.4.2.1); the location is retrieved only on request ([C2paExternal]). */
        fun cloudData(label: String, item: DataItem?): List<C2paStatus> {
            val target = text(item, "label")
            if (item == null || target == null || item.getOrNullAny("size") == null || item.getOrNullAny("location") == null) {
                return listOf(fail("assertion.cloud-data.malformed", label, ct("core_c2pa_cloud_fields")))
            }
            val t = base(target)
            return when {
                t in CLOUD_HARD -> listOf(fail("assertion.cloud-data.hardBinding", label, ct("core_c2pa_cloud_hard", target)))
                m.update && t in ACTIONS -> listOf(fail("assertion.cloud-data.actions", label, ct("core_c2pa_cloud_actions")))
                t in ACTIONS || t in INGREDIENTS || t == "c2pa.cloud-data" -> listOf(fail("assertion.cloud-data.malformed", label, ct("core_c2pa_cloud_label", target)))
                else -> emptyList()
            }
        }

        /** c2pa.external-reference (14.10.4.2.2); the location is retrieved only on request ([C2paExternal]). */
        fun externalReference(label: String, item: DataItem?): List<C2paStatus> {
            val location = item?.getOrNullAny("location")
            if (location == null || text(location, "url") == null) return listOf(fail("assertion.external-reference.malformed", label, ct("core_c2pa_external_url")))
            if ((location.getOrNullAny("alg") == null) != (location.getOrNullAny("hash") == null)) {
                return listOf(fail("assertion.external-reference.malformed", label, ct("core_c2pa_external_hash")))
            }
            val target = text(item, "label")
            if (target != null && base(target) in NOT_EXTERNAL) return listOf(fail("assertion.external-reference.malformed", label, ct("core_c2pa_external_label", target)))
            return emptyList()
        }

        /**
         * c2pa.linked-resource-integrity (14.10.4.2.3): in created_assertions, one of the two shapes, every entry complete,
         * no ".." segment in a relative URI. Each well-formed entry is reported as skipped until [C2paExternal] retrieves it.
         */
        fun linkedResources(label: String, item: DataItem?): List<C2paStatus> {
            val out = ArrayList<C2paStatus>()
            if (m.claimVersion >= 2 && label !in created) out += fail("assertion.linkedResourceIntegrity.notCreated", label, ct("core_c2pa_lri_not_created"))
            val resources = item?.getOrNullAny("resources") as? CborMap
            val external = (resources?.getOrNullAny("externalResources") as? CborArray)?.items
            val relative = (resources?.getOrNullAny("relativeResources") as? CborArray)?.items
            val alg = text(resources, "alg")
            when {
                !external.isNullOrEmpty() -> for (e in external) {
                    val url = text(e, "url")
                    if (url == null || e.getOrNullAny("alg") == null || e.getOrNullAny("hash") == null) {
                        out += fail("assertion.linkedResourceIntegrity.malformed", label, ct("core_c2pa_lri_external_fields"))
                    } else if (!hashAllowed(text(e, "alg"))) {
                        out += fail("algorithm.unsupported", label, ct("core_c2pa_lri_external_alg", url, text(e, "alg")))
                    } else {
                        out += info("assertion.linkedResourceIntegrity.skipped", label, ct("core_c2pa_lri_external_skipped"), url)
                    }
                }
                !relative.isNullOrEmpty() && alg != null -> {
                    if (!hashAllowed(alg)) out += fail("algorithm.unsupported", label, ct("core_c2pa_lri_relative_alg", alg))
                    for (e in relative) {
                        val uri = text(e, "uri")
                        if (uri == null || e.getOrNullAny("hash") == null) {
                            out += fail("assertion.linkedResourceIntegrity.malformed", label, ct("core_c2pa_lri_relative_fields"))
                        } else if (percentDecode(uri).split('/').any { it == ".." }) {
                            out += C2paStatus("assertion.linkedResourceIntegrity.invalidURI", url(label), false, ct("core_c2pa_lri_dot_dot", uri), resourceUrl = uri)
                        } else {
                            out += info("assertion.linkedResourceIntegrity.skipped", label, ct("core_c2pa_lri_relative_skipped"), uri)
                        }
                    }
                }
                else -> out += fail("assertion.linkedResourceIntegrity.malformed", label, ct("core_c2pa_lri_shape"))
            }
            return out
        }

        /** c2pa.time-stamp: a CBOR map with at least one entry (14.10.4.2.7). */
        fun timeStamp(label: String, item: DataItem?): List<C2paStatus> =
            if (item is CborMap && item.items.isNotEmpty()) emptyList() else listOf(fail("assertion.timestamp.malformed", label, ct("core_c2pa_timestamp_malformed")))

        /** c2pa.alternative-content-representation of type exif.originalPreservationImage (14.10.4.2.8). */
        fun alternative(label: String, item: DataItem?, active: Boolean): List<C2paStatus> {
            if (text(item, "type") != "exif.originalPreservationImage") return emptyList()
            fun malformed(why: String) = listOf(fail("assertion.alternativeContentRepresentation.malformed", label, why))
            if (active && boxes.count { base(it.label) == "c2pa.alternative-content-representation" && text(cbor(it), "type") == "exif.originalPreservationImage" } > 1) {
                return malformed(ct("core_c2pa_opi_multiple"))
            }
            val params = item?.getOrNullAny("parameters") as? CborMap ?: return malformed(ct("core_c2pa_opi_no_params"))
            val index = params.getOrNullAny("multiAssetPartIndex")
            val embedded = params.getOrNullAny("embeddedOriginalPreservationImage")
            if ((index == null) == (embedded == null)) return malformed(ct("core_c2pa_opi_one_of"))
            if (index != null) {
                if (!active) return emptyList()
                val multi = boxes.firstOrNull { base(it.label) == C2paBindings.MULTI_ASSET } ?: return malformed(ct("core_c2pa_opi_no_multi"))
                val parts = (cbor(multi)?.getOrNullAny("parts") as? CborArray)?.items.orEmpty()
                val i = (index as? CborInt)?.asNumber ?: -1
                if (i < 0 || i >= parts.size) return malformed(ct("core_c2pa_opi_index", i))
                return listOf(C2paStatus("assertion.alternativeContentRepresentation.match", url(label), true))
            }
            val ref = ref(embedded!!) ?: return malformed(ct("core_c2pa_opi_not_hashed"))
            val hash = ref.hash ?: return malformed(ct("core_c2pa_opi_no_hash"))
            val box = store.resolve(ref.url, m) ?: return listOf(fail("assertion.alternativeContentRepresentation.missing", label, ct("core_c2pa_opi_missing", ref.url)))
            val alg = ref.alg ?: m.algorithm
            return if (DocCrypto.digest(C2paManifests.jcaHash(alg), box.hashedBytes).contentEquals(hash)) listOf(C2paStatus("assertion.alternativeContentRepresentation.match", url(label), true))
            else listOf(fail("assertion.alternativeContentRepresentation.hashMismatch", label, ct("core_c2pa_opi_hash")))
        }
    }

    private val START = setOf("c2pa.created", "c2pa.opened")

    private fun actionList(item: DataItem?): List<DataItem> = (item?.getOrNullAny("actions") as? CborArray)?.items.orEmpty()

    private fun text(d: DataItem?, key: String): String? = (d?.getOrNullAny(key) as? Tstr)?.value

    /**
     * A claim generator time (generator-lower-bound-time-type or the upper bound): an RFC 3339 text, tagged or not,
     * or a map with it as value.
     */
    fun time(d: DataItem?): Instant? = when (d) {
        is Tstr -> runCatching { Instant.parse(d.value) }.getOrNull()
        is Tagged -> time(d.taggedItem)
        is CborMap -> time(d.getOrNullAny("value"))
        else -> null
    }

    private fun percentDecode(s: String): String {
        val b = s.encodeToByteArray()
        val out = ArrayList<Byte>(b.size)
        var i = 0
        while (i < b.size) {
            val v = if (b[i] == '%'.code.toByte() && i + 2 < b.size) b.copyOfRange(i + 1, i + 3).decodeToString().toIntOrNull(16) else null
            if (v != null) { out += v.toByte(); i += 3 } else { out += b[i]; i++ }
        }
        return out.toByteArray().decodeToString()
    }
}
