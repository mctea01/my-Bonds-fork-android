package diw.wallet.core.federation

import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.jwkThumbprint
import diw.wallet.core.jose.publicJwk
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.tierFor
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.arr
import diw.wallet.core.util.isAcceptableEndpoint
import diw.wallet.core.util.long
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.util.strList
import io.ktor.client.HttpClient
import io.ktor.client.request.forms.prepareForm
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import io.ktor.http.isSuccess
import io.ktor.http.parameters
import io.ktor.utils.io.readRemaining
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.io.readByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTableSpec
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** An Entity Statement (OpenID Federation 1.0 section 3): an Entity Configuration when iss equals sub. */
class EntityStatement private constructor(val jws: Jws) {
    val claims: JsonObject get() = jws.payload
    val iss: String = claims.str("iss") ?: fail("Entity Statement without iss")
    val sub: String = claims.str("sub") ?: fail("Entity Statement without sub")
    val iat: Long = claims.long("iat") ?: fail("Entity Statement without iat")
    val exp: Long = claims.long("exp") ?: fail("Entity Statement without exp")
    val jwks: List<JsonObject> = claims.obj("jwks")?.arr("keys")?.mapNotNull { it as? JsonObject } ?: fail("Entity Statement without jwks")
    val isConfiguration: Boolean get() = iss == sub
    val authorityHints: List<String> get() = claims.strList("authority_hints")
    val metadata: JsonObject get() = claims.obj("metadata") ?: JsonObject(emptyMap())
    val metadataPolicy: JsonObject? get() = claims.obj("metadata_policy")
    val constraints: JsonObject? get() = claims.obj("constraints")
    val fetchEndpoint: String? get() = metadata.obj("federation_entity")?.str("federation_fetch_endpoint")
    val trustMarkTypes: List<String> get() = trustMarks.map { it.first }

    /** The leaf's trust marks as (trust_mark_type, trust-mark JWT) pairs (OpenID Federation 1.0 section 7.1). */
    val trustMarks: List<Pair<String, String>> get() = claims.arr("trust_marks").orEmpty().mapNotNull { entry ->
        val o = entry as? JsonObject ?: return@mapNotNull null
        val type = o.str("trust_mark_type") ?: o.str("id") ?: return@mapNotNull null
        val jwt = o.str("trust_mark") ?: return@mapNotNull null
        type to jwt
    }

    /** An anchor's trust_mark_issuers claim: trust_mark_type -> allowed issuer Entity Identifiers. */
    val trustMarkIssuers: JsonObject? get() = claims.obj("trust_mark_issuers")

    /** An anchor's trust_mark_owners claim: trust_mark_type -> the owner (sub, jwks) whose delegation its issuers need. */
    val trustMarkOwners: JsonObject? get() = claims.obj("trust_mark_owners")

    /** The URL of one of the entity's federation endpoints, by its metadata name. */
    fun endpoint(name: String): String? = metadata.obj("federation_entity")?.str(name)

    /** Verifies the signature with one of [keys], chosen by kid when the header names one. */
    suspend fun verifyWith(keys: List<JsonObject>) {
        val kid = jws.kid
        val candidates = if (kid != null) keys.filter { it.str("kid") == kid } else keys
        if (candidates.isEmpty()) fail("No key ${kid ?: ""} of $iss to verify its statement about $sub")
        for (k in candidates) {
            val key = runCatching { VerificationKey.fromJwk(k) }.getOrNull() ?: continue
            if (runCatching { jws.verify(key) }.isSuccess) return
        }
        fail("Signature of $iss on its statement about $sub does not verify")
    }

    /** Rejects a statement outside its validity or with critical claims this wallet does not know. */
    fun checkTime(now: Long, skew: Long) {
        if (iat > now + skew) fail("Statement of $iss about $sub is not yet valid")
        if (exp <= now - skew) fail("Statement of $iss about $sub expired")
        val unknown = claims.strList("crit").filter { it !in KNOWN_CLAIMS }
        if (unknown.isNotEmpty()) fail("Statement of $iss uses critical claims ${unknown.joinToString()}")
    }

    companion object {
        const val TYPE = "entity-statement+jwt"
        private val KNOWN_CLAIMS = setOf(
            "iss", "sub", "iat", "exp", "jwks", "authority_hints", "metadata", "metadata_policy", "metadata_policy_crit",
            "constraints", "crit", "trust_marks", "trust_mark_issuers", "trust_mark_owners", "source_endpoint", "trust_anchor_hints",
        )

        fun parse(compact: String): EntityStatement {
            val jws = Jws.parse(compact)
            if (jws.typ != TYPE) fail("Not an Entity Statement (typ ${jws.typ})")
            return EntityStatement(jws)
        }
    }
}

private fun fail(message: String): Nothing = throw ProtocolException("invalid_trust_chain", message)

/** A Trust Anchor the user (or a test setup) chose to trust: its Entity Identifier and keys. */
@Serializable
data class FederationAnchor(
    val entityId: String,
    /** The anchor's JWK Set as {"keys": [...]}, kept as JSON text. */
    val jwks: String,
    val name: String,
    /** [TrustEnvironment.id]: production, user or test. */
    val environment: String,
    val official: Boolean = false,
    val addedAt: Long,
    /** Issue time of the newest Entity Configuration of the anchor its confirmed keys were compared with. */
    val keysIssuedAt: Long = 0,
    /** Keys the anchor announced there beside the confirmed [jwks], as a JWK Set in JSON text; not trusted yet. */
    val announced: String? = null,
    /** Thumbprints of the confirmed keys the anchor no longer publishes there; still trusted. */
    val withdrawn: List<String> = emptyList(),
    /** Thumbprints among [announced] and [withdrawn] the user decided to leave as they are. */
    val declined: List<String> = emptyList(),
    /** Thumbprints of confirmed keys the anchor reports as compromised. */
    val compromised: List<String> = emptyList(),
    /** When the wallet last read the anchor's Entity Configuration to look for a key change, in seconds. */
    val checkedAt: Long = 0,
) {
    /** The keys the user confirmed, the only ones that verify anything. */
    val keys: List<JsonObject> get() = keysOf(jwks)
    val announcedKeys: List<JsonObject> get() = announced?.let { keysOf(it) }.orEmpty()
    val withdrawnKeys: List<JsonObject> get() = keys.filter { jwkThumbprint(it) in withdrawn }

    /** Announced keys the user has not decided on. */
    val keysToAdopt: List<JsonObject> get() = announcedKeys.filter { jwkThumbprint(it) !in declined }

    /** Withdrawn keys the user has not decided on. */
    val keysToRemove: List<JsonObject> get() = withdrawnKeys.filter { jwkThumbprint(it) !in declined }

    private fun keysOf(set: String): List<JsonObject> =
        (DiwJson.parseToJsonElement(set) as JsonObject).arr("keys").orEmpty().mapNotNull { it as? JsonObject }

    val trustEnvironment: TrustEnvironment get() = TrustEnvironment.fromId(environment) ?: TrustEnvironment.USER
}

/**
 * The keys an anchor publishes for itself in an Entity Configuration that one of its confirmed keys signed. They are
 * news about a key rollover (section 11.2), not trusted keys: the user decides on every key added or removed.
 */
class PublishedAnchorKeys(
    val entityId: String,
    val keys: List<JsonObject>,
    val issuedAt: Long,
    /** Thumbprints of keys the anchor reports as compromised in its historical keys; null when they were not read. */
    val compromised: Set<String>? = null,
)

/** A Trust Mark that holds, with its [issuer] and expiry in seconds, if it has one. */
data class VerifiedTrustMark(val type: String, val jwt: String, val issuer: String, val expiresAt: Long?)

/** A key an entity no longer signs with (section 8.7.2): when it expired and, if it was revoked, when and why. */
data class HistoricalKey(val thumbprint: String, val expiresAt: Long, val revokedAt: Long?, val reason: String?) {
    val compromised: Boolean get() = reason == "compromised"
}

/** Trust Anchors kept in wallet storage. Test anchors only take part while the test environment is enabled. */
class FederationAnchors(private val storage: Storage) {
    private val serializer = ListSerializer(FederationAnchor.serializer())
    private var cached: List<FederationAnchor>? = null
    private val lock = Mutex()

    suspend fun all(): List<FederationAnchor> = cached ?: run {
        val raw = storage.getTable(table).get(KEY)
        raw?.let { runCatching { DiwJson.decodeFromString(serializer, it.decodeToString()) }.getOrNull() }.orEmpty().also { cached = it }
    }

    /** Adds or replaces the anchor for its Entity Identifier. */
    suspend fun put(anchor: FederationAnchor) = lock.withLock {
        require(anchor.keys.isNotEmpty()) { "A Trust Anchor needs at least one key" }
        save(all().filter { it.entityId != anchor.entityId } + anchor)
    }

    /**
     * Notes how the keys an anchor publishes differ from the confirmed ones, for the user to decide; the confirmed
     * keys stay as they are. An Entity Configuration older than the newest one seen says nothing, so an old one that
     * another party hands over cannot bring a removed key back. Returns whether anything changed.
     */
    suspend fun observe(published: PublishedAnchorKeys): Boolean = change(published.entityId) { a ->
        if (published.keys.isEmpty() || published.issuedAt < a.keysIssuedAt) return@change a
        val confirmed = a.keys.map { jwkThumbprint(it) }.toSet()
        val now = published.keys.associateBy { jwkThumbprint(it) }
        val added = now.filterKeys { it !in confirmed }
        val gone = confirmed.filter { it !in now }
        val compromised = (published.compromised ?: a.compromised).filter { it in gone }
        a.copy(
            keysIssuedAt = published.issuedAt,
            announced = added.values.toList().takeIf { it.isNotEmpty() }?.let { jwkSet(it) },
            withdrawn = gone,
            compromised = compromised,
            // A key left in place asks again once it turns out to be compromised.
            declined = a.declined.filter { it in added || it in gone && (it !in compromised || it in a.compromised) },
        )
    }

    /** Trusts the announced keys of [entityId] with these [thumbprints], which the user confirmed. */
    suspend fun adopt(entityId: String, thumbprints: Collection<String>): Boolean = change(entityId) { a ->
        val (adopted, rest) = a.announcedKeys.partition { jwkThumbprint(it) in thumbprints }
        if (adopted.isEmpty()) a
        else a.copy(jwks = jwkSet(a.keys + adopted), announced = rest.takeIf { it.isNotEmpty() }?.let { jwkSet(it) }, declined = a.declined - thumbprints.toSet())
    }

    /** Stops trusting the withdrawn keys of [entityId] with these [thumbprints]; an anchor always keeps a key. */
    suspend fun drop(entityId: String, thumbprints: Collection<String>): Boolean = change(entityId) { a ->
        val gone = a.withdrawn.filter { it in thumbprints }.toSet()
        val left = a.keys.filter { jwkThumbprint(it) !in gone }
        if (gone.isEmpty() || left.isEmpty()) a else a.copy(jwks = jwkSet(left), withdrawn = a.withdrawn - gone, compromised = a.compromised - gone, declined = a.declined - gone)
    }

    /** Leaves these announced or withdrawn keys as they are, without asking again while the anchor publishes the same. */
    suspend fun decline(entityId: String, thumbprints: Collection<String>): Boolean =
        change(entityId) { a -> a.copy(declined = (a.declined + thumbprints).distinct()) }

    /** Opens the decisions on [entityId]'s keys that were declined. */
    suspend fun reconsider(entityId: String): Boolean = change(entityId) { it.copy(declined = emptyList()) }

    suspend fun checked(entityId: String, at: Long): Boolean = change(entityId) { it.copy(checkedAt = at) }

    suspend fun remove(entityId: String) = lock.withLock { save(all().filter { it.entityId != entityId }) }

    private suspend fun change(entityId: String, edit: (FederationAnchor) -> FederationAnchor): Boolean = lock.withLock {
        val current = all().firstOrNull { it.entityId == entityId } ?: return false
        val next = edit(current)
        if (next == current) return false
        save(all().map { if (it.entityId == entityId) next else it })
        true
    }

    private fun jwkSet(keys: List<JsonObject>): String = JsonObject(mapOf("keys" to JsonArray(keys))).toString()

    private suspend fun save(list: List<FederationAnchor>) {
        val t = storage.getTable(table)
        val bytes = DiwJson.encodeToString(serializer, list).encodeToByteString()
        if (t.get(KEY) == null) t.insert(KEY, bytes) else t.update(KEY, bytes)
        cached = list
    }

    companion object {
        private val table = StorageTableSpec(name = "DiwFederationAnchors", supportPartitions = false, supportExpiration = false)
        private const val KEY = "anchors"
    }
}

/** A validated Trust Chain and the metadata it yields for one entity type. */
data class ResolvedEntity(
    val entityId: String,
    val entityType: String,
    val metadata: JsonObject,
    /** The leaf's federation_entity metadata after policy (organization_name, logo_uri and so on), if any. */
    val federationEntity: JsonObject?,
    val anchor: FederationAnchor,
    /** Entity Identifiers from the leaf up to the Trust Anchor. */
    val path: List<String>,
    val expiresAt: Long,
    val trustMarkTypes: List<String>,
    val chain: List<String>,
    /** The leaf Entity Configuration's own keys, to verify a signed_jwks_uri it publishes. */
    val leafKeys: List<JsonObject> = emptyList(),
    /** The leaf's own federation_entity metadata, which names its endpoints; superiors' policies do not apply to those. */
    val leafEndpoints: JsonObject? = null,
    /** The leaf's trust marks as (type, JWT) pairs, to be verified against the Trust Anchor on demand. */
    val trustMarks: List<Pair<String, String>> = emptyList(),
    /** The Trust Anchor's own Entity Configuration when the resolution read one, the last element of a full Trust Chain. */
    val anchorConfiguration: String? = null,
    /** The leaf's metadata of every entity type before policy, and the merged policy of each type. */
    private val allMetadata: JsonObject = JsonObject(emptyMap()),
    private val policies: Map<String, JsonObject> = emptyMap(),
) {
    val entityTypes: Set<String> get() = allMetadata.keys

    /** The leaf's metadata of [type] after the chain's policies, or null when it has none; a conflict is an error. */
    fun metadataOf(type: String): JsonObject? =
        allMetadata.obj(type)?.let { raw -> policies[type]?.let { MetadataPolicy.apply(it, raw) } ?: raw }

    /** The Trust Chain from the leaf to the anchor's Entity Configuration, as a trust_chain claim or header carries it. */
    val fullChain: List<String> get() = if (path.size == 1) chain else chain + listOfNotNull(anchorConfiguration)

    /** A Trust Anchor is the party that vouches; its environment and official flag set the tier as for X.509 anchors. */
    val trust: TrustDecision get() = TrustDecision(
        tier = tierFor(anchor.trustEnvironment, anchor.official && anchor.trustEnvironment == TrustEnvironment.PRODUCTION, cryptographicallyVerified = true),
        environment = anchor.trustEnvironment,
        official = anchor.official && anchor.trustEnvironment == TrustEnvironment.PRODUCTION,
        anchorName = anchor.name,
        labels = buildSet {
            add(TrustLabel.OPENID_FEDERATION)
            if (anchor.trustEnvironment == TrustEnvironment.TEST) add(TrustLabel.TEST_ANCHOR)
            if (anchor.trustEnvironment == TrustEnvironment.USER) add(TrustLabel.USER_ANCHOR)
        },
        reasons = listOf("OpenID Federation trust chain " + path.joinToString(" -> ")),
    )

    /** The name to show: client_name or organization_name, else the Entity Identifier's host. */
    val displayName: String get() =
        metadata.str("client_name") ?: metadata.str("display_name") ?: federationEntity?.str("organization_name")
            ?: runCatching { Url(entityId).host }.getOrDefault(entityId)
}

/**
 * Builds and validates Trust Chains (OpenID Federation 1.0 sections 10 and 6): fetches Entity Configurations and
 * Subordinate Statements upward through authority_hints until a configured Trust Anchor, checks every signature,
 * validity and constraint, then merges the metadata policies from the anchor down and applies them to the leaf. A
 * Trust Anchor is resolved as the subject of its own chain too: its Entity Configuration, signed by a configured key.
 */
class FederationResolver(
    private val http: HttpClient,
    private val anchors: suspend () -> List<FederationAnchor>,
    private val allowInsecureLoopback: Boolean = false,
    private val clock: Clock = Clock.System,
    private val maxDepth: Int = 10,
    /**
     * Called with the keys an anchor publishes in an Entity Configuration that a configured key signed, so a key
     * rollover (section 11.2) is known before the anchor starts signing with the new key. Only configured keys verify
     * a chain: the user decides on the others ([FederationAnchors.observe]).
     */
    private val onAnchorKeys: suspend (PublishedAnchorKeys) -> Unit = {},
    /** Whether a Trust Anchor's resolve endpoint may be asked for a chain that cannot be assembled here; a resolver must not ask itself. */
    private val askAnchors: Boolean = true,
    /**
     * Called before each request with its URL and, for a POST, the form's trust_mark. An answer stands in for the
     * request, for the endpoints of the entity that runs the resolver; an exception refuses it.
     */
    private val answer: suspend (url: String, trustMark: String?) -> String? = { _, _ -> null },
) {
    private val skew = 2.minutes.inWholeSeconds

    /** Whether any Trust Anchor is configured; without one nothing resolves and nothing is fetched. */
    suspend fun hasAnchors(): Boolean = anchors().isNotEmpty()

    /** Resolves [entityId] for [entityType] (openid_credential_verifier, openid_credential_issuer, ...). */
    suspend fun resolve(entityId: String, entityType: String): ResolvedEntity = resolve(entityId, entityType, anchors())

    /** Resolves [entityId] to one of [anchorIds] whatever its entity types; [ResolvedEntity.metadataOf] reads each. */
    suspend fun resolveEntity(entityId: String, anchorIds: Collection<String>? = null): ResolvedEntity =
        resolve(entityId, null, anchors().filter { anchorIds == null || it.entityId in anchorIds })

    private suspend fun resolve(entityId: String, entityType: String?, trusted: List<FederationAnchor>): ResolvedEntity {
        if (trusted.isEmpty()) fail("No OpenID Federation Trust Anchor is configured")
        val leaf = try {
            configuration(entityId)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            // The entity may be down for a moment while an anchor still holds its chain. A host that answers without
            // a usable configuration is no federation entity, and the anchor need not hear whom the user met.
            val down = e !is ProtocolException || e.code == UNAVAILABLE
            return (if (askAnchors && down) resolveThroughAnchor(entityId, entityType, trusted) else null) ?: throw e
        }
        trusted.firstOrNull { it.entityId == entityId }?.let { anchor ->
            return validate(listOf(leaf), observed(leaf, anchor), entityType, leaf)
        }
        val errors = ArrayList<String>()
        val found = search(leaf, trusted, listOf(leaf), setOf(entityId), errors)
            ?: return (if (askAnchors) resolveThroughAnchor(entityId, entityType, trusted) else null)
                ?: fail("No trust chain from $entityId to a configured Trust Anchor" + if (errors.isEmpty()) "" else ": " + errors.joinToString("; "))
        return validate(found.chain, found.anchor, entityType, found.configuration)
    }

    /** A chain that reached [anchor], whose Entity Configuration on the way was [configuration]. */
    private class Found(val chain: List<EntityStatement>, val anchor: FederationAnchor, val configuration: EntityStatement)

    /**
     * Asks the resolve endpoint (section 8.3) of each Trust Anchor that has one for a chain this wallet could not
     * assemble, as when an intermediate does not answer. The anchor's word is not taken for the result: the chain it
     * returns is validated here like any other. Null when no anchor offers one that holds.
     */
    private suspend fun resolveThroughAnchor(entityId: String, entityType: String?, trusted: List<FederationAnchor>): ResolvedEntity? {
        for (anchor in trusted) {
            try {
                val endpoint = configuration(anchor.entityId).endpoint(RESOLVE_ENDPOINT) ?: continue
                val url = URLBuilder(endpoint).apply {
                    parameters.append("sub", entityId)
                    parameters.append("trust_anchor", anchor.entityId)
                    entityType?.let { parameters.append("entity_type", it) }
                }.buildString()
                val response = Jws.parse(fetchBody(url, "application/$RESOLVE_RESPONSE_TYPE"))
                val claims = signedBy(response, RESOLVE_RESPONSE_TYPE, anchor.entityId, anchor.keys)
                if (claims.str("sub") != entityId) fail("$endpoint answered about ${claims.str("sub")}")
                val statements = claims.strList("trust_chain")
                return resolveChain(statements, entityType, trusted).also {
                    if (it.entityId != entityId || it.anchor.entityId != anchor.entityId) fail("$endpoint returned another trust chain")
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
            }
        }
        return null
    }

    /** The payload of [jws] when it has this [typ] and [issuer] and one of the issuer's [keys], named by its kid, signed it. */
    private suspend fun signedBy(jws: Jws, typ: String, issuer: String, keys: List<JsonObject>): JsonObject {
        if (jws.typ != typ) fail("Expected a $typ from $issuer, not ${jws.typ}")
        if (jws.payload.str("iss") != issuer) fail("The $typ is from ${jws.payload.str("iss")}, not $issuer")
        val kid = jws.kid ?: fail("The $typ of $issuer names no key")
        if (keys.filter { it.str("kid") == kid }.none { k -> runCatching { jws.verify(VerificationKey.fromJwk(k)) }.isSuccess }) {
            fail("The $typ of $issuer is not signed by one of its keys")
        }
        return jws.payload
    }

    /**
     * Validates a chain handed over by the party itself (the trust_chain JWS header): leaf Entity Configuration first,
     * then Subordinate Statements, optionally the anchor's Entity Configuration. It must end at a configured anchor;
     * the chain of an anchor itself is its Entity Configuration alone.
     */
    suspend fun resolveChain(statements: List<String>, entityType: String): ResolvedEntity = resolveChain(statements, entityType, anchors())

    private suspend fun resolveChain(statements: List<String>, entityType: String?, trusted: List<FederationAnchor>): ResolvedEntity {
        if (statements.isEmpty()) fail("The trust chain is empty")
        val parsed = statements.map { EntityStatement.parse(it) }
        val last = parsed.last()
        val anchorId = last.iss
        val anchor = trusted.firstOrNull { it.entityId == anchorId } ?: fail("Trust chain ends at $anchorId, which is not a configured Trust Anchor")
        val withoutAnchorConfig = if (last.isConfiguration && parsed.size > 2) parsed.dropLast(1) else parsed
        return validate(withoutAnchorConfig, if (last.isConfiguration) observed(last, anchor) else anchor, entityType, last.takeIf { it.isConfiguration })
    }

    /**
     * Reads [anchor]'s Entity Configuration to look for a key change and reports it. False when no configured key
     * signed it: the anchor changed all its keys since, or someone else answers, and only the user can tell which.
     */
    suspend fun check(anchor: FederationAnchor): Boolean {
        val configuration = configuration(anchor.entityId)
        configuration.checkTime(clock.now().epochSeconds, skew)
        try {
            configuration.verifyWith(anchor.keys)
        } catch (_: ProtocolException) {
            return false
        }
        val confirmed = anchor.keys.map { jwkThumbprint(it) }.toSet()
        val withdrawn = confirmed - configuration.jwks.map { jwkThumbprint(it) }.toSet()
        val compromised = if (withdrawn.isEmpty()) null
            else historicalKeys(configuration, configuration.jwks)?.filter { it.compromised }?.map { it.thumbprint }?.toSet()
        observed(configuration, anchor, compromised)
        return true
    }

    /**
     * The Entity Configurations at the top of the federations [entityId] belongs to: the superiors, however far up,
     * that name none of their own, and [entityId] itself when it names none (section 4). They are only candidates for
     * a Trust Anchor the user may choose; nothing here is verified against a trusted key. At most [limit] entities are
     * read.
     */
    suspend fun topSuperiors(entityId: String, limit: Int = 16): List<EntityStatement> {
        val found = ArrayList<EntityStatement>()
        val seen = linkedSetOf(entityId)
        val next = ArrayDeque(listOf(entityId))
        var failure: Exception? = null
        var read = 0
        while (next.isNotEmpty() && read++ < limit) {
            val configuration = try {
                configuration(next.removeFirst()).also { it.checkTime(clock.now().epochSeconds, skew) }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                failure = failure ?: e
                continue
            }
            if (configuration.authorityHints.isEmpty()) found += configuration
            else configuration.authorityHints.filter { seen.add(it) }.forEach { next.addLast(it) }
        }
        if (found.isEmpty()) throw failure ?: ProtocolException("invalid_trust_chain", "$entityId names no reachable Trust Anchor")
        return found
    }

    private suspend fun search(
        current: EntityStatement,
        trusted: List<FederationAnchor>,
        chain: List<EntityStatement>,
        visited: Set<String>,
        errors: MutableList<String>,
    ): Found? {
        if (chain.size > maxDepth) { errors += "chain longer than $maxDepth"; return null }
        for (hint in current.authorityHints) {
            if (hint in visited) continue
            val result = runCatching {
                val superior = configuration(hint)
                val endpoint = superior.fetchEndpoint ?: fail("$hint publishes no federation_fetch_endpoint")
                val statement = subordinate(endpoint, hint, current.sub)
                val extended = chain + statement
                val anchor = trusted.firstOrNull { it.entityId == hint }
                if (anchor != null) Found(extended, observed(superior, anchor), superior) else search(superior, trusted, extended, visited + hint, errors)
            }
            result.onFailure { errors += it.message ?: it.toString() }
            result.getOrNull()?.let { return it }
        }
        return null
    }

    /**
     * Reports the keys [configuration] publishes for [anchor]. Only a configuration in its validity and signed by a
     * configured key counts: the keys a configuration names for itself prove nothing. A failure to note them never
     * fails the resolution. Returns [anchor] with the keys it announced, which verify nothing but explain a failure.
     */
    private suspend fun observed(configuration: EntityStatement, anchor: FederationAnchor, compromised: Set<String>? = null): FederationAnchor {
        var current = anchor
        runCatching {
            configuration.verifyWith(anchor.keys)
            configuration.checkTime(clock.now().epochSeconds, skew)
            val published = configuration.jwks.map { publicJwk(it) }.distinctBy { jwkThumbprint(it) }
            val confirmed = anchor.keys.map { jwkThumbprint(it) }.toSet()
            current = anchor.copy(announced = JsonObject(mapOf("keys" to JsonArray(published.filter { jwkThumbprint(it) !in confirmed }))).toString())
            onAnchorKeys(PublishedAnchorKeys(anchor.entityId, published, configuration.iat, compromised))
        }
        return current
    }

    /** Section 10.2: signatures from the leaf up, times, constraints, then the merged metadata policy. */
    private suspend fun validate(chain: List<EntityStatement>, anchor: FederationAnchor, entityType: String?, anchorConfiguration: EntityStatement?): ResolvedEntity {
        val now = clock.now().epochSeconds
        val leaf = chain.first()
        if (!leaf.isConfiguration) fail("The trust chain does not start with an Entity Configuration")
        chain.forEach { it.checkTime(now, skew) }
        leaf.verifyWith(leaf.jwks)
        for (j in 1 until chain.size) {
            val s = chain[j]
            if (s.isConfiguration) fail("Unexpected Entity Configuration of ${s.iss} inside the trust chain")
            if (chain[j - 1].iss != s.sub) fail("Statement of ${s.iss} is about ${s.sub}, not ${chain[j - 1].iss}")
            // ES[j-1] is signed with a key ES[j] states for its subject.
            chain[j - 1].verifyWith(s.jwks)
        }
        val top = chain.last()
        if (top.iss != anchor.entityId) fail("The trust chain ends at ${top.iss}, not ${anchor.entityId}")
        try {
            top.verifyWith(anchor.keys)
        } catch (e: ProtocolException) {
            if (anchor.announcedKeys.isEmpty() || runCatching { top.verifyWith(anchor.announcedKeys) }.isFailure) throw e
            fail("${anchor.name} signed this trust chain with a new key that is waiting for your confirmation")
        }

        // Constraints of each Subordinate Statement apply to the entities below its issuer.
        var leafMetadata = leaf.metadata
        for (j in 1 until chain.size) {
            val c = chain[j].constraints ?: continue
            c.long("max_path_length")?.let { if (j - 1 > it) fail("${chain[j].iss} allows at most $it intermediates") }
            c.obj("naming_constraints")?.let { nc ->
                val permitted = nc.strList("permitted")
                val excluded = nc.strList("excluded")
                for (k in 0 until j) {
                    val host = runCatching { Url(chain[k].sub).host }.getOrNull() ?: fail("${chain[k].sub} is not a URL")
                    if (excluded.any { matches(host, it) }) fail("${chain[k].sub} is excluded by ${chain[j].iss}")
                    if (permitted.isNotEmpty() && permitted.none { matches(host, it) }) fail("${chain[k].sub} is outside the names ${chain[j].iss} permits")
                }
            }
            c.arr("allowed_entity_types")?.let { allowed ->
                val types = allowed.mapNotNull { (it as? JsonPrimitive)?.content }.toSet() + "federation_entity"
                leafMetadata = JsonObject(leafMetadata.filterKeys { it in types })
            }
        }

        // The immediate superior's metadata claim overrides the leaf's own values.
        chain.getOrNull(1)?.claims?.obj("metadata")?.let { override ->
            leafMetadata = JsonObject(leafMetadata + override.mapValues { (type, v) ->
                val base = leafMetadata.obj(type) ?: JsonObject(emptyMap())
                if (v is JsonObject) JsonObject(base + v) else v
            })
        }

        // Policies merge from the Trust Anchor's statement downward.
        val merged = HashMap<String, JsonObject>()
        for (j in chain.size - 1 downTo 1) {
            val s = chain[j]
            val crit = s.claims.strList("metadata_policy_crit").toSet()
            val unknownCrit = crit - MetadataPolicy.OPERATORS
            val policy = s.metadataPolicy ?: continue
            for ((type, p) in policy) {
                val obj = p as? JsonObject ?: fail("metadata_policy of ${s.iss} for $type is not an object")
                merged[type] = merged[type]?.let { MetadataPolicy.merge(it, obj, unknownCrit) } ?: MetadataPolicy.merge(JsonObject(emptyMap()), obj, unknownCrit)
            }
        }
        val raw = if (entityType == null) JsonObject(emptyMap()) else leafMetadata.obj(entityType) ?: fail("${leaf.sub} has no $entityType metadata")
        val metadata = entityType?.let { merged[it] }?.let { MetadataPolicy.apply(it, raw) } ?: raw
        val federationEntity = leafMetadata.obj("federation_entity")?.let { fe -> merged["federation_entity"]?.let { MetadataPolicy.apply(it, fe) } ?: fe }
        return ResolvedEntity(
            entityId = leaf.sub,
            entityType = entityType ?: "",
            metadata = metadata,
            federationEntity = federationEntity,
            anchor = anchor,
            path = listOf(leaf.sub) + chain.drop(1).map { it.iss },
            expiresAt = chain.minOf { it.exp },
            trustMarkTypes = leaf.trustMarkTypes,
            chain = chain.map { it.jws.compact },
            leafKeys = leaf.jwks,
            leafEndpoints = leaf.metadata.obj("federation_entity"),
            trustMarks = leaf.trustMarks,
            anchorConfiguration = anchorConfiguration?.jws?.compact,
            allMetadata = leafMetadata,
            policies = merged,
        )
    }

    /**
     * The Verifier's signing keys: inline `jwks`, else fetched from `jwks_uri`, else from a `signed_jwks_uri` JWT
     * verified with the entity's own federation keys. The earlier version read only inline `jwks`, so verifiers that
     * publish their keys by reference could not be authenticated.
     */
    suspend fun verifierKeys(resolved: ResolvedEntity): List<JsonObject> {
        val md = resolved.metadata
        md.obj("jwks")?.arr("keys")?.mapNotNull { it as? JsonObject }?.takeIf { it.isNotEmpty() }?.let { return it }
        md.str("signed_jwks_uri")?.let { uri ->
            val signed = Jws.parse(fetchBody(uri, "application/jwk-set+jwt"))
            // A signed_jwks_uri JWT is signed with one of the entity's Federation Entity Keys.
            val kid = signed.kid
            val candidates = if (kid != null) resolved.leafKeys.filter { it.str("kid") == kid } else resolved.leafKeys
            if (candidates.none { k -> runCatching { signed.verify(VerificationKey.fromJwk(k)) }.isSuccess }) {
                fail("signed_jwks_uri of ${resolved.entityId} is not signed by a key of its Entity Configuration")
            }
            // Jws.verify checks only the signature; reject a key set whose JWT is outside its own validity, so an
            // expired signed JWK Set cannot keep rotated-out keys alive.
            val now = clock.now().epochSeconds
            signed.payload.long("iat")?.let { if (it > now + skew) fail("signed_jwks_uri of ${resolved.entityId} is not yet valid") }
            signed.payload.long("exp")?.let { if (it <= now - skew) fail("signed_jwks_uri of ${resolved.entityId} has expired") }
            return signed.payload.arr("keys")?.mapNotNull { it as? JsonObject }.orEmpty()
        }
        md.str("jwks_uri")?.let { uri ->
            val set = DiwJson.parseToJsonElement(fetchBody(uri, "application/jwk-set+json")) as? JsonObject
                ?: fail("jwks_uri of ${resolved.entityId} did not return a JWK Set")
            return set.arr("keys")?.mapNotNull { it as? JsonObject }.orEmpty()
        }
        return emptyList()
    }

    /**
     * The Trust Marks the leaf presents that verify (sections 7.2.2 and 7.3): a trust-mark+jwt about the leaf, within
     * its validity, signed by an issuer with a Trust Chain to the same anchor, which the anchor authorises for the
     * type in its trust_mark_issuers (an empty list authorises everyone) when it declares any. A type the anchor lists
     * in trust_mark_owners also needs its owner's delegation. The issuer's status endpoint is asked where there is
     * one. Marks that do not verify are dropped, never failing the request.
     */
    suspend fun verifiedTrustMarks(resolved: ResolvedEntity): List<VerifiedTrustMark> {
        if (resolved.trustMarks.isEmpty()) return emptyList()
        // Only an anchor configuration signed by a key the user already confirmed counts, not merely by a key the
        // fetched configuration carries for itself: whoever controls the anchor's endpoint could otherwise authorise
        // their own Trust Mark issuer.
        val anchor = try {
            configuration(resolved.anchor.entityId).also {
                it.verifyWith(resolved.anchor.keys)
                it.checkTime(clock.now().epochSeconds, skew)
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            return emptyList()
        }
        return resolved.trustMarks.distinct().mapNotNull { (type, jwt) ->
            try {
                verifyTrustMark(type, jwt, resolved, anchor)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                null
            }
        }
    }

    suspend fun verifiedTrustMarkTypes(resolved: ResolvedEntity): List<String> = verifiedTrustMarks(resolved).map { it.type }.distinct()

    private suspend fun verifyTrustMark(type: String, jwt: String, resolved: ResolvedEntity, anchor: EntityStatement): VerifiedTrustMark {
        val mark = Jws.parse(jwt)
        val claims = mark.payload
        val issuer = claims.str("iss") ?: fail("A Trust Mark names no issuer")
        if (claims.str("sub") != resolved.entityId) fail("A Trust Mark is about ${claims.str("sub")}")
        if (claims.str("trust_mark_type") != type) fail("A Trust Mark is of another type than $type")
        checkValidity(claims, "Trust Mark $type")
        anchor.trustMarkIssuers?.let { issuers ->
            val allowed = issuers.arr(type) ?: fail("${anchor.sub} does not recognise the Trust Mark $type")
            if (allowed.isNotEmpty() && allowed.none { (it as? JsonPrimitive)?.content == issuer }) fail("$issuer may not issue the Trust Mark $type")
        }
        val source = if (issuer == resolved.entityId) null else resolve(issuer, null, listOf(resolved.anchor))
        val keys = source?.leafKeys ?: resolved.leafKeys
        signedBy(mark, TRUST_MARK_TYPE, issuer, keys)
        val owner = anchor.trustMarkOwners?.obj(type)
        val delegation = claims.str("delegation")
        if (owner != null) {
            val ownerId = owner.str("sub") ?: fail("${anchor.sub} names no owner of the Trust Mark $type")
            if (issuer != ownerId || delegation != null) {
                val proof = Jws.parse(delegation ?: fail("The Trust Mark $type of $issuer lacks its owner's delegation"))
                val d = signedBy(proof, DELEGATION_TYPE, ownerId, owner.obj("jwks")?.arr("keys").orEmpty().mapNotNull { it as? JsonObject })
                if (d.str("sub") != issuer || d.str("trust_mark_type") != type) fail("The delegation of $ownerId is for another issuer or Trust Mark")
                checkValidity(d, "delegation of $ownerId")
            }
        } else if (delegation != null) {
            fail("${anchor.sub} names no owner of the Trust Mark $type, so its delegation cannot be verified")
        }
        // Only the issuer knows (section 8.4): the holder's own endpoint says nothing about another's mark.
        val status = (source ?: resolved).leafEndpoints?.str(TRUST_MARK_STATUS_ENDPOINT)
        val active = status?.let { trustMarkActive(it, jwt, issuer, keys) }
        if (active == false) fail("$issuer does not confirm the Trust Mark $type")
        // Without an expiry only its issuer can tell that a mark still holds.
        if (active == null && claims.long("exp") == null && status != null) fail("The status of the Trust Mark $type is unknown")
        return VerifiedTrustMark(type, jwt, issuer, claims.long("exp"))
    }

    /** Asks [endpoint] (section 8.4) whether [jwt] is active; null when it gives no usable answer. */
    private suspend fun trustMarkActive(endpoint: String, jwt: String, issuer: String, keys: List<JsonObject>): Boolean? {
        if (!isAcceptableEndpoint(endpoint, allowInsecureLoopback)) return null
        return try {
            withTimeoutOrNull(STATUS_TIMEOUT) {
                val (status, body) = answer(endpoint, jwt)?.let { HttpStatusCode.OK to it } ?: http.prepareForm(endpoint, parameters { append("trust_mark", jwt) }) {
                    header(HttpHeaders.Accept, "application/$STATUS_RESPONSE_TYPE")
                }.execute { it.status to if (it.status.isSuccess()) limitedText(it, endpoint) else "" }
                // The issuer answers 404 for a mark it did not issue or no longer knows.
                if (status == HttpStatusCode.NotFound) return@withTimeoutOrNull false
                if (!status.isSuccess()) return@withTimeoutOrNull null
                val claims = signedBy(Jws.parse(body), STATUS_RESPONSE_TYPE, issuer, keys)
                val issued = claims.long("iat") ?: return@withTimeoutOrNull null
                val now = clock.now().epochSeconds
                if (claims.str("trust_mark") != jwt || issued > now + skew || issued < now - STATUS_AGE) null else claims.str("status") == "active"
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            null
        }
    }

    private fun checkValidity(claims: JsonObject, what: String) {
        val now = clock.now().epochSeconds
        val issued = claims.long("iat") ?: fail("The $what has no iat")
        if (issued > now + skew) fail("The $what is not yet valid")
        claims.long("exp")?.let { if (it <= now - skew) fail("The $what has expired") }
    }

    /**
     * The keys an entity retired, from its historical keys endpoint (section 8.7), signed by one of [keys]; null
     * when it names no such endpoint or the answer cannot be read or verified, which says nothing about any key.
     */
    suspend fun historicalKeys(configuration: EntityStatement, keys: List<JsonObject>): List<HistoricalKey>? {
        val endpoint = configuration.endpoint(HISTORICAL_KEYS_ENDPOINT) ?: return null
        return try {
            val claims = signedBy(Jws.parse(fetchBody(endpoint, "application/$JWK_SET_TYPE")), JWK_SET_TYPE, configuration.sub, keys)
            claims.arr("keys").orEmpty().mapNotNull { it as? JsonObject }.mapNotNull { k ->
                val revoked = k.obj("revoked")
                HistoricalKey(jwkThumbprint(k), k.long("exp") ?: return@mapNotNull null, revoked?.long("revoked_at"), revoked?.str("reason"))
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            null
        }
    }

    private suspend fun fetchBody(url: String, accept: String): String {
        if (!isAcceptableEndpoint(url, allowInsecureLoopback)) fail("Federation endpoints must use HTTPS: $url")
        answer(url, null)?.let { return it }
        return http.prepareGet(url) { header(HttpHeaders.Accept, accept) }.execute { r ->
            if (r.status.value >= 500) throw ProtocolException(UNAVAILABLE, "$url answered ${r.status.value}")
            if (!r.status.isSuccess()) fail("$url answered ${r.status.value}")
            limitedText(r, url)
        }
    }

    /** The body of [r], read no further than a statement may be long: the host may be anyone's. */
    private suspend fun limitedText(r: HttpResponse, url: String): String {
        val bytes = r.bodyAsChannel().readRemaining(MAX_STATEMENT + 1L).readByteArray()
        if (bytes.size > MAX_STATEMENT) fail("$url returned more than $MAX_STATEMENT bytes")
        return bytes.decodeToString().trim()
    }

    /** RFC 5280 style host constraint: ".example.com" covers subdomains, "example.com" the host itself. */
    private fun matches(host: String, constraint: String): Boolean {
        val c = runCatching { Url(constraint).host.takeIf { constraint.contains("://") } }.getOrNull() ?: constraint
        return if (c.startsWith(".")) host.endsWith(c) else host.equals(c, ignoreCase = true)
    }

    /** The self-signed Entity Configuration at /.well-known/openid-federation. */
    suspend fun configuration(entityId: String): EntityStatement {
        val url = entityId.trimEnd('/') + "/.well-known/openid-federation"
        val s = EntityStatement.parse(fetch(url))
        if (!s.isConfiguration || s.sub != entityId) fail("$url is not the Entity Configuration of $entityId")
        s.verifyWith(s.jwks)
        return s
    }

    private suspend fun subordinate(endpoint: String, issuer: String, subject: String): EntityStatement {
        val url = URLBuilder(endpoint).apply { parameters.append("sub", subject) }.buildString()
        val s = EntityStatement.parse(fetch(url))
        if (s.iss != issuer || s.sub != subject) fail("$endpoint returned a statement of ${s.iss} about ${s.sub}")
        return s
    }

    private suspend fun fetch(url: String): String = fetchBody(url, "application/entity-statement+jwt")

    companion object {
        /** The code of an error for an entity whose server fails for now. */
        private const val UNAVAILABLE = "temporarily_unavailable"
        private const val MAX_STATEMENT = 256 * 1024
        const val DELEGATION_TYPE = "trust-mark-delegation+jwt"
        const val STATUS_RESPONSE_TYPE = "trust-mark-status-response+jwt"
        const val RESOLVE_RESPONSE_TYPE = "resolve-response+jwt"
        const val JWK_SET_TYPE = "jwk-set+jwt"
        const val RESOLVE_ENDPOINT = "federation_resolve_endpoint"
        const val TRUST_MARK_STATUS_ENDPOINT = "federation_trust_mark_status_endpoint"
        const val HISTORICAL_KEYS_ENDPOINT = "federation_historical_keys_endpoint"
        private val STATUS_TIMEOUT = 5.seconds
        private const val STATUS_AGE = 3600L
        const val TRUST_MARK_TYPE = "trust-mark+jwt"
        const val VERIFIER = "openid_credential_verifier"
        const val ISSUER = "openid_credential_issuer"

        /** The trust_chain JWS header (OpenID Federation 1.0 section 4.3), when present. */
        fun trustChainHeader(jws: Jws): List<String>? =
            (jws.header["trust_chain"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
    }
}

/** Keys of a resolved Verifier: jwks in its metadata (signed_jwks_uri and jwks_uri are not fetched). */
fun ResolvedEntity.jwks(): List<JsonObject> = metadata.obj("jwks")?.arr("keys")?.mapNotNull { it as? JsonObject }.orEmpty()

/** Seconds left on the chain, for caching decisions. */
fun ResolvedEntity.remaining(now: Instant = Clock.System.now()): Long = expiresAt - now.epochSeconds
