package diw.wallet.app

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.federation.FederationAnchor
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.federation.PublishedAnchorKeys
import diw.wallet.core.jose.jwkThumbprint
import diw.wallet.core.util.str
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlin.time.Clock

/** A change of a Trust Anchor's keys the user has to decide on. */
sealed class FederationKeyPrompt {
    abstract val anchor: FederationAnchor

    /** The anchor announced [keys] under a key the user already confirmed. */
    data class Added(override val anchor: FederationAnchor, val keys: List<JsonObject>) : FederationKeyPrompt()

    /** The anchor no longer publishes [keys], which the user confirmed earlier. */
    data class Withdrawn(override val anchor: FederationAnchor, val keys: List<JsonObject>) : FederationKeyPrompt()

    /** No confirmed key signs the anchor's configuration any more, so nothing vouches for the keys it names now. */
    data class Unvouched(override val anchor: FederationAnchor) : FederationKeyPrompt()
}

/**
 * Looks for key changes of the user's OpenID Federation Trust Anchors when the app opens (once a day for each) and
 * offers each one for a decision. Key changes a request brings to light on the way are offered the same way, once the
 * user is back on the home screen. Nothing is trusted or dropped before the user says so.
 */
class FederationKeyMonitor(private val model: WalletModel) {
    /** Anchors whose configuration no confirmed key signs, as of the last check. */
    private val unvouched = MutableStateFlow<Set<String>>(emptySet())

    /** Anchors the user put off, and until when; a restart of the app asks again. */
    private val postponed = MutableStateFlow<Map<String, Long>>(emptyMap())
    private val attempted = HashMap<String, Long>()
    private var job: Job? = null

    val prompt: StateFlow<FederationKeyPrompt?> =
        combine(model.federationAnchorList, model.settingsFlow, unvouched, postponed) { anchors, settings, broken, later ->
            anchors.filter { it.entityId !in later && (it.trustEnvironment != TrustEnvironment.TEST || settings.testEnvironment) }
                .firstNotNullOfOrNull { a ->
                    when {
                        a.entityId in broken -> FederationKeyPrompt.Unvouched(a)
                        a.keysToAdopt.isNotEmpty() -> FederationKeyPrompt.Added(a, a.keysToAdopt)
                        a.keysToRemove.isNotEmpty() -> FederationKeyPrompt.Withdrawn(a, a.keysToRemove)
                        else -> null
                    }
                }
        }.stateIn(model.scope, SharingStarted.Eagerly, null)

    /** Reads, in the background, the configuration of every anchor in use that is due; offline it stays due. Returns the run. */
    fun refreshDue(force: Boolean = false): Job {
        val now = Clock.System.now().epochSeconds
        postponed.value = postponed.value.filterValues { it > now }
        job?.takeIf { it.isActive }?.let { return it }
        return model.scope.launch {
            val resolver = FederationResolver(model.http, { emptyList() }, model.environmentPolicy.insecureLoopbackAllowed, onAnchorKeys = { observe(it) })
            for (a in model.activeFederationAnchors()) {
                if (!force && (now - a.checkedAt < CHECK_SECONDS || now - (attempted[a.entityId] ?: 0) < RETRY_SECONDS)) continue
                attempted[a.entityId] = now
                val vouched = try {
                    resolver.check(a)
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    continue
                }
                unvouched.value = if (vouched) unvouched.value - a.entityId else unvouched.value + a.entityId
                model.federationAnchors.checked(a.entityId, now)
            }
            model.loadAnchors()
        }.also { job = it }
    }

    /** Notes the keys an anchor publishes, from a check or from a trust chain. */
    suspend fun observe(published: PublishedAnchorKeys) {
        if (model.federationAnchors.observe(published)) model.loadAnchors()
    }

    /** Trusts the new keys, or stops trusting the withdrawn ones, of [prompt]. */
    fun accept(prompt: FederationKeyPrompt) = model.scope.launch {
        val a = prompt.anchor
        when (prompt) {
            is FederationKeyPrompt.Added -> if (model.federationAnchors.adopt(a.entityId, prompt.keys.map { jwkThumbprint(it) })) {
                model.message.value = tr(Res.string.federation_key_added_msg, a.name)
            }
            is FederationKeyPrompt.Withdrawn -> if (model.federationAnchors.drop(a.entityId, prompt.keys.map { jwkThumbprint(it) })) {
                model.message.value = tr(Res.string.federation_key_removed_msg, a.name)
            }
            // Like adding the anchor anew: the user compares the fingerprints on the custom trust page.
            is FederationKeyPrompt.Unvouched -> {
                postpone(prompt)
                model.screen.value = Screen.CustomTrust
                model.fetchFederationAnchor(a.entityId, a.name, a.trustEnvironment)
            }
        }
        model.loadAnchors()
    }

    /** Leaves the keys of [prompt] as they are; the custom trust page can bring the question back. */
    fun decline(prompt: FederationKeyPrompt) = model.scope.launch {
        when (prompt) {
            is FederationKeyPrompt.Added -> model.federationAnchors.decline(prompt.anchor.entityId, prompt.keys.map { jwkThumbprint(it) })
            is FederationKeyPrompt.Withdrawn -> model.federationAnchors.decline(prompt.anchor.entityId, prompt.keys.map { jwkThumbprint(it) })
            is FederationKeyPrompt.Unvouched -> postpone(prompt)
        }
        model.loadAnchors()
    }

    /** Asks about this anchor again tomorrow, or when the app is started anew. */
    fun postpone(prompt: FederationKeyPrompt) {
        postponed.value = postponed.value + (prompt.anchor.entityId to Clock.System.now().epochSeconds + CHECK_SECONDS)
    }

    /** Asks about [anchor]'s key change again now. */
    fun review(anchor: FederationAnchor) = model.scope.launch {
        postponed.value = postponed.value - anchor.entityId
        model.federationAnchors.reconsider(anchor.entityId)
        model.loadAnchors()
    }

    /** The user confirmed or removed [entityId] itself, so what was noted about its earlier keys no longer applies. */
    fun forget(entityId: String) {
        unvouched.value = unvouched.value - entityId
        postponed.value = postponed.value - entityId
    }

    companion object {
        private const val CHECK_SECONDS = 24 * 3600L
        private const val RETRY_SECONDS = 600L

        /** The key ID, when the key has one, and the RFC 7638 fingerprint. */
        fun describe(key: JsonObject): String =
            (key.str("kid")?.let { tr(Res.string.label_colon, it) } ?: "") + runCatching { jwkThumbprint(key) }.getOrDefault(tr(Res.string.msg_cannot_compute))
    }
}
