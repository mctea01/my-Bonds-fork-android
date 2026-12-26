package diw.wallet.core.oid4vp

import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.federation.ResolvedEntity
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.isAcceptableEndpoint
import diw.wallet.core.util.str
import io.ktor.http.Url
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration.Companion.seconds

/**
 * Trust from OpenID Federation for a Verifier that names itself by an X.509 certificate or a DID. Such a request is
 * already authenticated by its own key; when no trust list or anchor knows that key, the federation may: the entity's
 * `openid_credential_verifier` metadata, resolved through a Trust Chain to an anchor the user added, lists the keys it
 * signs requests with. The entity is the one of the request's `trust_chain` header, else the one at the origin the
 * response goes to (the page's origin over the DC API).
 */
class FederatedVerifiers(private val resolver: FederationResolver?, private val allowInsecureLoopback: Boolean) {
    /**
     * [info] with the federation's trust and name for the entity when one of its keys signed the request; [info] itself
     * when another source already decided, when a check on the certificate or DID failed, or when no chain resolves.
     */
    suspend fun confirm(info: VerifierIdentityInfo, raw: RawAuthorizationRequest, target: String?): VerifierIdentityInfo {
        val request = raw.requestObject ?: return info
        if (resolver == null || !resolver.hasAnchors()) return info
        if (info.did == null && info.certificateChain == null) return info
        val undecided = info.trust.tier == TrustTier.T3 && info.trust.environment == null && TrustLabel.WEAK_ALGORITHM !in info.trust.labels
        if (!undecided) return info
        val (entity, keys) = withTimeoutOrNull(TIMEOUT) {
            entity(resolver, raw, target)?.let { e -> attempt { resolver.verifierKeys(e) }?.let { e to it } }
        } ?: return info
        val signed = keys.filter { it.str("use") != "enc" }.any { k -> runCatching { request.verify(VerificationKey.fromJwk(k)) }.isSuccess }
        if (!signed) return info
        val trust = entity.trust
        return info.copy(
            // The certificate's or DID's own name is self-asserted; the federation's is the one the anchor vouches for.
            displayName = entity.displayName,
            trust = trust.copy(
                labels = trust.labels + (info.trust.labels - TrustLabel.UNKNOWN_ANCHOR),
                reasons = trust.reasons + "The request is signed by a key of ${entity.entityId} in its federation metadata",
            ),
        )
    }

    private suspend fun entity(resolver: FederationResolver, raw: RawAuthorizationRequest, target: String?): ResolvedEntity? {
        FederationResolver.trustChainHeader(raw.requestObject!!)?.let { chain ->
            attempt { resolver.resolveChain(chain, FederationResolver.VERIFIER) }?.let { return it }
        }
        val url = (if (raw.channel == RequestChannel.DC_API) raw.origin else target)?.takeIf { isAcceptableEndpoint(it, allowInsecureLoopback) } ?: return null
        return origin(url)?.let { attempt { resolver.resolve(it, FederationResolver.VERIFIER) } }
    }

    /** What [block] returns, or null when it fails; running out of time ends the whole lookup. */
    private suspend fun <T : Any> attempt(block: suspend () -> T): T? = try {
        block()
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    /** scheme://host, with the port only when it is not the scheme's own: how an Entity Identifier writes it. */
    private fun origin(url: String): String? = runCatching {
        val u = Url(url)
        "${u.protocol.name}://${u.host}" + if (u.port == u.protocol.defaultPort) "" else ":${u.port}"
    }.getOrNull()

    private companion object {
        /** The holder waits for this before the consent screen, so a slow federation leaves the request as it was. */
        val TIMEOUT = 8.seconds
    }
}
