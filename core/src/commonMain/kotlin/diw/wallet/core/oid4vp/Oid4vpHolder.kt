package diw.wallet.core.oid4vp

import diw.wallet.core.did.DidResolver
import diw.wallet.core.holder.HolderIdentities
import diw.wallet.core.i18n.ct
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.oid4vp.compat.TwdiwPresentationDialect
import diw.wallet.core.profile.bonds.BondsHolderDerived
import diw.wallet.core.profile.bonds.BondsMoicaOnline
import diw.wallet.core.profile.bonds.HolderDerivedPlan
import diw.wallet.core.profile.bonds.HolderDerivedSource
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.profile.bonds.HeldMoicaCard
import diw.wallet.core.profile.bonds.MoicaMatch
import diw.wallet.core.oid4vp.compat.PresentationDialect
import diw.wallet.core.oid4vp.ext.ConsentLine
import diw.wallet.core.oid4vp.ext.ExtendedOutcome
import diw.wallet.core.oid4vp.ext.ExtendedPrepared
import diw.wallet.core.oid4vp.ext.ExtendedPresenter
import diw.wallet.core.oid4vp.ext.LegacyRequestValidator
import diw.wallet.core.oid4vp.ext.WalletCredential
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.jose.Jws
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.arr
import diw.wallet.core.util.isAcceptableEndpoint
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.zk.LongfellowZk
import io.ktor.client.HttpClient
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.bodyAsText
import io.ktor.http.encodeURLParameter
import io.ktor.http.isSuccess
import io.ktor.http.parameters
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.openid.dcql.DcqlCredentialQueryException
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.PresentmentSource

/** A validated request matched against the wallet, ready for the consent screen. */
sealed interface PreparedRequest {
    val request: ValidatedAuthorizationRequest
}

/** OpenID4VP 1.0 request with mdoc / SD-JWT VC DCQL queries, matched by Multipaz. */
data class PreparedPresentation(
    override val request: ValidatedAuthorizationRequest,
    val queryResult: PresentmentData,
) : PreparedRequest

/** A request matched by the wallet's own engine (W3C formats, Presentation Exchange, SIOP, pre-1.0, profiles). */
data class PreparedExtended(val prepared: ExtendedPrepared) : PreparedRequest {
    override val request: ValidatedAuthorizationRequest get() = prepared.request
    val lines: List<ConsentLine> get() = prepared.lines
}

/**
 * A Bonds self-issued card request (Presentation Exchange with the vc+moica format), answered from the cards the
 * wallet keeps outside the document store.
 */
data class PreparedMoica(override val request: ValidatedAuthorizationRequest, val matches: List<MoicaMatch>) : PreparedRequest

/**
 * A Bonds holder-derived request (DCQL dc+sd-jwt with bonds_rule): answered by a credential minted at presentation
 * time from a vault document, never by a held card. [plan] holds the computed answer shown before consent.
 */
data class PreparedDerived(override val request: ValidatedAuthorizationRequest, val plan: HolderDerivedPlan) : PreparedRequest

/** Result of a completed presentation. */
sealed class PresentationOutcome {
    /** direct_post(.jwt): the Verifier accepted; [redirectUri] should be opened if present. */
    data class Posted(val redirectUri: String?, val verifierStatus: Int) : PresentationOutcome()
    /** DC API: [data] is returned to the platform as the credential response data. */
    data class DcApi(val data: JsonObject) : PresentationOutcome()
    /** fragment / query response mode: the wallet opens [url] (the Verifier's redirect_uri with the response). */
    data class Redirect(val url: String) : PresentationOutcome()
}

/**
 * OpenID4VP 1.0 holder orchestration: resolve, validate (own layer), match DCQL, consent, build, deliver.
 */
class Oid4vpHolder(
    private val httpClient: HttpClient,
    trustRegistry: TrustRegistry,
    private val source: PresentmentSource,
    private val environment: EnvironmentPolicy,
    private val policy: PresentationPolicy = PresentationPolicy(),
    /** Wallet-level holder identities (TWDIW, Microsoft Verified ID, SIOP). */
    holderIdentities: HolderIdentities? = null,
    /** Trust for verifiers identified by a DID. */
    didTrust: DidTrust = DidTrust.NONE,
    /** Profile behaviour outside OpenID4VP 1.0; always on, used only for requests a profile owns. */
    private val dialects: List<PresentationDialect> = emptyList(),
    /** Bonds self-issued cards (vc+moica) for requests that name that format, and the key their subject DID names. */
    private val moicaCards: suspend () -> List<HeldMoicaCard> = { emptyList() },
    private val moicaHolder: suspend () -> HolderKey? = { null },
    /** Vault documents a Bonds holder-derived credential can be computed from. */
    private val derivedSources: suspend () -> List<HolderDerivedSource> = { emptyList() },
    /** Who the holder is (ID number, name), to pick the holder's own row on a household record. */
    private val derivedHolders: suspend () -> List<HolderHint> = { emptyList() },
    /** Decryption keys registered for encrypted request objects (not keys received from the verifier). */
    private val requestObjectDecryptionKeys: suspend () -> List<org.multipaz.crypto.AsymmetricKey> = { emptyList() },
    /** OpenID Federation Trust Anchors for openid_federation verifiers, and X.509 and DID ones no other source knows. */
    federationAnchors: suspend () -> List<diw.wallet.core.federation.FederationAnchor> = { emptyList() },
    /** Notes the keys a Trust Anchor publishes for the user to decide on ([diw.wallet.core.federation.FederationAnchors.observe]). */
    onFederationAnchorKeys: suspend (diw.wallet.core.federation.PublishedAnchorKeys) -> Unit = {},
    /** Clear text to a wallet verifying on the local network (request_uri and response_uri under [LanEndpoints]). */
    private val lanHttp: diw.wallet.core.document.sign.SignedDataHttp? = null,
) {
    private val resolver = RequestResolver(httpClient, policy, environment.insecureLoopbackAllowed, lanHttp, requestObjectDecryptionKeys)
    private val didResolver = DidResolver(httpClient, environment.insecureLoopbackAllowed)
    private val federation = diw.wallet.core.federation.FederationResolver(
        httpClient, federationAnchors, environment.insecureLoopbackAllowed, onAnchorKeys = onFederationAnchorKeys,
    )
    private val validator = RequestValidator(
        trustRegistry, didResolver, policy, environment.insecureLoopbackAllowed, didTrust,
        federation,
    )
    private val legacy = LegacyRequestValidator(httpClient, trustRegistry, didResolver, didTrust, policy, environment.insecureLoopbackAllowed, dialects, federation)
    private val builder = ResponseBuilder(source)
    private val extended = ExtendedPresenter(httpClient, source.documentStore, holderIdentities, dialects, environment.insecureLoopbackAllowed)

    /** Resolves and validates a URI request; [entryHint] names the profile whose entry point delivered it. */
    suspend fun resolveUri(uri: String, entryHint: String? = null): ValidatedAuthorizationRequest {
        val raw = resolver.fromUri(uri, entryHint)
        return if (needsLegacy(raw)) legacy.validate(raw) else validator.validate(raw)
    }

    /** True for requests outside OpenID4VP 1.0: pre-1.0 drafts, SIOPv2, OAuth response modes and profile requests. */
    private fun needsLegacy(raw: RawAuthorizationRequest): Boolean {
        val p = raw.params
        if (dialects.any { it.owns(raw, p) }) return true
        if (p.containsKey("presentation_definition") || p.containsKey("presentation_definition_uri") || p.containsKey("client_id_scheme")) return true
        if ((p["claims"] as? JsonObject)?.containsKey("vp_token") == true) return true
        if (p.str("response_type") != "vp_token") return true
        val mode = ResponseMode.fromWire(p.str("response_mode") ?: if (raw.channel == RequestChannel.DC_API) "dc_api" else "fragment")
        if (mode == null || !mode.standard) return true
        val clientId = p.str("client_id") ?: raw.outer["client_id"] ?: ""
        // Draft 22-23 prefixes that OpenID4VP 1.0 renamed or dropped.
        return clientId.startsWith("did:") || clientId.startsWith("x509_san_uri:")
    }

    suspend fun resolveDcApi(protocol: String, data: JsonObject, origin: String): ValidatedAuthorizationRequest {
        val request = resolver.fromDcApi(protocol, data, origin)
        if (request.multiSignedCandidates.isEmpty()) return validator.validate(request)
        var best: ValidatedAuthorizationRequest? = null
        var lastError: Throwable? = null
        for (candidate in request.multiSignedCandidates) {
            try {
                val validated = validator.validate(candidate)
                // TrustTier is declared from T1 (strongest) to T4; the first of equally strong signatures wins.
                if (best == null || validated.verifier.trust.tier < best.verifier.trust.tier) best = validated
            } catch (e: ProtocolException) {
                lastError = e
            }
        }
        return best?.copy(warnings = best.warnings + (
            "Multi-signed DC API: authenticated " + best.verifier.clientId.raw +
                " among " + request.multiSignedCandidates.size + " signatures"
        )) ?: throw RequestValidationException(
            "invalid_request_object",
            "No multi-signed verifier identity could be authenticated",
            cause = lastError,
        )
    }

    /**
     * Matches the request against stored credentials. Throws [ProtocolException] (access_denied) when nothing matches.
     * OpenID4VP 1.0 requests for mdoc and SD-JWT VC go through Multipaz; everything else through the wallet's own engine.
     */
    suspend fun prepare(request: ValidatedAuthorizationRequest): PreparedRequest {
        if (BondsHolderDerived.wants(request)) return PreparedDerived(request, BondsHolderDerived.prepare(request, derivedSources(), derivedHolders()))
        if (request.profile == TwdiwPresentationDialect.ID && BondsMoicaOnline.wants(request)) {
            return PreparedMoica(request, BondsMoicaOnline.match(request, moicaCards()))
        }
        if (request.isLegacy || needsOwnDcql(request)) return PreparedExtended(extended.prepare(request))
        return prepareStandard(request)
    }

    /**
     * Requests the Multipaz engine cannot answer: formats it does not know, and credentials this wallet derived from
     * documents and passport chips. Those are SD-JWT VCs signed by the wallet's document issuer DID without x5c, whose
     * claims Multipaz cannot read, so a query naming any of their claims would never match there. A request with
     * transaction_data stays on the standard path, the only one that binds transactions.
     */
    private fun needsOwnDcql(request: ValidatedAuthorizationRequest): Boolean =
        request.dcqlQuery.arr("credentials").orEmpty().filterIsInstance<JsonObject>().any { q ->
            q.str("format") !in MULTIPAZ_FORMATS || request.transactionData.isEmpty() &&
                q.obj("meta")?.arr("vct_values").orEmpty().any { DerivedCredentials.isDerived((it as? JsonPrimitive)?.content) }
        }

    private suspend fun prepareStandard(request: ValidatedAuthorizationRequest): PreparedPresentation {
        val dcql = builder.dcqlQuery(request)
        val tx = builder.parseTransactionData(request)
        // Copies whose key the verifier accepts come first. When that leaves a query unanswered the lists are ignored, as
        // some verifiers list fewer algorithms than they take.
        val constrained = HolderSignatureRules(request.clientMetadata).constraints?.let {
            try {
                dcql.execute(presentmentSource = source, transactionDataMap = tx, vpFormatsSupported = it)
            } catch (_: DcqlCredentialQueryException) {
                null
            }
        }
        val result = constrained ?: try {
            dcql.execute(presentmentSource = source, transactionDataMap = tx)
        } catch (e: DcqlCredentialQueryException) {
            throw ProtocolException("access_denied", "No stored credential satisfies the request", e)
        }
        val filtered = filterZkProvable(filterHolderBinding(result, request), request)
        return PreparedPresentation(request, filtered)
    }

    /**
     * Multipaz matches an mso_mdoc_zk query on doctype and claims alone, so it offers mdocs the Longfellow circuits
     * cannot prove (an issuer signature with protected headers besides alg ES256), which only fail once the proof is
     * built. Those are removed here; a ZK query left with none fails before the holder is asked, never falling back to
     * a plain mdoc.
     */
    private fun filterZkProvable(result: PresentmentData, request: ValidatedAuthorizationRequest): PresentmentData {
        val zkQueries = request.dcqlQuery.arr("credentials").orEmpty()
            .mapNotNull { it as? JsonObject }
            .filter { it.str("format") == "mso_mdoc_zk" }
            .mapNotNull { it.str("id") }
            .toSet()
        if (zkQueries.isEmpty()) return result
        fun keep(match: org.multipaz.presentment.PresentmentCredentialMatch): Boolean {
            val id = (match.source as? PresentmentCredentialMatchSourceOpenID4VP)?.credentialQuery?.id ?: return true
            if (id !in zkQueries) return true
            return (match.credential as? MdocCredential)?.let(LongfellowZk::canProve) ?: false
        }
        val reason = ct("core_zk_mdoc_not_provable")
        val useCases = result.useCases.mapNotNull { useCase ->
            val solutions = useCase.solutions.filter { solution -> solution.matches.all(::keep) }
            when {
                solutions.isNotEmpty() -> useCase.copy(solutions = solutions)
                useCase.optional -> null
                else -> throw ProtocolException("access_denied", reason)
            }
        }
        if (useCases.isEmpty()) throw ProtocolException("access_denied", reason)
        return result.copy(useCases = useCases)
    }

    /**
     * Multipaz DCQL matching does not yet honour require_cryptographic_holder_binding, so a query that needs it would
     * still offer a keyless credential the holder could pick and only fail when the response is built. A keyless
     * credential cannot produce the key binding the query asks for, so it is removed from the candidates here, aligning
     * the standard path with [diw.wallet.core.oid4vp.ext.OwnDcql]; a query left with no key-bound credential fails
     * explicitly rather than presenting a keyless one.
     */
    private fun filterHolderBinding(result: PresentmentData, request: ValidatedAuthorizationRequest): PresentmentData {
        val bindingRequired = request.dcqlQuery.arr("credentials").orEmpty()
            .mapNotNull { it as? JsonObject }
            .filter { (it["require_cryptographic_holder_binding"] as? JsonPrimitive)?.content != "false" }
            .mapNotNull { it.str("id") }
            .toSet()
        if (bindingRequired.isEmpty()) return result
        fun keep(match: org.multipaz.presentment.PresentmentCredentialMatch): Boolean {
            val id = (match.source as? PresentmentCredentialMatchSourceOpenID4VP)?.credentialQuery?.id ?: return true
            if (id !in bindingRequired) return true
            // mdoc credentials are always device-bound; a keyless SD-JWT VC credential is not SecureAreaBound.
            return match.credential is SecureAreaBoundCredential
        }
        val useCases = result.useCases.mapNotNull { useCase ->
            val solutions = useCase.solutions.filter { solution -> solution.matches.all(::keep) }
            when {
                solutions.isNotEmpty() -> useCase.copy(solutions = solutions)
                useCase.optional -> null
                else -> throw ProtocolException("access_denied", "No key-bound credential satisfies a query that requires cryptographic holder binding")
            }
        }
        if (useCases.isEmpty()) throw ProtocolException("access_denied", "No key-bound credential satisfies the request")
        return result.copy(useCases = useCases)
    }

    /**
     * Presents one held credential as evidence of a verifier declaration (docs/design/p5-verifier.md section 4): the
     * DCQL [query] (mdoc or SD-JWT VC) is answered as if [clientId] had asked with [nonce], the mdoc handover naming
     * [diw.wallet.core.verifier.declaration.VerifierDeclaration.EVIDENCE_RESPONSE_URI]. [documentId] picks the
     * document when several match. Returns the vp_token object.
     */
    suspend fun evidence(clientId: String, nonce: String, query: JsonObject, documentId: String? = null): JsonObject {
        val request = ValidatedAuthorizationRequest(
            raw = RawAuthorizationRequest(RequestChannel.URI, emptyMap(), null, JsonObject(emptyMap()), null, null),
            verifier = VerifierIdentityInfo(ClientId.parse(clientId), clientId, clientId, null, emptyList(), null, diw.wallet.core.trust.TrustDecision.unknown()),
            responseMode = ResponseMode.DIRECT_POST,
            responseUri = diw.wallet.core.verifier.declaration.VerifierDeclaration.EVIDENCE_RESPONSE_URI,
            nonce = nonce,
            state = null,
            dcqlQuery = JsonObject(mapOf("credentials" to kotlinx.serialization.json.JsonArray(listOf(query)))),
            transactionData = emptyList(),
            clientMetadata = null,
            verifierInfo = emptyList(),
            expectedOrigins = emptyList(),
            warnings = emptyList(),
        )
        val prepared = prepareStandard(request)
        val all = prepared.queryResult.select(emptyList())
        val selection = if (documentId == null) all else {
            val wanted = prepared.queryResult.useCases.flatMap { it.solutions }.flatMap { it.matches }
                .firstOrNull { it.credential.document.identifier == documentId }
                ?: throw ProtocolException("access_denied", "The chosen document does not answer the evidence query")
            all.copy(matches = listOf(wanted))
        }
        return builder.build(request, selection).vpToken
    }

    /** Responds to a request prepared by the wallet's own engine with its chosen credentials. */
    /** Responds with the default choice: the first match of each standard query, or the engine's choice for extended requests. */
    suspend fun respondDefault(prepared: PreparedRequest): PresentationOutcome = when (prepared) {
        is PreparedExtended -> respond(prepared)
        is PreparedMoica -> respond(prepared)
        is PreparedDerived -> respond(prepared)
        is PreparedPresentation -> respond(prepared, prepared.queryResult.select(emptyList()))
    }

    suspend fun respond(prepared: PreparedMoica): PresentationOutcome {
        val holder = moicaHolder() ?: throw ProtocolException("credential_unavailable", "No holder key for self-issued cards")
        val params = BondsMoicaOnline.response(prepared.request, prepared.matches, holder)
        return when (val o = extended.deliver(prepared.request, params, null, extended.dialectOf(prepared.request))) {
            is ExtendedOutcome.Posted -> PresentationOutcome.Posted(o.redirectUri, o.status)
            is ExtendedOutcome.Redirect -> PresentationOutcome.Redirect(o.url)
            is ExtendedOutcome.DcApi -> PresentationOutcome.DcApi(o.data)
        }
    }

    suspend fun respond(prepared: PreparedDerived): PresentationOutcome {
        val params = BondsHolderDerived.response(prepared.request, prepared.plan)
        return when (val o = extended.deliver(prepared.request, params, null, extended.dialectOf(prepared.request))) {
            is ExtendedOutcome.Posted -> PresentationOutcome.Posted(o.redirectUri, o.status)
            is ExtendedOutcome.Redirect -> PresentationOutcome.Redirect(o.url)
            is ExtendedOutcome.DcApi -> PresentationOutcome.DcApi(o.data)
        }
    }

    /** [prepared] with line [index] answered by [credential], one of the line's alternatives (the holder changed the credential). */
    fun replace(prepared: PreparedExtended, index: Int, credential: WalletCredential): PreparedExtended =
        PreparedExtended(extended.replace(prepared.prepared, index, credential))

    /**
     * Recipient, occasion, purpose and terms page of [request] for the consent screen: from the owning profile, or the
     * Presentation Exchange purpose; null when the request says nothing about them.
     */
    fun consentTerms(request: ValidatedAuthorizationRequest): ConsentTerms? {
        extended.dialectOf(request)?.consentTerms(request)?.let { return it }
        val purpose = request.presentationDefinition?.str("purpose")?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return ConsentTerms(purpose = purpose)
    }

    suspend fun respond(prepared: PreparedExtended): PresentationOutcome = when (val o = extended.respond(prepared.prepared)) {
        is ExtendedOutcome.Posted -> PresentationOutcome.Posted(o.redirectUri, o.status)
        is ExtendedOutcome.Redirect -> PresentationOutcome.Redirect(o.url)
        is ExtendedOutcome.DcApi -> PresentationOutcome.DcApi(o.data)
    }

    suspend fun respond(prepared: PreparedPresentation, selection: PresentmentSelection): PresentationOutcome {
        val request = prepared.request
        val built = builder.build(request, selection)
        return if (request.responseMode.dcApi) {
            PresentationOutcome.DcApi(built.payload)
        } else {
            post(request.responseUri!!, built.payload)
        }
    }

    /** Tells an authenticated Verifier that the user declined or the wallet failed. Unauthenticated Verifiers get nothing. */
    suspend fun decline(request: ValidatedAuthorizationRequest, error: String = "access_denied", description: String? = null): PresentationOutcome? {
        val payload = ResponseBuilder.errorPayload(error, description, request.state)
        if (request.responseMode.dcApi) return if (selectsByValueOrIssuer(request.dcqlQuery)) null else PresentationOutcome.DcApi(payload)
        if (request.isLegacy) {
            if (request.verifier.trust.tier == diw.wallet.core.trust.TrustTier.T4) return null
            val target = request.target ?: return null
            if (!request.responseMode.posted) {
                val q = payload.entries.joinToString("&") { (k, v) -> k + "=" + (v as JsonPrimitive).content.encodeURLParameter() }
                return PresentationOutcome.Redirect(target + (if (request.responseMode == ResponseMode.FRAGMENT) "#" else if ('?' in target) "&" else "?") + q)
            }
            return runCatching { post(target, payload) }.getOrNull()
        }
        if (request.verifier.trust.tier == diw.wallet.core.trust.TrustTier.T4 &&
            request.verifier.clientId.prefix != ClientIdPrefix.REDIRECT_URI) return null
        return post(request.responseUri!!, payload)
    }

    companion object {
        /**
         * Error codes a wallet sends to the response endpoint of a request it will not answer (OpenID4VP 1.0 section
         * 8.5); any other failure is reported as access_denied.
         */
        val WALLET_ERRORS = setOf("access_denied", "invalid_request", "vp_formats_not_supported", "invalid_request_uri_method", "wallet_unavailable")

        /** DCQL formats the Multipaz engine presents; requests for other formats use the wallet's own engine. */
        val MULTIPAZ_FORMATS = setOf("mso_mdoc", "mso_mdoc_zk", "dc+sd-jwt")

        /**
         * Data returned to a DC API caller whose request failed validation (OpenID4VP 1.0 A.4, e.g. invalid_request when
         * the origin is not in expected_origins), or null to cancel the flow instead. Other failures are not reported.
         */
        fun dcApiError(data: JsonObject, e: Throwable): JsonObject? {
            if (e !is RequestValidationException) return null
            val request = data["request"]
            val params = if (request == null) data else runCatching { Jws.parse((request as JsonPrimitive).content).payload }.getOrNull()
            return if (selectsByValueOrIssuer(params?.obj("dcql_query"))) null else ResponseBuilder.errorPayload(e.code, null, null)
        }

        /**
         * Value matching or issuer selection: over the DC API an error before consent would reveal that the user holds a
         * matching value or a credential from that issuer (OpenID4VP 1.0 section 15.9.2), so such flows are cancelled.
         */
        private fun selectsByValueOrIssuer(dcql: JsonObject?): Boolean =
            dcql?.arr("credentials").orEmpty().any { c ->
                val q = c as? JsonObject ?: return@any false
                "trusted_authorities" in q || q.arr("claims").orEmpty().any { (it as? JsonObject)?.containsKey("values") == true }
            }
    }

    private suspend fun post(responseUri: String, payload: JsonObject): PresentationOutcome.Posted {
        // Only a validated LAN request has an http response_uri (RequestValidator); it goes over the local network.
        if (lanHttp != null && policy.allowLanEndpoints && LanEndpoints.host(responseUri) != null) {
            val form = payload.entries.joinToString("&") { (k, v) ->
                k.encodeURLParameter() + "=" + (if (v is JsonPrimitive && v.isString) v.content else v.toString()).encodeURLParameter()
            }
            val reply = lanHttp.exchange(responseUri, form.encodeToByteArray(), "application/x-www-form-urlencoded", "application/json")
            if (!reply.success) {
                throw ProtocolException("verifier_error", "Verifier rejected the response: HTTP ${reply.status} ${reply.body.decodeToString().take(200)}")
            }
            return PresentationOutcome.Posted(null, reply.status)
        }
        val resp = httpClient.submitForm(
            url = responseUri,
            formParameters = parameters {
                for ((k, v) in payload) {
                    append(k, if (v is JsonPrimitive && v.isString) v.content else v.toString())
                }
            }
        )
        val text = resp.bodyAsText()
        if (!resp.status.isSuccess()) {
            throw ProtocolException("verifier_error", "Verifier rejected the response: HTTP ${resp.status.value} $text")
        }
        val redirect = runCatching { (DiwJson.parseToJsonElement(text) as JsonObject).str("redirect_uri") }.getOrNull()
        val safeRedirect = redirect?.takeIf { isAcceptableEndpoint(it, environment.insecureLoopbackAllowed) }
        return PresentationOutcome.Posted(safeRedirect, resp.status.value)
    }
}
