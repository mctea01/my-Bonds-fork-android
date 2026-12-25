package diw.wallet.core.verifier

import diw.wallet.core.i18n.ct
import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.DerivedEvidence
import diw.wallet.core.document.derived.SelfIssuedSignature
import diw.wallet.core.zktls.WebProofCredentials
import diw.wallet.core.document.derived.TravelDocumentPhotoId
import diw.wallet.core.document.derived.ZkPdfContext
import diw.wallet.core.profile.bonds.BondsHolderDerived
import diw.wallet.core.profile.bonds.HolderDerivedTypes
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.status.RiskLevel
import diw.wallet.core.status.StatusDecision
import diw.wallet.core.status.StatusFinding
import diw.wallet.core.status.StatusPolicy
import diw.wallet.core.status.StatusVerdict
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.obj
import diw.wallet.core.w3c.SdJwtDisclosures
import diw.wallet.core.w3c.DataIntegrity
import diw.wallet.core.w3c.W3cVc
import diw.wallet.core.w3c.bbs.Bbs2023
import diw.wallet.core.w3c.bbs.BbsProfile
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.util.bool
import org.multipaz.util.toBase64Url
import kotlinx.serialization.json.JsonElement
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.openid.dcql.DcqlQuery
import diw.wallet.core.document.Check as DocumentCheck
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.util.DiwJson
import diw.wallet.core.oid4vci.X509CertChainCheck
import diw.wallet.core.util.long
import diw.wallet.core.util.str
import org.multipaz.util.fromBase64Url
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationChecker
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocApiDcResponse
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.QueryData
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifiedPresentation
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import org.multipaz.crypto.X509Cert

/** State the Verifier keeps between issuing a request and receiving the response. */
data class VerifierSession(
    val nonce: String,
    val clientId: String,
    val responseMode: String,
    val dcqlQuery: JsonObject,
    val responseUri: String? = null,
    val state: String? = null,
    val encryptionKey: EcPrivateKey? = null,
    /** Expected caller origin for DC API sessions. */
    val origin: String? = null,
    /**
     * The question of a Bonds holder-derived request (`bonds_rule`, [diw.wallet.core.profile.bonds.DerivedRule]
     * JSON), which the answering credential must carry unchanged; null when none was asked.
     */
    val bondsRule: JsonObject? = null,
)

enum class CheckStatus { PASS, FAIL, WARN, UNKNOWN }

data class Check(val name: String, val status: CheckStatus, val detail: String = "")

/** Per-credential result. A credential is only [passed] when every check passes; partial results never read as success. */
data class CredentialVerification(
    val queryId: String,
    val format: String,
    val typeName: String,
    val claims: Map<String, String>,
    val checks: List<Check>,
    val issuerTrust: TrustDecision,
    /**
     * The evidence a document-derived credential carries (signature statement, time stamp, zkPDF proof and its
     * fields). A failed entry fails the credential; one that could not be checked is shown but does not.
     */
    val evidence: List<Check> = emptyList(),
    /** A credential the holder's wallet derived from a document or a travel document chip. */
    val derived: Boolean = false,
    /** A zero-knowledge proof backs the disclosed values (mdoc ZK, or a zkPDF proof that verified). */
    val zkProof: Boolean = false,
    /** What the status check found; null when the issuer was not anchored and no status was asked. */
    val status: StatusFinding? = null,
    /** The zero-knowledge proofs behind [evidence] (zkPDF segments), for a verifier that checks them again itself. */
    val browserProofs: List<diw.wallet.core.zk.ZkBrowserProof> = emptyList(),
    /**
     * The issuing authority's own signature over the disclosed values was checked here: passive authentication of
     * the chip files of a travel document credential, redone to a trusted CSCA with every disclosed value matching.
     */
    val authorityVerified: Boolean = false,
) {
    val passed: Boolean
        get() = checks.all { it.status == CheckStatus.PASS } && issuerTrust.environment != null &&
            evidence.none { it.status == CheckStatus.FAIL }

    /**
     * Passed for a use of [risk]: every check except the status passed, and [StatusPolicy] accepts the status at
     * that risk (a status that could not be read is accepted for low risk, a credential without one needs attention
     * for high risk).
     */
    fun passedAt(risk: RiskLevel): Boolean = passedExceptStatus && statusDecision(risk).verdict == StatusVerdict.ACCEPT

    /** Every check but the status passed; the status is left to [statusDecision]. */
    val passedExceptStatus: Boolean
        get() = checks.all { it.name == STATUS_CHECK || it.status == CheckStatus.PASS } && issuerTrust.environment != null &&
            evidence.none { it.status == CheckStatus.FAIL }

    fun statusDecision(risk: RiskLevel): StatusDecision {
        val finding = status ?: StatusFinding.NOT_CHECKED
        return StatusDecision(StatusPolicy.verdict(finding, risk), finding, risk, stale = false)
    }

    companion object {
        const val STATUS_CHECK = "status"
    }
}

data class PresentationVerification(
    val credentials: List<CredentialVerification>,
    val error: String? = null,
    val errorDescription: String? = null,
    val sessionChecks: List<Check> = emptyList(),
    /** Non-standard but tolerated wallet behaviour (test Verifier only); does not change [passed]. */
    val compatibilityNotes: List<String> = emptyList(),
) {
    val passed: Boolean
        get() = error == null && credentials.isNotEmpty() && credentials.all { it.passed } &&
            sessionChecks.all { it.status == CheckStatus.PASS }

    /** [passed] with each credential's status judged by [StatusPolicy] at [risk]. */
    fun passedAt(risk: RiskLevel): Boolean =
        error == null && credentials.isNotEmpty() && credentials.all { it.passedAt(risk) } &&
            sessionChecks.all { it.status == CheckStatus.PASS }
    val testEnvironmentOnly: Boolean get() = credentials.any { it.issuerTrust.environment == TrustEnvironment.TEST }
}

/**
 * Rendered value of a disclosed CBOR claim: text, booleans and numbers as they read (not Tstr("...") or Simple(TRUE)),
 * so names compare with a declaration and show cleanly; other values keep their diagnostic form.
 */
internal fun plainValue(v: org.multipaz.cbor.DataItem): String = when (v) {
    is org.multipaz.cbor.Tstr -> v.value
    org.multipaz.cbor.Simple.TRUE -> "true"
    org.multipaz.cbor.Simple.FALSE -> "false"
    is org.multipaz.cbor.CborInt -> v.asNumber.toString()
    is org.multipaz.cbor.Tagged -> if (v.taggedItem is org.multipaz.cbor.Tstr) (v.taggedItem as org.multipaz.cbor.Tstr).value else v.toString()
    else -> v.toString()
}

/**
 * Verifier-side checks on top of Multipaz VerificationUtil: KB-JWT audience and freshness, issuer trust
 * through the environment-partitioned registry, validity window and Token Status List.
 */
class PresentationVerifier(
    private val trustRegistry: TrustRegistry,
    private val documentTypeRepository: DocumentTypeRepository,
    private val revocationChecker: RevocationChecker?,
    private val zkSystemRepository: ZkSystemRepository? = null,
    private val maxKbAge: Duration = 5.minutes,
    /**
     * Accept a direct_post body sent as `response=<unsecured JWT (alg none)>` instead of form fields, as Multipaz 0.101
     * wallets do. Off by default; the test Verifier enables it and reports a compatibility note.
     */
    private val acceptUnsecuredJwtResponse: Boolean = false,
    /**
     * Resolves the issuer of an SD-JWT VC that names a DID instead of carrying x5c (document-derived credentials);
     * Multipaz takes issuer keys from x5c only, so these are checked here. Null rejects such credentials.
     */
    private val didResolver: DidResolver? = null,
    /** Checks the time stamp and the zkPDF proof of a document-derived credential; null leaves them unchecked. */
    private val documentTrust: DocumentTrustSource? = null,
    private val zkPdf: ZkPdfContext? = null,
    /** Trust for issuers of Data Integrity credentials (ldp_vc), which name a DID; unknown DIDs fail issuer trust. */
    private val didTrust: DidTrust = DidTrust.NONE,
) {
    /** Verifies a direct_post / direct_post.jwt body (form parameters). */
    suspend fun verifyDirectPost(form: Map<String, String>, session: VerifierSession): PresentationVerification {
        val notes = mutableListOf<String>()
        val payload: JsonObject = if (session.responseMode == "direct_post.jwt") {
            // A wallet that will not answer may post its error response as plain form fields; it carries no data.
            if (form["response"] == null && form["error"] != null) return walletError(JsonObject(form.mapValues { JsonPrimitive(it.value) }), session)
            val jwe = form["response"] ?: return PresentationVerification(emptyList(), "invalid_response", "missing response parameter")
            decrypt(jwe, session) ?: return PresentationVerification(emptyList(), "invalid_response", "response decryption failed")
        } else if (form.containsKey("response")) {
            val unsecured = (if (acceptUnsecuredJwtResponse) unsecuredJwtPayload(form.getValue("response")) else null)
                ?: return PresentationVerification(emptyList(), "invalid_response", "unexpected encrypted response")
            notes += "direct_post sent as an unsecured JWT (alg none) in 'response' instead of form fields (OpenID4VP 1.0 section 8.2)"
            unsecured
        } else {
            JsonObject(form.mapValues { (k, v) ->
                if (k == "vp_token") DiwJson.parseToJsonElement(v) else JsonPrimitive(v)
            })
        }
        val transcript = sessionTranscript(session.clientId, session.nonce, session.encryptionKey, session.responseUri)
        return verifyPayload(payload, session, transcript, expectedAud = session.clientId).copy(compatibilityNotes = notes)
    }

    /** Payload of a `header.payload.` JWT whose header is exactly alg none; null for anything else. */
    private fun unsecuredJwtPayload(jwt: String): JsonObject? = runCatching {
        val parts = jwt.split('.')
        if (parts.size != 3 || parts[2].isNotEmpty()) return null
        val header = DiwJson.parseToJsonElement(parts[0].fromBase64Url().decodeToString()) as JsonObject
        if (header.str("alg") != "none") return null
        DiwJson.parseToJsonElement(parts[1].fromBase64Url().decodeToString()) as JsonObject
    }.getOrNull()

    /** Verifies a DC API response data object. */
    suspend fun verifyDcApi(data: JsonObject, session: VerifierSession, origin: String): PresentationVerification {
        val payload = if (session.responseMode == "dc_api.jwt") {
            val jwe = data.str("response") ?: return PresentationVerification(emptyList(), "invalid_response", "missing response")
            decrypt(jwe, session) ?: return PresentationVerification(emptyList(), "invalid_response", "response decryption failed")
        } else data
        val thumb = session.encryptionKey?.publicKey?.toJwkThumbprint(Algorithm.SHA256)?.toByteArray()
        val handover = Cbor.encode(buildCborArray {
            add(origin); add(session.nonce); if (thumb == null) add(Simple.NULL) else add(Bstr(thumb))
        })
        val transcript = buildCborArray {
            add(Simple.NULL); add(Simple.NULL)
            addCborArray { add("OpenID4VPDCAPIHandover"); add(Bstr(Crypto.digest(Algorithm.SHA256, handover))) }
        }
        return verifyPayload(payload, session, transcript, expectedAud = "origin:$origin")
    }

    /**
     * Verifies an evidence presentation of a verifier declaration (docs/design/p5-verifier.md section 4.2): [vpToken]
     * answers the single DCQL [query], bound to [clientId] (KB-JWT and VP audience) and [nonce]; mdoc presentations
     * use the OpenID4VP handover with [diw.wallet.core.verifier.declaration.VerifierDeclaration.EVIDENCE_RESPONSE_URI].
     */
    suspend fun verifyEvidence(query: JsonObject, vpToken: JsonObject, clientId: String, nonce: String): CredentialVerification {
        val responseUri = diw.wallet.core.verifier.declaration.VerifierDeclaration.EVIDENCE_RESPONSE_URI
        val session = VerifierSession(nonce, clientId, "direct_post", JsonObject(mapOf("credentials" to JsonArray(listOf(query)))), responseUri)
        val transcript = sessionTranscript(clientId, nonce, null, responseUri)
        val result = verifyPayload(JsonObject(mapOf("vp_token" to vpToken)), session, transcript, expectedAud = clientId)
        val id = query.str("id") ?: "?"
        result.credentials.firstOrNull { it.queryId == id }?.let { c ->
            val failed = result.sessionChecks.filter { it.status == CheckStatus.FAIL }
            return if (failed.isEmpty()) c else c.copy(checks = c.checks + failed)
        }
        return CredentialVerification(id, query.str("format") ?: "unknown", "unknown", emptyMap(),
            listOf(Check("signature and holder binding", CheckStatus.FAIL, result.errorDescription ?: result.error ?: "no presentation")),
            TrustDecision.unknown("not verified"))
    }

    private suspend fun decrypt(jwe: String, session: VerifierSession): JsonObject? {
        val key = session.encryptionKey ?: return null
        return try {
            JsonWebEncryption.decrypt(jwe, AsymmetricKey.anonymous(key, key.curve.defaultKeyAgreementAlgorithm))
        } catch (_: Exception) {
            null
        }
    }

    /**
     * A wallet's error response (OpenID4VP 1.0 section 8.5): the wallet will not answer. It must carry the request's
     * state, so a party that only saw the request URI cannot end someone else's session.
     */
    private fun walletError(payload: JsonObject, session: VerifierSession): PresentationVerification {
        if (session.state != null && payload.str("state") != session.state) {
            return PresentationVerification(emptyList(), "invalid_response", "error response with a state that does not match the request",
                listOf(Check("state", CheckStatus.FAIL, "state mismatch")))
        }
        return PresentationVerification(emptyList(), payload.str("error")!!, payload.str("error_description"))
    }

    private suspend fun verifyPayload(
        payload: JsonObject,
        session: VerifierSession,
        transcript: DataItem,
        expectedAud: String,
    ): PresentationVerification {
        if (payload.str("error") != null) return walletError(payload, session)
        val sessionChecks = mutableListOf<Check>()
        sessionChecks += if (session.state == payload.str("state")) Check("state", CheckStatus.PASS)
        else Check("state", CheckStatus.FAIL, "state mismatch")
        val vpToken = payload["vp_token"] as? JsonObject
            ?: return PresentationVerification(emptyList(), "invalid_response", "vp_token missing or not an object", sessionChecks)
        // Multipaz parses the mdoc and SD-JWT VC queries; Data Integrity queries (ldp_vc) are matched here.
        val queries = (session.dcqlQuery["credentials"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val ldpIds = queries.filter { it.str("format") in LDP_FORMATS }.mapNotNull { it.str("id") }.toSet()
        val jwtIds = queries.filter { it.str("format") in JWT_VC_FORMATS }.mapNotNull { it.str("id") }.toSet()
        val ownIds = ldpIds + jwtIds
        val requestedIds = queries.mapNotNull { it.str("id") }.toSet()
        val unknown = vpToken.keys - requestedIds
        if (unknown.isNotEmpty()) sessionChecks += Check("vp_token ids", CheckStatus.FAIL, "unrequested ids $unknown")

        val now = Clock.System.now()
        // SD-JWT VCs whose issuer is a DID (no x5c) are verified here; the rest go through Multipaz.
        val didIssued = vpToken.keys.filter { id -> id !in ownIds && didIssuedSdJwt(vpToken[id]) != null }.toSet()
        // Multipaz reads only the queries it verifies itself, in the shape its parser takes.
        val multipazQueries = queries.filter { it.str("id") !in ownIds && it.str("id") !in didIssued }.map { forMultipaz(it) }
        val queryData = if (multipazQueries.isEmpty()) emptyMap() else try {
            QueryData.fromDcql(JsonObject(mapOf("credentials" to JsonArray(multipazQueries)))).associateBy { it.id!! }
        } catch (e: IllegalArgumentException) {
            return PresentationVerification(emptyList(), "invalid_request", "unsupported credential query: ${e.message}", sessionChecks)
        }
        // Data Integrity credentials and presentations (ldp_vc, ldp_vp) are verified here as well.
        val ldp = vpToken.keys.filter { id -> id in ldpIds && ldpEntry(vpToken[id]) != null }.toSet()
        // So are JWT-secured W3C credentials and their presentations (jwt_vc_json, jwt_vp).
        val jwtVc = vpToken.keys.filter { id -> id in jwtIds && jwtVcEntries(vpToken[id]).isNotEmpty() }.toSet()
        jwtVc.forEach { id ->
            val multiple = queries.firstOrNull { it.str("id") == id }?.bool("multiple") == true
            if (!multiple && jwtVcEntries(vpToken[id]).size > 1) sessionChecks += Check("vp_token ids", CheckStatus.FAIL, "$id holds several presentations but multiple is not set")
        }
        val standard = JsonObject(vpToken.filterKeys { it !in didIssued && it !in ldp && it !in jwtVc })
        val presentations: List<VerifiedPresentation> = if (standard.isEmpty()) emptyList() else try {
            // Multipaz checks the presented credentials against their own queries only; credential_sets and the
            // credentials verified here are checked by this class.
            val presentedQueries = multipazQueries.filter { it.str("id") in standard.keys }
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = standard,
                sessionTranscript = transcript,
                nonce = session.nonce,
                documentTypeRepository = documentTypeRepository,
                zkSystemRepository = zkSystemRepository,
                queryData = queryData,
                expectedAudience = expectedAud,
                dcqlQuery = DcqlQuery.fromJson(JsonObject(mapOf("credentials" to JsonArray(presentedQueries)))),
            )
        } catch (e: Exception) {
            return PresentationVerification(emptyList(), "invalid_presentation", "signature/binding verification failed: ${e.message}", sessionChecks)
        }
        val results = presentations.map { vp -> evaluate(vp, vpToken, expectedAud, now) } +
            didIssued.mapNotNull { id ->
                val query = (session.dcqlQuery["credentials"] as? JsonArray)?.filterIsInstance<JsonObject>()?.firstOrNull { it.str("id") == id }
                    ?: return@mapNotNull null
                verifyDidIssued(id, didIssuedSdJwt(vpToken[id])!!, query, session.nonce, expectedAud, now, session.bondsRule)
            } +
            ldp.mapNotNull { id ->
                val query = (session.dcqlQuery["credentials"] as? JsonArray)?.filterIsInstance<JsonObject>()?.firstOrNull { it.str("id") == id }
                    ?: return@mapNotNull null
                verifyLdp(id, ldpEntry(vpToken[id])!!, query, session.nonce, expectedAud, now)
            } +
            jwtVc.flatMap { id ->
                val query = queries.firstOrNull { it.str("id") == id } ?: return@flatMap emptyList()
                // A query with multiple=true may be answered by several presentations; each is verified.
                jwtVcEntries(vpToken[id]).map { verifyJwtVc(id, it, query, session.nonce, expectedAud, now) }
            }
        requestedCredentials(session.dcqlQuery, results.map { it.queryId }.toSet())?.let { sessionChecks += it }
        return PresentationVerification(results, sessionChecks = sessionChecks)
    }

    private suspend fun evaluate(vp: VerifiedPresentation, vpToken: JsonObject, expectedAud: String, now: Instant, queryId: String? = null): CredentialVerification {
        val checks = mutableListOf(Check("signature and holder binding", CheckStatus.PASS, "Multipaz VerificationUtil"))
        val id = queryId ?: vp.vpTokenIdentifier ?: "?"
        val chain = vp.documentSignerCertChain
        val (format, typeName, claims) = when (vp) {
            is JsonVerifiedPresentation -> {
                val token = ((vpToken[id] as? JsonArray)?.firstOrNull() ?: vpToken[id])?.jsonPrimitive?.content
                checks += kbChecks(token, expectedAud, now)
                Triple("dc+sd-jwt", vp.vct, vp.issuerSignedClaims.associate { it.claimPath.joinToString(".") { e -> e.jsonPrimitive.content } to it.value.toString() })
            }
            is MdocVerifiedPresentation -> Triple(
                if (vp.zkpUsed) "mso_mdoc_zk" else "mso_mdoc",
                vp.docType,
                vp.issuerSignedClaims.associate { c ->
                    // Chip files of a Photo ID are shown by size; the evidence checks their content.
                    "${c.namespaceName}.${c.dataElementName}" to if (c.namespaceName == TravelDocumentPhotoId.DATAGROUPS_NAMESPACE) {
                        runCatching { "${c.value.asBstr.size} bytes" }.getOrDefault(c.value.toString())
                    } else plainValue(c.value)
                }
            )
            else -> Triple("unknown", "unknown", emptyMap())
        }
        vp.validFrom?.let { checks += if (it <= now) Check("validFrom", CheckStatus.PASS) else Check("validFrom", CheckStatus.FAIL, "not yet valid") }
        vp.validUntil?.let { checks += if (it >= now) Check("validUntil", CheckStatus.PASS) else Check("validUntil", CheckStatus.FAIL, "expired") }

        var status: StatusFinding? = null
        val anchored = if (chain == null) {
            TrustDecision.unknown("no issuer certificate chain")
        } else {
            val docType = (vp as? MdocVerifiedPresentation)?.docType
            val ev = trustRegistry.evaluate(TrustRole.ISSUER, chain.certificates, now, docType)
            ev.match?.let { revocation(vp, it.anchor).let { (check, finding) -> checks += check; status = finding } }
            trustRegistry.decision(ev)
        }
        // A Photo ID made by a holder wallet from a passport is that wallet's own statement (T3); the chip files it
        // carries are what a verifier weighs, as with a document-derived credential.
        val photoId = vp is MdocVerifiedPresentation && vp.docType == TravelDocumentPhotoId.DOCTYPE
        val trust = if (photoId && anchored.environment == null) {
            val certs = chain?.certificates.orEmpty()
            if (certs.isEmpty() || TravelDocumentPhotoId.walletCertificate(certs)) {
                TrustDecision(TrustTier.T3, TrustEnvironment.USER, official = false, anchorName = ct("core_pv_holder_wallet"), labels = setOf(TrustLabel.SELF_ISSUED))
            } else {
                // Signed with the holder's own certificate: rated as a document signer, never above T2.
                val name = PlatformCrypto.certificateSubjectCn(certs.first().encoded.toByteArray()) ?: ct("core_sis_x509_signer")
                SelfIssuedSignature.decision(trustRegistry.decide(TrustRole.DOCUMENT, certs, now), name)
            }
        } else anchored
        val photoResults = if (photoId) {
            val disclosed = (vp as MdocVerifiedPresentation).issuerSignedClaims.groupBy { it.namespaceName }
                .mapValues { (_, list) -> list.associate { it.dataElementName to it.value } }
            TravelDocumentPhotoId.verify(disclosed, documentTrust, now)
        } else emptyList()
        val evidence = photoResults.map { e -> Check(e.title, checkStatus(e.check), e.detail) }
        checks += if (trust.environment != null) Check("issuer trust", CheckStatus.PASS, "${trust.anchorName} (${trust.environment.id})")
        else Check("issuer trust", CheckStatus.FAIL, "issuer chain not anchored in an enabled environment")
        return CredentialVerification(id, format, typeName, claims, checks, trust, evidence,
            derived = photoId, zkProof = (vp as? MdocVerifiedPresentation)?.zkpUsed == true,
            status = status ?: if (vp.revocationStatus == null) StatusFinding.NO_STATUS else null,
            authorityVerified = photoResults.any { it.authority && it.check == DocumentCheck.PASS })
    }

    private fun checkStatus(c: DocumentCheck): CheckStatus = when (c) {
        DocumentCheck.PASS -> CheckStatus.PASS
        DocumentCheck.FAIL -> CheckStatus.FAIL
        DocumentCheck.WARN -> CheckStatus.WARN
        DocumentCheck.NOT_CHECKED -> CheckStatus.UNKNOWN
    }

    /**
     * [query] as Multipaz's DCQL parser takes it: DCQL lets `claims` be absent (only the claims the format always
     * presents are asked for) and this verifier accepts the older `vc+sd-jwt` format name, both of which that parser
     * refuses.
     */
    private fun forMultipaz(query: JsonObject): JsonObject {
        var q = query
        if (q["claims"] !is JsonArray) q = JsonObject(q + ("claims" to JsonArray(emptyList())))
        if (q.str("format") == "vc+sd-jwt") q = JsonObject(q + ("format" to JsonPrimitive("dc+sd-jwt")))
        return q
    }

    /**
     * The SD-JWT VC (with KB-JWT) in [entry] that is verified here rather than by Multipaz: its issuer is a DID and it
     * carries no x5c, or it is a credential a holder wallet issued itself and signed with the holder's own X.509 or
     * OpenPGP key ([SelfIssuedSignature]); null otherwise.
     */
    private fun didIssuedSdJwt(entry: JsonElement?): String? {
        val token = ((entry as? JsonArray)?.singleOrNull() ?: entry)?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            ?: return null
        if ('~' !in token) return null
        return runCatching {
            val jwt = token.substringBefore('~').split('.')
            val header = DiwJson.parseToJsonElement(jwt[0].fromBase64Url().decodeToString()) as JsonObject
            val payload = DiwJson.parseToJsonElement(jwt[1].fromBase64Url().decodeToString()) as JsonObject
            val ownKey = selfIssuedVct(payload.str("vct")) && SelfIssuedSignature.ownKey(token)
            // The holder's own X.509 or OpenPGP key needs no DID resolution; a DID issuer needs this verifier's resolver.
            token.takeIf {
                ownKey || header.str("alg") == SelfIssuedSignature.ALG_OPENPGP ||
                    (didResolver != null && "x5c" !in header && payload.str("iss")?.startsWith("did:") == true)
            }
        }.getOrNull()
    }

    /**
     * Trust for a holder's own signing key: an X.509 chain as a document signer by this verifier's registry, an
     * OpenPGP key by the OpenPGP list of [documentTrust] when there is one (else only the certificate the credential
     * carries, as unverified).
     */
    private val selfIssuerTrust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision = trustRegistry.decide(role, chain, at)
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = documentTrust?.fetchIssuerCertificates(url).orEmpty()
        override suspend fun knownCertificates(): List<ByteArray> = documentTrust?.knownCertificates().orEmpty()
        override suspend fun openPgpKeys(): List<diw.wallet.core.document.pgp.OpenPgpTrustedKey> = documentTrust?.openPgpKeys().orEmpty()
    }

    /** A credential type a holder wallet issues to itself: document-derived, passport-derived, an identity bundle, a web record. */
    private fun selfIssuedVct(vct: String?): Boolean = DerivedCredentials.isDerived(vct) || vct == WebProofCredentials.VCT_RECORD

    /**
     * An SD-JWT VC issued by a DID: the issuer signature with the DID's key, the KB-JWT (signature with the cnf key,
     * nonce, audience and age), the requested type and claims, the validity window, and for a document-derived
     * credential its evidence, including a zkPDF proof when the holder disclosed it.
     */
    /**
     * The key binding of an SD-JWT VC whose issuer signature is the holder's own X.509 or OpenPGP signature, already
     * checked by [SelfIssuedSignature]: the KB-JWT type, its signature with the cnf key, sd_hash, nonce, audience and
     * age (RFC 9901 section 7.3), then the disclosures. Multipaz requires an issuer key for the whole check.
     */
    private suspend fun ownKeyBinding(kb: SdJwtKb, token: String, nonce: String, expectedAud: String, now: Instant): JsonObject {
        val cnf = kb.sdJwt.kbKey ?: throw IllegalStateException("no cnf key")
        check(kb.jwtHeader.str("typ") == "kb+jwt") { "KB-JWT typ is not kb+jwt" }
        JsonWebSignature.verify(token.substringAfterLast('~'), cnf)
        val sdHash = Crypto.digest(kb.sdJwt.digestAlg, (token.substringBeforeLast('~') + "~").encodeToByteArray()).toBase64Url()
        check(kb.jwtBody.str("sd_hash") == sdHash) { "sd_hash does not match" }
        check(kb.jwtBody.str("nonce") == nonce) { "nonce does not match" }
        check(kb.jwtBody.str("aud") == expectedAud) { "audience does not match" }
        val iat = kb.jwtBody.long("iat") ?: throw IllegalStateException("no iat")
        check(kotlin.math.abs(now.epochSeconds - iat) <= maxKbAge.inWholeSeconds) { "KB-JWT is too old" }
        return kb.sdJwt.parseUnverifiedClaims()
    }

    private suspend fun verifyDidIssued(
        id: String,
        token: String,
        query: JsonObject,
        nonce: String,
        expectedAud: String,
        now: Instant,
        bondsRule: JsonObject? = null,
    ): CredentialVerification {
        val checks = mutableListOf<Check>()
        fun failed(reason: String) = CredentialVerification(id, "dc+sd-jwt", "unknown", emptyMap(), checks + Check("signature and holder binding", CheckStatus.FAIL, reason),
            TrustDecision.unknown(reason))
        val kb = try {
            SdJwtKb.fromCompactSerialization(token)
        } catch (_: Exception) {
            return failed("malformed SD-JWT VC")
        }
        val sdJwt = kb.sdJwt
        val iss = sdJwt.issuer ?: return failed("no issuer")
        val vct = sdJwt.credentialType ?: ""
        // Signed with the holder's own X.509 or OpenPGP key: that signature is checked here, then only the key binding.
        val own = if (SelfIssuedSignature.ownKey(token)) {
            if (!selfIssuedVct(vct)) return failed("only a self-issued credential may be signed with a holder's own key")
            try {
                SelfIssuedSignature.check(token.substringBefore('~'), selfIssuerTrust, now)
            } catch (e: Exception) {
                return failed("issuer signature invalid: ${e.message}")
            }
        } else null
        val issuerKey = if (own != null) null else try {
            (didResolver?.resolveKey(iss, sdJwt.jwtHeader.str("kid"))?.key as? VerificationKey.Ec)?.key
        } catch (_: Exception) {
            null
        } ?: return failed("issuer DID key cannot be resolved")
        val processed = try {
            if (issuerKey == null) ownKeyBinding(kb, token, nonce, expectedAud, now)
            else kb.verify(
                issuerKey = issuerKey,
                checkNonce = { it == nonce },
                checkAudience = { it == expectedAud },
                checkCreationTime = { kotlin.math.abs((now - it).inWholeSeconds) <= maxKbAge.inWholeSeconds },
            )
        } catch (e: Exception) {
            return failed("issuer signature or key binding invalid: ${e.message}")
        }
        checks += Check("signature and holder binding", CheckStatus.PASS, (own?.detail ?: "issuer $iss") + "; KB-JWT nonce, aud and iat")
        val vctValues = (query.obj("meta")?.get("vct_values") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }
        checks += if (vctValues == null || vct in vctValues) Check("vct", CheckStatus.PASS, vct)
        else Check("vct", CheckStatus.FAIL, "$vct not requested")
        checks += requestedClaims(query, processed)
        sdJwt.validFrom?.let { checks += if (it <= now + 2.minutes) Check("validFrom", CheckStatus.PASS) else Check("validFrom", CheckStatus.FAIL, "not yet valid") }
        sdJwt.validUntil?.let { checks += if (it >= now) Check("validUntil", CheckStatus.PASS) else Check("validUntil", CheckStatus.FAIL, "expired") }
        // A Bonds holder-derived credential answers the verifier's question (bonds_rule) from a MyData document.
        val holderType = HolderDerivedTypes.byVct(vct)
        val derived = DerivedCredentials.isDerived(vct) || holderType != null
        val results = if (derived) {
            val signed = Jws.parse(SdJwtDisclosures.parse(token.substringBeforeLast('~') + "~").issuerJwt).payload
            // A Bonds type is issued by a DID, never with a holder's own key, so its issuer key is always resolved here.
            if (holderType != null) BondsHolderDerived.verify(holderType, signed, issuerKey ?: return failed("issuer DID key cannot be resolved"), bondsRule)
            else DerivedEvidence.verify(signed, documentTrust, disclosed = processed, zk = zkPdf, now = now)
        } else emptyList()
        val evidence = results.map { e -> Check(e.title, checkStatus(e.check), e.detail) }
        val zkProof = results.any { it.type == diw.wallet.core.document.zkpdf.ZkPdfEvidence.TYPE && it.check == DocumentCheck.PASS }
        val authority = results.any { it.authority && it.check == DocumentCheck.PASS }
        val technical = setOf("iss", "iat", "nbf", "exp", "vct", "cnf", "status", "_sd_alg", "sub") +
            if (holderType != null) BondsHolderDerived.TECHNICAL_CLAIMS else emptySet()
        val claims = processed.filterKeys { k -> k !in technical && !(derived && (k == "evidence" || DerivedCredentials.isTechnicalClaim(k))) }
            .mapValues { (_, v) -> (v as? JsonPrimitive)?.takeIf { it.isString }?.content ?: v.toString() }
        // A credential a holder wallet issued itself is the holder's own statement: T3 under the wallet's key, or as
        // far as a trust root confirms the holder's own signing key (never above T2); its evidence is what a verifier weighs.
        val trust = when {
            own != null -> own.trust
            derived || selfIssuedVct(vct) -> TrustDecision(TrustTier.T3, TrustEnvironment.USER, official = false, anchorName = ct("core_pv_holder_wallet"), labels = setOf(TrustLabel.SELF_ISSUED))
            else -> TrustDecision.unknown("issuer identified by a DID that this verifier does not trust")
        }
        checks += if (trust.environment != null) Check("issuer trust", CheckStatus.PASS, trust.anchorName ?: iss)
        else Check("issuer trust", CheckStatus.FAIL, "DID issuer not anchored")
        // This path does not read status lists: a credential that names one is reported as not checked.
        val status = if (processed["status"] == null) StatusFinding.NO_STATUS else StatusFinding.NOT_CHECKED
        return CredentialVerification(id, "dc+sd-jwt", vct, claims, checks, trust, evidence, derived = derived, zkProof = zkProof, status = status,
            browserProofs = results.flatMap { it.proofs }, authorityVerified = authority)
    }

    /** The JSON-LD credential or presentation in [entry] (a DCQL array of one, or the object itself); null otherwise. */
    private fun ldpEntry(entry: JsonElement?): JsonObject? {
        if (didResolver == null) return null
        val obj = ((entry as? JsonArray)?.singleOrNull() ?: entry) as? JsonObject ?: return null
        return obj.takeIf { "@context" in it && "proof" in it }
    }

    /**
     * A Data Integrity credential, bare or inside a presentation. A presentation's proof must name the holder, the
     * request nonce (challenge) and this verifier (domain); its credential is then bound when its subject is the
     * holder. A bare bbs-2023 derived credential is bound to the request through its presentation header, and to the
     * holder when issued with anonymous holder binding or a holder bound pseudonym. Pseudonyms are checked for this
     * verifier's nym_domain. Then the type, requested claims, validity window and issuer trust (a DID).
     */
    private suspend fun verifyLdp(
        id: String,
        entry: JsonObject,
        query: JsonObject,
        nonce: String,
        expectedAud: String,
        now: Instant,
    ): CredentialVerification {
        val checks = mutableListOf<Check>()
        val format = query.str("format") ?: "ldp_vc"
        fun failed(reason: String) = CredentialVerification(id, format, "unknown", emptyMap(), checks + Check("signature and holder binding", CheckStatus.FAIL, reason),
            TrustDecision.unknown(reason))
        val di = DataIntegrity(didResolver!!)
        val requireBinding = query.bool("require_cryptographic_holder_binding") ?: true
        val presentation = "VerifiablePresentation" in W3cVc.types(entry)
        var holder: String? = null
        val vc: JsonObject = if (presentation) {
            val proof = try {
                di.verify(entry, expectedPurpose = "authentication", challenge = nonce, domain = expectedAud)
            } catch (e: Exception) {
                return failed("presentation proof invalid: ${e.message}")
            }
            holder = entry.idOf("holder")
            if (holder == null || proof.verificationMethod.substringBefore('#') != holder) return failed("presentation is not signed by its holder")
            (entry["verifiableCredential"] as? JsonArray)?.singleOrNull() as? JsonObject
                ?: entry["verifiableCredential"] as? JsonObject
                ?: return failed("presentation must carry exactly one credential")
        } else entry
        val issuer = W3cVc.issuer(vc, null) ?: return failed("credential has no issuer")
        val proof = try {
            di.verify(vc, expectedPurpose = "assertionMethod", nymDomain = expectedAud)
        } catch (e: Exception) {
            return failed("issuer proof invalid: ${e.message}")
        }
        if (proof.verificationMethod.substringBefore('#') != issuer) return failed("credential is not signed by its issuer")
        val bbs = proof.bbs
        val expectedHeader = BbsProfile.presentationHeader(expectedAud, nonce)
        val fresh = bbs?.derived == true && bbs.presentationHeader?.contentEquals(expectedHeader) == true
        if (bbs != null && !bbs.derived) return failed("bbs-2023 base proofs are not presentations")
        if (bbs != null && !fresh && !presentation) return failed("bbs-2023 presentation header does not match this request")
        val subject = W3cVc.subject(vc, null)
        val bound = when {
            presentation -> subject != null && subject == holder && (bbs == null || fresh)
            else -> bbs?.feature?.holderBound == true && fresh
        }
        when {
            bound -> checks += Check("signature and holder binding", CheckStatus.PASS, buildString {
                append("issuer ").append(issuer).append(" (").append(proof.cryptosuite ?: proof.type).append(")")
                if (presentation) append("; presentation by ").append(holder).append(", nonce and domain")
                else append("; ").append(bbs!!.feature.id).append(" proof for this request")
            })
            requireBinding -> return failed(if (presentation) "credential subject is not the presentation holder" else "credential is not bound to a holder")
            else -> checks += Check("signature and holder binding", CheckStatus.PASS, "issuer $issuer (${proof.cryptosuite ?: proof.type}); holder binding not requested")
        }
        if (bbs != null && bbs.feature.pseudonymous) {
            val nym = bbs.pseudonym
            checks += if (nym != null && bbs.nymDomain == expectedAud) Check("pseudonym", CheckStatus.PASS, nym.toBase64Url())
            else Check("pseudonym", CheckStatus.FAIL, "pseudonym not made for this verifier")
        }
        val types = W3cVc.types(vc)
        val typeValues = (query.obj("meta")?.get("type_values") as? JsonArray)?.mapNotNull { set -> (set as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } }
        checks += if (typeValues.isNullOrEmpty() || typeValues.any { set -> set.all { want -> types.any { it == want || want.endsWith("#$it") || want.endsWith("/$it") } } })
            Check("type", CheckStatus.PASS, types.joinToString())
        else Check("type", CheckStatus.FAIL, "${types.joinToString()} not requested")
        checks += requestedClaims(query, vc)
        val (validFrom, validUntil) = W3cVc.validity(vc, null)
        validFrom?.let { checks += if (it <= now + 2.minutes) Check("validFrom", CheckStatus.PASS) else Check("validFrom", CheckStatus.FAIL, "not yet valid") }
        validUntil?.let { checks += if (it >= now) Check("validUntil", CheckStatus.PASS) else Check("validUntil", CheckStatus.FAIL, "expired") }
        val trust = didTrust.decide(issuer, TrustRole.ISSUER) ?: TrustDecision.unknown("issuer identified by a DID that this verifier does not trust")
        checks += if (trust.environment != null) Check("issuer trust", CheckStatus.PASS, trust.anchorName ?: issuer)
        else Check("issuer trust", CheckStatus.FAIL, "DID issuer not anchored")
        val claims = w3cClaims(vc)
        bbs?.pseudonym?.let { claims["pseudonym"] = it.toBase64Url() }
        val status = if (vc["credentialStatus"] == null) StatusFinding.NO_STATUS else StatusFinding.NOT_CHECKED
        return CredentialVerification(id, format, W3cVc.displayType(types) ?: types.lastOrNull() ?: "unknown", claims, checks, trust, status = status)
    }

    /** Claims of a W3C credential as dotted paths, without the members every credential carries. */
    private fun w3cClaims(vc: JsonObject): LinkedHashMap<String, String> {
        val skip = setOf("@context", "type", "proof", "issuer", "id", "validFrom", "validUntil", "issuanceDate", "expirationDate", "credentialStatus", "credentialSchema", "_sd", "_sd_alg")
        val claims = linkedMapOf<String, String>()
        fun flatten(prefix: String, e: JsonElement) {
            when (e) {
                is JsonObject -> e.forEach { (k, v) -> if (!(prefix.isEmpty() && k in skip) && k != "_sd") flatten(if (prefix.isEmpty()) k else "$prefix.$k", v) }
                is JsonPrimitive -> claims[prefix] = if (e.isString) e.content else e.toString()
                else -> claims[prefix] = e.toString()
            }
        }
        flatten("", vc)
        return claims
    }

    /** The JWT presentations (or bare credentials) of one vp_token entry; empty when it holds anything else. */
    private fun jwtVcEntries(entry: JsonElement?): List<String> {
        val items = (entry as? JsonArray)?.toList() ?: listOfNotNull(entry)
        val tokens = items.map { e -> (e as? JsonPrimitive)?.takeIf { it.isString && it.content.count { c -> c == '.' } >= 2 }?.content?.trim() }
        return if (tokens.isNotEmpty() && tokens.all { it != null }) tokens.filterNotNull() else emptyList()
    }

    /** A JWT-secured W3C credential after its issuer signature was checked. */
    private class IssuedJwtVc(val vc: JsonObject, val payload: JsonObject, val issuer: String, val trust: TrustDecision)

    /**
     * Checks the issuer signature of a W3C credential secured as a JWT (VCDM 1.1 vc claim or VCDM 2.0 vc+jwt) or as
     * an SD-JWT wrapping a W3C credential (TWDIW): the key comes from x5c (the trust registry decides) or from the
     * issuer DID (the DID trust decides). JWT VC issuer metadata is not fetched here.
     */
    private suspend fun issuedJwtVc(raw: String): IssuedJwtVc {
        val parts = if ('~' in raw) SdJwtDisclosures.parse(raw) else null
        val jws = Jws.parse(parts?.issuerJwt ?: raw)
        val payload = jws.payload
        val iss = payload.str("iss") ?: (payload.obj("vc") ?: payload).idOf("issuer")
            ?: throw IllegalArgumentException("credential has no issuer")
        val chain = jws.x5c?.certificates
        val (key, trust) = when {
            chain != null -> {
                X509CertChainCheck.validate(chain)
                VerificationKey.fromCertificate(chain.first()) to trustRegistry.decide(TrustRole.ISSUER, chain)
            }
            iss.startsWith("did:") -> {
                val k = jwtDidResolver().resolveKey(iss, jws.kid?.takeIf { it.startsWith("did:") || it.startsWith("#") }).key
                k to (didTrust.decide(iss, TrustRole.ISSUER) ?: TrustDecision.unknown("issuer identified by a DID that this verifier does not trust"))
            }
            else -> throw IllegalArgumentException("no x5c and the issuer is not a DID")
        }
        jws.verify(key)
        val resolved = if (parts != null) SdJwtDisclosures.resolve(payload, parts.disclosures) else payload
        val vc = resolved.obj("vc") ?: resolved
        vc.idOf("issuer")?.let { if (payload.str("iss") != null && it != iss) throw IllegalArgumentException("iss does not match the credential issuer") }
        return IssuedJwtVc(vc, resolved, iss, trust)
    }

    /** The DID resolver of a JWT credential's DID branches; x5c-secured credentials need none. */
    private fun jwtDidResolver(): DidResolver = didResolver ?: throw IllegalArgumentException("DID resolution is not available to this verifier")

    /** True when the DID [did] names [holderKey]: the same string as [holder], or a did:key or did:jwk of the same key. */
    private suspend fun sameHolder(did: String?, holder: String, holderKey: VerificationKey): Boolean {
        if (did == null) return false
        if (did == holder) return true
        if (!did.startsWith("did:key:") && !did.startsWith("did:jwk:")) return false
        return runCatching { jwtDidResolver().resolveKey(did, null).key }.getOrNull() == holderKey
    }

    /**
     * A JWT-secured W3C credential (jwt_vc_json): a presentation (jwt_vp) signed by its holder with this verifier as
     * aud, the request nonce and a fresh iat, carrying one credential whose subject or cnf is that holder; or a bare
     * credential when the query does not require holder binding. Then the issuer signature and trust, the type,
     * requested claims and validity window.
     */
    private suspend fun verifyJwtVc(
        id: String,
        token: String,
        query: JsonObject,
        nonce: String,
        expectedAud: String,
        now: Instant,
    ): CredentialVerification {
        val checks = mutableListOf<Check>()
        val format = query.str("format") ?: "jwt_vc_json"
        fun failed(reason: String) = CredentialVerification(id, format, "unknown", emptyMap(), checks + Check("signature and holder binding", CheckStatus.FAIL, reason),
            TrustDecision.unknown(reason))
        val requireBinding = query.bool("require_cryptographic_holder_binding") ?: true
        val outer = if ('~' in token) null else runCatching { Jws.parse(token) }.getOrNull()
        val vpClaims = outer?.payload?.obj("vp")
        var holder: String? = null
        var holderKey: VerificationKey? = null
        val vcRaw: String = if (outer != null && vpClaims != null) {
            val p = outer.payload
            val kid = outer.kid
            // The holder is a DID only when its own key signed: a jwk header must be a key of that DID, never just
            // sit beside a claimed iss. Without a DID, only a cnf of the same key binds the credential.
            val did = p.str("iss")?.takeIf { it.startsWith("did:") } ?: kid?.substringBefore('#')?.takeIf { it.startsWith("did:") }
                ?: vpClaims.idOf("holder")?.takeIf { it.startsWith("did:") }
            if (did == null && p.str("iss") != null && vpClaims.idOf("holder") != null && p.str("iss") != vpClaims.idOf("holder")) {
                return failed("vp.holder is not the presentation issuer")
            }
            holderKey = try {
                val headerKey = outer.jwk?.let { VerificationKey.fromJwk(it) }
                val didKey = did?.let { jwtDidResolver().resolveKey(it, kid).key }
                if (didKey != null && headerKey != null && didKey != headerKey) return failed("presentation jwk is not a key of $did")
                didKey ?: headerKey
            } catch (e: Exception) {
                return failed("holder key cannot be resolved: ${e.message}")
            } ?: return failed("presentation names no holder key")
            try {
                outer.verify(holderKey)
            } catch (_: Exception) {
                return failed("presentation signature invalid")
            }
            holder = did
            vpClaims.idOf("holder")?.let { h -> if (did != null && !sameHolder(h, did, holderKey)) return failed("vp.holder is not the signer") }
            val aud = when (val a = p["aud"]) {
                is JsonPrimitive -> listOfNotNull(a.contentOrNull)
                is JsonArray -> a.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                else -> emptyList()
            }
            if (expectedAud !in aud) return failed("presentation aud is not this verifier")
            if (p.str("nonce") != nonce) return failed("presentation nonce does not match the request")
            p.long("exp")?.let { if (Instant.fromEpochSeconds(it) < now - 2.minutes) return failed("presentation expired") }
            p.long("nbf")?.let { if (Instant.fromEpochSeconds(it) > now + 2.minutes) return failed("presentation not yet valid") }
            p.long("iat")?.let { if (kotlin.math.abs(now.epochSeconds - it) > maxKbAge.inWholeSeconds) return failed("presentation iat outside $maxKbAge") }
            val list = when (val v = vpClaims["verifiableCredential"]) {
                is JsonArray -> v.toList()
                null -> emptyList()
                else -> listOf(v)
            }
            (list.singleOrNull() as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: return failed("presentation must carry exactly one JWT credential")
        } else token
        val issued = try {
            issuedJwtVc(vcRaw)
        } catch (e: Exception) {
            return failed("issuer signature invalid: ${e.message}")
        }
        val vc = issued.vc
        // An explicit cnf key wins (as W3cInspector reads it); the subject DID binds only when there is none.
        val cnf = issued.payload.obj("cnf")?.obj("jwk")
        val bound = holderKey != null && if (cnf != null) {
            runCatching { VerificationKey.fromJwk(cnf) }.getOrNull() == holderKey
        } else {
            holder != null && sameHolder(W3cVc.subject(vc, issued.payload), holder, holderKey)
        }
        when {
            bound -> checks += Check("signature and holder binding", CheckStatus.PASS, "issuer ${issued.issuer}; presentation by $holder, nonce and aud")
            requireBinding -> return failed(if (holderKey != null) "credential subject is not the presentation holder" else "credential is not presented by its holder")
            else -> checks += Check("signature and holder binding", CheckStatus.PASS, "issuer ${issued.issuer}; holder binding not requested")
        }
        val types = W3cVc.types(vc)
        val typeValues = (query.obj("meta")?.get("type_values") as? JsonArray)?.mapNotNull { set -> (set as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } }
        checks += if (typeValues.isNullOrEmpty() || typeValues.any { set -> set.all { want -> types.any { it == want || want.endsWith("#$it") || want.endsWith("/$it") } } })
            Check("type", CheckStatus.PASS, types.joinToString())
        else Check("type", CheckStatus.FAIL, "${types.joinToString()} not requested")
        checks += requestedClaims(query, vc)
        val (validFrom, validUntil) = W3cVc.validity(vc, issued.payload)
        validFrom?.let { checks += if (it <= now + 2.minutes) Check("validFrom", CheckStatus.PASS) else Check("validFrom", CheckStatus.FAIL, "not yet valid") }
        validUntil?.let { checks += if (it >= now) Check("validUntil", CheckStatus.PASS) else Check("validUntil", CheckStatus.FAIL, "expired") }
        val trust = issued.trust
        checks += if (trust.environment != null) Check("issuer trust", CheckStatus.PASS, trust.anchorName ?: issued.issuer)
        else Check("issuer trust", CheckStatus.FAIL, "issuer not anchored")
        // This path does not read status lists: a credential that names one is reported as not checked.
        val status = if (vc["credentialStatus"] == null) StatusFinding.NO_STATUS else StatusFinding.NOT_CHECKED
        return CredentialVerification(id, format, W3cVc.displayType(types) ?: types.lastOrNull() ?: "unknown", w3cClaims(vc), checks, trust, status = status)
    }

    /**
     * Verifies a Digital Credentials API response of the `org-iso-mdoc` protocol (ISO/IEC 18013-7 Annex C): [data] is
     * the response's data member, decrypted (HPKE) with the session's encryption key; the nonce is the session nonce
     * (base64url) and the SessionTranscript binds [origin]. Each document is matched to the DCQL query of its docType.
     */
    suspend fun verifyIsoMdocDcApi(data: JsonObject, session: VerifierSession, origin: String): PresentationVerification {
        val key = session.encryptionKey ?: return PresentationVerification(emptyList(), "invalid_response", "no response encryption key")
        val decrypted = try {
            VerificationUtil.decryptDcResponse(
                response = JsonObject(mapOf("protocol" to JsonPrimitive(DcApiRequests.ISO_MDOC), "data" to data)),
                nonce = kotlinx.io.bytestring.ByteString(session.nonce.fromBase64Url()),
                origin = origin,
                responseEncryptionKey = AsymmetricKey.anonymous(key, key.curve.defaultKeyAgreementAlgorithm),
            ) as? MdocApiDcResponse
        } catch (_: Exception) {
            null
        } ?: return PresentationVerification(emptyList(), "invalid_response", "response decryption failed")
        val now = Clock.System.now()
        val presentations = try {
            VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = decrypted.deviceResponse,
                sessionTranscript = decrypted.sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = documentTypeRepository,
                zkSystemRepository = zkSystemRepository,
                request = null,
            )
        } catch (e: Exception) {
            return PresentationVerification(emptyList(), "invalid_presentation", "signature/binding verification failed: ${e.message}")
        }
        val queries = (session.dcqlQuery["credentials"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        // Annex C carries no query ids; documents are assigned to queries of their docType (annexCAssignment).
        val docs = presentations.map { vp ->
            val mdoc = vp as? MdocVerifiedPresentation
            mdoc?.docType to mdoc?.let { mdocDisclosed(it) }
        }
        val sets = (session.dcqlQuery["credential_sets"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val assigned = annexCAssignment(docs.map { it.first }, queries, sets) { d, q ->
            docs[d].second?.let { requestedClaims(q, it).status == CheckStatus.PASS } == true
        }
        val results = presentations.mapIndexed { i, vp ->
            val (docType, disclosed) = docs[i]
            val query = assigned[i]
            val result = evaluate(vp, JsonObject(emptyMap()), session.clientId, now, query?.str("id") ?: docType ?: "?")
            val claimsCheck = when {
                query == null -> Check("requested claims", CheckStatus.FAIL, "document type $docType was not requested")
                disclosed != null -> requestedClaims(query, disclosed)
                else -> Check("requested claims", CheckStatus.FAIL, "not an mdoc presentation")
            }
            result.copy(checks = result.checks + claimsCheck)
        }
        val sessionChecks = mutableListOf<Check>()
        requestedCredentials(session.dcqlQuery, results.map { it.queryId }.toSet())?.let { sessionChecks += it }
        return PresentationVerification(results, sessionChecks = sessionChecks)
    }

    /**
     * Verifies one Digital Credentials API response, `{"protocol": ..., "data": ...}` as the browser returned it, for
     * a request built by [DcApiRequests.build]: OpenID4VP 1.0 (signed or unsigned) or ISO/IEC 18013-7 Annex C.
     */
    suspend fun verifyDcApiResponse(response: JsonObject, session: VerifierSession, origin: String): PresentationVerification {
        val data = response["data"] as? JsonObject ?: return PresentationVerification(emptyList(), "invalid_response", "missing data")
        return when (response.str("protocol")) {
            DcApiRequests.ISO_MDOC -> verifyIsoMdocDcApi(data, session, origin)
            DcApiRequests.OPENID4VP_SIGNED, DcApiRequests.OPENID4VP_UNSIGNED -> verifyDcApi(data, session, origin)
            else -> PresentationVerification(emptyList(), "invalid_response", "unsupported protocol ${response.str("protocol")}")
        }
    }

    /**
     * Whether the credentials [returned] meet [dcql]: every query when it has no `credential_sets`, otherwise one
     * option of each required set (`required` defaults to true). Null when met, a WARN naming what is missing otherwise.
     */
    private fun requestedCredentials(dcql: JsonObject, returned: Set<String>): Check? {
        val ids = (dcql["credentials"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>().mapNotNull { it.str("id") }
        val sets = (dcql["credential_sets"] as? JsonArray)?.filterIsInstance<JsonObject>()
        if (sets.isNullOrEmpty()) {
            val missing = ids.filter { it !in returned }
            return if (missing.isEmpty()) null else Check("requested credentials", CheckStatus.WARN, "not returned: $missing")
        }
        val unmet = sets.filter { set ->
            (set["required"] as? JsonPrimitive)?.booleanOrNull != false &&
                (set["options"] as? JsonArray).orEmpty().none { option ->
                    val members = (option as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                    members.isNotEmpty() && returned.containsAll(members)
                }
        }
        return if (unmet.isEmpty()) null
        else Check("requested credentials", CheckStatus.WARN, "no option returned for: " + unmet.joinToString("; ") { set ->
            (set["options"] as? JsonArray).orEmpty().joinToString(" or ") { o -> (o as? JsonArray).orEmpty().joinToString("+") { (it as? JsonPrimitive)?.contentOrNull ?: "?" } }
        })
    }

    /** The disclosed elements of [vp] as `{namespace: {element: value}}`, for DCQL claim paths and values. */
    private fun mdocDisclosed(vp: MdocVerifiedPresentation): JsonObject {
        val byNamespace = linkedMapOf<String, MutableMap<String, JsonElement>>()
        vp.issuerSignedClaims.forEach { c ->
            val v = c.value
            val json: JsonElement = when {
                v == Simple.TRUE -> JsonPrimitive(true)
                v == Simple.FALSE -> JsonPrimitive(false)
                v is org.multipaz.cbor.CborInt -> JsonPrimitive(v.asNumber)
                else -> JsonPrimitive(plainValue(v))
            }
            byNamespace.getOrPut(c.namespaceName) { linkedMapOf() }[c.dataElementName] = json
        }
        return JsonObject(byNamespace.mapValues { JsonObject(it.value) })
    }

    private fun JsonObject.idOf(key: String): String? = when (val v = this[key]) {
        is JsonPrimitive -> v.contentOrNull
        is JsonObject -> v.str("id")
        else -> null
    }

    /**
     * The DCQL `claims` (and `claim_sets`) of [query] against the disclosed claims [disclosed]: every path is resolved
     * in full (keys, array indices and null for all elements), a claim that selects nothing is missing, and a claim
     * with `values` passes only when a selected value equals one of them. Without `claim_sets` every claim is needed;
     * with them, one set whose claims all pass is enough.
     */
    private fun requestedClaims(query: JsonObject, disclosed: JsonObject): Check {
        val claims = (query["claims"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        if (claims.isEmpty()) return Check("requested claims", CheckStatus.PASS)
        val failures = linkedMapOf<String, String>()
        claims.forEachIndexed { index, claim ->
            val label = (claim["id"] as? JsonPrimitive)?.contentOrNull ?: "#$index"
            val path = claim["path"] as? JsonArray
            if (path.isNullOrEmpty()) {
                failures[label] = "no path"
                return@forEachIndexed
            }
            val selected = selectClaim(disclosed, path)
            val values = (claim["values"] as? JsonArray)?.mapNotNull { it as? JsonPrimitive }
            when {
                selected.isEmpty() -> failures[label] = "missing ${pathText(path)}"
                values != null && selected.none { v -> v is JsonPrimitive && values.any { sameValue(it, v) } } ->
                    failures[label] = "${pathText(path)} not one of the requested values"
            }
        }
        val sets = (query["claim_sets"] as? JsonArray)?.mapNotNull { set -> (set as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } }
        val ids = claims.mapIndexed { i, c -> (c["id"] as? JsonPrimitive)?.contentOrNull ?: "#$i" }
        val passed = if (sets.isNullOrEmpty()) failures.isEmpty()
        else sets.any { set -> set.isNotEmpty() && set.all { it in ids && it !in failures } }
        return if (passed) Check("requested claims", CheckStatus.PASS)
        else Check("requested claims", CheckStatus.FAIL, failures.values.joinToString("; ").ifEmpty { "no claim set satisfied" })
    }

    private fun selectClaim(root: JsonElement, path: JsonArray): List<JsonElement> {
        var current = listOf(root)
        for (step in path) {
            current = current.flatMap { node ->
                when {
                    step is JsonNull -> (node as? JsonArray)?.toList().orEmpty()
                    step is JsonPrimitive && step.isString -> listOfNotNull((node as? JsonObject)?.get(step.content))
                    step is JsonPrimitive -> step.intOrNull?.let { i -> (node as? JsonArray)?.getOrNull(i) }?.let { listOf(it) }.orEmpty()
                    else -> emptyList()
                }
            }
            if (current.isEmpty()) break
        }
        return current
    }

    /** DCQL value matching: strings with strings, numbers by value, booleans with booleans. */
    private fun sameValue(wanted: JsonPrimitive, actual: JsonPrimitive): Boolean = when {
        wanted.isString || actual.isString -> wanted.isString && actual.isString && wanted.content == actual.content
        wanted.booleanOrNull != null || actual.booleanOrNull != null -> wanted.booleanOrNull == actual.booleanOrNull
        else -> wanted.doubleOrNull != null && wanted.doubleOrNull == actual.doubleOrNull
    }

    private fun pathText(path: JsonArray) = path.joinToString(".") { (it as? JsonPrimitive)?.contentOrNull ?: "*" }

    private fun kbChecks(token: String?, expectedAud: String, now: Instant): List<Check> {
        if (token == null || token.endsWith("~")) return listOf(Check("key binding", CheckStatus.FAIL, "no KB-JWT"))
        val kb = try {
            Jws.unverifiedPayload(token.substringAfterLast('~'))
        } catch (e: Exception) {
            return listOf(Check("key binding", CheckStatus.FAIL, "malformed KB-JWT"))
        }
        val out = mutableListOf<Check>()
        out += if (kb.str("aud") == expectedAud) Check("KB-JWT aud", CheckStatus.PASS)
        else Check("KB-JWT aud", CheckStatus.FAIL, "aud=${kb.str("aud")} expected $expectedAud")
        val iat = kb.long("iat")
        out += if (iat != null && kotlin.math.abs(now.epochSeconds - iat) <= maxKbAge.inWholeSeconds) Check("KB-JWT iat", CheckStatus.PASS)
        else Check("KB-JWT iat", CheckStatus.FAIL, "iat outside ${maxKbAge}")
        return out
    }

    private suspend fun revocation(vp: VerifiedPresentation, anchor: org.multipaz.crypto.X509Cert): Pair<Check, StatusFinding> {
        val name = CredentialVerification.STATUS_CHECK
        val status = vp.revocationStatus ?: return Check(name, CheckStatus.PASS, "credential carries no status reference") to StatusFinding.NO_STATUS
        val checker = revocationChecker ?: return Check(name, CheckStatus.UNKNOWN, "status checking disabled") to StatusFinding.NOT_CHECKED
        val r = checker.check(status, issuerCert = anchor, onlyTrusted = true)
        return when (r.state) {
            RevocationCheckState.VALID -> Check(name, CheckStatus.PASS, "valid") to StatusFinding.VALID
            RevocationCheckState.INVALID -> Check(name, CheckStatus.FAIL, "revoked") to StatusFinding.REVOKED
            RevocationCheckState.SUSPENDED -> Check(name, CheckStatus.FAIL, "suspended") to StatusFinding.SUSPENDED
            RevocationCheckState.UNKNOWN -> Check(name, CheckStatus.UNKNOWN, r.error?.message ?: "unknown") to StatusFinding.UNKNOWN
        }
    }

    companion object {
        /**
         * Which query each Annex C document answers ([docTypes] in response order; null for none). Documents go to
         * mso_mdoc queries of their docType whose claims and values they [satisfy], each query with its own document, by
         * augmenting paths from the query side, so the order of the documents does not matter and a query once filled
         * stays filled. Queries are filled by priority: one whole option of every required credential set (`required`
         * defaults to true), searched together so that an earlier set's choice gives way when a later set needs its
         * documents; then an option of each optional set; then every other query. An option that cannot be filled
         * completely is undone, leaving its documents to the next option. A document left over joins a
         * multiple=true query it satisfies, else an unfilled query of its docType, else any of its docType, whose
         * claims check then reports what is missing.
         */
        fun annexCAssignment(
            docTypes: List<String?>,
            queries: List<JsonObject>,
            credentialSets: List<JsonObject> = emptyList(),
            satisfies: (Int, JsonObject) -> Boolean,
        ): List<JsonObject?> {
            fun ofType(docType: String?) = queries.filter { q -> q.str("format") == "mso_mdoc" && q.obj("meta")?.str("doctype_value") == docType }
            val fits = docTypes.mapIndexed { d, t -> ofType(t).filter { q -> q.str("id") != null && satisfies(d, q) } }
            val candidates = HashMap<String, MutableList<Int>>()
            fits.forEachIndexed { d, qs -> qs.forEach { q -> candidates.getOrPut(q.str("id")!!) { mutableListOf() } += d } }
            val queryOf = HashMap<Int, String>()
            val docOf = HashMap<String, Int>()
            fun augment(id: String, seen: MutableSet<Int>): Boolean {
                for (d in candidates[id].orEmpty()) {
                    if (!seen.add(d)) continue
                    val other = queryOf[d]
                    if (other == null || augment(other, seen)) {
                        queryOf[d] = id
                        docOf[id] = d
                        return true
                    }
                }
                return false
            }
            fun fill(id: String) = id in docOf || augment(id, mutableSetOf())
            fun snapshot() = HashMap(queryOf) to HashMap(docOf)
            fun restore(saved: Pair<Map<Int, String>, Map<String, Int>>) {
                queryOf.clear(); queryOf.putAll(saved.first)
                docOf.clear(); docOf.putAll(saved.second)
            }
            /** Fills every query of [option] or none of them. */
            fun fillAll(option: List<String>): Boolean {
                val saved = snapshot()
                if (option.isNotEmpty() && option.all { fill(it) }) return true
                restore(saved)
                return false
            }
            val options = credentialSets.map { set ->
                ((set["required"] as? JsonPrimitive)?.booleanOrNull != false) to (set["options"] as? JsonArray).orEmpty().map { o ->
                    (o as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                }
            }
            // Required sets together: an option chosen for one set is revisited when a later set cannot be met with it.
            val required = options.filter { it.first }.map { it.second }
            var tries = 0
            fun search(i: Int): Boolean {
                if (i == required.size) return true
                for (option in required[i]) {
                    if (++tries > MAX_SET_SEARCH) return false
                    val saved = snapshot()
                    if (option.isNotEmpty() && option.all { fill(it) } && search(i + 1)) return true
                    restore(saved)
                }
                return false
            }
            // No combination meets them all (or too many to try): each set then takes its first option that fits.
            if (!search(0)) required.forEach { opts -> opts.firstOrNull { fillAll(it) } }
            options.filter { !it.first }.forEach { (_, opts) -> opts.firstOrNull { fillAll(it) } }
            queries.mapNotNull { it.str("id") }.forEach { fill(it) }
            val assigned = arrayOfNulls<JsonObject>(docTypes.size)
            docOf.forEach { (id, d) -> assigned[d] = fits[d].first { it.str("id") == id } }
            val filled = docOf.keys.toMutableSet()
            docTypes.indices.filter { assigned[it] == null }.forEach { d ->
                val all = ofType(docTypes[d])
                val query = fits[d].firstOrNull { it.bool("multiple") == true }
                    ?: all.firstOrNull { it.str("id") !in filled }
                    ?: all.firstOrNull { it.bool("multiple") == true }
                    ?: all.firstOrNull()
                assigned[d] = query
                query?.str("id")?.let { filled += it }
            }
            return assigned.toList()
        }

        /** Options tried across the required credential sets before falling back to each set's first fitting option. */
        private const val MAX_SET_SEARCH = 4096

        /** DCQL formats of Data Integrity credentials and presentations. */
        val LDP_FORMATS = setOf("ldp_vc", "ldp_vp", "ldp", "di_vc", "di_vp")

        /** DCQL formats of JWT-secured W3C credentials (VCDM 1.1 and 2.0) and their presentations. */
        val JWT_VC_FORMATS = setOf("jwt_vc_json", "jwt_vc_json-ld", "jwt_vc", "jwt_vp", "jwt_vp_json")

        /** SessionTranscript for OpenID4VP redirect-based flows (OpenID4VPHandover, B.2.6.1). */
        suspend fun sessionTranscript(clientId: String, nonce: String, encKey: EcPrivateKey?, responseUri: String?): DataItem {
            val thumb = encKey?.publicKey?.toJwkThumbprint(Algorithm.SHA256)?.toByteArray()
            val info = Cbor.encode(buildCborArray {
                add(clientId); add(nonce); if (thumb == null) add(Simple.NULL) else add(Bstr(thumb)); responseUri?.let { add(it) }
            })
            return buildCborArray {
                add(Simple.NULL); add(Simple.NULL)
                addCborArray {
                    add(if (responseUri == null) "OpenID4VPDCAPIHandover" else "OpenID4VPHandover")
                    add(Bstr(Crypto.digest(Algorithm.SHA256, info)))
                }
            }
        }
    }
}
