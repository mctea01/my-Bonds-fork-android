package diw.wallet.core.oid4vp

import diw.wallet.core.holder.keyAlgorithm
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.util.arr
import diw.wallet.core.util.obj
import diw.wallet.core.util.str
import diw.wallet.core.util.strList
import kotlinx.io.bytestring.encodeToByteString
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.w3c.SdJwtDisclosures
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import kotlinx.io.bytestring.decodeToString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.PresentmentUnlockReason
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.util.toBase64Url
import diw.wallet.core.jose.PlatformCrypto
import kotlin.time.Clock

/** The selected encryption target for an encrypted response. */
data class ResponseEncryption(val key: EcPublicKey, val kid: String?, val enc: Algorithm)

/** Output of [ResponseBuilder.build]. */
data class BuiltResponse(
    /** The vp_token object keyed by DCQL credential query id. */
    val vpToken: JsonObject,
    /** Parameters to deliver: either {vp_token, state} or {response: JWE}. */
    val payload: JsonObject,
    val encrypted: Boolean,
)

/**
 * Builds OpenID4VP 1.0 responses for a [ValidatedAuthorizationRequest]. The client_id and origin bindings
 * come from the validation layer, so every client identifier prefix is handled uniformly (the Multipaz
 * built-in generator only binds X.509 authenticated clients).
 */
class ResponseBuilder(private val source: PresentmentSource) {

    fun dcqlQuery(request: ValidatedAuthorizationRequest): DcqlQuery = try {
        DcqlQuery.fromJson(request.dcqlQuery)
    } catch (e: Exception) {
        throw ProtocolException("invalid_request", "Malformed dcql_query: ${e.message}", e)
    }

    fun parseTransactionData(request: ValidatedAuthorizationRequest): Map<String, List<TransactionData<*>>> {
        if (request.transactionData.isEmpty()) return emptyMap()
        return try {
            source.documentTypeRepository.parseJsonTransactions(request.transactionData)
        } catch (e: Exception) {
            throw ProtocolException("invalid_transaction_data", "Unsupported or malformed transaction_data: ${e.message}", e)
        }
    }

    fun selectEncryption(request: ValidatedAuthorizationRequest): ResponseEncryption? {
        if (!request.responseMode.encrypted) return null
        val meta = request.clientMetadata ?: throw ProtocolException("invalid_request", "client_metadata missing")
        val keys = meta.obj("jwks")?.arr("keys") ?: throw ProtocolException("invalid_request", "client_metadata.jwks missing")
        val candidate = keys.mapNotNull { it as? JsonObject }.firstOrNull { jwk ->
            val use = jwk.str("use")
            val alg = jwk.str("alg")
            (use == null || use == "enc") && (alg == null || alg == "ECDH-ES") && (jwk.str("kty") == "EC" || jwk.str("kty") == "OKP")
        } ?: throw ProtocolException("invalid_request", "No usable ECDH-ES encryption key in client_metadata.jwks")
        val encValues = meta.strList("encrypted_response_enc_values_supported").ifEmpty { listOf("A128GCM") }
        val enc = encValues.firstNotNullOfOrNull {
            when (it) {
                "A128GCM" -> Algorithm.A128GCM
                "A192GCM" -> Algorithm.A192GCM
                "A256GCM" -> Algorithm.A256GCM
                else -> null
            }
        } ?: throw ProtocolException("invalid_request", "No supported content encryption in $encValues")
        return ResponseEncryption(EcPublicKey.fromJwk(candidate), candidate.str("kid"), enc)
    }

    suspend fun build(request: ValidatedAuthorizationRequest, selection: PresentmentSelection): BuiltResponse {
        val encryption = selectEncryption(request)
        val vpTokens = linkedMapOf<String, MutableList<String>>()
        var usingZk = false
        for (match in selection.matches) {
            val src = match.source as? PresentmentCredentialMatchSourceOpenID4VP
                ?: throw ProtocolException("server_error", "Selection does not come from a DCQL query")
            val query = src.credentialQuery
            val presentation = when {
                query.mdocDocType != null -> {
                    if (query.format == "mso_mdoc_zk") usingZk = true
                    presentMdoc(request, match, encryption, query.format == "mso_mdoc_zk")
                }
                query.vctValues != null -> presentSdJwt(request, match)
                else -> throw ProtocolException("invalid_request", "Unsupported credential format ${query.format}")
            }
            vpTokens.getOrPut(query.id) { mutableListOf() }.add(presentation)
        }
        val vpToken = buildJsonObject {
            for ((id, list) in vpTokens) putJsonArray(id) { list.forEach { add(JsonPrimitive(it)) } }
        }
        val plain = buildJsonObject {
            put("vp_token", vpToken)
            request.state?.let { put("state", it) }
        }
        if (encryption == null) return BuiltResponse(vpToken, plain, false)
        val jwe = JsonWebEncryption.encrypt(
            claimsSet = plain,
            recipientPublicKey = encryption.key,
            encAlg = encryption.enc,
            // Multipaz decrypt always length-prefixes apu/apv, so both must be present.
            apu = walletNonce().encodeToByteString(),
            apv = request.nonce.encodeToByteString(),
            kid = encryption.kid,
            compressionLevel = if (usingZk) 9 else null,
        )
        return BuiltResponse(vpToken, buildJsonObject { put("response", jwe) }, true)
    }

    private suspend fun presentMdoc(
        request: ValidatedAuthorizationRequest,
        match: PresentmentCredentialMatch,
        encryption: ResponseEncryption?,
        zk: Boolean,
    ): String {
        if (zk && match.transactionData.isNotEmpty()) {
            throw ProtocolException("invalid_transaction_data", "ZK mdoc transaction authorizations are not supported")
        }
        val src = match.source as PresentmentCredentialMatchSourceOpenID4VP
        val thumbprint = encryption?.key?.toJwkThumbprint(Algorithm.SHA256)?.toByteArray()
        val handoverInfo = Cbor.encode(buildCborArray {
            if (request.responseMode.dcApi) {
                add(request.origin ?: throw ProtocolException("invalid_request", "origin unknown"))
                add(request.nonce)
                if (thumbprint == null) add(Simple.NULL) else add(Bstr(thumbprint))
            } else {
                add(request.verifier.effectiveClientId)
                add(request.nonce)
                if (thumbprint == null) add(Simple.NULL) else add(Bstr(thumbprint))
                add(request.responseUri!!)
            }
        })
        val handoverName = if (request.responseMode.dcApi) "OpenID4VPDCAPIHandover" else "OpenID4VPHandover"
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add(handoverName)
                add(Bstr(Crypto.digest(Algorithm.SHA256, handoverInfo)))
            }
        }
        val base = match.credential
        val credential = base as MdocCredential
        val transactionElements = mutableMapOf<String, MutableMap<String, org.multipaz.cbor.DataItem>>()
        for (transaction in match.transactionData) {
            if (!transaction.isApplicable(base)) {
                throw ProtocolException("invalid_transaction_data", "Transaction type is not authorized for this credential")
            }
            val namespace = transaction.type.getMdocResponseNamespace(TransactionProtocol.OPENID4VP)
            val elements = try {
                transaction.generateMdocResponseElements(
                    base,
                    match.transactionUserInput[transaction.type.identifier],
                    docRequestId = null,
                )
            } catch (e: Exception) {
                throw ProtocolException("invalid_transaction_data", "Could not generate mdoc transaction data", e)
            }
            if (elements.isEmpty()) {
                throw ProtocolException("invalid_transaction_data", "Transaction generated no device-signed data")
            }
            val result = transactionElements.getOrPut(namespace) { mutableMapOf() }
            for ((element, value) in elements) {
                val authorized = namespace in credential.mso.deviceKeyAuthorizedNamespaces ||
                    element in credential.mso.deviceKeyAuthorizedDataElements[namespace].orEmpty()
                if (!authorized) {
                    throw ProtocolException("invalid_transaction_data",
                        "MSO does not authorize transaction data element $namespace/$element")
                }
                if (result.put(element, value) != null) {
                    throw ProtocolException("invalid_transaction_data", "Conflicting transaction data in $namespace/$element")
                }
            }
        }
        val deviceNamespaces = buildDeviceNamespaces {
            for ((namespace, elements) in transactionElements) {
                addNamespace(namespace) {
                    for ((element, value) in elements) addDataElement(element, value)
                }
            }
        }
        @Suppress("UNCHECKED_CAST")
        val document = MdocDocument.fromPresentment(
            sessionTranscript = sessionTranscript,
            credential = base,
            requestedClaims = src.credentialQuery.claims as List<MdocRequestedClaim>,
            deviceNamespaces = deviceNamespaces,
            deviceSignatureAlgorithm = base.keyAlgorithm()?.coseAlgorithm(HolderSignatureRules(request.clientMetadata).deviceAuth),
        )
        val zkSystem: Pair<ZkSystem, ZkSystemSpec>? = if (zk) findZkSystem(match) else null
        val deviceResponse = buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
            if (zkSystem != null) {
                addZkDocument(zkSystem.first.generateProof(zkSystem.second, document, sessionTranscript))
            } else {
                addDocument(document)
            }
        }
        base.increaseUsageCount()
        return Cbor.encode(deviceResponse.toDataItem()).toBase64Url()
    }

    private fun findZkSystem(match: PresentmentCredentialMatch): Pair<ZkSystem, ZkSystemSpec> {
        val query = (match.source as PresentmentCredentialMatchSourceOpenID4VP).credentialQuery
        val specs = (query.meta["zk_system_type"] as? JsonArray ?: JsonArray(emptyList())).map { entry ->
            val o = entry.jsonObject
            ZkSystemSpec(o["id"]!!.jsonPrimitive.content, o["system"]!!.jsonPrimitive.content).also { spec ->
                for ((k, v) in o) if (k != "id" && k != "system") spec.addParam(k, v)
            }
        }
        val requested = specs.map { it.system }.distinct()
        // The request asked for a ZK proof; a request that cannot be answered with one fails rather than silently
        // falling back to a plaintext response, so the verifier learns why no proof was produced.
        if (specs.isEmpty()) {
            throw ProtocolException("invalid_request", "A zero-knowledge proof was requested but the request names no zk_system_type")
        }
        val repo = source.zkSystemRepository
            ?: throw ProtocolException("invalid_request", "This device cannot produce a zero-knowledge proof (the ZK system is unavailable); requested: ${requested.joinToString()}")
        for (spec in specs) {
            val sys = repo.lookup(spec.system) ?: continue
            val matching = sys.getMatchingSystemSpec(specs, query.claims) ?: continue
            return sys to matching
        }
        val available = repo.getAllZkSystemSpecs().map { it.system }.distinct()
        throw ProtocolException("invalid_request", "No registered ZK system matches the request (requested: ${requested.joinToString()}; available: ${available.joinToString().ifEmpty { "none" }})")
    }

    private suspend fun presentSdJwt(
        request: ValidatedAuthorizationRequest,
        match: PresentmentCredentialMatch,
    ): String {
        val src = match.source as PresentmentCredentialMatchSourceOpenID4VP
        val credential = match.credential as SdJwtVcCredential
        @Suppress("UNCHECKED_CAST")
        val claims = src.credentialQuery.claims as List<JsonRequestedClaim>
        val base = credential as Credential
        val sdJwt = SdJwt.fromCompactSerialization(base.issuerProvidedData.decodeToString())
        val filtered = sdJwt.filter(zkPdfPaths(sdJwt, claims.map { it.claimPath }))
        base.increaseUsageCount()
        if (credential !is SecureAreaBoundCredential) {
            if (requiresHolderBinding(request, src.credentialQuery.id)) {
                throw ProtocolException("invalid_request", "Holder binding requested for a keyless credential")
            }
            return filtered.compactSerialization
        }
        val transactionResponse = OpenID4VP.processTransactions(credential, match.transactionData, match.transactionUserInput)
            .let { withHashAlgorithm(it) }
        val audience = if (request.responseMode.dcApi) "origin:${request.origin}" else request.verifier.effectiveClientId
        return filtered.present(
            signingKey = AsymmetricKey.anonymous(
                alias = credential.alias,
                secureArea = credential.secureArea,
                unlockReason = PresentmentUnlockReason(credential),
            ),
            nonce = request.nonce,
            audience = audience,
            creationTime = Clock.System.now(),
            kbJwtAlgorithmHeader = base.keyAlgorithm()?.joseHeader(HolderSignatureRules(request.clientMetadata).keyBinding),
        ) {
            for ((k, v) in transactionResponse) put(k, v)
        }.compactSerialization
    }

    /**
     * OpenID4VP 1.0 lets transaction_data_hashes_alg be left out when it is sha-256; Multipaz does so, but verifiers
     * such as the EUDI reference verifier reject a KB-JWT without it, so the default is written out. Multipaz also
     * writes an empty transaction_data_hashes when the request has no transaction data; the claims are dropped then,
     * since verifiers such as walt.id reject any transaction claim the request did not ask for.
     */
    private fun withHashAlgorithm(response: Map<String, JsonElement>): Map<String, JsonElement> {
        val hashes = response["transaction_data_hashes"] ?: return response
        if (hashes is JsonArray && hashes.isEmpty()) return response - "transaction_data_hashes" - "transaction_data_hashes_alg"
        return if ("transaction_data_hashes_alg" !in response) response + ("transaction_data_hashes_alg" to JsonPrimitive("sha-256")) else response
    }

    private fun requiresHolderBinding(request: ValidatedAuthorizationRequest, queryId: String): Boolean {
        val q = request.dcqlQuery.arr("credentials")?.mapNotNull { it as? JsonObject }?.firstOrNull { it.str("id") == queryId }
        return (q?.get("require_cryptographic_holder_binding") as? JsonPrimitive)?.content != "false"
    }

    companion object {
        /**
         * For a document-derived credential, the zkPDF opening of every requested field when the request asks for the
         * zkPDF bundle, so each field shown with the proof can be checked against it (p4-zkp.md 5.1); a verifier only
         * names the fields and the bundle. Openings the credential does not hold are not added.
         */
        fun zkPdfPaths(sdJwt: SdJwt, paths: List<JsonArray>): List<JsonArray> {
            if (sdJwt.credentialType != DerivedCredentials.VCT) return paths
            val names = paths.mapNotNull { p -> (p.singleOrNull() as? JsonPrimitive)?.takeIf { it.isString }?.content }.toSet()
            val held = SdJwtDisclosures.parse(sdJwt.compactSerialization).disclosures.mapNotNull { it.name }.toSet()
            val added = DerivedCredentials.withOpenings(names) - names
            return paths + added.filter { it in held }.map { JsonArray(listOf(JsonPrimitive(it))) }
        }

        /** Builds an OpenID4VP error response body. */
        fun errorPayload(error: String, description: String?, state: String?): JsonObject = buildJsonObject {
            put("error", error)
            description?.let { put("error_description", it) }
            state?.let { put("state", it) }
        }

        fun walletNonce(): String = PlatformCrypto.randomBytes(16).toBase64Url()
    }
}
