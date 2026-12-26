package diw.testservers

import diw.wallet.core.did.DidKeys
import diw.wallet.core.did.DidResolver
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.federation.FederationAnchor
import diw.wallet.core.federation.FederationAnchors
import diw.wallet.core.federation.FederationResolver
import diw.wallet.core.oid4vci.MetadataFetcher
import diw.wallet.core.federation.MetadataPolicy
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.signJws
import diw.wallet.core.oid4vp.PresentationPolicy
import diw.wallet.core.oid4vp.RawAuthorizationRequest
import diw.wallet.core.oid4vp.RequestChannel
import diw.wallet.core.oid4vp.RequestValidationException
import diw.wallet.core.oid4vp.RequestValidator
import diw.wallet.core.oid4vp.ext.LegacyRequestValidator
import diw.wallet.core.trust.DidTrust
import diw.wallet.core.trust.TrustLabel
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.util.ProtocolException
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * OpenID Federation 1.0: a Trust Anchor, one Intermediate and a Verifier leaf served from a mock HTTP client. The
 * Verifier's metadata passes through both statements' policies and its request object is checked with the
 * resolved jwks.
 */
class FederationTest {
    private val ta = "https://ta.example"
    private val ia = "https://ia.example"
    private val rp = "https://rp.example"

    private class Party(val key: AsymmetricKey, val kid: String, jwk: JsonObject) {
        val jwks: JsonObject = buildJsonObject { putJsonArray("keys") { add(jwk) } }
    }

    private suspend fun party(kid: String): Party {
        val key = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ES256)
        return Party(key, kid, JsonObject(key.publicKey.toJwk() + ("kid" to JsonPrimitive(kid))))
    }

    private val now get() = Clock.System.now().epochSeconds

    private suspend fun statement(signer: Party, claims: JsonObject): String = signJws(
        buildJsonObject { put("alg", "ES256"); put("typ", "entity-statement+jwt"); put("kid", signer.kid) },
        claims,
        signer.key,
    )

    private inner class Federation(val maxPathLength: Long = 1) {
        lateinit var taKey: Party
        lateinit var iaKey: Party
        lateinit var rpKey: Party
        lateinit var requestKey: Party
        val served = HashMap<String, String>()
        lateinit var chain: List<String>

        suspend fun build(): Federation {
            taKey = party("ta-1"); iaKey = party("ia-1"); rpKey = party("rp-1"); requestKey = party("rp-request")
            val taConfig = statement(taKey, buildJsonObject {
                put("iss", ta); put("sub", ta); put("iat", now); put("exp", now + 3600)
                put("jwks", taKey.jwks)
                putJsonObject("metadata") { putJsonObject("federation_entity") { put("federation_fetch_endpoint", "$ta/fetch"); put("organization_name", "Test Anchor") } }
            })
            val taAboutIa = statement(taKey, buildJsonObject {
                put("iss", ta); put("sub", ia); put("iat", now); put("exp", now + 3600)
                put("jwks", iaKey.jwks)
                putJsonObject("metadata_policy") {
                    putJsonObject("openid_credential_verifier") {
                        putJsonObject("response_types") { putJsonArray("subset_of") { add("vp_token") } }
                        putJsonObject("contacts") { putJsonArray("add") { add("ops@ta.example") } }
                    }
                }
                putJsonObject("constraints") { put("max_path_length", maxPathLength); putJsonObject("naming_constraints") { putJsonArray("permitted") { add(".example"); add("rp.example"); add("ia.example") } } }
            })
            val iaConfig = statement(iaKey, buildJsonObject {
                put("iss", ia); put("sub", ia); put("iat", now); put("exp", now + 3600)
                put("jwks", iaKey.jwks)
                putJsonArray("authority_hints") { add(ta) }
                putJsonObject("metadata") { putJsonObject("federation_entity") { put("federation_fetch_endpoint", "$ia/fetch") } }
            })
            val iaAboutRp = statement(iaKey, buildJsonObject {
                put("iss", ia); put("sub", rp); put("iat", now); put("exp", now + 1800)
                put("jwks", rpKey.jwks)
                putJsonObject("metadata_policy") {
                    putJsonObject("openid_credential_verifier") { putJsonObject("logo_uri") { put("default", "https://ia.example/logo.png") } }
                }
            })
            val rpConfig = statement(rpKey, buildJsonObject {
                put("iss", rp); put("sub", rp); put("iat", now); put("exp", now + 3600)
                put("jwks", rpKey.jwks)
                putJsonArray("authority_hints") { add(ia) }
                putJsonObject("metadata") {
                    putJsonObject("openid_credential_verifier") {
                        put("client_name", "Federated Verifier")
                        putJsonArray("response_types") { add("vp_token"); add("code") }
                        put("jwks", requestKey.jwks)
                    }
                    putJsonObject("openid_credential_issuer") {
                        put("credential_issuer", rp)
                        putJsonArray("display") { addJsonObject { put("name", "Federated Issuer"); put("locale", "en") } }
                    }
                }
            })
            served["$ta/.well-known/openid-federation"] = taConfig
            served["$ta/fetch?sub=https%3A%2F%2Fia.example"] = taAboutIa
            served["$ia/.well-known/openid-federation"] = iaConfig
            served["$ia/fetch?sub=https%3A%2F%2Frp.example"] = iaAboutRp
            served["$rp/.well-known/openid-federation"] = rpConfig
            chain = listOf(rpConfig, iaAboutRp, taAboutIa, taConfig)
            return this
        }

        fun http(online: Boolean = true) = HttpClient(MockEngine { request ->
            val body = if (online) served[request.url.toString()] else null
            if (body == null) respond("", HttpStatusCode.NotFound)
            else respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/entity-statement+jwt"))
        })

        suspend fun anchor(environment: TrustEnvironment = TrustEnvironment.USER, keys: JsonObject? = null) =
            FederationAnchor(ta, (keys ?: taKey.jwks).toString(), "Test Anchor", environment.id, addedAt = 0)
    }

    private suspend fun request(f: Federation, trustChain: List<String>? = null, signer: Party = f.requestKey): RawAuthorizationRequest {
        val clientId = "openid_federation:$rp"
        val payload = buildJsonObject {
            put("client_id", clientId)
            put("response_type", "vp_token")
            put("response_mode", "direct_post")
            put("response_uri", "$rp/callback")
            put("nonce", "a-nonce-that-is-long-enough-1234")
            put("dcql_query", buildJsonObject { put("credentials", buildJsonArray { }) })
        }
        val header = buildJsonObject {
            put("alg", "ES256"); put("typ", "oauth-authz-req+jwt"); put("kid", signer.kid)
            trustChain?.let { c -> put("trust_chain", JsonArray(c.map { JsonPrimitive(it) })) }
        }
        val compact = signJws(header, payload, signer.key)
        return RawAuthorizationRequest(RequestChannel.URI, mapOf("client_id" to clientId), Jws.parse(compact), payload, null, null)
    }

    private fun validator(http: HttpClient, anchors: List<FederationAnchor>) = RequestValidator(
        TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), DidResolver(http), PresentationPolicy(), false,
        federation = FederationResolver(http, { anchors }),
    )

    @Test
    fun federatedIssuerMetadataAndTrust() = runBlocking<Unit> {
        val f = Federation().build()
        val selfServed = buildJsonObject {
            put("credential_issuer", rp)
            put("credential_endpoint", "$rp/credential")
            putJsonArray("display") { addJsonObject { put("name", "Self Named"); put("locale", "en") } }
            putJsonObject("credential_configurations_supported") { putJsonObject("pid") { put("format", "dc+sd-jwt"); put("vct", "urn:example:pid") } }
        }.toString()
        val http = HttpClient(MockEngine { request ->
            val url = request.url.toString()
            when {
                url == "$rp/.well-known/openid-credential-issuer" -> respond(selfServed, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                f.served[url] != null -> respond(f.served[url]!!, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/entity-statement+jwt"))
                else -> respond("", HttpStatusCode.NotFound)
            }
        })
        val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
        val federated = MetadataFetcher(http, registry, false, federation = FederationResolver(http, { listOf(f.anchor()) })).issuer(rp)
        assertEquals(TrustTier.T2, federated.trust.tier)
        assertTrue(TrustLabel.OPENID_FEDERATION in federated.trust.labels)
        assertEquals("Federated Issuer", federated.display.first().name)
        assertEquals("$rp/credential", federated.credentialEndpoint)

        val plain = MetadataFetcher(http, registry, false, federation = FederationResolver(http, { emptyList() })).issuer(rp)
        assertEquals("Self Named", plain.display.first().name)
        assertTrue(TrustLabel.OPENID_FEDERATION !in plain.trust.labels)
    }

    @Test
    fun resolvedMetadataFollowsEveryPolicy() = runBlocking<Unit> {
        val f = Federation().build()
        val r = FederationResolver(f.http(), { listOf(f.anchor()) }).resolve(rp, FederationResolver.VERIFIER)
        assertEquals(listOf(rp, ia, ta), r.path)
        assertEquals(listOf("vp_token"), r.metadata["response_types"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("ops@ta.example"), r.metadata["contacts"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("https://ia.example/logo.png", r.metadata["logo_uri"]!!.jsonPrimitive.content)
        assertEquals("Federated Verifier", r.displayName)
        assertTrue(r.expiresAt <= now + 1800)
    }

    @Test
    fun federatedVerifierIsAuthenticatedByItsResolvedKeys() = runBlocking<Unit> {
        val f = Federation().build()
        val v = validator(f.http(), listOf(f.anchor())).validate(request(f))
        assertEquals(TrustTier.T2, v.verifier.trust.tier)
        assertTrue(TrustLabel.OPENID_FEDERATION in v.verifier.trust.labels)
        assertEquals("Federated Verifier", v.verifier.displayName)

        val test = validator(f.http(), listOf(f.anchor(TrustEnvironment.TEST))).validate(request(f))
        assertEquals(TrustTier.T3, test.verifier.trust.tier)
        assertTrue(TrustLabel.TEST_ANCHOR in test.verifier.trust.labels)
    }

    @Test
    fun trustChainHeaderWorksOffline() = runBlocking<Unit> {
        val f = Federation().build()
        val v = validator(f.http(online = false), listOf(f.anchor())).validate(request(f, trustChain = f.chain))
        assertEquals(TrustTier.T2, v.verifier.trust.tier)
        assertFailsWith<RequestValidationException> {
            validator(f.http(online = false), listOf(f.anchor())).validate(request(f))
        }
    }

    @Test
    fun requestsAndChainsThatDoNotHoldAreRejected() = runBlocking<Unit> {
        val f = Federation().build()
        // Signed with the federation key instead of a key in the Verifier metadata.
        val wrongSigner = assertFailsWith<RequestValidationException> { validator(f.http(), listOf(f.anchor())).validate(request(f, signer = f.rpKey)) }
        assertTrue("not signed by a key of" in wrongSigner.message.orEmpty(), wrongSigner.message)
        // The configured anchor keys are not the ones that signed the chain.
        val other = party("ta-1").jwks
        val wrongAnchor = assertFailsWith<RequestValidationException> { validator(f.http(), listOf(f.anchor(keys = other))).validate(request(f)) }
        assertTrue("does not verify" in wrongAnchor.message.orEmpty(), wrongAnchor.message)
        // No anchor at all.
        val none = assertFailsWith<RequestValidationException> { validator(f.http(), emptyList()).validate(request(f)) }
        assertTrue("No OpenID Federation Trust Anchor" in none.message.orEmpty(), none.message)
        // The anchor allows no intermediate between itself and the leaf.
        val strict = Federation(maxPathLength = 0).build()
        val tooLong = assertFailsWith<ProtocolException> {
            FederationResolver(strict.http(), { listOf(strict.anchor()) }).resolveChain(strict.chain, FederationResolver.VERIFIER)
        }
        assertTrue("allows at most 0 intermediates" in tooLong.message.orEmpty(), tooLong.message)
    }

    /** An X.509 or DID request, which names no federation entity: signed by [signer], answered at [responseUri]. */
    private suspend fun plainRequest(signer: Party, clientId: String, header: JsonObject, responseUri: String = "$rp/callback"): RawAuthorizationRequest {
        val payload = buildJsonObject {
            put("client_id", clientId)
            put("response_type", "vp_token")
            put("response_mode", "direct_post")
            put("response_uri", responseUri)
            put("nonce", "a-nonce-that-is-long-enough-1234")
            put("dcql_query", buildJsonObject { put("credentials", buildJsonArray { }) })
        }
        val compact = signJws(JsonObject(mapOf("alg" to JsonPrimitive("ES256"), "typ" to JsonPrimitive("oauth-authz-req+jwt")) + header), payload, signer.key)
        return RawAuthorizationRequest(RequestChannel.URI, mapOf("client_id" to clientId), Jws.parse(compact), payload, null, null)
    }

    private suspend fun didRequest(signer: Party, responseUri: String = "$rp/callback", trustChain: List<String>? = null): RawAuthorizationRequest {
        val did = DidKeys.didKeyJwkJcs(signer.key.publicKey as org.multipaz.crypto.EcPublicKey)
        return plainRequest(signer, "decentralized_identifier:$did", buildJsonObject {
            put("kid", DidKeys.verificationMethod(did))
            trustChain?.let { c -> put("trust_chain", JsonArray(c.map { JsonPrimitive(it) })) }
        }, responseUri)
    }

    @Test
    fun aDidVerifierWhoseKeyTheFederationListsIsTrustedThroughIt() = runBlocking<Unit> {
        val f = Federation().build()
        val v = validator(f.http(), listOf(f.anchor())).validate(didRequest(f.requestKey)).verifier
        assertEquals(TrustTier.T2, v.trust.tier)
        assertTrue(TrustLabel.OPENID_FEDERATION in v.trust.labels)
        assertTrue(TrustLabel.UNKNOWN_ANCHOR !in v.trust.labels)
        assertEquals("Federated Verifier", v.displayName)
        // The chain in the request itself needs no network.
        val offline = validator(f.http(online = false), listOf(f.anchor())).validate(didRequest(f.requestKey, trustChain = f.chain)).verifier
        assertEquals(TrustTier.T2, offline.trust.tier)

        // Another key, another host, no anchor or a chain that does not hold: the request stays as unknown as it was.
        val stranger = party("stranger")
        assertEquals(TrustTier.T3, validator(f.http(), listOf(f.anchor())).validate(didRequest(stranger)).verifier.trust.tier)
        assertEquals(TrustTier.T3, validator(f.http(), listOf(f.anchor())).validate(didRequest(stranger, trustChain = f.chain)).verifier.trust.tier)
        assertEquals(TrustTier.T3, validator(f.http(), listOf(f.anchor())).validate(didRequest(f.requestKey, "https://elsewhere.example/cb")).verifier.trust.tier)
        assertEquals(TrustTier.T3, validator(f.http(), emptyList()).validate(didRequest(f.requestKey)).verifier.trust.tier)
        val otherKeys = party("ta-1").jwks
        assertEquals(TrustTier.T3, validator(f.http(), listOf(f.anchor(keys = otherKeys))).validate(didRequest(f.requestKey)).verifier.trust.tier)
    }

    @Test
    fun aDidVerifiersKeysMayBePublishedByReference() = runBlocking<Unit> {
        val f = Federation().build()
        suspend fun publish(member: String, uri: String) {
            f.served["$rp/.well-known/openid-federation"] = statement(f.rpKey, buildJsonObject {
                put("iss", rp); put("sub", rp); put("iat", now); put("exp", now + 3600)
                put("jwks", f.rpKey.jwks)
                putJsonArray("authority_hints") { add(ia) }
                putJsonObject("metadata") { putJsonObject("openid_credential_verifier") {
                    putJsonArray("response_types") { add("vp_token") }
                    put(member, uri)
                } }
            })
        }
        suspend fun tier() = validator(f.http(), listOf(f.anchor())).validate(didRequest(f.requestKey)).verifier.trust.tier
        publish("jwks_uri", "$rp/jwks.json")
        assertEquals(TrustTier.T3, tier(), "keys that cannot be fetched prove nothing")
        f.served["$rp/jwks.json"] = f.requestKey.jwks.toString()
        assertEquals(TrustTier.T2, tier())
        publish("signed_jwks_uri", "$rp/jwks.jwt")
        val header = buildJsonObject { put("alg", "ES256"); put("typ", "jwk-set+jwt"); put("kid", f.rpKey.kid) }
        val set = JsonObject(f.requestKey.jwks + mapOf("iss" to JsonPrimitive(rp), "sub" to JsonPrimitive(rp)))
        f.served["$rp/jwks.jwt"] = signJws(header, set, f.rpKey.key)
        assertEquals(TrustTier.T2, tier())
        f.served["$rp/jwks.jwt"] = signJws(header, set, f.requestKey.key)
        assertEquals(TrustTier.T3, tier(), "a key set no federation key signed")
        // A key for encryption does not authenticate a request.
        publish("jwks_uri", "$rp/jwks.json")
        f.served["$rp/jwks.json"] = buildJsonObject { putJsonArray("keys") { f.requestKey.jwks["keys"]!!.jsonArray.forEach { add(JsonObject((it as JsonObject) + ("use" to JsonPrimitive("enc")))) } } }.toString()
        assertEquals(TrustTier.T3, tier())
    }

    @Test
    fun anX509VerifierIsTrustedByItsKeyAndNamedByTheFederation() = runBlocking<Unit> {
        val f = Federation().build()
        val start = Clock.System.now()
        // The certificate claims a name of its own, which nobody vouches for.
        val certificate = org.multipaz.crypto.X509Cert.Builder(
            publicKey = f.requestKey.key.publicKey, signingKey = f.requestKey.key,
            serialNumber = org.multipaz.asn1.ASN1Integer.fromRandom(numBits = 64),
            subject = org.multipaz.crypto.X500Name.fromName("CN=rp.example,O=Somebody Important"),
            issuer = org.multipaz.crypto.X500Name.fromName("CN=rp.example,O=Somebody Important"),
            validFrom = start - 1.hours, validUntil = start + 24.hours,
        ).build()
        val hash = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(certificate.encoded.toByteArray()))
        val request = plainRequest(f.requestKey, "x509_hash:$hash", buildJsonObject {
            putJsonArray("x5c") { add(java.util.Base64.getEncoder().encodeToString(certificate.encoded.toByteArray())) }
        })
        val v = validator(f.http(), listOf(f.anchor())).validate(request).verifier
        assertEquals(TrustTier.T2, v.trust.tier)
        assertEquals("Federated Verifier", v.displayName)
        val unknown = validator(f.http(), emptyList()).validate(request).verifier
        assertEquals(TrustTier.T3, unknown.trust.tier)
        assertEquals("Somebody Important", unknown.displayName)

        // A policy that refuses unknown certificates asks the federation first, for 1.0 and for earlier requests.
        val strict = PresentationPolicy(allowUnanchoredX509 = false)
        for (anchors in listOf(listOf(f.anchor()), emptyList())) {
            val http = f.http()
            val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
            val federation = FederationResolver(http, { anchors })
            val standard = suspend { RequestValidator(registry, DidResolver(http), strict, false, federation = federation).validate(request).verifier }
            val legacy = suspend { LegacyRequestValidator(http, registry, DidResolver(http), DidTrust.NONE, strict, false, emptyList(), federation).validate(request).verifier }
            for (validate in listOf(standard, legacy)) {
                if (anchors.isNotEmpty()) assertEquals(TrustTier.T2, validate().trust.tier)
                else assertEquals("access_denied", assertFailsWith<RequestValidationException> { validate() }.code)
            }
        }
    }

    @Test
    fun aTrustAnchorIsResolvedByItsOwnConfiguration() = runBlocking<Unit> {
        val f = Federation().build()
        f.served["$ta/.well-known/openid-federation"] = statement(f.taKey, buildJsonObject {
            put("iss", ta); put("sub", ta); put("iat", now); put("exp", now + 3600)
            put("jwks", f.taKey.jwks)
            putJsonObject("metadata") { putJsonObject("diw_wallet_server") { put("signing_root_sha256", "ab") } }
        })
        val r = FederationResolver(f.http(), { listOf(f.anchor()) }).resolve(ta, "diw_wallet_server")
        assertEquals(listOf(ta), r.path)
        assertEquals("ab", r.metadata["signing_root_sha256"]!!.jsonPrimitive.content)
        assertEquals(TrustTier.T2, r.trust.tier)
        // Only by a key the user confirmed: the configuration's own keys prove nothing.
        val other = party("ta-1").jwks
        assertFailsWith<ProtocolException> { FederationResolver(f.http(), { listOf(f.anchor(keys = other)) }).resolve(ta, "diw_wallet_server") }
    }

    @Test
    fun anAnchorsNextKeyIsKeptOnceItsConfirmedKeySignsForIt() = runBlocking<Unit> {
        val f = Federation().build()
        val anchors = FederationAnchors(EphemeralStorage())
        anchors.put(f.anchor())
        fun resolver() = FederationResolver(f.http(), { anchors.all() }, onAnchorKeys = { anchors.updateKeys(it) })
        suspend fun configuration(signer: Party, keys: List<Party>) = statement(signer, buildJsonObject {
            put("iss", ta); put("sub", ta); put("iat", now); put("exp", now + 3600)
            putJsonObject("jwks") { putJsonArray("keys") { keys.forEach { k -> k.jwks["keys"]!!.jsonArray.forEach { add(it) } } } }
            putJsonObject("metadata") { putJsonObject("federation_entity") { put("federation_fetch_endpoint", "$ta/fetch") } }
        })
        suspend fun aboutIa(signer: Party) = statement(signer, buildJsonObject {
            put("iss", ta); put("sub", ia); put("iat", now); put("exp", now + 3600); put("jwks", f.iaKey.jwks)
        })
        val next = party("ta-2")
        val url = "$ta/.well-known/openid-federation"

        // A configuration signed by a key nobody confirmed changes nothing, even though the statement still holds.
        f.served[url] = configuration(next, listOf(next))
        resolver().resolve(rp, FederationResolver.VERIFIER)
        assertEquals(listOf("ta-1"), anchors.all().single().keys.map { it["kid"]!!.jsonPrimitive.content })

        // The anchor may announce the next key with the old one and already sign its statements with the next.
        f.served[url] = configuration(f.taKey, listOf(f.taKey, next))
        f.served["$ta/fetch?sub=https%3A%2F%2Fia.example"] = aboutIa(next)
        assertEquals(TrustTier.T2, FederationResolver(f.http(), { listOf(f.anchor()) }).resolve(rp, FederationResolver.VERIFIER).trust.tier)
        f.served["$ta/fetch?sub=https%3A%2F%2Fia.example"] = aboutIa(f.taKey)

        // The old key announces the next one, then the next one signs and the old one is withdrawn.
        f.served[url] = configuration(f.taKey, listOf(f.taKey, next))
        resolver().resolve(rp, FederationResolver.VERIFIER)
        assertEquals(listOf("ta-1", "ta-2"), anchors.all().single().keys.map { it["kid"]!!.jsonPrimitive.content })
        assertEquals("Test Anchor", anchors.all().single().name)
        f.served[url] = configuration(next, listOf(next))
        f.served["$ta/fetch?sub=https%3A%2F%2Fia.example"] = aboutIa(next)
        assertEquals(TrustTier.T2, resolver().resolve(rp, FederationResolver.VERIFIER).trust.tier)
        assertEquals(listOf("ta-2"), anchors.all().single().keys.map { it["kid"]!!.jsonPrimitive.content })
        // The configuration at the end of a chain a party hands over adds keys the same way, but an older one drops none.
        val offline = FederationAnchors(EphemeralStorage()).apply { put(f.anchor()) }
        fun offlineResolver() = FederationResolver(f.http(online = false), { offline.all() }, onAnchorKeys = { offline.updateKeys(it) })
        suspend fun offlineKids() = offline.all().single().keys.map { it["kid"]!!.jsonPrimitive.content }
        val chain = listOf(f.chain[0], f.chain[1])
        offlineResolver().resolveChain(chain + aboutIa(f.taKey) + configuration(next, listOf(next)), FederationResolver.VERIFIER)
        assertEquals(listOf("ta-1"), offlineKids())
        offlineResolver().resolveChain(chain + aboutIa(next) + configuration(f.taKey, listOf(f.taKey, next)), FederationResolver.VERIFIER)
        assertEquals(listOf("ta-1", "ta-2"), offlineKids())
        offlineResolver().resolveChain(chain + aboutIa(f.taKey) + configuration(f.taKey, listOf(f.taKey)), FederationResolver.VERIFIER)
        assertEquals(listOf("ta-1", "ta-2"), offlineKids())

        // A wallet that slept through the overlap has to confirm the anchor again.
        assertFailsWith<ProtocolException> { FederationResolver(f.http(), { listOf(f.anchor()) }).resolve(rp, FederationResolver.VERIFIER) }
    }

    @Test
    fun aFederatedVerifiersMetadataReplacesClientMetadata() = runBlocking<Unit> {
        val f = Federation().build()
        val encryption = party("enc").let { p -> JsonObject((p.jwks["keys"]!!.jsonArray.single() as JsonObject) + mapOf("use" to JsonPrimitive("enc"), "alg" to JsonPrimitive("ECDH-ES"))) }
        val ignored = party("ignored").jwks
        suspend fun configured(withEncryption: Boolean) = statement(f.rpKey, buildJsonObject {
            put("iss", rp); put("sub", rp); put("iat", now); put("exp", now + 3600)
            put("jwks", f.rpKey.jwks)
            putJsonArray("authority_hints") { add(ia) }
            putJsonObject("metadata") { putJsonObject("openid_credential_verifier") {
                putJsonArray("response_types") { add("vp_token") }
                putJsonObject("jwks") { putJsonArray("keys") { if (withEncryption) add(encryption); f.requestKey.jwks["keys"]!!.jsonArray.forEach { add(it) } } }
            } }
        })
        val plain = request(f)
        val payload = JsonObject(plain.params + mapOf(
            "response_mode" to JsonPrimitive("direct_post.jwt"),
            "client_metadata" to buildJsonObject { put("jwks", ignored) },
        ))
        val compact = signJws(buildJsonObject { put("alg", "ES256"); put("typ", "oauth-authz-req+jwt"); put("kid", f.requestKey.kid) }, payload, f.requestKey.key)
        val encrypted = RawAuthorizationRequest(RequestChannel.URI, plain.outer, Jws.parse(compact), payload, null, null)
        f.served["$rp/.well-known/openid-federation"] = configured(true)
        val v = validator(f.http(), listOf(f.anchor())).validate(encrypted)
        assertEquals(listOf("enc", "rp-request"), (v.clientMetadata!!["jwks"] as JsonObject)["keys"]!!.jsonArray.map { (it as JsonObject)["kid"]!!.jsonPrimitive.content })
    }

    @Test
    fun policiesThatContradictEachOtherFail() {
        val a = buildJsonObject { putJsonObject("client_name") { put("value", "A") } }
        val b = buildJsonObject { putJsonObject("client_name") { put("value", "B") } }
        assertFailsWith<ProtocolException> { MetadataPolicy.merge(a, b, emptySet()) }
        val oneOf = buildJsonObject { putJsonObject("alg") { putJsonArray("one_of") { add("ES256") } } }
        val other = buildJsonObject { putJsonObject("alg") { putJsonArray("one_of") { add("RS256") } } }
        assertFailsWith<ProtocolException> { MetadataPolicy.merge(oneOf, other, emptySet()) }
        val essential = buildJsonObject { putJsonObject("jwks") { put("essential", true) } }
        assertFailsWith<ProtocolException> { MetadataPolicy.apply(MetadataPolicy.merge(JsonObject(emptyMap()), essential, emptySet()), JsonObject(emptyMap())) }
        val crit = buildJsonObject { putJsonObject("alg") { put("regexp", "^ES") } }
        assertFailsWith<ProtocolException> { MetadataPolicy.merge(JsonObject(emptyMap()), crit, setOf("regexp")) }
        assertEquals(JsonObject(emptyMap()), MetadataPolicy.merge(JsonObject(emptyMap()), crit, emptySet())["alg"])
    }
}
