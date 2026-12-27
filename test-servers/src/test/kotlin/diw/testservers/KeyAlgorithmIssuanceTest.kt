package diw.testservers

import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.holder.keyAlgorithm
import diw.wallet.core.oid4vci.CredentialConfiguration
import diw.wallet.core.oid4vci.CredentialDomains
import diw.wallet.core.oid4vci.IssuanceResult
import diw.wallet.core.oid4vci.IssuanceSession
import diw.wallet.core.oid4vci.KeyAlgorithmChoice
import diw.wallet.core.oid4vci.KeyRequest
import diw.wallet.core.oid4vci.Oid4vciClient
import diw.wallet.core.oid4vci.PublicClientWalletProvider
import diw.wallet.core.oid4vci.issuanceRecord
import diw.wallet.core.oid4vp.PresentationOutcome
import diw.wallet.core.oid4vp.ext.CredentialFamily
import diw.wallet.core.oid4vp.ext.WalletCredential
import diw.wallet.core.util.DiwJson
import diw.wallet.core.util.ProtocolException
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.credential.Credential
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.util.fromBase64Url
import java.net.ServerSocket
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Issuers that accept several device key algorithms: what the holder can choose, and what is received and presented. */
class KeyAlgorithmIssuanceTest {
    private companion object {
        const val MDL_QUERY =
            """{"credentials":[{"id":"mdl","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":["org.iso.18013.5.1","given_name"]}]}]}"""
    }

    private val port = ServerSocket(0).use { it.localPort }
    private val base = "http://localhost:$port"
    private lateinit var servers: TestServers
    private var server: io.ktor.server.engine.EmbeddedServer<*, *>? = null

    private suspend fun start(options: IssuerOptions = IssuerOptions()): WalletFixture {
        servers = TestServers(base, TestPki.create(), options).init()
        server = servers.start(port, wait = false)
        return WalletFixture().init(servers.pki)
    }

    @AfterTest
    fun stop() {
        server?.stop(100, 500)
    }

    private fun client(w: WalletFixture) =
        Oid4vciClient(w.httpClient, w.trust, w.env, PublicClientWalletProvider("diw-wallet-test"), w.documentStore)

    private suspend fun Oid4vciClient.session(config: String): IssuanceSession {
        val text = servers.httpClient.post("$base/issuer/offers") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject {
                putJsonArray("configuration_ids") { add(config) }
                put("grant", "pre-authorized")
            }.toString())
        }.bodyAsText()
        return startFromOffer(DiwJson.parseToJsonElement(text).jsonObject["offer_uri"]!!.jsonPrimitive.content)
            .also { authorizePreAuthorized(it, null) }
    }

    private fun keys(w: WalletFixture, algorithm: KeyAlgorithm, count: Int = 1) = KeyRequest(
        secureArea = w.secureArea,
        createKeySettings = { SoftwareCreateKeySettings.Builder().setAlgorithm(algorithm.keyAlgorithm).build() },
        count = count, keyStorage = "software", algorithm = algorithm,
    )

    private suspend fun issue(w: WalletFixture, config: String, vararg algorithms: KeyAlgorithm): IssuanceResult.Issued {
        val c = client(w)
        val session = c.session(config)
        return assertIs<IssuanceResult.Issued>(c.issue(session, config, algorithms.map { keys(w, it) }))
    }

    private suspend fun algorithms(credentials: List<Credential>) = credentials.map { it.keyAlgorithm() }

    /** Answers a DC API request from a verifier that takes KB-JWTs signed with [kbAlgorithms] and returns the alg used. */
    private suspend fun presentPid(w: WalletFixture, kbAlgorithms: List<String>): String {
        val data = buildJsonObject {
            put("response_type", "vp_token"); put("response_mode", "dc_api"); put("nonce", "n-1")
            put("dcql_query", DiwJson.parseToJsonElement(
                """{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["${EUPersonalID.EUPID_VCT}"]},"claims":[{"path":["family_name"]}]}]}"""))
            putJsonObject("client_metadata") {
                putJsonObject("vp_formats_supported") {
                    putJsonObject("dc+sd-jwt") {
                        putJsonArray("sd-jwt_alg_values") { add("ES256") }
                        putJsonArray("kb-jwt_alg_values") { kbAlgorithms.forEach { add(it) } }
                    }
                }
            }
        }
        val request = w.holder.resolveDcApi("openid4vp-v1-unsigned", data, "https://rp.example")
        val outcome = assertIs<PresentationOutcome.DcApi>(w.holder.respondDefault(w.holder.prepare(request)))
        val presentation = outcome.data["vp_token"]!!.jsonObject["pid"]!!.jsonArray[0].jsonPrimitive.content
        val header = presentation.substringAfterLast('~').substringBefore('.').fromBase64Url().decodeToString()
        return DiwJson.parseToJsonElement(header).jsonObject["alg"]!!.jsonPrimitive.content
    }

    /** Presents to the test verifier and returns its verdict. */
    private suspend fun verify(w: WalletFixture, dcql: String? = null): String {
        val created = DiwJson.parseToJsonElement(servers.httpClient.post("$base/verifier/sessions") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject {
                put("client_id_prefix", "x509_san_dns")
                dcql?.let { put("dcql_query", DiwJson.parseToJsonElement(it)) }
            }.toString())
        }.bodyAsText()).jsonObject
        assertIs<PresentationOutcome.Posted>(w.holder.respondDefault(w.holder.prepare(w.holder.resolveUri(created["uri"]!!.jsonPrimitive.content))))
        val result = servers.httpClient.get("$base/verifier/sessions/${created["id"]!!.jsonPrimitive.content}").bodyAsText()
        return DiwJson.parseToJsonElement(result).jsonObject["status"]!!.jsonPrimitive.content.also { if (it != "passed") println(result) }
    }

    @Test
    fun optionsShowDefaultAndUnsupportedAlgorithms() = runBlocking<Unit> {
        val w = start()
        val session = client(w).session("pid_sd_jwt_multi_alg")
        val config = session.offeredConfigurations.single()
        val options = session.keyAlgorithms(config)
        assertEquals(KeyAlgorithmChoice.LISTED, options.choice)
        assertEquals(listOf(KeyAlgorithm.ES256, KeyAlgorithm.ES384, KeyAlgorithm.EDDSA, KeyAlgorithm.ML_DSA_65), options.usable)
        assertEquals(KeyAlgorithm.ES256, options.default)
        assertEquals(listOf("ML-DSA-65-ES256"), options.unusable)
        assertEquals(3, options.maxAlgorithms)
        assertEquals(listOf(KeyAlgorithm.ES256), session.chosenKeyAlgorithms(config))
        session.chooseKeyAlgorithms(config, setOf(KeyAlgorithm.EDDSA, KeyAlgorithm.ES256))
        assertEquals(listOf(KeyAlgorithm.ES256, KeyAlgorithm.EDDSA), session.chosenKeyAlgorithms(config))
        assertFailsWith<IllegalArgumentException> { session.chooseKeyAlgorithms(config, setOf(KeyAlgorithm.ES512)) }
        assertFailsWith<IllegalArgumentException> { session.chooseKeyAlgorithms(config, emptySet()) }
    }

    @Test
    fun oneCardHoldsCopiesOfSeveralAlgorithms() = runBlocking<Unit> {
        val w = start()
        val r = issue(w, "pid_sd_jwt_multi_alg", KeyAlgorithm.ES256, KeyAlgorithm.ES384, KeyAlgorithm.EDDSA)
        assertEquals(1, w.documentStore.listDocumentIds().size)
        assertEquals(setOf<KeyAlgorithm?>(KeyAlgorithm.ES256, KeyAlgorithm.ES384, KeyAlgorithm.EDDSA), algorithms(r.credentials).toSet())
        assertEquals(mapOf("ES256" to "software", "ES384" to "software", "EdDSA" to "software"), r.document.issuanceRecord!!.keyAlgorithms)
        // The copy the verifier accepts is used, P-256 when it takes several or none of those held.
        assertEquals("ES256", presentPid(w, listOf("EdDSA", "ES384", "ES256")))
        assertEquals("ES384", presentPid(w, listOf("ES384")))
        assertEquals("EdDSA", presentPid(w, listOf("EdDSA")))
        assertEquals("Ed25519", presentPid(w, listOf("Ed25519")))
        assertEquals("ES256", presentPid(w, listOf("ES512")))
        assertEquals("passed", verify(w))
    }

    @Test
    fun everyAlgorithmPassesTheVerifier() = runBlocking<Unit> {
        val w = start()
        for (a in listOf(KeyAlgorithm.ES384, KeyAlgorithm.EDDSA, KeyAlgorithm.ML_DSA_65)) {
            for (config in listOf("pid_sd_jwt_multi_alg", "mdl_mdoc_multi_alg")) {
                val r = issue(w, config, a)
                assertEquals(listOf<KeyAlgorithm?>(a), algorithms(r.credentials))
                assertTrue(r.credentials.all { it.domain in listOf(CredentialDomains.SD_JWT_OTHER_ALG, CredentialDomains.MDOC_OTHER_ALG) })
                val dcql = if (config.startsWith("pid")) null else MDL_QUERY
                assertEquals("passed", verify(w, dcql), "$config with $a")
                w.documentStore.deleteDocument(r.document.identifier)
            }
        }
    }

    /** Such an issuer could not be used before: the wallet always made P-256 keys. */
    @Test
    fun issuerWithoutEs256GetsAnotherAlgorithmByDefault() = runBlocking<Unit> {
        val w = start()
        val c = client(w)
        val session = c.session("pid_sd_jwt_es384")
        val config = session.offeredConfigurations.single()
        assertEquals(KeyAlgorithm.ES384, session.keyAlgorithms(config).default)
        val e = assertFailsWith<ProtocolException> { c.issue(session, config.id, keys(w, KeyAlgorithm.ES256)) }
        assertEquals("unsupported_proof_alg", e.code)
        assertTrue(w.documentStore.listDocumentIds().isEmpty())
        val r = assertIs<IssuanceResult.Issued>(c.issue(session, config.id, session.chosenKeyAlgorithms(config).map { keys(w, it, 3) }))
        assertEquals(List<KeyAlgorithm?>(3) { KeyAlgorithm.ES384 }, algorithms(r.credentials))
        assertEquals("passed", verify(w))
    }

    @Test
    fun issuerWithoutBatchAllowsOneAlgorithm() = runBlocking<Unit> {
        val w = start(IssuerOptions(batchSize = 1))
        val c = client(w)
        val session = c.session("pid_sd_jwt_multi_alg")
        val config = session.offeredConfigurations.single()
        assertEquals(1, session.keyAlgorithms(config).maxAlgorithms)
        assertFailsWith<IllegalArgumentException> { session.chooseKeyAlgorithms(config, setOf(KeyAlgorithm.ES256, KeyAlgorithm.ES384)) }
        val e = assertFailsWith<ProtocolException> { c.issue(session, config.id, listOf(keys(w, KeyAlgorithm.ES256), keys(w, KeyAlgorithm.ES384))) }
        assertEquals("invalid_request", e.code)
        session.chooseKeyAlgorithms(config, setOf(KeyAlgorithm.EDDSA))
        val r = assertIs<IssuanceResult.Issued>(c.issue(session, config.id, session.chosenKeyAlgorithms(config).map { keys(w, it, 3) }))
        assertEquals(listOf<KeyAlgorithm?>(KeyAlgorithm.EDDSA), algorithms(r.credentials))
    }

    @Test
    fun issuerWithNoUsableAlgorithmIsRecognised() = runBlocking<Unit> {
        val w = start()
        val session = client(w).session("pid_sd_jwt_composite")
        val options = session.keyAlgorithms(session.offeredConfigurations.single())
        assertFalse(options.possible)
        assertNull(options.default)
        assertEquals(listOf("ML-DSA-65-ES256"), options.unusable)
    }

    /**
     * Post-quantum from issuer to verifier: the root, the document signer and the device key all use ML-DSA. Such an
     * issuer takes nothing else, so ML-DSA is the default without a choice.
     */
    @Test
    fun postQuantumCredentialsAreIssuedAndVerified() = runBlocking<Unit> {
        val w = start()
        for (config in listOf("pid_sd_jwt_ml_dsa", "mdl_mdoc_ml_dsa")) {
            val c = client(w)
            val session = c.session(config)
            val offered = session.offeredConfigurations.single()
            assertEquals(listOf(KeyAlgorithm.ML_DSA_65), session.chosenKeyAlgorithms(offered))
            val r = assertIs<IssuanceResult.Issued>(c.issue(session, config, session.chosenKeyAlgorithms(offered).map { keys(w, it) }))
            assertEquals("DIW TEST ML-DSA IACA", r.document.issuanceRecord!!.anchorName)
            assertEquals(listOf<KeyAlgorithm?>(KeyAlgorithm.ML_DSA_65), algorithms(r.credentials))
            val dcql = if (config.startsWith("pid")) null else MDL_QUERY
            assertEquals("passed", verify(w, dcql), config)
            if (config.startsWith("pid")) assertEquals("ML-DSA-65", presentPid(w, listOf("ML-DSA-65")))
            w.documentStore.deleteDocument(r.document.identifier)
        }
    }

    /** One card for both worlds: a classical copy for today's verifiers, a post-quantum one for those that ask for it. */
    @Test
    fun oneCardServesClassicalAndPostQuantumVerifiers() = runBlocking<Unit> {
        val w = start()
        issue(w, "pid_sd_jwt_multi_alg", KeyAlgorithm.ES256, KeyAlgorithm.ML_DSA_65)
        assertEquals("ES256", presentPid(w, listOf("ES256")))
        assertEquals("ES256", presentPid(w, listOf("ML-DSA-65", "ES256")))
        assertEquals("ML-DSA-65", presentPid(w, listOf("ML-DSA-65")))
        assertEquals("passed", verify(w))
    }

    /** A small batch still covers every algorithm: keys are taken from the requests in turn. */
    @Test
    fun batchIsSharedBetweenAlgorithms() = runBlocking<Unit> {
        val w = start(IssuerOptions(batchSize = 3))
        val c = client(w)
        val session = c.session("pid_sd_jwt_multi_alg")
        val r = assertIs<IssuanceResult.Issued>(c.issue(session, "pid_sd_jwt_multi_alg", listOf(keys(w, KeyAlgorithm.ES256, 3), keys(w, KeyAlgorithm.ES384, 3))))
        assertEquals(mapOf<KeyAlgorithm?, Int>(KeyAlgorithm.ES256 to 2, KeyAlgorithm.ES384 to 1), algorithms(r.credentials).groupingBy { it }.eachCount())
    }

    /** The extended engine (Presentation Exchange, W3C formats, profiles) also picks a copy the verifier accepts. */
    @Test
    fun extendedEnginePicksAnAcceptedCopy() = runBlocking<Unit> {
        val w = start()
        issue(w, "pid_sd_jwt_multi_alg", KeyAlgorithm.ES256, KeyAlgorithm.ES384, KeyAlgorithm.EDDSA)
        suspend fun picked(metadata: String?) = WalletCredential.load(
            w.documentStore, verifierMetadata = metadata?.let { DiwJson.parseToJsonElement(it) as JsonObject },
        ).single().credential.keyAlgorithm()
        assertEquals(KeyAlgorithm.ES256, picked(null))
        assertEquals(KeyAlgorithm.ES384, picked("""{"vp_formats_supported":{"dc+sd-jwt":{"kb-jwt_alg_values":["ES384","EdDSA"]}}}"""))
        assertEquals(KeyAlgorithm.EDDSA, picked("""{"vp_formats":{"vc+sd-jwt":{"kb-jwt_alg_values":["EdDSA"]}}}"""))
        assertEquals(KeyAlgorithm.ES256, picked("""{"vp_formats":{"mso_mdoc":{"alg":["EdDSA"]}}}"""))
    }

    /** A verifier may limit the issuer's signature (jwt_vc) and the holder's (jwt_vp) separately; only the latter is ours. */
    @Test
    fun holderAlgorithmsComeFromThePresentationFormat() = runBlocking<Unit> {
        val w = start()
        issue(w, "pid_sd_jwt_multi_alg", KeyAlgorithm.ES256)
        val held = WalletCredential.load(w.documentStore).single()
        fun listed(family: CredentialFamily, formats: String) =
            WalletCredential(held.document, held.credential, family, held.json, null, emptyList(), null, null, null, null, null)
                .holderAlgorithms(DiwJson.parseToJsonElement(formats).jsonObject)
        val split = """{"vp_formats":{"jwt_vc":{"alg":["ES256"]},"jwt_vp":{"alg":["EdDSA"]},"ldp_vc":{"alg":["ES256"]}}}"""
        assertEquals(listOf("EdDSA"), listed(CredentialFamily.W3C_JWT, split))
        assertEquals(listOf("EdDSA"), listed(CredentialFamily.W3C_SD_JWT, split))
        // One entry for both, as OpenID4VP 1.0 has it; and nothing listed for the format.
        assertEquals(listOf("ES384"), listed(CredentialFamily.W3C_JWT, """{"vp_formats_supported":{"jwt_vc_json":{"alg_values":["ES384"]}}}"""))
        assertNull(listed(CredentialFamily.MDOC, split))
    }

    /** The extended engine also writes the name the verifier listed, not only a key that fits it. */
    @Test
    fun extendedEngineUsesTheListedName() = runBlocking<Unit> {
        val w = start()
        issue(w, "pid_sd_jwt_multi_alg", KeyAlgorithm.ES256, KeyAlgorithm.EDDSA, KeyAlgorithm.ML_DSA_65)
        val received = java.util.concurrent.LinkedBlockingQueue<String>()
        val verifier = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        verifier.createContext("/response") { x ->
            received += x.requestBody.readBytes().decodeToString()
            x.sendResponseHeaders(200, 2); x.responseBody.use { it.write("{}".encodeToByteArray()) }
        }
        verifier.start()
        try {
            suspend fun alg(listed: String): String {
                val uri = "http://localhost:${verifier.address.port}/response"
                val definition = """{"id":"pid","input_descriptors":[{"id":"pid","format":{"vc+sd-jwt":{}},"constraints":{"fields":[{"path":["$.family_name"]}]}}]}"""
                val request = io.ktor.http.URLBuilder("openid4vp://").apply {
                    mapOf(
                        "client_id" to "redirect_uri:$uri", "response_type" to "vp_token", "response_mode" to "direct_post",
                        "response_uri" to uri, "nonce" to "n-0S6_WzA2Mj", "state" to "s1", "presentation_definition" to definition,
                        "client_metadata" to """{"vp_formats":{"vc+sd-jwt":{"kb-jwt_alg_values":["$listed"]}}}""",
                    ).forEach { (k, v) -> parameters.append(k, v) }
                }.buildString()
                assertIs<PresentationOutcome.Posted>(w.holder.respondDefault(w.holder.prepare(w.holder.resolveUri(request))))
                val token = io.ktor.http.parseQueryString(received.take())["vp_token"]!!
                val header = token.substringAfterLast('~').substringBefore('.').fromBase64Url().decodeToString()
                return DiwJson.parseToJsonElement(header).jsonObject["alg"]!!.jsonPrimitive.content
            }
            for (name in listOf("ES256", "EdDSA", "Ed25519", "ML-DSA-65")) assertEquals(name, alg(name))
        } finally {
            verifier.stop(0)
        }
    }

    @Test
    fun listsAreReadPerProofType() = runBlocking<Unit> {
        val w = start()
        val session = client(w).session("pid_sd_jwt")
        fun options(json: String) = session.keyAlgorithms(CredentialConfiguration.parse("c", DiwJson.parseToJsonElement(json).jsonObject))
        fun proof(type: String, algs: String) =
            """{"format":"mso_mdoc","doctype":"d","cryptographic_binding_methods_supported":["cose_key"],"proof_types_supported":{"$type":{"proof_signing_alg_values_supported":$algs}}}"""

        // COSE numbers of a cwt proof, including the fully specified ones of RFC 9864.
        assertEquals(listOf(KeyAlgorithm.ES256, KeyAlgorithm.ES384, KeyAlgorithm.EDDSA), options(proof("cwt", "[-51,-9,-8,-257]")).usable)
        assertEquals(listOf("-257"), options(proof("cwt", "[-51,-9,-8,-257]")).unusable)
        assertEquals("ESP256", KeyAlgorithm.ES256.coseAlgorithm(listOf("-9")).name)
        assertEquals("ES256", KeyAlgorithm.ES256.coseAlgorithm(listOf("-9", "-7")).name)
        assertEquals("Ed25519", KeyAlgorithm.EDDSA.joseHeader(listOf("Ed25519")))
        assertEquals("EdDSA", KeyAlgorithm.EDDSA.joseHeader(emptyList()))
        // ESP384 is a COSE name: a list that uses it for JWTs is understood, and answered with the JOSE name ES384.
        assertTrue(KeyAlgorithm.ES384.matches("ESP384"))
        assertEquals("ES384", KeyAlgorithm.ES384.joseHeader(listOf("ESP256", "ESP384")))
        assertEquals("ML-DSA-65", KeyAlgorithm.ML_DSA_65.joseHeader(listOf("ML-DSA-65")))
        assertEquals(listOf(KeyAlgorithm.ML_DSA_65, KeyAlgorithm.ML_DSA_87, KeyAlgorithm.ML_DSA_44), options(proof("cwt", "[-48,-49,-50]")).usable)
        // Data Integrity proofs are listed by cryptosuite; there is none for P-521 or ML-DSA here.
        assertEquals(listOf(KeyAlgorithm.ES256, KeyAlgorithm.ES384), options(proof("di_vp", """["ecdsa-jcs-2019","ES512","ML-DSA-65"]""")).usable)
        assertEquals(listOf(KeyAlgorithm.EDDSA), options(proof("di_vp", """["eddsa-jcs-2022"]""")).usable)
        // An attestation proof lists the attestation's algorithms, not the device key's.
        assertEquals(KeyAlgorithmChoice.ATTESTATION_PROOF, options(proof("attestation", """["ES384"]""")).choice)
        assertEquals(KeyAlgorithm.ES256, options(proof("attestation", """["ES384"]""")).default)
        assertEquals(KeyAlgorithmChoice.NOT_LISTED, options(proof("jwt", "[]")).choice)
        assertEquals(KeyAlgorithmChoice.NO_KEY, options("""{"format":"dc+sd-jwt","vct":"v"}""").choice)
    }
}
