package diw.wallet.app

import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.dp
import diw.testservers.TestPki
import diw.testservers.TestServers
import diw.wallet.app.desktop.PinValueCipher
import diw.wallet.app.res.Res
import diw.wallet.app.res.msg_operation_cancelled
import diw.wallet.app.res.msg_user_cancelled
import diw.wallet.core.document.sign.SignatureLevel
import diw.wallet.core.profile.bonds.BondsCredentialSource
import diw.wallet.core.holder.KeyAlgorithm
import diw.wallet.core.holder.keyAlgorithm
import diw.wallet.core.oid4vci.IssuanceResult
import diw.wallet.core.oid4vci.issuanceRecord
import diw.wallet.core.util.str
import kotlinx.io.bytestring.decodeToString
import diw.wallet.core.oid4vp.PresentationOutcome
import diw.wallet.core.storage.EncryptedStorage
import diw.wallet.core.trust.TrustTier
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.util.DiwJson
import androidx.compose.foundation.layout.fillMaxSize
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.util.toBase64Url
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.storage.Storage
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.storage.StorageTableSpec
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

/** Drives the shared WalletModel (the code behind both the Android and desktop UI) against the DIW test servers. */
class WalletModelE2eTest {
    private val port = ServerSocket(0).use { it.localPort }
    private val base = "http://localhost:$port"
    private lateinit var servers: TestServers
    private var server: io.ktor.server.engine.EmbeddedServer<*, *>? = null
    private val http = HttpClient(Java) { followRedirects = false }
    private val pin = "246810"

    /** Every wallet in a test shares one in-memory Bluetooth link, so a holder and a verifier can meet on it. */
    private val link = LoopbackBondsLink()

    /** Software-only platform; the browser step follows the issuer's auto-approve redirect and feeds it back like a deep link. */
    private inner class TestPlatform(
        val storage: Storage,
        val proxied: Boolean = false,
        /** Replaces the network, for hosts the local test servers cannot stand in for (https did:web). */
        val client: (() -> HttpClient)? = null,
        override val platformName: String = "test",
        /** No local network: the zkTLS verifier is reachable through a relay only. */
        val noLan: Boolean = false,
        /** Replaces the zkPassport verifier, so its sessions can be driven without zkPassport's services. */
        val zkPassport: diw.wallet.core.zkpassport.ZkPassportVerifier? = null,
        /** Replaces the zkPassport holder, so answers can be driven without a prover or the bridge. */
        val zkPassportHolder: diw.wallet.core.zkpassport.ZkPassportHolder? = null,
        /** Bluetooth is available (the test replaces the transports with [LoopbackBle]). */
        val bluetooth: Boolean = false,
    ) : PlatformServices {
        lateinit var model: WalletModel
        var pinPrompts = 0
        override suspend fun proximityTransportUnavailableReason(): String? =
            if (bluetooth) null else super.proximityTransportUnavailableReason()
        override val refreshTrustListsInBackground = false
        override val oid4vciRedirectUri = "diw-wallet://oid4vci/callback"
        override suspend fun openStorage() = storage
        override suspend fun keyBackends(storage: Storage, pinPrompt: suspend (String) -> String?) = listOf(softwareBackend(storage, pinPrompt))
        override fun keyUnlockProvider(pinPrompt: suspend () -> String?): KeyUnlockDataProvider = PinOrPlatformUnlock(pinPrompt, null)
        override fun httpClient() = client?.invoke() ?: HttpClient(Java) {
            followRedirects = false
            val proxy = System.getenv("HTTPS_PROXY") ?: System.getenv("https_proxy")
            if (proxied && !proxy.isNullOrBlank()) engine { this.proxy = io.ktor.client.engine.ProxyBuilder.http(io.ktor.http.Url(proxy)) }
        }
        override fun openBrowser(url: String) {
            CoroutineScope(Dispatchers.Default).launch {
                val location = http.get(url).headers[HttpHeaders.Location]!!
                model.handleUri(location)
            }
        }
        override fun openRedirect(url: String) {}

        /** The camera comparison of zkPassport FaceMatch answers; none unless a test sets one. */
        override var faceMatch: FaceMatchService? = null

        /** What the file picker returns. */
        var picks: List<PickedFile> = emptyList()
        override suspend fun pickFiles(): List<PickedFile> = picks

        /** Files the wallet exported, by the name it suggested. */
        val saved = ArrayList<Pair<String, ByteArray>>()
        override suspend fun saveFile(name: String, mediaType: String, bytes: ByteArray): Boolean { saved.add(name to bytes); return true }

        /** Files the wallet handed to the share sheet. */
        val shared = ArrayList<Pair<String, ByteArray>>()
        override val canShareFiles: Boolean get() = true
        override suspend fun shareFile(name: String, mediaType: String, bytes: ByteArray): Boolean { shared.add(name to bytes); return true }

        override val bondsLink: BondsLinkPeripheral get() = link.peripheral
        override val bondsLinkCentral: BondsLinkCentral get() = link.central

        /** The real sockets, on loopback: the test machine may have no Wi-Fi. */
        override val bondsLan: diw.wallet.core.profile.bonds.BondsLanLink? = if (noLan) null else object : diw.wallet.core.profile.bonds.BondsLanLink by diw.wallet.core.profile.bonds.SocketBondsLanLink() {
            override fun localAddresses() = listOf("127.0.0.1")
            override fun localInterfaces() = listOf(diw.wallet.core.profile.bonds.LanInterface("127.0.0.1", "lo", "loopback", diw.wallet.core.profile.bonds.LanInterface.Kind.OTHER))
        }

        override val zk by lazy {
            val dir = kotlin.io.path.createTempDirectory("diw-zk").toFile().apply { deleteOnExit() }
            val real = diw.wallet.core.zk.native.JvmZkEnvironment(dir, http) { diw.wallet.app.desktop.desktopZkInfo(dir) }
            val fake = zkPassport
            val holder = zkPassportHolder
            if (fake == null && holder == null) real else object : diw.wallet.core.zk.ZkEnvironment by real {
                override val zkPassport = fake ?: real.zkPassport
                override val zkPassportHolder = holder ?: real.zkPassportHolder
            }
        }
    }

    private suspend fun newWallet(storage: Storage = EphemeralStorage(), platformName: String = "test", noLan: Boolean = false, bluetooth: Boolean = false, client: (() -> HttpClient)? = null): Pair<WalletModel, TestPlatform> {
        val p = TestPlatform(storage, client = client, platformName = platformName, noLan = noLan, bluetooth = bluetooth)
        val m = WalletModel(p)
        p.model = m
        // Answers every App PIN request like a user would.
        CoroutineScope(Dispatchers.Default).launch {
            m.pinRequest.collect { r -> if (r != null) { p.pinPrompts++; r.result.complete(pin) } }
        }
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(testEnvironment = true, allowLoopbackHttp = true, testServerUrl = base) }.join()
        m.importTestAnchors().join()
        return m to p
    }

    /** A Multipaz issuer URL in the test server field: the anchor import falls back to its signing_certificate endpoint. */
    @Test
    fun anchorImportFromMultipazIssuer() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeTrue(System.getenv("DIW_INTEROP") == "1")
        val p = TestPlatform(EphemeralStorage(), proxied = true)
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(testEnvironment = true, testServerUrl = "https://issuer.multipaz.org") }.join()
        m.importTestAnchors().join()
        val text = m.message.value
        println("ANCHORS $text")
        assertTrue(text != null && text.startsWith("已從 Multipaz") && !text.contains(" 0 "), "message: $text")
    }

    /** Bare public issuer hosts: the issuer path is discovered and every configuration listed. */
    @Test
    fun walletInitiatedDiscoveryOnPublicIssuers() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeTrue(System.getenv("DIW_INTEROP") == "1")
        for (host in listOf("issuer.demo.walt.id", "https://issuer.multipaz.org", "https://issuer.eudiw.dev", "https://issuer.mashbean.net")) {
            val p = TestPlatform(EphemeralStorage(), proxied = true)
            val m = WalletModel(p)
            p.model = m
            m.init()
            m.legal.acceptAll()
            withTimeout(60.seconds) {
                m.handleUri(host)
                val r = m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed }
                println("DISCOVERY $host -> " + when (r) {
                    is IssuanceUi.Review -> "${r.session.issuer.credentialIssuer} configs=${r.configurations.size} unsupported=${r.unsupported.size}"
                    is IssuanceUi.Failed -> "failed: ${r.message}"
                    else -> r.toString()
                })
                if (host != "https://issuer.mashbean.net") assertIs<IssuanceUi.Review>(r)
            }
        }
    }

    private fun start() = runBlocking {
        servers = TestServers(base, TestPki.create()).init()
        server = servers.start(port, wait = false)
    }

    @AfterTest
    fun stop() {
        server?.stop(100, 500)
    }

    @Test
    fun twdiwCredentialServerErrorsDoNotAssertSuccessfulValidation() = runBlocking<Unit> {
        val model = WalletModel(TestPlatform(EphemeralStorage()))
        for (status in listOf(500, 502, 503)) {
            for (code in listOf(11021, 61010)) {
                val detail = "Credential request failed ($status): TWDIW resp_code $code (VC Server error)"
                val text = model.describe(diw.wallet.core.util.ProtocolException("server_error", detail))
                assertTrue(detail in text)
                assertTrue("服務異常或領卡流程不相容" in text)
                assertTrue("官方 App 可正常領卡" in text)
                assertFalse("已通過發證端檢查" in text)
            }
        }
        val otherIssuer = "Credential request failed (500): server_error"
        assertEquals("協定錯誤（server_error）：$otherIssuer",
            model.describe(diw.wallet.core.util.ProtocolException("server_error", otherIssuer)))
        val invalidProof = "Credential request failed (400): TWDIW resp_code 11016 (Invalid proof)"
        assertEquals("協定錯誤（invalid_proof）：$invalidProof",
            model.describe(diw.wallet.core.util.ProtocolException("invalid_proof", invalidProof)))
        val otherPlatformCode = "Token request failed (400): TWDIW resp_code 11010"
        assertEquals("協定錯誤（invalid_request）：$otherPlatformCode",
            model.describe(diw.wallet.core.util.ProtocolException("invalid_request", otherPlatformCode)))
        for (blocked in listOf("HTTP 403: Cloudflare error 1010", "HTTP 403 from https://moda.wallet.gov.tw")) {
            assertTrue("User-Agent" in model.describe(diw.wallet.core.util.ProtocolException("server_error", blocked)))
        }
    }

    private suspend fun offer(configs: List<String>, grant: String = "pre-authorized", txCode: String? = null): String {
        val text = http.post("$base/issuer/offers") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject {
                putJsonArray("configuration_ids") { configs.forEach { add(it) } }
                put("grant", grant)
                txCode?.let { put("tx_code", it) }
            }.toString())
        }.bodyAsText()
        return DiwJson.parseToJsonElement(text).jsonObject["offer_uri"]!!.jsonPrimitive.content
    }

    private suspend fun issue(m: WalletModel, uri: String, txCode: String?): List<IssuanceResult> = withTimeout(60.seconds) {
        m.handleUri(uri)
        val review = m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed }
        assertIs<IssuanceUi.Review>(review, "review: $review")
        // Unsigned issuer metadata is never better than T3.
        assertEquals(TrustTier.T3, review.trust.tier)
        m.acceptOffer(review, txCode)
        val done = m.issuance.first { it is IssuanceUi.Done || it is IssuanceUi.Failed }
        assertIs<IssuanceUi.Done>(done, "issuance: $done")
        done.results
    }

    @Test
    fun preAuthorizedIssuanceThenPresentation() = runBlocking<Unit> {
        start()
        val (m, p) = newWallet()
        val results = issue(m, offer(listOf("pid_sd_jwt"), txCode = "1234"), "1234")
        val issued = assertIs<IssuanceResult.Issued>(results.single())
        assertEquals(3, issued.credentials.size)
        // The credential itself chains to the imported TEST anchor; TEST is never shown as verified.
        assertEquals(TrustEnvironment.TEST, issued.trust.environment)
        assertEquals(TrustTier.T3, issued.trust.tier)
        assertEquals("software", issued.document.issuanceRecord!!.keyStorage)
        assertEquals(1, p.pinPrompts, "one PIN for the whole batch of software keys")
        m.refreshDocuments().join()
        assertEquals(1, m.documents.value.size)

        val text = http.post("$base/verifier/sessions") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject { put("client_id_prefix", "x509_san_dns") }.toString())
        }.bodyAsText()
        val o = DiwJson.parseToJsonElement(text).jsonObject
        withTimeout(60.seconds) {
            m.handleUri(o["uri"]!!.jsonPrimitive.content)
            val consent = m.presentation.first { it is PresentationUi.Consent || it is PresentationUi.Failed }
            assertIs<PresentationUi.Consent>(consent, "consent: $consent")
            assertEquals(TrustEnvironment.TEST, consent.request.verifier.trust.environment)
            assertTrue(consent.items.single().claims.isNotEmpty())
            // A TEST verifier is not on an official list, so the request is at least medium risk.
            assertNotNull(consent.items.single().documentId)
            assertTrue(consent.risk >= diw.wallet.core.status.RiskLevel.MEDIUM, "risk: ${consent.risk}")
            m.approve(consent)
            val done = m.presentation.first { it is PresentationUi.Done || it is PresentationUi.Failed }
            assertIs<PresentationOutcome.Posted>(assertIs<PresentationUi.Done>(done, "presentation: $done").outcome)
        }
        assertEquals(2, p.pinPrompts, "presentation unlocks the software key with the App PIN")
        val result = DiwJson.parseToJsonElement(http.get("$base/verifier/sessions/${o["id"]!!.jsonPrimitive.content}").bodyAsText()).jsonObject
        assertEquals("passed", result["status"]!!.jsonPrimitive.content, "verifier result: $result")

        // The history keeps who received what and when, with claim names only, and survives a restart.
        val log = withTimeout(10.seconds) { m.history.first { it.size >= 2 } }
        assertEquals(listOf(HistoryKind.PRESENTED, HistoryKind.ISSUED), log.map { it.kind })
        assertTrue(log.all { it.failure == null && it.test && it.tier == "T3" }, "history: $log")
        assertTrue(log.first().claims.isNotEmpty() && log.first().documents.isNotEmpty(), "history: $log")
        withTimeout(10.seconds) { while (HistoryLog(m.storage).load().size < 2) delay(50) }
        assertEquals(log, HistoryLog(m.storage).load())
        m.clearHistory().join()
        assertTrue(m.history.value.isEmpty() && HistoryLog(m.storage).load().isEmpty())
    }

    /**
     * Digital Credentials API issuance (navigator.credentials.create with openid4vci-v1): the request data is the
     * credential offer enriched with the issuer's metadata, as walt.id's portal sends it. The offer runs through the
     * review and issuance screens, and the request succeeds once the user leaves them with a credential saved.
     */
    @Test
    fun dcApiIssuanceRunsTheOffer() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        val uri = offer(listOf("pid_sd_jwt"))
        val offer = DiwJson.parseToJsonElement(io.ktor.http.Url(uri).parameters["credential_offer"]!!).jsonObject
        val data = JsonObject(offer + mapOf(
            "credential_issuer_metadata" to buildJsonObject { put("credential_issuer", "https://ignored.example") },
            "authorization_server_metadata" to buildJsonObject { put("issuer", "https://ignored.example") },
        ))
        assertFalse("credential_issuer_metadata" in WalletModel.dcApiOfferUri(data))
        assertEquals(offer, DiwJson.parseToJsonElement(io.ktor.http.Url(WalletModel.dcApiOfferUri(buildJsonObject { put("credential_offer", offer) })).parameters["credential_offer"]!!).jsonObject)
        assertFailsWith<diw.wallet.core.util.ProtocolException> { WalletModel.dcApiOfferUri(buildJsonObject { put("nonce", "x") }) }
        withTimeout(60.seconds) {
            val saved = async { m.receiveDcApi(data, "https://portal.example") }
            val review = m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed }
            assertIs<IssuanceUi.Review>(review, "review: $review")
            assertEquals("https://portal.example", review.requestedBy)
            m.acceptOffer(review, null)
            assertIs<IssuanceUi.Done>(m.issuance.first { it is IssuanceUi.Done || it is IssuanceUi.Failed })
            assertFalse(saved.isCompleted)
            m.screen.value = Screen.Home
            assertTrue(saved.await())
        }
    }

    /** The algorithms chosen on the add screen survive the login in the browser, and one card holds a copy for each. */
    @Test
    fun chosenKeyAlgorithmsAreIssuedAfterLogin() = runBlocking<Unit> {
        start()
        val (m, p) = newWallet()
        withTimeout(60.seconds) {
            m.handleUri(offer(listOf("pid_sd_jwt_multi_alg", "pid_sd_jwt_es384"), grant = "authorization_code"))
            val review = m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed }
            assertIs<IssuanceUi.Review>(review, "review: $review")
            m.acceptOffer(review, null, algorithms = mapOf("pid_sd_jwt_multi_alg" to setOf(KeyAlgorithm.ML_DSA_65, KeyAlgorithm.ES256)))
            val done = m.issuance.first { it is IssuanceUi.Done || it is IssuanceUi.Failed }
            assertIs<IssuanceUi.Done>(done, "issuance: $done")
            assertTrue(done.failures.isEmpty(), "failures: ${done.failures}")
            suspend fun copies(r: IssuanceResult.Issued) = r.credentials.map { it.keyAlgorithm() }.groupingBy { it }.eachCount()
            val (multi, only384) = done.results.map { assertIs<IssuanceResult.Issued>(it) }
            assertEquals(mapOf<KeyAlgorithm?, Int>(KeyAlgorithm.ES256 to 2, KeyAlgorithm.ML_DSA_65 to 1), copies(multi))
            // No choice was made here: the issuer takes ES384 only, which is then the default.
            assertEquals(mapOf<KeyAlgorithm?, Int>(KeyAlgorithm.ES384 to 3), copies(only384))
            assertEquals(1, p.pinPrompts, "one PIN for keys of every algorithm")
        }
    }

    /**
     * The add screen for an offer with several key algorithms: the details with the default, the same after a choice, and
     * an issuer without a usable one. DIW_SCREENSHOTS names the output folder.
     */
    @Test
    fun keyAlgorithmScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        val out = java.io.File(dir!!).apply { mkdirs() }
        start()
        val (m, _) = newWallet()
        val review = withTimeout(60.seconds) {
            m.handleUri(offer(listOf("pid_sd_jwt_multi_alg", "mdl_mdoc_multi_alg", "pid_sd_jwt_composite")))
            assertIs<IssuanceUi.Review>(m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed })
        }
        suspend fun shot(name: String, height: Int, click: List<Pair<Float, Float>> = emptyList()) {
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, height * 2, androidx.compose.ui.unit.Density(2f)) { diw.wallet.app.ui.WalletApp(m, scanQr = { null }, scanQrStream = {}) }
            try {
                var time = 0L
                fun settle() = (1..12).map { Thread.sleep(100); time += 100_000_000L; scene.render(time) }.last()
                var image = settle()
                for ((x, y) in click) {
                    val at = androidx.compose.ui.geometry.Offset(x * 2, y * 2)
                    scene.sendPointerEvent(androidx.compose.ui.input.pointer.PointerEventType.Press, at)
                    scene.sendPointerEvent(androidx.compose.ui.input.pointer.PointerEventType.Release, at)
                    image = settle()
                }
                java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }
        shot("algorithms-collapsed", 1000)
        m.updateSettings { it.copy(showDetails = true) }.join()
        shot("algorithms-details", 2300)
        withTimeout(60.seconds) {
            m.acceptOffer(review, null, listOf("pid_sd_jwt_multi_alg"), mapOf("pid_sd_jwt_multi_alg" to setOf(KeyAlgorithm.ES256, KeyAlgorithm.ML_DSA_65)))
            val done = assertIs<IssuanceUi.Done>(m.issuance.first { it is IssuanceUi.Done || it is IssuanceUi.Failed })
            m.refreshDocuments().join()
            m.screen.value = Screen.DocumentDetail(done.results.single().document.identifier, from = Screen.Home)
        }
        shot("algorithms-document", 2300)
    }

    /**
     * The certificate screen with chains shown up to their roots: a document signer chain whose root no anchor holds
     * (T3, under review), the same signer sent without its issuers, and a built-in passport CSCA. DIW_SCREENSHOTS
     * names the output folder.
     */
    @Test
    fun certificateChainScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        val out = java.io.File(dir!!).apply { mkdirs() }
        start()
        val (m, _) = newWallet()
        val gen = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }
        fun cert(subject: String, issuer: String, key: java.security.KeyPair, signer: java.security.PrivateKey, ca: Boolean): org.multipaz.crypto.X509Cert {
            val now = System.currentTimeMillis()
            val b = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                org.bouncycastle.asn1.x500.X500Name(issuer), java.math.BigInteger.valueOf(System.nanoTime()), java.util.Date(now - 86_400_000L),
                java.util.Date(now + 3650L * 86_400_000L), org.bouncycastle.asn1.x500.X500Name(subject), key.public,
            )
                .addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(ca))
                .addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false,
                    org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils().createSubjectKeyIdentifier(key.public))
            return org.multipaz.crypto.X509Cert(kotlinx.io.bytestring.ByteString(
                b.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(signer)).encoded))
        }
        val rootKey = gen.generateKeyPair()
        val midKey = gen.generateKeyPair()
        val root = cert("CN=Example Government Root CA,O=Example Government,C=XX", "CN=Example Government Root CA,O=Example Government,C=XX", rootKey, rootKey.private, true)
        val mid = cert("CN=Example Signing CA,O=Example Government,C=XX", "CN=Example Government Root CA,O=Example Government,C=XX", midKey, rootKey.private, true)
        val leaf = cert("CN=Example Agency,O=Example Government,C=XX", "CN=Example Signing CA,O=Example Government,C=XX", gen.generateKeyPair(), midKey.private, false)
        val tw = diw.wallet.core.trust.BuiltInCscas.validAt(kotlin.time.Clock.System.now()).first { it.country == "TW" }.certificate

        fun shot(name: String, s: Screen, height: Int) {
            m.screen.value = s
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, height * 2, androidx.compose.ui.unit.Density(2f)) {
                diw.wallet.app.ui.WalletApp(m, scanQr = { null }, scanQrStream = {})
            }
            try {
                var image = scene.render(0)
                for (i in 1..15) {
                    Thread.sleep(150)
                    image = scene.render(i * 100_000_000L)
                }
                java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }
        val role = diw.wallet.core.trust.TrustRole.DOCUMENT
        shot("chain-01-unknown-root", Screen.Certificate(listOf(leaf, mid, root), 0, Screen.Home, role, focusRoot = true), 2600)
        shot("chain-02-missing-issuer", Screen.Certificate(listOf(leaf), 0, Screen.Home, role), 1400)
        shot("chain-03-csca", Screen.Certificate(listOf(tw), 0, Screen.Home, diw.wallet.core.trust.TrustRole.TRAVEL_DOCUMENT), 1900)
        val path = m.trustPath(listOf(leaf, mid, root), role)
        assertTrue(path.rootReached && path.decision?.labels?.contains(diw.wallet.core.trust.TrustLabel.UNKNOWN_ANCHOR) == true)
    }

    /**
     * A Trust Anchor changes its key: opening the app finds the new key and asks before using it, asks again before
     * the old key goes, and warns when no confirmed key vouches for the anchor. DIW_SCREENSHOTS keeps the dialogs.
     */
    @Test
    fun anchorKeyChangesAreAskedAboutWhenTheAppOpens() = runBlocking<Unit> {
        val anchor = "https://anchor.example"
        class Key(val key: org.multipaz.crypto.AsymmetricKey, val jwk: JsonObject)
        suspend fun key(kid: String): Key {
            val k = org.multipaz.crypto.AsymmetricKey.AnonymousExplicit(
                org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256), org.multipaz.crypto.Algorithm.ES256)
            return Key(k, JsonObject(k.publicKey.toJwk() + ("kid" to kotlinx.serialization.json.JsonPrimitive(kid))))
        }
        var served = ""
        suspend fun publish(signer: Key, vararg keys: Key) {
            val now = kotlin.time.Clock.System.now().epochSeconds
            served = diw.wallet.core.jose.signJws(
                buildJsonObject { put("alg", "ES256"); put("typ", "entity-statement+jwt"); put("kid", signer.jwk["kid"]!!) },
                buildJsonObject {
                    put("iss", anchor); put("sub", anchor); put("iat", now); put("exp", now + 3600)
                    put("jwks", buildJsonObject { putJsonArray("keys") { keys.forEach { add(it.jwk) } } })
                },
                signer.key,
            )
        }
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            if (request.url.toString() == "$anchor/.well-known/openid-federation" && served.isNotEmpty()) respond(served)
            else respond("", io.ktor.http.HttpStatusCode.NotFound)
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        val out = System.getenv("DIW_SCREENSHOTS")?.let { java.io.File(it).apply { mkdirs() } }
        fun shot(name: String) {
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, 900 * 2, androidx.compose.ui.unit.Density(2f)) { diw.wallet.app.ui.WalletApp(m) }
            try {
                var image = scene.render(0)
                for (i in 1..15) {
                    Thread.sleep(100)
                    image = scene.render(i * 100_000_000L)
                }
                out?.let { java.io.File(it, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes) }
            } finally {
                scene.close()
            }
        }
        suspend fun <T : FederationKeyPrompt> prompt(type: kotlin.reflect.KClass<T>): T =
            type.java.cast(withTimeout(10.seconds) { m.federationKeys.prompt.first { type.isInstance(it) } })
        suspend fun settled() = withTimeout(10.seconds) { m.federationKeys.prompt.first { it == null } }
        suspend fun keys() = m.federationAnchors.all().single().keys.map { it["kid"]!!.jsonPrimitive.content }

        val old = key("anchor-2026")
        val next = key("anchor-2027")
        publish(old, old)
        m.fetchFederationAnchor(anchor, "範例聯盟", TrustEnvironment.USER).join()
        m.confirmFederationAnchor().join()
        m.federationKeys.refreshDue(force = true).join()
        settled()

        publish(old, old, next)
        m.federationKeys.refreshDue(force = true).join()
        val added = prompt(FederationKeyPrompt.Added::class)
        assertEquals(listOf("anchor-2026"), keys())
        shot("federation-01-new-key")
        // Put off, the question goes until later; the custom trust page brings it back.
        m.federationKeys.postpone(added)
        settled()
        m.federationKeys.review(added.anchor).join()
        m.federationKeys.accept(prompt(FederationKeyPrompt.Added::class)).join()
        settled()
        assertEquals(listOf("anchor-2026", "anchor-2027"), keys())

        publish(next, next)
        m.federationKeys.refreshDue(force = true).join()
        val withdrawn = prompt(FederationKeyPrompt.Withdrawn::class)
        assertEquals(listOf("anchor-2026", "anchor-2027"), keys())
        shot("federation-02-old-key")
        m.federationKeys.decline(withdrawn).join()
        settled()
        m.federationKeys.review(withdrawn.anchor).join()
        m.federationKeys.accept(prompt(FederationKeyPrompt.Withdrawn::class)).join()
        settled()
        assertEquals(listOf("anchor-2027"), keys())

        val stranger = key("anchor-2028")
        publish(stranger, stranger)
        m.federationKeys.refreshDue(force = true).join()
        val unvouched = prompt(FederationKeyPrompt.Unvouched::class)
        shot("federation-03-unvouched")
        m.federationKeys.accept(unvouched).join()
        val pending = withTimeout(10.seconds) { m.pendingFederationAnchor.first { it != null } }!!
        assertEquals(anchor, pending.anchor.entityId)
        assertEquals(Screen.CustomTrust, m.screen.value)
        assertEquals(listOf("anchor-2027"), keys())
        m.confirmFederationAnchor().join()
        assertEquals(listOf("anchor-2028"), keys())
        settled()
    }

    /** The About page and the third-party list, an entry and a license. DIW_SCREENSHOTS names the output folder. */
    @Test
    fun thirdPartyScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        val out = java.io.File(dir!!).apply { mkdirs() }
        start()
        val (m, _) = newWallet()
        fun shot(name: String, s: Screen, height: Int) {
            m.screen.value = s
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, height * 2, androidx.compose.ui.unit.Density(2f)) {
                diw.wallet.app.ui.WalletApp(m, scanQr = { null }, scanQrStream = {})
            }
            try {
                var image = scene.render(0)
                for (i in 1..15) {
                    Thread.sleep(150)
                    image = scene.render(i * 100_000_000L)
                }
                java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }
        shot("third-party-01-about", Screen.SettingsPage(SettingsSection.ABOUT), 1600)
        shot("third-party-02-list", Screen.ThirdPartyList, 1400)
        shot("third-party-03-entry", Screen.ThirdPartyEntry("maven:org.bouncycastle:bcprov-jdk18on"), 1400)
        shot("third-party-04-license", Screen.ThirdPartyLicenseText("MIT"), 1400)
        shot("third-party-05-notice", Screen.ThirdPartyDocument("NOTICE"), 1400)
    }

    /**
     * Renders the main screens to PNG files for review without a device: DIW_SCREENSHOTS names the output folder.
     * The wallet holds a PID and an mDL from the test issuer and has presented once.
     */
    @Test
    fun uiScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        val out = java.io.File(dir!!).apply { mkdirs() }
        start()
        val (m, _) = newWallet()
        issue(m, offer(listOf("pid_sd_jwt", "mdl_mdoc")), null)
        m.refreshDocuments().join()
        withTimeout(30.seconds) { m.statuses.first { it.size >= 2 } }
        val text = http.post("$base/verifier/sessions") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject { put("client_id_prefix", "x509_san_dns") }.toString())
        }.bodyAsText()
        m.handleUri(DiwJson.parseToJsonElement(text).jsonObject["uri"]!!.jsonPrimitive.content)
        val consent = withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Consent || it is PresentationUi.Failed } }

        fun shot(name: String, height: Int = 892, content: @androidx.compose.runtime.Composable () -> Unit) {
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, height * 2, androidx.compose.ui.unit.Density(2f), content = content)
            try {
                var image = scene.render(0)
                // Let effects, flows and card art settle.
                for (i in 1..12) {
                    Thread.sleep(150)
                    image = scene.render(i * 100_000_000L)
                }
                java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }

        fun screen(name: String, s: Screen, tab: HomeTab = HomeTab.DOCUMENTS, height: Int = 892) {
            m.tab.value = tab
            m.screen.value = s
            shot(name, height) { diw.wallet.app.ui.WalletApp(m, scanQr = { null }, scanQrStream = {}) }
        }

        screen("05-presentation-consent", Screen.Presentation)
        m.approve(assertIs<PresentationUi.Consent>(consent))
        withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Done || it is PresentationUi.Failed } }
        screen("06-presentation-done", Screen.Presentation)
        screen("01-documents", Screen.Home, HomeTab.DOCUMENTS)
        // The government wallet's services as the platform lists them (fictional names), in its listKey groups.
        m.taiwan.offlineServices.value = listOf(
            diw.wallet.core.profile.twdiw.TwdiwOfflineService("a", "模擬超商包裹取貨", "https://a.example.org/oid4vp", null, listKey = 1),
            diw.wallet.core.profile.twdiw.TwdiwOfflineService("b", "模擬便利商店包裹取貨", "https://b.example.org/oid4vp", null, listKey = 1),
            diw.wallet.core.profile.twdiw.TwdiwOfflineService("c", "模擬旅館數位房卡", "https://c.example.org/oid4vp", null, listKey = 2, isTest = true),
            diw.wallet.core.profile.twdiw.TwdiwOfflineService("d", "模擬大學數位學生證", "https://d.example.org/oid4vp", null, "Mock student ID", listKey = 2),
        )
        screen("02-use", Screen.Home, HomeTab.USE, height = 1900)
        screen("03-history", Screen.Home, HomeTab.HISTORY)
        screen("04-document-detail", Screen.DocumentDetail(m.documents.value.first().identifier))
        screen("07-add-document", Screen.AddDocument, height = 1500)
        screen("08-settings", Screen.Settings)
        screen("08b-settings-documents", Screen.SettingsPage(diw.wallet.app.SettingsSection.DOCUMENTS))
        screen("08c-settings-trust", Screen.SettingsPage(diw.wallet.app.SettingsSection.TRUST))
        screen("08d-settings-interop", Screen.SettingsPage(diw.wallet.app.SettingsSection.INTEROP))
        screen("08e-custom-trust", Screen.CustomTrust)
        screen("08f-settings-about", Screen.SettingsPage(diw.wallet.app.SettingsSection.ABOUT))
        screen("08g-settings-security", Screen.SettingsPage(diw.wallet.app.SettingsSection.SECURITY))
        screen("08h-zk-settings", Screen.SettingsPage(diw.wallet.app.SettingsSection.ZK))
        screen("08h2-zk-hosts", Screen.ZkSettings(diw.wallet.app.ui.ZkPart.HOSTS), height = 1900)
        screen("08h3-zk-assets", Screen.ZkSettings(diw.wallet.app.ui.ZkPart.ASSETS), height = 1900)
        screen("08j-settings-general", Screen.SettingsPage(diw.wallet.app.SettingsSection.GENERAL), height = 1400)
        shot("08i-zk-choice") {
            val readiness = ZkReadiness(
                ZkProofKind.AGE, true, "可用記憶體偏低，仍可嘗試產生，或改用電腦版",
                m.zk.catalog.filter { it.id in m.zk.ageAssets(diw.wallet.core.zk.OpenAcProfile.DEFAULT) },
                diw.wallet.core.zk.ZkPlatformInfo("arm64-v8a", 6144, 1500, 20000, false),
            )
            androidx.compose.material3.MaterialTheme {
                androidx.compose.material3.Surface {
                    androidx.compose.foundation.layout.Column(androidx.compose.ui.Modifier.padding(16.dp)) {
                        diw.wallet.app.ui.ZkChoicePanel(readiness, zkChoiceOptions(readiness, ZkChoiceContext(withoutZk = "只揭露身分證卡的「年滿 18 歲」欄位"))) {}
                    }
                }
            }
        }
        screen("09-verify", Screen.Home, HomeTab.VERIFY, height = 1900)
        screen("09d-bonds-challenge", Screen.BondsVerify(age = false), height = 1200)
        screen("09e-bonds-age", Screen.BondsVerify(age = true), height = 1400)
        m.verifier.openOnline()
        screen("09f-online-verify", Screen.OnlineVerify, height = 1700)
        m.verifier.close()
        m.reader.open()
        screen("09b-reader", Screen.Reader, height = 2400)
        m.reader.close()
        screen("09c-key-viewer", Screen.KeyViewer)
        screen("12-files", Screen.Home, HomeTab.FILES)
        screen("12b-document-sources", Screen.DocumentSources)
        screen("13-trust-anchors", Screen.TrustAnchors)
        val pdf = diw.testservers.fixtures.PdfComposer.compose("在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明")))
        m.files.import(PickedFile("proof.pdf", pdf), FileOrigin.IMPORTED, null).join()
        val stored = m.files.files.value.first()
        screen("14-file-detail", Screen.FileDetail(stored.id), height = 1900)
        screen("15-file-sign", Screen.FileSign(stored.id), height = 2600)
        m.files.sign(stored, SignerChoice.Wallet("測試使用者"), SignForm.PADES, "", "", timestamp = false, level = SignatureLevel.B_B).join()
        screen("17-signed-file", Screen.FileDetail(m.files.files.value.first { it.parentId == stored.id }.id), height = 1900)
        screen("16-file-derive", Screen.FileDerive(stored.id))
        m.files.import(PickedFile("idPhotoRev.pdf", nationalIdPdf()), FileOrigin.EXTRACTED, null).join()
        val idFile = m.files.files.value.first { it.name == "idPhotoRev.pdf" }
        screen("14b-national-id-file", Screen.FileDetail(idFile.id), height = 1900)
        screen("18-national-id-open", Screen.NationalIdCreate(idFile.id))
        m.files.readNationalId(idFile, "A123456789").join()
        screen("19-national-id-confirm", Screen.NationalIdCreate(idFile.id))
        m.files.issueNationalId(assertNotNull(m.files.nationalIdDraft.value), "簽署中") { rsaSigner("測試人員") }.join()
        screen("20-national-id", Screen.NationalId(idFile.id))
        screen("21-documents-with-national-id", Screen.Home, HomeTab.DOCUMENTS)
        screen("22-files-with-documents", Screen.Home, HomeTab.FILES)
        m.handleUri(ageRequest("s"))
        val age = assertIs<OfflineUi.AgeChoose>(withTimeout(10.seconds) { m.taiwan.offline.first { it is OfflineUi.AgeChoose || it is OfflineUi.Failed } })
        screen("23-age-choose", Screen.Offline)
        m.taiwan.offline.value = OfflineUi.AgeResult(age.request, age.cards.single(), true, "verifier.mashbean.net 已接受證明",
            listOf("查驗方確認你年滿 18 歲，沒有收到出生日期或其他欄位。", "產生證明 38.4 秒"), retry = false)
        screen("24-age-result", Screen.Offline)
        val verifyRequest = diw.wallet.core.profile.bonds.BondsAgeRequest.create(18, BondsCredentialSource.TWDIW, "年齡確認", "https://age.example.org/api/zkp/response/abc")
        m.taiwan.offline.value = OfflineUi.AgeVerifierWaiting(verifyRequest, "age.example.org", relay = true, note = null)
        screen("25-age-verify-waiting", Screen.Offline)
        m.taiwan.offline.value = OfflineUi.AgeVerifierResult(verifyRequest, "age.example.org", diw.wallet.core.profile.bonds.BondsAgeVerification(
            verifyRequest, proofValid = true, accepted = true, reason = null,
            issuerDid = "did:key:z2dmzD81cgPx8Vki7JbuuMmFYrWPgYoytykUZ3eyqht1j9KbsUFb1nqpyUsAnGttjF2cH64DeUfT7TumrADEm36HG3HGW3uCZMK2zThk7yn93R5WeMALAuUfyfgHg6gtyUrVHTwJs7ecSwoMjiAMu8pfxsooJdVWEfgcW1eau5fx42LimS",
            claimName = "roc_birthday",
            issuerTrust = diw.wallet.core.trust.TrustDecision(diw.wallet.core.trust.TrustTier.T1, diw.wallet.core.env.TrustEnvironment.PRODUCTION, true,
                "數位憑證皮夾信任清單", emptySet()),
            verifyMs = 5126, prepareMs = 5642, showMs = 662,
        ), null, null)
        screen("26-age-verify-result", Screen.Offline, height = 1100)
        val nearbyRequest = diw.wallet.core.profile.bonds.BondsAgeRequest.create(18, BondsCredentialSource.TWDIW, "年齡確認", null)
        m.taiwan.offline.value = OfflineUi.AgeVerifierWaiting(nearbyRequest, BondsAgeVerifierFlow.BLUETOOTH, relay = true, note = null,
            link = "等待出示者的手機出現（對方產生證明需要數秒到數十秒）")
        screen("27-age-verify-nearby", Screen.Offline, height = 1000)
        m.taiwan.offline.value = OfflineUi.AgeWorking(nearbyRequest, age.cards.single(), "screens", sending = true, link = "藍牙傳送中 182 / 307")
        screen("28-age-sending-nearby", Screen.Offline)
        val qrRequest = diw.wallet.core.profile.bonds.BondsAgeRequest.create(18, BondsCredentialSource.TWDIW, "年齡確認", null, qr = true)
        m.taiwan.offline.value = OfflineUi.AgeWorking(qrRequest, age.cards.single(), "screens", sending = true, link = "等待查驗方以藍牙連線",
            qr = diw.wallet.core.profile.bonds.AnimatedQrTransport.Encoder(kotlin.random.Random(7).nextBytes(160_000)))
        screen("29-age-sending-qr", Screen.Offline, height = 1000)
        m.taiwan.offline.value = OfflineUi.AgeVerifierWaiting(qrRequest, BondsAgeVerifierFlow.ANIMATED_QR, relay = true, note = null,
            scanned = "動態 QR Code 已收到 41%（127 / 309）")
        screen("30-age-verify-qr", Screen.Offline, height = 1000)
        m.taiwan.startVerifier("年齡確認")
        m.challenge()
        screen("11-verifier-challenge", Screen.Offline)
        // The same tabs with the government wallet and zkPassport statements declined.
        m.legal.decide(diw.wallet.app.legal.Integration.TWDIW, false).join()
        m.legal.decide(diw.wallet.app.legal.Integration.ZKPASSPORT, false).join()
        screen("02c-use-twdiw-off", Screen.Home, HomeTab.USE, height = 1400)
        screen("09g-verify-integrations-off", Screen.Home, HomeTab.VERIFY, height = 1900)
        screen("09h-bonds-challenge-twdiw-off", Screen.BondsVerify(age = false), height = 1200)
        shot("10-add-sheet") {
            diw.wallet.app.ui.WalletTheme {
                androidx.compose.material3.Surface(androidx.compose.ui.Modifier.fillMaxSize()) {
                    diw.wallet.app.ui.AddDocumentSheet(m, onDismiss = {}, onList = {}, scan = diw.wallet.app.ui.ScanActions(camera = {}, image = {}))
                }
            }
        }
    }

    /**
     * Google Play phone screenshots (1080 x 1920, 9:16) with fictional test data: DIW_PLAY_SCREENSHOTS names the store
     * listing folder (distribution/play/listing in the repository), and every language folder there with a title.txt
     * gets its shots in images/phoneScreenshots, drawn in that interface language. Snackbars are cleared before each shot.
     */
    @Test
    fun playScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_PLAY_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        val languages = java.io.File(dir!!).listFiles().orEmpty().filter { java.io.File(it, "title.txt").isFile }.sortedBy { it.name }
        assertTrue(languages.isNotEmpty(), "no language folders with title.txt in $dir")
        start()
        val (m, _) = newWallet()
        issue(m, offer(listOf("pid_sd_jwt", "mdl_mdoc")), null)
        m.refreshDocuments().join()
        withTimeout(30.seconds) { m.statuses.first { it.size >= 2 } }

        fun screen(name: String, s: Screen, tab: HomeTab = HomeTab.DOCUMENTS) {
            m.tab.value = tab
            m.screen.value = s
            m.message.value = null
            for (language in languages) {
                m.setAppLanguage(AppLanguage.of(language.name))
                val out = java.io.File(language, "images/phoneScreenshots").apply { mkdirs() }
                val scene = androidx.compose.ui.ImageComposeScene(1080, 1920, androidx.compose.ui.unit.Density(1080f / 412f)) {
                    diw.wallet.app.ui.WalletApp(m, scanQr = { null }, scanQrStream = {})
                }
                try {
                    var image = scene.render(0)
                    for (i in 1..12) {
                        Thread.sleep(150)
                        m.message.value = null
                        image = scene.render(i * 100_000_000L)
                    }
                    java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
                } finally {
                    scene.close()
                }
            }
            m.setAppLanguage(AppLanguage.SYSTEM)
        }

        val text = http.post("$base/verifier/sessions") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject { put("client_id_prefix", "x509_san_dns") }.toString())
        }.bodyAsText()
        m.handleUri(DiwJson.parseToJsonElement(text).jsonObject["uri"]!!.jsonPrimitive.content)
        withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Consent || it is PresentationUi.Failed } }
        screen("02-presentation-consent", Screen.Presentation)

        val pdf = diw.testservers.fixtures.PdfComposer.compose("在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明")))
        m.files.import(PickedFile("proof.pdf", pdf), FileOrigin.IMPORTED, null).join()
        val stored = m.files.files.value.first()
        screen("04-file-sign", Screen.FileSign(stored.id))
        m.files.sign(stored, SignerChoice.Wallet("測試使用者"), SignForm.PADES, "", "", timestamp = false, level = SignatureLevel.B_B).join()
        m.files.import(PickedFile("idPhotoRev.pdf", nationalIdPdf()), FileOrigin.EXTRACTED, null).join()
        val idFile = m.files.files.value.first { it.name == "idPhotoRev.pdf" }
        m.files.readNationalId(idFile, "A123456789").join()
        m.files.issueNationalId(assertNotNull(m.files.nationalIdDraft.value), "簽署中") { rsaSigner("測試人員") }.join()
        screen("01-documents", Screen.Home, HomeTab.DOCUMENTS)
        screen("03-files", Screen.Home, HomeTab.FILES)

        m.handleUri(ageRequest("s"))
        val age = assertIs<OfflineUi.AgeChoose>(withTimeout(10.seconds) { m.taiwan.offline.first { it is OfflineUi.AgeChoose || it is OfflineUi.Failed } })
        val request = diw.wallet.core.profile.bonds.BondsAgeRequest.create(18, BondsCredentialSource.TWDIW, "年齡確認", "https://age.example.org/api/zkp/response/abc")
        m.taiwan.offline.value = OfflineUi.AgeChoose(request, age.cards)
        screen("05-age-proof", Screen.Offline)
        screen("06-verify", Screen.Home, HomeTab.VERIFY)
        screen("07-trust-anchors", Screen.TrustAnchors)
    }

    /** Two credentials at once: each opens from the result list, Back returns there, and the details are grouped. */
    @Test
    fun batchIssuanceDetailsAndBackNavigation() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        val results = issue(m, offer(listOf("pid_sd_jwt", "mdl_mdoc")), null)
        assertEquals(2, results.filterIsInstance<IssuanceResult.Issued>().size)
        val first = (results.first() as IssuanceResult.Issued).document
        m.screen.value = Screen.DocumentDetail(first.identifier, from = Screen.Issuance)
        assertTrue(m.back())
        assertEquals(Screen.Issuance, m.screen.value)
        assertTrue(m.back())
        assertEquals(Screen.Home, m.screen.value)
        // Another tab goes back to the documents tab first; the documents tab leaves the app.
        m.tab.value = HomeTab.HISTORY
        assertTrue(m.back())
        assertEquals(HomeTab.DOCUMENTS, m.tab.value)
        assertFalse(m.back())
        // A page opened from several places returns to where it was opened, else to its own group.
        m.screen.value = Screen.DocumentDetail(first.identifier)
        m.screen.value = Screen.TrustAnchors
        assertTrue(m.back())
        assertEquals(Screen.DocumentDetail(first.identifier), m.screen.value)
        m.screen.value = Screen.Home
        m.screen.value = Screen.Settings
        m.screen.value = Screen.SettingsPage(diw.wallet.app.SettingsSection.TRUST)
        m.screen.value = Screen.TrustAnchors
        assertTrue(m.back())
        assertEquals(Screen.SettingsPage(diw.wallet.app.SettingsSection.TRUST), m.screen.value)
        assertTrue(m.back())
        assertEquals(Screen.Settings, m.screen.value)
        assertTrue(m.back())
        assertEquals(Screen.Home, m.screen.value)

        for (r in results.filterIsInstance<IssuanceResult.Issued>()) {
            val doc = r.document
            val cred = doc.getCertifiedCredentials().first()
            val sections = CredentialDetails.credential(doc.issuanceRecord, cred).associateBy { it.title }
            val chain = sections.getValue("發行者簽章").rows.first { it.certs.isNotEmpty() }.certs
            val key = sections.getValue("持有者金鑰").rows
            assertTrue(key.any { it.label == "公鑰指紋（JWK SHA-256）" }, "key rows: $key")
            assertTrue(key.none { "\"x\"" in it.value || "\"d\"" in it.value }, "raw JWK shown: $key")
            assertTrue(sections.getValue("狀態清單").rows.any { it.label == "索引（idx）" })
            val cert = CredentialDetails.certificate(chain.first()).associateBy { it.title }
            assertTrue(cert.getValue("基本資訊").rows.any { it.label == "版本" && it.value == "v3" })
            assertTrue(cert.getValue("指紋").rows.first { it.label == "SHA-256" }.value.count { c -> c == ':' } == 31)
            assertTrue(cert.getValue("指紋").rows.first { it.label == "SHA-1" }.value.count { c -> c == ':' } == 19)

            m.checkStatus(doc).join()
            val status = CredentialDetails.status(m.statuses.value.getValue(doc.identifier).status).associateBy { it.title }
            assertEquals("VALID（0x00）", status.getValue("狀態查詢結果").rows.first { it.label == "狀態值" }.value)
            val token = status.getValue("狀態清單權杖").rows
            assertTrue(token.any { it.label == "每項位元數（bits）" }, "token rows: $token")
            assertTrue(token.any { it.certs.isNotEmpty() }, "status list signer is listed: $token")
        }
        // Country codes are shown as issued, not as the document type's option name.
        val mdl = results.filterIsInstance<IssuanceResult.Issued>().first { it.document.issuanceRecord?.format == "mso_mdoc" }
        val claims = diw.wallet.core.credential.ClaimReader.read(mdl.credentials.first(), m.documentTypes).associate { it.path.last() to it.value }
        assertEquals("TW", claims["issuing_country"], "claims: $claims")
    }

    /**
     * Statuses are kept current without a tap: the issuance queries the new document, a revocation is found by the
     * next background run, announced and recorded, and the results survive a restart. A failed query keeps the
     * last meaningful result.
     */
    @Test
    fun statusMonitorAnnouncesRevocationAndKeepsResults() = runBlocking<Unit> {
        start()
        val storage = EphemeralStorage()
        val (m, _) = newWallet(storage)
        val issued = assertIs<IssuanceResult.Issued>(issue(m, offer(listOf("pid_sd_jwt")), null).single())
        val id = issued.document.identifier
        val first = withTimeout(30.seconds) { m.statuses.first { it[id] != null } }.getValue(id)
        assertEquals(org.multipaz.revocation.RevocationCheckState.VALID, first.status.state)
        // The list chains to a TEST anchor: valid, but a test result never shows as a plain pass.
        assertEquals(TrustEnvironment.TEST, first.status.environment)
        assertEquals(diw.wallet.core.status.StatusVerdict.CAUTION, m.status.decision(issued.document).verdict)
        assertTrue(m.status.decision(issued.document).test)
        // A PID is an identity document: its status is judged at high risk.
        assertEquals(diw.wallet.core.status.RiskLevel.HIGH, m.status.decision(issued.document).risk)

        val list = first.status.uri!!.substringAfterLast('/')
        http.post("$base/issuer/admin/status") {
            contentType(ContentType.Application.Json)
            setBody(buildJsonObject { put("list", list); put("idx", first.status.index!!); put("status", 1) }.toString())
        }
        m.status.refreshDue(force = true)
        val revoked = withTimeout(30.seconds) {
            m.statuses.first { it[id]?.status?.state == org.multipaz.revocation.RevocationCheckState.INVALID }
        }.getValue(id)
        assertNull(revoked.lastError)
        assertEquals(diw.wallet.core.status.StatusVerdict.REJECT, m.status.decision(issued.document).verdict)
        val entry = withTimeout(10.seconds) { m.history.first { h -> h.any { it.kind == HistoryKind.STATUS } } }.first { it.kind == HistoryKind.STATUS }
        assertEquals("INVALID", entry.status)
        assertEquals(listOf(issued.document.displayName), entry.documents)

        // Offline: the query fails, the revocation stays and the failure is noted.
        server?.stop(100, 500)
        server = null
        m.checkStatus(issued.document).join()
        val offline = m.statuses.value.getValue(id)
        assertEquals(org.multipaz.revocation.RevocationCheckState.INVALID, offline.status.state)
        assertNotNull(offline.lastError)

        // A restart reads the stored results.
        val again = WalletModel(TestPlatform(storage))
        again.init()
        again.legal.acceptAll()
        assertEquals(org.multipaz.revocation.RevocationCheckState.INVALID, again.statuses.value.getValue(id).status.state)
    }

    /**
     * A reader as an NFC tag, routed by application as Android's HCE service does: NDEF engagement goes to the
     * wallet's [helper], NFC CCE to [cce] (6A82 without one), data transfer to its NFC transport.
     */
    private class LoopbackTag(
        private val helper: org.multipaz.mdoc.nfc.MdocNfcEngagementHelper?,
        /** 261 is a reader limited to short APDUs, as PC/SC contactless readers are. */
        override val maxTransceiveLength: Int = 65536,
        private val cce: org.multipaz.mdoc.nfc.MdocNfcCceEngagementHelper? = null,
        /** The phone leaves the reader when the wallet takes longer than this to answer an APDU. */
        private val leaveAfter: kotlin.time.Duration? = null,
        private val onLeave: () -> Unit = {},
    ) : org.multipaz.nfc.NfcIsoTag() {
        private var selected: ByteString? = null
        // The phone leaves the field: the card emulation side drops its transport, as Android's HCE service does.
        override suspend fun close() = org.multipaz.mdoc.transport.NfcTransportMdoc.onDeactivated()
        override suspend fun updateDialogMessage(message: String) {}
        override suspend fun transceive(command: org.multipaz.nfc.CommandApdu): org.multipaz.nfc.ResponseApdu {
            val select = command.ins == org.multipaz.nfc.Nfc.INS_SELECT && command.p1 == org.multipaz.nfc.Nfc.INS_SELECT_P1_APPLICATION
            if (select) selected = command.payload
            if (selected == org.multipaz.nfc.Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID) {
                val c = cce ?: return org.multipaz.nfc.ResponseApdu(org.multipaz.nfc.Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                if (leaveAfter == null) return c.processApdu(command)
                return withTimeoutOrNull(leaveAfter) { c.processApdu(command) } ?: run {
                    c.processDeactivated(org.multipaz.nfc.NfcDeactivationReason.LINK_LOSS)
                    onLeave()
                    throw org.multipaz.nfc.NfcTagLostException("The phone left the reader")
                }
            }
            if (selected == org.multipaz.nfc.Nfc.NDEF_APPLICATION_ID) {
                return helper?.processApdu(command) ?: org.multipaz.nfc.ResponseApdu(org.multipaz.nfc.Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            }
            if (selected != org.multipaz.nfc.Nfc.ISO_MDOC_NFC_DATA_TRANSFER_APPLICATION_ID) return org.multipaz.nfc.ResponseApdu(org.multipaz.nfc.Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
            // The wallet opens its NFC transport just after the handover; until then a SELECT finds no transport (6A82)
            // and is sent again. Any other APDU waits: NFC is half duplex, so the answer to the last ENVELOPE carries the
            // wallet's response, which comes after the user's consent.
            repeat(if (select) 40 else 1) {
                val answer = org.multipaz.mdoc.transport.NfcTransportMdoc.processCommandApdu(command)
                if (!select || answer.status != org.multipaz.nfc.Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND) return answer
                kotlinx.coroutines.delay(500)
            }
            error("No answer from the wallet's NFC transport")
        }
    }

    /**
     * In-person presentation by NFC tap (ISO/IEC 18013-5): negotiated handover choosing NFC data transfer, the
     * reader's request on the wallet's own consent screen, the App PIN for the software key, a DeviceResponse the
     * reader verifies, and the history entry.
     */
    @Test
    fun nfcProximityPresentation() = runBlocking<Unit> {
        start()
        val (m, p) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(m, offer(listOf("mdl_mdoc")), null).single())
        m.refreshDocuments().join()
        m.proximity.transportFactory = object : org.multipaz.mdoc.transport.MdocTransportFactory {
            override fun createTransport(
                connectionMethod: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod,
                role: org.multipaz.mdoc.role.MdocRole,
                options: org.multipaz.mdoc.transport.MdocTransportOptions,
            ): org.multipaz.mdoc.transport.MdocTransport = org.multipaz.mdoc.transport.NfcTransportMdoc(role, options, connectionMethod)
        }
        // Not listening: no engagement is offered for a tap.
        assertNull(m.proximity.nfcEngagement())
        m.proximity.open()
        assertEquals(Screen.Proximity, m.screen.value)
        val tag = LoopbackTag(assertNotNull(m.proximity.nfcEngagement(staticHandover = false)))
        val nfc = org.multipaz.mdoc.connectionmethod.MdocConnectionMethod.Nfc(commandDataFieldMaxLength = 0xffff, responseDataFieldMaxLength = 0x10000)
        val handoverOnly = org.multipaz.mdoc.nfc.MdocReaderNfcHandoverOptions(engagementType = org.multipaz.mdoc.nfc.MdocReaderNfcEngagementType.NFC_CONNECTION_HANDOVER_ONLY)
        val handover = assertNotNull(withTimeout(30.seconds) { org.multipaz.mdoc.nfc.mdocReaderNfcHandover(tag, listOf(nfc), handoverOnly) })
        val method = handover.connectionMethods.single() as org.multipaz.mdoc.connectionmethod.MdocConnectionMethod.Nfc

        val eReaderKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256)
        val reader = org.multipaz.mdoc.transport.NfcTransportMdocReader(org.multipaz.mdoc.role.MdocRole.MDOC_READER, org.multipaz.mdoc.transport.MdocTransportOptions(), method)
        reader.setTag(tag)
        // open() runs its I/O loop in the caller's scope, which therefore stays active until the reader is closed.
        val engagement = org.multipaz.mdoc.engagement.DeviceEngagement.fromDataItem(org.multipaz.cbor.Cbor.decode(handover.encodedDeviceEngagement.toByteArray()))
        reader.open(engagement.eDeviceKeyBytes)
        val transcript = org.multipaz.cbor.buildCborArray {
            add(org.multipaz.cbor.Tagged(org.multipaz.cbor.Tagged.ENCODED_CBOR, org.multipaz.cbor.Bstr(handover.encodedDeviceEngagement.toByteArray())))
            add(org.multipaz.cbor.Tagged(org.multipaz.cbor.Tagged.ENCODED_CBOR, org.multipaz.cbor.Bstr(org.multipaz.cbor.Cbor.encode(eReaderKey.publicKey.toCoseKey().toDataItem()))))
            add(handover.handover)
        }
        val encodedTranscript = org.multipaz.cbor.Cbor.encode(transcript)
        val session = org.multipaz.mdoc.sessionencryption.SessionEncryption(
            role = org.multipaz.mdoc.role.MdocRole.MDOC_READER,
            eSelfKey = eReaderKey,
            remotePublicKey = engagement.eDeviceKey,
            encodedSessionTranscript = encodedTranscript,
        )
        val request = org.multipaz.mdoc.request.DeviceRequestGenerator(encodedTranscript).addDocumentRequest(
            docType = "org.iso.18013.5.1.mDL",
            itemsToRequest = mapOf("org.iso.18013.5.1" to mapOf("family_name" to false, "given_name" to false)),
            requestInfo = null,
            readerKey = null,
            signatureAlgorithm = org.multipaz.crypto.Algorithm.UNSET,
            readerKeyCertificateChain = null,
        ).generate()
        // The reader waits for the response while the user reads the request.
        val exchange = async(Dispatchers.Default) {
            reader.sendMessage(session.encryptMessage(request, null))
            reader.waitForMessage()
        }

        val consent = withTimeout(30.seconds) { m.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
        assertIs<ProximityUi.Consent>(consent, "consent: $consent")
        assertEquals(ProximityChannel.NFC, consent.channel)
        // No reader authentication: the reader cannot be identified (T4), shown as such.
        assertEquals(TrustTier.T4, consent.trust.tier)
        assertTrue(consent.chain.isEmpty())
        assertEquals(2, consent.items.single().claims.size)
        val pins = p.pinPrompts
        m.proximity.approve(consent)

        val (plain, _) = session.decryptMessage(withTimeout(30.seconds) { exchange.await() })
        val response = org.multipaz.mdoc.response.DeviceResponse.fromDataItem(org.multipaz.cbor.Cbor.decode(assertNotNull(plain)))
        response.verify(sessionTranscript = transcript)
        val doc = response.documents.single()
        assertEquals("org.iso.18013.5.1.mDL", doc.docType)
        assertEquals(setOf("family_name", "given_name"), doc.issuerNamespaces.data.getValue("org.iso.18013.5.1").keys)
        assertEquals(pins + 1, p.pinPrompts, "the software key is unlocked with the App PIN")

        val done = withTimeout(30.seconds) { m.proximity.state.first { it is ProximityUi.Done || it is ProximityUi.Failed } }
        assertIs<ProximityUi.Done>(done, "done: $done")
        val entry = withTimeout(10.seconds) { m.history.first { h -> h.any { it.kind == HistoryKind.PRESENTED } } }.first { it.kind == HistoryKind.PRESENTED }
        assertTrue(entry.note!!.contains("NFC"), "note: ${entry.note}")
        assertEquals(2, entry.claims.size)
        assertTrue(m.back())
        assertFalse(m.proximity.listening.value)
        reader.close()
    }

    /** An NFC reader handed one tag, like a phone held to it. */
    private class LoopbackReader(private val tag: org.multipaz.nfc.NfcIsoTag) : org.multipaz.nfc.NfcTagReader {
        override val external = true
        override val dialogAlwaysShown = false
        override suspend fun <T : Any> scan(
            message: String?,
            tagInteractionFunc: suspend (tag: org.multipaz.nfc.NfcIsoTag) -> T?,
            options: org.multipaz.nfc.NfcScanOptions,
            context: kotlin.coroutines.CoroutineContext,
        ): T = try {
            tagInteractionFunc(tag) ?: error("The tag is not an mdoc")
        } catch (e: Throwable) {
            tag.close()
            throw e
        }
    }

    /** An NFC reader the phone is held to again and again: each tap is a new tag from [nextTap]. */
    private class RetapReader(private val nextTap: suspend () -> org.multipaz.nfc.NfcIsoTag) : org.multipaz.nfc.NfcTagReader {
        val taps = java.util.concurrent.atomic.AtomicInteger()
        override val external = true
        override val dialogAlwaysShown = false
        override suspend fun <T : Any> scan(
            message: String?,
            tagInteractionFunc: suspend (tag: org.multipaz.nfc.NfcIsoTag) -> T?,
            options: org.multipaz.nfc.NfcScanOptions,
            context: kotlin.coroutines.CoroutineContext,
        ): T {
            repeat(3) {
                taps.incrementAndGet()
                val tag = nextTap()
                tagInteractionFunc(tag)?.let { return it }
            }
            error("No answer after three taps")
        }
    }

    /**
     * Two wallets with NFC Concurrent Channel Engagement (ISO/IEC 18013-5 second edition), the data on NFC: the
     * holder's phone leaves the reader once the request arrived and is tapped again while the consent is open; the
     * response goes out on the second tap, bound to its engagement.
     */
    @Test
    fun nfcCceReadWithRetap() = runBlocking<Unit> { cceRead(65536, retap = true) }

    /** NFC CCE through a PC/SC reader limited to short APDUs, in one tap. */
    @Test
    fun nfcCceReadWithShortApdus() = runBlocking<Unit> { cceRead(261, retap = false) }

    /** NFC CCE where both phones have Bluetooth: the holder chooses it and the response comes over Bluetooth. */
    @Test
    fun nfcCceWithBluetooth() = runBlocking<Unit> {
        start()
        val ble = LoopbackBle()
        val (holder, _) = newWallet(bluetooth = true)
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = ble
        val (verifier, _) = newWallet(bluetooth = true)
        verifier.reader.transportFactory = ble
        holder.proximity.open()
        val tag = LoopbackTag(null, 65536, cce = assertNotNull(holder.proximity.nfcCceEngagement()))
        try {
            // A phone's own antenna: after the tap the data may go over Bluetooth.
            verifier.reader.start(NfcReaderOption("Loopback", external = false, reader = LoopbackReader(tag), bluetooth = true), ReaderRequest.MDL_IDENTITY, diw.wallet.core.status.RiskLevel.MEDIUM)
            val consent = withTimeout(60.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
            assertIs<ProximityUi.Consent>(consent, "consent: $consent; reader: ${verifier.reader.state.value}")
            holder.proximity.approve(consent)
            val result = withTimeout(60.seconds) { verifier.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } }
            assertIs<ReaderUi.Result>(result, "result: $result")
            assertNull(result.integrityError)
            assertNotEquals("NFC", result.transport, "the holder chose Bluetooth")
            assertEquals("行動駕照", result.documents.single().title)
            withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done } }
        } finally {
            verifier.reader.close(); holder.proximity.close()
        }
    }

    private suspend fun cceRead(maxTransceive: Int, retap: Boolean) {
        start()
        val (holder, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.open()
        val (verifier, _) = newWallet()
        var tapped = 0
        val reader = RetapReader {
            val tap = assertNotNull(holder.proximity.nfcCceEngagement())
            // Only the first tap ends early: the phone is taken away while the holder reads the request.
            val first = tapped++ == 0
            LoopbackTag(null, maxTransceive, cce = tap, leaveAfter = if (first && retap) 3.seconds else null, onLeave = {
                holder.proximity.nfcCceDeactivated(tap, org.multipaz.nfc.NfcDeactivationReason.LINK_LOSS)
            })
        }
        try {
            verifier.reader.start(NfcReaderOption("Loopback", external = true, reader = reader), ReaderRequest.MDL_IDENTITY, diw.wallet.core.status.RiskLevel.MEDIUM)
            val consent = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
            assertIs<ProximityUi.Consent>(consent, "consent: $consent; reader: ${verifier.reader.state.value}")
            assertEquals(ProximityChannel.NFC, consent.channel)
            if (retap) withTimeout(30.seconds) { while (reader.taps.get() < 2) kotlinx.coroutines.delay(100) }
            holder.proximity.approve(consent)

            val result = withTimeout(60.seconds) { verifier.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } }
            assertIs<ReaderUi.Result>(result, "result: $result")
            assertNull(result.integrityError)
            assertEquals("NFC", result.transport)
            assertEquals(if (retap) 2 else 1, reader.taps.get())
            assertEquals("行動駕照", result.documents.single().title)
            val done = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done || it is ProximityUi.Failed } }
            assertIs<ProximityUi.Done>(done, "holder: $done")
        } finally {
            verifier.reader.close(); holder.proximity.close()
        }
    }

    /**
     * One wallet reads another in person (ISO/IEC 18013-5 mdoc reader): NFC engagement, the request on the holder's
     * consent screen, NFC data transfer, and on the reader the integrity checks, the issuer's trust, the status and the
     * history entry with field names only. [maxTransceive] 261 is a PC/SC reader limited to short APDUs.
     */
    private suspend fun readAnotherWallet(maxTransceive: Int, request: ReaderRequest): ReaderUi.Result {
        start()
        val (holder, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = object : org.multipaz.mdoc.transport.MdocTransportFactory {
            override fun createTransport(
                connectionMethod: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod,
                role: org.multipaz.mdoc.role.MdocRole,
                options: org.multipaz.mdoc.transport.MdocTransportOptions,
            ): org.multipaz.mdoc.transport.MdocTransport = org.multipaz.mdoc.transport.NfcTransportMdoc(role, options, connectionMethod)
        }
        holder.proximity.open()
        val tag = LoopbackTag(assertNotNull(holder.proximity.nfcEngagement(staticHandover = false)), maxTransceive)

        val (verifier, _) = newWallet()
        verifier.reader.open()
        assertEquals(Screen.Reader, verifier.screen.value)
        verifier.reader.start(NfcReaderOption("Loopback", external = true, reader = LoopbackReader(tag)), request, diw.wallet.core.status.RiskLevel.MEDIUM)

        val consent = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
        assertIs<ProximityUi.Consent>(consent, "consent: $consent; reader: ${verifier.reader.state.value}")
        assertTrue(consent.chain.isEmpty(), "the reader does not authenticate")
        holder.proximity.approve(consent)

        val result = withTimeout(60.seconds) { verifier.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } }
        assertIs<ReaderUi.Result>(result, "result: $result")
        assertNull(result.integrityError)
        assertEquals("NFC", result.transport)
        val d = result.documents.single()
        assertEquals("行動駕照", d.title)
        // The test issuer chains to the test IACA: verified, but never official.
        assertEquals(TrustEnvironment.TEST, d.issuerTrust.environment)
        assertEquals(diw.wallet.app.ui.Verdict.CAUTION, diw.wallet.app.ui.readVerdictOf(d, diw.wallet.core.status.RiskLevel.MEDIUM))
        assertEquals(org.multipaz.revocation.RevocationCheckState.VALID, d.status.state)

        val entry = withTimeout(10.seconds) { verifier.history.first { h -> h.any { it.kind == HistoryKind.VERIFIED } } }.first { it.kind == HistoryKind.VERIFIED }
        assertTrue(entry.note!!.contains("感應查驗"), "note: ${entry.note}")
        assertEquals(d.claims.map { it.label }, entry.claims)
        assertNull(entry.failure)
        withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done } }
        assertTrue(verifier.back())
        assertEquals(HomeTab.VERIFY, verifier.tab.value)
        return result
    }

    /**
     * Two wallets in person without NFC: the verifier scans the holder's QR code and reads over Bluetooth as a
     * verifier profile, so the request carries reader authentication and the declaration with the verifier's own
     * driving licence as evidence; the holder checks the declaration against the session before asking.
     */
    @Test
    fun qrBluetoothReadAsVerifierProfile() = runBlocking<Unit> {
        start()
        val ble = LoopbackBle()
        val (holder, _) = newWallet(bluetooth = true)
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = ble
        val (verifier, _) = newWallet(bluetooth = true)
        assertIs<IssuanceResult.Issued>(issue(verifier, offer(listOf("mdl_mdoc")), null).single())
        verifier.refreshDocuments().join()
        verifier.reader.transportFactory = ble
        val ownLicence = verifier.documents.value.single().identifier
        val profile = VerifierProfile(id = "counter", partyName = "Che-Chuan Lin", purpose = "Identity check at the counter", partyEvidence = listOf(ownLicence))
        verifier.verifier.save(profile).join()
        try {
            holder.proximity.open()
            holder.proximity.showQr()
            val qr = withTimeout(10.seconds) { holder.proximity.state.first { (it as? ProximityUi.Ready)?.qr != null || it is ProximityUi.Failed } }
            val code = assertNotNull((qr as? ProximityUi.Ready)?.qr, "holder: $qr")
            assertNotNull(ReaderModel.engagementOf(code))

            verifier.reader.open()
            verifier.reader.startQr(code, ReaderRequest.MDL_IDENTITY, diw.wallet.core.status.RiskLevel.MEDIUM, ReaderIdentity(profile, "Identity check at the counter"))
            val consent = withTimeoutOrNull(60.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
            assertIs<ProximityUi.Consent>(consent, "consent: ${holder.proximity.state.value}; reader: ${verifier.reader.state.value}")
            assertEquals(ProximityChannel.QR, consent.channel)
            assertEquals("Che-Chuan Lin", consent.chain.single().subject.components[org.multipaz.asn1.OID.COMMON_NAME.oid]?.value)
            assertNull(consent.declarationNote)
            val declared = consent.attestations.single()
            val id = assertNotNull(declared.identity, declared.problems.toString())
            assertTrue(id.bound, id.problems.toString())
            assertEquals("Che-Chuan Lin", declared.name)
            assertEquals(listOf("Identity check at the counter"), declared.purposes)
            assertTrue(id.evidence.single().passed, id.evidence.toString())
            assertEquals(emptyList(), id.outsideDeclaration)
            holder.proximity.approve(consent)

            val result = withTimeout(60.seconds) { verifier.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } }
            assertIs<ReaderUi.Result>(result, "result: $result")
            assertNull(result.integrityError)
            assertEquals("Che-Chuan Lin", result.asProfile)
            assertEquals("行動駕照", result.documents.single().title)
            withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done } }
        } finally {
            verifier.reader.close(); holder.proximity.close()
        }
    }

    @Test
    fun proximityZkAgeOver18() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name").startsWith("Windows", ignoreCase = true))
        start()
        val (holder, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = object : org.multipaz.mdoc.transport.MdocTransportFactory {
            override fun createTransport(
                connectionMethod: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod,
                role: org.multipaz.mdoc.role.MdocRole,
                options: org.multipaz.mdoc.transport.MdocTransportOptions,
            ): org.multipaz.mdoc.transport.MdocTransport = org.multipaz.mdoc.transport.NfcTransportMdoc(role, options, connectionMethod)
        }
        holder.proximity.open()
        val tag = LoopbackTag(assertNotNull(holder.proximity.nfcEngagement(staticHandover = false)), 65536)
        val (reader, _) = newWallet()
        try {
            reader.reader.start(NfcReaderOption("Loopback", external = true, reader = LoopbackReader(tag)),
                ReaderRequest.AGE_OVER_18, diw.wallet.core.status.RiskLevel.MEDIUM, requireZk = true)
            val consent = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
            assertTrue(consent is ProximityUi.Consent, (consent as? ProximityUi.Failed)?.message + " / reader: " + reader.reader.state.value)
            holder.proximity.approve(consent)
            val result = withTimeout(180.seconds) { reader.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } }
            assertTrue(result is ReaderUi.Result)
            assertNull(result.integrityError)
            assertTrue(result.documents.isEmpty())
            val proof = result.zkDocuments.single()
            assertEquals(listOf("是"), proof.claims.map { it.value })
            assertEquals(TrustEnvironment.TEST, proof.issuerTrust.environment)
            val record = withTimeout(10.seconds) { reader.history.first { h -> h.any { it.kind == HistoryKind.VERIFIED } } }
                .first { it.kind == HistoryKind.VERIFIED }
            assertEquals(proof.claims.map { it.label }, record.claims)
            assertNull(record.failure)
            withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done } }
        } finally {
            tag.close(); reader.reader.close(); holder.proximity.close()
        }
    }

    @Test
    fun proximityZkRequiredCannotFallBackOnWindows() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name").startsWith("Windows", ignoreCase = true))
        start()
        val (holder, _) = newWallet(platformName = "Windows 11")
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("mdl_mdoc")), null).single())
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = object : org.multipaz.mdoc.transport.MdocTransportFactory {
            override fun createTransport(
                connectionMethod: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod,
                role: org.multipaz.mdoc.role.MdocRole,
                options: org.multipaz.mdoc.transport.MdocTransportOptions,
            ): org.multipaz.mdoc.transport.MdocTransport = org.multipaz.mdoc.transport.NfcTransportMdoc(role, options, connectionMethod)
        }
        holder.proximity.open()
        val tag = LoopbackTag(assertNotNull(holder.proximity.nfcEngagement(staticHandover = false)), 65536)
        val (reader, _) = newWallet()
        try {
            reader.reader.start(NfcReaderOption("Loopback", external = true, reader = LoopbackReader(tag)),
                ReaderRequest.AGE_OVER_18, diw.wallet.core.status.RiskLevel.MEDIUM, requireZk = true)
            val state = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
            assertTrue(state is ProximityUi.Failed)
            assertTrue(state.message.contains("Windows"), state.message)
            assertFalse(reader.reader.state.value is ReaderUi.Result)
        } finally {
            tag.close(); reader.reader.close(); holder.proximity.close()
        }
    }

    @Test
    fun nfcReaderVerifiesAnotherWallet() = runBlocking<Unit> {
        val d = readAnotherWallet(65536, ReaderRequest.MDL_IDENTITY).documents.single()
        val values = d.claims.associate { it.label to it.value }
        assertTrue("Lin" in values.values && "Che-Chuan" in values.values, "claims: $values")
        assertEquals(3, d.claims.size, "only what the credential holds and the request asked for: $values")
    }

    @Test
    fun nfcReaderWithShortApdus() = runBlocking<Unit> {
        val d = readAnotherWallet(261, ReaderRequest.AGE_OVER_18).documents.single()
        assertEquals(listOf("是"), d.claims.map { it.value })
    }

    /**
     * A passport read from its chip becomes a Photo ID mdoc that another wallet reads over NFC: self-issued (T3),
     * and without the security object its data cannot be checked against the issuing state. A stored text naming
     * the passport number is listed as a related document.
     */
    @Test
    fun photoIdFromPassportIsReadOverNfc() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        val zone = ("P<TWNLIN<<CHE<CHUAN".padEnd(44, '<') + "3123456780TWN9001155M3001017" + "A123456789<<<<" + "24").encodeToByteArray()
        fun tlv(tag: ByteArray, value: ByteArray) = tag + (if (value.size < 128) byteArrayOf(value.size.toByte()) else byteArrayOf(0x81.toByte(), value.size.toByte())) + value
        val dg1 = tlv(byteArrayOf(0x61), tlv(byteArrayOf(0x5F, 0x1F), zone))
        val dump = diw.wallet.core.document.mrtd.MrtdDump(files = mapOf("DG1" to kotlin.io.encoding.Base64.encode(dg1)), access = "BAC", readAt = kotlin.time.Clock.System.now().epochSeconds)
        holder.files.import(PickedFile("passport.emrtd.json", dump.encode()), FileOrigin.IMPORTED, null).join()
        holder.files.import(PickedFile("note.txt", "護照號碼 312345678，LIN CHE CHUAN".encodeToByteArray()), FileOrigin.IMPORTED, null).join()
        val passport = holder.files.files.value.first { it.report?.format == diw.wallet.core.document.DocumentFormat.EMRTD }
        val links = holder.files.travelDocumentLinks(passport)
        assertEquals(listOf("note.txt"), links.map { it.file.name })
        assertTrue(links.single().sameName)

        holder.files.issuePhotoId(passport).join()
        assertNull(holder.files.error.value, "photo id: ${holder.files.error.value}")
        val photoId = holder.documents.value.single { it.identifier == holder.files.file(passport.id)?.photoIdDocumentId }
        assertEquals(diw.wallet.core.document.derived.TravelDocumentPhotoId.DOCTYPE, photoId.issuanceRecord?.docType)
        // Named by the passport (kind, state, expiry), not by the holder or the file; a name given before is renamed once.
        val named = assertNotNull(photoId.displayName)
        assertTrue("TWN" in named && "2030-01-01" in named && "passport" !in named && "312345678" !in named, named)
        photoId.edit { displayName = "Photo ID・old name" }
        holder.updateSettings { it.copy(derivedNames = 0) }.join()
        holder.files.renameDerived()
        assertEquals(named, holder.documentStore.lookupDocument(photoId.identifier)?.displayName)
        assertEquals(FilesModel.DERIVED_NAMES, holder.settings.derivedNames)
        holder.refreshDocuments().join()
        holder.proximity.transportFactory = object : org.multipaz.mdoc.transport.MdocTransportFactory {
            override fun createTransport(
                connectionMethod: org.multipaz.mdoc.connectionmethod.MdocConnectionMethod,
                role: org.multipaz.mdoc.role.MdocRole,
                options: org.multipaz.mdoc.transport.MdocTransportOptions,
            ): org.multipaz.mdoc.transport.MdocTransport = org.multipaz.mdoc.transport.NfcTransportMdoc(role, options, connectionMethod)
        }
        holder.proximity.open()
        val tag = LoopbackTag(assertNotNull(holder.proximity.nfcEngagement(staticHandover = false)))
        val (verifier, _) = newWallet()
        verifier.reader.open()
        verifier.reader.start(NfcReaderOption("Loopback", external = true, reader = LoopbackReader(tag)), ReaderRequest.PHOTO_ID, diw.wallet.core.status.RiskLevel.MEDIUM)
        val consent = withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
        holder.proximity.approve(assertIs<ProximityUi.Consent>(consent, "consent: $consent; reader: ${verifier.reader.state.value}"))
        val result = assertIs<ReaderUi.Result>(withTimeout(60.seconds) { verifier.reader.state.first { it is ReaderUi.Result || it is ReaderUi.Failed } })
        assertNull(result.integrityError)
        val d = result.documents.single()
        assertEquals(diw.wallet.core.trust.TrustTier.T3, d.issuerTrust.tier)
        assertTrue(diw.wallet.core.trust.TrustLabel.SELF_ISSUED in d.issuerTrust.labels)
        assertTrue(d.claims.any { it.value == "LIN" }, "claims: ${d.claims}")
        assertEquals(listOf(diw.wallet.core.document.Check.NOT_CHECKED), d.evidence.map { it.check }, "evidence: ${d.evidence}")
        withTimeout(30.seconds) { holder.proximity.state.first { it is ProximityUi.Done } }
    }

    /** Without PC/SC (no pcscd, no reader) the list is empty with a reason, never an error. */
    @Test
    fun pcscListWithoutReaders() {
        val list = diw.wallet.app.desktop.PcscReaders.list()
        if (list.readers.isEmpty()) assertNotNull(list.problem)
    }

    /**
     * The Digital Credentials API with the ISO mdoc protocol (ISO/IEC 18013-7 Annex C): the page's DeviceRequest on the
     * wallet's consent screen, and a DeviceResponse HPKE-encrypted to the page's key and bound to its origin, which
     * the page decrypts and verifies.
     */
    @Test
    fun dcApiIsoMdocPresentation() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(m, offer(listOf("mdl_mdoc")), null).single())
        m.refreshDocuments().join()
        val origin = "https://verifier.example.com"
        val nonce = ByteString(diw.wallet.core.jose.PlatformCrypto.randomBytes(16))
        val pageKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256)
        val request = org.multipaz.verification.VerificationUtil.generateDcRequestMdoc(
            exchangeProtocols = listOf("org-iso-mdoc"),
            docType = "org.iso.18013.5.1.mDL",
            claims = listOf(org.multipaz.request.MdocRequestedClaim(docType = "org.iso.18013.5.1.mDL", namespaceName = "org.iso.18013.5.1", dataElementName = "family_name", intentToRetain = false)),
            nonce = nonce,
            origin = origin,
            responseEncryptionKey = pageKey.publicKey,
            verifierIdentities = emptyList(),
            zkSystemSpecs = emptyList(),
        )
        val entry = request["requests"]!!.jsonArray.single().jsonObject
        val answer = async(Dispatchers.Default) { m.proximity.presentDcApi("org-iso-mdoc", entry["data"]!!.jsonObject, origin, null) }
        val consent = withTimeout(30.seconds) { m.proximity.state.first { it is ProximityUi.Consent || it is ProximityUi.Failed } }
        assertIs<ProximityUi.Consent>(consent, "consent: $consent")
        assertEquals(ProximityChannel.DC_API, consent.channel)
        assertEquals(origin, consent.verifier, "an unauthenticated page is named by its origin")
        m.proximity.approve(consent)
        val response = assertNotNull(withTimeout(30.seconds) { answer.await() })
        val clear = org.multipaz.verification.VerificationUtil.decryptDcResponse(response, nonce, origin, org.multipaz.crypto.AsymmetricKey.anonymous(pageKey))
        assertIs<org.multipaz.verification.MdocApiDcResponse>(clear)
        val deviceResponse = org.multipaz.mdoc.response.DeviceResponse.fromDataItem(clear.deviceResponse)
        deviceResponse.verify(sessionTranscript = clear.sessionTranscript)
        assertEquals(setOf("family_name"), deviceResponse.documents.single().issuerNamespaces.data.getValue("org.iso.18013.5.1").keys)
        val entryLog = withTimeout(10.seconds) { m.history.first { h -> h.any { it.kind == HistoryKind.PRESENTED } } }.first { it.kind == HistoryKind.PRESENTED }
        assertTrue(entryLog.note!!.contains("Annex C"), "note: ${entryLog.note}")
    }

    /**
     * A held document follows its trust sources: removing the anchor it was trusted through judges it again (here it
     * moves to another anchor, then to no anchor), and adding an anchor brings an unanchored document under it. Each
     * change is written to the document and recorded.
     */
    @Test
    fun trustSourceChangesReevaluateHeldDocuments() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(m, offer(listOf("mdl_mdoc")), null).single())
        m.refreshDocuments().join()
        suspend fun record(): diw.wallet.core.oid4vci.IssuanceRecord {
            m.refreshDocuments().join()
            return assertNotNull(m.documents.value.single().issuanceRecord)
        }
        assertEquals("DIW TEST IACA", record().anchorName)
        val pem = http.get("$base/pki/iaca.pem").bodyAsText()
        m.importAnchor(pem, "Example IACA", setOf(diw.wallet.core.trust.TrustRole.ISSUER)).join()
        // Already anchored: a new source does not move it.
        assertEquals("DIW TEST IACA", record().anchorName)

        m.loadAnchors().join()
        val testIaca = m.anchors.value!!.first {
            it.environment == TrustEnvironment.TEST && it.role == diw.wallet.core.trust.TrustRole.ISSUER && it.metadata.displayName == "DIW TEST IACA"
        }
        m.removeAnchor(testIaca).join()
        assertEquals("Example IACA", record().anchorName)
        assertEquals(TrustEnvironment.USER, record().trustEnvironment)

        val user = m.anchors.value!!.first { it.environment == TrustEnvironment.USER }
        m.removeAnchor(user).join()
        assertNull(record().anchorName, "the removed anchor is no longer shown")
        assertNull(record().trustEnvironment)

        m.importAnchor(pem, "Example IACA", setOf(diw.wallet.core.trust.TrustRole.ISSUER)).join()
        assertEquals("Example IACA", record().anchorName)
        // History entries are written in the background.
        val notes = withTimeout(10.seconds) {
            m.history.first { h -> h.count { it.kind == HistoryKind.STATUS } >= 3 }
        }.filter { it.kind == HistoryKind.STATUS }.mapNotNull { it.note }
        assertTrue(notes.any { "移除信任錨點「DIW TEST IACA」" in it }, "notes: $notes")
        assertTrue(notes.any { "移除信任錨點「Example IACA」" in it }, "notes: $notes")
        assertTrue(notes.any { "加入信任錨點" in it }, "notes: $notes")
    }

    /**
     * A DID the user trusts stays trusted when its Linked Domains configuration cannot be verified: the user's own
     * decision is asked before the domain linkage, whose failure would otherwise make it T4.
     */
    @Test
    fun userTrustedDidOverridesBrokenDomainLink() = runBlocking<Unit> {
        val host = "partner.mock.example"
        val did = "did:web:$host"
        val jwk = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey.toJwk()
        val doc = buildJsonObject {
            put("id", did)
            putJsonArray("verificationMethod") {
                add(buildJsonObject { put("id", "$did#key1"); put("type", "JsonWebKey2020"); put("controller", did); put("publicKeyJwk", jwk) })
            }
            putJsonArray("assertionMethod") { add("$did#key1") }
            putJsonArray("service") {
                add(buildJsonObject { put("id", "$did#domain"); put("type", "LinkedDomains"); put("serviceEndpoint", "https://$host/") })
            }
        }
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            if (request.url.host == host && request.url.encodedPath == "/.well-known/did.json") {
                respond(doc.toString(), io.ktor.http.HttpStatusCode.OK, io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                // The domain's did-configuration.json, the TWDIW list and anything else are unreachable.
                respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        val before = assertNotNull(m.didTrust.decide(did, diw.wallet.core.trust.TrustRole.ISSUER))
        assertEquals(TrustTier.T4, before.tier, "an unverifiable domain link alone is T4")
        m.trustDid(did, "Partner", setOf(diw.wallet.core.trust.TrustRole.ISSUER)).join()
        val after = assertNotNull(m.didTrust.decide(did, diw.wallet.core.trust.TrustRole.ISSUER))
        assertEquals(TrustTier.T2, after.tier)
        assertEquals(TrustEnvironment.USER, after.environment)
        assertEquals("Partner", after.anchorName)
    }

    /**
     * The production server: the access token goes only to that server, its signing root is trusted only after the
     * fingerprint the wallet computes matches the one the server states, and a changed root is flagged, not accepted.
     */
    /** The OPRF key hash comes from the server's /info only when it lists the oprf feature and a well-formed hash. */
    @Test
    fun theServersOprfKeyHashIsReadFromItsInfo() = runBlocking<Unit> {
        val host = "diw.example.org"
        var features = listOf("relay")
        var hash: String? = "0x2999856dbf71ded2838925cd1c239540bdc4f8a4a828872c6a9fca6"
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            if (request.url.host == host && request.url.encodedPath == "/info") respond(buildJsonObject {
                putJsonArray("features") { features.forEach { add(it) } }
                put("oprf", buildJsonObject { put("keyId", "1"); put("pk", buildJsonObject { put("x", "0x1"); put("y", "0x2"); hash?.let { put("hash", it) } }) })
            }.toString(), io.ktor.http.HttpStatusCode.OK, io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json"))
            else respond("not found", io.ktor.http.HttpStatusCode.NotFound)
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        assertNull(m.server.oprfKeyHash("https://$host"), "not listed as a feature")
        features = listOf("relay", "oprf")
        assertEquals(hash, m.server.oprfKeyHash("https://$host"))
        hash = "not-a-hash"
        assertNull(m.server.oprfKeyHash("https://$host"))
        hash = null
        assertNull(m.server.oprfKeyHash("https://$host"))
    }

    /**
     * Signing through the production server's SP: the server is used only when its /info lists twfido with an
     * environment, the ID number is not sent otherwise, and in the production environment the certificate the first
     * answer carries must be issued by MOICA G3; a UAT certificate is only marked.
     */
    @Test
    fun theServersMobileMoicaSpIsCheckedBeforeAndAfterUse() = runBlocking<Unit> {
        val host = "diw.example.org"
        var features = listOf("relay")
        var environment: String? = null
        val posted = java.util.Collections.synchronizedList(ArrayList<String>())
        val rsa = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        fun rsaSign(data: ByteArray): ByteArray = java.security.Signature.getInstance("SHA256withRSA").run { initSign(rsa.private); update(data); sign() }
        val cert = diw.wallet.core.document.sign.DocumentSigning.selfIssuedCertificate(
            rsa.public.encoded, "測試持有人", { rsaSign(it) }, diw.wallet.core.document.sign.SignerKeyType.RSA, 30,
        )
        val data = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()
        val b64 = java.util.Base64.getEncoder()
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            val json = io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json")
            val path = request.url.encodedPath
            when {
                request.url.host == host && path == "/info" -> respond(buildJsonObject {
                    put("name", "diw-wallet-server")
                    putJsonArray("features") { features.forEach { add(it) } }
                    environment?.let { put("twfido", buildJsonObject { put("environment", it) }) }
                }.toString(), io.ktor.http.HttpStatusCode.OK, json)
                request.url.host == host && path == "/twfido/sign" -> {
                    val o = DiwJson.parseToJsonElement((request.body as io.ktor.http.content.TextContent).text).jsonObject
                    posted += o["idNumber"]!!.jsonPrimitive.content
                    val n = posted.size
                    data["s$n"] = java.util.Base64.getDecoder().decode(o["data"]!!.jsonPrimitive.content)
                    val ticket = java.util.Base64.getUrlEncoder().withoutPadding()
                        .encodeToString("""{"transaction_id":"txn-$n","sp_ticket_id":"t-$n"}""".toByteArray()) + ".digest"
                    respond("""{"sessionId":"s$n","token":"r$n","spTicket":"$ticket","environment":"$environment"}""", io.ktor.http.HttpStatusCode.OK, json)
                }
                request.url.host == host && path.startsWith("/twfido/sign/") -> {
                    val signed = data[path.substringAfterLast('/')]!!
                    respond("""{"status":"done","signature":"${b64.encodeToString(rsaSign(signed))}","certificate":"${b64.encodeToString(cert)}","hashedIdNumber":"h"}""",
                        io.ktor.http.HttpStatusCode.OK, json)
                }
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(zkVerifierUrl = "https://$host", serverToken = "token-for-the-host-0123") }.join()
        val pdf = diw.testservers.fixtures.PdfComposer.compose("在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明")))
        m.files.import(PickedFile("proof.pdf", pdf), FileOrigin.IMPORTED, null).join()
        val stored = m.files.files.value.single()
        val choice = SignerChoice.MobileMoica(null, "A123456789", diw.wallet.core.document.sign.MobileMoicaMode.PUSH, server = "https://$host")
        suspend fun sign(): String? {
            m.files.sign(stored, choice, SignForm.PADES, "", "", timestamp = false, level = SignatureLevel.B_B).join()
            return m.files.error.value
        }

        // No twfido in /info: not offered, and the ID number never leaves the phone.
        assertNull(m.server.mobileMoica("https://$host"))
        assertTrue("沒有提供行動自然人憑證簽署" in sign()!!)
        assertTrue(posted.isEmpty())

        // twfido without a known environment is not accepted either.
        features = listOf("relay", "twfido")
        environment = "SOMEWHERE"
        assertFailsWith<diw.wallet.core.util.ProtocolException> { m.server.mobileMoica("https://$host") }
        assertTrue("無法確認" in sign()!!)
        assertTrue(posted.isEmpty())

        // Production: a certificate MOICA G3 did not issue is refused after the first answer.
        environment = "PRODUCTION"
        assertEquals(diw.wallet.core.document.sign.MobileMoicaEnvironment.PRODUCTION, m.server.mobileMoica("https://$host"))
        assertTrue("MOICA G3" in sign()!!)
        assertEquals(1, posted.size)

        // UAT: the test CA is not carried, so the signature goes ahead.
        environment = "UAT"
        assertNull(sign())
        assertEquals(3, posted.size)
        assertTrue(m.files.files.value.any { it.parentId == stored.id })
    }

    /**
     * A signing that waits for the person (here a mobile citizen certificate approval) stops when they go Back, and
     * stores nothing; one that finishes after they moved elsewhere keeps the signature without taking them back.
     */
    @Test
    fun signingStopsOnBackAndDoesNotPullThePersonBack() = runBlocking<Unit> {
        val host = "diw.example.org"
        val approved = java.util.concurrent.atomic.AtomicBoolean(false)
        val posted = java.util.concurrent.atomic.AtomicInteger(0)
        val rsa = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        fun rsaSign(data: ByteArray): ByteArray = java.security.Signature.getInstance("SHA256withRSA").run { initSign(rsa.private); update(data); sign() }
        val cert = diw.wallet.core.document.sign.DocumentSigning.selfIssuedCertificate(
            rsa.public.encoded, "測試持有人", { rsaSign(it) }, diw.wallet.core.document.sign.SignerKeyType.RSA, 30,
        )
        val data = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()
        val b64 = java.util.Base64.getEncoder()
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            val json = io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json")
            val path = request.url.encodedPath
            when {
                path == "/info" -> respond(buildJsonObject {
                    put("name", "diw-wallet-server")
                    putJsonArray("features") { add("relay"); add("twfido") }
                    put("twfido", buildJsonObject { put("environment", "UAT") })
                }.toString(), io.ktor.http.HttpStatusCode.OK, json)
                path == "/twfido/sign" -> {
                    val o = DiwJson.parseToJsonElement((request.body as io.ktor.http.content.TextContent).text).jsonObject
                    val n = posted.incrementAndGet()
                    data["s$n"] = java.util.Base64.getDecoder().decode(o["data"]!!.jsonPrimitive.content)
                    val ticket = java.util.Base64.getUrlEncoder().withoutPadding()
                        .encodeToString("""{"transaction_id":"txn-$n","sp_ticket_id":"t-$n"}""".toByteArray()) + ".digest"
                    respond("""{"sessionId":"s$n","token":"r$n","spTicket":"$ticket","environment":"UAT"}""", io.ktor.http.HttpStatusCode.OK, json)
                }
                path.startsWith("/twfido/sign/") -> if (!approved.get()) respond("""{"status":"pending"}""", io.ktor.http.HttpStatusCode.OK, json) else {
                    val signed = data[path.substringAfterLast('/')]!!
                    respond("""{"status":"done","signature":"${b64.encodeToString(rsaSign(signed))}","certificate":"${b64.encodeToString(cert)}","hashedIdNumber":"h"}""",
                        io.ktor.http.HttpStatusCode.OK, json)
                }
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(zkVerifierUrl = "https://$host", serverToken = "token-for-the-host-0123") }.join()
        val pdf = diw.testservers.fixtures.PdfComposer.compose("在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明")))
        m.files.import(PickedFile("proof.pdf", pdf), FileOrigin.IMPORTED, null).join()
        val stored = m.files.files.value.single()
        val choice = SignerChoice.MobileMoica(null, "A123456789", diw.wallet.core.document.sign.MobileMoicaMode.PUSH, server = "https://$host")
        suspend fun waitFor(n: Int) = kotlinx.coroutines.withTimeout(20_000) { while (posted.get() < n) kotlinx.coroutines.delay(20) }

        // Back while the approval is pending: the signing stops, nothing is stored, no error is left behind.
        m.screen.value = Screen.FileSign(stored.id)
        val first = m.files.sign(stored, choice, SignForm.PADES, "", "", timestamp = false, level = SignatureLevel.B_B)
        waitFor(1)
        assertTrue(m.files.cancellable.value)
        assertTrue(m.back())
        assertEquals(Screen.FileDetail(stored.id), m.screen.value)
        kotlinx.coroutines.withTimeout(20_000) { first.join() }
        assertTrue(first.isCancelled)
        assertNull(m.files.busy.value)
        assertNull(m.files.error.value)
        assertFalse(m.files.cancellable.value)
        assertEquals(tr(Res.string.msg_operation_cancelled), m.message.value)
        assertTrue(m.files.files.value.none { it.parentId == stored.id })

        // Approved after the person went elsewhere: the signed file is kept and the screen stays where they are.
        m.screen.value = Screen.FileSign(stored.id)
        val second = m.files.sign(stored, choice, SignForm.PADES, "", "", timestamp = false, level = SignatureLevel.B_B)
        waitFor(2)
        m.showTab(HomeTab.VERIFY)
        approved.set(true)
        kotlinx.coroutines.withTimeout(60_000) { second.join() }
        assertNull(m.files.error.value)
        assertEquals(Screen.Home, m.screen.value)
        assertEquals(HomeTab.VERIFY, m.tab.value)
        assertTrue(m.files.files.value.any { it.parentId == stored.id })

        // A dismissed card or biometric prompt reads as cancelled, not as the exception's class name.
        assertTrue(m.cancelledByUser(org.multipaz.prompt.PromptDismissedException()))
        assertEquals(tr(Res.string.msg_user_cancelled), m.describe(org.multipaz.prompt.PromptDismissedException()))
    }

    /**
     * The Play Integrity service is its own setting: empty uses the production server and its token; set, its own
     * token (or none, for a public server) goes only to it, and the production server's token never leaves for it.
     */
    @Test
    fun playIntegrityServiceIsSeparateFromTheServer() = runBlocking<Unit> {
        val own = "diw.example.org"
        val shared = "integrity.example.net"
        val seen = java.util.Collections.synchronizedList(ArrayList<Pair<String, String?>>())
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            val json = io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json")
            seen.add(request.url.host + request.url.encodedPath to request.headers[HttpHeaders.Authorization])
            when (request.url.encodedPath) {
                "/info" -> respond(buildJsonObject {
                    putJsonArray("features") { add("play-integrity") }
                    put("playIntegrity", buildJsonObject {
                        put("appId", "diw.wallet.app")
                        put("keyHash", "0x" + "ab".repeat(32))
                        if (request.url.host == shared) put("public", true)
                    })
                }.toString(), io.ktor.http.HttpStatusCode.OK, json)
                "/integrity/v1/config" -> respond("""{"cloud_project":"123456789012","package_name":"diw.wallet.app"}""", io.ktor.http.HttpStatusCode.OK, json)
                "/integrity/v1/decode" -> respond(buildJsonObject {
                    put("payload", java.util.Base64.getEncoder().encodeToString("{}".encodeToByteArray()))
                    put("signature", java.util.Base64.getEncoder().encodeToString(ByteArray(64)))
                    put("key", java.util.Base64.getEncoder().encodeToString(ByteArray(64)))
                }.toString(), io.ktor.http.HttpStatusCode.OK, json)
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.updateSettings { it.copy(zkVerifierUrl = "https://$own", serverToken = "token-for-the-host-0123") }.join()
        assertEquals("https://$own", m.server.integrityBase())
        assertEquals(false, m.server.integrityService("https://$own")!!.public)
        val projects = ArrayList<Long>()
        assertNotNull(m.server.integrity { projects.add(it); "jwe" })
        assertEquals(listOf(123456789012L), projects)
        assertTrue(seen.filter { it.first.startsWith("$own/integrity") }.all { it.second == "Bearer token-for-the-host-0123" })

        seen.clear()
        m.updateSettings { it.copy(playIntegrityUrl = "https://$shared") }.join()
        assertEquals("https://$shared", m.server.integrityBase())
        assertEquals(true, m.server.integrityService("https://$shared")!!.public)
        assertNotNull(m.server.integrity { "jwe" })
        assertTrue(seen.isNotEmpty() && seen.all { it.first.startsWith(shared) && it.second == null }, seen.toString())

        seen.clear()
        m.updateSettings { it.copy(playIntegrityToken = "token-for-the-shared-host") }.join()
        assertNotNull(m.server.integrity { "jwe" })
        assertTrue(seen.all { it.second == "Bearer token-for-the-shared-host" }, seen.toString())
    }

    /**
     * Adding a server offers to trust the Trust Anchor of its federation with it, however far up it is; the user may
     * leave it out, and an anchor that registered other values for the server is not offered. DIW_SCREENSHOTS keeps the
     * dialog.
     */
    @Test
    fun addingAServerOffersToTrustItsFederation() = runBlocking<Unit> {
        val host = "diw.example.org"
        val server = "https://$host"
        val anchor = "https://anchor.example"
        val middle = "https://middle.example"
        class Key(val key: org.multipaz.crypto.AsymmetricKey, val jwk: JsonObject)
        suspend fun key(kid: String): Key {
            val k = org.multipaz.crypto.AsymmetricKey.AnonymousExplicit(
                org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256), org.multipaz.crypto.Algorithm.ES256)
            return Key(k, JsonObject(k.publicKey.toJwk() + ("kid" to kotlinx.serialization.json.JsonPrimitive(kid))))
        }
        val keys = listOf(server, middle, anchor).associateWith { key("key of $it") }
        val verifierDid = diw.wallet.core.did.DidKeys.didKeyJwkJcs(org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey)
        var registered = verifierDid
        suspend fun statement(iss: String, sub: String, claims: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit): String {
            val now = kotlin.time.Clock.System.now().epochSeconds
            return diw.wallet.core.jose.signJws(
                buildJsonObject { put("alg", "ES256"); put("typ", "entity-statement+jwt"); put("kid", keys.getValue(iss).jwk["kid"]!!) },
                buildJsonObject {
                    put("iss", iss); put("sub", sub); put("iat", now); put("exp", now + 3600)
                    put("jwks", buildJsonObject { putJsonArray("keys") { add(keys.getValue(sub).jwk) } })
                    claims()
                },
                keys.getValue(iss).key,
            )
        }
        val superior = mapOf(server to middle, middle to anchor)
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            val entity = "https://${request.url.host}"
            when (request.url.encodedPath) {
                "/info" -> respond(buildJsonObject {
                    put("name", "diw-wallet-server")
                    putJsonArray("features") { add("verifier") }
                    put("publicUrl", server)
                    put("verifierDid", verifierDid)
                    put("federation", buildJsonObject { put("entityId", server) })
                }.toString(), io.ktor.http.HttpStatusCode.OK, io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json"))
                "/.well-known/openid-federation" -> respond(statement(entity, entity) {
                    superior[entity]?.let { up -> putJsonArray("authority_hints") { add(up) } }
                    put("metadata", buildJsonObject {
                        put("federation_entity", buildJsonObject {
                            put("federation_fetch_endpoint", "$entity/fetch")
                            if (entity == anchor) put("organization_name", "\u7bc4\u4f8b\u4fe1\u4efb\u806f\u76df")
                        })
                        if (entity == server) put("diw_wallet_server", buildJsonObject { put("verifier_did", registered) })
                    })
                })
                "/fetch" -> respond(statement(entity, request.url.parameters["sub"]!!) {})
                else -> respond("", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(zkVerifierUrl = server) }.join()
        suspend fun read(): ServerModel.Info {
            m.server.check(confirm = true)
            return withTimeout(30.seconds) { m.server.state.first { !it.checking && (it.pending != null || it.error != null) } }.let { it.pending ?: error(it.error!!) }
        }
        suspend fun confirmed() = withTimeout(30.seconds) { m.server.state.first { it.pending == null && it.last != null } }.last!!

        // Other values than the server's own: reported, not offered, and the server itself can still be trusted.
        registered = "did:key:other"
        val mismatch = read()
        assertNull(mismatch.offeredFederation)
        assertTrue(mismatch.federationProblem!!.isNotEmpty())
        m.server.dismiss()
        registered = verifierDid

        // The user leaves the federation out: the server is trusted, the offer stays with the last read.
        val info = read()
        val offered = info.offeredFederation!!
        assertEquals(anchor, offered.entityId)
        assertEquals("\u7bc4\u4f8b\u4fe1\u4efb\u806f\u76df", offered.name)
        assertEquals(TrustEnvironment.USER, offered.trustEnvironment)
        assertNull(info.federation)
        assertTrue(m.federationAnchors.all().isEmpty())
        System.getenv("DIW_SCREENSHOTS")?.let { dir ->
            m.screen.value = Screen.ZkSettings(diw.wallet.app.ui.ZkPart.HOSTS)
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, 900 * 2, androidx.compose.ui.unit.Density(2f)) { diw.wallet.app.ui.WalletApp(m) }
            try {
                var image = scene.render(0)
                for (i in 1..15) {
                    Thread.sleep(100)
                    image = scene.render(i * 100_000_000L)
                }
                java.io.File(dir).mkdirs()
                java.io.File(dir, "federation-04-server.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }
        val pending = withTimeout(30.seconds) { m.server.state.first { !it.checking } }.pending ?: read()
        m.server.confirm(pending, trustFederation = false)
        assertEquals(anchor, confirmed().offeredFederation?.entityId)
        assertTrue(m.federationAnchors.all().isEmpty())

        // Trusted with the server, the anchor vouches for it from then on and is not offered again.
        m.server.confirm(read())
        withTimeout(30.seconds) { while (m.federationAnchors.all().isEmpty()) delay(50) }
        assertEquals(anchor, m.federationAnchors.all().single().entityId)
        withTimeout(30.seconds) { m.server.state.first { it.last?.federation == offered.name } }
        val again = read()
        assertEquals(offered.name, again.federation)
        assertNull(again.offeredFederation)
        assertNull(again.federationProblem)
    }

    @Test
    fun productionServerTokenAndTrust() = runBlocking<Unit> {
        val host = "diw.example.org"
        val token = "token-for-the-host-0123"
        suspend fun root(cn: String) = org.multipaz.mdoc.util.MdocUtil.generateReaderRootCertificate(
            readerRootKey = org.multipaz.crypto.AsymmetricKey.anonymous(org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256)),
            subject = org.multipaz.crypto.X500Name.fromName("CN=$cn"),
            serial = org.multipaz.asn1.ASN1Integer.fromRandom(128),
            validFrom = kotlin.time.Clock.System.now() - 1.days, validUntil = kotlin.time.Clock.System.now() + 365.days,
            crlUrl = "https://$host/pki/crl",
        )
        fun sha(c: org.multipaz.crypto.X509Cert) = java.security.MessageDigest.getInstance("SHA-256").digest(c.encoded.toByteArray()).joinToString("") { "%02x".format(it) }
        var served = root("$host Signing Root")
        var stated: String? = null
        suspend fun newDid() = diw.wallet.core.did.DidKeys.didKeyJwkJcs(org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey)
        var verifierDid = newDid()
        var publicUrl = "https://$host"
        val seen = java.util.Collections.synchronizedList(ArrayList<String?>())
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            val json = io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json")
            when {
                request.url.host == host && request.url.encodedPath == "/info" -> respond(buildJsonObject {
                    put("name", "diw-wallet-server")
                    putJsonArray("features") { add("relay"); add("zktls") }
                    put("publicUrl", publicUrl)
                    put("verifierDid", verifierDid)
                    put("signing", buildJsonObject {
                        put("subject", "CN=$host Signing Root")
                        put("rootSha256", stated ?: sha(served))
                        put("root", served.toPem())
                    })
                }.toString(), io.ktor.http.HttpStatusCode.OK, json)
                request.url.encodedPath == "/zktls/sessions" -> {
                    seen.add(request.headers[HttpHeaders.Authorization])
                    respond("""{"error":"unauthorized","error_description":"這台查驗主機需要存取權杖"}""", io.ktor.http.HttpStatusCode.Unauthorized, json)
                }
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(zkVerifierUrl = "https://$host", serverToken = token) }.join()
        assertEquals(token, m.server.tokenFor("https://$host/"))
        assertNull(m.server.tokenFor("https://other.example.org"))

        // A host that wants a token it is not given, and one that refuses the token, point to the setting.
        val page = diw.testservers.zktls.ZkTlsRecordPage.profile(443, host)
        suspend fun selfFailure(): String {
            m.taiwan.zkTls.selfThroughHost(OfflineUi.ZkTlsSelfPick(null, listOf(page), emptySet(), host, null), page)
            return assertIs<OfflineUi.Failed>(withTimeout(30.seconds) { m.taiwan.offline.first { it is OfflineUi.Failed } }).message
        }
        assertTrue("不接受這個存取權杖" in selfFailure())
        assertEquals("Bearer $token", seen.last())
        m.updateSettings { it.copy(serverToken = "") }.join()
        assertTrue("需要存取權杖" in selfFailure())
        assertNull(seen.last())

        // A stated fingerprint that is not the certificate's is refused.
        stated = "00".repeat(32)
        m.server.check(confirm = true)
        var st = withTimeout(30.seconds) { m.server.state.first { !it.checking && (it.error != null || it.pending != null) } }
        assertTrue("指紋與憑證不符" in st.error!!, st.error)
        stated = null

        m.server.check(confirm = true)
        st = withTimeout(30.seconds) { m.server.state.first { it.pending != null } }
        val info = st.pending!!
        assertEquals(sha(served), info.sha256)
        assertEquals(listOf("relay", "zktls"), info.features)
        assertNull(info.addressWarning)
        m.server.confirm(info)
        withTimeout(30.seconds) { m.settingsFlow.first { it.serverRootSha256 == info.sha256 } }
        suspend fun trusted() = m.trust.allAnchors().filter { it.source == ServerModel.SOURCE_PREFIX + host }
        withTimeout(30.seconds) { while (trusted().size < 2) delay(50) }
        assertEquals(setOf(diw.wallet.core.trust.TrustRole.VERIFIER, diw.wallet.core.trust.TrustRole.ISSUER), trusted().map { it.role }.toSet())
        assertTrue(trusted().all { it.environment == TrustEnvironment.USER && it.certificate == served })
        // The web verifier's did:key is trusted with it, as the user's own verifier DID.
        assertEquals(verifierDid, info.verifierDid)
        assertEquals(verifierDid, m.settings.serverVerifierDid)
        assertEquals(diw.wallet.core.trust.TrustTier.T2, m.didTrust.decide(verifierDid, diw.wallet.core.trust.TrustRole.VERIFIER)?.tier)
        assertNull(m.didTrust.decide(verifierDid, diw.wallet.core.trust.TrustRole.ISSUER))

        // The server changes its key: only a warning until the user confirms again, which replaces the old root.
        served = root("$host Signing Root 2")
        m.server.check(confirm = false)
        st = withTimeout(30.seconds) { m.server.state.first { !it.checking && it.changed } }
        assertNull(st.pending)
        assertTrue(trusted().all { it.certificate != served })
        m.server.check(confirm = true)
        m.server.confirm(withTimeout(30.seconds) { m.server.state.first { it.pending != null } }.pending!!)
        withTimeout(30.seconds) { m.settingsFlow.first { it.serverRootSha256 == sha(served) } }
        withTimeout(30.seconds) { while (trusted().any { it.certificate != served } || trusted().size < 2) delay(50) }
        // The state is reset after the settings are written, so the flag clears a moment after the new root lands.
        withTimeout(30.seconds) { m.server.state.first { !it.changed } }

        // A new verifier DID with the same root is also only a warning until confirmed; the old DID is then dropped.
        val oldDid = verifierDid
        verifierDid = newDid()
        m.server.check(confirm = false)
        assertTrue(withTimeout(30.seconds) { m.server.state.first { !it.checking && it.changed } }.changed)
        assertNull(m.didTrust.decide(verifierDid, diw.wallet.core.trust.TrustRole.VERIFIER))
        // A server that sends wallets to another name is flagged: its links would point there.
        publicUrl = "https://other.example.org"
        m.server.check(confirm = false)
        assertTrue("other.example.org" in withTimeout(30.seconds) { m.server.state.first { !it.checking && it.addressWarning != null } }.addressWarning!!)
        publicUrl = "https://$host"
        m.server.check(confirm = true)
        m.server.confirm(withTimeout(30.seconds) { m.server.state.first { it.pending != null } }.pending!!)
        withTimeout(30.seconds) { m.settingsFlow.first { it.serverVerifierDid == verifierDid } }
        assertEquals(diw.wallet.core.trust.TrustTier.T2, m.didTrust.decide(verifierDid, diw.wallet.core.trust.TrustRole.VERIFIER)?.tier)
        assertNull(m.didTrust.decide(oldDid, diw.wallet.core.trust.TrustRole.VERIFIER))
    }

    /**
     * Offline presentation is not limited to TWDIW cards: a Bonds-compatible challenge asks for government wallet
     * cards only, while this wallet's own challenge (source "a") takes any key-bound card. Here an IETF SD-JWT VC with
     * an x5c issuer, chosen on its document page, answers with one disclosed claim; the verifier checks the holder's
     * signature, the cnf binding, the issuer chain and the Token Status List.
     */
    @Test
    fun offlinePresentationOfAnyKeyBoundCard() = runBlocking<Unit> {
        start()
        val (holder, _) = newWallet()
        assertIs<IssuanceResult.Issued>(issue(holder, offer(listOf("pid_sd_jwt")), null).single())
        holder.refreshDocuments().join()
        val (verifier, _) = newWallet()
        val medium = diw.wallet.core.status.RiskLevel.MEDIUM

        verifier.taiwan.startVerifier("年齡確認", medium, diw.wallet.core.profile.bonds.BondsCredentialSource.TWDIW)
        val bonds = verifier.challenge().request
        holder.handleUri(bonds.encode())
        assertIs<OfflineUi.Failed>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.Failed || it is OfflineUi.BondsChoose } })

        verifier.taiwan.startVerifier("年齡確認", medium, diw.wallet.core.profile.bonds.BondsCredentialSource.ANY)
        val any = verifier.challenge().request
        // This wallet's verifier listens on its local address too and reads the fountain QR.
        assertEquals(listOf("127.0.0.1"), any.lanUrls.map { io.ktor.http.Url(it).host })
        assertTrue(any.qr)
        val docId = holder.documents.value.single().identifier
        holder.taiwan.preferredDocument = docId
        holder.taiwan.offline.value = OfflineUi.Working("")
        holder.handleUri(any.encode())
        val choose = withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsChoose || it is OfflineUi.Failed } }
        assertIs<OfflineUi.BondsChoose>(choose, "choose: $choose")
        val card = choose.cards.first()
        assertEquals(docId, card.document?.identifier)
        assertEquals(BondsCardKind.SD_JWT_VC, card.kind)
        assertEquals(setOf("given_name", "family_name", "birthdate", "nationality"), card.claims.map { it.first }.toSet())

        holder.taiwan.presentBonds(choose.request, card, setOf("birthdate"))
        val frames = withTimeout(30.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsFrames || it is OfflineUi.Failed } }
        assertIs<OfflineUi.BondsFrames>(frames, "frames: $frames")
        assertTrue(frames.presentationJws.isNotEmpty())
        // The holder shows the fountain QR and, without being asked, posts the sealed presentation to the address.
        assertNotNull(frames.fountain)
        assertTrue(frames.frames.isEmpty())

        val result = assertIs<OfflineUi.VerifierResult>(withTimeout(30.seconds) { verifier.taiwan.offline.first { it is OfflineUi.VerifierResult } })
        assertNull(result.error, "error: ${result.error}")
        val r = assertNotNull(result.result)
        assertEquals(diw.wallet.core.profile.bonds.BondsCredentialSource.ANY, r.source)
        assertEquals(mapOf("birthdate" to "1990-01-01"), r.claims, "only the chosen claim is disclosed")
        assertTrue(r.holder.startsWith("did:jwk:"))
        assertNotNull(r.issuerChain)
        assertEquals(TrustEnvironment.TEST, result.issuerTrust?.environment)
        assertEquals(org.multipaz.revocation.RevocationCheckState.VALID, result.status?.state)

        val presented = withTimeout(10.seconds) { holder.history.first { h -> h.any { it.kind == HistoryKind.PRESENTED } } }.first { it.kind == HistoryKind.PRESENTED }
        assertEquals(1, presented.claims.size)
        assertNull(presented.failure)
        withTimeout(10.seconds) { holder.taiwan.offline.first { (it as? OfflineUi.BondsFrames)?.lan == "已經區網送達查驗方，結果以對方畫面為準" } }
    }

    /** The verifier challenge, once this wallet listens on its local address (or knows it cannot). */
    private suspend fun WalletModel.challenge(): OfflineUi.VerifierChallenge =
        assertIs(withTimeout(10.seconds) { taiwan.offline.first { it is OfflineUi.VerifierChallenge } })

    /** [request] as a holder reads it when the verifier is on another network: no address, so the QR is the way. */
    private fun cameraOnly(request: diw.wallet.core.profile.bonds.BondsPresentationRequest) = request.copy(lanUrls = emptyList(), lanKey = null)

    /**
     * The document vault: a PDF is stored and checked, signed with the wallet's own key (PAdES, a new file whose
     * signature verifies but whose signer is not anchored), turned into a derived SD-JWT VC, and that credential is
     * presented offline to another wallet, which sees the chosen claims and the evidence.
     */
    @Test
    fun documentVaultSignDeriveAndPresent() = runBlocking<Unit> {
        start()
        val (holder, _) = newWallet()
        val pdf = diw.testservers.fixtures.PdfComposer.compose(
            "在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明"), diw.testservers.fixtures.PdfComposer.Block.Paragraph("測試")),
        )
        holder.files.import(PickedFile("proof.pdf", pdf), FileOrigin.IMPORTED, null).join()
        val original = holder.files.files.value.single()
        assertEquals(diw.wallet.core.document.DocumentVerdict.UNSIGNED, original.report?.verdict)
        assertEquals(Screen.FileDetail(original.id), holder.screen.value)
        // The same content is not stored twice.
        holder.files.import(PickedFile("copy.pdf", pdf), FileOrigin.IMPORTED, null).join()
        assertEquals(1, holder.files.files.value.size)

        holder.files.sign(original, SignerChoice.Wallet("測試使用者"), SignForm.PADES, "測試", "", timestamp = false, level = SignatureLevel.B_B).join()
        assertNull(holder.files.error.value, "sign: ${holder.files.error.value}")
        val signed = holder.files.files.value.first { it.origin == FileOrigin.SIGNED }
        val sig = signed.report!!.signatures.single()
        assertEquals(diw.wallet.core.document.Check.PASS, sig.integrity)
        assertEquals("測試使用者", sig.signer?.commonName)
        assertEquals(original.id, signed.parentId)
        // History is written asynchronously, so wait for the entry instead of reading it right away.
        withTimeout(10.seconds) { holder.history.first { h -> h.any { it.kind == HistoryKind.SIGNED } } }

        // Opening a document checks it again: once the signer's certificate is trusted, the stored result changes.
        assertEquals(diw.wallet.core.document.DocumentVerdict.PARTIAL, sig.verdict)
        val pem = "-----BEGIN CERTIFICATE-----\n" + sig.signer!!.der.chunked(64).joinToString("\n") + "\n-----END CERTIFICATE-----\n"
        holder.importAnchor(pem, "測試使用者", setOf(diw.wallet.core.trust.TrustRole.DOCUMENT)).join()
        holder.files.refresh(signed.id).join()
        val rechecked = holder.files.file(signed.id)?.report?.signatures?.single()
        assertEquals(diw.wallet.core.document.DocumentVerdict.VALID, rechecked?.verdict, "${holder.message.value} ${rechecked?.trust}")

        val claims = diw.wallet.core.document.derived.DerivedCredentials.suggestedClaims(original.report!!, original.name, null)
        holder.files.derive(original, claims, timestamp = false, validDays = 365).join()
        assertNull(holder.files.error.value, "derive: ${holder.files.error.value}")
        val derivedId = assertNotNull(holder.files.file(original.id)?.derivedDocumentId)
        val doc = holder.documents.value.single { it.identifier == derivedId }
        assertEquals(diw.wallet.core.document.derived.DerivedCredentials.VCT, doc.issuanceRecord?.vct)
        assertTrue(doc.displayName != original.name && doc.displayName?.endsWith(".pdf") != true, "named by its content, not the file: ${doc.displayName}")

        val (verifier, _) = newWallet()
        verifier.taiwan.startVerifier("文件查驗", diw.wallet.core.status.RiskLevel.LOW, diw.wallet.core.profile.bonds.BondsCredentialSource.ANY)
        val any = verifier.challenge().request
        holder.taiwan.preferredDocument = derivedId
        holder.handleUri(cameraOnly(any).encode())
        val choose = assertIs<OfflineUi.BondsChoose>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsChoose || it is OfflineUi.Failed } })
        val card = choose.cards.first()
        assertEquals(derivedId, card.document?.identifier)
        holder.taiwan.presentBonds(choose.request, card, setOf("documentTitle"))
        val frames = assertIs<OfflineUi.BondsFrames>(withTimeout(30.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsFrames || it is OfflineUi.Failed } })
        assertNull(frames.lan)
        // The verifier scans the fountain QR, missing every third picture.
        val fountain = assertNotNull(frames.fountain)
        for (seed in 0 until fountain.count * 4 + 20) {
            if (verifier.taiwan.offline.value !is OfflineUi.VerifierChallenge) break
            if (seed % 3 != 0) verifier.handleUri(fountain.frame(seed))
        }
        val result = assertIs<OfflineUi.VerifierResult>(withTimeout(30.seconds) { verifier.taiwan.offline.first { it is OfflineUi.VerifierResult } })
        assertNull(result.error, "error: ${result.error}")
        val r = assertNotNull(result.result)
        assertEquals("在學證明", r.claims["documentTitle"])
        assertEquals(original.sha256, r.claims["document.sha256"])
        assertEquals(diw.wallet.core.document.Check.NOT_CHECKED, r.evidence.single().check)

        // The derived credential is not a vc+moica card: a request for a self-issued card asks for the national ID card.
        verifier.taiwan.startVerifier("文件查驗", diw.wallet.core.status.RiskLevel.LOW, diw.wallet.core.profile.bonds.BondsCredentialSource.SELF_ISSUED)
        val self = verifier.challenge().request
        holder.taiwan.offline.value = OfflineUi.Working("")
        holder.handleUri(self.encode())
        val failed = assertIs<OfflineUi.Failed>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.Failed || it is OfflineUi.BondsChoose } })
        assertTrue("身分證卡" in failed.message)

        // Deleting the derived credential clears the file's link to it.
        holder.deleteDocument(holder.documents.value.first { it.identifier == derivedId }).join()
        assertNull(holder.files.file(original.id)?.derivedDocumentId)

        // An official letter made elsewhere is imported and signed with XAdES.
        val letterXml = diw.testservers.fixtures.OfficialLetter(sender = "測試機關", recipient = "王小明", subject = "測試公文").toXml()
        holder.files.import(PickedFile("letter.di", letterXml), FileOrigin.IMPORTED, null).join()
        val letter = holder.files.files.value.first { it.name == "letter.di" }
        assertEquals("測試公文", letter.report?.title)
        holder.files.sign(letter, SignerChoice.Wallet("測試使用者"), SignForm.XADES, "", "", timestamp = false, level = SignatureLevel.B_B).join()
        assertNull(holder.files.error.value, "xades: ${holder.files.error.value}")
        val signedLetter = holder.files.files.value.first { it.origin == FileOrigin.SIGNED && it.parentId == letter.id }
        assertEquals(diw.wallet.core.document.Check.PASS, signedLetter.report!!.signatures.single().integrity)
    }

    /**
     * A ZIP of official document files (names written as "#U" escapes) is unpacked at once; the holder is asked
     * which files go into the document's container, the matching exchange form is suggested and the other is not,
     * and the confirmed file is listed under the document only.
     */
    @Test
    fun officialDocumentZipIsBundledAfterConfirmation() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        val letter = diw.testservers.fixtures.OfficialLetter(sender = "測試機關", recipient = "測試受文機關", subject = "測試獎懲").toXml()
        fun form(receiver: String) = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<交換表單><全銜>$receiver</全銜>" +
            "<機關代碼>○○○○○○○○○○</機關代碼></交換表單>\n").encodeToByteArray()
        val zip = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                for ((name, bytes) in listOf("#U734e#U61f2#U4ee4.di" to letter, "#U734e#U61f2#U4ee4.sw" to form("測試受文機關"), "other.sw" to form("無關機關"))) {
                    z.putNextEntry(java.util.zip.ZipEntry(name))
                    z.write(bytes)
                    z.closeEntry()
                }
            }
        }.toByteArray()
        holder.files.import(PickedFile("test.zip", zip), FileOrigin.IMPORTED, null).join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        val stored = holder.files.files.value
        assertEquals(setOf("獎懲令.di", "獎懲令.sw", "other.sw"), stored.map { it.name }.toSet(), "the archive is replaced by its files")
        val main = stored.first { it.name == "獎懲令.di" }
        val screen = holder.screen.value as Screen.OfficialBundle
        assertEquals(main.id, screen.mainId)
        assertEquals(2, screen.only!!.size)

        val candidates = holder.files.bundleCandidates(main, screen.only)
        assertEquals(listOf("獎懲令.sw", "other.sw"), candidates.map { it.file.name })
        assertTrue(candidates[0].match.suggested)
        assertFalse(candidates[1].match.suggested)

        holder.files.confirmBundle(main, listOf(candidates[0].file.id), screen.only, screen.next).join()
        assertEquals(Screen.FileDetail(main.id), holder.screen.value)
        assertEquals(listOf("獎懲令.sw"), holder.files.members(main).map { it.name })
        assertNull(holder.files.file(candidates[1].file.id)?.bundleOf)

        // Taken out again, the file stands on its own.
        holder.files.leaveBundle(holder.files.members(main).single()).join()
        assertTrue(holder.files.members(main).isEmpty())
    }

    /** A letter declaring two attachments and its exchange form, as a document exchange sends it (synthetic). */
    private fun exchangedLetter(base: String, number: String, subject: String = "測試主旨", message: String? = null) = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n" +
        "<!DOCTYPE 函 SYSTEM \"104_2_utf8.dtd\"[\n<!ENTITY 表單 SYSTEM \"$base.sw\" NDATA DI>\n<!ENTITY a1 SYSTEM \"附件1.pdf\" NDATA _X>\n" +
        "<!ENTITY a2 SYSTEM \"附件2.txt\" NDATA _X>\n" + (message?.let { "<!ENTITY 訊息 SYSTEM \"$it\" NDATA DM>\n<!NOTATION DM SYSTEM \"\">\n" } ?: "") + "<!NOTATION DI SYSTEM \"\">\n<!NOTATION _X SYSTEM \"\">\n]>\n" +
        "<函><發文機關><全銜>測試機關</全銜><機關代碼>A00000000A</機關代碼></發文機關><受文者><交換表 交換表單=\"表單\"/></受文者>" +
        "<發文字號><字>測試</字><文號><年度>115</年度><流水號>$number</流水號><支號/></文號></發文字號>" +
        "<附件><文字>如文</文字><附件檔名 附件名=\"a1 a2\"/></附件><主旨><文字>$subject</文字></主旨><正本><全銜>甲公司</全銜></正本></函>").encodeToByteArray()

    private fun exchangedForm(receiver: String = "甲公司") = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<交換表單><全銜>$receiver</全銜>" +
        "<機關代碼>A1</機關代碼><含附件>含附件</含附件></交換表單>").encodeToByteArray()

    private fun zipOf(vararg files: Pair<String, ByteArray>): ByteArray = java.io.ByteArrayOutputStream().also { out ->
        java.util.zip.ZipOutputStream(out).use { z ->
            for ((name, bytes) in files) {
                z.putNextEntry(java.util.zip.ZipEntry(name))
                z.write(bytes)
                z.closeEntry()
            }
        }
    }.toByteArray()

    /**
     * Files a company downloaded from a document exchange, picked together: the declared ones are suggested whatever
     * they are named, an empty one is left out without stopping the rest, and the container says what is missing.
     * The missing attachment picked later is offered to the document that waits for it.
     */
    @Test
    fun downloadedOfficialFilesPickedTogetherAndLater() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        platform.picks = listOf(
            PickedFile("D1.sw", exchangedForm()), PickedFile("附件1.pdf", "一".encodeToByteArray()), PickedFile("附件2.txt", ByteArray(0)),
            PickedFile("D1.di", exchangedLetter("D1", "0000001")), PickedFile("D1_di.pdf", "本文".encodeToByteArray()), PickedFile("無關.txt", "x".encodeToByteArray()),
        )
        holder.files.pickAndImport().join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        assertTrue("附件2.txt" in holder.message.value.orEmpty(), "message: ${holder.message.value}")
        val main = holder.files.files.value.first { it.name == "D1.di" }
        val screen = assertIs<Screen.OfficialBundle>(holder.screen.value)
        assertEquals(main.id, screen.mainId)
        val candidates = holder.files.bundleCandidates(main, screen.only)
        assertEquals(setOf("D1.sw", "附件1.pdf", "D1_di.pdf"), candidates.filter { it.match.suggested }.map { it.file.name }.toSet())
        holder.files.confirmBundle(main, candidates.filter { it.match.suggested }.map { it.file.id }, screen.only, screen.next).join()

        val before = assertNotNull(holder.files.officialFiles(main))
        assertEquals(listOf("附件1.pdf" to true, "附件2.txt" to false), before.attachments.map { it.declared.name to (it.file != null) })
        assertEquals(listOf("D1_di.pdf"), before.readable.map { it.name })
        assertEquals(listOf("甲公司（A1），含附件"), before.recipients.map { it.value })
        assertNull(before.missingForm)
        assertTrue(before.extra.isEmpty())

        // The missing attachment comes in on its own.
        holder.files.import(PickedFile("附件2.txt", "二".encodeToByteArray()), FileOrigin.IMPORTED, null).join()
        val again = assertIs<Screen.OfficialBundle>(holder.screen.value)
        assertEquals(main.id, again.mainId)
        val late = holder.files.bundleCandidates(main, again.only).single()
        assertTrue(late.match.suggested)
        holder.files.confirmBundle(main, listOf(late.file.id), again.only, again.next).join()
        assertTrue(assertNotNull(holder.files.officialFiles(main)).missing.isEmpty())

        // A file no document declares opens on its own.
        holder.files.import(PickedFile("別的.txt", "y".encodeToByteArray()), FileOrigin.IMPORTED, null).join()
        assertIs<Screen.FileDetail>(holder.screen.value)
    }

    /**
     * Two documents in one archive, each with attachments of the same names in its own folder: each container gets
     * the files of its folder. A document sent again under the same number points to the earlier one, and attachments
     * saved before their document are offered with it.
     */
    @Test
    fun downloadedOfficialFilesOfSeveralDocuments() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        val zip = zipOf(
            "甲/D1.di" to exchangedLetter("D1", "0000001"), "甲/附件1.pdf" to "甲一".encodeToByteArray(), "甲/附件2.txt" to "甲二".encodeToByteArray(),
            "乙/D2.di" to exchangedLetter("D2", "0000002"), "乙/附件1.pdf" to "乙一".encodeToByteArray(), "乙/附件2.txt" to ByteArray(0),
        )
        holder.files.import(PickedFile("download.zip", zip), FileOrigin.IMPORTED, null).join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        assertTrue("附件2.txt" in holder.message.value.orEmpty(), "message: ${holder.message.value}")
        repeat(2) {
            val screen = assertIs<Screen.OfficialBundle>(holder.screen.value)
            val main = assertNotNull(holder.files.file(screen.mainId))
            val ids = holder.files.bundleCandidates(main, screen.only).filter { it.match.suggested }.map { it.file.id }
            holder.files.confirmBundle(main, ids, screen.only, screen.next).join()
        }
        val first = holder.files.files.value.first { it.name == "D1.di" }
        val second = holder.files.files.value.first { it.name == "D2.di" }
        assertEquals(setOf("甲一", "甲二"), holder.files.members(first).map { holder.files.data(it.id).decodeToString() }.toSet())
        assertEquals(setOf("乙一"), holder.files.members(second).map { holder.files.data(it.id).decodeToString() }.toSet())
        // Its empty attachment is missing; the file of that name belongs to the other document.
        val status = assertNotNull(holder.files.officialFiles(second)).missing.single()
        assertEquals("附件2.txt", status.declared.name)
        assertEquals(first.id, status.elsewhere?.bundleOf)

        // The first document again, corrected, under the same number; its form was saved before it.
        holder.files.import(PickedFile("D3.sw", exchangedForm()), FileOrigin.IMPORTED, null).join()
        holder.files.import(PickedFile("D3.di", exchangedLetter("D3", "0000001", subject = "修正主旨")), FileOrigin.IMPORTED, null).join()
        val offered = assertIs<Screen.OfficialBundle>(holder.screen.value)
        val corrected = assertNotNull(holder.files.file(offered.mainId))
        assertEquals("D3.di", corrected.name)
        assertEquals(listOf("D3.sw"), holder.files.bundleCandidates(corrected, offered.only).filter { it.match.suggested }.map { it.file.name })
        assertEquals(listOf(first.id), assertNotNull(holder.files.officialFiles(corrected)).sameNumber.map { it.id })
        assertTrue(platform.saved.isEmpty())
    }

    private fun messageForm(code: Int) =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<文書訊息表單><文書訊息代碼 代碼=\"$code\"/></文書訊息表單>".encodeToByteArray()

    /** Confirms what the wallet suggests for each document of an import, one after another. */
    private suspend fun confirmSuggested(holder: WalletModel) {
        while (true) {
            val screen = holder.screen.value as? Screen.OfficialBundle ?: return
            val main = assertNotNull(holder.files.file(screen.mainId))
            val ids = holder.files.bundleCandidates(main, screen.only).filter { it.match.suggested }.map { it.file.id }
            holder.files.confirmBundle(main, ids, screen.only, screen.next).join()
        }
    }

    /**
     * Two documents whose exchange form, message form and attachments have the same content: each container gets its
     * own, under the name its document declares, so the warning of the message form shows on both. The same archive
     * again adds nothing.
     */
    @Test
    fun officialDocumentsWithFilesOfTheSameContent() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        val zip = zipOf(
            "L1/L1.di" to exchangedLetter("L1", "0000001", message = "L1.dm"), "L1/L1.sw" to exchangedForm(), "L1/L1.dm" to messageForm(4),
            "L1/附件1.pdf" to "同一份".encodeToByteArray(), "L1/附件2.txt" to "二".encodeToByteArray(),
            // The files of the second come before their document, and one has the name the first uses.
            "L2/L2.dm" to messageForm(4), "L2/L2.sw" to exchangedForm(), "L2/附件1.pdf" to "同一份".encodeToByteArray(),
            "L2/附件2.txt" to "二".encodeToByteArray(), "L2/L2.di" to exchangedLetter("L2", "0000002", message = "L2.dm"),
        )
        holder.files.import(PickedFile("download.zip", zip), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        for (base in listOf("L1", "L2")) {
            val main = holder.files.files.value.single { it.name == "$base.di" }
            assertEquals(setOf("$base.sw", "$base.dm", "附件1.pdf", "附件2.txt"), holder.files.members(main).map { it.name }.toSet())
            val official = assertNotNull(holder.files.officialFiles(main))
            assertEquals(diw.wallet.core.document.official.OfficialMessage.SENT_BY_MISTAKE, official.message, base)
            assertEquals(listOf("甲公司（A1），含附件"), official.recipients.map { it.value })
            assertTrue(official.missing.isEmpty() && official.missingForm == null && official.missingMessage == null, base)
        }
        assertEquals(10, holder.files.files.value.size)

        holder.files.import(PickedFile("again.zip", zip), FileOrigin.IMPORTED, null).join()
        assertEquals(10, holder.files.files.value.size, "nothing new in the same archive")
    }

    /** The files of one exchanged document in its own folder; every document made here has the same attachments and forms. */
    private fun exchangedFolder(base: String, number: String): Array<Pair<String, ByteArray>> = arrayOf(
        "$base/$base.di" to exchangedLetter(base, number, message = "$base.dm"), "$base/$base.sw" to exchangedForm(), "$base/$base.dm" to messageForm(4),
        "$base/附件1.pdf" to "同一份".encodeToByteArray(), "$base/附件2.txt" to "二".encodeToByteArray(),
    )

    private fun assertComplete(holder: WalletModel, base: String) {
        val main = holder.files.files.value.single { it.name == "$base.di" }
        assertEquals(listOf("$base.dm", "$base.sw", "附件1.pdf", "附件2.txt"), holder.files.members(main).map { it.name }.sorted(), base)
    }

    /**
     * An archive with a document stored before and a new one that has the same attachments: the new one gets its own,
     * whether the archive keeps folders or the files are picked together, and the same archive again adds nothing.
     */
    @Test
    fun archiveWithAStoredOfficialDocumentAndANewOne() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        holder.files.import(PickedFile("first.zip", zipOf(*exchangedFolder("L1", "0000001"))), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        assertComplete(holder, "L1")

        val both = zipOf(*exchangedFolder("L1", "0000001"), *exchangedFolder("L2", "0000002"))
        holder.files.import(PickedFile("both.zip", both), FileOrigin.IMPORTED, null).join()
        assertEquals(10, holder.files.files.value.size)
        // Again before the new one is confirmed, and after.
        holder.files.import(PickedFile("again.zip", both), FileOrigin.IMPORTED, null).join()
        assertEquals(10, holder.files.files.value.size)
        confirmSuggested(holder)
        listOf("L1", "L2").forEach { assertComplete(holder, it) }
        holder.files.import(PickedFile("both.zip", both), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        assertEquals(10, holder.files.files.value.size)
        listOf("L1", "L2").forEach { assertComplete(holder, it) }

        platform.picks = (exchangedFolder("L1", "0000001") + exchangedFolder("L4", "0000004").filter { "附件" !in it.first })
            .map { (path, bytes) -> PickedFile(path.substringAfter('/'), bytes) }
        holder.files.pickAndImport().join()
        confirmSuggested(holder)
        listOf("L1", "L2", "L4").forEach { assertComplete(holder, it) }
        assertEquals(15, holder.files.files.value.size)
    }

    /** A file saved on its own before serves one of the documents that have it; the other still gets its own. */
    @Test
    fun officialDocumentsShareAFileSavedBefore() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        holder.files.import(PickedFile("附件1.pdf", "同一份".encodeToByteArray()), FileOrigin.IMPORTED, null).join()
        val both = zipOf(*exchangedFolder("L1", "0000001"), *exchangedFolder("L2", "0000002"))
        holder.files.import(PickedFile("both.zip", both), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        listOf("L1", "L2").forEach { assertComplete(holder, it) }
        assertEquals(10, holder.files.files.value.size, "the saved file is used, not copied")
        holder.files.import(PickedFile("both.zip", both), FileOrigin.IMPORTED, null).join()
        assertEquals(10, holder.files.files.value.size)
    }

    /**
     * A document sent again with unchanged attachments gets its own copy of them, picked with it or later; one whose
     * message form is not here says so, since that form may call the document a mistake.
     */
    @Test
    fun officialDocumentSentAgainWithTheSameAttachments() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        val attachments = listOf(PickedFile("附件1.pdf", "一".encodeToByteArray()), PickedFile("附件2.txt", "二".encodeToByteArray()))
        platform.picks = attachments + PickedFile("L1.di", exchangedLetter("L1", "0000001"))
        holder.files.pickAndImport().join()
        confirmSuggested(holder)

        platform.picks = attachments.take(1) + PickedFile("L3.di", exchangedLetter("L3", "0000001", subject = "修正主旨", message = "L3.dm"))
        holder.files.pickAndImport().join()
        confirmSuggested(holder)
        val main = holder.files.files.value.single { it.name == "L3.di" }
        val before = assertNotNull(holder.files.officialFiles(main))
        assertEquals(listOf("附件2.txt"), before.missing.map { it.declared.name })
        assertEquals("L3.dm", before.missingMessage)

        // Another message form does not stand in for the one the document names.
        platform.picks = listOf(PickedFile("A.dm", messageForm(6)))
        holder.files.importIntoBundle(main).join()
        val offered = assertIs<Screen.OfficialBundle>(holder.screen.value)
        holder.files.confirmBundle(main, offered.only!!, offered.only, offered.next).join()
        val other = assertNotNull(holder.files.officialFiles(main))
        assertEquals("L3.dm", other.missingMessage)
        assertNull(other.message)

        holder.files.import(attachments[1], FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        holder.files.import(PickedFile("L3.dm", messageForm(1)), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        val after = assertNotNull(holder.files.officialFiles(main))
        assertTrue(after.missing.isEmpty())
        assertNull(after.missingMessage)
        assertEquals(diw.wallet.core.document.official.OfficialMessage.BODY_CORRECTED, after.message)
        val first = holder.files.files.value.single { it.name == "L1.di" }
        assertEquals(listOf("附件1.pdf", "附件2.txt"), holder.files.members(first).map { it.name }, "the first document keeps its own")

        // Picked for one document, a file it does not declare is added even when another document holds the same content.
        val note = PickedFile("說明.txt", "說明".encodeToByteArray())
        for (document in listOf(first, main)) {
            platform.picks = listOf(note)
            holder.files.importIntoBundle(document).join()
            val screen = assertIs<Screen.OfficialBundle>(holder.screen.value)
            holder.files.confirmBundle(document, screen.only!!, screen.only, screen.next).join()
            assertTrue(holder.files.members(document).any { it.name == "說明.txt" })
        }
    }

    /**
     * A ZIP with an online approval (.si) of two signing points: the container is built from the approval without
     * asking (the letter it lists first holds it, the files it signed join it), only the file it does not list is
     * left to confirm, and the container is laid out by signing point. Revocation data is kept for the approval's
     * signatures, a time stamp can be removed, the container exports with its evidence, and deleting the letter can
     * take its files with it.
     */
    @Test
    fun officialZipIsBundledByItsApproval() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        val letter = diw.testservers.fixtures.OfficialLetter(sender = "測試機關", recipient = "測試受文機關", subject = "測試簽核").toXml()
        val att1 = "附件一內容".encodeToByteArray()
        val att2 = "附件二內容".encodeToByteArray()
        val signer = rsaSigner("測試承辦人")
        val first = diw.wallet.core.document.sign.DocumentSigning.signApproval(
            null, listOf("簽核函.di" to letter, "附件一.txt" to att1), signer, diw.wallet.core.document.official.ApprovalPoint(action = "呈核"),
        )
        val si = diw.wallet.core.document.sign.DocumentSigning.signApproval(
            first, listOf("簽核函.di" to letter, "附件一.txt" to att1, "附件二.txt" to att2), signer, diw.wallet.core.document.official.ApprovalPoint(action = "決行"),
        )
        val zip = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                for ((name, bytes) in listOf("簽核函.di" to letter, "附件一.txt" to att1, "附件二.txt" to att2, "簽核函.si" to si, "說明.txt" to "其他".encodeToByteArray())) {
                    z.putNextEntry(java.util.zip.ZipEntry(name))
                    z.write(bytes)
                    z.closeEntry()
                }
            }
        }.toByteArray()
        holder.files.import(PickedFile("case.zip", zip), FileOrigin.IMPORTED, null).join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        val main = holder.files.files.value.first { it.name == "簽核函.di" }
        assertEquals(setOf("附件一.txt", "附件二.txt", "簽核函.si"), holder.files.members(main).map { it.name }.toSet())
        val screen = assertIs<Screen.OfficialBundle>(holder.screen.value)
        assertEquals(main.id, screen.mainId)
        assertEquals(listOf("說明.txt"), screen.only!!.mapNotNull { holder.files.file(it)?.name })

        val layout = assertNotNull(holder.files.containerLayout(main))
        assertEquals("簽核函.si", layout.approval.name)
        assertEquals(2, layout.points.size)
        assertEquals(listOf("簽核函.di", "附件一.txt"), layout.points[0].files.map { it.name })
        assertEquals("決行", layout.points[1].action)
        assertEquals(listOf("附件二.txt"), layout.points[1].files.map { it.name })
        assertEquals(2, layout.points[1].repeated.size)
        assertEquals(0, layout.missing)
        assertTrue(layout.others.isEmpty())
        assertEquals(diw.wallet.core.document.Check.PASS, layout.points[1].signature!!.integrity)

        // Revocation data of the approval's signatures (the test certificate has no AIA, so none can be fetched).
        val approval = layout.approval
        holder.files.collectContainerValidation(main).join()
        assertNull(holder.files.error.value, "revocation: ${holder.files.error.value}")
        assertNotNull(holder.files.file(approval.id)!!.signatureValidation)

        // A time stamp made by hand can be removed again.
        val stamped = holder.files.file(main.id)!!.copy(timestamps = listOf(StoredTimestamp(token = "AA==", time = 0)))
        holder.files.save(stamped)
        holder.files.removeTimestamp(stamped, 0).join()
        assertTrue(holder.files.file(main.id)!!.timestamps.isEmpty())

        holder.files.exportContainer(main).join()
        val (exportName, exported) = platform.saved.last()
        assertEquals("簽核函（公文容器）.zip", exportName)
        val entries = diw.wallet.core.document.sign.DocumentSigning.unzip(exported)
        assertTrue(entries.keys.containsAll(listOf("簽核函.di", "附件一.txt", "附件二.txt", "簽核函.si", "說明.txt")), "entries: ${entries.keys}")
        assertTrue(entries.getValue("說明.txt").decodeToString().contains("簽核點 2"))

        // Sharing hands the same container to another app instead of saving it.
        holder.files.exportContainer(main, share = true).join()
        assertEquals("簽核函（公文容器）.zip", platform.shared.last().first)
        assertTrue(holder.message.value.orEmpty().startsWith("已分享"), "message: ${holder.message.value}")

        holder.files.delete(main, withMembers = true).join()
        assertEquals(listOf("說明.txt"), holder.files.files.value.map { it.name })
    }

    /** A case with its online approval in [folder]: the letter it lists first, [attachments] and the approval of them all. */
    private suspend fun approvedCase(folder: String, base: String, vararg attachments: Pair<String, String>): Array<Pair<String, ByteArray>> {
        val letter = diw.testservers.fixtures.OfficialLetter(sender = "測試機關", recipient = "測試受文機關", subject = "測試案件 $base").toXml()
        val files = listOf("$base.di" to letter) + attachments.map { (name, text) -> name to text.encodeToByteArray() }
        val si = diw.wallet.core.document.sign.DocumentSigning.signApproval(null, files, rsaSigner("測試承辦人"), diw.wallet.core.document.official.ApprovalPoint(action = "決行"))
        return (files + ("$base.si" to si)).map { (name, bytes) -> folder + name to bytes }.toTypedArray()
    }

    /** The container of [base] holds exactly [members], its approval passes over them and nothing it signed is missing. */
    private suspend fun assertCase(holder: WalletModel, base: String, vararg members: String) {
        val main = holder.files.files.value.single { it.name == "$base.di" }
        assertNull(main.bundleOf, base)
        assertEquals((members.toList() + "$base.si").sorted(), holder.files.members(main).map { it.name }.sorted(), base)
        val layout = assertNotNull(holder.files.containerLayout(main), base)
        assertEquals("$base.si", layout.approval.name)
        assertEquals(0, layout.missing + layout.changed, base)
        assertTrue(layout.others.isEmpty(), base)
        assertTrue(layout.points.all { it.signature!!.integrity == diw.wallet.core.document.Check.PASS }, base)
    }

    /**
     * One archive with several approved cases, a document without an approval and a loose file: each approval makes
     * its own container without asking, an attachment two cases share gets a record in each, and only the other
     * document is left to confirm, with its own files. The same archive again changes nothing.
     */
    @Test
    fun officialZipWithSeveralApprovedCases() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        val zip = zipOf(
            *approvedCase("甲/", "K1", "共同附件.txt" to "同一份"),
            *approvedCase("乙/", "K2", "共同附件.txt" to "同一份", "附件二.txt" to "二"),
            *approvedCase("丙/", "K3", "共同附件.txt" to "另一份"),
            "丁/D1.di" to exchangedLetter("D1", "0000001"), "丁/D1.sw" to exchangedForm(),
            "丁/附件1.pdf" to "丁一".encodeToByteArray(), "丁/附件2.txt" to "丁二".encodeToByteArray(),
            "說明.txt" to "其他".encodeToByteArray(),
        )
        holder.files.import(PickedFile("cases.zip", zip), FileOrigin.IMPORTED, null).join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        assertTrue("3 個公文容器" in holder.message.value.orEmpty(), "message: ${holder.message.value}")
        suspend fun assertAll() {
            assertCase(holder, "K1", "共同附件.txt")
            assertCase(holder, "K2", "共同附件.txt", "附件二.txt")
            assertCase(holder, "K3", "共同附件.txt")
        }
        assertAll()

        val screen = assertIs<Screen.OfficialBundle>(holder.screen.value)
        assertEquals("D1.di", holder.files.file(screen.mainId)?.name)
        confirmSuggested(holder)
        val other = holder.files.files.value.single { it.name == "D1.di" }
        assertEquals(listOf("D1.sw", "附件1.pdf", "附件2.txt"), holder.files.members(other).map { it.name }.sorted())
        assertEquals(listOf("說明.txt"), holder.files.files.value.filter { it.bundleOf == null && !it.name.endsWith(".di") }.map { it.name })
        assertEquals(15, holder.files.files.value.size)
        assertAll()

        holder.files.import(PickedFile("cases.zip", zip), FileOrigin.IMPORTED, null).join()
        confirmSuggested(holder)
        assertEquals(15, holder.files.files.value.size, "nothing new in the same archive")
        assertAll()
        assertEquals(3, holder.files.members(other).size)
    }

    /** The files of several approved cases picked together without folders, and a case that comes in after them. */
    @Test
    fun approvedCasesPickedTogether() = runBlocking<Unit> {
        val (holder, platform) = newWallet()
        val first = approvedCase("", "K1", "附件一.txt" to "一")
        val second = approvedCase("", "K2", "附件二.txt" to "二", "附件三.txt" to "三")
        platform.picks = (first + second).map { (name, bytes) -> PickedFile(name, bytes) }
        holder.files.pickAndImport().join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        assertCase(holder, "K1", "附件一.txt")
        assertCase(holder, "K2", "附件二.txt", "附件三.txt")
        assertIs<Screen.FileDetail>(holder.screen.value, "nothing is left to confirm")

        // Together with a case stored before, a new one gets its own container.
        platform.picks = (first + approvedCase("", "K3", "附件四.txt" to "四")).map { (name, bytes) -> PickedFile(name, bytes) }
        holder.files.pickAndImport().join()
        confirmSuggested(holder)
        assertCase(holder, "K1", "附件一.txt")
        assertCase(holder, "K3", "附件四.txt")
        assertEquals(10, holder.files.files.value.size)
    }

    /** Two approvals of the same letter, an earlier one and a later one, share the container of that letter. */
    @Test
    fun approvalsOfOneCaseShareItsContainer() = runBlocking<Unit> {
        val (holder, _) = newWallet()
        val signer = rsaSigner("測試承辦人")
        val letter = diw.testservers.fixtures.OfficialLetter(sender = "測試機關", recipient = "測試受文機關", subject = "測試兩份簽核").toXml()
        val note = "附件".encodeToByteArray()
        val first = diw.wallet.core.document.sign.DocumentSigning.signApproval(null, listOf("K1.di" to letter), signer, diw.wallet.core.document.official.ApprovalPoint(action = "呈核"))
        val second = diw.wallet.core.document.sign.DocumentSigning.signApproval(
            first, listOf("K1.di" to letter, "附件.txt" to note), signer, diw.wallet.core.document.official.ApprovalPoint(action = "決行"),
        )
        val zip = zipOf("K1.di" to letter, "附件.txt" to note, "K1-1.si" to first, "K1-2.si" to second)
        holder.files.import(PickedFile("case.zip", zip), FileOrigin.IMPORTED, null).join()
        val main = holder.files.files.value.single { it.name == "K1.di" }
        assertEquals(setOf("附件.txt", "K1-1.si", "K1-2.si"), holder.files.members(main).map { it.name }.toSet())
        assertEquals(4, holder.files.files.value.size)
        assertEquals(Screen.FileDetail(main.id), holder.screen.value)
        assertTrue("已依簽核檔建立公文容器，放入 3 個檔案" in holder.message.value.orEmpty(), "message: ${holder.message.value}")
    }

    /** A MyData national ID document with made-up data (unencrypted; the encrypted forms are covered in test-servers). */
    private fun nationalIdPdf(): ByteArray = diw.testservers.fixtures.PdfComposer.compose(
        "國民身分證資料",
        listOf(
            diw.testservers.fixtures.PdfComposer.Block.Heading("國民身分證資料"),
            diw.testservers.fixtures.PdfComposer.Block.Paragraph("統號：A123456789 姓名：測試人員"),
            diw.testservers.fixtures.PdfComposer.Block.Paragraph("出生日期：民國 083年03月06日"),
            diw.testservers.fixtures.PdfComposer.Block.Paragraph("戶籍地址：臺北市中正區重慶南路一段122號"),
            diw.testservers.fixtures.PdfComposer.Block.Paragraph("備註"),
        ),
    )

    /** An RSA key with a self-issued certificate named [name], standing in for the citizen certificate card. */
    private suspend fun rsaSigner(name: String): diw.wallet.core.document.sign.DocumentSigner {
        val rsa = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        fun rsaSign(data: ByteArray): ByteArray = java.security.Signature.getInstance("SHA256withRSA").run { initSign(rsa.private); update(data); sign() }
        val cert = diw.wallet.core.document.sign.DocumentSigning.selfIssuedCertificate(
            rsa.public.encoded, name, { rsaSign(it) }, diw.wallet.core.document.sign.SignerKeyType.RSA, 30,
        )
        return object : diw.wallet.core.document.sign.DocumentSigner {
            override val certificateChain = listOf(cert)
            override val keyType = diw.wallet.core.document.sign.SignerKeyType.RSA
            override val source = diw.wallet.core.document.sign.SignerSource.SMART_CARD
            override suspend fun sign(data: ByteArray): ByteArray = rsaSign(data)
        }
    }

    /**
     * Bonds national ID card: the MyData national ID PDF is read with the ID number, the fields are signed with an
     * RSA certificate named like the holder (in place of the citizen card), and the card answers a Bonds request for
     * a self-issued card, disclosing only the age claim and the name.
     */
    @Test
    fun bondsNationalIdCard() = runBlocking<Unit> {
        start()
        val (holder, _) = newWallet()
        holder.files.import(PickedFile("idPhotoRev.pdf", nationalIdPdf()), FileOrigin.EXTRACTED, null).join()
        val f = holder.files.files.value.single()
        holder.files.readNationalId(f, "a123456789").join()
        assertNull(holder.files.error.value, "read: ${holder.files.error.value}")
        val draft = assertNotNull(holder.files.nationalIdDraft.value)
        assertEquals("A123456789", draft.fields.unifiedNo)
        assertEquals("測試人員", draft.fields.name)
        assertEquals("true", draft.over18)

        // Another person's card is refused before anything is signed.
        holder.files.issueNationalId(draft, "簽署中") { rsaSigner("王小明") }.join()
        assertTrue(holder.files.error.value!!.contains("姓名"), "error: ${holder.files.error.value}")
        assertNull(holder.files.file(f.id)?.nationalId)

        val card = rsaSigner("測試人員")
        holder.files.issueNationalId(draft, "簽署中") { card }.join()
        assertNull(holder.files.error.value, "issue: ${holder.files.error.value}")
        assertEquals(Screen.NationalId(f.id), holder.screen.value)
        val stored = holder.files.nationalIdCards().single().second
        assertTrue(diw.wallet.core.profile.bonds.BondsNationalId.isNationalId(stored))
        withTimeout(10.seconds) { holder.history.first { h -> h.any { it.kind == HistoryKind.ISSUED } } }

        val request = diw.wallet.core.profile.bonds.BondsPresentationRequest.generate("年齡確認", diw.wallet.core.profile.bonds.BondsCredentialSource.SELF_ISSUED)
        holder.handleUri(request.encode())
        val choose = assertIs<OfflineUi.BondsChoose>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsChoose || it is OfflineUi.Failed } })
        val offered = choose.cards.single()
        assertEquals(TaiwanModel.NATIONAL_ID_NAME, offered.name)
        assertEquals(listOf("nationality", "unifiedNo", "name", "birthdate", "over18AtIssuance", "addressOfHousehold"), offered.claims.map { it.first })
        holder.taiwan.presentBonds(choose.request, offered, setOf("over18AtIssuance"))
        val frames = assertIs<OfflineUi.BondsFrames>(withTimeout(30.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsFrames || it is OfflineUi.Failed } })
        // The certificate stands in for MOICA G3 here; a production verifier checks the MOICA chain.
        val ca = diw.wallet.core.profile.bonds.MoicaCa(card.certificateChain.first(), card.certificateChain.first())
        val r = diw.wallet.core.profile.bonds.BondsOfflineVerifier(holder.didResolver(), moicaCa = ca).verify(frames.presentationJws, request)
        assertEquals(mapOf("name" to "測試人員", "over18AtIssuance" to "true"), r.claims)
        assertTrue(r.moica!!.nameChecked)

        // A Bonds verifier's challenge carries a one-time BLE service: this wallet as verifier also listens on it, so the
        // holder's Bluetooth send (as the Bonds App does it) arrives without scanning the frames back. Between two of
        // these wallets the presentation is sealed to the challenge's key; a holder that ignores the key (as the Bonds
        // App) sends it in clear text, which the verifier takes and marks as not encrypted.
        val (checker, _) = newWallet()
        for (sealed in listOf(true, false)) {
            checker.taiwan.startVerifier("身分確認", source = diw.wallet.core.profile.bonds.BondsCredentialSource.SELF_ISSUED)
            val challenge = checker.challenge()
            assertNotNull(challenge.request.linkServiceId)
            assertNotNull(challenge.request.lanKey)
            val read = if (sealed) challenge.request.copy(lanUrls = emptyList()) else cameraOnly(challenge.request)
            holder.taiwan.offline.value = OfflineUi.Working("")
            holder.handleUri(read.encode())
            val chosen = assertIs<OfflineUi.BondsChoose>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsChoose && it.request == read } })
            holder.taiwan.presentBonds(chosen.request, chosen.cards.single(), setOf("over18AtIssuance"))
            val shown = assertIs<OfflineUi.BondsFrames>(withTimeout(30.seconds) { holder.taiwan.offline.first { it is OfflineUi.BondsFrames && it.request == read } })
            holder.taiwan.sendOverLink(shown)
            val checked = assertIs<OfflineUi.VerifierResult>(withTimeout(30.seconds) { checker.taiwan.offline.first { it is OfflineUi.VerifierResult } })
            assertEquals(challenge.request, checked.request)
            assertEquals(if (sealed) "經藍牙收到，已用這次挑戰的一次性金鑰加密。" else "經藍牙收到，未加密（持卡人的 App 不使用挑戰金鑰，例如原版 Bonds App）。", checked.delivery)
            val done = withTimeout(10.seconds) { holder.taiwan.offline.first { (it as? OfflineUi.BondsFrames)?.link?.startsWith("查驗方已收到") == true } }
            assertEquals(sealed, "已用查驗方的一次性金鑰加密" in (done as OfflineUi.BondsFrames).link!!)
        }

        // A Bonds web age request offers the national ID card for a self-issued proof and never opens the offline frames.
        holder.handleUri(ageRequest("s"))
        val age = assertIs<OfflineUi.AgeChoose>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.AgeChoose || it is OfflineUi.Failed } })
        assertEquals(listOf(TaiwanModel.NATIONAL_ID_NAME to "birthdate"), age.cards.map { it.name to it.claim })
        holder.handleUri(ageRequest("g"))
        val none = assertIs<OfflineUi.Failed>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.Failed } })
        assertTrue("政府皮夾" in none.message)
        holder.handleUri(ageRequest("s", kotlin.time.Clock.System.now().epochSeconds - 600))
        assertEquals(BondsAgeFlow.EXPIRED, assertIs<OfflineUi.Failed>(withTimeout(10.seconds) {
            holder.taiwan.offline.first { it is OfflineUi.Failed && it.message == BondsAgeFlow.EXPIRED }
        }).message)
    }

    /**
     * The Verify tab's age check against the test server's Bonds-compatible endpoint. This wallet has no verifying keys
     * installed, so the server checks the proofs (a stand-in engine here) and the wallet shows the server's verdict as such.
     */
    @Test
    fun ageCheckThroughTheTestServer() = runBlocking<Unit> {
        val checks = mutableListOf<diw.wallet.core.zk.OpenAcAgeCheck>()
        val engine = object : diw.wallet.core.zk.OpenAcAgeVerifier {
            override suspend fun verify(check: diw.wallet.core.zk.OpenAcAgeCheck) =
                diw.wallet.core.zk.ZkResult.Ok(true).also { checks += check }
        }
        servers = TestServers(base, TestPki.create(), ageVerifier = engine).init()
        server = servers.start(port, wait = false)
        val (m, _) = newWallet()
        assertEquals(base, m.taiwan.ageVerifier.host())
        m.taiwan.ageVerifier.start(20, BondsCredentialSource.SELF_ISSUED, "年齡確認")
        val waiting = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            m.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting || it is OfflineUi.Failed }
        })
        assertFalse(waiting.relay)
        assertNotNull(waiting.note, "the reason this device does not verify is shown")
        val request = waiting.request
        assertEquals(20, request.minimumAge)
        assertTrue(request.responseUrl!!.startsWith("$base/api/zkp/response/"))
        val issuer = diw.wallet.core.did.DidKeys.didKeyJwkJcs(org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey)
        val pkg = diw.wallet.core.profile.bonds.BondsAgePackage(request, "birthdate", 3, issuer, byteArrayOf(1), byteArrayOf(2), 5000, 600, kotlin.time.Clock.System.now())
        val posted = http.post(request.responseUrl!!) { contentType(ContentType.Application.Json); setBody(pkg.encode()) }
        assertTrue(diw.wallet.core.profile.bonds.BondsAgeVerdict.parse(posted.bodyAsText())!!.accepted)
        val result = assertIs<OfflineUi.AgeVerifierResult>(withTimeout(30.seconds) { m.taiwan.offline.first { it is OfflineUi.AgeVerifierResult } })
        assertNull(result.verification)
        assertTrue(result.remote!!.accepted)
        assertEquals(request.nonce, checks.single().nonce)
        val entry = withTimeout(10.seconds) { m.history.first { h -> h.any { it.kind == HistoryKind.VERIFIED } } }.first { it.kind == HistoryKind.VERIFIED }
        assertEquals(listOf("年滿 20 歲"), entry.claims)
        assertTrue("由 localhost 驗證" in entry.note!!, entry.note)
    }

    /**
     * The serverless age check: the verifier's QR carries a Bluetooth service instead of an address, the holder sends
     * the package over the link (framed at a small MTU), the verifier checks it on its own device and the verdict
     * goes back over the same link. Neither wallet talks to a server. Then either side is the Bonds App: a Bonds
     * verifier only confirms receipt, and a Bonds holder takes no verdict but is still verified.
     */
    @Test
    fun ageCheckOverBluetooth() = runBlocking<Unit> {
        val checks = mutableListOf<diw.wallet.core.zk.OpenAcAgeCheck>()
        val engine = object : diw.wallet.core.zk.OpenAcAgeVerifier {
            override suspend fun verify(check: diw.wallet.core.zk.OpenAcAgeCheck) =
                diw.wallet.core.zk.ZkResult.Ok(check.prepareProof.size == 120_000).also { checks += check }
        }
        val (verifier, _) = newWallet()
        val (holder, _) = newWallet()
        // With only the Bonds keys the request asks for no zkID 6.0.0 proof (no z), so it can check what it gets.
        val bondsOnly = object : diw.wallet.core.zk.OpenAcAgeVerifier by engine {
            override val maxPackageVersion = 1
        }
        verifier.taiwan.ageVerifier.engines = { diw.wallet.core.zk.ZkResult.Ok(bondsOnly) }
        verifier.taiwan.ageVerifier.startNearby(20, BondsCredentialSource.SELF_ISSUED, "年齡確認")
        val old = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting || it is OfflineUi.Failed }
        }).request
        assertEquals(1, old.maxPackageVersion)
        assertTrue("\"z\"" !in old.encode())
        verifier.taiwan.ageVerifier.engines = { diw.wallet.core.zk.ZkResult.Ok(engine) }
        verifier.taiwan.ageVerifier.startNearby(20, BondsCredentialSource.SELF_ISSUED, "年齡確認")
        val waiting = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting && it.request != old || it is OfflineUi.Failed }
        })
        val request = waiting.request
        assertEquals(2, request.maxPackageVersion)
        assertTrue(request.nearby && request.responseUrl == null)
        assertTrue("\"u\"" !in request.encode() && request.linkServiceId == request.requestId, "Bonds' two-device request")

        // The holder reads the QR as an age request, not as a Bonds presentation challenge; it has no card yet.
        holder.handleUri(request.encode())
        val none = assertIs<OfflineUi.Failed>(withTimeout(10.seconds) { holder.taiwan.offline.first { it is OfflineUi.Failed } })
        assertEquals(BondsAgeFlow.noCard(BondsCredentialSource.SELF_ISSUED), none.message)

        // A proof the size of a real Prepare proof, as the prover would hand it over.
        val issuerKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey as org.multipaz.crypto.EcPublicKeyDoubleCoordinate
        val material = diw.wallet.core.profile.bonds.BondsAgeMaterial("unused", diw.wallet.core.did.DidKeys.didKeyJwkJcs(issuerKey),
            issuerKey.x.toBase64Url(), issuerKey.y.toBase64Url())
        val proof = diw.wallet.core.zk.OpenAcAgeProof("birthdate", 3, kotlin.random.Random(1).nextBytes(120_000), kotlin.random.Random(2).nextBytes(47_000), 5000, 700)
        val card = AgeCard(TaiwanModel.NATIONAL_ID_NAME, BondsCredentialSource.SELF_ISSUED, "birthdate")
        assertNull(withTimeout(60.seconds) { holder.taiwan.age.send(request, card, material, proof) }.failure)
        val shown = assertIs<OfflineUi.AgeResult>(holder.taiwan.offline.value)
        assertTrue(shown.accepted, shown.toString())
        assertEquals("${BondsAgeFlow.NEARBY} 已接受證明", shown.title)
        assertTrue(link.lastFrames > 900, "the package went out in ${link.lastFrames} frames of at most 182 bytes")

        val result = assertIs<OfflineUi.AgeVerifierResult>(withTimeout(30.seconds) { verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierResult } })
        val v = assertNotNull(result.verification)
        assertTrue(v.proofValid && v.accepted && v.selfIssued)
        assertEquals(request.nonce, checks.single().nonce)
        assertEquals(request.cutoffValue(3), checks.single().cutoff)
        val seen = withTimeout(10.seconds) { verifier.history.first { h -> h.any { it.kind == HistoryKind.VERIFIED } } }.first { it.kind == HistoryKind.VERIFIED }
        assertTrue("藍牙直接收到" in seen.note!!, seen.note)

        suspend fun round(): Pair<OfflineUi.AgeResult, OfflineUi.AgeVerifierResult> {
            verifier.taiwan.ageVerifier.startNearby(20, BondsCredentialSource.SELF_ISSUED, "年齡確認")
            val r = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
                verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting && it.request != request }
            }).request
            assertNull(withTimeout(60.seconds) { holder.taiwan.age.send(r, card, material, proof) }.failure)
            val there = assertIs<OfflineUi.AgeVerifierResult>(withTimeout(30.seconds) {
                verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierResult && it.request == r }
            })
            return assertIs<OfflineUi.AgeResult>(holder.taiwan.offline.value) to there
        }
        link.bondsVerifier = true
        val (toBonds, bondsSide) = round()
        assertEquals("證明已送達對方手機", toBonds.title)
        assertTrue(toBonds.accepted && "Bonds App" in toBonds.lines.first())
        assertTrue(bondsSide.verification!!.accepted)
        link.bondsVerifier = false
        link.bondsHolder = true
        val (fromBonds, ours) = round()
        assertEquals("證明已送達對方手機", fromBonds.title, "a Bonds holder gets no verdict")
        assertTrue(ours.verification!!.accepted, "the verifier still checks a Bonds holder's proof")
        assertEquals(3, checks.size)
    }

    /**
     * The animated QR check: the verifier only scans, the holder shows fountain frames (its Bluetooth advertising
     * finds nobody), and frames seen out of order with many missed still rebuild the package.
     */
    @Test
    fun ageCheckOverAnimatedQr() = runBlocking<Unit> {
        val engine = object : diw.wallet.core.zk.OpenAcAgeVerifier {
            override suspend fun verify(check: diw.wallet.core.zk.OpenAcAgeCheck) =
                diw.wallet.core.zk.ZkResult.Ok(check.prepareProof.size == 120_000 && check.showProof.size == 47_000)
        }
        val (verifier, _) = newWallet()
        val (holder, _) = newWallet()
        verifier.taiwan.ageVerifier.engines = { diw.wallet.core.zk.ZkResult.Ok(engine) }
        verifier.taiwan.ageVerifier.startNearby(20, BondsCredentialSource.SELF_ISSUED, "年齡確認", bluetooth = false)
        val waiting = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting || it is OfflineUi.Failed }
        })
        val request = waiting.request
        assertTrue(request.nearby && request.qr && "\"q\":1" in request.encode())
        assertTrue(diw.wallet.core.profile.bonds.BondsAgeRequest.parse(request.encode()).qr)

        val issuerKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey as org.multipaz.crypto.EcPublicKeyDoubleCoordinate
        val material = diw.wallet.core.profile.bonds.BondsAgeMaterial("unused", diw.wallet.core.did.DidKeys.didKeyJwkJcs(issuerKey),
            issuerKey.x.toBase64Url(), issuerKey.y.toBase64Url())
        val proof = diw.wallet.core.zk.OpenAcAgeProof("birthdate", 3, kotlin.random.Random(1).nextBytes(120_000), kotlin.random.Random(2).nextBytes(47_000), 5000, 700)
        val card = AgeCard(TaiwanModel.NATIONAL_ID_NAME, BondsCredentialSource.SELF_ISSUED, "birthdate")
        val sent = async(Dispatchers.Default) { holder.taiwan.age.send(request, card, material, proof) }
        val shown = assertIs<OfflineUi.AgeWorking>(withTimeout(30.seconds) {
            holder.taiwan.offline.first { it is OfflineUi.AgeWorking && it.qr != null }
        })
        val encoder = shown.qr!!
        assertTrue(encoder.count in 250..400, "${encoder.count} frames of ${diw.wallet.core.profile.bonds.AnimatedQrTransport.BLOCK_BYTES} bytes")

        // Another app's animated code read whole is refused without ending the check; garbage is skipped.
        verifier.handleUri(diw.wallet.core.profile.bonds.AnimatedQrTransport.Encoder("other".encodeToByteArray()).frame(0))
        val refused = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting && it.note != null && !it.checking }
        })
        assertTrue("無法讀取" in refused.note!!, refused.note)
        assertFalse(verifier.taiwan.ageVerifier.acceptFrame("DIWQ1:Z:00:1").done)
        // The camera joins late and misses about a third of the loop.
        val misses = kotlin.random.Random(9)
        var seed = encoder.count / 3
        var frames = 0
        while (true) {
            seed++
            if (misses.nextInt(3) == 0) continue
            frames++
            if (verifier.taiwan.ageVerifier.acceptFrame(encoder.frame(seed)).done) break
            assertTrue(frames < encoder.count + 40, "needed more than $frames frames for ${encoder.count} blocks")
        }
        val result = assertIs<OfflineUi.AgeVerifierResult>(withTimeout(30.seconds) { verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierResult } })
        assertTrue(result.verification!!.proofValid && result.verification!!.accepted, result.toString())
        assertEquals(BondsAgeVerifierFlow.ANIMATED_QR, result.host)
        assertTrue(verifier.taiwan.ageVerifier.acceptFrame(encoder.frame(0)).done, "frames after the check close the camera")

        holder.taiwan.age.qrDone()
        assertNull(withTimeout(30.seconds) { sent.await() }.failure)
        val done = assertIs<OfflineUi.AgeResult>(holder.taiwan.offline.value)
        assertEquals("已出示動態 QR Code", done.title)
        val seen = withTimeout(10.seconds) { verifier.history.first { h -> h.any { it.kind == HistoryKind.VERIFIED } } }.first { it.kind == HistoryKind.VERIFIED }
        assertTrue("掃描動態 QR Code 收到" in seen.note!!, seen.note)
    }

    /** The local network check: the verifier listens on its own address and the holder's post gets the verdict back. */
    @Test
    fun ageCheckOverTheLocalNetwork() = runBlocking<Unit> {
        val engine = object : diw.wallet.core.zk.OpenAcAgeVerifier {
            override suspend fun verify(check: diw.wallet.core.zk.OpenAcAgeCheck) = diw.wallet.core.zk.ZkResult.Ok(check.prepareProof.size == 1000)
        }
        val (verifier, _) = newWallet()
        val (holder, _) = newWallet()
        verifier.taiwan.ageVerifier.engines = { diw.wallet.core.zk.ZkResult.Ok(engine) }
        verifier.taiwan.ageVerifier.startLan(18, BondsCredentialSource.TWDIW, "年齡確認")
        val waiting = assertIs<OfflineUi.AgeVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierWaiting || it is OfflineUi.Failed }
        })
        val request = waiting.request
        assertTrue(request.lan && request.responseUrl!!.startsWith("http://127.0.0.1:"), request.responseUrl)
        // A stranger's post to the address is answered but does not end the check.
        val stray = holder.platform.bondsLan!!.post(request.responseUrl!!, "{}".encodeToByteArray(), 10.seconds)
        assertFalse(diw.wallet.core.profile.bonds.BondsAgeVerdict.parse(stray.second)!!.accepted)
        assertIs<OfflineUi.AgeVerifierWaiting>(verifier.taiwan.offline.value)

        val issuerKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey as org.multipaz.crypto.EcPublicKeyDoubleCoordinate
        val material = diw.wallet.core.profile.bonds.BondsAgeMaterial("unused", diw.wallet.core.did.DidKeys.didKeyJwkJcs(issuerKey),
            issuerKey.x.toBase64Url(), issuerKey.y.toBase64Url())
        val proof = diw.wallet.core.zk.OpenAcAgeProof("birthdate", 3, ByteArray(1000) { 1 }, ByteArray(500) { 2 }, 5000, 700)
        val card = AgeCard("數位憑證", BondsCredentialSource.TWDIW, "birthdate")
        val failure = withTimeout(60.seconds) { holder.taiwan.age.send(request, card, material, proof) }.failure
        assertTrue(failure!!.startsWith(diw.wallet.core.profile.bonds.BondsAgeVerifier.UNTRUSTED_ISSUER), failure)
        val shown = assertIs<OfflineUi.AgeResult>(holder.taiwan.offline.value)
        assertFalse(shown.accepted, "an unanchored government issuer is refused, and the holder hears why")
        assertEquals("區網查驗方 沒有接受證明", shown.title)
        val result = assertIs<OfflineUi.AgeVerifierResult>(withTimeout(30.seconds) { verifier.taiwan.offline.first { it is OfflineUi.AgeVerifierResult } })
        assertTrue(result.verification!!.proofValid && !result.verification!!.accepted)
    }

    /** A verifier's web host on this machine: [answer] gets each post's number and body; null drops the connection unanswered. */
    private suspend fun verifierHost(answer: (Int, String) -> Pair<Int, String>?, use: suspend (url: String, posts: List<String>) -> Unit) {
        val posts = java.util.concurrent.CopyOnWriteArrayList<String>()
        val pool = java.util.concurrent.Executors.newCachedThreadPool()
        val host = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        host.executor = pool
        host.createContext("/api/zkp/response/abc") { exchange ->
            val body = exchange.requestBody.readBytes().decodeToString()
            posts += body
            val reply = answer(posts.size, body)
            if (reply != null) {
                val bytes = reply.second.encodeToByteArray()
                exchange.sendResponseHeaders(reply.first, bytes.size.toLong())
                exchange.responseBody.write(bytes)
            }
            exchange.close()
        }
        host.start()
        try {
            use("http://localhost:${host.address.port}/api/zkp/response/abc", posts)
        } finally {
            host.stop(0)
            pool.shutdownNow()
        }
    }

    /** Sends a made-up proof to [url] over the Android app's HTTP engine; the outcome for the history and the result screen. */
    private suspend fun sendAge(holder: WalletModel, url: String): Pair<BondsAgeFlow.Sent, OfflineUi.AgeResult> {
        val request = diw.wallet.core.profile.bonds.BondsAgeRequest.create(18, BondsCredentialSource.SELF_ISSUED, "身分查驗", url)
        val issuerKey = org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256).publicKey as org.multipaz.crypto.EcPublicKeyDoubleCoordinate
        val material = diw.wallet.core.profile.bonds.BondsAgeMaterial("unused", diw.wallet.core.did.DidKeys.didKeyJwkJcs(issuerKey),
            issuerKey.x.toBase64Url(), issuerKey.y.toBase64Url())
        val proof = diw.wallet.core.zk.OpenAcAgeProof("birthdate", 3, kotlin.random.Random(1).nextBytes(120_000), kotlin.random.Random(2).nextBytes(47_000), 5000, 700)
        val card = AgeCard(TaiwanModel.NATIONAL_ID_NAME, BondsCredentialSource.SELF_ISSUED, "birthdate")
        val sent = withTimeout(60.seconds) { holder.taiwan.age.send(request, card, material, proof) }
        return sent to assertIs<OfflineUi.AgeResult>(holder.taiwan.offline.value)
    }

    private fun okHttp(readTimeout: kotlin.time.Duration = 10.seconds) = HttpClient(io.ktor.client.engine.okhttp.OkHttp) {
        followRedirects = false
        engine { config { readTimeout(java.time.Duration.ofMillis(readTimeout.inWholeMilliseconds)) } }
    }

    /** A wallet on the Android app's HTTP engine, with [readTimeout] in place of OkHttp's default 10 seconds. */
    private suspend fun okHttpWallet(readTimeout: kotlin.time.Duration = 10.seconds): WalletModel {
        val p = TestPlatform(EphemeralStorage(), client = { okHttp(readTimeout) })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        return m
    }

    private val acceptedVerdict = diw.wallet.core.profile.bonds.BondsAgeVerdict("accepted", true, null, 18, 9_000).encode()

    /** The holder waits while the verifier checks the proof, longer than the HTTP engine's own read timeout. */
    @Test
    fun ageVerdictAfterASlowCheck() = runBlocking<Unit> {
        val holder = okHttpWallet(readTimeout = 1.seconds)
        verifierHost({ _, _ -> Thread.sleep(3_000); 200 to acceptedVerdict }) { url, posts ->
            val (sent, shown) = sendAge(holder, url)
            assertEquals(BondsAgeFlow.Sent(null), sent)
            assertTrue(shown.accepted, shown.toString())
            assertEquals(1, posts.size)
        }
    }

    /** A reply lost on the way is asked for again with the same package, and the repeated verdict counts. */
    @Test
    fun ageProofIsSentAgainWhenTheReplyIsLost() = runBlocking<Unit> {
        val holder = okHttpWallet()
        verifierHost({ n, _ -> if (n == 1) null else 200 to acceptedVerdict }) { url, posts ->
            val (sent, shown) = sendAge(holder, url)
            assertEquals(BondsAgeFlow.Sent(null), sent)
            assertTrue(shown.accepted, shown.toString())
            assertEquals(2, posts.size)
            assertEquals(posts[0], posts[1], "the same proof, not a second answer")
        }
    }

    /** A site that takes one answer only (Bonds) refuses the repeat: the proof arrived, so it is not called unsent or refused. */
    @Test
    fun ageProofWithoutAVerdictIsNotCalledUnsent() = runBlocking<Unit> {
        val holder = okHttpWallet()
        val refused = diw.wallet.core.profile.bonds.BondsAgeVerdict("failed", false, "already answered", null, null).encode()
        verifierHost({ n, _ -> if (n == 1) null else 409 to refused }) { url, posts ->
            val (sent, shown) = sendAge(holder, url)
            assertTrue(sent.unconfirmed, sent.toString())
            assertTrue("可能已經送達" in sent.failure!!, sent.failure)
            assertTrue(shown.unconfirmed && !shown.accepted && !shown.retry, shown.toString())
            assertEquals("結果不明", shown.title)
            assertEquals(2, posts.size)
        }
        // A first answer that is refused is a refusal.
        verifierHost({ _, _ -> 409 to refused }) { url, posts ->
            val (sent, shown) = sendAge(holder, url)
            assertEquals(BondsAgeFlow.Sent("already answered"), sent)
            assertFalse(shown.unconfirmed)
            assertEquals(1, posts.size)
        }
    }

    /** Nothing listens at the address: the proof never left, and the holder can try again. */
    @Test
    fun ageProofThatCannotBeSentSaysSo() = runBlocking<Unit> {
        val holder = okHttpWallet()
        val closed = ServerSocket(0).use { it.localPort }
        val (sent, shown) = sendAge(holder, "http://localhost:$closed/api/zkp/response/abc")
        assertFalse(sent.unconfirmed)
        assertTrue("無法把證明送到" in sent.failure!!, sent.failure)
        assertEquals("沒有送出", shown.title)
        assertTrue(shown.retry)
    }

    /** Presents the wallet's PID to a verifier at [uri]: OpenID4VP 1.0 with DCQL, or a draft with Presentation Exchange ([legacy]). */
    private suspend fun presentTo(m: WalletModel, uri: String, legacy: Boolean): PresentationUi = withTimeout(60.seconds) {
        val query = if (legacy) {
            "presentation_definition" to """{"id":"pid","input_descriptors":[{"id":"pid","format":{"vc+sd-jwt":{}},"constraints":{"fields":[{"path":["$.family_name"]}]}}]}"""
        } else {
            "dcql_query" to """{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["family_name"]}]}]}"""
        }
        val request = io.ktor.http.URLBuilder("openid4vp://").apply {
            mapOf(
                "client_id" to "redirect_uri:$uri", "response_type" to "vp_token", "response_mode" to "direct_post",
                "response_uri" to uri, "nonce" to "n-0S6_WzA2Mj", "state" to "s1", query,
                "client_metadata" to """{"vp_formats_supported":{"dc+sd-jwt":{}}}""",
            ).forEach { (k, v) -> parameters.append(k, v) }
        }.buildString()
        m.handleUri(request)
        val consent = m.presentation.first { it is PresentationUi.Consent || it is PresentationUi.Failed }
        m.approve(assertIs<PresentationUi.Consent>(consent, "consent: $consent")).join()
        m.presentation.value
    }

    /** The verifier answers after its checks, longer than the HTTP engine's own read timeout: the presentation succeeded. */
    @Test
    fun presentationWaitsForASlowVerifier() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet(client = { okHttp(readTimeout = 1.seconds) })
        issue(m, offer(listOf("pid_sd_jwt")), null)
        for (legacy in listOf(false, true)) {
            verifierHost({ _, _ -> Thread.sleep(3_000); 200 to "{}" }) { url, posts ->
                val shown = presentTo(m, url, legacy)
                assertIs<PresentationOutcome.Posted>(assertIs<PresentationUi.Done>(shown, "legacy $legacy: $shown").outcome)
                assertNull(m.history.value.first().failure)
                assertEquals(1, posts.size)
            }
        }
    }

    /**
     * The response went out and no answer came back, or a proxy gave up waiting for it: the verifier may have accepted
     * it, so it is neither called failed nor posted a second time.
     */
    @Test
    fun presentationWithoutAnAnswerIsNotCalledFailed() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet(client = { okHttp() })
        issue(m, offer(listOf("pid_sd_jwt")), null)
        for (legacy in listOf(false, true)) for (answer in listOf(null, 504 to "")) {
            verifierHost({ _, _ -> answer }) { url, posts ->
                val shown = presentTo(m, url, legacy)
                assertTrue("可能已經送達" in assertIs<PresentationUi.Unconfirmed>(shown, "legacy $legacy, $answer: $shown").message, shown.message)
                val entry = m.history.value.first()
                assertTrue(entry.unconfirmed && entry.failure == shown.message, entry.toString())
                assertEquals(1, posts.size)
            }
        }
    }

    /** A refusal is still a refusal, and a response that never left says so. */
    @Test
    fun presentationRefusedOrNotSentIsAFailure() = runBlocking<Unit> {
        start()
        val closed = ServerSocket(0).use { it.localPort }
        for (client in listOf<(() -> HttpClient)?>({ okHttp() }, null)) {
            val (m, _) = newWallet(client = client)
            issue(m, offer(listOf("pid_sd_jwt")), null)
            for (legacy in listOf(false, true)) {
                verifierHost({ _, _ -> 400 to """{"error":"invalid_request"}""" }) { url, _ ->
                    val shown = presentTo(m, url, legacy)
                    assertTrue("HTTP 400" in assertIs<PresentationUi.Failed>(shown, "legacy $legacy: $shown").message, shown.message)
                }
                val shown = presentTo(m, "http://localhost:$closed/response", legacy)
                assertTrue("資料沒有送達" in assertIs<PresentationUi.Failed>(shown, "legacy $legacy: $shown").message, shown.message)
                assertFalse(m.history.value.first().unconfirmed)
            }
        }
    }

    private fun ageRequest(source: String, created: Long = kotlin.time.Clock.System.now().epochSeconds) =
        """{"a":18,"b":"6F9619FF-8B86-D011-B42D-00C04FC964FF","c":"${ByteArray(32) { 3 }.toBase64Url()}","d":"2008-10-23","p":"年齡確認","s":"$source","t":$created,"u":"https://verifier.mashbean.net/api/zkp/response/abc","v":1}"""

    /**
     * A MyData ZIP handed to the wallet (shared from another app or picked) is unpacked at once; the national ID PDF
     * inside goes to the national ID card screen, every file says it came from MyData by its file name, and the
     * derive screen reads the PDF's fields once the ID number opens it.
     */
    @Test
    fun myDataZipIsUnpackedOnArrival() = runBlocking<Unit> {
        start()
        val (holder, _) = newWallet()
        val zip = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                z.putNextEntry(java.util.zip.ZipEntry("API.idPhotoRev.pdf"))
                z.write(nationalIdPdf())
                z.closeEntry()
            }
        }.toByteArray()
        holder.files.import(PickedFile("戶政國民身分證資料20261012102938.zip", zip), FileOrigin.IMPORTED, "其他 App").join()
        assertNull(holder.files.error.value, "import: ${holder.files.error.value}")
        // The ZIP is removed once its files are stored; the files keep its name.
        val pdf = holder.files.files.value.single()
        assertEquals("API.idPhotoRev.pdf", pdf.name)
        assertEquals(Screen.NationalIdCreate(pdf.id), holder.screen.value)
        assertEquals("MyData・國民身分證資料（依檔名判斷）", pdf.source)
        assertEquals("戶政國民身分證資料20261012102938.zip", pdf.archive)
        assertEquals(FileOrigin.EXTRACTED, pdf.origin)

        val fields = holder.files.deriveFields(pdf)
        assertFalse(fields.locked)
        val byName = fields.claims.associate { it.name to it.value }
        assertEquals("測試人員", byName["姓名"])
        assertEquals("國民身分證資料", byName[diw.wallet.core.document.derived.DerivedCredentials.CLAIM_TITLE])
        assertTrue(fields.claims.any { it.name == diw.wallet.core.document.derived.DerivedCredentials.CLAIM_SOURCE })
    }

    /**
     * An OpenCerts certificate: stored with its integrity checked, checked online right away (document store on
     * Ethereum and the issuer's DNS-TXT record, mocked here), shown field by field, kept when the network is gone, and
     * its attachment stored as a file of its own.
     */
    @Test
    fun openCertsAreCheckedOnlineAndShown() = runBlocking<Unit> {
        val cert = java.io.File("../test-servers/src/test/resources/documents/opencerts/oa-v2-store.json").readBytes()
        val doc = assertNotNull(diw.wallet.core.document.opencerts.OpenAttestationDocument.parse(cert))
        fun selector(sig: String) = "0x" + diw.wallet.core.document.opencerts.OpenAttestationDocument.keccakHex(sig).take(8)
        var offline = false
        val json = io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json")
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            when {
                offline -> respond("", io.ktor.http.HttpStatusCode.ServiceUnavailable)
                request.url.host == "dns.google" -> respond(
                    """{"Status":0,"Answer":[{"name":"certs.test.example","type":16,"data":"\"openatts net=ethereum netId=1 addr=0x1111111111111111111111111111111111111111\""}]}""",
                    io.ktor.http.HttpStatusCode.OK, json,
                )
                request.url.host == "ethereum-rpc.publicnode.com" -> {
                    val body = DiwJson.parseToJsonElement((request.body as io.ktor.http.content.TextContent).text).jsonObject
                    val data = body["params"]!!.jsonArray[0].jsonObject["data"]!!.jsonPrimitive.content
                    val yes = when (data.take(10)) {
                        selector("isIssued(bytes32)") -> data.drop(10) == doc.merkleRoot
                        else -> false
                    }
                    respond("""{"jsonrpc":"2.0","id":1,"result":"0x${(if (yes) "1" else "0").padStart(64, '0')}"}""", io.ktor.http.HttpStatusCode.OK, json)
                }
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.files.import(PickedFile("degree.opencert", cert), FileOrigin.IMPORTED, null).join()
        assertNull(m.files.error.value, "import: ${m.files.error.value}")
        val stored = m.files.files.value.single()
        val online = withTimeout(30.seconds) { m.files.files.first { it.single().report?.openCert?.online != null } }.single().report!!.openCert!!.online!!
        assertEquals(diw.wallet.core.document.Check.PASS, online.issuance, online.issuanceDetail.toString())
        assertEquals(diw.wallet.core.document.Check.PASS, online.identity, online.identityDetail.toString())
        assertEquals(diw.wallet.core.document.DocumentVerdict.VALID, m.files.file(stored.id)!!.report!!.verdict)

        val view = assertNotNull(m.files.openCertView(stored))
        assertTrue(("姓名" to "Test Person") in view.recipient)
        assertNotNull(m.files.openCertRendererPage(stored))

        // Opening the file again inspects it anew; the online result stays.
        m.files.refreshed(stored)
        assertNotNull(m.files.file(stored.id)!!.report!!.openCert!!.online)

        // Offline: the last result stays and the holder is told.
        offline = true
        m.files.recheckOpenCert(stored).join()
        assertEquals("無法連線查驗，保留上一次的結果", m.message.value)
        assertEquals(online, m.files.file(stored.id)!!.report!!.openCert!!.online)

        m.files.storeOpenCertAttachment(stored, view.attachments.single()).join()
        val attachment = m.files.files.value.first { it.id != stored.id }
        assertEquals("note.txt", attachment.name)
        assertEquals("OpenCerts 附件", attachment.source)
        assertEquals(stored.id, attachment.parentId)
    }

    /**
     * A MyData download in the app: the ZIP is unpacked and removed, an opaque file name becomes the item's name,
     * the source is short, and the PDF opens with the ID number saved for MyData (as Bonds asks for it).
     */
    @Test
    fun myDataDownloadIsNamedAndOpensWithSavedIdNumber() = runBlocking<Unit> {
        start()
        val (holder, _) = newWallet()
        holder.updateSettings { it.copy(myDataIdNumber = "A123456789", myDataBirthDate = "19940306") }.join()
        val encrypted = org.apache.pdfbox.Loader.loadPDF(nationalIdPdf()).use { doc ->
            val policy = org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy("owner", "A123456789", org.apache.pdfbox.pdmodel.encryption.AccessPermission())
            policy.encryptionKeyLength = 128
            policy.isPreferAES = true
            doc.protect(policy)
            java.io.ByteArrayOutputStream().also { doc.save(it) }.toByteArray()
        }
        val zip = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                z.putNextEntry(java.util.zip.ZipEntry("173811510121058224WM.pdf"))
                z.write(encrypted)
                z.closeEntry()
            }
        }.toByteArray()
        val site = DocumentSources.byId("mydata-household")!!
        holder.files.importDownload(PickedFile("現戶全戶戶籍資料20261012105827.zip", zip), site).join()
        assertNull(holder.files.error.value, "download: ${holder.files.error.value}")
        val pdf = holder.files.files.value.single()
        assertEquals("現戶全戶戶籍資料.pdf", pdf.name)
        assertEquals("MyData・現戶全戶戶籍資料", pdf.source)
        assertEquals("現戶全戶戶籍資料20261012105827.zip", pdf.archive)
        assertEquals(Screen.FileDetail(pdf.id), holder.screen.value)
        val fields = holder.files.deriveFields(pdf)
        assertFalse(fields.locked, "the saved ID number opens the PDF")
        val byName = fields.claims.associate { it.name to it.value }
        assertEquals("測試人員", byName["姓名"])
        assertEquals("MyData・現戶全戶戶籍資料", byName[diw.wallet.core.document.derived.DerivedCredentials.CLAIM_SOURCE])
    }

    /** Anchors are not limited to TWDIW: a PEM root imported by the user is a USER anchor (T3) until removed. */
    @Test
    fun userAnchorImportAndRemoval() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        val pem = http.get("$base/pki/verifier-root.pem").bodyAsText()
        m.importAnchor(pem, "Example Root", setOf(diw.wallet.core.trust.TrustRole.ISSUER, diw.wallet.core.trust.TrustRole.STATUS_LIST)).join()
        withTimeout(10.seconds) { m.anchors.first { a -> a?.any { it.environment == TrustEnvironment.USER } == true } }
        val user = m.anchors.value!!.filter { it.environment == TrustEnvironment.USER }
        assertEquals(setOf(diw.wallet.core.trust.TrustRole.ISSUER, diw.wallet.core.trust.TrustRole.STATUS_LIST), user.map { it.role }.toSet())
        assertTrue(user.all { it.metadata.displayName == "Example Root" && !it.official })
        val stored = m.trust.anchors(diw.wallet.core.trust.TrustRole.ISSUER, TrustEnvironment.USER).map { it.first }
        assertTrue(user.first().certificate in stored)
        // USER anchors are consulted in production use, without the test environment.
        assertTrue(TrustEnvironment.USER in diw.wallet.core.env.EnvironmentPolicy().enabledEnvironments())
        user.forEach { m.removeAnchor(it).join() }
        m.loadAnchors().join()
        assertTrue(m.anchors.value!!.none { it.environment == TrustEnvironment.USER })
        // Not a certificate: nothing is added and the reason is shown.
        m.importAnchor("hello", "", setOf(diw.wallet.core.trust.TrustRole.ISSUER)).join()
        assertTrue(m.message.value!!.startsWith("匯入失敗"), "message: ${m.message.value}")
    }

    @Test
    fun authorizationCodeIssuanceThroughBrowserRedirect() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        val results = issue(m, offer(listOf("mdl_mdoc"), grant = "authorization_code"), null)
        assertIs<IssuanceResult.Issued>(results.single())
    }

    /** Typing the issuer address lists every configuration (ldp_vc included since P2); the user picks two. */
    @Test
    fun walletInitiatedIssuanceFromIssuerUrl() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        withTimeout(60.seconds) {
            m.handleUri("$base/issuer")
            val review = m.issuance.first { it is IssuanceUi.Review || it is IssuanceUi.Failed }
            assertIs<IssuanceUi.Review>(review, "review: $review")
            assertTrue(review.walletInitiated)
            assertTrue(review.configurations.any { it.id == "mdl_mdoc" } && review.configurations.any { it.id == "pid_sd_jwt" })
            assertTrue(review.configurations.any { it.id == "w3c_ldp_vc" }, "configurations: ${review.configurations.map { it.id }}")
            assertTrue(review.unsupported.isEmpty(), "unsupported: ${review.unsupported}")
            m.acceptOffer(review, null, listOf("pid_sd_jwt", "mdl_mdoc"))
            val done = m.issuance.first { it is IssuanceUi.Done || it is IssuanceUi.Failed }
            assertIs<IssuanceUi.Done>(done, "issuance: $done")
            assertEquals(2, done.results.filterIsInstance<IssuanceResult.Issued>().size, "results: ${done.results} failures: ${done.failures}")
        }
    }

    @Test
    fun dcApiPresentationChecksOrigin() = runBlocking<Unit> {
        start()
        val (m, _) = newWallet()
        issue(m, offer(listOf("pid_sd_jwt")), null)
        val origin = "https://localhost"
        val (stored, protocol, data) = servers.verifier.createDcApi(origin, signed = true, encrypted = true)

        val response = CoroutineScope(Dispatchers.Default).launch {
            val consent = withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Consent || it is PresentationUi.Failed } }
            m.approve(assertIs<PresentationUi.Consent>(consent, "consent: $consent"))
        }
        val out: JsonObject? = withTimeout(60.seconds) { m.presentDcApi(protocol, data, origin) }
        response.join()
        assertNotNull(out)
        val verification = servers.verifier.receiveDcApi(stored.id, out, origin)
        assertTrue(verification.passed, "verification: $verification")

        // Same request from another origin is rejected by expected_origins before any consent. The reason stays on
        // screen; leaving it answers invalid_request (OpenID4VP 1.0 A.2) instead of a cancelled request.
        val (_, protocol2, data2) = servers.verifier.createDcApi(origin, signed = true, encrypted = true)
        val leave = CoroutineScope(Dispatchers.Default).launch {
            val failed = withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Failed } }
            assertTrue("expected_origins" in (failed as PresentationUi.Failed).message, "failure: $failed")
            m.back()
        }
        val rejected = withTimeout(60.seconds) { m.presentDcApi(protocol2, data2, "https://evil.example") }
        leave.join()
        assertEquals(buildJsonObject { put("error", "invalid_request") }, rejected)

        // Declining on the consent screen answers access_denied.
        val (_, protocol3, data3) = servers.verifier.createDcApi(origin, signed = true, encrypted = true)
        val decline = CoroutineScope(Dispatchers.Default).launch {
            val consent = withTimeout(60.seconds) { m.presentation.first { it is PresentationUi.Consent } }
            m.decline(consent as PresentationUi.Consent)
        }
        val declined = withTimeout(60.seconds) { m.presentDcApi(protocol3, data3, origin) }
        decline.join()
        assertEquals(buildJsonObject { put("error", "access_denied") }, declined)
    }

    @Test
    fun encryptedStorageWithPinCipher() = runBlocking<Unit> {
        val dir = Files.createTempDirectory("diw-pin").toFile()
        val cipher = PinValueCipher.unlock(dir, pin)!!
        assertNull(PinValueCipher.unlock(dir, "000000"), "wrong PIN must not open the wallet")
        val inner = EphemeralStorage()
        val spec = StorageTableSpec("T", supportPartitions = true, supportExpiration = false)
        val enc = EncryptedStorage(inner, cipher).getTable(spec)
        val secret = ByteString("credential-bytes".encodeToByteArray())
        enc.insert("k", secret, partitionId = "p1")
        assertEquals(secret, enc.get("k", "p1"))
        val raw = inner.getTable(spec).get("k", "p1")!!
        assertTrue(!raw.toByteArray().decodeToString().contains("credential"), "stored value must be ciphertext")
        // A value moved to another partition fails authentication (AAD binds table and partition).
        inner.getTable(spec).insert("k", raw, partitionId = "p2")
        assertFailsWith<Exception> { enc.get("k", "p2") }
        assertEquals(secret, EncryptedStorage(inner, PinValueCipher.unlock(dir, pin)!!).getTable(spec).get("k", "p1"))
    }

    /**
     * A CSC service whose sign-in is a cookie session: the wallet follows the redirects itself, reads the credential
     * and signs a CAdES file with the remote key. A sign-in that leads to a presentation request the wallet cannot
     * answer stops with that reason instead of waiting.
     */
    @Test
    fun cscRemoteSigningThroughCookieSession() = runBlocking<Unit> {
        val key = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val cert = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            org.bouncycastle.asn1.x500.X500Name("CN=Remote Signer"), java.math.BigInteger.TEN, java.util.Date(System.currentTimeMillis() - 86_400_000),
            java.util.Date(System.currentTimeMillis() + 86_400_000), org.bouncycastle.asn1.x500.X500Name("CN=Remote Signer"), key.public,
        ).build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(key.private)).encoded
        var broken = false
        val sessions = mutableMapOf<String, String>()
        val engine = io.ktor.client.engine.mock.MockEngine { req ->
            fun json(o: JsonObject) = respond(o.toString(), io.ktor.http.HttpStatusCode.OK, io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json"))
            fun redirect(to: String, cookie: String? = null) = respond("", io.ktor.http.HttpStatusCode.Found, io.ktor.http.Headers.build {
                append(HttpHeaders.Location, to)
                cookie?.let { append(HttpHeaders.SetCookie, it) }
            })
            val q = req.url.parameters
            when (req.url.encodedPath) {
                "/csc/v2/info" -> json(buildJsonObject { put("oauth2", "https://qtsp.example"); putJsonArray("authType") { add("oauth2code") } })
                "/oauth2/authorize" -> {
                    if (broken) redirect("openid4vp://?client_id=x&request_uri=https%3A%2F%2Fqtsp.example%2Fmissing")
                    else {
                        val sid = "s" + sessions.size
                        sessions[sid] = "rqes://oauth/callback?code=c-$sid&state=" + q["state"]
                        redirect("/login/done", "SID=$sid; Path=/")
                    }
                }
                "/login/done" -> {
                    val sid = req.headers[HttpHeaders.Cookie]?.substringAfter("SID=")?.substringBefore(';')
                    sessions[sid]?.let { redirect(it) } ?: respond("no session", io.ktor.http.HttpStatusCode.Unauthorized)
                }
                "/oauth2/token" -> json(buildJsonObject { put("access_token", "t"); put("token_type", "Bearer"); put("expires_in", 600) })
                "/csc/v2/credentials/list" -> json(buildJsonObject {
                    putJsonArray("credentialIDs") { add("c1") }
                    putJsonArray("credentialInfos") {
                        add(buildJsonObject {
                            put("credentialID", "c1")
                            put("key", buildJsonObject { put("status", "enabled"); putJsonArray("algo") { add("1.2.840.10045.4.3.2") } })
                            put("cert", buildJsonObject { put("status", "valid"); putJsonArray("certificates") { add(java.util.Base64.getEncoder().encodeToString(cert)) } })
                            put("auth", buildJsonObject { put("mode", "oauth2code") })
                        })
                    }
                })
                "/csc/v2/signatures/signHash" -> {
                    val body = DiwJson.parseToJsonElement((req.body as io.ktor.http.content.TextContent).text).jsonObject
                    val sigs = body["hashes"]!!.jsonArray.map { h ->
                        val sig = java.security.Signature.getInstance("NONEwithECDSA").apply { initSign(key.private); update(java.util.Base64.getDecoder().decode(h.jsonPrimitive.content)) }.sign()
                        java.util.Base64.getEncoder().encodeToString(sig)
                    }
                    json(buildJsonObject { putJsonArray("signatures") { sigs.forEach { add(it) } } })
                }
                else -> respond("not found", io.ktor.http.HttpStatusCode.NotFound)
            }
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        val service = diw.wallet.core.document.sign.CscService(
            "mock", "Mock", "https://qtsp.example/csc/v2", "wallet-client", "secret", "rqes://oauth/callback",
            diw.wallet.core.document.sign.CscEnvironment.TEST,
        )
        val statuses = mutableListOf<String>()
        val signer = withTimeout(30.seconds) { m.csc.signer(service, "test.txt") { statuses += it } }
        assertEquals("c1", signer.credential?.id)
        val content = "remote".toByteArray()
        val cms = withTimeout(30.seconds) { diw.wallet.core.document.sign.DocumentSigning.signCades(content, signer, true, null) }
        val parsed = org.bouncycastle.cms.CMSSignedData(org.bouncycastle.cms.CMSProcessableByteArray(content), cms)
        val x509 = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(cert.inputStream()) as java.security.cert.X509Certificate
        assertTrue(parsed.signerInfos.signers.first().verify(org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder().build(x509)))
        assertTrue(statuses.any { "登入" in it }, "statuses: $statuses")

        broken = true
        val before = m.screen.value
        val e = assertFailsWith<diw.wallet.core.document.sign.SigningException> {
            withTimeout(30.seconds) { m.csc.signer(service.copy(id = "other"), "test.txt") {} }
        }
        assertTrue("身分驗證" in e.message!!, e.message)
        assertEquals(before, m.screen.value, "the signing screen comes back")
    }

    // ---------------------------------------------------------------- production server: sharing and the choice between two

    private val shareRoot = "ab".repeat(32)

    private suspend fun serverWallet(own: String?, policy: ServerPolicy): WalletModel {
        val m = WalletModel(TestPlatform(EphemeralStorage()))
        m.init()
        m.legal.acceptAll()
        m.updateSettings { it.copy(zkVerifierUrl = own.orEmpty(), serverPolicy = policy.id) }.join()
        return m
    }

    @Test
    fun holderOrdersRoutesByPolicy() = runBlocking<Unit> {
        val lan = diw.wallet.core.zktls.ZkTlsTransport.Lan("192.168.1.2", 4000)
        val mine = diw.wallet.core.zktls.ZkTlsTransport.Relay("wss://mine.example/zktls/relay", "r1")
        val theirs = diw.wallet.core.zktls.ZkTlsTransport.Relay("wss://theirs.example/zktls/relay", "r2")
        val host = diw.wallet.core.zktls.ZkTlsTransport.Wss("wss://theirs.example/zktls/sessions/1")
        val offered = listOf(lan, theirs, mine, host)

        assertEquals(listOf(lan, mine, theirs, host), serverWallet("https://mine.example", diw.wallet.app.ServerPolicy.PREFER_OWN).server.orderForHolder(offered))
        assertEquals(listOf(lan, theirs, mine, host), serverWallet("https://mine.example", diw.wallet.app.ServerPolicy.PREFER_PEER).server.orderForHolder(offered))
        val strict = serverWallet("https://mine.example", diw.wallet.app.ServerPolicy.OWN_ONLY).server
        assertEquals(listOf(lan, mine, host), strict.orderForHolder(offered))
        assertNull(strict.holderRouteHint(offered))
        // The verifier listed only its own relay: nothing this wallet would use beyond the local network.
        val hint = strict.holderRouteHint(listOf(lan, theirs))!!
        assertTrue("mine.example" in hint && "顯示我的服務端 QR Code" in hint, hint)
        // Two servers behind one host name: only the relay at this wallet's own path is its own.
        val shared = serverWallet("https://example.org/mine", diw.wallet.app.ServerPolicy.OWN_ONLY).server
        val ownPath = diw.wallet.core.zktls.ZkTlsTransport.Relay("wss://example.org/mine/zktls/relay", "r3")
        val otherPath = diw.wallet.core.zktls.ZkTlsTransport.Relay("wss://example.org/theirs/zktls/relay", "r4")
        assertEquals(listOf(lan, ownPath), shared.orderForHolder(listOf(lan, otherPath, ownPath)))
        assertTrue(shared.holderRouteHint(listOf(lan, otherPath)) != null)
        // A wallet without a server takes the other party's relay under the default policy.
        val none = serverWallet(null, diw.wallet.app.ServerPolicy.PREFER_OWN).server
        assertEquals(listOf(lan, theirs), none.orderForHolder(listOf(lan, theirs)))
        assertTrue("查驗方沒有提供中繼" in none.holderRouteHint(listOf(lan))!!)
    }

    @Test
    fun verifierOpensRoomsOnBothServers() = runBlocking<Unit> {
        val m = serverWallet("https://mine.example", diw.wallet.app.ServerPolicy.PREFER_OWN)
        assertEquals(listOf("https://mine.example"), m.server.relaysForVerifier())
        assertEquals("https://mine.example", m.server.ageHost())
        m.server.usePeer(diw.wallet.core.server.ServerShare("https://theirs.example", token = "never-kept"))
        assertNull(m.server.peer.value!!.token)
        assertEquals(listOf("https://mine.example", "https://theirs.example"), m.server.relaysForVerifier())
        assertEquals("https://mine.example", m.server.ageHost())
        m.updateSettings { it.copy(serverPolicy = diw.wallet.app.ServerPolicy.PREFER_PEER.id) }.join()
        assertEquals(listOf("https://theirs.example", "https://mine.example"), m.server.relaysForVerifier())
        assertEquals("https://theirs.example", m.server.ageHost())
        m.taiwan.closeOffline()
        assertNull(m.server.peer.value)

        // Only the other party has a server: it is the relay and the age host.
        val alone = serverWallet(null, diw.wallet.app.ServerPolicy.PREFER_OWN)
        assertNull(alone.server.ageHost())
        alone.server.scanPeer(diw.wallet.core.server.ServerShare("https://theirs.example").link())
        assertEquals(listOf("https://theirs.example"), alone.server.relaysForVerifier(null))
        assertEquals("https://theirs.example", alone.server.ageHost())
    }

    @Test
    fun receivedShareWaitsForTheUser() = runBlocking<Unit> {
        val m = serverWallet("https://old.example", diw.wallet.app.ServerPolicy.PREFER_OWN)
        m.updateSettings { it.copy(serverToken = "old-token", serverRootSha256 = shareRoot, serverVerifierDid = "did:key:old") }.join()
        val link = diw.wallet.core.server.ServerShare("https://new.example", token = "new-token").link()
        m.handleUri(link)
        assertEquals("https://new.example", m.server.pendingShare.value?.url)
        assertEquals("https://old.example", m.settings.zkVerifierUrl)
        m.server.adopt(m.server.pendingShare.value!!).join()
        assertNull(m.server.pendingShare.value)
        val s = m.settings
        assertEquals("https://new.example", s.zkVerifierUrl)
        assertEquals("new-token", s.serverToken)
        // Trust in the old server's shareRoot is not carried over to another server.
        assertEquals("", s.serverRootSha256)
        assertEquals("", s.serverVerifierDid)

        // Sharing: the token only when asked for, the trusted fingerprint always.
        m.updateSettings { it.copy(serverRootSha256 = shareRoot) }.join()
        assertNull(m.server.share(includeToken = false)!!.token)
        assertEquals("new-token", m.server.share(includeToken = true)!!.token)
        assertEquals(shareRoot, m.server.share(includeToken = false)!!.rootSha256)
        m.updateSettings { it.copy(zkVerifierUrl = "") }.join()
        assertNull(m.server.share(includeToken = false))
    }

    /**
     * zkTLS between two wallets on the test server's synthetic record page: the verifier checks the proof itself
     * (local network or relay), then lets the host check one. Only the status and the chosen fields are revealed.
     */
    @Test
    fun zkTlsCheckBetweenTwoWallets() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (verifier, _) = newWallet()
        val (holder, _) = newWallet()
        org.junit.jupiter.api.Assumptions.assumeTrue(verifier.zk.tls() is diw.wallet.core.zk.ZkResult.Ok, "native library without tlsn")
        val record = diw.testservers.zktls.ZkTlsRecordPage

        /** The kept credential's vct and resolved claims, and the record's tier. */
        suspend fun kept(id: String): Triple<String?, kotlinx.serialization.json.JsonObject, String> {
            val doc = holder.documentStore.lookupDocument(id)!!
            val compact = doc.getCertifiedCredentials().single().issuerProvidedData.decodeToString()
            val claims = diw.wallet.core.zktls.WebProofCredentials.read(compact)
            return Triple(doc.issuanceRecord!!.vct, claims, doc.issuanceRecord!!.tier)
        }

        suspend fun round(expectLocal: Boolean, expectReceipt: Boolean) {
            verifier.taiwan.zkTls.openSetup()
            val setup = assertIs<OfflineUi.ZkTlsVerifierSetup>(withTimeout(30.seconds) {
                verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierSetup || it is OfflineUi.Failed }
            })
            val page = setup.pages.single { it.id == record.PROFILE_ID }
            assertTrue(page.id in setup.testPages)
            verifier.taiwan.zkTls.startVerifier(page, listOf("name", "date"), "資格確認")
            val waiting = assertIs<OfflineUi.ZkTlsVerifierWaiting>(withTimeout(30.seconds) {
                verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierWaiting || it is OfflineUi.Failed }
            })
            assertEquals(expectLocal, waiting.local)

            holder.handleUri(waiting.link)
            val consent = assertIs<OfflineUi.ZkTlsConsent>(withTimeout(30.seconds) {
                holder.taiwan.offline.first { (it is OfflineUi.ZkTlsConsent && it.session.request == waiting.request) || it is OfflineUi.Failed }
            })
            assertTrue(consent.inline)
            // A malformed input stays on the consent screen.
            holder.taiwan.zkTls.prove(consent, mapOf("serial" to "bad", "code" to record.CODE))
            assertEquals("證號格式不符", assertIs<OfflineUi.ZkTlsConsent>(holder.taiwan.offline.value).error)
            val before = holder.documents.value.size
            holder.taiwan.zkTls.prove(consent, mapOf("serial" to record.SERIAL, "code" to record.CODE), keep = true)
            val proved = assertIs<OfflineUi.ZkTlsHolderResult>(withTimeout(180.seconds) {
                holder.taiwan.offline.first { it is OfflineUi.ZkTlsHolderResult }
            })
            assertNull(proved.error, proved.error)
            assertTrue(proved.proved!!.outcome.passed, proved.proved.outcome.toString())
            assertNull(proved.keepError, proved.keepError)
            val keptResult = assertNotNull(proved.kept)
            assertEquals(expectReceipt, keptResult.receipt, keptResult.note)
            assertEquals(before + 1, holder.documents.value.size)
            val (vct, claims, tier) = kept(keptResult.documentId)
            val web = diw.wallet.core.zktls.WebProofCredentials
            assertEquals(if (expectReceipt) web.VCT_PROOF else web.VCT_RECORD, vct)
            assertEquals("T3", tier)
            assertEquals(record.NAME, claims.str("name"))
            assertEquals(record.DATE, claims.str("date"))
            val method = claims.str("method")
            assertEquals(if (expectReceipt) web.METHOD_PROXY else web.METHOD_DEVICE, method)
            // The record page is synthetic: naming which value leaked is safe.
            val leaked = listOf("serial" to record.SERIAL, "hidden" to record.HIDDEN, "code" to record.CODE).filter { it.second in claims.toString() }
            assertTrue(leaked.isEmpty(), "kept claims carry $leaked: $claims")

            val result = assertIs<OfflineUi.ZkTlsVerifierResult>(withTimeout(60.seconds) {
                verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierResult && it.request == waiting.request }
            })
            val outcome = assertNotNull(result.outcome, result.error)
            // The record page is synthetic, so the verdict (status, revealed fields, problems) is safe to print.
            assertTrue(outcome.passed && outcome.found, "local=${result.local} receipt=${result.receipt} $outcome")
            assertEquals(mapOf("name" to record.NAME, "date" to record.DATE), outcome.fields)
            assertEquals(expectLocal, result.local)
            assertEquals(expectReceipt, result.receipt)
            assertTrue(record.HIDDEN !in outcome.toString() && record.SERIAL !in outcome.toString())
        }
        round(expectLocal = true, expectReceipt = true)
        // A verifier that signs no receipt: the holder keeps its own record.
        verifier.taiwan.zkTls.receiptsEnabled = false
        round(expectLocal = true, expectReceipt = false)
        // Without the engine here the test server checks the proof and signs the receipt with its reader key.
        verifier.taiwan.zkTls.engines = { diw.wallet.core.zk.ZkResult.Failed("no engine", false) }
        round(expectLocal = false, expectReceipt = true)

        // History is written asynchronously after each result is shown: wait for the last entries to land.
        withTimeout(10.seconds) { verifier.history.first { h -> h.count { it.kind == HistoryKind.VERIFIED } >= 3 } }
        withTimeout(10.seconds) { holder.history.first { h -> h.count { it.kind == HistoryKind.PRESENTED } >= 3 && h.count { it.kind == HistoryKind.ISSUED } >= 3 } }
        val presented = holder.history.value.filter { it.kind == HistoryKind.PRESENTED }
        assertEquals(3, presented.size)
        assertTrue(presented.all { it.failure == null && "zkTLS" in it.note!! })
        assertTrue(holder.history.value.none { record.SERIAL in it.toString() || record.CODE in it.note.orEmpty() })
        assertEquals(3, verifier.history.value.count { it.kind == HistoryKind.VERIFIED && it.failure == null })
        assertEquals(3, holder.history.value.count { it.kind == HistoryKind.ISSUED })
    }

    /**
     * Two parties with different servers: the verifier, with no local network, scans the holder's server and opens a
     * room on both relays (the test server answers at two host names); the holder takes its own, as its policy says.
     */
    @Test
    fun zkTlsThroughTheHoldersRelay() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (verifier, _) = newWallet(noLan = true)
        val (holder, _) = newWallet()
        org.junit.jupiter.api.Assumptions.assumeTrue(verifier.zk.tls() is diw.wallet.core.zk.ZkResult.Ok, "native library without tlsn")
        val holderServer = "http://127.0.0.1:$port"
        holder.updateSettings { it.copy(zkVerifierUrl = holderServer, serverPolicy = ServerPolicy.PREFER_OWN.id) }.join()
        val record = diw.testservers.zktls.ZkTlsRecordPage

        verifier.taiwan.zkTls.openSetup()
        val setup = assertIs<OfflineUi.ZkTlsVerifierSetup>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierSetup || it is OfflineUi.Failed }
        })
        verifier.taiwan.zkTls.startVerifier(setup.pages.single { it.id == record.PROFILE_ID }, listOf("name"), "資格確認")
        val first = assertIs<OfflineUi.ZkTlsVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierWaiting || it is OfflineUi.Failed }
        })
        assertEquals(listOf("localhost"), first.request.transports.map { io.ktor.http.Url((it as diw.wallet.core.zktls.ZkTlsTransport.Relay).url).host })

        // The holder shows its server; scanning it on the waiting screen opens the request again with both relays.
        val shared = assertNotNull(holder.server.share(includeToken = false)).link()
        verifier.handleUri(shared)
        val waiting = assertIs<OfflineUi.ZkTlsVerifierWaiting>(withTimeout(30.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierWaiting && it.request != first.request || it is OfflineUi.Failed }
        })
        val relayHosts = waiting.request.transports.map { io.ktor.http.Url((it as diw.wallet.core.zktls.ZkTlsTransport.Relay).url).host }
        assertEquals(listOf("localhost", "127.0.0.1"), relayHosts)

        holder.handleUri(waiting.link)
        val consent = assertIs<OfflineUi.ZkTlsConsent>(withTimeout(30.seconds) {
            holder.taiwan.offline.first { (it is OfflineUi.ZkTlsConsent && it.session.request == waiting.request) || it is OfflineUi.Failed }
        })
        assertNull(consent.routeHint)
        holder.taiwan.zkTls.prove(consent, mapOf("serial" to record.SERIAL, "code" to record.CODE))
        val proved = assertIs<OfflineUi.ZkTlsHolderResult>(withTimeout(180.seconds) {
            holder.taiwan.offline.first { it is OfflineUi.ZkTlsHolderResult }
        })
        assertNull(proved.error, proved.error)
        val route = assertIs<diw.wallet.core.zktls.ZkTlsTransport.Relay>(proved.proved!!.transport)
        assertEquals("127.0.0.1", io.ktor.http.Url(route.url).host)
        val result = assertIs<OfflineUi.ZkTlsVerifierResult>(withTimeout(60.seconds) {
            verifier.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierResult && it.request == waiting.request }
        })
        assertTrue(assertNotNull(result.outcome, result.error).passed)
        verifier.taiwan.closeOffline()
        assertNull(verifier.server.peer.value)
    }

    /**
     * The holder's own query started from a file, on this device alone: the record is kept as the wallet's statement
     * (a web-record, not a zero-knowledge proof), linked to the file, and leaving returns to the file.
     */
    @Test
    fun zkTlsHolderQueryForFile() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (m, _) = newWallet()
        val record = diw.testservers.zktls.ZkTlsRecordPage
        m.files.import(PickedFile("note.txt", "紀錄查詢單\n證號：${record.SERIAL}\n".encodeToByteArray()), FileOrigin.IMPORTED, null).join()
        val file = m.files.files.value.single()

        m.taiwan.zkTls.openSelf(file.id)
        val pick = assertIs<OfflineUi.ZkTlsSelfPick>(withTimeout(30.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfPick || it is OfflineUi.Failed }
        })
        assertEquals(file.id, pick.fileId)
        val page = pick.pages.single { it.id == record.PROFILE_ID }
        assertTrue(page.id in pick.testPages)
        m.taiwan.zkTls.selfDirect(pick, page)
        val state = assertIs<OfflineUi.ZkTlsSelf>(m.taiwan.offline.value)
        // The file the query was started from prints the serial, so it is offered for that input.
        val offered = withTimeout(30.seconds) { m.taiwan.zkTls.documentValues.first { it.isNotEmpty() } }
        assertEquals(listOf(ZkTlsFlow.DocumentValue(file.id, "note.txt", "serial", record.SERIAL)), offered)

        // A malformed input stays on the query screen.
        m.taiwan.zkTls.queryDirect(state, mapOf("serial" to "bad", "code" to record.CODE))
        assertEquals("證號格式不符", assertIs<OfflineUi.ZkTlsSelf>(m.taiwan.offline.value).error)
        // No record: nothing is kept.
        m.taiwan.zkTls.queryDirect(state, mapOf("serial" to "A123456789", "code" to record.CODE))
        val missing = assertIs<OfflineUi.ZkTlsSelfResult>(withTimeout(60.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfResult } })
        assertNull(missing.error, missing.error)
        assertFalse(missing.outcome!!.found)
        assertNull(missing.kept)
        m.taiwan.zkTls.retrySelf(missing)
        val again = assertIs<OfflineUi.ZkTlsSelf>(m.taiwan.offline.value)

        val before = m.documents.value.size
        m.taiwan.zkTls.queryDirect(again, mapOf("serial" to record.SERIAL, "code" to record.CODE))
        val result = assertIs<OfflineUi.ZkTlsSelfResult>(withTimeout(60.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfResult }
        })
        assertNull(result.error, result.error)
        assertTrue(result.outcome!!.passed, result.outcome.toString())
        val kept = assertNotNull(result.kept)
        assertFalse(kept.receipt)
        assertEquals(before + 1, m.documents.value.size)
        val doc = m.documentStore.lookupDocument(kept.documentId)!!
        val claims = diw.wallet.core.zktls.WebProofCredentials.read(doc.getCertifiedCredentials().single().issuerProvidedData.decodeToString())
        assertEquals(diw.wallet.core.zktls.WebProofCredentials.VCT_RECORD, doc.issuanceRecord!!.vct)
        assertEquals(diw.wallet.core.zktls.WebProofCredentials.METHOD_DEVICE, claims.str("method"))
        assertEquals(record.NAME, claims.str("name"))
        assertEquals(record.DATE, claims.str("date"))
        // The short code is only looked for outside the random members (keys, port, certificate digests, times), where it could occur by chance.
        val content = kotlinx.serialization.json.JsonObject(claims.filterKeys { it !in setOf("iss", "cnf", "source", "session", "iat", "nbf", "_sd", "_sd_alg") })
        assertTrue(record.SERIAL !in claims.toString() && record.HIDDEN !in claims.toString(), claims.toString())
        assertTrue(record.CODE !in content.toString() && "\"${record.CODE}\"" !in claims.toString(), claims.toString())
        assertEquals(listOf(kept.documentId), m.files.files.value.single().webProofIds)
        assertTrue(m.history.value.none { record.SERIAL in it.toString() || record.CODE in it.note.orEmpty() })

        m.taiwan.zkTls.leave(file.id)
        assertEquals(Screen.FileDetail(file.id), m.screen.value)
    }

    /**
     * The same query with the paired temporary prover in the verifier host's part: its session is opened and read
     * over the pairing's calls, and the receipt it signs is kept. Without zkTLS on that prover it is not offered.
     */
    @Test
    fun zkTlsHolderQueryThroughAPairedProver() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (m, _) = newWallet()
        org.junit.jupiter.api.Assumptions.assumeTrue(m.zk.tls() is diw.wallet.core.zk.ZkResult.Ok, "native library without tlsn")
        val record = diw.testservers.zktls.ZkTlsRecordPage
        val calls = mutableListOf<String>()
        class Prover(override val features: Set<String>) : diw.wallet.core.zk.ZkPairedProver {
            override val url = "https://192.168.1.20:8090"
            private var token = ""
            override suspend fun call(method: String, path: String, body: JsonObject?): Pair<Int, JsonObject?> {
                calls += "$method ${path.substringBeforeLast('/')}"
                val response = if (body == null) http.get("$base$path?token=$token") else http.post("$base$path") {
                    contentType(ContentType.Application.Json)
                    setBody(body.toString())
                }
                val reply = diw.wallet.core.util.DiwJson.parseToJsonElement(response.bodyAsText()).jsonObject
                reply["token"]?.let { token = it.jsonPrimitive.content }
                return response.status.value to reply
            }
            override suspend fun end() = Unit
        }
        suspend fun pick(): OfflineUi.ZkTlsSelfPick {
            m.taiwan.zkTls.openSelf()
            return assertIs<OfflineUi.ZkTlsSelfPick>(withTimeout(30.seconds) {
                m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfPick || it is OfflineUi.Failed }
            })
        }
        m.prover.paired.value = Prover(setOf(diw.wallet.core.zk.ZkPairedProver.ZKPDF))
        assertNull(pick().paired)
        m.prover.paired.value = Prover(setOf(diw.wallet.core.zk.ZkPairedProver.ZKTLS))
        val pick = pick()
        assertEquals("https://192.168.1.20:8090", pick.paired)
        m.taiwan.zkTls.selfThroughHost(pick, pick.pages.single { it.id == record.PROFILE_ID }, paired = true)
        val consent = assertIs<OfflineUi.ZkTlsConsent>(withTimeout(30.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkTlsConsent || it is OfflineUi.Failed }
        })
        assertEquals("waiting", assertNotNull(consent.hostState)()!!.str("status"))
        assertEquals(listOf("POST /zktls", "GET /zktls/sessions"), calls)
        val before = m.documents.value.size
        m.taiwan.zkTls.prove(consent, mapOf("serial" to record.SERIAL, "code" to record.CODE), keep = true)
        val proved = assertIs<OfflineUi.ZkTlsHolderResult>(withTimeout(180.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkTlsHolderResult } })
        assertNull(proved.error, proved.error)
        assertTrue(assertNotNull(proved.kept, proved.keepError).receipt)
        assertEquals(before + 1, m.documents.value.size)

        // The session ended there (the program was restarted): the wallet asks to pair again.
        m.prover.end()
        m.taiwan.zkTls.selfThroughHost(pick, pick.pages.single { it.id == record.PROFILE_ID }, paired = true)
        val failed = assertIs<OfflineUi.Failed>(withTimeout(30.seconds) { m.taiwan.offline.first { it is OfflineUi.Failed } })
        assertTrue("重新掃描配對碼" in failed.message, failed.message)
    }

    /** A file offers only what its content supports; a website check also starts on its own, without a file. */
    @Test
    fun proofsOfferedByContent() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (m, _) = newWallet()
        val record = diw.testservers.zktls.ZkTlsRecordPage
        suspend fun add(name: String, content: ByteArray): StoredFile {
            val known = m.files.files.value.map { it.id }.toSet()
            m.files.import(PickedFile(name, content), FileOrigin.IMPORTED, null).join()
            return m.files.files.value.single { it.id !in known }
        }
        val study = add("study.pdf", diw.testservers.fixtures.PdfComposer.compose("在學證明", listOf(diw.testservers.fixtures.PdfComposer.Block.Heading("在學證明"))))
        assertEquals(FilesModel.FileProofs(), m.files.proofsOf(study))
        assertFalse(m.taiwan.zkTls.hasPageFor(study))
        // The national ID data is told by its content under any name, but not under the name of another item.
        assertTrue(m.files.proofsOf(add("scan.pdf", nationalIdPdf())).nationalId)
        val other = nationalIdPdf() + "\n".encodeToByteArray()
        assertFalse(m.files.proofsOf(add("個人所得資料.pdf", other)).nationalId)
        val note = add("note.txt", "紀錄查詢單\n證號：${record.SERIAL}\n".encodeToByteArray())
        assertEquals(FilesModel.FileProofs(), m.files.proofsOf(note))
        assertTrue(m.taiwan.zkTls.hasPageFor(note))

        m.screen.value = Screen.AddDocument
        m.taiwan.zkTls.openSelf()
        val pick = assertIs<OfflineUi.ZkTlsSelfPick>(withTimeout(30.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfPick || it is OfflineUi.Failed }
        })
        assertNull(pick.fileId)
        assertEquals(Screen.Offline, m.screen.value)
        m.taiwan.zkTls.selfDirect(pick, pick.pages.single { it.id == record.PROFILE_ID })
        // A stored file's number is offered here too.
        assertEquals(record.SERIAL, withTimeout(30.seconds) { m.taiwan.zkTls.documentValues.first { it.isNotEmpty() } }.single().value)
        m.taiwan.zkTls.leave(null)
        assertEquals(Screen.AddDocument, m.screen.value)
        m.screen.value = Screen.Home
        m.taiwan.zkTls.openSelf()
        withTimeout(30.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkTlsSelfPick || it is OfflineUi.Failed } }
        m.taiwan.zkTls.leave(null)
        assertEquals(Screen.Home, m.screen.value)
    }

    /** Templates imported from files: a signed pack must carry the release key, unsigned pages only serve testing. */
    @Test
    fun zkTemplateImportFromFiles() = runBlocking<Unit> {
        servers = TestServers(base, TestPki.create(), zkTls = { true }).init()
        server = servers.start(port, wait = false)
        val (m, p) = newWallet()
        val templates = m.zkTemplates
        suspend fun import(vararg files: PickedFile): ZkTemplatesModel.State {
            p.picks = files.toList()
            templates.importFiles()
            return withTimeout(30.seconds) { templates.state.first { !it.running && it.notice != null } }.also {
                templates.state.value = it.copy(notice = null)
            }
        }
        val served = http.get("$base/zktls/profiles").bodyAsText()
        val page = (diw.wallet.core.util.DiwJson.parseToJsonElement(served) as kotlinx.serialization.json.JsonObject)["profiles"]!!
            .let { it as kotlinx.serialization.json.JsonArray }.single().toString()

        // A pack signed with another key is refused.
        val foreign = diw.wallet.core.zk.ZkTemplatePack.sign(
            diw.wallet.core.zk.ZkTemplatePack(1, kotlin.time.Clock.System.now(), emptyList(), emptyList()),
            org.multipaz.crypto.AsymmetricKey.AnonymousExplicit(org.multipaz.crypto.Crypto.createEcPrivateKey(org.multipaz.crypto.EcCurve.P256), org.multipaz.crypto.Algorithm.ES256),
        )
        var st = import(PickedFile("zk-templates.jwt", foreign.encodeToByteArray()))
        assertTrue("發布金鑰" in st.notice!!, st.notice)
        assertNull(st.version)

        // One page, then the same page in a ZIP (as GitHub hands out CI artifacts): kept once.
        st = import(PickedFile("page.json", page.encodeToByteArray()))
        assertEquals(listOf(diw.testservers.zktls.ZkTlsRecordPage.PROFILE_ID), st.testPages.map { it.id })
        val zip = diw.wallet.core.document.sign.DocumentSigning.zip(listOf("templates/page.json" to page.encodeToByteArray(), "notes.txt" to "x".encodeToByteArray()))
        st = import(PickedFile("zk-templates.zip", zip))
        assertEquals(1, st.testPages.size)
        assertTrue("1 個測試查驗頁" in st.notice!!, st.notice)

        // A zkPDF document template is told apart from a page (which also has "fields") by its "before" labels.
        val document = """{"id":"test.student-status/9","title":"Synthetic","opaqueImages":[],"fields":[""" +
            """{"claim":"name","label":"Name","before":["姓名"],"after":["學號"],"normalize":"clause"}]}"""
        st = import(PickedFile("document.json", document.encodeToByteArray()))
        assertEquals(listOf("test.student-status/9"), st.testDocuments.map { it.id }, st.notice)
        assertEquals(1, st.testPages.size)

        // Imported pages survive a restart and are offered to the verifier as test pages, even without the server.
        val (other, _) = newWallet(m.storage)
        assertEquals(1, other.zkTemplates.state.value.testPages.size)
        other.updateSettings { it.copy(testServerUrl = "http://localhost:1") }.join()
        other.taiwan.zkTls.openSetup()
        val setup = assertIs<OfflineUi.ZkTlsVerifierSetup>(withTimeout(30.seconds) {
            other.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierSetup || it is OfflineUi.Failed }
        })
        assertEquals(setOf(diw.testservers.zktls.ZkTlsRecordPage.PROFILE_ID), setup.testPages)

        // Outside the test environment unsigned pages are refused and not offered.
        m.updateSettings { it.copy(testEnvironment = false) }.join()
        st = import(PickedFile("page.json", page.encodeToByteArray()))
        assertTrue("測試環境" in st.notice!!, st.notice)
        m.taiwan.zkTls.openSetup()
        val plain = assertIs<OfflineUi.ZkTlsVerifierSetup>(withTimeout(30.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkTlsVerifierSetup || it is OfflineUi.Failed }
        })
        assertTrue(plain.pages.isEmpty())

        templates.clearTestPages()
        withTimeout(10.seconds) { templates.state.first { it.testPages.isEmpty() } }
    }

    /** A zkPassport verifier session driven by hand: what the holder's app would do over the bridge. */
    private class FakeZkPassport : diw.wallet.core.zkpassport.ZkPassportVerifier {
        val requests = ArrayList<diw.wallet.core.zkpassport.ZkPassportRequest>()
        val state = kotlinx.coroutines.flow.MutableStateFlow<diw.wallet.core.zkpassport.ZkPassportState>(diw.wallet.core.zkpassport.ZkPassportState.Connecting)
        var closed = 0
        override fun open(request: diw.wallet.core.zkpassport.ZkPassportRequest, config: diw.wallet.core.zkpassport.ZkPassportConfig, scope: CoroutineScope): diw.wallet.core.zkpassport.ZkPassportSession {
            requests.add(request)
            state.value = diw.wallet.core.zkpassport.ZkPassportState.Connecting
            return object : diw.wallet.core.zkpassport.ZkPassportSession {
                override val state = this@FakeZkPassport.state
                override fun close() { closed++ }
            }
        }
    }

    /**
     * zkPassport verification: gated by its statement, the setup starts from this wallet's own server domain, the
     * request link is shown once the bridge is connected, and the result and a rejection end in the history.
     */
    @Test
    fun zkPassportVerifierFlow() = runBlocking<Unit> {
        val fake = FakeZkPassport()
        val p = TestPlatform(EphemeralStorage(), zkPassport = fake)
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        val zkp = diw.wallet.app.legal.Integration.ZKPASSPORT
        m.legal.decide(zkp, false).join()
        m.taiwan.zkPassport.openSetup()
        assertEquals(Screen.IntegrationStatement(zkp), m.screen.value)
        m.taiwan.zkPassport.start(diw.wallet.core.zkpassport.ZkPassportRequest("example.org", "n", "p"))
        assertTrue(fake.requests.isEmpty(), "nothing is asked without the statement")

        m.legal.decide(zkp, true).join()
        m.updateSettings { it.copy(zkVerifierUrl = "https://wallet.example.org:8443/base") }.join()
        m.taiwan.zkPassport.openSetup()
        val setup = assertIs<OfflineUi.ZkPassportSetup>(m.taiwan.offline.value)
        assertEquals("wallet.example.org", setup.domain)
        assertNull(setup.note)
        assertEquals(listOf("TWN", "JPN"), ZkPassportFlow.countries("twn, JPN;twn"))
        assertNull(ZkPassportFlow.countries("TW"))
        assertNotNull(ZkPassportFlow.domainProblem("not a domain"))
        assertNull(ZkPassportFlow.domainProblem("https://Example.org/path"))

        val request = diw.wallet.core.zkpassport.ZkPassportRequest(
            domain = "https://Verify.Example.org/x", name = "DIW", purpose = "age check", minAge = 18,
            disclose = setOf(diw.wallet.core.zkpassport.ZkPassportField.NATIONALITY),
        )
        m.taiwan.zkPassport.start(request)
        withTimeout(5.seconds) { while (fake.requests.isEmpty()) delay(20) }
        assertEquals(request, fake.requests.single())
        assertEquals("", m.settings.zkPassportDomain, "a request's domain does not overwrite the setting, so an empty one keeps its fallback")
        val url = "https://zkpassport.id/r?d=verify.example.org&t=00"
        fake.state.value = diw.wallet.core.zkpassport.ZkPassportState.Waiting(url)
        val waiting = withTimeout(5.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkPassportWaiting && it.url == url } as OfflineUi.ZkPassportWaiting
        }
        assertIs<diw.wallet.core.zkpassport.ZkPassportState.Waiting>(waiting.state)
        fake.state.value = diw.wallet.core.zkpassport.ZkPassportState.Receiving(1, 3)
        withTimeout(5.seconds) { m.taiwan.offline.first { (it as? OfflineUi.ZkPassportWaiting)?.state is diw.wallet.core.zkpassport.ZkPassportState.Receiving } }

        val result = diw.wallet.core.zkpassport.ZkPassport.result(
            """{"verified":true,"errors":[],"version":"0.21.1","date":1762387200,"uniqueIdentifier":"123456789012345","uniqueIdentifierType":"NON_SALTED",""" +
                """"disclosed":{"documentCode":"P","issuingCountry":"TWN","nationality":"TWN","layout":"td3"},""" +
                """"conditions":{"compare_age":{"minAge":18,"maxAge":0}},"devMode":false}""",
        )
        fake.state.value = diw.wallet.core.zkpassport.ZkPassportState.Done(result)
        val shown = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportVerified } as OfflineUi.ZkPassportVerified }
        assertEquals(result, shown.result)
        assertTrue("T2" in ZkPassportFlow.trust(diw.wallet.core.zkpassport.ZkPassportCscaCheck(listOf("TWN"), 2, 2)))
        assertTrue("T3" in ZkPassportFlow.trust(diw.wallet.core.zkpassport.ZkPassportCscaCheck(listOf("TWN"), 2, 1)))
        // Expired registry keys are not counted, and the line says so.
        val expired = ZkPassportFlow.trust(diw.wallet.core.zkpassport.ZkPassportCscaCheck(listOf("TWN"), 4, 4, expired = 2))
        assertTrue("T2" in expired && "2" in expired, expired)
        assertTrue("T3" in ZkPassportFlow.trust(diw.wallet.core.zkpassport.ZkPassportCscaCheck(listOf("TWN"), 0, 0, "certificates_unavailable")))
        val claims = ZkPassportFlow.claims(result)
        assertTrue("國籍：TWN" in claims && "發證國：TWN" in claims && "年齡：至少 18 歲" in claims, claims.toString())
        val entry = withTimeout(5.seconds) { m.history.first { h -> h.any { it.party == "zkPassport" } } }.first { it.party == "zkPassport" }
        assertEquals(HistoryKind.VERIFIED, entry.kind)
        assertNull(entry.failure)
        assertTrue(entry.note!!.contains("verify.example.org"), entry.note)
        // The log keeps the names of what was proved, never the values.
        assertEquals(listOf("證件種類", "發證國", "國籍", "年齡"), entry.claims)

        m.taiwan.zkPassport.start(request)
        withTimeout(5.seconds) { while (fake.requests.size < 2) delay(20) }
        fake.state.value = diw.wallet.core.zkpassport.ZkPassportState.Rejected
        val rejected = withTimeout(5.seconds) {
            m.taiwan.offline.first { it is OfflineUi.ZkPassportVerified && it.result == null } as OfflineUi.ZkPassportVerified
        }
        assertEquals("對方拒絕了請求。", rejected.error)
        assertEquals(listOf("零知識證明驗證失敗。", "電路不在 zkPassport 電路註冊表中。"), ZkPassportFlow.problems(listOf("proof:disclose_bytes:x", "vkey:a", "circuit_root_mismatch", "proof:b")))

        val closed = fake.closed
        m.taiwan.zkPassport.start(request)
        withTimeout(5.seconds) { while (fake.requests.size < 3) delay(20) }
        m.back()
        withTimeout(5.seconds) { while (fake.closed == closed) delay(20) }
    }

    /** A zkPassport holder answered by hand: what this wallet's prover and the bridge would do. */
    private class FakeZkPassportHolder : diw.wallet.core.zkpassport.ZkPassportHolder {
        val incoming = ArrayList<diw.wallet.core.zkpassport.ZkPassportIncoming>()
        val chips = ArrayList<diw.wallet.core.zkpassport.ZkPassportChip>()
        val faces = ArrayList<diw.wallet.core.zkpassport.ZkPassportFaceMatchEvidence?>()
        val statements = ArrayList<Pair<Boolean, Long>>()
        var rejected = 0
        var origin = "https://verify.example.org"
        var failure: String? = null
        override suspend fun connect(incoming: diw.wallet.core.zkpassport.ZkPassportIncoming, rpc: String?, nearby: diw.wallet.core.zkpassport.ZkPassportNearbyLink?): diw.wallet.core.zkpassport.ZkPassportAnswer {
            this.incoming.add(incoming)
            failure?.let { throw diw.wallet.core.zkpassport.ZkPassportAnswerFailure(it) }
            val from = origin
            return object : diw.wallet.core.zkpassport.ZkPassportAnswer {
                override val origin = from
                override val originMatches = from == incoming.expectedOrigin
                override suspend fun reject() { rejected++ }
                override suspend fun answer(
                    chip: diw.wallet.core.zkpassport.ZkPassportChip,
                    target: diw.wallet.core.zkpassport.ZkPassportProverTarget,
                    faceMatch: diw.wallet.core.zkpassport.ZkPassportFaceMatchEvidence?,
                    progress: (diw.wallet.core.zkpassport.ZkPassportAnswerProgress) -> Unit,
                ) {
                    faces.add(faceMatch)
                    progress(diw.wallet.core.zkpassport.ZkPassportAnswerProgress.Proving(0, 2, "disclose_bytes"))
                    chips.add(chip)
                    progress(diw.wallet.core.zkpassport.ZkPassportAnswerProgress.Sending)
                }
                override fun close() {}
            }
        }
        override suspend fun faceMatchStatement(
            chip: diw.wallet.core.zkpassport.ZkPassportChip, appVersion: String, strict: Boolean, embedding: FloatArray, cosine: Long, threshold: Long,
        ): diw.wallet.core.zkpassport.ZkPassportFaceMatchStatement {
            statements.add(strict to cosine)
            return diw.wallet.core.zkpassport.ZkPassportFaceMatchStatement(byteArrayOf(9), byteArrayOf(7, 7))
        }
    }

    /** A camera comparison answered by hand. */
    private class FakeFaceMatch : FaceMatchService {
        override val appId = "diw.wallet.test"
        override val appVersion = "1.0"
        var failure: String? = null
        var attests = true
        val compared = ArrayList<Boolean>()
        override suspend fun compare(portrait: ByteArray, strict: Boolean, alternate: Boolean, voice: Boolean): FaceComparison {
            failure?.let { throw FaceMatchFailure(it) }
            compared.add(strict)
            return FaceComparison(floatArrayOf(0.5f, -0.25f), 71_000_000, 63_000_000)
        }
        override suspend fun attest(toSign: ByteArray): FaceKeyAttestation? =
            if (attests) FaceKeyAttestation(listOf(byteArrayOf(1), byteArrayOf(2), byteArrayOf(3)), toSign.reversedArray(), "ab".repeat(32)) else null
    }

    /**
     * Answering a zkPassport request link (Z3): gated by the statement, the consent lists
     * what is asked and the stored passports, the proofs are made from the chosen passport, and declining, an
     * unsupported request and a bridge failure each end on their own result.
     */
    @Test
    fun zkPassportAnswerFlow() = runBlocking<Unit> {
        val fake = FakeZkPassportHolder()
        val p = TestPlatform(EphemeralStorage(), zkPassportHolder = fake)
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        val zkp = diw.wallet.app.legal.Integration.ZKPASSPORT
        m.legal.decide(zkp, false).join()
        val request = diw.wallet.core.zkpassport.ZkPassportRequest(
            domain = "verify.example.org", name = "DIW", purpose = "Age check",
            disclose = setOf(diw.wallet.core.zkpassport.ZkPassportField.NATIONALITY), minAge = 18,
        )
        val link = diw.wallet.core.zkpassport.ZkPassport.url(request, "02" + "11".repeat(32), 1_800_000_000)
        m.handleUri(link)
        assertEquals(Screen.IntegrationStatement(zkp, pendingUri = link), m.screen.value)
        assertTrue(fake.incoming.isEmpty())

        m.legal.decide(zkp, true).join()
        val zone = ("P<TWNLIN<<CHE<CHUAN".padEnd(44, '<') + "3123456780TWN9001155M3001017" + "A123456789<<<<" + "24").encodeToByteArray()
        fun tlv(tag: ByteArray, value: ByteArray) = tag + byteArrayOf(value.size.toByte()) + value
        val dg1 = tlv(byteArrayOf(0x61), tlv(byteArrayOf(0x5F, 0x1F), zone))
        val sod = byteArrayOf(0x77, 0x03, 0x01, 0x02, 0x03)
        val dump = diw.wallet.core.document.mrtd.MrtdDump(
            files = mapOf("DG1" to kotlin.io.encoding.Base64.encode(dg1), "SOD" to kotlin.io.encoding.Base64.encode(sod)),
            access = "BAC", readAt = kotlin.time.Clock.System.now().epochSeconds,
        )
        m.files.import(PickedFile("passport.emrtd.json", dump.encode()), FileOrigin.IMPORTED, null).join()
        val passport = m.files.files.value.first { it.report?.format == diw.wallet.core.document.DocumentFormat.EMRTD }

        m.handleUri(link)
        val consent = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerConsent } as OfflineUi.ZkPassportAnswerConsent }
        assertEquals("verify.example.org", fake.incoming.single().domain)
        assertTrue(consent.originMatches)
        assertNull(consent.unsupported)
        assertEquals(listOf(passport.id), consent.passports.map { it.id })
        val asks = ZkPassportFlow.asks(consent.incoming.query)
        assertTrue("國籍（揭露）" in asks && "年齡：至少 18 歲" in asks && "發證國（揭露）" in asks, asks.toString())
        m.taiwan.zkPassport.accept(passport)
        val sent = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerDone } as OfflineUi.ZkPassportAnswerDone }
        assertTrue(sent.sent, sent.error)
        assertContentEquals(sod, fake.chips.single().sod)
        assertContentEquals(dg1, fake.chips.single().dg1)
        val entry = withTimeout(5.seconds) { m.history.first { h -> h.any { it.party == "verify.example.org" } } }.first { it.party == "verify.example.org" }
        assertEquals(HistoryKind.PRESENTED, entry.kind)
        assertNull(entry.failure)
        assertEquals(listOf("passport.emrtd.json"), entry.documents)

        // A face match cannot be answered; declining tells the requester.
        val incoming = assertNotNull(diw.wallet.core.zkpassport.ZkPassport.parseLink(link))
        val facematch = incoming.copy(query = kotlinx.serialization.json.JsonObject(incoming.query + ("facematch" to kotlinx.serialization.json.buildJsonObject { put("mode", kotlinx.serialization.json.JsonPrimitive("regular")) })))
        m.taiwan.zkPassport.answer(facematch)
        val unsupported = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerConsent } as OfflineUi.ZkPassportAnswerConsent }
        assertNotNull(unsupported.unsupported)
        m.taiwan.zkPassport.reject()
        val declined = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerDone } as OfflineUi.ZkPassportAnswerDone }
        assertTrue(!declined.sent && declined.error == null)
        assertEquals(1, fake.rejected)

        // A requester that takes this project's proofs still cannot be answered without a camera screen.
        fun asking(mode: String, vararg kinds: String) = incoming.copy(
            query = kotlinx.serialization.json.JsonObject(
                incoming.query + ("facematch" to kotlinx.serialization.json.buildJsonObject {
                    put("mode", kotlinx.serialization.json.JsonPrimitive(mode))
                    put("diw", kotlinx.serialization.json.JsonArray(kinds.map { kotlinx.serialization.json.JsonPrimitive(it) }))
                }),
            ),
        )
        assertNotNull(ZkPassportFlow.unsupported(asking("regular", "self"), canCompare = false))
        assertNull(ZkPassportFlow.unsupported(asking("regular", "self"), canCompare = true))

        // With one (FaceMatch, 5.6) the face is compared before the request is accepted. A passport read without
        // its photo cannot be compared.
        val face = FakeFaceMatch()
        p.faceMatch = face
        suspend fun answerWith(request: diw.wallet.core.zkpassport.ZkPassportIncoming, file: StoredFile): OfflineUi.ZkPassportAnswerDone {
            m.taiwan.zkPassport.answer(request)
            val asked = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerConsent && it.incoming == request } as OfflineUi.ZkPassportAnswerConsent }
            assertNull(asked.unsupported)
            m.taiwan.zkPassport.accept(file)
            return withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerDone } as OfflineUi.ZkPassportAnswerDone }
        }
        assertEquals(ZkPassportFlow.answerFailure("facematch_photo"), answerWith(asking("regular", "keyattest", "self"), passport).error)
        assertTrue(face.compared.isEmpty() && fake.faces.size == 1)

        val photo = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0, 0x10, 0x4A, 0x46, 0x49, 0x46) + ByteArray(8)
        val dg2 = tlv(byteArrayOf(0x75), tlv(byteArrayOf(0x7F, 0x61), tlv(byteArrayOf(0x7F, 0x60), tlv(byteArrayOf(0x5F, 0x2E), photo))))
        val pictured = dump.copy(files = dump.files + ("DG2" to kotlin.io.encoding.Base64.encode(dg2)))
        m.files.import(PickedFile("pictured.emrtd.json", pictured.encode()), FileOrigin.IMPORTED, null).join()
        val withPhoto = m.files.files.value.first { it.name == "pictured.emrtd.json" }

        // A hardware key vouches for the comparison where the requester takes that and the device attests its keys.
        val first = answerWith(asking("regular", "keyattest", "self"), withPhoto)
        assertTrue(first.sent, first.error)
        val attested = assertNotNull(fake.faces.last())
        assertEquals(diw.wallet.core.zkpassport.ZkPassportFaceMatchKind.KEY_ATTESTATION, attested.kind)
        assertEquals("diw.wallet.test", attested.appId)
        assertTrue(!attested.strict)
        assertEquals("ab".repeat(32), attested.attestation?.signerDigest)
        assertContentEquals(byteArrayOf(9), attested.attestation?.clientData)
        assertEquals(listOf(false to 71_000_000L), fake.statements)
        assertEquals(listOf(false), face.compared)

        // Without an attestation the proof is self-declared, when the requester takes that; the strict mode is passed on.
        face.attests = false
        assertTrue(answerWith(asking("strict", "keyattest", "self"), withPhoto).sent)
        val declared = assertNotNull(fake.faces.last())
        assertEquals(diw.wallet.core.zkpassport.ZkPassportFaceMatchKind.SELF, declared.kind)
        assertTrue(declared.strict && declared.attestation == null)
        assertEquals(listOf(false, true), face.compared)
        val answers = fake.faces.size
        assertEquals(ZkPassportFlow.answerFailure("facematch_attestation"), answerWith(asking("regular", "keyattest"), withPhoto).error)

        // A comparison that does not pass ends the answer before anything is accepted.
        face.failure = "no_match"
        assertEquals(ZkPassportFlow.answerFailure("facematch_no_match"), answerWith(asking("regular", "self"), withPhoto).error)
        assertEquals(answers, fake.faces.size)
        p.faceMatch = null

        // The verifier's list of accepted apps: a package name and its signing certificate digests per line.
        val (apps, unread) = ZkPassportFlow.faceApps("diw.wallet.app " + "AB:".repeat(31) + "AB\nnot an app\n\n")
        assertEquals(listOf(diw.wallet.core.zkpassport.ZkPassportFaceMatchApp("diw.wallet.app", listOf("ab".repeat(32)))), apps)
        assertEquals(listOf("not an app"), unread)

        // A link relayed from another origin is shown as such.
        fake.origin = "https://evil.example"
        m.handleUri(link)
        val relayed = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerConsent } as OfflineUi.ZkPassportAnswerConsent }
        assertTrue(!relayed.originMatches)
        assertEquals("https://evil.example", relayed.origin)

        fake.failure = "bridge_origin"
        m.handleUri(link)
        val failed = withTimeout(5.seconds) { m.taiwan.offline.first { it is OfflineUi.ZkPassportAnswerDone } as OfflineUi.ZkPassportAnswerDone }
        assertEquals(ZkPassportFlow.answerFailure("bridge_origin"), failed.error)
    }

    /**
     * The first-start pages hold links back; a declined statement blocks its links and entry points, and the
     * decisions survive a restart.
     */
    /**
     * The mobile citizen certificate statement is asked only once an SP account can be used: a build without one does
     * not ask it on the first start, and turning on the developer setting for an entered SP account asks it.
     */
    @Test
    fun mobileMoicaStatementWaitsForAnSpAccount() = runBlocking<Unit> {
        val moica = diw.wallet.app.legal.Integration.MOBILE_MOICA
        val p = TestPlatform(EphemeralStorage())
        val m = WalletModel(p)
        p.model = m
        m.init()
        org.junit.jupiter.api.Assumptions.assumeTrue(m.files.builtInMobileMoicaSp == null, "this build has a built-in SP account")
        assertFalse(moica in m.legal.consent.value.undecided, "no SP account: not asked on the first start")
        m.legal.decideAll(true, m.legal.consent.value.undecided.associateWith { false }).join()
        assertTrue(m.legal.complete)
        assertFalse(m.legal.enabled(moica))

        m.updateSettings { it.copy(manualMobileMoicaSp = true) }.join()
        withTimeout(5.seconds) { m.legal.consent.first { !it.complete } }
        assertEquals(listOf(moica), m.legal.consent.value.undecided)
        m.legal.decideAll(false, mapOf(moica to true)).join()
        assertTrue(m.legal.complete)
        assertTrue(m.legal.enabled(moica))

        // Without a source the decision stays on record; the statement is only no longer due.
        m.updateSettings { it.copy(manualMobileMoicaSp = false) }.join()
        withTimeout(5.seconds) { m.legal.consent.first { moica.id in it.deferred } }
        assertTrue(m.legal.complete)
        assertTrue(m.legal.enabled(moica))
    }

    @Test
    fun legalConsentGatesLinksAndIntegrations() = runBlocking<Unit> {
        val storage = EphemeralStorage()
        val p = TestPlatform(storage)
        val m = WalletModel(p)
        p.model = m
        m.init()
        assertFalse(m.legal.complete)
        m.handleUri("not a link")
        delay(300)
        assertNull(m.message.value, "nothing is handled before the holder has decided")

        m.legal.acceptBasics().join()
        assertFalse(m.legal.complete, "the statements are still undecided")
        m.legal.decide(diw.wallet.app.legal.Integration.TWDIW, false).join()
        m.legal.decide(diw.wallet.app.legal.Integration.MS_VERIFIED_ID, false).join()
        m.legal.decide(diw.wallet.app.legal.Integration.MOBILE_MOICA, true).join()
        m.legal.decide(diw.wallet.app.legal.Integration.MYDATA, false).join()
        assertFalse(m.legal.complete, "zkPassport verification is offered, so its statement is asked for too")
        m.legal.decide(diw.wallet.app.legal.Integration.ZKPASSPORT, false).join()
        assertTrue(m.legal.complete)
        withTimeout(5.seconds) { m.message.first { it == "無法辨識的連結" } }

        val twdiw = diw.wallet.app.legal.Integration.TWDIW
        assertEquals(twdiw, m.blockedIntegration("modadigitalwallet://credential_offer?credential_offer_uri=https%3A%2F%2Fissuer.wallet.gov.tw%2Fo"))
        assertEquals(twdiw, m.blockedIntegration("openid-credential-offer://?credential_offer_uri=https%253A%252F%252Fissuer-vc.wallet.gov.tw%252Fo"))
        assertEquals(twdiw, m.blockedIntegration("""openid-credential-offer://?credential_offer={"credential_issuer":"https:\/\/x.wallet.gov.tw"}"""))
        assertEquals(diw.wallet.app.legal.Integration.MS_VERIFIED_ID, m.blockedIntegration("openid-vc://?request_uri=https://example.com/r"))
        assertNull(m.blockedIntegration("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example.com%2Fo"))
        assertNull(m.blockedIntegration("openid4vp://?client_id=x&request_uri=https%3A%2F%2Fwallet.gov.tw.example.com%2Fr"))

        val link = "modadigitalwallet://authorize?request_uri=https%3A%2F%2Fverifier.wallet.gov.tw%2Fr"
        m.handleUri(link)
        assertEquals(Screen.IntegrationStatement(twdiw, pendingUri = link), m.screen.value)
        m.screen.value = Screen.Home
        m.taiwan.loadServices()
        assertNull(m.taiwan.cardServices.value, "the TWDIW catalogue is not fetched")

        val again = WalletModel(TestPlatform(storage).also { it.model = m })
        again.init()
        assertTrue(again.legal.complete)
        assertFalse(again.legal.enabled(twdiw))
        assertTrue(again.legal.enabled(diw.wallet.app.legal.Integration.MOBILE_MOICA))
        again.legal.decide(twdiw, true).join()
        assertNull(again.blockedIntegration(link))

        // The first TWDIW request the holder starts waits for the one-time reminder; cancelling leaves it undone.
        again.handleUri(link)
        assertEquals(twdiw, again.integrationNotice.value?.integration)
        assertEquals(Screen.Home, again.screen.value)
        again.integrationNotice.value = null
        var ran = 0
        again.withTwdiwNotice { ran++ }
        assertEquals(0, ran)
        again.continueNotice()
        withTimeout(5.seconds) { while (ran == 0) delay(20) }
        assertTrue(again.legal.noticed(twdiw))
        again.withTwdiwNotice { ran++ }
        assertEquals(2, ran, "the reminder is shown once")
    }

    /** An offer fetched from elsewhere that names a TWDIW issuer stops before anything is asked of wallet.gov.tw. */
    @Test
    fun declinedTwdiwBlocksIndirectOffers() = runBlocking<Unit> {
        val hosts = java.util.Collections.synchronizedList(ArrayList<String>())
        val engine = io.ktor.client.engine.mock.MockEngine { request ->
            hosts.add(request.url.host)
            if (request.url.host == "offers.example.com") {
                val offer = buildJsonObject {
                    put("credential_issuer", "https://issuer.wallet.gov.tw")
                    put("credential_configuration_ids", kotlinx.serialization.json.JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive("card"))))
                    put("grants", buildJsonObject {
                        put("urn:ietf:params:oauth:grant-type:pre-authorized_code", buildJsonObject { put("pre-authorized_code", "c") })
                    })
                }
                respond(offer.toString(), io.ktor.http.HttpStatusCode.OK, io.ktor.http.headersOf(HttpHeaders.ContentType, "application/json"))
            } else respond("not found", io.ktor.http.HttpStatusCode.NotFound)
        }
        val p = TestPlatform(EphemeralStorage(), client = { HttpClient(engine) { followRedirects = false } })
        val m = WalletModel(p)
        p.model = m
        m.init()
        m.legal.acceptAll()
        m.legal.decide(diw.wallet.app.legal.Integration.TWDIW, false).join()
        m.handleUri("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Foffers.example.com%2Fo")
        val r = withTimeout(10.seconds) { m.issuance.first { it is IssuanceUi.Failed || it is IssuanceUi.Review } }
        assertIs<IssuanceUi.Failed>(r)
        assertTrue("數位憑證皮夾" in r.message, r.message)
        assertTrue(hosts.none { it.endsWith("wallet.gov.tw") }, "contacted: $hosts")
    }

    /**
     * Renders the first-start pages and the legal settings for review, in Traditional Chinese (legal-*) and English
     * (legal-en-*); DIW_SCREENSHOTS names the output folder.
     */
    @Test
    fun legalScreenshots() = runBlocking<Unit> {
        val dir = System.getenv("DIW_SCREENSHOTS")
        org.junit.jupiter.api.Assumptions.assumeTrue(!dir.isNullOrBlank())
        try {
            legalScreens(java.io.File(dir!!).apply { mkdirs() }, AppLanguage.of("zh-TW"), "legal-")
            legalScreens(java.io.File(dir).apply { mkdirs() }, AppLanguage.of("en"), "legal-en-")
        } finally {
            ProcessLanguageStore.set(AppLanguage.SYSTEM)
        }
    }

    private suspend fun legalScreens(out: java.io.File, language: AppLanguage, prefix: String) {
        val p = TestPlatform(EphemeralStorage())
        val m = WalletModel(p)
        p.model = m
        m.init()

        fun shot(name: String, height: Int = 892, content: @androidx.compose.runtime.Composable () -> Unit) {
            val scene = androidx.compose.ui.ImageComposeScene(412 * 2, height * 2, androidx.compose.ui.unit.Density(2f), content = content)
            try {
                var image = scene.render(0)
                for (i in 1..8) {
                    Thread.sleep(100)
                    image = scene.render(i * 100_000_000L)
                }
                java.io.File(out, "$name.png").writeBytes(image.encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
            } finally {
                scene.close()
            }
        }
        val app: @androidx.compose.runtime.Composable () -> Unit = { diw.wallet.app.ui.WalletApp(m, scanQr = { null }) }
        m.setAppLanguage(language)

        shot(prefix + "01-welcome", content = app)
        // An earlier version on record skips the welcome page and shows the terms page.
        m.legal.consent.value = LegalConsent(terms = ConsentRecord(0, true, 0), privacy = ConsentRecord(0, true, 0))
        shot(prefix + "02-consent", 2200, app)
        m.legal.acceptBasics().join()
        m.legal.decide(diw.wallet.app.legal.Integration.TWDIW, false).join()
        m.legal.decide(diw.wallet.app.legal.Integration.MS_VERIFIED_ID, true).join()
        m.legal.decide(diw.wallet.app.legal.Integration.MOBILE_MOICA, true).join()
        // After an update only the texts with a new version are on the consent page.
        shot(prefix + "03-consent-optional-only", 1200, app)
        m.legal.decide(diw.wallet.app.legal.Integration.MYDATA, false).join()
        m.legal.decide(diw.wallet.app.legal.Integration.ZKPASSPORT, false).join()
        shot(prefix + "05-done") { diw.wallet.app.ui.OnboardingScreen(m) {} }
        m.screen.value = Screen.SettingsPage(SettingsSection.LEGAL)
        shot(prefix + "06-settings", content = app)
        m.screen.value = Screen.IntegrationStatement(diw.wallet.app.legal.Integration.TWDIW, pendingUri = "modadigitalwallet://authorize?x=1")
        shot(prefix + "07-statement-from-link", 2600, app)
        m.screen.value = Screen.Home
        m.tab.value = HomeTab.USE
        shot(prefix + "08-use-twdiw-off", content = app)
        m.screen.value = Screen.SettingsPage(SettingsSection.GENERAL)
        shot(prefix + "09-settings-language", content = app)
        m.screen.value = Screen.Settings
        shot(prefix + "10-settings", content = app)
    }
}
