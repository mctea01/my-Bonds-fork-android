package diw.testservers

import diw.wallet.core.did.DidKeys
import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DerivedClaim
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.profile.bonds.MyDataParsers
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.DerivedNames
import diw.wallet.core.document.derived.DerivedDocument
import diw.testservers.fixtures.PdfComposer
import diw.wallet.core.document.sign.DocumentSigner
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SignerSource
import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.document.sign.Timestamper
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.env.TrustEnvironment
import diw.wallet.core.holder.HolderKey
import diw.wallet.core.profile.bonds.BondsCredentialSource
import diw.wallet.core.profile.bonds.BondsOfflinePresentation
import diw.wallet.core.profile.bonds.BondsOfflineVerifier
import diw.wallet.core.profile.bonds.BondsPresentationRequest
import diw.wallet.core.profile.bonds.MoicaCa
import diw.wallet.core.profile.bonds.BondsNationalId
import diw.wallet.core.profile.bonds.BondsNationalIdException
import diw.wallet.core.profile.bonds.NationalIdFields
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.trust.TrustRole
import diw.wallet.core.util.ProtocolException
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respondError
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.tsp.TimeStampRequest
import org.bouncycastle.tsp.TimeStampTokenGenerator
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import diw.wallet.core.credential.ClaimTables
import diw.wallet.core.document.derived.RecordRows
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.put
import kotlin.test.assertNotNull
import diw.wallet.core.document.derived.DerivedEvidence
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.document.mrtd.BerTlv
import diw.wallet.core.document.mrtd.LdsFile
import diw.wallet.core.document.mrtd.MrtdDump
import diw.wallet.core.document.mrtd.Mrz
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlin.time.Instant

/**
 * Credentials derived from a document: an IETF SD-JWT VC issued by the wallet's document key, with the document check
 * and an RFC 3161 time stamp as evidence, verified over the Bonds offline presentation (source "a"). The Bonds
 * vc+moica structure belongs to the national ID card alone: a derived credential carries no citizen certificate
 * signature, and the card form refuses anything but an RSA citizen certificate.
 */
class DerivedCredentialTest {
    private val bc = BouncyCastleProvider()
    private val now = Date()

    private fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    private fun cert(subject: String, issuer: String, key: KeyPair, signer: PrivateKey, ca: Boolean, issuerKey: java.security.PublicKey, tsa: Boolean = false): X509CertificateHolder {
        val b = JcaX509v3CertificateBuilder(X500Name(issuer), BigInteger.valueOf(System.nanoTime()), Date(now.time - 86_400_000), Date(now.time + 86_400_000L * 365), X500Name(subject), key.public)
        val ext = org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils()
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key.public))
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerKey))
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        b.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature or KeyUsage.nonRepudiation))
        if (tsa) b.addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping))
        return b.build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(signer))
    }

    private val rootKey = rsa()
    private val root = cert("CN=Test GRCA", "CN=Test GRCA", rootKey, rootKey.private, true, rootKey.public)
    private val moicaKey = rsa()
    private val moica = cert("CN=Test MOICA", "CN=Test GRCA", moicaKey, rootKey.private, true, rootKey.public)
    private val holderCardKey = rsa()
    private val holderCert = cert("CN=測試人員,C=TW", "CN=Test MOICA", holderCardKey, moicaKey.private, false, moicaKey.public)
    private val tsaKey = rsa()
    private val tsaCert = cert("CN=Test TSA", "CN=Test GRCA", tsaKey, rootKey.private, false, rootKey.public, tsa = true)
    private val testCa = MoicaCa(moica.encoded, root.encoded)

    private val card = object : DocumentSigner {
        override val certificateChain = listOf(holderCert.encoded, moica.encoded)
        override val keyType = SignerKeyType.RSA
        override val source = SignerSource.SMART_CARD
        override suspend fun sign(data: ByteArray): ByteArray =
            Signature.getInstance("SHA256withRSA").run { initSign(holderCardKey.private); update(data); sign() }
    }

    private val timestamper = Timestamper { data ->
        val req = TimeStampRequest(DocumentInspector.timestampRequest(data))
        val gen = TimeStampTokenGenerator(
            JcaSignerInfoGeneratorBuilder(JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
                .build(JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(tsaKey.private), tsaCert),
            JcaDigestCalculatorProviderBuilder().setProvider(bc).build().get(org.bouncycastle.asn1.x509.AlgorithmIdentifier(org.bouncycastle.asn1.oiw.OIWObjectIdentifiers.idSHA1)),
            org.bouncycastle.asn1.ASN1ObjectIdentifier("1.2.3.4.1"),
        )
        gen.addCertificates(org.bouncycastle.cert.jcajce.JcaCertStore(listOf(tsaCert)))
        gen.generate(req, BigInteger.ONE, Date()).encoded
    }

    private val registry = TrustRegistry(EphemeralStorage(), EnvironmentPolicy())
    private val trust = object : DocumentTrustSource {
        override suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: kotlin.time.Instant): TrustDecision = registry.decide(role, chain, at)
        override suspend fun fetchIssuerCertificates(url: String): List<ByteArray> = emptyList()
    }
    private val resolver = DidResolver(HttpClient(MockEngine { respondError(HttpStatusCode.ServiceUnavailable) }))

    private suspend fun key(): HolderKey {
        val area = SoftwareSecureArea.create(EphemeralStorage())
        val info = area.createKey(null, SoftwareCreateKeySettings.Builder().build())
        return HolderKey(area, info, shared = true, did = DidKeys.didKey(info.ecPublicKey))
    }

    private class Issued(val compact: String, val credentialKey: org.multipaz.crypto.EcPrivateKey)

    private suspend fun issue(extra: List<DerivedClaim> = emptyList()): Issued {
        registry.addAnchor(TrustRole.TSA, TrustEnvironment.USER, X509Cert(ByteString(root.encoded)), "Test GRCA", official = false, source = "test")
        val pdf = PdfComposer.compose("在學證明", listOf(PdfComposer.Block.Heading("在學證明"), PdfComposer.Block.Paragraph("測試用文件")))
        val report = DocumentInspector.inspect(pdf, "proof.pdf", trust)
        val claims = DerivedCredentials.suggestedClaims(report, "proof.pdf", "測試來源")
        assertTrue(claims.any { it.name == DerivedCredentials.CLAIM_TITLE && it.value == "在學證明" })
        val disclosures = DerivedCredentials.disclosures(claims + extra)
        val token = timestamper.timestamp(pdf)
        val tsInfo = DocumentInspector.verifyTimestamp(token, pdf, trust)
        assertTrue(tsInfo.trusted)
        val document = DerivedDocument(report.sha256, report.format.mediaType, report.size)
        val evidence = listOf(DerivedCredentials.signatureEvidence(report), DerivedCredentials.timestampEvidence(token, tsInfo))
        val issuer = key()
        val credentialKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val compact = DerivedCredentials.sdJwtVc(issuer, credentialKey.publicKey, document, evidence, disclosures)
        return Issued(compact, credentialKey)
    }

    @Test
    fun sdJwtVcWithEvidenceVerifiesOverBonds() = runBlocking<Unit> {
        val issued = issue()
        val req = BondsPresentationRequest.generate("文件查驗", BondsCredentialSource.ANY)
        val jws = BondsOfflinePresentation.presentSdJwtVc(
            req, issued.compact, AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256), issued.credentialKey.publicKey,
            setOf(DerivedCredentials.CLAIM_TITLE),
        )
        val r = BondsOfflineVerifier(resolver, documentTrust = trust, moicaCa = testCa).verify(jws, req)
        assertEquals(DerivedCredentials.VCT, r.credentialType)
        assertEquals("在學證明", r.claims[DerivedCredentials.CLAIM_TITLE])
        assertTrue(DerivedCredentials.CLAIM_FILE_NAME !in r.claims)
        assertEquals("application/pdf", r.claims["document.mediaType"])
        assertEquals(null, r.moica)
        val byType = r.evidence.associateBy { it.type }
        assertEquals(setOf(DerivedCredentials.EVIDENCE_SIGNATURE, DerivedCredentials.EVIDENCE_TIMESTAMP), byType.keys)
        assertEquals(Check.PASS, byType.getValue(DerivedCredentials.EVIDENCE_TIMESTAMP).check)
        assertEquals(Check.NOT_CHECKED, byType.getValue(DerivedCredentials.EVIDENCE_SIGNATURE).check)
    }

    /**
     * A DCQL query may leave claims out (only what the format always presents is asked for) and may still use the
     * older vc+sd-jwt name; the core verifier answers such a query with a verdict instead of failing to parse it.
     */
    @Test
    fun aQueryWithoutClaimsIsVerified() = runBlocking<Unit> {
        val issued = issue()
        val clientId = "x509_san_dns:verifier.example"
        for (format in listOf("dc+sd-jwt", "vc+sd-jwt")) {
            val dcql = kotlinx.serialization.json.Json.parseToJsonElement(
                """{"credentials":[{"id":"doc","format":"$format","meta":{"vct_values":["${DerivedCredentials.VCT}"]}}]}""",
            ) as kotlinx.serialization.json.JsonObject
            val session = diw.wallet.core.verifier.VerifierSession("nonce-0123456789abcdef", clientId, "direct_post", dcql)
            val token = org.multipaz.sdjwt.SdJwt.fromCompactSerialization(issued.compact).filter(emptyList()).present(
                signingKey = AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256),
                nonce = session.nonce, audience = clientId, creationTime = kotlin.time.Clock.System.now(),
            ).compactSerialization
            val form = mapOf("vp_token" to kotlinx.serialization.json.buildJsonObject { put("doc", kotlinx.serialization.json.JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive(token)))) }.toString())
            val verifier = diw.wallet.core.verifier.PresentationVerifier(registry, org.multipaz.documenttype.DocumentTypeRepository(), null, didResolver = resolver, documentTrust = trust)
            val result = verifier.verifyDirectPost(form, session)
            assertEquals(null, result.error, result.toString())
            val c = result.credentials.single()
            assertTrue(c.passedExceptStatus, c.toString())
            assertEquals(DerivedCredentials.VCT, c.typeName)
            assertTrue(DerivedCredentials.CLAIM_TITLE !in c.claims, "nothing selectively disclosable was asked for")
        }
    }

    @Test
    fun identityBundleVerifiesOverBonds() = runBlocking<Unit> {
        // An identity bundle stands for no file: no document object, every claim with its source's trust in the evidence.
        val person = IdentityBundle.person(listOf("Erika Mustermann"), "1964-08-12", emptyList())
        val pid = assertNotNull(IdentityBundle.fromCredential("cred:pid", "PID", "aa", listOf(
            IdentityBundle.CredentialClaim(listOf("given_name"), "Erika"), IdentityBundle.CredentialClaim(listOf("family_name"), "Mustermann"),
            IdentityBundle.CredentialClaim(listOf("birth_date"), "1964-08-12"), IdentityBundle.CredentialClaim(listOf("nationalities"), "DE"),
        ), "VALID", "T2", 0))
        val merged = IdentityBundle.merge(emptyList(), IdentityBundle.link(person, listOf(pid)))
        val names = setOf(IdentityBundle.NAME_LATIN, IdentityBundle.NATIONALITY)
        val evidence = assertNotNull(IdentityBundle.evidence(person, merged, names, Instant.parse("2026-12-19T00:00:00Z")))
        val credentialKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val compact = DerivedCredentials.sdJwtVc(key(), credentialKey.publicKey, null, listOf(evidence),
            DerivedCredentials.disclosures(merged.claims.filter { it.name in names }), vct = IdentityBundle.VCT)
        val req = BondsPresentationRequest.generate("身分查驗", BondsCredentialSource.ANY)
        val jws = BondsOfflinePresentation.presentSdJwtVc(req, compact, AsymmetricKey.anonymous(credentialKey, Algorithm.ES256), credentialKey.publicKey,
            setOf(IdentityBundle.NATIONALITY))
        val r = BondsOfflineVerifier(resolver, documentTrust = trust, moicaCa = testCa).verify(jws, req)
        assertEquals(IdentityBundle.VCT, r.credentialType)
        assertEquals("DE", r.claims[IdentityBundle.NATIONALITY])
        assertTrue(IdentityBundle.NAME_LATIN !in r.claims && r.claims.keys.none { it.startsWith("document") })
        assertTrue(r.evidence.all { it.type == IdentityBundle.EVIDENCE })
        assertTrue(r.evidence.any { "國籍" in it.title && "已有憑證" in it.detail && "T2" in it.detail }, r.evidence.toString())
        assertTrue(r.evidence.none { "拉丁文字" in it.title }, "an undisclosed claim's source is not shown")
    }

    @Test
    fun recordRowsStayJsonOverBonds() = runBlocking<Unit> {
        val rows = buildJsonArray {
            addJsonObject { put("no", "1"); put("direction", "入境"); put("date", "2026-10-01") }
            addJsonObject { put("no", "2"); put("direction", "出境"); put("date", "2026-09-20") }
        }
        val issued = issue(listOf(DerivedClaim(RecordRows.CLAIM, "1. 入境 2026-10-01；2. 出境 2026-09-20", "出入境記錄", rows)))
        val req = BondsPresentationRequest.generate("文件查驗", BondsCredentialSource.ANY)
        val jws = BondsOfflinePresentation.presentSdJwtVc(
            req, issued.compact, AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256), issued.credentialKey.publicKey,
            setOf(RecordRows.CLAIM),
        )
        val r = BondsOfflineVerifier(resolver, documentTrust = trust, moicaCa = testCa).verify(jws, req)
        val shown = r.claims.getValue(RecordRows.CLAIM)
        assertEquals(rows, Json.parseToJsonElement(shown))
        val table = assertNotNull(ClaimTables.of(RecordRows.CLAIM, Json.parseToJsonElement(shown)))
        assertEquals(2, table.rows.size)
    }

    @Test
    fun derivedCredentialIsSdJwtVcOnly() = runBlocking<Unit> {
        val issued = issue()
        val jwt = issued.compact.substringBefore('~')
        val header = String(java.util.Base64.getUrlDecoder().decode(jwt.substringBefore('.')))
        val payload = String(java.util.Base64.getUrlDecoder().decode(jwt.split('.')[1]))
        assertTrue("\"typ\":\"dc+sd-jwt\"" in header, header)
        assertTrue("CitizenCertificateSignature" !in payload && "vc+moica" !in payload, payload)
        // A self-issued (vc+moica) request is not answered with a derived credential.
        val e = assertFailsWith<ProtocolException> {
            BondsOfflinePresentation.presentSdJwtVc(
                BondsPresentationRequest.generate("文件查驗", BondsCredentialSource.SELF_ISSUED),
                issued.compact, AsymmetricKey.anonymous(issued.credentialKey, Algorithm.ES256), issued.credentialKey.publicKey,
            )
        }
        assertTrue(e.message!!.isNotEmpty())
    }

    @Test
    fun nationalIdCardNeedsAnRsaCard() = runBlocking<Unit> {
        val self = key()
        val ec = object : DocumentSigner by card {
            override val keyType = SignerKeyType.EC_P256
        }
        val fields = NationalIdFields("A123456789", "測試人員", "民國 083年03月06日", "臺北市")
        assertFailsWith<BondsNationalIdException> { BondsNationalId.issue(fields, self, ec) }
        val card = BondsNationalId.issue(fields, self, card)
        assertTrue(BondsNationalId.isNationalId(card))
    }

    private fun chip(mrz: String, dg11: ByteArray?): MrtdDump {
        val files = buildMap {
            put(LdsFile.DG1.name, kotlin.io.encoding.Base64.encode(BerTlv.encode(0x61, BerTlv.encode(0x5F1F, mrz.encodeToByteArray()))))
            dg11?.let { put(LdsFile.DG11.name, kotlin.io.encoding.Base64.encode(BerTlv.encode(0x6B, it))) }
        }
        return MrtdDump(files = files, access = "BAC", readAt = 0)
    }

    private fun c(s: String) = s + Mrz.checkDigit(s)

    /** A passport with made-up data whose optional data holds a (fictitious) national ID number. */
    private fun passport(): MrtdDump {
        val doc = c("300000001")
        val birth = c("950620")
        val expiry = c("350101")
        val optional = c("A123456789".padEnd(14, '<'))
        val line2 = doc + "TWN" + birth + "F" + expiry + optional
        return chip("P<TWNWANG<<HSIAO<MING".padEnd(44, '<') + line2 + Mrz.checkDigit(doc + birth + expiry + optional), null)
    }

    /** A travel permit for Taiwan residents (made up) whose DG11 gives the Chinese name in simplified characters. */
    private fun permit(birth: String = "950620"): MrtdDump {
        val line1 = "CT" + c("12345678<") + c("03") + c("300115") + "F" + c(birth)
        val line3 = "WANG<<XIAO<MING".padEnd(26, '<') + "1100"
        val dg11 = BerTlv.encode(0x5F0E, "测<<试人员".encodeToByteArray()) + BerTlv.encode(0x5F2B, ("19" + birth).encodeToByteArray())
        return chip(line1 + "MNPFNAKBMDPH<<<<ABC1234567890<" + line3, dg11)
    }

    private val permitLink = """
        中华人民共和国出入境管理局
        台湾居民来往大陆通行证与居住证关联查询结果
        编号：J000000000001
            经系统核验，      台湾      居民，姓名:   测试人   ，性别:    女    ，出
        生日期: 1995年06月20日 ，同时持用或曾持用下列证件：
            台湾居民来往大陆通行证号码：   12345678   ，有效期至： 2030年01月15日 ；
            台湾居民居住证号码：  830000199506200000  ；
        5.本电子文件从查询日期起，30天内有效。

        2030年07月16日
        第 1 页 / 共  1 页
    """.trimIndent()

    private fun record(number: String, birth: String) = """
        中华人民共和国出入境管理局
        出入境记录查询结果（电子文件）
        编号：T000000000001 查询日期：2030年04月01日
        查询人姓名: 测试人 ，性别: 女 ，出生日期: $birth ，
        台湾居民来往大陆通行证号码: $number ，通过中华人民共和国出入境管理局出入境记
        录查询系统查询，其本人在 2020 年 01 月 01 日至 2030 年 04 月 01 日期间有下列
        出入境记录：
        序号 出境/入境 出入境日期 证件名称 证件号码 出入境口岸 航班号
        台湾居民来往大陆
        1 出境 2030-03-01 ${number}03 厦门高崎机场 MF880
        通行证
        制作日期：2030年04月01日10时30分
        第 1 页 / 共  1 页
    """.trimIndent()

    /** A passport of the fictitious state Utopia with made-up data, as a holder outside Taiwan would have. */
    private fun foreignPassport(): MrtdDump {
        val doc = c("L898902C3")
        val birth = c("740812")
        val expiry = c("350415")
        val optional = c("<".repeat(14))
        val line2 = doc + "UTO" + birth + "F" + expiry + optional
        return chip("P<UTOERIKSSON<<ANNA<MARIA".padEnd(44, '<') + line2 + Mrz.checkDigit(doc + birth + expiry + optional), null)
    }

    private fun claim(label: String, value: String) = DerivedClaim(label.lowercase().filter { it.isLetter() }, value, label)

    @Test
    fun identityBundleGathersLinkedSources() = runBlocking<Unit> {
        // The base is the holder's personal information, never a document: it gives no claim of its own.
        val person = IdentityBundle.person(listOf("測試人員"), "1995-06-20", listOf("A123456789"))
        assertEquals(IdentityBundle.Kind.PERSON, person.kind)
        assertTrue(person.claims.isEmpty())
        val passport = assertNotNull(IdentityBundle.fromChip("p", "護照", "aa", passport(), null, currentYear = 2026))
        val passportValues = passport.claims.associate { it.name to it.value }
        assertEquals("300000001", passportValues[IdentityBundle.PASSPORT_NUMBER])
        assertEquals("A123456789", passportValues[IdentityBundle.NATIONAL_ID_NUMBER])
        assertEquals("1995-06-20", passportValues[IdentityBundle.BIRTH_DATE])
        assertEquals("TWN", passportValues[IdentityBundle.NATIONALITY])
        assertEquals(IdentityBundle.Origin.UNSIGNED_FILE, passport.origin, "a chip whose check is not known has no signature to count")
        val card = BondsNationalId.issue(NationalIdFields("A123456789", "測試人員", "民國 084年06月20日", "臺北市測試路1號"), key(), card)
        val nationalId = assertNotNull(IdentityBundle.fromNationalIdCard("n", "國民身分證資料", "bb", card, card.verify(resolver, ca = testCa), 0))
        assertTrue(nationalId.endorsed, "the citizen certificate chains to the test MOICA")
        assertEquals(IdentityBundle.Origin.SIGNED_FILE, nationalId.origin)
        val unchecked = assertNotNull(IdentityBundle.fromNationalIdCard("n2", "未查驗", "b2", card, null, 0))
        assertTrue(!unchecked.endorsed && !unchecked.strong)
        val permitChip = assertNotNull(IdentityBundle.fromChip("c", "台胞證", "cc", permit(), null, currentYear = 2026))
        assertEquals("12345678", permitChip.claims.first { it.name == IdentityBundle.TRAVEL_PERMIT_NUMBER }.value)
        assertEquals("测试人员", permitChip.claims.first { it.name == IdentityBundle.NAME_NATIVE }.value)
        assertEquals("WANG XIAO MING", permitChip.claims.first { it.name == IdentityBundle.NAME_LATIN }.value, "the zone gives the Latin name")
        val link = assertNotNull(IdentityBundle.fromText("l", "關聯查詢", "dd", permitLink, null))
        assertTrue(IdentityBundle.nameKeys("测试人").all { it in link.names }, "a structured source links by name too")
        val mainland = assertNotNull(IdentityBundle.fromText("m", "出入境記錄", "ee", record("12345678", "1995年06月20日"), null))
        val other = assertNotNull(IdentityBundle.fromText("x", "別人的記錄", "ff", record("87654321", "1995年06月20日"), null))
        val wrongBirth = assertNotNull(IdentityBundle.fromText("w", "生日不同", "gg", record("12345678", "1990年01月02日"), null))
        val sources = listOf(passport, nationalId, permitChip, link, mainland, other, wrongBirth)

        // Simplified and traditional characters differ, so the permit chip waits for the holder and nothing after it links.
        val first = IdentityBundle.link(person, sources).associateBy { it.source.id }
        assertEquals(IdentityBundle.LinkStatus.LINKED, first.getValue("p").status)
        assertEquals(IdentityBundle.NATIONAL_ID_NUMBER, first.getValue("n").via)
        assertEquals(IdentityBundle.LinkStatus.NEEDS_CONFIRMATION, first.getValue("c").status)
        assertTrue("l" !in first && "m" !in first && "x" !in first)

        val linked = IdentityBundle.link(person, sources, confirmed = setOf("c")).associateBy { it.source.id }
        assertEquals(IdentityBundle.VIA_HOLDER, linked.getValue("c").via)
        assertEquals(IdentityBundle.LinkStatus.LINKED, linked.getValue("l").status)
        assertEquals(listOf("c"), linked.getValue("l").path.map { it.id }, "the association links through the permit chip")
        // The record lists the permit with its issue count appended; the number it was queried with links it.
        assertEquals(IdentityBundle.LinkStatus.LINKED, linked.getValue("m").status)
        assertEquals(IdentityBundle.LinkStatus.BIRTH_DATE_DIFFERS, linked.getValue("w").status)
        assertTrue("x" !in linked)

        val merged = IdentityBundle.merge(emptyList(), linked.values.toList())
        val values = merged.claims.associate { it.name to it.value }
        // Names in Han characters are all kept, the national ID card's first: simplified and traditional
        // characters, and a shorter name a record prints, are other spellings, not a conflict.
        val native = IdentityBundle.valuesOf(merged.claims.first { it.name == IdentityBundle.NAME_NATIVE })
        assertEquals(listOf("測試人員", "测试人员", "测试人"), native)
        assertEquals(listOf("n", "c", "l"), merged.valueSources.getValue(IdentityBundle.NAME_NATIVE).map { it.id })
        assertEquals(listOf("WANG HSIAO MING", "WANG XIAO MING"), IdentityBundle.valuesOf(merged.claims.first { it.name == IdentityBundle.NAME_LATIN }))
        assertEquals("臺北市測試路1號", values[IdentityBundle.HOUSEHOLD_ADDRESS])
        // Numbers are arrays of objects: the number, its issuing country, and the document's expiry where it has one.
        fun numbers(name: String) = (merged.claims.first { it.name == name }.json as JsonArray).map { it as kotlinx.serialization.json.JsonObject }
        fun JsonObjectStr(o: kotlinx.serialization.json.JsonObject, k: String) = (o[k] as? JsonPrimitive)?.content
        val permit = numbers(IdentityBundle.TRAVEL_PERMIT_NUMBER).single()
        assertEquals(listOf("12345678", "CN", "2030-01-15"), listOf("number", "country", "validUntil").map { JsonObjectStr(permit, it) })
        assertEquals("830000199506200000", JsonObjectStr(numbers(IdentityBundle.RESIDENCE_PERMIT_NUMBER).single(), "number"))
        assertEquals("CN", JsonObjectStr(numbers(IdentityBundle.RESIDENCE_PERMIT_NUMBER).single(), "country"))
        val passportNumber = numbers(IdentityBundle.PASSPORT_NUMBER).single()
        assertEquals(listOf("300000001", "TW"), listOf("number", "country").map { JsonObjectStr(passportNumber, it) })
        val nationalNumber = numbers(IdentityBundle.NATIONAL_ID_NUMBER).single()
        assertEquals(listOf("A123456789", "TW", IdentityBundle.SCHEME_TW_ID), listOf("number", "country", "scheme").map { JsonObjectStr(nationalNumber, it) })
        assertTrue(IdentityBundle.LEGACY.none { n -> merged.claims.any { it.name == n } }, "expiries now go with their numbers")
        assertEquals("n", merged.sourceOf.getValue(IdentityBundle.HOUSEHOLD_ADDRESS).id)
        assertTrue(merged.conflicts.none { it.name in IdentityBundle.MULTI }, merged.conflicts.toString())
        assertTrue(merged.claims.none { it.name in setOf("w", "x") })
        // Every claim comes from a source and carries that source's trust.
        val fields = IdentityBundle.fieldTrust(merged).associateBy { it.name }
        assertEquals(merged.claims.size, fields.size)
        assertEquals("T2", fields.getValue(IdentityBundle.NAME_NATIVE).trustTier)
        assertEquals(3, fields.getValue(IdentityBundle.NAME_NATIVE).values.size)
        assertEquals(null, fields.getValue(IdentityBundle.PASSPORT_NUMBER).trustTier)
        // Several sources giving the same value are all listed; the value and trust stay the first source's.
        assertEquals("n", fields.getValue(IdentityBundle.NATIONAL_ID_NUMBER).source.id)
        assertEquals(listOf("p"), fields.getValue(IdentityBundle.NATIONAL_ID_NUMBER).alsoFrom.map { it.id })
        assertTrue(fields.getValue(IdentityBundle.BIRTH_DATE).alsoFrom.map { it.id }.containsAll(listOf("p", "c", "l", "m")))
        val idEvidence = assertNotNull(IdentityBundle.evidence(person, merged, setOf(IdentityBundle.NATIONAL_ID_NUMBER), Instant.parse("2026-12-17T00:00:00Z")))
        val idField = (idEvidence["fields"] as JsonArray).single() as kotlinx.serialization.json.JsonObject
        assertEquals(listOf("aa"), (idField["alsoFrom"] as JsonArray).map { (it as kotlinx.serialization.json.JsonObject)["source"].toString().trim('"') })
        val confirming = (idEvidence["sources"] as JsonArray).map { it as kotlinx.serialization.json.JsonObject }.single { it["sha256"].toString().trim('"') == "aa" }
        assertEquals(listOf(IdentityBundle.NATIONAL_ID_NUMBER), (confirming["confirms"] as JsonArray).map { it.toString().trim('"') })
        assertEquals("T2", idEvidence["weakestTier"].toString().trim('"'), "a source that only confirms a value does not lower the trust")
        val idShown = DerivedEvidence.verify(buildJsonObject { put("evidence", JsonArray(listOf(idEvidence))) }, null, own = false,
            disclosed = mapOf(IdentityBundle.NATIONAL_ID_NUMBER to JsonPrimitive("A123456789")))
        assertTrue(idShown.any { "國民身分號碼" in it.title && "另有 1 份來源寫法相同" in it.detail && "旅行證件晶片" in it.detail }, idShown.toString())
        assertTrue(idShown.any { "寫法相同，確認：國民身分號碼" in it.detail }, idShown.toString())

        val now = Instant.parse("2026-12-17T00:00:00Z")
        val names = setOf(IdentityBundle.NAME_NATIVE, IdentityBundle.PASSPORT_NUMBER, IdentityBundle.TRAVEL_PERMIT_NUMBER, IdentityBundle.RESIDENCE_PERMIT_NUMBER)
        val evidence = assertNotNull(IdentityBundle.evidence(person, merged, names, now))
        val listed = (evidence["sources"] as JsonArray).map { (it as kotlinx.serialization.json.JsonObject)["kind"].toString().trim('"') }
        // The record only confirms the travel permit number, so it is listed after the sources that give claims.
        assertEquals(listOf("NATIONAL_ID", "TRAVEL_DOCUMENT", "TRAVEL_DOCUMENT", "PERMIT_LINK", "MAINLAND_ENTRY_EXIT"), listed, "the personal information is no source")
        val association = (evidence["sources"] as JsonArray).map { it as kotlinx.serialization.json.JsonObject }.single { it["kind"].toString().trim('"') == "PERMIT_LINK" }
        assertEquals(listOf("cc"), (association["linkedThrough"] as JsonArray).map { it.toString().trim('"') })
        val fieldList = (evidence["fields"] as JsonArray).map { it as kotlinx.serialization.json.JsonObject }
        assertEquals(names, fieldList.map { it["name"].toString().trim('"') }.toSet())
        val nameField = fieldList.first { it["name"].toString().trim('"') == IdentityBundle.NAME_NATIVE }
        assertEquals("SIGNED_FILE", nameField["origin"].toString().trim('"'))
        // Each value names its source; the claim is only as trusted as its weakest value, here an unsigned chip.
        assertEquals(listOf("bb", "cc", "dd"), (nameField["values"] as JsonArray).map { (it as kotlinx.serialization.json.JsonObject)["source"].toString().trim('"') })
        assertTrue("trustTier" !in nameField, nameField.toString())
        assertTrue("12345678" !in evidence.toString() && "A123456789" !in evidence.toString() && "300000001" !in evidence.toString(), "numbers never go into the evidence")
        assertEquals("none", evidence["weakestTier"].toString().trim('"'))

        val credential = buildJsonObject { put("evidence", JsonArray(listOf(evidence))) }
        val shown = DerivedEvidence.verify(credential, null, own = false, disclosed = mapOf(IdentityBundle.TRAVEL_PERMIT_NUMBER to JsonPrimitive("12345678")))
        assertEquals(5, shown.size, shown.toString())
        assertTrue(shown.all { it.type == IdentityBundle.EVIDENCE && it.check == Check.NOT_CHECKED })
        assertTrue("另有 2 份" in shown[0].detail, shown[0].detail)
        assertTrue("台灣居民來往大陸通行證號碼" in shown[1].title && "未簽署檔案" in shown[1].detail && "沒有受信任的簽章" in shown[1].detail, shown[1].toString())
        assertTrue("另有 2 份來源寫法相同" in shown[1].detail && "出入境記錄查詢結果" in shown[1].detail, shown[1].detail)
        assertTrue("持有人確認" in shown[2].detail, shown[2].detail)
        // The association gives the residence permit (not disclosed) and confirms the travel permit number.
        assertTrue("寫法相同，確認：台灣居民來往大陸通行證號碼" in shown[3].detail && "居住證" !in shown[3].detail, shown[3].detail)
        assertTrue("寫法相同，確認：台灣居民來往大陸通行證號碼" in shown[4].detail, shown[4].detail)
        val nameShown = DerivedEvidence.verify(credential, null, own = false, disclosed = mapOf(IdentityBundle.NAME_NATIVE to JsonArray(native.map { JsonPrimitive(it) })))
        assertTrue(nameShown.any { "姓名（本國文字）" in it.title && "共 3 個寫法" in it.detail && "第 1 個來自身分證自發卡（自然人憑證簽署）（已簽署檔案，T2）" in it.detail }, nameShown.toString())
    }

    @Test
    fun identityBundleTakesAnyDocument() = runBlocking<Unit> {
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("12.08.1974"))
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("民國 63年08月12日"))
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("1974年8月12日"))
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("0630812"))
        assertEquals(null, IdentityBundle.birthDateOf("Musterstadt"))

        val person = IdentityBundle.person(listOf("Anna Maria Eriksson"), "1974-08-12", listOf("L898902C3"))
        val passport = assertNotNull(IdentityBundle.fromChip("p", "Passport", "aa", foreignPassport(), null, currentYear = 2026))
        assertEquals("ERIKSSON ANNA MARIA", passport.claims.first { it.name == IdentityBundle.NAME_LATIN }.value)
        assertTrue(passport.claims.none { it.name == IdentityBundle.NAME_NATIVE }, "a name in Latin letters only has no native claim")
        // A residence document that is not signed, linked by the passport number it states.
        val residence = assertNotNull(IdentityBundle.fromClaims("r", "Residence", "bb", listOf(
            claim("Name", "Anna Maria Eriksson"), claim("Date of birth", "12.08.1974"),
            claim("Passport No.", "L898902C3"), claim("Issue date", "01.01.2030"),
        ), null))
        assertEquals("L898902C3", residence.claims.first { it.name == IdentityBundle.PASSPORT_NUMBER }.value, "a passport number is named by its label")
        assertTrue(residence.claims.none { it.value == "01.01.2030" })
        // A signed document chaining to a trusted anchor, with no number in common: its name and birth date link it.
        val signed = assertNotNull(IdentityBundle.fromClaims("s", "Tax residence", "cc", listOf(
            claim("Full name", "ERIKSSON, Anna Maria"), claim("Date of Birth", "1974-08-12"), claim("Personnummer", "740812-1234"),
        ), null)).copy(verdict = "VALID", trustTier = "T2")
        assertEquals(IdentityBundle.Origin.SIGNED_FILE, signed.origin)
        // The same name and birth date without a trusted signature link nothing; another name waits for the holder.
        val unsigned = assertNotNull(IdentityBundle.fromClaims("u", "Letter", "dd", listOf(
            claim("Name", "Anna Maria Eriksson"), claim("Date of birth", "1974-08-12"),
        ), null))
        assertEquals(IdentityBundle.Origin.UNSIGNED_FILE, unsigned.origin)
        val otherName = assertNotNull(IdentityBundle.fromClaims("o", "Certificate", "ee", listOf(
            claim("Name", "Anna Svensson"), claim("Date of birth", "1974-08-12"), claim("ID No.", "X9988776"),
        ), null)).copy(verdict = "VALID", trustTier = "T1")

        val links = IdentityBundle.link(person, listOf(passport, residence, signed, unsigned, otherName)).associateBy { it.source.id }
        assertEquals(IdentityBundle.PASSPORT_NUMBER, links.getValue("r").via)
        assertEquals(IdentityBundle.VIA_NAME, links.getValue("s").via)
        assertEquals(IdentityBundle.LinkStatus.NEEDS_CONFIRMATION, links.getValue("o").status)
        assertTrue("u" !in links)

        val merged = IdentityBundle.merge(emptyList(), links.values.toList())
        assertEquals("s", merged.sourceOf.getValue(IdentityBundle.NAME_LATIN).id, "the signed document comes first")
        // The zone's SURNAME GIVEN order and the residence document's Given Surname are one name, written once.
        assertEquals(listOf("ERIKSSON, Anna Maria"), IdentityBundle.valuesOf(merged.claims.first { it.name == IdentityBundle.NAME_LATIN }))
        assertTrue(merged.alsoFrom.getValue(IdentityBundle.NAME_LATIN).any { it.id == "r" })
        assertTrue(merged.conflicts.isEmpty(), merged.conflicts.toString())
        assertTrue(merged.sources.none { it.source.id == "o" })

        val evidence = assertNotNull(IdentityBundle.evidence(person, merged, setOf(IdentityBundle.NAME_LATIN, IdentityBundle.OTHER_ID_NUMBER), Instant.parse("2026-12-17T00:00:00Z")))
        assertTrue("L898902C3" !in evidence.toString() && "740812-1234" !in evidence.toString())
        assertEquals("T2", evidence["weakestTier"].toString().trim('"'), "only the signed document gives a kept claim")

        // Only travel permit numbers match with an issue count appended; other numbers must be equal.
        val eight = assertNotNull(IdentityBundle.fromClaims("e", "Card", "ff", listOf(claim("Name", "Anna Maria Eriksson"), claim("ID No.", "12345678")), null))
        val ten = assertNotNull(IdentityBundle.fromClaims("t", "Other", "gg", listOf(claim("Name", "Someone Else"), claim("ID No.", "1234567890")), null))
        assertTrue(IdentityBundle.link(eight, listOf(ten)).isEmpty())
        assertTrue(IdentityBundle.sameNumber("12345678", "1234567803", permits = true))
        assertTrue(!IdentityBundle.sameNumber("12345678", "1234567803"))

        // A failed check counts at T4 whatever the chain, and lowers the bundle's weakest tier.
        assertEquals("T4", IdentityBundle.effectiveTier("INVALID", "T2"))
        assertEquals("T3", IdentityBundle.effectiveTier("PARTIAL", "T2"))
        assertEquals("T2", IdentityBundle.effectiveTier("VALID", "T2"))
        assertEquals(null, IdentityBundle.effectiveTier("UNSIGNED", null))
        assertEquals("T4", IdentityBundle.weakestTier(listOf("T2", IdentityBundle.effectiveTier("INVALID", "T2"))))
    }

    @Test
    fun identityBundleTakesHeldCredentials() = runBlocking<Unit> {
        val person = IdentityBundle.person(listOf("Erika Mustermann"), "1964-08-12", emptyList())
        // A PID held in the wallet (made up), its issuer trusted at T2.
        val pid = assertNotNull(IdentityBundle.fromCredential("cred:pid", "PID", "aa", listOf(
            IdentityBundle.CredentialClaim(listOf("given_name"), "Erika", "Given name"),
            IdentityBundle.CredentialClaim(listOf("family_name"), "Mustermann", "Family name"),
            IdentityBundle.CredentialClaim(listOf("birth_date"), "1964-08-12", "Birth date"),
            IdentityBundle.CredentialClaim(listOf("nationalities"), "DE", "Nationalities"),
            IdentityBundle.CredentialClaim(listOf("document_number"), "T22000129", "Document number"),
        ), "VALID", "T2", 0))
        assertEquals(IdentityBundle.Origin.CREDENTIAL, pid.origin)
        assertTrue(pid.endorsed)
        val values = pid.claims.associate { it.name to it.value }
        assertEquals("Erika Mustermann", values[IdentityBundle.NAME_LATIN])
        assertEquals("1964-08-12", values[IdentityBundle.BIRTH_DATE])
        assertEquals("T22000129", values[IdentityBundle.OTHER_ID_NUMBER])
        // The Bonds national ID card's claim names, held as a credential.
        val bonds = assertNotNull(IdentityBundle.fromCredential("cred:id", "身分證", "bb", listOf(
            IdentityBundle.CredentialClaim(listOf("name"), "測試人員", "姓名"),
            IdentityBundle.CredentialClaim(listOf("unifiedNo"), "A123456789", "統一編號"),
            IdentityBundle.CredentialClaim(listOf("birthdate"), "民國 084年06月20日", "出生日期"),
        ), "VALID", "T2", 0))
        assertEquals("A123456789", bonds.claims.first { it.name == IdentityBundle.NATIONAL_ID_NUMBER }.value)
        assertEquals("1995-06-20", bonds.birthDate)
        // A Chinese name given as given_name and family_name is written family name first.
        val chinese = assertNotNull(IdentityBundle.fromCredential("cred:tw", "數位憑證", "dd", listOf(
            IdentityBundle.CredentialClaim(listOf("given_name"), "小明"), IdentityBundle.CredentialClaim(listOf("family_name"), "王"),
            IdentityBundle.CredentialClaim(listOf("birth_date"), "1995-06-20"),
        ), "VALID", "T2", 0))
        assertEquals("王小明", chinese.claims.first { it.name == IdentityBundle.NAME_NATIVE }.value)
        // A name nested in another object (a parent's) or a W3C credential's own title is not the holder's.
        val nested = assertNotNull(IdentityBundle.fromCredential("cred:w3c", "W3C", "ee", listOf(
            IdentityBundle.CredentialClaim(listOf("vc", "name"), "國民身分證"),
            IdentityBundle.CredentialClaim(listOf("vc", "credentialSubject", "name"), "林美華"),
            IdentityBundle.CredentialClaim(listOf("vc", "credentialSubject", "birthDate"), "1990-01-02"),
            IdentityBundle.CredentialClaim(listOf("vc", "credentialSubject", "parent", "name"), "林大同", "姓名"),
            IdentityBundle.CredentialClaim(listOf("vc", "credentialSubject", "parent", "idNumber"), "A100000001", "身分證統一編號"),
            IdentityBundle.CredentialClaim(listOf("vc", "credentialSubject", "idNumber"), "A223456781", "身分證統一編號"),
        ), "VALID", "T2", 0))
        assertEquals(listOf("林美華"), nested.claims.filter { it.name == IdentityBundle.NAME_NATIVE }.map { it.value })
        assertEquals(listOf("A223456781"), nested.claims.filter { it.name == IdentityBundle.NATIONAL_ID_NUMBER }.map { it.value })
        assertTrue("A100000001" !in nested.numbers)
        val parentOnly = IdentityBundle.fromCredential("cred:p", "W3C", "ff", listOf(
            IdentityBundle.CredentialClaim(listOf("parent", "name"), "林大同"), IdentityBundle.CredentialClaim(listOf("parent", "birth_date"), "1960-01-01"),
        ), "VALID", "T2", 0)
        assertEquals(null, parentOnly, "nested claims alone identify no holder")
        assertTrue(IdentityBundle.holderPath(listOf("nationalities", "0")))
        // National-character names: CJK joined family name first, any other given name first with a space.
        val ns = "org.iso.18013.5.1"
        val mdl = assertNotNull(IdentityBundle.fromCredential("cred:mdl", "mDL", "gg", listOf(
            IdentityBundle.CredentialClaim(listOf(ns, "family_name_national_character"), "Müller"),
            IdentityBundle.CredentialClaim(listOf(ns, "given_name_national_character"), "Anna"),
            IdentityBundle.CredentialClaim(listOf(ns, "birth_date"), "1990-03-04"),
        ), "VALID", "T2", 0))
        assertEquals("Anna Müller", mdl.claims.first { it.name == IdentityBundle.NAME_LATIN }.value)
        val twMdl = assertNotNull(IdentityBundle.fromCredential("cred:mdl2", "mDL", "hh", listOf(
            IdentityBundle.CredentialClaim(listOf(ns, "family_name_national_character"), "王"),
            IdentityBundle.CredentialClaim(listOf(ns, "given_name_national_character"), "小明"),
            IdentityBundle.CredentialClaim(listOf(ns, "birth_date"), "1995-06-20"),
        ), "VALID", "T2", 0))
        assertEquals("王小明", twMdl.claims.first { it.name == IdentityBundle.NAME_NATIVE }.value)
        // A revoked or expired credential counts at T4.
        val revoked = assertNotNull(IdentityBundle.fromCredential("cred:old", "PID", "cc", listOf(
            IdentityBundle.CredentialClaim(listOf("given_name"), "Erika"), IdentityBundle.CredentialClaim(listOf("family_name"), "Mustermann"),
            IdentityBundle.CredentialClaim(listOf("birth_date"), "1964-08-12"),
        ), "INVALID", "T2", 0))
        assertEquals("T4", revoked.trustTier)
        assertTrue(!revoked.strong)

        val links = IdentityBundle.link(person, listOf(pid, revoked)).associateBy { it.source.id }
        assertEquals(IdentityBundle.VIA_NAME, links.getValue("cred:pid").via, "a trusted credential links by name and birth date")
        assertTrue("cred:old" !in links, "a revoked credential is no trusted source")
        val merged = IdentityBundle.merge(emptyList(), links.values.toList())
        val evidence = assertNotNull(IdentityBundle.evidence(person, merged, setOf(IdentityBundle.NAME_LATIN), Instant.parse("2026-12-17T00:00:00Z")))
        val field = (evidence["fields"] as JsonArray).single() as kotlinx.serialization.json.JsonObject
        assertEquals("CREDENTIAL", field["origin"].toString().trim('"'))
        assertEquals("T2", field["trustTier"].toString().trim('"'))
        val shown = DerivedEvidence.verify(buildJsonObject { put("evidence", JsonArray(listOf(evidence))) }, null, own = true)
        assertTrue(shown.any { "已有憑證" in it.detail && "發行者信任等級 T2" in it.detail }, shown.toString())
    }

    @Test
    fun identityBundleNamesANumberAsTheTravelPermitItIs() {
        val person = IdentityBundle.person(listOf("測試人員"), "1995-06-20", listOf("A123456789"))
        val permitChip = assertNotNull(IdentityBundle.fromChip("c", "台胞證", "cc", permit(), null, currentYear = 2026))
        // A student certificate gives the permit number only as its document number.
        val student = assertNotNull(IdentityBundle.fromClaims("s", "在學證明", "dd", listOf(
            DerivedClaim("name", "测试人员", "姓名"), DerivedClaim("birthDate", "1995-06-20", "出生日期"), DerivedClaim("idNumber", "12345678", "證件號碼"),
        ), null))
        assertEquals("12345678", student.claims.first { it.name == IdentityBundle.OTHER_ID_NUMBER }.value)
        val links = IdentityBundle.link(person, listOf(permitChip, student), confirmed = setOf("c")).associateBy { it.source.id }
        val linked = links.getValue("s")
        assertEquals(IdentityBundle.TRAVEL_PERMIT_NUMBER, linked.via)
        assertEquals("12345678", linked.source.claims.first { it.name == IdentityBundle.TRAVEL_PERMIT_NUMBER }.value)
        assertTrue(linked.source.claims.none { it.name == IdentityBundle.OTHER_ID_NUMBER })
        val merged = IdentityBundle.merge(emptyList(), links.values.toList())
        assertTrue(merged.conflicts.none { it.name == IdentityBundle.OTHER_ID_NUMBER })
    }

    @Test
    fun identityBundleReadsOnlyTheHolderOfAHousehold() {
        val household = BondsHolderDerivedTest.HOUSEHOLD_BLOCKS
        val own = assertNotNull(IdentityBundle.fromText("h", "戶籍資料", "aa", household, null, listOf(HolderHint("B223456789", "測試持有人"))))
        assertEquals(setOf("B223456789"), own.numbers)
        assertEquals("測試持有人", own.claims.first { it.name == IdentityBundle.NAME_NATIVE }.value)
        assertEquals(null, IdentityBundle.fromText("h", "戶籍資料", "aa", household, null), "no holder to match, no source")
        assertEquals(null, IdentityBundle.fromText("h", "戶籍資料", "aa", household, null, listOf(HolderHint("C123456789", "他人"))))
    }

    @Test
    fun identityBundleKeepsEveryScript() {
        // A passport (made up) whose DG11 gives the name in Han characters, other names in Latin letters (SURNAME,
        // GIVEN as DG11 writes it) and in Cyrillic, and the place of birth in Latin letters; the zone gives the romanised name.
        val doc = c("300000002")
        val birth = c("950620")
        val expiry = c("350101")
        val optional = c("<".repeat(14))
        val line2 = doc + "TWN" + birth + "F" + expiry + optional
        val others = BerTlv.encode(0x02, byteArrayOf(2)) + BerTlv.encode(0x5F0F, "TEST<<JACK".encodeToByteArray()) + BerTlv.encode(0x5F0F, "Тест Джек".encodeToByteArray())
        val dg11 = BerTlv.encode(0x5F0E, "測試<<人員".encodeToByteArray()) + BerTlv.encode(0xA0, others) + BerTlv.encode(0x5F11, "TAIPEI CITY".encodeToByteArray())
        val passport = assertNotNull(IdentityBundle.fromChip("p", "Passport", "aa",
            chip("P<TWNCESHI<<REN<YUAN".padEnd(44, '<') + line2 + Mrz.checkDigit(doc + birth + expiry + optional), dg11), null, currentYear = 2026))
        val byName = passport.claims.groupBy({ it.name }, { it.value })
        assertEquals(listOf("測試人員", "Тест Джек"), byName[IdentityBundle.NAME_NATIVE])
        assertEquals(listOf("TEST, JACK", "CESHI REN YUAN"), byName[IdentityBundle.NAME_LATIN])
        assertEquals(listOf("TAIPEI CITY"), byName[IdentityBundle.PLACE_OF_BIRTH_LATIN])
        // A household record in Chinese and a letter in Korean, both linked by the passport number they state.
        val household = assertNotNull(IdentityBundle.fromClaims("h", "戶籍資料", "bb", listOf(
            claim("姓名", "測試人員"), claim("出生日期", "1995-06-20"), claim("出生地", "臺北市"), claim("護照號碼", "300000002"),
        ), null))
        val letter = assertNotNull(IdentityBundle.fromClaims("k", "Letter", "cc", listOf(
            claim("Name", "테스트"), claim("Date of birth", "1995-06-20"), claim("Passport No.", "300000002"),
        ), null))
        val person = IdentityBundle.person(listOf("測試人員", "CESHI REN YUAN"), "1995-06-20", listOf("300000002"))
        val merged = IdentityBundle.merge(emptyList(), IdentityBundle.link(person, listOf(passport, household, letter)))
        fun values(name: String) = IdentityBundle.valuesOf(merged.claims.first { it.name == name })
        // Nothing is dropped: each script keeps its spellings, the chip's first, and the place of birth in Han
        // characters and in Latin letters are no conflict.
        assertEquals(listOf("測試人員", "Тест Джек", "테스트"), values(IdentityBundle.NAME_NATIVE))
        assertEquals(listOf("TEST, JACK", "CESHI REN YUAN"), values(IdentityBundle.NAME_LATIN))
        assertEquals(listOf("臺北市"), values(IdentityBundle.PLACE_OF_BIRTH_NATIVE))
        assertEquals(listOf("TAIPEI CITY"), values(IdentityBundle.PLACE_OF_BIRTH_LATIN))
        assertTrue(merged.conflicts.isEmpty(), merged.conflicts.toString())
        assertEquals(listOf("h"), merged.alsoFrom.getValue(IdentityBundle.NAME_NATIVE).map { it.id }, "the household record gives the chip's Han name again")
        assertTrue(merged.claims.first { it.name == IdentityBundle.NAME_NATIVE }.element is JsonArray, "the credential carries an array")
        assertEquals(IdentityBundle.Script.HAN, IdentityBundle.scriptOf("測試人員"))
        assertEquals(IdentityBundle.Script.CYRILLIC, IdentityBundle.scriptOf("Тест Джек"))
        assertEquals(IdentityBundle.Script.HANGUL, IdentityBundle.scriptOf("테스트"))
        assertEquals(IdentityBundle.Script.KANA, IdentityBundle.scriptOf("山田 たろう"))
        assertTrue(IdentityBundle.isLatin("Anna Müller") && !IdentityBundle.isLatin("測試"))
        assertEquals(IdentityBundle.valueKey("台北市"), IdentityBundle.valueKey("臺北市"))
        assertEquals(IdentityBundle.valueKey("WANG, HSIAO-MING"), IdentityBundle.valueKey("Hsiao Ming Wang"))
        // The multi-value fields keep the risk of the fields they replace, also when asked by array element.
        assertEquals(diw.wallet.core.status.RiskLevel.MEDIUM, diw.wallet.core.credential.ClaimSensitivity.of(listOf(IdentityBundle.NAME_NATIVE, "0")))
        assertEquals(diw.wallet.core.status.RiskLevel.MEDIUM, diw.wallet.core.credential.ClaimSensitivity.of(IdentityBundle.NAME_LATIN))
        assertEquals(diw.wallet.core.status.RiskLevel.HIGH, diw.wallet.core.credential.ClaimSensitivity.of(IdentityBundle.PLACE_OF_BIRTH_NATIVE))
        assertEquals(diw.wallet.core.status.RiskLevel.HIGH, diw.wallet.core.credential.ClaimSensitivity.of(IdentityBundle.PLACE_OF_BIRTH_LATIN))
        // The evidence names the source of every value.
        val evidence = assertNotNull(IdentityBundle.evidence(person, merged, setOf(IdentityBundle.NAME_NATIVE, IdentityBundle.PLACE_OF_BIRTH_NATIVE), Instant.parse("2026-12-24T00:00:00Z")))
        val field = (evidence["fields"] as JsonArray).map { it as kotlinx.serialization.json.JsonObject }.first { it["name"].toString().trim('"') == IdentityBundle.NAME_NATIVE }
        assertEquals(listOf("aa", "aa", "cc"), (field["values"] as JsonArray).map { (it as kotlinx.serialization.json.JsonObject)["source"].toString().trim('"') })
        assertTrue("300000002" !in evidence.toString())
    }

    @Test
    fun identityBundleKeepsNumbersOfAnyState() {
        // All made up. A Swedish passport whose DG11 personal number is Sweden's national number, an expired old
        // passport of a second state, and a visa read from its chip.
        fun td3(code: String, state: String, doc: String, expiry: String, personal: String?): MrtdDump {
            val d = c(doc)
            val b = c("950620")
            val e = c(expiry)
            val o = c("<".repeat(14))
            val dg11 = personal?.let { BerTlv.encode(0x5F10, it.encodeToByteArray()) }
            return chip("$code<${state}ERIKSSON<<ANNA<MARIA".padEnd(44, '<') + d + state + b + "F" + e + o + Mrz.checkDigit(d + b + e + o), dg11)
        }
        val swedish = assertNotNull(IdentityBundle.fromChip("se", "Pass", "a1", td3("P", "SWE", "AA0000001", "330101", "199506209999"), null, currentYear = 2026))
        val old = assertNotNull(IdentityBundle.fromChip("fi", "Passi", "a2", td3("P", "FIN", "XP0000002", "200101", null), null, currentYear = 2026))
        val visa = assertNotNull(IdentityBundle.fromChip("v", "Visa", "a3", td3("V", "JPN", "VS0000003", "270101", null), null, currentYear = 2026))
        fun only(s: IdentityBundle.Source, name: String) = s.claims.single { it.name == name }.json as kotlinx.serialization.json.JsonObject
        fun str(o: kotlinx.serialization.json.JsonObject, k: String) = (o[k] as? JsonPrimitive)?.content
        val national = only(swedish, IdentityBundle.NATIONAL_ID_NUMBER)
        assertEquals(listOf("199506209999", "SE", IdentityBundle.SCHEME_ICAO_PERSONAL), listOf("number", "country", "scheme").map { str(national, it) })
        assertEquals(listOf("XP0000002", "FI", "2020-01-01", IdentityBundle.IDENTIFIES_DOCUMENT), listOf("number", "country", "validUntil", "identifies").map { str(only(old, IdentityBundle.PASSPORT_NUMBER), it) })
        assertEquals(listOf("VS0000003", "JP"), listOf("number", "country").map { str(only(visa, IdentityBundle.VISA_NUMBER), it) })

        // Documents read by their labels: a My Number and a Korean resident registration number only link; a US
        // Social Security number, a Taiwan health insurance card and a UK National Insurance number are social
        // insurance numbers; a mainland resident ID with a valid check character is the mainland's national number;
        // a Japanese residence card is a residence permit for foreign nationals.
        val letter = assertNotNull(IdentityBundle.fromClaims("l", "Letter", "b1", listOf(
            claim("Name", "ERIKSSON ANNA MARIA"), claim("Date of birth", "1995-06-20"), claim("Passport No.", "AA0000001"),
            claim("マイナンバー", "123456789012"), claim("주민등록번호", "9506202000000"), claim("SSN", "123-45-6789"),
            claim("健保卡號", "000012345678"), claim("National Insurance number", "QQ123456C"), claim("公民身份号码", "11010519491231002X"),
            claim("在留カード番号", "AB12345678CD"),
        ), null))
        val byName = letter.claims.groupBy({ it.name }, { it.value })
        assertEquals(setOf("123456789012", "9506202000000"), byName[IdentityBundle.LINK_ONLY_NUMBER].orEmpty().toSet())
        assertEquals(setOf("123456789", "000012345678", "QQ123456C"), byName[IdentityBundle.SOCIAL_INSURANCE_NUMBER].orEmpty().toSet())
        assertEquals(listOf("11010519491231002X"), byName[IdentityBundle.NATIONAL_ID_NUMBER])
        assertEquals(listOf("AB12345678CD"), byName[IdentityBundle.FOREIGN_RESIDENCE_PERMIT_NUMBER])
        // A number says whether it is the person's for life or changes with the card: the SSN is the person's, the
        // health insurance card number the card's; a mainland social security card's card number and number differ.
        fun identifies(name: String, number: String) = str(letter.claims.first { it.name == name && it.value == number }.json as kotlinx.serialization.json.JsonObject, "identifies")
        assertEquals(IdentityBundle.IDENTIFIES_PERSON, identifies(IdentityBundle.SOCIAL_INSURANCE_NUMBER, "123456789"))
        assertEquals(IdentityBundle.IDENTIFIES_DOCUMENT, identifies(IdentityBundle.SOCIAL_INSURANCE_NUMBER, "000012345678"))
        assertEquals(IdentityBundle.IDENTIFIES_PERSON, identifies(IdentityBundle.NATIONAL_ID_NUMBER, "11010519491231002X"))
        val card = assertNotNull(IdentityBundle.fromClaims("s", "社会保障卡", "b2", listOf(
            claim("姓名", "测试人员"), claim("出生日期", "1995-06-20"), claim("社会保障卡卡号", "A12345678"), claim("社会保障号码", "11010519491231002X"),
        ), null))
        assertEquals(listOf(IdentityBundle.SCHEME_CN_SOCIAL_CARD, IdentityBundle.SCHEME_CN_SOCIAL),
            card.claims.filter { it.name == IdentityBundle.SOCIAL_INSURANCE_NUMBER }.map { str(it.json as kotlinx.serialization.json.JsonObject, "scheme") })
        assertTrue(IdentityBundle.mainlandIdValid("11010519491231002X") && !IdentityBundle.mainlandIdValid("110105194912310021"))

        // A PID gives its personal administrative number with its issuing country; an mDL its licence with the state.
        val pid = assertNotNull(IdentityBundle.fromCredential("pid", "PID", "c1", listOf(
            IdentityBundle.CredentialClaim(listOf("given_name"), "Anna Maria"), IdentityBundle.CredentialClaim(listOf("family_name"), "Eriksson"),
            IdentityBundle.CredentialClaim(listOf("birth_date"), "1995-06-20"), IdentityBundle.CredentialClaim(listOf("issuing_country"), "SE"),
            IdentityBundle.CredentialClaim(listOf("personal_administrative_number"), "199506209999"),
        ), "VALID", "T2", 0))
        assertEquals("SE", str(only(pid, IdentityBundle.NATIONAL_ID_NUMBER), "country"))
        val mdl = assertNotNull(IdentityBundle.fromCredential("mdl", "mDL", "c2", listOf(
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "given_name"), "ANNA"), IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "family_name"), "ERIKSSON"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "birth_date"), "1995-06-20"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "document_number"), "D1234567"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "issuing_country"), "US"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "issuing_jurisdiction"), "US-CA"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "expiry_date"), "2031-06-20"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "driving_privileges"), "[]"),
        ), "VALID", "T2", 0))
        assertEquals(listOf("D1234567", "US", "US-CA", "2031-06-20"), listOf("number", "country", "jurisdiction", "validUntil").map { str(only(mdl, IdentityBundle.DRIVING_LICENCE_NUMBER), it) })

        // Naming an untyped number keeps every value of a claim with several, such as two social insurance numbers.
        val untyped = assertNotNull(IdentityBundle.fromClaims("u", "Form", "b3", listOf(
            claim("Name", "ERIKSSON ANNA MARIA"), claim("Date of birth", "1995-06-20"), claim("SSN", "123-45-6789"),
            claim("健保卡號", "000012345678"), claim("證件號碼", "AA0000001"),
        ), null))
        assertTrue(untyped.claims.any { it.name == IdentityBundle.OTHER_ID_NUMBER })
        val retyped = IdentityBundle.retype(swedish, listOf(IdentityBundle.Candidate(untyped, IdentityBundle.LinkStatus.LINKED, IdentityBundle.VIA_HOLDER))).single().source
        assertEquals(listOf("AA0000001"), retyped.claims.filter { it.name == IdentityBundle.PASSPORT_NUMBER }.map { it.value })
        assertEquals(2, retyped.claims.count { it.name == IdentityBundle.SOCIAL_INSURANCE_NUMBER })

        val person = IdentityBundle.person(listOf("ERIKSSON ANNA MARIA"), "1995-06-20", listOf("AA0000001"))
        val linked = IdentityBundle.link(person, listOf(swedish, old, visa, letter, pid, mdl))
        val merged = IdentityBundle.merge(emptyList(), linked)
        // Two passports of two states are both kept; nothing the law keeps out enters the credential.
        assertEquals(listOf("AA0000001", "XP0000002"), (merged.claims.first { it.name == IdentityBundle.PASSPORT_NUMBER }.json as JsonArray).map { str(it as kotlinx.serialization.json.JsonObject, "number") })
        assertTrue(merged.claims.none { it.name == IdentityBundle.LINK_ONLY_NUMBER } && "123456789012" !in merged.claims.toString())
        assertTrue(IdentityBundle.LINK_ONLY_NUMBER !in IdentityBundle.labels)
        assertEquals(listOf("199506209999", "11010519491231002X"), (merged.claims.first { it.name == IdentityBundle.NATIONAL_ID_NUMBER }.json as JsonArray).map { str(it as kotlinx.serialization.json.JsonObject, "number") })
        // Social insurance numbers and the expired passport start unticked; the holder can tick them in.
        val off = IdentityBundle.optInKeys(merged, today = "2026-12-25")
        val picked = IdentityBundle.pick(merged, off)
        assertTrue(picked.claims.none { it.name == IdentityBundle.SOCIAL_INSURANCE_NUMBER })
        val passports = picked.claims.first { it.name == IdentityBundle.PASSPORT_NUMBER }
        assertEquals(listOf("AA0000001"), (passports.json as JsonArray).map { str(it as kotlinx.serialization.json.JsonObject, "number") })
        assertEquals(listOf("se"), picked.valueSources.getValue(IdentityBundle.PASSPORT_NUMBER).map { it.id })
        val ssn = IdentityBundle.valueKeys(merged.claims.first { it.name == IdentityBundle.SOCIAL_INSURANCE_NUMBER }).first()
        assertEquals(1, (IdentityBundle.pick(merged, off - ssn).claims.first { it.name == IdentityBundle.SOCIAL_INSURANCE_NUMBER }.json as JsonArray).size)
        // The letter confirms the Swedish passport, which is kept; one that confirmed only a value left out is dropped.
        assertEquals(listOf("l"), picked.alsoFrom[IdentityBundle.PASSPORT_NUMBER].orEmpty().map { it.id })
        val onlyOld = IdentityBundle.pick(merged, off + IdentityBundle.valueKeys(passports).first())
        assertTrue(onlyOld.claims.none { it.name == IdentityBundle.PASSPORT_NUMBER } && IdentityBundle.PASSPORT_NUMBER !in onlyOld.alsoFrom)
        // The same number from two states is two documents, not one confirmed twice.
        fun licence(id: String, state: String) = assertNotNull(IdentityBundle.fromCredential(id, "mDL", id, listOf(
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "family_name"), "ERIKSSON"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "birth_date"), "1995-06-20"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "document_number"), "D1234567"),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "issuing_jurisdiction"), state),
            IdentityBundle.CredentialClaim(listOf("org.iso.18013.5.1", "driving_privileges"), "[]"),
        ), "VALID", "T2", 0))
        val two = IdentityBundle.merge(emptyList(), listOf(licence("ca", "US-CA"), licence("ny", "US-NY")).map { IdentityBundle.Candidate(it, IdentityBundle.LinkStatus.LINKED, IdentityBundle.VIA_HOLDER) })
        assertEquals(listOf("US-CA", "US-NY"), (two.claims.first { it.name == IdentityBundle.DRIVING_LICENCE_NUMBER }.json as JsonArray).map { str(it as kotlinx.serialization.json.JsonObject, "jurisdiction") })
        val licences = two.claims.first { it.name == IdentityBundle.DRIVING_LICENCE_NUMBER }
        val keys = IdentityBundle.valueKeys(licences)
        assertEquals(2, keys.toSet().size)
        val onlyNy = IdentityBundle.pick(two, setOf(keys.first())).claims.first { it.name == IdentityBundle.DRIVING_LICENCE_NUMBER }
        assertEquals(listOf("US-NY"), (onlyNy.json as JsonArray).map { str(it as kotlinx.serialization.json.JsonObject, "jurisdiction") })
        val evidence = assertNotNull(IdentityBundle.evidence(person, picked, setOf(IdentityBundle.PASSPORT_NUMBER, IdentityBundle.NATIONAL_ID_NUMBER), Instant.parse("2026-12-25T00:00:00Z")))
        assertTrue("AA0000001" !in evidence.toString() && "199506209999" !in evidence.toString())
        assertTrue("SE" in IdentityBundle.valuesOf(passports).single(), IdentityBundle.valuesOf(passports).toString())
        // Numbers and parts of them are as sensitive as the claim.
        for (n in listOf(IdentityBundle.NATIONAL_ID_NUMBER, IdentityBundle.SOCIAL_INSURANCE_NUMBER, IdentityBundle.DRIVING_LICENCE_NUMBER, IdentityBundle.VISA_NUMBER, IdentityBundle.FOREIGN_RESIDENCE_PERMIT_NUMBER)) {
            assertEquals(diw.wallet.core.status.RiskLevel.HIGH, diw.wallet.core.credential.ClaimSensitivity.of(listOf(n, "0", "number")), n)
        }
    }

    @Test
    fun derivedCredentialsAreNamedByTheirDocument() {
        // Travel documents by kind, issuing state and expiry, never by file name or number.
        assertEquals("電子護照（TWN，效期至 2035-01-01）", DerivedNames.travelDocument(passport(), 2026))
        assertEquals("台灣居民來往大陸通行證（CHN，效期至 2030-01-15）", DerivedNames.travelDocument(permit(), 2026))
        // Two records from the same office differ by the period they cover.
        assertEquals("中國大陸出入境記錄（2020-01-01 至 2030-04-01）", DerivedNames.document(record("12345678", "1995年06月20日"), null, null, null, null))
        assertTrue(DerivedNames.document(permitLink, null, null, null, null).startsWith("通行證與居住證關聯查詢結果"))
        // A MyData item keeps its item name with its period.
        assertEquals("綜合所得稅各類所得資料（113 年度）", DerivedNames.document(null, null, "MyData・綜合所得稅各類所得資料", "113 年度", 0))
        // Nothing to go by: the generic name with the day the file was added.
        assertEquals("文件衍生憑證（2026-12-24）", DerivedNames.document(null, null, null, null, Instant.parse("2026-12-24T01:00:00Z").epochSeconds))
    }

    /**
     * A household record (made up) printed as 個人戶籍資料 pages whose text layer gives the left column (統號 first, then
     * the parents' numbers) before the right column (姓名, the parents' names): father, mother, holder, sister.
     */
    private val personalPages = buildString {
        appendLine("現戶全戶戶籍資料")
        appendLine("戶號：A0000001")
        appendLine("戶籍地址：臺北市中正區測試里測試路1號")
        listOf(
            listOf("A100000001", "測試父親", "民國060年01月01日", "", "", "", "", "1.出生地臺灣省臺北市"),
            listOf("B200000001", "測試母親", "民國062年02月02日", "", "", "", "", "1.原姓名測試舊名特殊原因民國１０３年５月３０日第一次改名。"),
            listOf("A123456789", "測試持有人", "民國096年02月16日", "A100000001", "測試父親", "B200000001", "測試母親", "1.在臺北市測試醫院出生。2.原登記母姓名測試舊名因母改名民國１０３年５月３０日變更。"),
            listOf("B223456789", "測試妹妹", "民國099年03月03日", "A100000001", "測試父親", "B200000001", "測試母親", ""),
        ).forEachIndexed { i, p ->
            appendLine("個人戶籍資料")
            appendLine("統號：${p[0]}")
            appendLine("出生日期：${p[2]}")
            appendLine("父親統號：${p[3]}")
            appendLine("母親統號：${p[5]}")
            appendLine("稱謂：${if (i < 2) "戶長" else "子女"}")
            appendLine("姓名羅馬拼音：")
            appendLine("姓名：${p[1]}")
            appendLine("出生地：臺北市")
            appendLine("父親姓名：${p[4]}")
            appendLine("母親姓名：${p[6]}")
            appendLine("個人記事：")
            appendLine(p[7])
            appendLine("2026-12-08 01:11:12 第 ${i + 1}/4頁")
        }
    }

    @Test
    fun identityBundleReadsTheHolderBlockOfPersonalPages() {
        val holders = listOf(HolderHint("A123456789", null))
        val layout = MyDataParsers.householdLayout(personalPages)
        assertEquals(listOf("測試父親", "測試母親", "測試持有人", "測試妹妹"), layout.blocks.map { it.member.name })
        assertEquals(listOf("A100000001", "B200000001", "A123456789", "B223456789"), layout.blocks.map { it.member.idNumber })
        val own = assertNotNull(IdentityBundle.fromText("h", "戶籍資料", "aa", personalPages, null, holders))
        val values = own.claims.associate { it.name to it.value }
        assertEquals("測試持有人", values[IdentityBundle.NAME_NATIVE])
        assertEquals("2007-02-16", values[IdentityBundle.BIRTH_DATE])
        assertEquals("A123456789", values[IdentityBundle.NATIONAL_ID_NUMBER])
        assertEquals("臺北市", values[IdentityBundle.PLACE_OF_BIRTH_NATIVE])
        assertTrue(IdentityBundle.OTHER_ID_NUMBER !in values, "the parents' numbers are not the holder's")
        assertTrue(IdentityBundle.FORMER_NAME !in values, "the mother's former name is not the holder's")
        assertEquals(setOf("A123456789"), own.numbers)
        // The mother's block reads her former name from the notes.
        val mother = assertNotNull(IdentityBundle.fromText("h", "戶籍資料", "aa", personalPages, null, listOf(HolderHint("B200000001", null))))
        assertEquals("測試舊名", mother.claims.first { it.name == IdentityBundle.FORMER_NAME }.value)
        assertTrue(IdentityBundle.nameKeys("測試舊名").all { it in mother.names }, "a document under a former name still links")
        val father = assertNotNull(IdentityBundle.fromText("h", "戶籍資料", "aa", personalPages, null, listOf(HolderHint("A100000001", null))))
        assertEquals("臺北市", father.claims.first { it.name == IdentityBundle.PLACE_OF_BIRTH_NATIVE }.value)
    }
}
