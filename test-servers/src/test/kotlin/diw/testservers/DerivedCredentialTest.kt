package diw.testservers

import diw.wallet.core.did.DidKeys
import diw.wallet.core.did.DidResolver
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.derived.DerivedClaim
import diw.wallet.core.profile.bonds.HolderHint
import diw.wallet.core.document.derived.DerivedCredentials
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

    @Test
    fun identityBundleGathersLinkedSources() = runBlocking<Unit> {
        val primary = assertNotNull(IdentityBundle.fromChip("p", "護照", "aa", passport(), null, primary = true, currentYear = 2026))
        assertEquals(mapOf(IdentityBundle.NATIONAL_ID_NUMBER to "A123456789"), primary.claims.associate { it.name to it.value })
        assertEquals("1995-06-20", primary.birthDate)
        val card = BondsNationalId.issue(NationalIdFields("A123456789", "測試人員", "民國 084年06月20日", "臺北市測試路1號"), key(), card)
        val nationalId = assertNotNull(IdentityBundle.fromNationalIdCard("n", "國民身分證資料", "bb", card, card.verify(resolver, ca = testCa), 0))
        assertTrue(nationalId.endorsed, "the citizen certificate chains to the test MOICA")
        val unchecked = assertNotNull(IdentityBundle.fromNationalIdCard("n2", "未查驗", "b2", card, null, 0))
        assertTrue(!unchecked.endorsed && !unchecked.strong)
        val permitChip = assertNotNull(IdentityBundle.fromChip("c", "台胞證", "cc", permit(), null, primary = false, currentYear = 2026))
        assertEquals("12345678", permitChip.claims.first { it.name == IdentityBundle.TRAVEL_PERMIT_NUMBER }.value)
        assertEquals("测试人员", permitChip.claims.first { it.name == IdentityBundle.NAME }.value)
        val link = assertNotNull(IdentityBundle.fromText("l", "關聯查詢", "dd", permitLink, null))
        assertTrue(IdentityBundle.nameKeys("测试人").all { it in link.names }, "a structured source links by name too")
        val mainland = assertNotNull(IdentityBundle.fromText("m", "出入境記錄", "ee", record("12345678", "1995年06月20日"), null))
        val other = assertNotNull(IdentityBundle.fromText("x", "別人的記錄", "ff", record("87654321", "1995年06月20日"), null))
        val wrongBirth = assertNotNull(IdentityBundle.fromText("w", "生日不同", "gg", record("12345678", "1990年01月02日"), null))
        val sources = listOf(nationalId, permitChip, link, mainland, other, wrongBirth)

        // Simplified and traditional characters differ, so the permit chip waits for the holder and nothing after it links.
        val first = IdentityBundle.link(primary, sources).associateBy { it.source.id }
        assertEquals(IdentityBundle.LinkStatus.LINKED, first.getValue("n").status)
        assertEquals(IdentityBundle.NATIONAL_ID_NUMBER, first.getValue("n").via)
        assertEquals(IdentityBundle.LinkStatus.NEEDS_CONFIRMATION, first.getValue("c").status)
        assertTrue("l" !in first && "m" !in first && "x" !in first)

        val linked = IdentityBundle.link(primary, sources, confirmed = setOf("c")).associateBy { it.source.id }
        assertEquals(IdentityBundle.VIA_HOLDER, linked.getValue("c").via)
        assertEquals(IdentityBundle.LinkStatus.LINKED, linked.getValue("l").status)
        assertEquals(listOf("c"), linked.getValue("l").path.map { it.id }, "the association links through the permit chip")
        // The record lists the permit with its issue count appended; the number it was queried with links it.
        assertEquals(IdentityBundle.LinkStatus.LINKED, linked.getValue("m").status)
        assertEquals(IdentityBundle.LinkStatus.BIRTH_DATE_DIFFERS, linked.getValue("w").status)
        assertTrue("x" !in linked)

        val chipClaims = TravelDocumentFields.claims(passport(), 2026)
        val merged = IdentityBundle.merge(chipClaims, listOf(IdentityBundle.Candidate(primary, IdentityBundle.LinkStatus.LINKED, null)) + linked.values)
        val values = merged.claims.associate { it.name to it.value }
        assertEquals("測試人員", values[IdentityBundle.NAME], "the national ID card comes first")
        assertEquals("臺北市測試路1號", values[IdentityBundle.HOUSEHOLD_ADDRESS])
        assertEquals("12345678", values[IdentityBundle.TRAVEL_PERMIT_NUMBER])
        assertEquals("830000199506200000", values[IdentityBundle.RESIDENCE_PERMIT_NUMBER])
        assertEquals("2030-01-15", values[IdentityBundle.TRAVEL_PERMIT_EXPIRY])
        assertEquals("n", merged.sourceOf.getValue(IdentityBundle.HOUSEHOLD_ADDRESS).id)
        assertTrue(merged.conflicts.any { it.name == IdentityBundle.NAME && it.other == "测试人员" })
        assertTrue(merged.claims.none { it.name in setOf("w", "x") })

        val now = Instant.parse("2026-12-17T00:00:00Z")
        val names = setOf(TravelDocumentFields.SURNAME, IdentityBundle.NAME, IdentityBundle.TRAVEL_PERMIT_NUMBER, IdentityBundle.RESIDENCE_PERMIT_NUMBER)
        val evidence = assertNotNull(IdentityBundle.evidence(primary, merged, names, now))
        val listed = (evidence["sources"] as JsonArray).map { (it as kotlinx.serialization.json.JsonObject)["kind"].toString().trim('"') }
        assertEquals(listOf("NATIONAL_ID", "TRAVEL_DOCUMENT", "PERMIT_LINK"), listed)
        val association = (evidence["sources"] as JsonArray).last() as kotlinx.serialization.json.JsonObject
        assertEquals(listOf("cc"), (association["linkedThrough"] as JsonArray).map { it.toString().trim('"') })
        assertTrue("12345678" !in evidence.toString() && "A123456789" !in evidence.toString(), "numbers never go into the evidence")
        assertEquals("none", evidence["weakestTier"].toString().trim('"'))

        val credential = buildJsonObject { put("evidence", JsonArray(listOf(evidence))) }
        val shown = DerivedEvidence.verify(credential, null, own = false, disclosed = mapOf(IdentityBundle.TRAVEL_PERMIT_NUMBER to JsonPrimitive("12345678")))
        assertEquals(2, shown.size, shown.toString())
        assertTrue(shown.all { it.type == IdentityBundle.EVIDENCE && it.check == Check.NOT_CHECKED })
        assertTrue("另有 2 份" in shown[0].detail, shown[0].detail)
        assertTrue("台灣居民來往大陸通行證號碼" in shown[1].detail && "持有人確認" in shown[1].detail, shown[1].detail)
    }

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
    fun identityBundleTakesAnyDocument() = runBlocking<Unit> {
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("12.08.1974"))
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("民國 63年08月12日"))
        assertEquals("1974-08-12", IdentityBundle.birthDateOf("1974年8月12日"))
        assertEquals(null, IdentityBundle.birthDateOf("Musterstadt"))

        val primary = assertNotNull(IdentityBundle.fromChip("p", "Passport", "aa", foreignPassport(), null, primary = true, currentYear = 2026))
        assertTrue(primary.claims.isEmpty())
        // A residence document that is not signed, linked by the passport number it states.
        val residence = assertNotNull(IdentityBundle.fromClaims("r", "Residence", "bb", listOf(
            claim("Name", "Anna Maria Eriksson"), claim("Date of birth", "12.08.1974"),
            claim("Passport No.", "L898902C3"), claim("Issue date", "01.01.2030"),
        ), null))
        assertEquals("L898902C3", residence.claims.first { it.name == IdentityBundle.OTHER_ID_NUMBER }.value)
        assertTrue(residence.claims.none { it.value == "01.01.2030" })
        // A signed document chaining to a trusted anchor, with no number in common: its name and birth date link it.
        val signed = assertNotNull(IdentityBundle.fromClaims("s", "Tax residence", "cc", listOf(
            claim("Full name", "ERIKSSON, Anna Maria"), claim("Date of Birth", "1974-08-12"), claim("Personnummer", "740812-1234"),
        ), null)).copy(verdict = "VALID", trustTier = "T2")
        // The same name and birth date without a trusted signature link nothing; another name waits for the holder.
        val unsigned = assertNotNull(IdentityBundle.fromClaims("u", "Letter", "dd", listOf(
            claim("Name", "Anna Maria Eriksson"), claim("Date of birth", "1974-08-12"),
        ), null))
        val otherName = assertNotNull(IdentityBundle.fromClaims("o", "Certificate", "ee", listOf(
            claim("Name", "Anna Svensson"), claim("Date of birth", "1974-08-12"), claim("ID No.", "X9988776"),
        ), null)).copy(verdict = "VALID", trustTier = "T1")

        val links = IdentityBundle.link(primary, listOf(residence, signed, unsigned, otherName)).associateBy { it.source.id }
        assertEquals(IdentityBundle.OTHER_ID_NUMBER, links.getValue("r").via)
        assertEquals(IdentityBundle.VIA_NAME, links.getValue("s").via)
        assertEquals(IdentityBundle.LinkStatus.NEEDS_CONFIRMATION, links.getValue("o").status)
        assertTrue("u" !in links)

        val merged = IdentityBundle.merge(emptyList(), links.values.toList())
        assertEquals("s", merged.sourceOf.getValue(IdentityBundle.NAME).id, "the signed document comes first")
        assertEquals("ERIKSSON, Anna Maria", merged.claims.first { it.name == IdentityBundle.NAME }.value)
        assertTrue(merged.conflicts.any { it.name == IdentityBundle.NAME && it.otherSource.id == "r" })
        assertTrue(merged.sources.none { it.source.id == "o" })

        val evidence = assertNotNull(IdentityBundle.evidence(primary, merged, setOf(IdentityBundle.NAME, IdentityBundle.OTHER_ID_NUMBER), Instant.parse("2026-12-17T00:00:00Z")))
        assertTrue("L898902C3" !in evidence.toString() && "740812-1234" !in evidence.toString())
        assertEquals("none", evidence["weakestTier"].toString().trim('"'), "the passport and the residence document are unchecked")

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

        // The file's own claims are merged first, as on the screen: a name the base gives is not credited to a source.
        val onScreen = IdentityBundle.merge(listOf(DerivedClaim(IdentityBundle.NAME, "Anna Maria Eriksson", "Name")), links.values.toList())
        assertTrue(IdentityBundle.NAME !in onScreen.sourceOf)
        assertTrue(onScreen.conflicts.any { it.name == IdentityBundle.NAME && it.otherSource.id == "s" })
    }

    @Test
    fun identityBundleReadsOnlyTheHolderOfAHousehold() {
        val household = BondsHolderDerivedTest.HOUSEHOLD_BLOCKS
        val own = assertNotNull(IdentityBundle.fromText("h", "戶籍資料", "aa", household, null, listOf(HolderHint("B223456789", "測試持有人"))))
        assertEquals(setOf("B223456789"), own.numbers)
        assertEquals("測試持有人", own.claims.first { it.name == IdentityBundle.NAME }.value)
        assertEquals(null, IdentityBundle.fromText("h", "戶籍資料", "aa", household, null), "no holder to match, no source")
        assertEquals(null, IdentityBundle.fromText("h", "戶籍資料", "aa", household, null, listOf(HolderHint("C123456789", "他人"))))
    }
}
