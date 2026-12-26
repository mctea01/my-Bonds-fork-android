package diw.testservers

import diw.wallet.core.document.sign.DocumentSigning
import diw.wallet.core.document.sign.Pkcs12
import diw.wallet.core.document.sign.SignerKeyType
import diw.wallet.core.document.sign.SigningException
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.engines.RC2Engine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder
import org.bouncycastle.pkcs.bc.BcPKCS12MacCalculatorBuilder
import org.bouncycastle.pkcs.bc.BcPKCS12PBEOutputEncryptorBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS12SafeBagBuilder
import org.bouncycastle.pkcs.bc.BcPKCS12PBMac1CalculatorBuilder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.Date
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The common PKCS #12 reader, writer and software key signer against the JDK, Bouncy Castle and OpenSSL: files they
 * write (current PBES2 files, the legacy PKCS #12 PBE schemes, PBMAC1) open in the common reader and sign, and the
 * SM2 key files the common writer makes open in Bouncy Castle's KeyStore and in OpenSSL (the JDK has no SM2 curve).
 */
class Pkcs12InteropTest {
    private val bc = BouncyCastleProvider()
    private val password = "p12 secret"

    private fun keyPair(kind: String): KeyPair = when (kind) {
        "RSA" -> KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        else -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(kind)) }.generateKeyPair()
    }

    private fun certificate(pair: KeyPair, name: String, issuer: Pair<X500Name, PrivateKey>? = null): X509Certificate {
        val subject = X500Name("CN=$name")
        val alg = if (pair.private.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        val (issuerName, issuerKey) = issuer ?: (subject to pair.private)
        val signerAlg = if (issuerKey.algorithm == "RSA") "SHA256withRSA" else alg
        val builder = JcaX509v3CertificateBuilder(issuerName, BigInteger.valueOf(System.nanoTime()), Date(System.currentTimeMillis() - 60_000), Date(System.currentTimeMillis() + 86_400_000L), subject, pair.public)
        return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder(signerAlg).build(issuerKey)))
    }

    private fun jdkFile(pair: KeyPair, chain: List<X509Certificate>, type: String = "PKCS12", provider: java.security.Provider? = null): ByteArray {
        val ks = if (provider == null) KeyStore.getInstance(type) else KeyStore.getInstance(type, provider)
        ks.load(null, null)
        ks.setKeyEntry("key", pair.private, password.toCharArray(), chain.toTypedArray())
        return ByteArrayOutputStream().also { ks.store(it, password.toCharArray()) }.toByteArray()
    }

    private fun verify(cert: X509Certificate, algorithm: String, data: ByteArray, signature: ByteArray, pss: PSSParameterSpec? = null): Boolean =
        Signature.getInstance(algorithm).run {
            if (pss != null) setParameter(pss)
            initVerify(cert.publicKey); update(data); verify(signature)
        }

    @Test
    fun jdkFilesOpenAndSign() = runBlocking<Unit> {
        val data = "PKCS #12 test".encodeToByteArray()
        for (kind in listOf("RSA", "secp256r1", "secp384r1", "secp521r1")) {
            val ca = keyPair("RSA")
            val caCert = certificate(ca, "Test CA")
            val pair = keyPair(kind)
            val leaf = certificate(pair, "Signer $kind", X500Name("CN=Test CA") to ca.private)
            val p12 = jdkFile(pair, listOf(leaf, caCert))
            val read = Pkcs12.read(p12, password)
            assertEquals(2, read.chain.size, kind)
            assertContentEquals(leaf.encoded, read.chain[0], "$kind: signer certificate first")
            assertContentEquals(caCert.encoded, read.chain[1], kind)
            val signer = DocumentSigning.pkcs12Signer(p12, password)
            when (kind) {
                "RSA" -> {
                    assertEquals(SignerKeyType.RSA, signer.keyType)
                    assertTrue(verify(leaf, "SHA256withRSA", data, signer.sign(data)))
                    val pss = PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)
                    assertTrue(verify(leaf, "RSASSA-PSS", data, signer.signRsaPss(data)!!, pss))
                }
                "secp256r1" -> {
                    assertEquals(SignerKeyType.EC_P256, signer.keyType)
                    assertTrue(verify(leaf, "SHA256withECDSA", data, signer.sign(data)))
                    assertTrue(verify(leaf, "SHA256withECDSAinP1363Format", data, signer.signCose(-7, data)!!))
                }
                "secp384r1" -> {
                    assertEquals(SignerKeyType.EC_P384, signer.keyType)
                    assertFailsWith<SigningException> { signer.sign(data) }
                    assertTrue(verify(leaf, "SHA384withECDSAinP1363Format", data, signer.signCose(-35, data)!!))
                }
                else -> {
                    assertEquals(SignerKeyType.EC_P521, signer.keyType)
                    assertTrue(verify(leaf, "SHA512withECDSAinP1363Format", data, signer.signCose(-36, data)!!))
                }
            }
        }
    }

    @Test
    fun legacyAndPbmac1FilesOpen() = runBlocking<Unit> {
        val pair = keyPair("secp256r1")
        val cert = certificate(pair, "Legacy")
        val data = "legacy".encodeToByteArray()
        // Bouncy Castle's own KeyStore: triple DES keys, 40-bit RC2 certificates, an HMAC-SHA1 MAC.
        val bcFile = jdkFile(pair, listOf(cert), "PKCS12", bc)
        assertTrue(verify(cert, "SHA256withECDSA", data, Pkcs12.signer(bcFile, password).sign(data)), "BC KeyStore")

        val schemes = listOf(
            PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC to { CBCBlockCipher.newInstance(DESedeEngine()) },
            PKCSObjectIdentifiers.pbeWithSHAAnd2_KeyTripleDES_CBC to { CBCBlockCipher.newInstance(DESedeEngine()) },
            PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC to { CBCBlockCipher.newInstance(RC2Engine()) },
            PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC to { CBCBlockCipher.newInstance(RC2Engine()) },
        )
        for ((oid, engine) in schemes) {
            val encryptor = BcPKCS12PBEOutputEncryptorBuilder(oid, engine()).build(password.toCharArray())
            val keyBag = JcaPKCS12SafeBagBuilder(pair.private, encryptor).build()
            val certBag = JcaPKCS12SafeBagBuilder(cert).build()
            val pfx = PKCS12PfxPduBuilder().addData(keyBag).addEncryptedData(BcPKCS12PBEOutputEncryptorBuilder(oid, engine()).build(password.toCharArray()), certBag)
                .build(BcPKCS12MacCalculatorBuilder(), password.toCharArray()).encoded
            assertTrue(verify(cert, "SHA256withECDSA", data, Pkcs12.signer(pfx, password).sign(data)), "scheme $oid")
        }
        // An unencrypted key bag with a PBMAC1 MAC (RFC 9579).
        val plainKey = PKCS12SafeBagBuilder(org.bouncycastle.asn1.pkcs.PrivateKeyInfo.getInstance(pair.private.encoded)).build()
        val pbmac1 = PKCS12PfxPduBuilder().addData(plainKey).addData(JcaPKCS12SafeBagBuilder(cert).build())
            .build(BcPKCS12PBMac1CalculatorBuilder(pbmac1Params()), password.toCharArray()).encoded
        assertTrue(verify(cert, "SHA256withECDSA", data, Pkcs12.signer(pbmac1, password).sign(data)), "PBMAC1")
        assertFailsWith<SigningException> { Pkcs12.read(pbmac1, "wrong") }
    }

    /** PBKDF2-HMAC-SHA256 (32-byte key, 2048 iterations) and HMAC-SHA256, as RFC 9579 section 4 describes. */
    private fun pbmac1Params(): org.bouncycastle.asn1.pkcs.PBMAC1Params {
        val hmac = org.bouncycastle.asn1.x509.AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, org.bouncycastle.asn1.DERNull.INSTANCE)
        val kdf = org.bouncycastle.asn1.pkcs.PBKDF2Params(ByteArray(16) { it.toByte() }, 2048, 32, hmac)
        return org.bouncycastle.asn1.pkcs.PBMAC1Params(org.bouncycastle.asn1.x509.AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBKDF2, kdf), hmac)
    }

    /** ML-DSA key files (Bouncy Castle, seed form) open with the Rust library and sign COSE signatures that check. */
    @Test
    fun mlDsaFilesSignCose() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeTrue(diw.wallet.core.zk.native.ZkNative.ensureLoaded(), "native library not loaded")
        for ((name, cose) in listOf("ML-DSA-44" to -48, "ML-DSA-65" to -49, "ML-DSA-87" to -50)) {
            val pair = KeyPairGenerator.getInstance(name, bc).generateKeyPair()
            val subject = X500Name("CN=$name")
            val now = System.currentTimeMillis()
            val cert = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date(now - 60_000), Date(now + 86_400_000), subject, pair.public)
                    .build(JcaContentSignerBuilder(name).setProvider(bc).build(pair.private)),
            )
            val keyBag = JcaPKCS12SafeBagBuilder(pair.private, org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder(
                org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_aes256_CBC).setProvider(bc).build(password.toCharArray())).build()
            val pfx = PKCS12PfxPduBuilder().addData(keyBag).addData(JcaPKCS12SafeBagBuilder(cert).build())
                .build(BcPKCS12MacCalculatorBuilder(), password.toCharArray()).encoded
            val signer = Pkcs12.signer(pfx, password)
            assertEquals(SignerKeyType.valueOf(name.replace('-', '_')), signer.keyType)
            val data = "COSE to be signed".encodeToByteArray()
            val signature = signer.signCose(cose, data)!!
            assertTrue(Signature.getInstance(name, bc).run { initVerify(cert); update(data); verify(signature) }, name)
            assertEquals(null, signer.signCose(-7, data))
            assertFailsWith<SigningException> { signer.sign(data) }
        }
    }

    /** OpenSSL files whose key and certificates are encrypted with SM4-CBC (PBES2) open with the Rust library. */
    @Test
    fun sm4FilesOpen() = runBlocking<Unit> {
        org.junit.jupiter.api.Assumptions.assumeTrue(diw.wallet.core.zk.native.ZkNative.ensureLoaded(), "native library not loaded")
        val dir = kotlin.io.path.createTempDirectory("p12sm4").toFile()
        try {
            org.junit.jupiter.api.Assumptions.assumeTrue(openssl("version", dir = dir), "no openssl")
            val pair = keyPair("secp256r1")
            val cert = certificate(pair, "SM4")
            File(dir, "key.pem").writeText(pem("PRIVATE KEY", pair.private.encoded))
            File(dir, "cert.pem").writeText(pem("CERTIFICATE", cert.encoded))
            val made = openssl("pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-out", "sm4.p12",
                "-keypbe", "SM4-CBC", "-certpbe", "SM4-CBC", "-passout", "pass:$password", dir = dir)
            org.junit.jupiter.api.Assumptions.assumeTrue(made, "openssl without SM4")
            val p12 = File(dir, "sm4.p12").readBytes()
            assertTrue("2a811ccf55016802".hexToByteArray().let { oid -> p12.toList().windowed(oid.size).any { it == oid.toList() } }, "SM4-CBC in the file")
            val data = "sm4".encodeToByteArray()
            assertTrue(verify(cert, "SHA256withECDSA", data, Pkcs12.signer(p12, password).sign(data)))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun pem(type: String, der: ByteArray) =
        "-----BEGIN $type-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END $type-----\n"

    @Test
    fun wrongPasswordAndMissingKeyAreRefused() {
        val pair = keyPair("RSA")
        val p12 = jdkFile(pair, listOf(certificate(pair, "Refused")))
        assertFailsWith<SigningException> { Pkcs12.read(p12, "not it") }
        assertFailsWith<SigningException> { Pkcs12.read(byteArrayOf(1, 2, 3), password) }
        val certOnly = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("c", certificate(pair, "Only")) }
        val bytes = ByteArrayOutputStream().also { certOnly.store(it, password.toCharArray()) }.toByteArray()
        assertFailsWith<SigningException> { Pkcs12.read(bytes, password) }
    }

    @Test
    fun sm2FilesOpenInBouncyCastleAndOurSigner() = runBlocking<Unit> {
        val p12 = DocumentSigning.sm2Pkcs12("SM2, Test=1", password, 30)
        // Bouncy Castle: the key, the certificate, and an SM2 signature that checks.
        val ks = KeyStore.getInstance("PKCS12", bc).apply { load(ByteArrayInputStream(p12), password.toCharArray()) }
        val alias = ks.aliases().toList().single()
        val key = ks.getKey(alias, password.toCharArray()) as PrivateKey
        val cert = ks.getCertificate(alias) as X509Certificate
        cert.verify(cert.publicKey, bc)
        assertEquals("O=DIW MY WALLET self-issued SM2,CN=SM2  Test 1", cert.subjectX500Principal.name)
        assertEquals(listOf(true, true), cert.keyUsage.take(2))
        val data = "SM2 data".encodeToByteArray()
        val bcSig = Signature.getInstance("SM3withSM2", bc).run { initSign(key); update(data); sign() }
        assertTrue(Signature.getInstance("SM3withSM2", bc).run { initVerify(cert); update(data); verify(bcSig) })
        val ours = Pkcs12.signer(p12, password).sign(data)
        assertTrue(Signature.getInstance("SM3withSM2", bc).run { initVerify(cert); update(data); verify(ours) }, "common SM2 signature")
        // The JDK cannot read SM2 certificates (no such named curve), so the wrong-password check goes to Bouncy Castle too.
        assertFailsWith<Exception> { KeyStore.getInstance("PKCS12", bc).load(ByteArrayInputStream(p12), "wrong".toCharArray()) }
    }

    private fun openssl(vararg args: String, dir: File): Boolean = try {
        val p = ProcessBuilder(listOf("openssl") + args).directory(dir).redirectErrorStream(true).start()
        p.inputStream.readAllBytes()
        p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0
    } catch (_: Exception) {
        false
    }

    @Test
    fun openSslFilesOpenAndOurFilesOpenInOpenSsl() = runBlocking<Unit> {
        val dir = kotlin.io.path.createTempDirectory("p12").toFile()
        try {
            if (!openssl("version", dir = dir)) return@runBlocking
            val data = "openssl".encodeToByteArray()
            for (kind in listOf("RSA", "secp256r1")) {
                val pair = keyPair(kind)
                val cert = certificate(pair, "OpenSSL $kind")
                File(dir, "key.der").writeBytes(pair.private.encoded)
                File(dir, "cert.der").writeBytes(cert.encoded)
                assertTrue(openssl("pkey", "-inform", "DER", "-in", "key.der", "-out", "key.pem", dir = dir))
                assertTrue(openssl("x509", "-inform", "DER", "-in", "cert.der", "-out", "cert.pem", dir = dir))
                for (legacy in listOf(false, true)) {
                    val args = mutableListOf("pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-passout", "pass:$password", "-out", "out.p12")
                    if (legacy) args += "-legacy"
                    if (!openssl(*args.toTypedArray(), dir = dir)) continue
                    val signer = Pkcs12.signer(File(dir, "out.p12").readBytes(), password)
                    val alg = if (kind == "RSA") "SHA256withRSA" else "SHA256withECDSA"
                    assertTrue(verify(cert, alg, data, signer.sign(data)), "OpenSSL $kind legacy=$legacy")
                }
            }
            File(dir, "sm2.p12").writeBytes(Pkcs12.sm2("OpenSSL SM2", password, 10))
            assertTrue(openssl("pkcs12", "-in", "sm2.p12", "-passin", "pass:$password", "-nokeys", "-out", "sm2.pem", dir = dir), "OpenSSL reads the SM2 file")
            assertTrue(File(dir, "sm2.pem").readText().contains("BEGIN CERTIFICATE"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
