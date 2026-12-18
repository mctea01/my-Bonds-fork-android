package diw.testservers.pgp

import diw.wallet.core.document.pgp.OpenPgp
import diw.wallet.core.document.pgp.PgpEngine
import diw.wallet.core.document.pgp.PgpEngines
import diw.wallet.core.zk.native.NativePgpEngine
import diw.wallet.core.zk.native.ZkNative
import org.bouncycastle.bcpg.CompressionAlgorithmTags
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.ElGamalParameterSpec
import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPCompressedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPKdfParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPMarker
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.PGPV3SignatureGenerator
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The OpenPGP engines (rPGP in the native library, Bouncy Castle's bcpg on the JVM) behind the common OpenPGP code
 * (keys, signatures, encryption and decryption) checked against Bouncy Castle for every key type the wallet supports,
 * and against GnuPG when gpg is installed. Every test runs on bcpg alone and, when the library is built (CI builds it;
 * a local run with DIW_ZK_NATIVE=skip has none unless DIW_ZK_NATIVE_LIBRARY names one), on rPGP with bcpg behind it
 * for what rPGP reports as unsupported, as the wallet runs on Android and the desktop.
 */
class PortableOpenPgpTest {
    private val engines: List<PgpEngine> by lazy {
        val wanted = System.getProperty("diw.zkNative") == "require" || System.getenv("DIW_ZK_NATIVE_LIBRARY") != null ||
            ZkNative::class.java.getResource("/zk/native") != null
        if (wanted) assertTrue(ZkNative.ensureLoaded(), "the Rust library does not load: ${ZkNative.loadFailure}")
        val platform = assertNotNull(PgpEngines.platformEngine())
        listOfNotNull(PgpEngines.Chain(NativePgpEngine, platform).takeIf { wanted }, platform)
    }

    /** Runs [block] once with each engine alone; a failure names the engine. */
    private fun onEachEngine(block: (String) -> Unit) {
        for (e in engines) PgpEngines.withOnly(e) {
            try {
                block(e.name)
            } catch (t: Throwable) {
                throw AssertionError("engine ${e.name}: ${t.message}", t)
            }
        }
    }

    private val bc = BouncyCastleProvider()
    private val random = SecureRandom()
    private val created = Date((System.currentTimeMillis() / 1000 - 3600) * 1000)
    private val content = ("OpenPGP 共用程式交叉驗證\r\nline two\nline three\rend").toByteArray()

    private class Ring(val name: String, val pub: PGPPublicKeyRing, val sec: PGPSecretKeyRing)

    // RFC 3526 group 14 (2048-bit MODP), generator 2: fixed ElGamal parameters, as generating a safe prime is slow.
    private val modp2048 = BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
        16,
    )

    private fun ec(curve: String) = KeyPairGenerator.getInstance("EC", bc).apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
    private fun rsa(bits: Int) = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
    private fun named(alg: String) = KeyPairGenerator.getInstance(alg, bc).generateKeyPair()
    private fun ecdh(kp: KeyPair, hash: Int, sym: Int, version: Int = 4) =
        JcaPGPKeyPair(version, PublicKeyAlgorithmTags.ECDH, PGPKdfParameters(hash, sym), kp, created)

    private fun ring(name: String, primary: JcaPGPKeyPair, sub: JcaPGPKeyPair?, expiry: Long = 0, subExpiry: Long = 0): Ring {
        val calc = JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1)
        val hashed = PGPSignatureSubpacketGenerator().apply {
            setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA)
            if (expiry > 0) setKeyExpirationTime(false, expiry)
        }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, primary, "$name <test@example.org>", calc, hashed, null,
            JcaPGPContentSignerBuilder(primary.publicKey.algorithm, HashAlgorithmTags.SHA256).setProvider(bc), null,
        )
        sub?.let {
            val subHashed = PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE)
                if (subExpiry > 0) setKeyExpirationTime(false, subExpiry)
            }.generate()
            gen.addSubKey(it, subHashed, null)
        }
        return Ring(name, gen.generatePublicKeyRing(), gen.generateSecretKeyRing())
    }

    private val rings: List<Ring> by lazy {
        val elg = KeyPairGenerator.getInstance("ElGamal", bc).apply { initialize(ElGamalParameterSpec(modp2048, BigInteger.TWO)) }.generateKeyPair()
        val dsa = KeyPairGenerator.getInstance("DSA").apply { initialize(2048) }.generateKeyPair()
        val v6 = BcOpenPGPKeyGenerator(6, created).ed25519x25519Key("v6 <v6@example.org>").build().pgpSecretKeyRing
        listOf(
            ring("RSA", JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, rsa(2048), created), JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, rsa(2048), created), 86_400L * 400, 86_400L * 30),
            ring("DSA ElGamal", JcaPGPKeyPair(PublicKeyAlgorithmTags.DSA, dsa, created), JcaPGPKeyPair(PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, elg, created)),
            ring("P-256", JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, ec("secp256r1"), created), ecdh(ec("secp256r1"), HashAlgorithmTags.SHA256, SymmetricKeyAlgorithmTags.AES_128)),
            ring("P-384", JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, ec("secp384r1"), created), ecdh(ec("secp384r1"), HashAlgorithmTags.SHA384, SymmetricKeyAlgorithmTags.AES_192)),
            ring("P-521", JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, ec("secp521r1"), created), ecdh(ec("secp521r1"), HashAlgorithmTags.SHA512, SymmetricKeyAlgorithmTags.AES_256)),
            ring("brainpoolP256r1", JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, ec("brainpoolP256r1"), created), ecdh(ec("brainpoolP256r1"), HashAlgorithmTags.SHA256, SymmetricKeyAlgorithmTags.AES_128)),
            ring("brainpoolP512r1", JcaPGPKeyPair(PublicKeyAlgorithmTags.ECDSA, ec("brainpoolP512r1"), created), ecdh(ec("brainpoolP512r1"), HashAlgorithmTags.SHA512, SymmetricKeyAlgorithmTags.AES_256)),
            ring("Ed25519 legacy", JcaPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, named("Ed25519"), created), ecdh(named("X25519"), HashAlgorithmTags.SHA256, SymmetricKeyAlgorithmTags.AES_128)),
            ring("Ed25519 v4", JcaPGPKeyPair(4, PublicKeyAlgorithmTags.Ed25519, named("Ed25519"), created), JcaPGPKeyPair(4, PublicKeyAlgorithmTags.X25519, named("X25519"), created)),
            Ring("Ed25519 v6", PGPPublicKeyRing(v6.publicKeys.asSequence().toList()), v6),
        )
    }

    private fun hex(b: ByteArray) = OpenPgp.hex(b)

    @Test
    fun certificatesMatchBouncyCastle() = onEachEngine { engine ->
        for (r in rings) {
            val encoded = r.pub.encoded
            val (info, binary) = OpenPgp.certificates(encoded).single()
            val keys = r.pub.publicKeys.asSequence().toList()
            assertEquals(hex(keys[0].fingerprint), info.fingerprint, r.name)
            assertEquals(keys[0].version, info.version, r.name)
            assertEquals(keys[0].userIDs.asSequence().toList(), info.userIds, r.name)
            assertEquals(keys.drop(1).map { hex(it.fingerprint) }, info.subkeys.map { it.fingerprint }, r.name)
            for ((k, i) in keys.zip(listOf(info.primary) + info.subkeys)) {
                assertEquals(k.creationTime.time / 1000, i.created, r.name)
                // Bouncy Castle 1.87 does not read a v6 primary key's expiry from its direct-key signature (RFC 9580
                // 5.2.3.10); the common code does.
                val seconds = if (k.version == 6 && k.isMasterKey) {
                    k.getSignaturesOfType(PGPSignature.DIRECT_KEY).asSequence().mapNotNull { it.hashedSubPackets?.keyExpirationTime }.firstOrNull() ?: 0L
                } else k.validSeconds
                assertEquals(seconds.takeIf { it > 0 }?.let { k.creationTime.time / 1000 + it }, i.expires, r.name + " expiry")
                assertFalse(i.revoked, r.name)
            }
            assertTrue(info.canSign, r.name + " sign")
            assertTrue(info.canEncrypt, r.name + " encrypt")
            // The v6 generator adds a signing subkey next to the encryption subkey.
            if (keys[0].version == 6) assertTrue(info.subkeys.any { it.canEncrypt } && info.subkeys.any { it.canSign }, r.name)
            else assertTrue(info.subkeys.all { it.canEncrypt && !it.canSign }, r.name)
            // The re-encoded certificate is the same certificate for Bouncy Castle.
            val again = PGPPublicKeyRing(binary, org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator())
            assertEquals(keys.map { hex(it.fingerprint) }, again.publicKeys.asSequence().map { hex(it.fingerprint) }.toList(), r.name)
            assertEquals(keys.map { it.signatures.asSequence().count() }, again.publicKeys.asSequence().map { it.signatures.asSequence().count() }.toList(), r.name)
            assertEquals(keys.map { hex(it.publicKeyPacket.encodedContents) }, OpenPgp.keyBodies(binary).map { hex(it) }, r.name)
            // A secret key file gives the public part only.
            val fromSecret = OpenPgp.certificates(r.sec.encoded).single()
            assertTrue(fromSecret.first.hadSecret, r.name)
            assertEquals(info.copy(hadSecret = true), fromSecret.first, r.name)
        }
    }

    private fun sign(r: Ring, data: ByteArray, hash: Int, type: Int, v3: Boolean = false, subkey: Boolean = false): Pair<PGPPublicKey, ByteArray> {
        val secret = if (subkey) r.sec.secretKeys.asSequence().drop(1).first() else r.sec.secretKey
        val pub = secret.publicKey
        val priv = secret.extractPrivateKey(null)
        val builder = JcaPGPContentSignerBuilder(pub.algorithm, hash).setProvider(bc)
        val sig = if (v3) {
            PGPV3SignatureGenerator(builder).run { init(type, priv); update(data); generate() }
        } else {
            PGPSignatureGenerator(builder, pub).run { init(type, priv); update(data); generate() }
        }
        return pub to sig.encoded
    }

    @Test
    fun signaturesVerifyAsBouncyCastleMadeThem() = onEachEngine { engine ->
        val hashes = listOf(HashAlgorithmTags.SHA1, HashAlgorithmTags.SHA224, HashAlgorithmTags.SHA256, HashAlgorithmTags.SHA384, HashAlgorithmTags.SHA512)
        for (r in rings) {
            val primary = r.pub.publicKey
            val list = if (primary.algorithm == PublicKeyAlgorithmTags.Ed25519 && primary.version == 6) listOf(HashAlgorithmTags.SHA256, HashAlgorithmTags.SHA512)
            else if (primary.algorithm == PublicKeyAlgorithmTags.Ed25519 || primary.algorithm == PublicKeyAlgorithmTags.EDDSA_LEGACY) listOf(HashAlgorithmTags.SHA256, HashAlgorithmTags.SHA512)
            else hashes
            for (hash in list) for (type in listOf(PGPSignature.BINARY_DOCUMENT, PGPSignature.CANONICAL_TEXT_DOCUMENT)) {
                if (primary.algorithm == PublicKeyAlgorithmTags.DSA && hash == HashAlgorithmTags.SHA1) continue
                val (pub, sig) = sign(r, content, hash, type)
                val body = pub.publicKeyPacket.encodedContents
                assertTrue(OpenPgp.verifyDetached(body, content, sig), "${r.name} hash $hash type $type")
                assertTrue(OpenPgp.verifyDetached(body, content, OpenPgpArmorForTest.armor(sig)), "${r.name} armored")
                val tampered = content.copyOf().also { it[3] = (it[3] + 1).toByte() }
                assertFalse(OpenPgp.verifyDetached(body, tampered, sig), "${r.name} tampered")
            }
        }
        // Version 3 signatures (RSA and DSA), as old keys still carry.
        for (r in rings.filter { it.pub.publicKey.algorithm in setOf(PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.DSA) }) {
            val (pub, sig) = sign(r, content, HashAlgorithmTags.SHA256, PGPSignature.BINARY_DOCUMENT, v3 = true)
            assertEquals(3, parseVersion(sig), r.name)
            assertTrue(OpenPgp.verifyDetached(pub.publicKeyPacket.encodedContents, content, sig), r.name + " v3")
        }
        // A key of another ring never verifies.
        val (_, sig) = sign(rings[2], content, HashAlgorithmTags.SHA256, PGPSignature.BINARY_DOCUMENT)
        assertFalse(OpenPgp.verifyDetached(rings[3].pub.publicKey.publicKeyPacket.encodedContents, content, sig))
    }

    private fun parseVersion(packet: ByteArray): Int {
        val h = packet[0].toInt() and 0xFF
        val bodyStart = if (h and 0x40 != 0) {
            val l1 = packet[1].toInt() and 0xFF
            when { l1 < 192 -> 2; l1 < 224 -> 3; else -> 6 }
        } else when (h and 3) { 0 -> 2; 1 -> 3; else -> 5 }
        return packet[bodyStart].toInt()
    }

    private fun bcDecrypt(message: ByteArray, sec: PGPSecretKeyRing, name: String? = null): ByteArray {
        val f = BcPGPObjectFactory(PGPUtil.getDecoderStream(ByteArrayInputStream(message)))
        var o = f.nextObject()
        while (o is PGPMarker) o = f.nextObject()
        val list = o as PGPEncryptedDataList
        val enc = list.encryptedDataObjects.asSequence().filterIsInstance<PGPPublicKeyEncryptedData>().first { sec.getSecretKey(it.keyIdentifier) != null }
        val priv = sec.getSecretKey(enc.keyIdentifier).extractPrivateKey(null)
        val stream = enc.getDataStream(BcPublicKeyDataDecryptorFactory(priv))
        var inner = BcPGPObjectFactory(stream).nextObject()
        if (inner is PGPCompressedData) inner = BcPGPObjectFactory(inner.dataStream).nextObject()
        // A read loop: readBytes() sizes its buffer by available(), which Bouncy Castle overstates for SEIPD v2.
        val data = ByteArrayOutputStream().also { (inner as PGPLiteralData).inputStream.copyTo(it) }.toByteArray()
        if (name != null) assertEquals(name, (inner as PGPLiteralData).fileName)
        if (enc.isIntegrityProtected && !enc.isAEAD) assertTrue(enc.verify())
        return data
    }

    @Test
    fun encryptionDecryptsWithBouncyCastle() = onEachEngine { engine ->
        for (r in rings) {
            for (armor in listOf(false, true)) {
                for (data in listOf(ByteArray(0), content, ByteArray(200_000) { (it * 7).toByte() })) {
                    val message = OpenPgp.encrypt(data, "文件.txt", listOf(r.pub.encoded), armor)
                    val back = try {
                        bcDecrypt(message, r.sec, "文件.txt")
                    } catch (e: Throwable) {
                        throw AssertionError("${r.name} ${data.size} armor $armor: $e")
                    }
                    assertTrue(data.contentEquals(back), "${r.name} ${data.size} armor $armor")
                }
            }
        }
        // Several recipients in one message; each can decrypt.
        val two = OpenPgp.encrypt(content, "a.txt", listOf(rings[0].pub.encoded, rings[2].pub.encoded), false)
        assertContentEquals(content, bcDecrypt(two, rings[0].sec))
        assertContentEquals(content, bcDecrypt(two, rings[2].sec))
        // A v6 recipient makes the message SEIPD v2 with v6 PKESKs, which other v4 recipients read too.
        val mixed = OpenPgp.encrypt(content, "a.txt", listOf(rings.last().pub.encoded, rings[0].pub.encoded), false)
        assertContentEquals(content, bcDecrypt(mixed, rings.last().sec))
        assertContentEquals(content, bcDecrypt(mixed, rings[0].sec))
    }

    /**
     * rPGP alone handles every key here except its known gaps (ECDSA over brainpoolP512r1, ECDSA signatures over a hash
     * shorter than the curve's field, which RFC 9580 forbids and the rings below make with SHA-256 for P-384 and P-521,
     * and ElGamal encryption), so the chain only falls back to bcpg for those.
     */
    @Test
    fun rpgpAloneCoversAllButItsKnownGaps() {
        if (engines.size < 2) return
        PgpEngines.withOnly(NativePgpEngine) {
            for (r in rings) {
                val unsupportedCurve = r.name == "brainpoolP512r1"
                val shortHash = r.name == "P-384" || r.name == "P-521"
                val elgamal = r.pub.publicKeys.asSequence().any { it.algorithm == PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT }
                val complete = !unsupportedCurve && !shortHash
                assertEquals(complete, NativePgpEngine.certificates(r.pub.encoded).single().complete, r.name)
                if (!unsupportedCurve) {
                    val (pub, sig) = sign(r, content, HashAlgorithmTags.SHA512, PGPSignature.BINARY_DOCUMENT)
                    assertEquals(true, NativePgpEngine.verifyKeyBody(pub.publicKeyPacket.encodedContents, content, sig), r.name)
                }
                if (complete && !elgamal) {
                    val message = OpenPgp.encrypt(content, "文件.txt", listOf(r.pub.encoded), false)
                    assertContentEquals(content, bcDecrypt(message, r.sec, "文件.txt"), r.name)
                }
            }
        }
    }

    /** Bouncy Castle encrypts; its session key (recovered with the secret key) decrypts in the common code. */
    private fun bcEncrypt(
        data: ByteArray, r: Ring, sym: Int, aead: Int? = null, v5: Boolean = false, compression: Int = CompressionAlgorithmTags.UNCOMPRESSED,
    ): Pair<ByteArray, Pair<Int, ByteArray>> {
        val builder = BcPGPDataEncryptorBuilder(sym).setWithIntegrityPacket(true).setSecureRandom(random)
        if (aead != null) {
            builder.setWithAEAD(aead, 6)
            if (v5) builder.setUseV5AEAD() else builder.setUseV6AEAD()
        }
        val gen = PGPEncryptedDataGenerator(builder)
        val key = r.pub.publicKeys.asSequence().first { it.isEncryptionKey && !it.isMasterKey }
        gen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key))
        val out = ByteArrayOutputStream()
        val enc = gen.open(out, ByteArray(1 shl 12))
        val comp = PGPCompressedDataGenerator(compression)
        val target = if (compression == CompressionAlgorithmTags.UNCOMPRESSED) enc else comp.open(enc)
        PGPLiteralDataGenerator().open(target, PGPLiteralData.BINARY, "名稱.bin", data.size.toLong(), created).use { it.write(data) }
        if (compression != CompressionAlgorithmTags.UNCOMPRESSED) comp.close()
        enc.close()
        val message = out.toByteArray()
        val f = BcPGPObjectFactory(ByteArrayInputStream(message))
        val list = f.nextObject() as PGPEncryptedDataList
        val pk = list.encryptedDataObjects.asSequence().filterIsInstance<PGPPublicKeyEncryptedData>().first()
        val session = pk.getSessionKey(BcPublicKeyDataDecryptorFactory(r.sec.getSecretKey(pk.keyIdentifier).extractPrivateKey(null)))
        return message to (session.algorithm to session.key)
    }

    @Test
    fun decryptsWhatBouncyCastleEncrypts() = onEachEngine { engine ->
        val r = rings[2]
        val data = ByteArray(300_000) { (it % 251).toByte() }
        for (sym in listOf(SymmetricKeyAlgorithmTags.AES_128, SymmetricKeyAlgorithmTags.AES_192, SymmetricKeyAlgorithmTags.AES_256, SymmetricKeyAlgorithmTags.TRIPLE_DES)) {
            val (m, s) = bcEncrypt(data, r, sym)
            val plain = OpenPgp.decrypt(m, s.first, s.second)
            assertContentEquals(data, plain.data, "SEIPD v1 $sym")
            assertEquals("名稱.bin", plain.fileName)
        }
        for (aead in listOf(AEADAlgorithmTags.EAX, AEADAlgorithmTags.OCB, AEADAlgorithmTags.GCM)) {
            val (m, s) = bcEncrypt(data, r, SymmetricKeyAlgorithmTags.AES_256, aead)
            assertContentEquals(data, OpenPgp.decrypt(m, 0, s.second).data, "SEIPD v2 AEAD $aead")
        }
        for (aead in listOf(AEADAlgorithmTags.EAX, AEADAlgorithmTags.OCB)) {
            val (m, s) = bcEncrypt(data, r, SymmetricKeyAlgorithmTags.AES_128, aead, v5 = true)
            assertContentEquals(data, OpenPgp.decrypt(m, s.first, s.second).data, "LibrePGP AEAD $aead")
        }
        for (c in listOf(CompressionAlgorithmTags.ZIP, CompressionAlgorithmTags.ZLIB, CompressionAlgorithmTags.BZIP2)) {
            val (m, s) = bcEncrypt(data, r, SymmetricKeyAlgorithmTags.AES_256, compression = c)
            assertContentEquals(data, OpenPgp.decrypt(m, s.first, s.second).data, "compression $c")
        }
        // A wrong key or a flipped bit fails the integrity check instead of returning data.
        val (m, s) = bcEncrypt(data, r, SymmetricKeyAlgorithmTags.AES_256)
        val flipped = m.copyOf().also { it[it.size - 40] = (it[it.size - 40].toInt() xor 1).toByte() }
        assertTrue(runCatching { OpenPgp.decrypt(flipped, s.first, s.second) }.isFailure)
        assertTrue(runCatching { OpenPgp.decrypt(m, s.first, ByteArray(32)) }.isFailure)
        val (m2, s2) = bcEncrypt(data, r, SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB)
        val flipped2 = m2.copyOf().also { it[it.size - 40] = (it[it.size - 40].toInt() xor 1).toByte() }
        assertTrue(runCatching { OpenPgp.decrypt(flipped2, 0, s2.second) }.isFailure)
    }

    @Test
    fun mergeKeepsEverySignatureAsBouncyCastleJoins() = onEachEngine { engine ->
        val r = rings[0]
        val primary = r.sec.secretKey
        val gen = PGPSignatureGenerator(JcaPGPContentSignerBuilder(primary.publicKey.algorithm, HashAlgorithmTags.SHA256).setProvider(bc), primary.publicKey)
        gen.init(PGPSignature.SUBKEY_REVOCATION, primary.extractPrivateKey(null))
        val sub = r.pub.publicKeys.asSequence().drop(1).first()
        val revoked = PGPPublicKeyRing.insertPublicKey(r.pub, PGPPublicKey.addCertification(sub, gen.generateCertification(r.pub.publicKey, sub)))
        val merged = OpenPgp.merge(r.pub.encoded, revoked.encoded)
        val joined = PGPPublicKeyRing.join(r.pub, revoked)
        val ours = PGPPublicKeyRing(merged, org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator())
        assertEquals(
            joined.publicKeys.asSequence().map { k -> k.signatures.asSequence().map { hex(it.encoded) }.toSet() }.toList(),
            ours.publicKeys.asSequence().map { k -> k.signatures.asSequence().map { hex(it.encoded) }.toSet() }.toList(),
        )
        val info = OpenPgp.certificates(merged).single().first
        assertTrue(info.subkeys.single().revoked)
        assertFalse(info.canEncrypt)
        assertTrue(runCatching { OpenPgp.encrypt(content, "x", listOf(merged), false) }.isFailure)
        assertTrue(runCatching { OpenPgp.merge(r.pub.encoded, rings[1].pub.encoded) }.isFailure)
    }

    // ---------------------------------------------------------------- GnuPG (skipped without gpg)

    private fun gpgHome(): File? {
        if (runCatching { ProcessBuilder("gpg", "--version").start().waitFor() }.getOrNull() != 0) return null
        return kotlin.io.path.createTempDirectory("diw-gpg").toFile()
    }

    private fun gpg(home: File, vararg args: String): String {
        val p = ProcessBuilder(listOf("gpg", "--homedir", home.path, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", "--trust-model", "always") + args)
            .redirectErrorStream(true).start()
        val out = p.inputStream.readBytes().decodeToString()
        assertTrue(p.waitFor(120, TimeUnit.SECONDS))
        assertEquals(0, p.exitValue(), out)
        return out
    }

    @Test
    fun gnupgKeysMessagesAndSignatures() = onEachEngine { engine ->
        val home = gpgHome() ?: return@onEachEngine
        try {
            val specs = listOf("rsa3072" to "rsa3072", "ed25519" to "cv25519", "nistp384" to "nistp384", "brainpoolP256r1" to "brainpoolP256r1")
            val input = File(home, "in.txt").apply { writeBytes(content) }
            for ((sign, enc) in specs) {
                val uid = "GnuPG $sign <$sign@example.org>"
                gpg(home, "--quick-gen-key", uid, sign, "sign,cert", "2y")
                val fpr = Regex("fpr:+([0-9A-F]{40}):").find(gpg(home, "--with-colons", "--list-keys", uid))!!.groupValues[1]
                gpg(home, "--quick-add-key", fpr, enc, "encr", "1y")
                val cert = File(home, "$sign.asc").also { gpg(home, "--armor", "--output", it.path, "--export", fpr) }.readBytes()
                val (info, binary) = OpenPgp.certificates(cert).single()
                assertEquals(fpr, info.fingerprint, sign)
                assertTrue(info.canSign && info.canEncrypt, sign)
                assertNotNull(info.primary.expires, sign)
                assertNotNull(info.subkeys.single().expires, sign)

                // gpg encrypts (its defaults, then OCB, then bzip2); its session key decrypts here.
                for (extra in listOf(emptyList(), listOf("--force-ocb"), listOf("--compress-algo", "bzip2"))) {
                    val out = File(home, "msg.gpg")
                    gpg(home, *(extra + listOf("--recipient", fpr, "--output", out.path, "--encrypt", input.path)).toTypedArray())
                    val shown = gpg(home, "--show-session-key", "--output", File(home, "dec.txt").path, "--decrypt", out.path)
                    val (alg, key) = Regex("session key: '([0-9]+)(?:\\.[0-9]+)?:([0-9A-F]+)'").find(shown)!!.destructured
                    val plain = OpenPgp.decrypt(out.readBytes(), alg.toInt(), DiwHex.unhex(key))
                    assertContentEquals(content, plain.data, "$sign $extra")
                }
                // The common code encrypts; gpg decrypts.
                val mine = File(home, "mine.gpg").apply { writeBytes(OpenPgp.encrypt(content, "in.txt", listOf(binary), true)) }
                val decrypted = File(home, "mine.txt")
                gpg(home, "--output", decrypted.path, "--decrypt", mine.path)
                assertContentEquals(content, decrypted.readBytes(), sign)

                // gpg signs (binary and text) with the primary key; the signature verifies here.
                val keyBody = OpenPgp.keyBodies(binary).first()
                for (mode in listOf("--detach-sign", "--textmode")) {
                    val sig = File(home, "in.sig")
                    val args = if (mode == "--textmode") listOf("--textmode", "--detach-sign") else listOf("--detach-sign")
                    gpg(home, *(args + listOf("--local-user", fpr, "--output", sig.path, input.path)).toTypedArray())
                    assertTrue(OpenPgp.verifyDetached(keyBody, content, sig.readBytes()), "$sign $mode")
                }
                // A message gpg signed and compressed gives its literal data and signature.
                val signed = File(home, "signed.gpg")
                gpg(home, "--local-user", fpr, "--output", signed.path, "--sign", input.path)
                val literal = assertNotNull(OpenPgp.literal(signed.readBytes()))
                assertContentEquals(content, literal.data)
                assertTrue(OpenPgp.verifyDetached(keyBody, content, assertNotNull(literal.detachedSignature)), sign)
            }
        } finally {
            home.deleteRecursively()
        }
    }

    @Test
    fun degenerateDsaKeysVerifyNothing() = onEachEngine { engine ->
        // With g = 1 or y = 1 (or y = p - 1), r = s = 1 would verify for any data; Bouncy Castle refuses such keys.
        val params = (KeyPairGenerator.getInstance("DSA").apply { initialize(2048) }.generateKeyPair().public as java.security.interfaces.DSAPublicKey).params
        fun mpi(v: BigInteger): ByteArray {
            val raw = v.toByteArray().dropWhile { it == 0.toByte() }.toByteArray().let { if (it.isEmpty()) byteArrayOf(0) else it }
            val bits = v.bitLength()
            return byteArrayOf((bits ushr 8).toByte(), bits.toByte()) + raw
        }
        val created = byteArrayOf(0x60, 0, 0, 0)
        // A v4 binary signature (type 0) with a hashed creation time, SHA-256, r = s = 1.
        val sigBody = byteArrayOf(4, 0, 17, 8, 0, 6, 5, 2) + created + byteArrayOf(0, 0, 0x12, 0x34) + mpi(BigInteger.ONE) + mpi(BigInteger.ONE)
        val sig = byteArrayOf(0xC2.toByte(), sigBody.size.toByte()) + sigBody
        val pm1 = params.p - BigInteger.ONE
        val cases = listOf(BigInteger.ONE to BigInteger.ONE, params.g to BigInteger.ONE, BigInteger.ONE to params.g, params.g to pm1)
        for ((g, y) in cases) {
            val key = byteArrayOf(4) + created + byteArrayOf(17) + mpi(params.p) + mpi(params.q) + mpi(g) + mpi(y)
            for (data in listOf("a".encodeToByteArray(), "another document".encodeToByteArray())) {
                assertFalse(OpenPgp.verifyDetached(key, data, sig), "g=${g.bitLength()} bits, y=${y.bitLength()} bits")
            }
            val bcRefuses = runCatching {
                org.bouncycastle.crypto.params.DSAPublicKeyParameters(y, org.bouncycastle.crypto.params.DSAParameters(params.p, params.q, g))
            }.isFailure
            if (y == BigInteger.ONE || y == pm1) assertTrue(bcRefuses, "Bouncy Castle accepts y")
        }
    }
}

private object DiwHex {
    fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

private object OpenPgpArmorForTest {
    fun armor(b: ByteArray): ByteArray = diw.wallet.core.document.pgp.OpenPgpPackets.armor("SIGNATURE", b).encodeToByteArray()
}
