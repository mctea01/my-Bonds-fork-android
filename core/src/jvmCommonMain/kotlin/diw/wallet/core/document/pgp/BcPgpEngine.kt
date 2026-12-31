package diw.wallet.core.document.pgp

import org.bouncycastle.bcpg.AEADAlgorithmTags
import org.bouncycastle.bcpg.BCPGInputStream
import org.bouncycastle.bcpg.ECPublicBCPGKey
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.RevocationReason
import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPMarker
import org.bouncycastle.openpgp.PGPOnePassSignatureList
import org.bouncycastle.openpgp.PGPPBEEncryptedData
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSessionKey
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureList
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.SecureRandom
import java.util.Date

/**
 * The OpenPGP engine of the JVM when the native library (rPGP) is not loaded: Bouncy Castle's bcpg, a maintained
 * library. It reports the same facts as the native engine; every signature it reports as binding, flagging,
 * expiring or revoking a key has been verified.
 */
internal object BcPgpEngine : PgpEngine {
    override val name = "bcpg"

    private val calculator = BcKeyFingerprintCalculator()
    private val verifier = BcPGPContentVerifierBuilderProvider()

    private fun factory(data: ByteArray) = BcPGPObjectFactory(PGPUtil.getDecoderStream(ByteArrayInputStream(data)))

    private fun objects(f: BcPGPObjectFactory): Sequence<Any> = generateSequence { runCatching { f.nextObject() }.getOrNull() }

    private fun keyId(id: Long): ByteArray = ByteArray(8) { (id ushr (56 - 8 * it)).toByte() }

    // ---------------------------------------------------------------- signatures

    private fun issuerFingerprints(s: PGPSignature): List<ByteArray> =
        listOfNotNull(s.hashedSubPackets?.issuerFingerprint, s.unhashedSubPackets?.issuerFingerprint).map { it.fingerprint }.distinctBy { it.toList() }

    private fun issuerKeyIds(s: PGPSignature): List<ByteArray> = if (s.keyID != 0L) listOf(keyId(s.keyID)) else emptyList()

    private fun issuedBy(s: PGPSignature, key: PGPPublicKey): Boolean {
        val fprs = issuerFingerprints(s)
        return if (fprs.isNotEmpty()) fprs.any { it.contentEquals(key.fingerprint) } else s.keyID == key.keyID
    }

    private fun sigFacts(s: PGPSignature): PgpSigFacts = PgpSigFacts(
        packet = s.encoded,
        version = s.version,
        type = s.signatureType,
        created = s.creationTime.time / 1000,
        expiration = s.hashedSubPackets?.signatureExpirationTime ?: 0L,
        hashAlgorithm = s.hashAlgorithm,
        keyAlgorithm = s.keyAlgorithm,
        issuerFingerprints = issuerFingerprints(s),
        issuerKeyIds = issuerKeyIds(s),
    )

    private fun flags(s: PGPSignature): Int = s.hashedSubPackets?.keyFlags ?: 0

    /** Key expiration in seconds of a signature that carries the subpacket (0 for "never"), null without it. */
    private fun keyExpiration(s: PGPSignature): Long? =
        s.hashedSubPackets?.takeIf { it.hasSubpacket(org.bouncycastle.bcpg.SignatureSubpacketTags.KEY_EXPIRE_TIME) }?.keyExpirationTime

    private fun checks(block: () -> Boolean): Boolean = runCatching(block).getOrDefault(false)

    // ---------------------------------------------------------------- certificates

    private class Ring(val ring: PGPPublicKeyRing, val hadSecret: Boolean) {
        val master: PGPPublicKey = ring.publicKey
        val keys: List<PGPPublicKey> = ring.publicKeys.asSequence().toList()
        val rawIds: List<ByteArray> = master.rawUserIDs.asSequence().toList()
    }

    private fun verifyUser(s: PGPSignature, rawId: ByteArray, signee: PGPPublicKey, signer: PGPPublicKey): Boolean = checks {
        s.init(verifier, signer)
        s.verifyCertification(rawId, signee)
    }

    private fun selfCertifications(r: Ring): List<PGPSignature> = r.rawIds.flatMap { id ->
        r.master.getSignaturesForID(id).asSequence().filter { s ->
            s.signatureType in 0x10..0x13 && issuedBy(s, r.master) && verifyUser(s, id, r.master, r.master)
        }.toList()
    }

    private fun directKeySigs(r: Ring): List<PGPSignature> =
        r.master.getSignaturesOfType(PGPSignature.DIRECT_KEY).asSequence().filter { s ->
            issuedBy(s, r.master) && checks { s.init(verifier, r.master); s.verifyCertification(r.master) }
        }.toList()

    private fun bindings(r: Ring, sub: PGPPublicKey): List<PGPSignature> =
        sub.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence().filter { s ->
            checks { s.init(verifier, r.master); s.verifyCertification(r.master, sub) }
        }.toList()

    private fun revocation(r: Ring, k: PGPPublicKey): PGPSignature? {
        val type = if (k.isMasterKey) PGPSignature.KEY_REVOCATION else PGPSignature.SUBKEY_REVOCATION
        return k.getSignaturesOfType(type).asSequence().firstOrNull { s ->
            checks {
                s.init(verifier, r.master)
                if (k.isMasterKey) s.verifyCertification(k) else s.verifyCertification(r.master, k)
            }
        }
    }

    private fun newest(sigs: List<PGPSignature>): Long? =
        sigs.filter { keyExpiration(it) != null }.maxByOrNull { it.creationTime.time }?.let { keyExpiration(it) }

    private fun validSeconds(r: Ring, k: PGPPublicKey): Long {
        if (k.version < 4) return k.validSeconds
        if (k.isMasterKey) {
            val certs = selfCertifications(r)
            for (type in intArrayOf(0x13, 0x12, 0x11, 0x10)) newest(certs.filter { it.signatureType == type })?.let { return it }
            return newest(directKeySigs(r)) ?: 0L
        }
        return newest(bindings(r, k)) ?: 0L
    }

    private fun bits(k: PGPPublicKey): Int = when (k.algorithm) {
        PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.RSA_SIGN, PublicKeyAlgorithmTags.RSA_ENCRYPT,
        PublicKeyAlgorithmTags.DSA, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, PublicKeyAlgorithmTags.ELGAMAL_GENERAL,
        -> k.bitStrength
        else -> 0
    }

    private fun keyFacts(r: Ring, k: PGPPublicKey): PgpKeyFacts {
        val binding = if (k.isMasterKey) null else bindings(r, k).firstOrNull()
        val rev = revocation(r, k)
        val reason = rev?.hashedSubPackets?.getSubpacket(org.bouncycastle.bcpg.SignatureSubpacketTags.REVOCATION_REASON)
            ?.let { (it as? RevocationReason)?.revocationReason?.toInt()?.and(0xFF) }
        val flags = if (k.isMasterKey) {
            (directKeySigs(r) + selfCertifications(r)).map { flags(it) }.firstOrNull { it != 0 } ?: 0
        } else binding?.let { flags(it) } ?: 0
        return PgpKeyFacts(
            fingerprint = k.fingerprint,
            keyId = keyId(k.keyID),
            version = k.version,
            body = k.publicKeyPacket.encodedContents,
            algorithm = k.algorithm,
            bits = bits(k),
            curve = (k.publicKeyPacket.key as? ECPublicBCPGKey)?.curveOID?.id,
            created = k.creationTime.time / 1000,
            validSeconds = validSeconds(r, k),
            primary = k.isMasterKey,
            bound = k.isMasterKey || binding != null,
            flags = flags,
            revoked = rev != null,
            revokedAt = rev?.creationTime?.time?.div(1000) ?: 0L,
            revocationReason = reason,
        )
    }

    private fun certFacts(r: Ring): PgpCertFacts = PgpCertFacts(
        keys = r.keys.map { keyFacts(r, it) },
        userIds = r.rawIds.map { it.decodeToString() },
        hadSecret = r.hadSecret,
        encoded = r.ring.getEncoded(true),
    )

    private fun ringOf(o: Any): Ring? = when (o) {
        is PGPPublicKeyRing -> Ring(o, false)
        is PGPSecretKeyRing -> Ring(PGPPublicKeyRing(o.publicKeys.asSequence().toList()), true)
        else -> null
    }

    private fun firstRing(data: ByteArray): Ring? = objects(factory(data)).filter { it !is PGPMarker }.firstOrNull()?.let { ringOf(it) }

    override fun certificates(block: ByteArray): List<PgpCertFacts> {
        val out = ArrayList<PgpCertFacts>()
        for (o in objects(factory(block))) {
            if (o is PGPMarker) continue
            val r = ringOf(o) ?: break
            out.add(certFacts(r))
        }
        return out
    }

    override fun merge(old: ByteArray, update: ByteArray): ByteArray =
        PGPPublicKeyRing.join(PGPPublicKeyRing(old, calculator), PGPPublicKeyRing(update, calculator)).getEncoded(true)

    override fun verify(certificate: ByteArray, fingerprint: ByteArray, signature: ByteArray, content: ByteArray): Boolean? {
        val r = firstRing(certificate) ?: return false
        val key = r.keys.firstOrNull { it.fingerprint.contentEquals(fingerprint) } ?: return false
        val sig = firstSignature(signature) ?: return false
        try {
            sig.init(verifier, key)
        } catch (e: Exception) {
            return null
        }
        return runCatching {
            sig.update(content)
            sig.verify()
        }.getOrDefault(false)
    }

    private fun firstSignature(data: ByteArray): PGPSignature? =
        objects(factory(data)).filterIsInstance<PGPSignatureList>().firstOrNull()?.firstOrNull()

    override fun verifyKeyBody(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean = checks {
        val key = PGPPublicKeyRing(OpenPgpPackets.packet(6, keyBody), calculator).publicKey
        val sig = firstSignature(signature) ?: return@checks false
        sig.init(verifier, key)
        sig.update(data)
        sig.verify()
    }

    override fun certifications(certificate: ByteArray, issuer: ByteArray): List<PgpCertification> {
        val r = firstRing(certificate) ?: return emptyList()
        val by = firstRing(issuer)?.master ?: return emptyList()
        val out = ArrayList<PgpCertification>()
        r.rawIds.forEachIndexed { index, id ->
            for (s in r.master.getSignaturesForID(id).asSequence()) {
                val t = s.signatureType
                if (t !in 0x10..0x13 && t != 0x30) continue
                if (!issuedBy(s, by) || !verifyUser(s, id, r.master, by)) continue
                out.add(PgpCertification(index, t, s.creationTime.time / 1000, s.hashedSubPackets?.signatureExpirationTime ?: 0L))
            }
        }
        return out
    }

    override fun firstPacket(data: ByteArray): Int? = runCatching {
        BCPGInputStream(ByteArrayInputStream(data)).readPacket()?.packetTag
    }.getOrNull()

    // ---------------------------------------------------------------- messages

    override fun read(block: ByteArray): PgpFileFacts {
        val sigs = ArrayList<PgpSigFacts>()
        val certs = ArrayList<PgpCertFacts>()
        var secret = false
        var literal: ByteArray? = null
        var literalName: String? = null
        var onePass = false
        var encrypted: PGPEncryptedDataList? = null
        fun visit(f: BcPGPObjectFactory, depth: Int) {
            if (depth > 4) return
            for (o in objects(f)) {
                when (o) {
                    is PGPSignatureList -> o.forEach { sigs.add(sigFacts(it)) }
                    is PGPOnePassSignatureList -> onePass = true
                    is PGPCompressedData -> runCatching { visit(BcPGPObjectFactory(o.dataStream), depth + 1) }
                    is PGPLiteralData -> runCatching {
                        val data = readCapped(o.inputStream)
                        literalName = o.fileName.takeIf { it.isNotBlank() && it != PGPLiteralData.CONSOLE }
                        literal = data
                    }
                    is PGPPublicKeyRing, is PGPSecretKeyRing -> ringOf(o)?.let { r ->
                        if (r.hadSecret) secret = true
                        certs.add(certFacts(r))
                    }
                    is PGPEncryptedDataList -> { encrypted = o; return }
                    else -> {}
                }
            }
        }
        visit(factory(block), 0)
        val list = encrypted
        val recipients = ArrayList<PgpRecipientFacts>()
        var protection = PgpFileFacts.Protection.NONE
        if (list != null) {
            for (e in list.encryptedDataObjects) {
                when (e) {
                    is PGPPublicKeyEncryptedData -> {
                        val id = e.keyIdentifier
                        val key = when {
                            id == null || id.isWildcard -> ByteArray(8)
                            id.fingerprint != null -> id.fingerprint
                            else -> keyId(id.keyId)
                        }
                        recipients.add(PgpRecipientFacts(key, e.algorithm, false, 0))
                    }
                    is PGPPBEEncryptedData -> recipients.add(PgpRecipientFacts(ByteArray(0), 0, true, e.version))
                }
            }
            val first = list.encryptedDataObjects.asSequence().firstOrNull()
            protection = when {
                first == null -> PgpFileFacts.Protection.NONE
                first.encData.packetTag == 20 -> PgpFileFacts.Protection.GNUPG_AEAD
                first.encData.packetTag == 9 -> PgpFileFacts.Protection.SED
                first.version == 2 -> PgpFileFacts.Protection.SEIPD_V2
                else -> PgpFileFacts.Protection.SEIPD_V1
            }
        }
        return PgpFileFacts(sigs, certs, secret, literal, literalName, onePass, list != null, recipients, protection)
    }

    private fun readCapped(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > OpenPgp.MAX_LITERAL) throw PgpDecryptException("too_large")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    /** Reads a (decrypted) message: decompresses, takes the literal data and keeps the signatures as a detached one. */
    private fun readMessage(f: BcPGPObjectFactory): OpenPgpPlaintext {
        var name: String? = null
        var data: ByteArray? = null
        val signatures = ArrayList<PGPSignature>()
        fun walk(factory: BcPGPObjectFactory, depth: Int) {
            if (depth > 4) throw PgpDecryptException("too_deep")
            while (true) {
                when (val o = factory.nextObject() ?: return) {
                    is PGPCompressedData -> walk(BcPGPObjectFactory(o.dataStream), depth + 1)
                    is PGPLiteralData -> {
                        name = o.fileName.takeIf { it.isNotBlank() && it != PGPLiteralData.CONSOLE }
                        data = readCapped(o.inputStream)
                    }
                    is PGPSignatureList -> signatures.addAll(o.asSequence())
                    else -> {}
                }
            }
        }
        walk(f, 0)
        val detached = if (signatures.isEmpty()) null else ByteArrayOutputStream().also { out ->
            signatures.forEach { it.encode(out) }
        }.toByteArray()
        return OpenPgpPlaintext(name, data ?: throw PgpDecryptException("no_data"), detached)
    }

    override fun literal(message: ByteArray): OpenPgpPlaintext? = runCatching { readMessage(factory(message)) }.getOrNull()
        ?.takeIf { it.fileName != null || it.data.isNotEmpty() }

    override fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext {
        val f = factory(message)
        var o = f.nextObject()
        while (o is PGPMarker) o = f.nextObject()
        val list = o as? PGPEncryptedDataList ?: throw PgpDecryptException("not_encrypted")
        val enc = list.encryptedDataObjects.asSequence().filterIsInstance<PGPPublicKeyEncryptedData>().firstOrNull()
            ?: throw PgpDecryptException("no_pk_recipient")
        if (!enc.isIntegrityProtected && !enc.isAEAD) throw PgpDecryptException("sed_refused")
        val alg = if (algorithm == 0) SymmetricKeyAlgorithmTags.AES_256 else algorithm
        val stream = try {
            enc.getDataStream(BcSessionKeyDataDecryptorFactory(PGPSessionKey(alg, key)))
        } catch (e: Exception) {
            throw PgpDecryptException("session:" + (e.message ?: e.javaClass.simpleName))
        }
        val content = try {
            readMessage(BcPGPObjectFactory(stream))
        } catch (e: PgpDecryptException) {
            throw e
        } catch (e: Exception) {
            if (enc.isAEAD) throw PgpDecryptException("integrity")
            throw PgpDecryptException("session:" + (e.message ?: e.javaClass.simpleName))
        }
        if (enc.isIntegrityProtected && !enc.isAEAD && !runCatching { enc.verify() }.getOrDefault(false)) {
            throw PgpDecryptException("integrity")
        }
        return content
    }

    override fun encrypt(data: ByteArray, fileName: String, recipients: List<Pair<ByteArray, ByteArray>>): ByteArray {
        val keys = recipients.map { (cert, fingerprint) ->
            PGPPublicKeyRing(cert, calculator).publicKeys.asSequence().firstOrNull { it.fingerprint.contentEquals(fingerprint) }
                ?: throw IllegalArgumentException("no such key")
        }
        val builder = BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true).setSecureRandom(SecureRandom())
        // RFC 9580 5.1: v6 keys take v6 PKESKs, which go with SEIPD v2.
        if (keys.any { it.version == 6 }) builder.setUseV6AEAD().setWithAEAD(AEADAlgorithmTags.OCB, 6)
        val gen = PGPEncryptedDataGenerator(builder)
        keys.forEach { gen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(it)) }
        val bout = ByteArrayOutputStream()
        val encOut = gen.open(bout, ByteArray(1 shl 16))
        val literal = PGPLiteralDataGenerator()
        val name = fileName.encodeToByteArray().let { b ->
            if (b.size <= 255) fileName else {
                var n = 255
                while (n > 0 && (b[n].toInt() and 0xC0) == 0x80) n--
                b.copyOf(n).decodeToString()
            }
        }
        literal.open(encOut, PGPLiteralData.BINARY, name, data.size.toLong(), Date()).use { it.write(data) }
        literal.close()
        encOut.close()
        gen.close()
        return bout.toByteArray()
    }
}

internal actual fun platformPgpEngine(): PgpEngine? = BcPgpEngine
