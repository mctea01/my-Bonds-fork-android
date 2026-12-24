package diw.wallet.core.document.pgp

import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.i18n.ct
import kotlin.concurrent.Volatile

/** One key of a certificate as an engine read it. Times are epoch seconds. */
class PgpKeyFacts(
    val fingerprint: ByteArray,
    val keyId: ByteArray,
    val version: Int,
    /** The public key packet body. */
    val body: ByteArray,
    val algorithm: Int,
    /** Size of RSA, DSA and ElGamal keys, 0 otherwise. */
    val bits: Int,
    /** Curve OID (dotted) of ECDSA, ECDH and legacy EdDSA keys. */
    val curve: String?,
    val created: Long,
    /** Seconds the key is valid after its creation, 0 for no limit. */
    val validSeconds: Long,
    val primary: Boolean,
    /** The primary key, or a subkey whose binding signature verifies. */
    val bound: Boolean,
    /** Key flags of the primary key's self-signatures or of the subkey's binding; 0 when none are stated. */
    val flags: Int,
    /** A revocation that verifies: when it was made and its reason (null when it gives none). */
    val revoked: Boolean,
    val revokedAt: Long,
    val revocationReason: Int?,
) {
    val hex: String get() = OpenPgp.hex(fingerprint)
    val canSignAlgorithm: Boolean get() = algorithm in SIGNING_ALGORITHMS
    val canEncryptAlgorithm: Boolean get() = algorithm in ENCRYPTION_ALGORITHMS

    companion object {
        val SIGNING_ALGORITHMS = setOf(1, 3, 17, 19, 22, 27, 28)
        val ENCRYPTION_ALGORITHMS = setOf(1, 2, 16, 20, 18, 21, 25, 26)
    }
}

/** A transferable public key as an engine read it: the primary key first, then the subkeys. */
class PgpCertFacts(
    val keys: List<PgpKeyFacts>,
    val userIds: List<String>,
    val hadSecret: Boolean,
    val encoded: ByteArray,
    /** False when a self-signature or binding used an algorithm the engine cannot check, so the facts may be short. */
    val complete: Boolean = true,
) {
    val primary: PgpKeyFacts get() = keys.first()
}

/** A signature packet ([packet], with its header) and the fields the wallet shows or matches keys with. */
class PgpSigFacts(
    val packet: ByteArray,
    val version: Int,
    val type: Int,
    val created: Long,
    /** Signature expiration in seconds after creation, 0 for none. */
    val expiration: Long,
    val hashAlgorithm: Int,
    val keyAlgorithm: Int,
    val issuerFingerprints: List<ByteArray>,
    val issuerKeyIds: List<ByteArray>,
) {
    /** Whether this signature names [key] as its issuer: by issuer fingerprint when it has one, else by key ID. */
    fun issuedBy(key: PgpKeyFacts): Boolean =
        if (issuerFingerprints.isNotEmpty()) issuerFingerprints.any { it.contentEquals(key.fingerprint) }
        else issuerKeyIds.any { it.contentEquals(key.keyId) }
}

/** A recipient of an encrypted message: a key (key ID or fingerprint, zeros when hidden) or a passphrase. */
class PgpRecipientFacts(val key: ByteArray, val algorithm: Int, val passphrase: Boolean, val skeskVersion: Int)

/** What one block of OpenPGP data holds. */
class PgpFileFacts(
    val signatures: List<PgpSigFacts>,
    val certificates: List<PgpCertFacts>,
    val secret: Boolean,
    val literal: ByteArray?,
    val literalName: String?,
    val onePass: Boolean,
    val encrypted: Boolean,
    val recipients: List<PgpRecipientFacts>,
    val protection: Protection,
) {
    enum class Protection { NONE, SED, SEIPD_V1, SEIPD_V2, GNUPG_AEAD }
}

/** A certification (0x10 to 0x13) or certification revocation (0x30) of a user ID (index among the user IDs). */
class PgpCertification(val userIndex: Int, val type: Int, val created: Long, val expiration: Long)

/**
 * Why a decryption stopped: `not_encrypted`, `no_pk_recipient`, `sed_refused`, `integrity`, `session:<detail>`,
 * `too_large`, `too_deep` or `no_data`.
 */
class PgpDecryptException(val code: String) : Exception(code)

/** An algorithm or packet the engine does not offer; [PgpEngines] then asks the platform engine. */
class PgpUnsupportedException(message: String) : Exception(message)

/**
 * An OpenPGP implementation the wallet reads, verifies, decrypts and encrypts with: rPGP in the native library, else
 * Bouncy Castle's bcpg on the JVM. Inputs are binary or one armored block; [OpenPgp] splits files with several. The
 * engines only report facts; what they mean for trust is decided by [OpenPgpInspection] and [PgpFacts], the same for
 * both.
 */
interface PgpEngine {
    val name: String

    /** The certificates in one block, each with its binary public part; packets that do not parse are skipped. */
    fun certificates(block: ByteArray): List<PgpCertFacts>

    /** Two certificates of the same primary key joined: every user ID, subkey and signature of both. Throws when they differ. */
    fun merge(old: ByteArray, update: ByteArray): ByteArray

    /** Signatures, literal data (through compression), certificates and encrypted messages of one block. */
    fun read(block: ByteArray): PgpFileFacts

    /**
     * Whether [signature] by the key [fingerprint] of [certificate] verifies over [content]; null for an algorithm or
     * version this engine does not offer.
     */
    fun verify(certificate: ByteArray, fingerprint: ByteArray, signature: ByteArray, content: ByteArray): Boolean?

    /** Whether [signature] verifies over [data] with the key packet body [keyBody]; null when it cannot check. */
    fun verifyKeyBody(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean?

    /**
     * The certifications of [certificate]'s user IDs by the primary key of [issuer] that verify; null when one of them
     * uses an algorithm this engine cannot check.
     */
    fun certifications(certificate: ByteArray, issuer: ByteArray): List<PgpCertification>?

    /** The tag of the first packet of binary [data] when that packet parses. */
    fun firstPacket(data: ByteArray): Int?

    /** The literal data of an unencrypted message, or null when it has none. */
    fun literal(message: ByteArray): OpenPgpPlaintext?

    /** Decrypts [message] with a session key ([algorithm], 0 for AES-256, and [key]). Throws [PgpDecryptException]. */
    fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext

    /**
     * Encrypts [data] with AES-256 to the keys named by fingerprint in their certificates; binary output. Throws
     * [PgpUnsupportedException] for a key algorithm this engine cannot encrypt to.
     */
    fun encrypt(data: ByteArray, fileName: String, recipients: List<Pair<ByteArray, ByteArray>>): ByteArray
}

/**
 * The engine in use. With the native library loaded it is rPGP, and whatever rPGP reports as unsupported (brainpool
 * ECDSA, P-384 and P-521 signatures over a short hash, ElGamal encryption, GnuPG's EAX packets) is asked of the
 * platform engine (Bouncy Castle on the JVM; iOS has none). Without the library it is the platform engine.
 */
object PgpEngines {
    @Volatile
    var native: PgpEngine? = null

    private val platform: PgpEngine? by lazy { platformPgpEngine() }

    @Volatile
    private var only: PgpEngine? = null

    fun current(): PgpEngine {
        only?.let { return it }
        val n = native
        val p = platform
        return when {
            n != null && p != null -> Chain(n, p)
            else -> n ?: p ?: throw IllegalStateException("No OpenPGP engine")
        }
    }

    /** The platform engine, for tests that compare it with the native one. */
    fun platformEngine(): PgpEngine? = platform

    /** Runs [block] with [engine] alone (tests). */
    fun <T> withOnly(engine: PgpEngine, block: () -> T): T {
        val before = only
        only = engine
        try {
            return block()
        } finally {
            only = before
        }
    }

    /** [first], with [second] for what [first] cannot do. An integrity failure is never retried. */
    class Chain(private val first: PgpEngine, private val second: PgpEngine) : PgpEngine {
        override val name: String = first.name + "+" + second.name

        override fun certificates(block: ByteArray): List<PgpCertFacts> {
            val facts = first.certificates(block)
            if (facts.all { it.complete }) return facts
            return runCatching { second.certificates(block) }.getOrNull()?.takeIf { it.isNotEmpty() } ?: facts
        }

        override fun merge(old: ByteArray, update: ByteArray): ByteArray = try {
            first.merge(old, update)
        } catch (e: Exception) {
            runCatching { second.merge(old, update) }.getOrElse { throw e }
        }

        override fun read(block: ByteArray): PgpFileFacts {
            val facts = first.read(block)
            if (facts.certificates.all { it.complete }) return facts
            return runCatching { second.read(block) }.getOrNull() ?: facts
        }

        override fun verify(certificate: ByteArray, fingerprint: ByteArray, signature: ByteArray, content: ByteArray): Boolean? =
            first.verify(certificate, fingerprint, signature, content) ?: second.verify(certificate, fingerprint, signature, content)

        override fun verifyKeyBody(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean? =
            first.verifyKeyBody(keyBody, data, signature) ?: second.verifyKeyBody(keyBody, data, signature)

        override fun certifications(certificate: ByteArray, issuer: ByteArray): List<PgpCertification>? =
            first.certifications(certificate, issuer) ?: second.certifications(certificate, issuer)

        override fun firstPacket(data: ByteArray): Int? = first.firstPacket(data) ?: second.firstPacket(data)

        override fun literal(message: ByteArray): OpenPgpPlaintext? = first.literal(message) ?: second.literal(message)

        override fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext = try {
            first.decrypt(message, algorithm, key)
        } catch (e: PgpDecryptException) {
            if (e.code != "not_encrypted" && !e.code.startsWith("session:")) throw e
            try {
                second.decrypt(message, algorithm, key)
            } catch (again: PgpDecryptException) {
                throw if (again.code == "not_encrypted") e else again
            }
        }

        override fun encrypt(data: ByteArray, fileName: String, recipients: List<Pair<ByteArray, ByteArray>>): ByteArray = try {
            first.encrypt(data, fileName, recipients)
        } catch (_: PgpUnsupportedException) {
            second.encrypt(data, fileName, recipients)
        }
    }
}

internal expect fun platformPgpEngine(): PgpEngine?

/** The wallet's reading of certificate facts: what it lists, which key it encrypts to, display names. */
internal object PgpFacts {
    const val FLAG_SIGN = 0x02
    const val FLAG_ENCRYPT = 0x04 or 0x08

    /** The wallet's view of [cert]; a subkey without a valid binding is usable for nothing, unless in [cardKeys]. */
    fun describe(cert: PgpCertFacts, cardKeys: Set<String> = emptySet()): OpenPgpKeyInfo = OpenPgpKeyInfo(
        fingerprint = cert.primary.hex,
        version = cert.primary.version,
        userIds = cert.userIds,
        primary = keyInfo(cert.primary, cert.primary.flags),
        subkeys = cert.keys.drop(1).map { k -> keyInfo(k, if (k.bound) k.flags else if (k.hex in cardKeys) 0 else -1) },
        hadSecret = cert.hadSecret,
    )

    /** [flags] -1 marks a subkey whose binding does not verify: listed, but usable for nothing. */
    private fun keyInfo(k: PgpKeyFacts, flags: Int): OpenPgpSubkeyInfo = OpenPgpSubkeyInfo(
        fingerprint = k.hex,
        algorithm = algorithmName(k),
        created = k.created,
        expires = expires(k),
        revoked = k.revoked,
        canSign = flags != -1 && k.canSignAlgorithm && (flags == 0 || flags and FLAG_SIGN != 0),
        canEncrypt = flags != -1 && k.canEncryptAlgorithm && (flags == 0 || flags and FLAG_ENCRYPT != 0),
    )

    /** Expiry as epoch seconds, or null for none. */
    fun expires(k: PgpKeyFacts): Long? = k.validSeconds.takeIf { it > 0 }?.let { k.created + it }

    /**
     * The key to encrypt to: a subkey whose binding allows encryption and that is neither revoked nor expired, else
     * the primary key under the same rules. A subkey the wallet read from the holder's card ([cardKeys]) needs no
     * binding; a certificate the wallet built from a card has none.
     */
    fun encryptionKey(cert: PgpCertFacts, cardKeys: Set<String>, now: Long): PgpKeyFacts? {
        val primary = cert.primary
        val subkeys = cert.keys.drop(1)
        subkeys.firstOrNull { k -> k.canEncryptAlgorithm && k.hex in cardKeys && !k.bound && !k.revoked && !primary.revoked }
            ?.let { return it }
        if (primary.revoked) return null
        fun usable(k: PgpKeyFacts, flags: Int): Boolean = k.canEncryptAlgorithm && !k.revoked &&
            (expires(k)?.let { it > now } ?: true) && (flags == 0 || flags and FLAG_ENCRYPT != 0)
        for (k in subkeys) {
            if (!k.bound) continue
            if (k.flags != 0 && usable(k, k.flags)) return k
        }
        return primary.takeIf { it.flags != 0 && usable(it, it.flags) }
    }

    private val CURVES = mapOf(
        "1.2.840.10045.3.1.7" to "NIST P-256",
        "1.3.132.0.34" to "NIST P-384",
        "1.3.132.0.35" to "NIST P-521",
        "1.3.36.3.3.2.8.1.1.7" to "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.11" to "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.13" to "brainpoolP512r1",
        "1.3.6.1.4.1.11591.15.1" to "Ed25519",
        "1.3.6.1.4.1.3029.1.5.1" to "Curve25519",
        "1.3.101.112" to "Ed25519",
        "1.3.101.110" to "X25519",
    )

    fun algorithmName(k: PgpKeyFacts): String {
        val curve = k.curve?.let { CURVES[it] ?: it }
        return when (k.algorithm) {
            1, 2, 3 -> "RSA ${k.bits}"
            17 -> "DSA ${k.bits}"
            16, 20 -> "ElGamal ${k.bits}"
            19 -> "ECDSA $curve"
            18 -> "ECDH $curve"
            22 -> "EdDSA $curve"
            27 -> "Ed25519"
            28 -> "Ed448"
            25 -> "X25519"
            26 -> "X448"
            else -> ct("core_pgpj_algorithm", k.algorithm)
        }
    }

    fun hex(b: ByteArray): String = DocCryptoUtil.hex(b).uppercase()
}

/** ASCII armor: the text of each armored block of a file, which the engines decode one at a time. */
internal object OpenPgpArmor {
    private val BLOCK = Regex("-----BEGIN PGP ([A-Z0-9 ,/]+)-----[\\s\\S]*?-----END PGP \\1-----")

    /** The text of each armored block in [data] (a file may hold several), or null when [data] is not armored text. */
    fun armoredBlocks(data: ByteArray): List<String>? {
        val text = runCatching { data.decodeToString(throwOnInvalidSequence = true) }.getOrNull() ?: return null
        if ("-----BEGIN PGP " !in text) return null
        return BLOCK.findAll(text).map { it.value }.toList()
    }

    /** Each armored block of [data] as bytes, or [data] itself when it is binary. */
    fun blocks(data: ByteArray): List<ByteArray> = armoredBlocks(data)?.map { it.encodeToByteArray() } ?: listOf(data)

    /** The first block of [data], or [data] itself when it is binary. */
    fun first(data: ByteArray): ByteArray = blocks(data).firstOrNull() ?: ByteArray(0)
}
