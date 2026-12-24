package diw.wallet.core.document.pgp

import diw.wallet.core.document.sign.SigningException
import diw.wallet.core.i18n.ct
import kotlin.time.Clock
import kotlinx.serialization.Serializable

/** One key of an OpenPGP certificate: the primary key or a subkey. Times are epoch seconds. */
@Serializable
data class OpenPgpSubkeyInfo(
    val fingerprint: String,
    val algorithm: String,
    val created: Long,
    val expires: Long? = null,
    val revoked: Boolean = false,
    val canSign: Boolean = false,
    val canEncrypt: Boolean = false,
)

/** An OpenPGP certificate (transferable public key) as the wallet lists it. */
@Serializable
data class OpenPgpKeyInfo(
    /** Primary key fingerprint, upper-case hex without spaces. */
    val fingerprint: String,
    val version: Int,
    val userIds: List<String>,
    val primary: OpenPgpSubkeyInfo,
    val subkeys: List<OpenPgpSubkeyInfo> = emptyList(),
    /** The file held a secret key; the wallet keeps only the public part. */
    val hadSecret: Boolean = false,
) {
    val name: String get() = userIds.firstOrNull() ?: ct("core_pgpk_key")
    val canSign: Boolean get() = (listOf(primary) + subkeys).any { it.canSign && !it.revoked }
    val canEncrypt: Boolean get() = (listOf(primary) + subkeys).any { it.canEncrypt && !it.revoked }
    val revoked: Boolean get() = primary.revoked

    /** Whether [fpr] (hex, any case and spacing) or its key ID names this certificate's primary key or a subkey. */
    fun has(fpr: String): Boolean {
        val f = fpr.filter { !it.isWhitespace() }.uppercase()
        return (listOf(primary) + subkeys).any { it.fingerprint == f || (f.length == 16 && it.fingerprint.endsWith(f)) }
    }
}

/** What an OpenPGP file holds. */
@Serializable
enum class OpenPgpKind(private val titleKey: String) {
    DETACHED_SIGNATURE("core_pgpk_detached"),
    CLEARTEXT_SIGNED("core_pgpk_cleartext"),
    SIGNED_MESSAGE("core_pgpk_signed"),
    LITERAL("core_pgpk_literal"),
    PUBLIC_KEYS("core_pgpk_public"),
    SECRET_KEYS("core_pgpk_secret"),
    ENCRYPTED("core_pgpk_encrypted");

    val title: String get() = if (titleKey.startsWith("core_")) ct(titleKey) else titleKey
}

/** One recipient of an encrypted OpenPGP message. */
@Serializable
data class OpenPgpRecipient(
    /** Key ID or fingerprint in hex; all zeros for a hidden recipient; "密碼" for a passphrase (SKESK). */
    val key: String,
    val algorithm: String,
)

/** The OpenPGP part of a document report. */
@Serializable
data class OpenPgpReport(
    val kind: OpenPgpKind,
    val keys: List<OpenPgpKeyInfo> = emptyList(),
    val recipients: List<OpenPgpRecipient> = emptyList(),
    /** Symmetric encryption and integrity protection of an encrypted message. */
    val encryption: String? = null,
    /** File name and size of the literal data in a signed (or plain) message. */
    val literalName: String? = null,
    val literalSize: Long? = null,
    /** The signed text of a cleartext signed message, as signed (dash-escaping removed). */
    val clearText: String? = null,
    /** Fingerprints or key IDs of the signers, for looking their keys up. */
    val signers: List<String> = emptyList(),
)

/**
 * How much the user trusts an OpenPGP certificate in the wallet's list. OpenPGP has no certification authorities, so
 * this is the user's own decision, as GnuPG's validity and owner trust are; it maps onto the wallet's tiers.
 */
@Serializable
enum class OpenPgpTrust(private val titleKey: String, private val detailKey: String) {
    /** The holder's own OpenPGP card, read by this wallet. */
    OWN_CARD("core_pgpt_own", "core_pgpt_own_text"),
    /** The user compared the fingerprint with the owner through a reliable channel. */
    VERIFIED("core_pgpt_verified", "core_pgpt_verified_text"),
    /** Imported or looked up but not compared: the signature is genuine for this key, the key's owner is not proven. */
    UNVERIFIED("core_pgpt_unverified", "core_pgpt_unverified_text"),
    /** Kept in the list but refused: signatures by it are shown as untrusted. */
    DISTRUSTED("core_pgpt_distrusted", "core_pgpt_distrusted_text");

    val detail: String get() = if (detailKey.startsWith("core_")) ct(detailKey) else detailKey

    val title: String get() = if (titleKey.startsWith("core_")) ct(titleKey) else titleKey
}

/**
 * A certificate in the wallet's OpenPGP list as the inspector sees it: the binary certificate, its display [name], the
 * user's [trust], and whether its certifications of other keys count ([introducer], one level, like a fully trusted
 * owner in GnuPG). [cardKeys] are the fingerprints (upper-case hex) of keys the wallet read from the holder's own
 * card: only those may stand in the certificate without a binding signature. Every other subkey needs a valid binding,
 * so a certificate stripped of its signatures cannot slip a foreign subkey under a trusted primary key.
 */
class OpenPgpTrustedKey(
    val certificate: ByteArray,
    val name: String,
    val trust: OpenPgpTrust = OpenPgpTrust.VERIFIED,
    val introducer: Boolean = false,
    val cardKeys: Set<String> = emptySet(),
)

/** The content of a decrypted message: the literal data and the signatures that were inside, as a detached signature. */
class OpenPgpPlaintext(val fileName: String?, val data: ByteArray, val detachedSignature: ByteArray?)

/**
 * OpenPGP operations: reading certificates, merging them, encrypting to them, decrypting with a session key a card
 * recovered, verifying a signature against a key packet. The parsing and cryptography are a maintained engine's
 * ([PgpEngines]: rPGP in the native library, else Bouncy Castle on the JVM); this object only applies the wallet's
 * rules to what the engine reports. Signatures and session keys made with an OpenPGP card are built by
 * [OpenPgpPackets], so the card never sits behind a synchronous library callback.
 */
object OpenPgp {
    /** Literal data larger than this is refused, so a compressed message cannot exhaust memory. */
    const val MAX_LITERAL = 256L * 1024 * 1024

    /**
     * The certificates in [data] (armored or binary, one or more), each with its binary public part. Subkeys without
     * a valid binding are listed as usable for nothing, except the keys in [cardKeys] (read from the holder's card).
     */
    fun certificates(data: ByteArray, cardKeys: Set<String> = emptySet()): List<Pair<OpenPgpKeyInfo, ByteArray>> {
        val engine = PgpEngines.current()
        return OpenPgpArmor.blocks(data).flatMap { block ->
            runCatching { engine.certificates(block) }.getOrDefault(emptyList()).map { PgpFacts.describe(it, cardKeys) to it.encoded }
        }
    }

    /**
     * [old] and [update] (binary certificates of the same primary key) joined: every user ID, subkey and signature of
     * both, so a newer copy that leaves out a revocation cannot remove it.
     */
    fun merge(old: ByteArray, update: ByteArray): ByteArray = try {
        PgpEngines.current().merge(old, update)
    } catch (e: Exception) {
        throw SigningException(ct("core_pgpj_merge_failed") + (e.message ?: e::class.simpleName), e)
    }

    /** The key packet bodies (primary key and subkeys) of the binary certificate [certificate], for matching card keys. */
    fun keyBodies(certificate: ByteArray): List<ByteArray> = runCatching {
        val engine = PgpEngines.current()
        OpenPgpArmor.blocks(certificate).flatMap { block ->
            engine.certificates(block).filter { !it.hadSecret }.flatMap { c -> c.keys.map { it.body } }
        }
    }.getOrDefault(emptyList())

    /** The literal data of an unencrypted OpenPGP message (plain or signed), or null when it has none. */
    fun literal(message: ByteArray): OpenPgpPlaintext? = runCatching {
        PgpEngines.current().literal(OpenPgpArmor.first(message))
    }.getOrNull()

    /** Whether [signature] (a binary or armored signature packet) verifies over [data] with the key packet body [keyBody]. */
    fun verifyDetached(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean = runCatching {
        PgpEngines.current().verifyKeyBody(keyBody, data, OpenPgpArmor.first(signature)) == true
    }.getOrDefault(false)

    /**
     * Encrypts [data] to [recipients] (binary certificates, or a key packet the wallet built from a card) with AES-256
     * and integrity protection; [fileName] goes in the literal data. Each certificate's usable encryption key is
     * chosen: a valid, unrevoked, unexpired key whose flags allow encryption; a subkey without a binding only when it
     * is in [cardKeys].
     */
    fun encrypt(data: ByteArray, fileName: String, recipients: List<ByteArray>, armor: Boolean, cardKeys: Set<String> = emptySet()): ByteArray {
        if (recipients.isEmpty()) throw SigningException(ct("core_pgpj_choose_recipient"))
        val now = Clock.System.now().epochSeconds
        val engine = PgpEngines.current()
        val keys = recipients.map { bytes ->
            val cert = runCatching { engine.certificates(OpenPgpArmor.first(bytes)).firstOrNull() }.getOrNull()
                ?: throw SigningException(ct("core_pgpj_merge_failed") + "no certificate")
            val key = PgpFacts.encryptionKey(cert, cardKeys, now)
                ?: throw SigningException(ct("core_quote_open") + (cert.userIds.firstOrNull() ?: cert.primary.hex) + ct("core_pgpj_no_enc_key"))
            cert.encoded to key.fingerprint
        }
        val message = try {
            engine.encrypt(data, fileName, keys)
        } catch (e: Exception) {
            throw SigningException(ct("core_pgpj_session_failed") + (e.message ?: e::class.simpleName), e)
        }
        return if (armor) OpenPgpPackets.armor("MESSAGE", message).encodeToByteArray() else message
    }

    /**
     * Decrypts [message] with a session key ([algorithm], [key]) a card recovered. The integrity check (MDC or AEAD)
     * must pass; a message without integrity protection is refused.
     */
    fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext = try {
        PgpEngines.current().decrypt(OpenPgpArmor.first(message), algorithm, key)
    } catch (e: PgpDecryptException) {
        throw SigningException(
            when {
                e.code == "not_encrypted" -> ct("core_pgpj_not_encrypted")
                e.code == "no_pk_recipient" -> ct("core_pgpj_no_pk_recipient")
                e.code == "sed_refused" -> ct("core_pgpj_sed_refused")
                e.code == "integrity" -> ct("core_pgpj_mdc_failed")
                e.code == "too_large" -> ct("core_pgpj_too_large")
                e.code == "too_deep" -> ct("core_pgpj_too_deep")
                e.code == "no_data" -> ct("core_pgpj_no_data")
                else -> ct("core_pgpj_session_failed") + e.code.removePrefix("session:")
            },
            e,
        )
    } catch (e: SigningException) {
        throw e
    } catch (e: Exception) {
        throw SigningException(ct("core_pgpj_session_failed") + (e.message ?: e::class.simpleName), e)
    }

    fun hashName(id: Int): String = when (id) {
        1 -> "MD5"
        2 -> "SHA-1"
        3 -> "RIPEMD-160"
        8 -> "SHA-256"
        9 -> "SHA-384"
        10 -> "SHA-512"
        11 -> "SHA-224"
        12 -> "SHA3-256"
        14 -> "SHA3-512"
        else -> ct("core_pgpj_hash", id)
    }

    fun publicKeyAlgorithmName(id: Int): String = when (id) {
        1, 2, 3 -> "RSA"
        16, 20 -> "ElGamal"
        17 -> "DSA"
        18 -> "ECDH"
        19 -> "ECDSA"
        22 -> "EdDSA"
        25 -> "X25519"
        26 -> "X448"
        27 -> "Ed25519"
        28 -> "Ed448"
        else -> ct("core_pgpj_algorithm", id)
    }

    fun symmetricName(id: Int): String = when (id) {
        1 -> "IDEA"
        2 -> "3DES"
        3 -> "CAST5"
        4 -> "Blowfish"
        7 -> "AES-128"
        8 -> "AES-192"
        9 -> "AES-256"
        10 -> "Twofish"
        11, 12, 13 -> "Camellia"
        else -> ct("core_pgpj_algorithm", id)
    }

    fun hex(b: ByteArray): String = PgpFacts.hex(b)
}
