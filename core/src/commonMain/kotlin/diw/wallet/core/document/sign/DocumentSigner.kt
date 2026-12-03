package diw.wallet.core.document.sign

import diw.wallet.core.i18n.ct

/**
 * Key type of a [DocumentSigner]: RSA and EC P-256 sign with SHA-256; SM2 (the Chinese national curve sm2p256v1)
 * signs with SM3 and the default user ID 1234567812345678, and is used only for OFD digital signatures. EC P-384,
 * EC P-521 and ML-DSA (FIPS 204) keys sign only COSE signatures of C2PA and CAWG ([DocumentSigner.signCose]).
 */
enum class SignerKeyType {
    RSA, EC_P256, SM2, EC_P384, EC_P521, ML_DSA_44, ML_DSA_65, ML_DSA_87;

    /** Usable by [DocumentSigner.sign] and so by every format, not only by COSE signatures. */
    val general: Boolean get() = this == RSA || this == EC_P256 || this == SM2
}

/** Where a signing key lives, shown on the signing screen and recorded with the signed file. */
enum class SignerSource(private val titleKey: String) {
    /** Citizen digital certificate (MOICA) or another GPKI card read over NFC, USB or PC/SC. */
    SMART_CARD("core_src_smart_card"),
    /** A PKCS#12 file the user imported (software certificate). */
    PKCS12("core_src_pkcs12"),
    /** The wallet's own document key with a self-issued certificate. */
    WALLET("core_src_wallet"),
    /** A key the operating system keeps (Android KeyChain, Windows certificate store, macOS keychain). */
    SYSTEM_KEYSTORE("core_src_system"),
    /** A hardware token reached through PKCS#11 (USB token, card reader with the vendor's module). */
    PKCS11("core_src_pkcs11"),
    /** The mobile citizen certificate through the TW FidO SP API. */
    MOBILE_MOICA("core_src_mobile_moica"),
    /** A remote signing service through the Cloud Signature Consortium API. */
    CSC("core_src_csc"),
    /** A PIV card (NIST SP 800-73-4): YubiKey, PIVKey, US PIV/CAC and the like, read over NFC, USB or PC/SC. */
    PIV("core_src_piv"),
    /** An OpenPGP card (YubiKey, Nitrokey, Gnuk and the like) read over NFC, USB or PC/SC. */
    OPENPGP("core_src_openpgp");

    val title: String get() = if (titleKey.startsWith("core_")) ct(titleKey) else titleKey
}

/**
 * A signing key with its certificate: a smart card, an imported PKCS#12 key, a system or PKCS#11 key, the mobile
 * citizen certificate, or the wallet's own key. Every document format (PAdES, CAdES, ASiC-E, XAdES, the self-made
 * certificate) signs through this interface.
 */
interface DocumentSigner {
    /** Signer certificate first, then any intermediate certificates (DER). */
    val certificateChain: List<ByteArray>
    val keyType: SignerKeyType
    val source: SignerSource

    /**
     * Signs [data]: RSASSA-PKCS1-v1_5 with SHA-256 for RSA keys, ECDSA P-256 with SHA-256 (DER encoded) for EC
     * keys, SM2 with SM3 (DER encoded, GB/T 32918 and GB/T 35276) for SM2 keys. A smart card may ask for the PIN here; failures surface as exceptions with a user-facing message.
     */
    suspend fun sign(data: ByteArray): ByteArray

    /**
     * RSASSA-PSS over [data] with SHA-256, MGF1 with SHA-256 and a 32-byte salt (PS256), for formats that accept only
     * PSS from RSA keys (C2PA and CAWG COSE signatures). Null when the key cannot sign PSS (an EC key, a card that
     * pads PKCS#1 v1.5 itself, a service that does not list RSASSA-PSS).
     */
    suspend fun signRsaPss(data: ByteArray): ByteArray? = null

    /**
     * A COSE signature (RFC 9053, RFC 9864, RFC 9964) over [data] with [algorithm]: raw r||s for ES384, ES512, ESP384
     * and ESP512 (SHA-384 or SHA-512 on P-384 or P-521), the FIPS 204 signature for ML-DSA-44, 65 and 87 (pure,
     * empty context). Null when the key cannot; [sign] covers ES256 and ESP256 on P-256.
     */
    suspend fun signCose(algorithm: Int, data: ByteArray): ByteArray? = null
}

/** A failure the user can act on (wrong PIN, card removed, key not usable); [message] is shown as is. */
open class SigningException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The person stopped the step (closed a PIN or approval prompt): the screens say so without treating it as a failure. */
class UserCancelledException(message: String) : SigningException(message)
