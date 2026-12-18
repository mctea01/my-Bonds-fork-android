package diw.wallet.core.zk.native

import diw.wallet.core.document.pgp.OpenPgpPlaintext
import diw.wallet.core.document.pgp.PgpCertFacts
import diw.wallet.core.document.pgp.PgpCertification
import diw.wallet.core.document.pgp.PgpDecryptException
import diw.wallet.core.document.pgp.PgpEngine
import diw.wallet.core.document.pgp.PgpFileFacts
import diw.wallet.core.document.pgp.PgpKeyFacts
import diw.wallet.core.document.pgp.PgpRecipientFacts
import diw.wallet.core.document.pgp.PgpSigFacts
import diw.wallet.core.document.pgp.PgpUnsupportedException
import diw.wallet.core.zk.native.bindings.PgpRecipientKey
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.pgpCertificates
import diw.wallet.core.zk.native.bindings.pgpCertifications
import diw.wallet.core.zk.native.bindings.pgpDecrypt
import diw.wallet.core.zk.native.bindings.pgpEncrypt
import diw.wallet.core.zk.native.bindings.pgpFirstPacket
import diw.wallet.core.zk.native.bindings.pgpLiteral
import diw.wallet.core.zk.native.bindings.pgpMerge
import diw.wallet.core.zk.native.bindings.pgpRead
import diw.wallet.core.zk.native.bindings.pgpVerify
import diw.wallet.core.zk.native.bindings.pgpVerifyKeyBody
import diw.wallet.core.zk.native.bindings.PgpCertFacts as NCert
import diw.wallet.core.zk.native.bindings.PgpKeyFacts as NKey
import diw.wallet.core.zk.native.bindings.PgpPlainFacts as NPlain
import diw.wallet.core.zk.native.bindings.PgpSigFacts as NSig

/**
 * rPGP in the Rust library (native/diw-zk-ffi/src/pgp.rs), the OpenPGP engine once [ZkNative] has loaded the
 * library. The facts are mapped one to one onto the common ones.
 */
object NativePgpEngine : PgpEngine {
    override val name: String = "rPGP"

    private fun key(k: NKey) = PgpKeyFacts(
        k.fingerprint, k.keyId, k.version.toInt(), k.body, k.algorithm.toInt(), k.bits.toInt(), k.curve, k.created,
        k.validSeconds, k.primary, k.bound, k.flags.toInt(), k.revoked, k.revokedAt, k.revocationReason?.toInt(),
    )

    private fun cert(c: NCert) = PgpCertFacts(c.keys.map(::key), c.userIds, c.hadSecret, c.encoded, c.complete)

    private fun sig(s: NSig) = PgpSigFacts(
        s.packet, s.version.toInt(), s.sigType.toInt(), s.created, s.expiration, s.hashAlgorithm.toInt(),
        s.keyAlgorithm.toInt(), s.issuerFingerprints, s.issuerKeyIds,
    )

    private fun plain(p: NPlain) = OpenPgpPlaintext(p.fileName, p.data, p.signatures)

    private fun failure(e: ZkException): Exception = when (e) {
        is ZkException.InvalidInput -> PgpDecryptException(e.reason)
        else -> PgpDecryptException("session:" + e.message)
    }

    override fun certificates(block: ByteArray): List<PgpCertFacts> = pgpCertificates(block).map(::cert)

    override fun merge(old: ByteArray, update: ByteArray): ByteArray = try {
        pgpMerge(old, update)
    } catch (e: ZkException) {
        throw IllegalArgumentException((e as? ZkException.InvalidInput)?.reason ?: e.message, e)
    }

    override fun read(block: ByteArray): PgpFileFacts {
        val f = pgpRead(block)
        return PgpFileFacts(
            f.signatures.map(::sig), f.certificates.map(::cert), f.secret, f.literal, f.literalName, f.onePass, f.encrypted,
            f.recipients.map { PgpRecipientFacts(it.key, it.algorithm.toInt(), it.passphrase, it.skeskVersion.toInt()) },
            PgpFileFacts.Protection.entries.getOrElse(f.protection.toInt()) { PgpFileFacts.Protection.NONE },
        )
    }

    override fun verify(certificate: ByteArray, fingerprint: ByteArray, signature: ByteArray, content: ByteArray): Boolean? =
        pgpVerify(certificate, fingerprint, signature, content)

    override fun verifyKeyBody(keyBody: ByteArray, data: ByteArray, signature: ByteArray): Boolean? = pgpVerifyKeyBody(keyBody, data, signature)

    override fun certifications(certificate: ByteArray, issuer: ByteArray): List<PgpCertification>? =
        pgpCertifications(certificate, issuer)?.map { PgpCertification(it.userIndex.toInt(), it.sigType.toInt(), it.created, it.expiration) }

    override fun firstPacket(data: ByteArray): Int? = pgpFirstPacket(data)?.toInt()

    override fun literal(message: ByteArray): OpenPgpPlaintext? = pgpLiteral(message)?.let(::plain)

    override fun decrypt(message: ByteArray, algorithm: Int, key: ByteArray): OpenPgpPlaintext = try {
        plain(pgpDecrypt(message, algorithm.toUByte(), key))
    } catch (e: ZkException) {
        throw failure(e)
    }

    override fun encrypt(data: ByteArray, fileName: String, recipients: List<Pair<ByteArray, ByteArray>>): ByteArray = try {
        pgpEncrypt(data, fileName, recipients.map { (cert, fpr) -> PgpRecipientKey(cert, fpr) })
    } catch (e: ZkException.Unsupported) {
        throw PgpUnsupportedException(e.reason)
    } catch (e: ZkException) {
        throw IllegalArgumentException((e as? ZkException.InvalidInput)?.reason ?: e.message, e)
    }
}
