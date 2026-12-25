package diw.wallet.zknative

import diw.wallet.core.crypto.CryptoChain
import diw.wallet.core.document.pgp.PgpEngines
import diw.wallet.core.w3c.bbs.Bbs
import diw.wallet.core.w3c.bbs.BbsCommitment
import diw.wallet.core.w3c.bbs.BbsEngine
import diw.wallet.core.w3c.bbs.BbsFailure
import diw.wallet.core.w3c.bbs.BbsKeys
import diw.wallet.core.w3c.bbs.BbsNymProof
import diw.wallet.core.w3c.bbs.BbsUnavailable
import diw.wallet.zknative.bindings.ZkException
import diw.wallet.zknative.bindings.bbsBlindProofGen
import diw.wallet.zknative.bindings.bbsBlindProofVerify
import diw.wallet.zknative.bindings.bbsBlindSign
import diw.wallet.zknative.bindings.bbsBlindVerify
import diw.wallet.zknative.bindings.bbsCommit
import diw.wallet.zknative.bindings.bbsGenerateKeyPair
import diw.wallet.zknative.bindings.bbsNymCommit
import diw.wallet.zknative.bindings.bbsNymFinalize
import diw.wallet.zknative.bindings.bbsNymProofGen
import diw.wallet.zknative.bindings.bbsNymProofVerify
import diw.wallet.zknative.bindings.bbsNymSign
import diw.wallet.zknative.bindings.bbsProofGen
import diw.wallet.zknative.bindings.bbsProofVerify
import diw.wallet.zknative.bindings.bbsPublicKey
import diw.wallet.zknative.bindings.bbsRandomScalar
import diw.wallet.zknative.bindings.bbsSign
import diw.wallet.zknative.bindings.bbsVerify
import diw.wallet.zknative.bindings.nativeInfo

/** Hands the wallet's Rust library, linked into the iOS app, to core. The app calls [install] once at start. */
object IosZkNative {
    fun install() {
        Bbs.engine = NativeBbs
        CryptoChain.native = diw.wallet.core.zk.native.NativeCrypto
        PgpEngines.native = IosNativePgpEngine
        diw.wallet.core.util.brotli.Brotli.native = IosNativeBrotli
        diw.wallet.core.document.xml.XmlParser.native = IosNativeXml
        diw.wallet.core.document.c2pa.C2paFetchEngine.native = IosNativeC2paFetch
        IosZkFfi.install()
    }

    /** The library's version and features, or null when it does not answer. */
    fun features(): List<String>? = runCatching { nativeInfo().features }.getOrNull()
}

/** The zkryptium BBS exports (native/diw-zk-ffi/src/bbs.rs), mapped as the JVM build maps them (Bbs.jvmCommon.kt). */
private object NativeBbs : BbsEngine {
    private const val UNAVAILABLE = "BBS signatures are not available in this build"

    private val present: Boolean by lazy { IosZkNative.features()?.contains("bbs") == true }

    override fun available(): Boolean = present

    private fun <T> call(block: () -> T): T = try {
        block()
    } catch (_: ZkException.Unsupported) {
        throw BbsUnavailable(UNAVAILABLE)
    } catch (e: ZkException) {
        throw BbsFailure(e.message ?: "native error")
    }

    private fun idx(list: List<Int>): List<ULong> = list.map { require(it >= 0); it.toULong() }

    override fun generateKeyPair(keyMaterial: ByteArray, keyInfo: ByteArray): BbsKeys =
        call { bbsGenerateKeyPair(keyMaterial, keyInfo).let { BbsKeys(it.secretKey, it.publicKey) } }

    override fun publicKey(secretKey: ByteArray): ByteArray = call { bbsPublicKey(secretKey) }

    override fun randomScalar(): ByteArray = call { bbsRandomScalar() }

    override fun sign(secretKey: ByteArray, publicKey: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray =
        call { bbsSign(secretKey, publicKey, header, messages) }

    override fun verify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>): Boolean =
        bbsVerify(publicKey, signature, header, messages)

    override fun proofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, disclosed: List<Int>): ByteArray =
        call { bbsProofGen(publicKey, signature, header, presentationHeader, messages, idx(disclosed)) }

    override fun proofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        bbsProofVerify(publicKey, proof, header, presentationHeader, disclosedMessages, idx(disclosed))

    override fun commit(committed: List<ByteArray>): BbsCommitment =
        call { bbsCommit(committed).let { BbsCommitment(it.commitmentWithProof, it.secretProverBlind) } }

    override fun blindSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray =
        call { bbsBlindSign(secretKey, publicKey, commitmentWithProof, header, messages) }

    override fun blindVerify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, secretProverBlind: ByteArray): Boolean =
        bbsBlindVerify(publicKey, signature, header, messages, committed, secretProverBlind)

    override fun blindProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): ByteArray =
        call { bbsBlindProofGen(publicKey, signature, header, presentationHeader, messages, committed, idx(disclosed), secretProverBlind) }

    override fun blindProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        bbsBlindProofVerify(publicKey, proof, header, presentationHeader, signerMessageCount.toULong(), disclosedMessages, idx(disclosed))

    override fun nymCommit(committed: List<ByteArray>, proverNym: ByteArray): BbsCommitment =
        call { bbsNymCommit(committed, proverNym).let { BbsCommitment(it.commitmentWithProof, it.secretProverBlind) } }

    override fun nymSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, signerNymEntropy: ByteArray, messages: List<ByteArray>): ByteArray =
        call { bbsNymSign(secretKey, publicKey, commitmentWithProof, header, signerNymEntropy, messages) }

    override fun nymFinalize(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, proverNym: ByteArray, signerNymEntropy: ByteArray, secretProverBlind: ByteArray): ByteArray =
        call { bbsNymFinalize(publicKey, signature, header, messages, committed, proverNym, signerNymEntropy, secretProverBlind) }

    override fun nymProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, nymSecret: ByteArray, nymDomain: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): BbsNymProof =
        call { bbsNymProofGen(publicKey, signature, header, presentationHeader, nymSecret, nymDomain, messages, committed, idx(disclosed), secretProverBlind).let { BbsNymProof(it.proof, it.pseudonym) } }

    override fun nymProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, pseudonym: ByteArray, nymDomain: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        bbsNymProofVerify(publicKey, proof, header, presentationHeader, pseudonym, nymDomain, signerMessageCount.toULong(), disclosedMessages, idx(disclosed))
}
