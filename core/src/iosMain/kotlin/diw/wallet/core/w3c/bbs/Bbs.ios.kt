package diw.wallet.core.w3c.bbs

import kotlin.concurrent.Volatile

/**
 * The zkryptium BBS exports of the wallet's Rust library, as the iOS app links it. The Kotlin/Native bindings live in
 * the zk-native-ios module, which needs macOS to build, so the app hands them over at start ([engine]); without them
 * every call reports BBS as unavailable, as on a JVM build without the library.
 */
actual object Bbs {
    private const val UNAVAILABLE = "BBS signatures are not available in this build"

    /** Set once at start by the iOS app (zk-native-ios IosZkNative.install). */
    @Volatile
    var engine: BbsEngine? = null

    actual fun available(): Boolean = engine?.available() == true

    private fun <T> call(block: (BbsEngine) -> T): T {
        val e = engine?.takeIf { it.available() } ?: throw BbsUnavailable(UNAVAILABLE)
        return block(e)
    }

    private fun check(block: (BbsEngine) -> Boolean): Boolean {
        val e = engine?.takeIf { it.available() } ?: return false
        return runCatching { block(e) }.getOrElse { false }
    }

    actual fun generateKeyPair(keyMaterial: ByteArray, keyInfo: ByteArray): BbsKeys = call { it.generateKeyPair(keyMaterial, keyInfo) }
    actual fun publicKey(secretKey: ByteArray): ByteArray = call { it.publicKey(secretKey) }
    actual fun randomScalar(): ByteArray = call { it.randomScalar() }
    actual fun sign(secretKey: ByteArray, publicKey: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray =
        call { it.sign(secretKey, publicKey, header, messages) }
    actual fun verify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>): Boolean =
        check { it.verify(publicKey, signature, header, messages) }
    actual fun proofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, disclosed: List<Int>): ByteArray =
        call { it.proofGen(publicKey, signature, header, presentationHeader, messages, disclosed) }
    actual fun proofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        check { it.proofVerify(publicKey, proof, header, presentationHeader, disclosedMessages, disclosed) }
    actual fun commit(committed: List<ByteArray>): BbsCommitment = call { it.commit(committed) }
    actual fun blindSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray =
        call { it.blindSign(secretKey, publicKey, commitmentWithProof, header, messages) }
    actual fun blindVerify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, secretProverBlind: ByteArray): Boolean =
        check { it.blindVerify(publicKey, signature, header, messages, committed, secretProverBlind) }
    actual fun blindProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): ByteArray =
        call { it.blindProofGen(publicKey, signature, header, presentationHeader, messages, committed, disclosed, secretProverBlind) }
    actual fun blindProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        check { it.blindProofVerify(publicKey, proof, header, presentationHeader, signerMessageCount, disclosedMessages, disclosed) }
    actual fun nymCommit(committed: List<ByteArray>, proverNym: ByteArray): BbsCommitment = call { it.nymCommit(committed, proverNym) }
    actual fun nymSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, signerNymEntropy: ByteArray, messages: List<ByteArray>): ByteArray =
        call { it.nymSign(secretKey, publicKey, commitmentWithProof, header, signerNymEntropy, messages) }
    actual fun nymFinalize(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, proverNym: ByteArray, signerNymEntropy: ByteArray, secretProverBlind: ByteArray): ByteArray =
        call { it.nymFinalize(publicKey, signature, header, messages, committed, proverNym, signerNymEntropy, secretProverBlind) }
    actual fun nymProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, nymSecret: ByteArray, nymDomain: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): BbsNymProof =
        call { it.nymProofGen(publicKey, signature, header, presentationHeader, nymSecret, nymDomain, messages, committed, disclosed, secretProverBlind) }
    actual fun nymProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, pseudonym: ByteArray, nymDomain: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean =
        check { it.nymProofVerify(publicKey, proof, header, presentationHeader, pseudonym, nymDomain, signerMessageCount, disclosedMessages, disclosed) }
}

/**
 * What the iOS app's native library provides for [Bbs]: the same calls, with failures already mapped to
 * [BbsUnavailable] and [BbsFailure].
 */
interface BbsEngine {
    fun available(): Boolean
    fun generateKeyPair(keyMaterial: ByteArray, keyInfo: ByteArray): BbsKeys
    fun publicKey(secretKey: ByteArray): ByteArray
    fun randomScalar(): ByteArray
    fun sign(secretKey: ByteArray, publicKey: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray
    fun verify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>): Boolean
    fun proofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, disclosed: List<Int>): ByteArray
    fun proofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean
    fun commit(committed: List<ByteArray>): BbsCommitment
    fun blindSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray
    fun blindVerify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, secretProverBlind: ByteArray): Boolean
    fun blindProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): ByteArray
    fun blindProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean
    fun nymCommit(committed: List<ByteArray>, proverNym: ByteArray): BbsCommitment
    fun nymSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, signerNymEntropy: ByteArray, messages: List<ByteArray>): ByteArray
    fun nymFinalize(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, proverNym: ByteArray, signerNymEntropy: ByteArray, secretProverBlind: ByteArray): ByteArray
    fun nymProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, nymSecret: ByteArray, nymDomain: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): BbsNymProof
    fun nymProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, pseudonym: ByteArray, nymDomain: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean
}
