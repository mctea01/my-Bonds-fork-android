package diw.wallet.core.w3c.bbs

import diw.wallet.core.ios.iosUnsupported

/** iOS: the BBS signatures come from the wallet's Rust library, which is not built for iOS yet. */
actual object Bbs {
    private const val FEATURE = "bbs-2023"

    actual fun available(): Boolean = false
    actual fun generateKeyPair(keyMaterial: ByteArray, keyInfo: ByteArray): BbsKeys = iosUnsupported(FEATURE)
    actual fun publicKey(secretKey: ByteArray): ByteArray = iosUnsupported(FEATURE)
    actual fun randomScalar(): ByteArray = iosUnsupported(FEATURE)
    actual fun sign(secretKey: ByteArray, publicKey: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray = iosUnsupported(FEATURE)
    actual fun verify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>): Boolean = iosUnsupported(FEATURE)
    actual fun proofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, disclosed: List<Int>): ByteArray = iosUnsupported(FEATURE)
    actual fun proofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean = iosUnsupported(FEATURE)
    actual fun commit(committed: List<ByteArray>): BbsCommitment = iosUnsupported(FEATURE)
    actual fun blindSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, messages: List<ByteArray>): ByteArray = iosUnsupported(FEATURE)
    actual fun blindVerify(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, secretProverBlind: ByteArray): Boolean = iosUnsupported(FEATURE)
    actual fun blindProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): ByteArray = iosUnsupported(FEATURE)
    actual fun blindProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean = iosUnsupported(FEATURE)
    actual fun nymCommit(committed: List<ByteArray>, proverNym: ByteArray): BbsCommitment = iosUnsupported(FEATURE)
    actual fun nymSign(secretKey: ByteArray, publicKey: ByteArray, commitmentWithProof: ByteArray, header: ByteArray, signerNymEntropy: ByteArray, messages: List<ByteArray>): ByteArray = iosUnsupported(FEATURE)
    actual fun nymFinalize(publicKey: ByteArray, signature: ByteArray, header: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, proverNym: ByteArray, signerNymEntropy: ByteArray, secretProverBlind: ByteArray): ByteArray = iosUnsupported(FEATURE)
    actual fun nymProofGen(publicKey: ByteArray, signature: ByteArray, header: ByteArray, presentationHeader: ByteArray, nymSecret: ByteArray, nymDomain: ByteArray, messages: List<ByteArray>, committed: List<ByteArray>, disclosed: List<Int>, secretProverBlind: ByteArray): BbsNymProof = iosUnsupported(FEATURE)
    actual fun nymProofVerify(publicKey: ByteArray, proof: ByteArray, header: ByteArray, presentationHeader: ByteArray, pseudonym: ByteArray, nymDomain: ByteArray, signerMessageCount: Int, disclosedMessages: List<ByteArray>, disclosed: List<Int>): Boolean = iosUnsupported(FEATURE)
}
