@file:Suppress("unused")

package org.bouncycastle.pqc.crypto.mldsa

import java.security.SecureRandom
import org.bouncycastle.crypto.params.MLDSAParameters as CurrentParameters

/*
 * Multipaz (0.103) finds the ML-DSA lightweight API by reflection under this package, which Bouncy Castle 1.87 moved
 * to org.bouncycastle.crypto. Without these names Multipaz reports post-quantum algorithms as unsupported. The classes
 * only forward to the current ones; delete this file and the ML-KEM one once Multipaz follows the move
 * (PostQuantumTest fails when the names clash or the bridge no longer works).
 */

class MLDSAParameters private constructor(internal val current: CurrentParameters) {
    companion object {
        @JvmField val ml_dsa_44 = MLDSAParameters(CurrentParameters.ml_dsa_44)
        @JvmField val ml_dsa_65 = MLDSAParameters(CurrentParameters.ml_dsa_65)
        @JvmField val ml_dsa_87 = MLDSAParameters(CurrentParameters.ml_dsa_87)
    }
}

class MLDSAKeyGenerationParameters(random: SecureRandom, parameters: MLDSAParameters) :
    org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters(random, parameters.current)

class MLDSAKeyPairGenerator : org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator()

class MLDSAPublicKeyParameters(parameters: MLDSAParameters, encoded: ByteArray) :
    org.bouncycastle.crypto.params.MLDSAPublicKeyParameters(parameters.current, encoded)

class MLDSAPrivateKeyParameters(parameters: MLDSAParameters, encoded: ByteArray) :
    org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters(parameters.current, encoded)

class MLDSASigner : org.bouncycastle.crypto.signers.MLDSASigner()
