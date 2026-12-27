@file:Suppress("unused")

package org.bouncycastle.pqc.crypto.mlkem

import java.security.SecureRandom
import org.bouncycastle.crypto.params.MLKEMParameters as CurrentParameters

/* See MLDSABridge.kt: Multipaz looks both packages up before it enables either algorithm. */

class MLKEMParameters private constructor(internal val current: CurrentParameters) {
    companion object {
        @JvmField val ml_kem_512 = MLKEMParameters(CurrentParameters.ml_kem_512)
        @JvmField val ml_kem_768 = MLKEMParameters(CurrentParameters.ml_kem_768)
        @JvmField val ml_kem_1024 = MLKEMParameters(CurrentParameters.ml_kem_1024)
    }
}

class MLKEMKeyGenerationParameters(random: SecureRandom, parameters: MLKEMParameters) :
    org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters(random, parameters.current)

class MLKEMKeyPairGenerator : org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator()

class MLKEMPublicKeyParameters(parameters: MLKEMParameters, encoded: ByteArray) :
    org.bouncycastle.crypto.params.MLKEMPublicKeyParameters(parameters.current, encoded)

class MLKEMPrivateKeyParameters(parameters: MLKEMParameters, encoded: ByteArray) :
    org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters(parameters.current, encoded)

class MLKEMGenerator(random: SecureRandom) : org.bouncycastle.crypto.kems.MLKEMGenerator(random)

class MLKEMExtractor(key: MLKEMPrivateKeyParameters) : org.bouncycastle.crypto.kems.MLKEMExtractor(key)
