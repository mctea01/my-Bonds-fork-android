package diw.wallet.app

import diw.wallet.core.document.DocCryptoUtil
import diw.wallet.core.jose.Jws
import diw.wallet.core.jose.PlatformCrypto
import diw.wallet.core.jose.VerificationKey
import diw.wallet.core.jose.signJws
import diw.wallet.core.profile.twdiw.TwdiwApplicationKey
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals

class TwdiwBuildKeyTest {
    @Test
    fun buildPairImportsIntoRuntimeAndSigns() = runBlocking<Unit> {
        if (BuiltInTwdiwApplicationKey.source == "none") {
            // Default build: no application key is supplied, so the built-in is empty and the wallet sends
            // no TWDIW application signature. Nothing to import or sign.
            assertEquals("", BuiltInTwdiwApplicationKey.privateKeyPkcs8Base64)
            assertEquals("", BuiltInTwdiwApplicationKey.publicKeySpkiBase64)
            return@runBlocking
        }
        // A key was supplied at build time: it must import and sign.
        assertEquals("provided", BuiltInTwdiwApplicationKey.source)
        val key = TwdiwApplicationKey.fromPem(
            "-----BEGIN PRIVATE KEY-----\n${BuiltInTwdiwApplicationKey.privateKeyPkcs8Base64}\n-----END PRIVATE KEY-----",
            "-----BEGIN PUBLIC KEY-----\n${BuiltInTwdiwApplicationKey.publicKeySpkiBase64}\n-----END PUBLIC KEY-----",
        )
        assertEquals(DocCryptoUtil.hex(PlatformCrypto.sha256(BuiltInTwdiwApplicationKey.publicKeySpkiBase64.encodeToByteArray())), key.keyId)
        val jwt = signJws(buildJsonObject { put("alg", "ES256"); put("typ", "JWT") },
            buildJsonObject { put("test", true) }, key.signingKey)
        Jws.parse(jwt).verify(VerificationKey.Ec(key.publicKey))
    }
}
