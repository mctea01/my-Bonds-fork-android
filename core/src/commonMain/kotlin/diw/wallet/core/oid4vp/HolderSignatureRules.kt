package diw.wallet.core.oid4vp

import diw.wallet.core.util.obj
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.multipaz.openid.OpenID4VPVpFormatsSupported

/**
 * The holder signature algorithms a verifier lists in client_metadata.vp_formats_supported (OpenID4VP 1.0, Appendix B):
 * they decide which copy of a credential is presented and how its algorithm is named. The issuer's algorithms are not
 * used here, as a verifier with an incomplete list would otherwise get no credential at all.
 */
internal class HolderSignatureRules(clientMetadata: JsonObject?) {
    private val formats = clientMetadata?.obj("vp_formats_supported")

    /** Identifiers accepted for a KB-JWT; empty when the verifier lists none. */
    val keyBinding: List<String> = identifiers(OpenID4VPVpFormatsSupported.FORMAT_DC_SD_JWT, "kb-jwt_alg_values")

    /** COSE identifiers accepted for an mdoc device signature; empty when the verifier lists none. */
    val deviceAuth: List<String> = identifiers(OpenID4VPVpFormatsSupported.FORMAT_MSO_MDOC, "deviceauth_alg_values")

    /** The lists as Multipaz matches credentials against them; null when there is nothing to match. */
    val constraints: OpenID4VPVpFormatsSupported? get() {
        val cose = deviceAuth.mapNotNull { it.toIntOrNull() }
        if (keyBinding.isEmpty() && cose.isEmpty()) return null
        return OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(deviceAuthAlgValues = cose.ifEmpty { null }),
            // The device signature is inside the proof, whose circuit is for P-256 keys.
            msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(),
            sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(kbJwtAlgValues = keyBinding.ifEmpty { null }),
        )
    }

    private fun identifiers(format: String, member: String): List<String> =
        (formats?.obj(format)?.get(member) as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
}
