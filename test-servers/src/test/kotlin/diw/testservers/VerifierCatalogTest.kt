package diw.testservers

import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.env.EnvironmentPolicy
import diw.wallet.core.i18n.CoreText
import diw.wallet.core.profile.bonds.BondsNationalId
import diw.wallet.core.trust.TrustRegistry
import diw.wallet.core.verifier.PresentationVerifier
import diw.wallet.core.verifier.VerifierCatalog
import diw.wallet.core.verifier.VerifierSession
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The claims verifier pages offer, and the error a wallet sends when it will not answer. */
class VerifierCatalogTest {
    private fun type(id: String) = VerifierCatalog.types().single { it.id == id }

    @Test
    fun everyTypeNamesItsClaimsWithLabels() {
        val types = VerifierCatalog.types()
        assertEquals(listOf("eudi-pid-sdjwt", "eudi-pid-mdoc", "mdl", "photo-id", "travel-derived", "document-derived", "identity-bundle", "bonds-national-id"), types.map { it.id })
        types.forEach { t ->
            assertTrue(t.fields.isNotEmpty(), t.id)
            assertTrue(t.fields.any { it.preset }, "${t.id} asks for something by default")
            t.fields.forEach { assertTrue(it.label.isNotBlank() && it.path.isNotEmpty(), "${t.id} ${it.path}") }
        }
        val mdl = type("mdl")
        assertEquals("org.iso.18013.5.1.mDL", mdl.type)
        assertEquals("姓氏", mdl.fields.first { it.path == listOf("org.iso.18013.5.1", "family_name") }.label)
        val travel = type("travel-derived")
        assertEquals(TravelDocumentFields.VCT, travel.type)
        // The holder chooses the claims of a passport-derived credential, so none is promised.
        assertTrue(travel.fields.none { it.always } && travel.fields.any { it.path == listOf(TravelDocumentFields.CLAIM_SOD) })
        val identity = type("identity-bundle")
        assertEquals(IdentityBundle.VCT, identity.type)
        assertTrue(identity.fields.filter { it.preset }.map { it.path.single() }.containsAll(listOf(IdentityBundle.NAME_NATIVE, IdentityBundle.NAME_LATIN, IdentityBundle.NATIONAL_ID_NUMBER)))
        assertTrue(identity.fields.none { it.path.single() == IdentityBundle.FULL_NAME }, "first-version claims are not offered")
        val document = type("document-derived")
        assertTrue(document.freeClaims)
        assertTrue(document.fields.first { it.path == listOf(DerivedCredentials.CLAIM_TITLE) }.preset)
        assertTrue(document.fields.any { it.path == listOf("studentId") && it.group != null })
        val national = type("bonds-national-id")
        assertEquals("vc+moica" to BondsNationalId.TYPE, national.format to national.type)
        assertEquals(BondsNationalId.claimOrder, national.fields.map { it.path.single() })
        assertEquals(listOf("姓名", "出生日期"), national.fields.filter { it.preset }.map { it.label })
        // The JSON pages read carries every type.
        assertEquals(types.size, VerifierCatalog.json().size)
    }

    @Test
    fun theCatalogFollowsTheLanguageAskedFor() {
        fun familyName(language: String) = VerifierCatalog.types(language).single { it.id == "mdl" }
            .fields.first { it.path == listOf("org.iso.18013.5.1", "family_name") }.label
        assertEquals(listOf("姓氏", "姓", "성"), listOf("zh-TW", "ja", "ko").map(::familyName))
        assertTrue(familyName("en").all { it.code < 128 }, familyName("en"))
        // The claims of documents come from core's messages: every key has a text.
        val previous = CoreText.resolver
        try {
            CoreText.resolver = { "en:$it" }
            val document = VerifierCatalog.types("en").single { it.id == "document-derived" }
            assertEquals("en:core_field_student_id", document.fields.first { it.path == listOf("studentId") }.label)
        } finally {
            CoreText.resolver = previous
        }
        VerifierCatalog.types().forEach { t -> t.fields.forEach { assertTrue(!it.label.startsWith("core_"), "${t.id} ${it.path}") } }
    }

    private val verifier = PresentationVerifier(TrustRegistry(EphemeralStorage(), EnvironmentPolicy()), DocumentTypeRepository(), null)

    private fun session(mode: String) = VerifierSession("nonce", "x509_san_dns:verifier.example", mode,
        Json.parseToJsonElement("""{"credentials":[]}""").jsonObject, "https://verifier.example/response", state = "s-123")

    @Test
    fun aWalletThatWillNotAnswerEndsTheSessionEvenWithAnEncryptedResponseMode() = runBlocking {
        listOf("direct_post", "direct_post.jwt").forEach { mode ->
            val declined = verifier.verifyDirectPost(mapOf("error" to "access_denied", "state" to "s-123"), session(mode))
            assertEquals("access_denied", declined.error, mode)
            // An error that does not carry the request's state is not the holder's answer.
            val forged = verifier.verifyDirectPost(mapOf("error" to "access_denied", "state" to "other"), session(mode))
            assertEquals("invalid_response", forged.error, mode)
        }
    }
}
