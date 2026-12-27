package diw.wallet.core.verifier

import diw.wallet.core.credential.ClaimLabels
import diw.wallet.core.document.derived.DerivedCredentials
import diw.wallet.core.document.derived.DocumentFields
import diw.wallet.core.document.derived.IdentityBundle
import diw.wallet.core.document.derived.TravelDocumentFields
import diw.wallet.core.i18n.ct
import diw.wallet.core.profile.bonds.BondsMoicaOnline
import diw.wallet.core.profile.bonds.BondsNationalId
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PhotoID

/**
 * The credentials this wallet holds and presents, with the claims a verifier can ask for: each claim's path as a
 * DCQL query names it and its name in the language asked for. A verifier page offers these as choices, so its user never
 * has to know or type claim names (the server's /api/vp/catalog). The standard types come from the Multipaz document
 * type definitions, the wallet's own derived credentials from the code that writes them.
 */
object VerifierCatalog {
    /**
     * One claim: [path] as DCQL names it, [label] for people, [group] the kind of document it comes from (derived
     * documents), [preset] when the page asks for it unless the user changes the choice, [always] when every
     * credential of the type has it (the fallback claim set when a chosen claim is missing).
     */
    data class Field(val path: List<String>, val label: String, val group: String? = null, val preset: Boolean = false, val always: Boolean = false)

    /**
     * A credential type: its DCQL [format] and [type] (vct or mdoc doctype), and its claims. With [freeClaims], a
     * credential may hold claims beyond the listed ones (document content read under the document's own labels).
     */
    data class Type(val id: String, val format: String, val type: String, val title: String, val fields: List<Field>, val freeClaims: Boolean = false)

    /** The language of the names when a page asks for none: that of core's own text. */
    const val DEFAULT_LANGUAGE = "zh-TW"

    /** The mdoc data elements of [documentType], namespace by namespace; [preset] names the elements asked for by default. */
    private fun mdoc(labels: ClaimLabels, id: String, documentType: DocumentType, preset: Set<String>): Type {
        val mdoc = documentType.mdocDocumentType!!
        val fields = mdoc.namespaces.values.flatMap { ns ->
            ns.dataElements.values.map { e ->
                val path = listOf(ns.namespace, e.attribute.identifier)
                Field(path, labels.label(path, emptyMap(), e.attribute.displayName), group = ns.namespace, preset = e.attribute.identifier in preset, always = e.mandatory)
            }
        }
        return Type(id, "mso_mdoc", mdoc.docType, documentType.displayName, fields)
    }

    /** The SD-JWT VC claims of [documentType]; a nested claim is named by its whole path. */
    private fun sdJwt(labels: ClaimLabels, id: String, documentType: DocumentType, preset: Set<String>): Type {
        val json = documentType.jsonDocumentType!!
        val fields = json.claims.values.map { a ->
            val path = a.identifier.split('.')
            Field(path, labels.label(path, emptyMap(), a.displayName), preset = a.identifier in preset)
        }
        return Type(id, "dc+sd-jwt", json.vct, documentType.displayName + " (SD-JWT VC)", fields)
    }

    // The holder picks the claims when deriving the credential, so none of them is sure to be there (no always).
    private fun travel(): Type = with(TravelDocumentFields) {
        val names = listOf(DOCUMENT_CODE, ISSUING_STATE, SURNAME, GIVEN_NAMES, DOCUMENT_NUMBER, NATIONALITY, BIRTH_DATE, SEX, EXPIRY_DATE,
            PICTURE, CLAIM_DG1, CLAIM_DG2, CLAIM_SOD)
        Type("travel-derived", "dc+sd-jwt", VCT, ct("core_catalog_travel"),
            names.map { Field(listOf(it), labels[it] ?: it, preset = true) })
    }

    private fun identity(): Type {
        val preset = setOf(IdentityBundle.NAME_NATIVE, IdentityBundle.NAME_LATIN, IdentityBundle.BIRTH_DATE, IdentityBundle.NATIONAL_ID_NUMBER)
        // Claims only earlier bundles wrote; the current one keeps names and places by script and numbers with their expiry.
        return Type("identity-bundle", "dc+sd-jwt", IdentityBundle.VCT, ct("core_catalog_identity"),
            IdentityBundle.labels.filterKeys { it !in IdentityBundle.LEGACY }.map { (name, text) -> Field(listOf(name), text, preset = name in preset) })
    }

    /**
     * Claims of a credential derived from a document: what every one has (title, file, signer), then the content
     * claims of the documents the wallet reads as a structure, by kind. Other documents give their fields under their
     * own labels, so a derived credential may hold claims not listed here.
     */
    private fun document(): Type {
        val base = DerivedCredentials.claimLabels.map { (name, text) ->
            Field(listOf(name), text, ct("core_catalog_group_document"), preset = name in setOf(DerivedCredentials.CLAIM_TITLE, DerivedCredentials.CLAIM_SIGNER, DerivedCredentials.CLAIM_SIGNED_AT))
        }
        val content = DocumentFields.knownClaims.flatMap { (group, claims) -> claims.map { (name, text) -> Field(listOf(name), text, group) } }
        val names = base.map { it.path }.toMutableSet()
        return Type("document-derived", "dc+sd-jwt", DerivedCredentials.VCT, ct("core_catalog_document"),
            base + content.filter { names.add(it.path) }, freeClaims = true)
    }

    /**
     * The national ID card a Bonds holder signs with the citizen certificate (vc+moica), asked for in the Bonds dialect
     * by claim name. The card states over18AtIssuance only when it could read the birth date.
     */
    private fun bondsNationalId(labels: ClaimLabels): Type = with(BondsNationalId) {
        Type("bonds-national-id", BondsMoicaOnline.FORMAT, TYPE, ct("core_catalog_national_id"), claimOrder.map { name ->
            Field(listOf(name), labels.label(listOf(name), emptyMap(), claimLabels.getValue(name)), preset = name == "name" || name == "birthdate", always = name != CLAIM_OVER_18)
        })
    }

    /**
     * Every type, standard ones first. [language] (BCP 47) names the standard types' claims; the wallet's own types
     * use core's messages ([ct]), so a caller that shows another language than the default sets both.
     */
    fun types(language: String = DEFAULT_LANGUAGE): List<Type> = types(ClaimLabels(listOf(language)))

    private fun types(labels: ClaimLabels): List<Type> = listOf(
        sdJwt(labels, "eudi-pid-sdjwt", EUPersonalID.getDocumentType(), setOf("family_name", "given_name", "birthdate", "nationalities")),
        mdoc(labels, "eudi-pid-mdoc", EUPersonalID.getDocumentType(), setOf("family_name", "given_name", "birth_date", "nationality", "issuing_country", "expiry_date")),
        mdoc(labels, "mdl", DrivingLicense.getDocumentType(), setOf("family_name", "given_name", "birth_date", "portrait", "document_number", "issuing_country",
            "issuing_authority", "issue_date", "expiry_date")),
        mdoc(labels, "photo-id", PhotoID.getDocumentType(), setOf("family_name", "given_name", "birth_date", "portrait", "nationality", "issuing_country",
            "document_number", "expiry_date", "dg1", "dg2", "sod")),
        travel(),
        document(),
        identity(),
        bondsNationalId(labels),
    )

    /** [types] as JSON, for pages. */
    fun json(language: String = DEFAULT_LANGUAGE): JsonArray = buildJsonArray {
        types(language).forEach { t ->
            addJsonObject {
                put("id", t.id); put("format", t.format); put("type", t.type); put("title", t.title)
                if (t.freeClaims) put("freeClaims", true)
                putJsonArray("fields") {
                    t.fields.forEach { f ->
                        addJsonObject {
                            putJsonArray("path") { f.path.forEach { add(it) } }
                            put("label", f.label)
                            f.group?.let { put("group", it) }
                            if (f.preset) put("preset", true)
                            if (f.always) put("always", true)
                        }
                    }
                }
            }
        }
    }
}
