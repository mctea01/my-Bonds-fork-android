package diw.wallet.core.document.derived

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentInspector
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.zkpdf.ZkPdfEvidence
import diw.wallet.core.document.zkpdf.ZkPdfProfile
import diw.wallet.core.document.zkpdf.ZkPdfVerifier
import diw.wallet.core.util.obj
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.util.str
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.util.fromBase64
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * What checking a zkPDF bundle needs: the pinned templates by identifier (test templates only in the test
 * environment) and the engine with the verification keys, or null where this device has none.
 */
class ZkPdfContext(val profiles: (String) -> ZkPdfProfile?, val engine: suspend () -> ZkPdfEngine?)

/** One piece of evidence of a derived credential, as the verifier sees it. */
data class EvidenceResult(
    val type: String,
    val title: String,
    val check: Check,
    val detail: String,
    /** The zero-knowledge proofs behind this entry, for a verifier that checks them again on its own. */
    val proofs: List<diw.wallet.core.zk.ZkBrowserProof> = emptyList(),
    /**
     * This entry checked the issuing authority's own signature over every value the holder disclosed (passive
     * authentication of a travel document, redone to a trusted CSCA, with every disclosed value matching the chip).
     */
    val authority: Boolean = false,
)

/**
 * Verifier side of [DerivedCredentials]: checks each evidence entry of a derived credential. The time stamp is
 * verified here; the document signature check is the issuing wallet's statement, which a verifier without the
 * document cannot repeat.
 */
object DerivedEvidence {
    /**
     * [credential] is the issuer-signed SD-JWT VC payload, whose document object and evidence array are read.
     * [own] words the signature statement for the holder whose wallet made it, instead of for a verifier.
     */
    suspend fun verify(
        credential: JsonObject,
        trust: DocumentTrustSource?,
        own: Boolean = false,
        /** The disclosed claims of the presentation (or every claim, for the holder's own view), by name. */
        disclosed: Map<String, JsonElement> = emptyMap(),
        /** How to check a zkPDF bundle among [disclosed]; null leaves it unchecked. */
        zk: ZkPdfContext? = null,
        now: Instant = Clock.System.now(),
    ): List<EvidenceResult> {
        val document = credential.obj("document")
        val sha256 = document?.str("sha256")
        val evidence = (credential["evidence"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val listed = evidence.flatMap { e ->
            when (e.str("type")) {
                DerivedCredentials.EVIDENCE_TIMESTAMP -> listOf(timestamp(e, sha256, trust))
                DerivedCredentials.EVIDENCE_SIGNATURE -> listOf(signature(e, own))
                TravelDocumentFields.EVIDENCE -> TravelDocumentFields.verify(e, disclosed, trust, own, now)
                IdentityBundle.EVIDENCE -> IdentityBundle.verify(e, disclosed, own)
                else -> listOf(EvidenceResult(e.str("type") ?: "", ct("core_ev_other"), Check.NOT_CHECKED, ct("core_ev_unknown")))
            }
        }
        val bundle = disclosed[ZkPdfEvidence.CLAIM] ?: return listed
        return listed + zkPdf(bundle, credential, disclosed, trust, zk, now)
    }

    /**
     * The zkPDF bundle of a derived credential (p4-zkp.md 5.1): the proof itself, then each disclosed field and date
     * condition it covers. The proof is bound to the credential's own key (cnf.jwk), so it cannot be moved to another
     * credential.
     */
    private suspend fun zkPdf(
        bundle: JsonElement,
        credential: JsonObject,
        disclosed: Map<String, JsonElement>,
        trust: DocumentTrustSource?,
        zk: ZkPdfContext?,
        now: Instant,
    ): List<EvidenceResult> {
        val title = ct("core_ev_zkpdf_title")
        val evidence = bundle as? JsonObject ?: return listOf(EvidenceResult(ZkPdfEvidence.TYPE, title, Check.FAIL, ct("core_ev_zkpdf_bad")))
        val jwk = credential.obj("cnf")?.obj("jwk") ?: return listOf(EvidenceResult(ZkPdfEvidence.TYPE, title, Check.FAIL, ct("core_ev_no_key")))
        if (zk == null || trust == null) return listOf(EvidenceResult(ZkPdfEvidence.TYPE, title, Check.NOT_CHECKED, ct("core_ev_zkpdf_unchecked")))
        val v = ZkPdfVerifier.verify(evidence, disclosed, jwk, zk.profiles, zk.engine(), trust, now)
        return buildList {
            // Only proofs whose statement was checked here are offered for a second check elsewhere.
            add(EvidenceResult(ZkPdfEvidence.TYPE, title, v.check, v.summary + (v.profile?.let { ct("core_ev_zkpdf_profile", it.id) } ?: ""),
                if (v.check == Check.NOT_CHECKED) emptyList() else ZkPdfVerifier.browserProofs(evidence)))
            v.fields.forEach { add(EvidenceResult(ZkPdfEvidence.TYPE, ct("core_ev_zkpdf_field", it.label), it.check, it.detail)) }
            if (v.check != Check.FAIL && v.check != Check.NOT_CHECKED) {
                v.predicates.forEach { add(EvidenceResult(ZkPdfEvidence.TYPE, ct("core_ev_zkpdf_condition"), Check.PASS, ct("core_ev_zkpdf_proved", it.text))) }
                if (v.hidden.isNotEmpty()) {
                    add(EvidenceResult(ZkPdfEvidence.TYPE, ct("core_ev_zkpdf_hidden_title"), Check.NOT_CHECKED, ct("core_ev_zkpdf_hidden", v.hidden.joinToString(ct("core_sep_list")))))
                }
            }
        }
    }

    private suspend fun timestamp(e: JsonObject, sha256: String?, trust: DocumentTrustSource?): EvidenceResult {
        val title = ct("core_ev_ts_title")
        val token = e.str("token")?.let { runCatching { it.fromBase64() }.getOrNull() }
            ?: return EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.FAIL, ct("core_ev_ts_unreadable"))
        val digest = sha256?.let { runCatching { unhex(it) }.getOrNull() }?.takeIf { it.size == 32 }
            ?: return EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.FAIL, ct("core_ev_no_digest"))
        if (trust == null) return EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.NOT_CHECKED, ct("core_ev_ts_unchecked"))
        val info = DocumentInspector.verifyTimestampDigest(token, digest, trust)
        val time = displayTime(Instant.fromEpochSeconds(info.time))
        return when {
            info.imprint == Check.FAIL -> EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.FAIL, ct("core_ev_ts_other_doc"))
            info.signature != Check.PASS -> EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.FAIL, ct("core_ev_ts_sig_bad"))
            info.trusted -> EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.PASS,
                ct("core_ev_ts_proves", info.tsa ?: ct("core_tsa"), time) + tierNote(info.trust?.tier))
            else -> EvidenceResult(DerivedCredentials.EVIDENCE_TIMESTAMP, title, Check.WARN,
                ct("core_ev_ts_untrusted", info.tsa ?: ct("core_unknown"), time))
        }
    }

    /** Taipei time, minute precision. */
    private fun displayTime(t: Instant): String {
        val local = t.toLocalDateTime(TimeZone.of("Asia/Taipei"))
        fun two(n: Int) = n.toString().padStart(2, '0')
        return ct("core_ev_taipei_time", local.year, two(local.month.ordinal + 1), two(local.day), two(local.hour), two(local.minute))
    }

    private fun tierNote(tier: String?): String = tier?.let { ct("core_ev_tsa_tier", it) } ?: ""

    private fun signature(e: JsonObject, own: Boolean): EvidenceResult {
        val title = ct("core_ev_sig_title")
        val verdict = e.str("verdict")
        val sigs = (e["signatures"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        val tiers = sigs.mapNotNull { it.str("trustTier") }.distinct().sorted()
        val official = sigs.any { (it["official"] as? JsonPrimitive)?.content == "true" }
        val text = when (verdict) {
            "VALID" -> ct("core_ev_sig_valid")
            "PARTIAL" -> ct("core_ev_sig_partial")
            "INVALID" -> ct("core_ev_sig_invalid")
            else -> ct("core_ev_sig_unsigned")
        }
        val result = text + (if (tiers.isNotEmpty()) ct("core_ev_sig_tiers", tiers.joinToString(ct("core_sep_list"))) else "") + (if (official) ct("core_ev_official") else "")
        val checkedAt = e.str("checkedAt")?.let { runCatching { Instant.parse(it) }.getOrNull() }?.let { displayTime(it) } ?: ct("core_ev_unknown_time")
        val detail = if (own) {
            ct("core_ev_sig_own", checkedAt, result)
        } else {
            ct("core_ev_sig_presenter", checkedAt, result)
        }
        return EvidenceResult(DerivedCredentials.EVIDENCE_SIGNATURE, title, Check.NOT_CHECKED, detail)
    }

    private fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0)
        return ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
