package diw.wallet.core.document

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.c2pa.C2paBindings
import diw.wallet.core.document.c2pa.C2paInfo
import diw.wallet.core.document.c2pa.C2paManifest
import diw.wallet.core.document.c2pa.C2paManifestInfo
import diw.wallet.core.document.c2pa.C2paManifests
import diw.wallet.core.document.c2pa.C2paStatus
import diw.wallet.core.document.c2pa.C2paStore
import diw.wallet.core.document.c2pa.C2paValidation
import diw.wallet.core.pki.Cert
import diw.wallet.core.trust.TrustRole
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Instant

/**
 * Verifies the content credentials of a file (any container of C2paContainers, or a sidecar with its asset): every manifest's COSE claim signature with its certificate chain
 * (judged with [TrustRole.CONTENT], whose built-in anchors are the C2PA trust list) and time stamps, the hashed URIs
 * of the assertions, the structural rules of C2PA 2.5 ([C2paValidation]), the active manifest's hard binding over the
 * file, and CAWG identity assertions ([CawgIdentities]). Results use the C2PA and CAWG specifications' status codes.
 */
internal class C2paSignatures(private val pki: PkiCore, private val checks: CmsCore, trust: DocumentTrustSource) {
    private val cawg = CawgIdentities(pki, checks, trust)


    suspend fun inspect(store: C2paStore, now: Instant): Pair<C2paInfo, SignatureInfo?> {
        val active = store.active
        var activeSignature: SignatureInfo? = null
        // Only claims whose signature is valid may redact assertions of their ingredients (C2PA 14.10.2).
        val verified = store.manifests.filter { claimValid(it) }.map { it.label }.toSet()
        val infos = store.manifests.map { m ->
            val statuses = ArrayList<C2paStatus>()
            val isActive = m === active
            statuses += C2paManifests.assertionStatuses(store, m, verified)
            statuses += C2paValidation.check(store, m, isActive, verified)
            statuses += C2paBindings.updateRules(m)
            if (isActive) statuses += store.problems
            val bindings = if (isActive) C2paManifests.bindingStatuses(store, m) else emptyList()
            val binding = bindings.firstOrNull()
            statuses += bindings
            val sig = claimSignature(m, statuses, binding, now)
            if (isActive) activeSignature = sig
            C2paManifestInfo(
                label = m.label,
                active = isActive,
                claimVersion = m.claimVersion,
                title = m.claim.text("dc:title"),
                format = m.claim.text("dc:format"),
                generator = C2paManifests.generator(m),
                instanceId = m.claim.text("instanceID"),
                signer = sig?.signerName ?: sig?.signer?.subject,
                signedAt = sig?.timestamp?.takeIf { it.imprint == Check.PASS }?.time,
                actions = C2paManifests.actions(m),
                ingredients = C2paManifests.ingredients(store, m),
                authors = C2paManifests.authors(m),
                identities = cawg.validate(store, m, sig?.timestamp, now),
                training = C2paManifests.training(m),
                assertions = C2paManifests.labels(m),
                statuses = statuses,
                specVersion = C2paManifests.specVersion(m),
                allActionsIncluded = C2paManifests.allActionsIncluded(m),
                declarations = C2paManifests.declarations(m),
            )
        }.sortedByDescending { it.active }
        return C2paInfo(active?.label, infos, store.container) to activeSignature
    }

    /** Whether [m]'s claim signature verifies with an allowed algorithm and a key of its kind (C2PA 12.3.1). */
    private fun claimValid(m: C2paManifest): Boolean {
        val cose = m.cose ?: return false
        val signer = cose.chain.firstNotNullOfOrNull { Cert.orNull(it) } ?: return false
        if (cose.payload != null && !cose.payload.contentEquals(m.claimBytes)) return false
        return cose.algorithm in CoseCrypto.ALLOWED && CoseCrypto.keyFits(cose.algorithm, signer) &&
            CoseCrypto.verify(cose.algorithm, cose.signature, C2paManifests.toBeSigned(cose.protectedBytes, m.claimBytes), signer)
    }

    private suspend fun claimSignature(m: C2paManifest, statuses: MutableList<C2paStatus>, binding: C2paStatus?, now: Instant): SignatureInfo? {
        val url = C2paManifests.absolute(m, "self#jumbf=c2pa.signature")
        val label = ct("core_c2pa_prefix") + (m.claim.text("dc:title") ?: m.label)
        val cose = m.cose ?: run {
            statuses += C2paStatus("claimSignature.missing", url, false, ct("core_c2pa_no_claim_sig"))
            return checks.failed(SignatureFormat.C2PA, label, ct("core_c2pa_claim_unsigned"))
        }
        val problems = ArrayList<String>()
        val notes = ArrayList<String>()
        val holders = cose.chain.mapNotNull { Cert.orNull(it) }
        val signer = holders.firstOrNull()
        // The signature always covers the claim as parsed; an embedded payload that is not that claim is a mismatch.
        val payloadMismatch = cose.payload != null && !cose.payload.contentEquals(m.claimBytes)
        // C2PA 12.3.1: only the listed algorithms, each with a key of its own kind (curve, RSA size, ML-DSA parameter set).
        val allowed = cose.algorithm in CoseCrypto.ALLOWED
        val keyFits = signer == null || CoseCrypto.keyFits(cose.algorithm, signer)
        val valid = claimValid(m)
        val algName = CoseCrypto.algorithmName(cose.algorithm) ?: "-"
        val why = when {
            signer == null -> ct("core_sig_no_signing_cert")
            !allowed -> ct("core_cawg_alg_unsupported", algName)
            !keyFits -> ct("core_c2pa_key_alg_mismatch", algName)
            payloadMismatch -> ct("core_c2pa_payload_other")
            else -> ct("core_c2pa_claim_sig_invalid")
        }
        if (!allowed) statuses += C2paStatus("algorithm.unsupported", url, false, why)
        statuses += if (valid) C2paStatus("claimSignature.validated", url, true)
        else C2paStatus("claimSignature.mismatch", url, false, why)
        if (!valid) problems.add(if (signer == null) ct("core_c2pa_no_x5chain") else "C2PA $why")

        // C2PA 14.8.1.1: a header with more than one token is malformed and its time stamps are ignored. Time stamp
        // problems are informational: the claim is then judged at the current time.
        val tokens = cose.timestamps.groupBy { it.first }
        tokens.filterValues { it.size > 1 }.keys.forEach { statuses += C2paStatus("timeStamp.malformed", url, false, ct("core_c2pa_tst_multiple", it), informational = true) }
        val timestamp = tokens.values.firstOrNull { it.size == 1 }?.single()?.let { (header, token) ->
            val tok = CmsCore.tokenOf(token)
            val covered = buildList {
                if (header == "sigTst2") addAll(CoseCrypto.v2Covered(cose))
                add(C2paManifests.counterSigned(cose.protectedBytes, m.claimBytes))
            }
            val tries = covered.map { checks.timestamp(tok, it) }
            tries.firstOrNull { it.imprint == Check.PASS } ?: tries.first()
        }
        if (timestamp != null) {
            statuses += if (timestamp.imprint == Check.PASS && timestamp.signature == Check.PASS) C2paStatus("timeStamp.validated", url, true, timestamp.tsa)
            else C2paStatus("timeStamp.mismatch", url, false, timestamp.problems.firstOrNull(), informational = true)
            statuses += if (timestamp.trusted) C2paStatus("timeStamp.trusted", url, true, timestamp.tsa)
            else C2paStatus("timeStamp.untrusted", url, false, timestamp.tsa, informational = true)
        }

        // Every failure code of the manifest's content (hashes, structure, actions, hard binding) makes it invalid; a
        // binding that could not be checked only lowers the result.
        val failedHashes = statuses.filter { it.failsIntegrity && !(it.url == url && (it.code.startsWith("claimSignature") || it.code == "algorithm.unsupported")) }
        failedHashes.forEach { problems.add(it.explanation ?: it.code) }
        val integrity = when {
            !valid || failedHashes.isNotEmpty() -> Check.FAIL
            binding != null && !binding.success -> { notes.add(binding.explanation ?: ct("core_c2pa_no_hard_binding")); Check.WARN }
            else -> Check.PASS
        }
        notes.add(ct("core_c2pa_generator") + (C2paManifests.generator(m) ?: ct("core_c2pa_unstated_cap")))
        val info = checks.evaluate(
            SignatureFormat.C2PA, label, CoseCrypto.algorithmName(cose.algorithm), signer, holders, integrity, null, timestamp,
            cose.ocsps, emptyList(), now, problems, notes,
            coversWhole = binding?.let { if (it.success) true else if (it.code.endsWith("notChecked")) null else false },
            role = TrustRole.CONTENT,
        )
        info.trust?.let { t ->
            statuses += if ("CERTIFICATE_CONSTRAINT" in t.labels) C2paStatus("signingCredential.invalid", url, false, ct("core_x509_c_c2pa_profile"))
            else if ("UNKNOWN_ANCHOR" in t.labels || t.tier == "T4") C2paStatus("signingCredential.untrusted", url, false, ct("core_signing_cert_untrusted"))
            else C2paStatus("signingCredential.trusted", url, true, t.anchorName)
        }
        if (info.certificateValidity == Check.FAIL) statuses += C2paStatus("signingCredential.invalid", url, false, info.problems.lastOrNull())
        return info
    }

    private fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull
}
