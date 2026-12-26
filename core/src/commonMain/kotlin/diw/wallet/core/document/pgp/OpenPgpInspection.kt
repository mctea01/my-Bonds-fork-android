package diw.wallet.core.document.pgp

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.CertInfo
import diw.wallet.core.document.Check
import diw.wallet.core.document.DocumentFormat
import diw.wallet.core.document.DocumentReport
import diw.wallet.core.document.DocumentTrustSource
import diw.wallet.core.document.SignatureFormat
import diw.wallet.core.document.SignatureInfo
import diw.wallet.core.document.TrustSummary
import kotlin.time.Instant

/**
 * Checks OpenPGP files for [diw.wallet.core.document.DocumentInspector]: detached signatures (with the content the
 * user linked), cleartext signed and signed messages, certificates, and encrypted messages (recipients only). A
 * signature is checked against the certificates in the wallet's OpenPGP list; its trust is the user's trust in that
 * certificate, raised from unverified to verified by a certification from a key the user made an introducer.
 */
internal object OpenPgpInspection {
    private val EXTENSIONS = setOf("asc", "sig", "gpg", "pgp")

    /** Whether [b] is OpenPGP data: an armor header, or a binary packet sequence whose first packet parses. */
    fun detect(b: ByteArray, name: String?): Boolean {
        if (b.isEmpty()) return false
        val head = b.copyOfRange(0, minOf(b.size, 4096)).decodeToString()
        if (head.trimStart().startsWith("-----BEGIN PGP ")) return true
        val h = b[0].toInt() and 0xFF
        if (h and 0x80 == 0) return false
        val tag = if (h and 0x40 != 0) h and 0x3F else (h shr 2) and 0x0F
        if (tag !in setOf(1, 2, 3, 4, 5, 6, 8, 10, 11, 18)) return false
        val ext = name?.substringAfterLast('.', "")?.lowercase()
        return when (tag) {
            2, 5, 6 -> runCatching { PgpEngines.current().firstPacket(b) }.getOrNull() == tag
            1, 3, 4, 18 -> true
            8, 11, 10 -> ext in EXTENSIONS
            else -> false
        }
    }

    private class Keyring(val engine: PgpEngine, val entries: List<Entry>) {
        class Entry(val cert: PgpCertFacts, val key: OpenPgpTrustedKey)

        /** The certificate and key named by the signature's issuer fingerprint, else by its key ID. */
        fun find(sig: PgpSigFacts): Pair<Entry, PgpKeyFacts>? {
            for (e in entries) for (k in e.cert.keys) if (sig.issuedBy(k)) return e to k
            return null
        }
    }

    private class Found(
        val sigs: List<PgpSigFacts>,
        val keys: List<OpenPgpKeyInfo>,
        val secret: Boolean,
        val literal: ByteArray?,
        val literalName: String?,
        val onePass: Boolean,
        val encrypted: PgpFileFacts?,
    )

    /** Every block of [data]: signatures, literal data (through compression), certificates, encrypted messages. */
    private fun walk(engine: PgpEngine, data: ByteArray): Found {
        val sigs = ArrayList<PgpSigFacts>()
        val keys = ArrayList<OpenPgpKeyInfo>()
        var secret = false
        var literal: ByteArray? = null
        var literalName: String? = null
        var onePass = false
        var encrypted: PgpFileFacts? = null
        for (block in OpenPgpArmor.blocks(data)) {
            val f = runCatching { engine.read(block) }.getOrNull() ?: continue
            sigs += f.signatures
            f.certificates.forEach { keys.add(PgpFacts.describe(it)) }
            if (f.secret) secret = true
            f.literal?.let { literal = it; literalName = f.literalName }
            if (f.onePass) onePass = true
            if (f.encrypted) { encrypted = f; break }
        }
        return Found(sigs, keys, secret, literal, literalName, onePass, encrypted)
    }

    suspend fun inspect(data: ByteArray, detached: ByteArray?, base: DocumentReport, trust: DocumentTrustSource, now: Instant): DocumentReport {
        val engine = PgpEngines.current()
        val keyring = Keyring(engine, trust.openPgpKeys().mapNotNull { k ->
            runCatching { engine.certificates(k.certificate).firstOrNull()?.let { Keyring.Entry(it, k) } }.getOrNull()
        })
        val text = runCatching { data.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
        if (text != null && text.trimStart().startsWith("-----BEGIN PGP SIGNED MESSAGE-----")) return cleartext(text, base, keyring, now)
        val report = base.copy(format = DocumentFormat.OPENPGP)
        val found = walk(engine, data)

        found.encrypted?.let { return encryptedReport(it, report) }
        val sigs = found.sigs
        if (found.keys.isNotEmpty() && sigs.isEmpty() && found.literal == null) {
            return report.copy(
                openPgp = OpenPgpReport(if (found.secret) OpenPgpKind.SECRET_KEYS else OpenPgpKind.PUBLIC_KEYS, keys = found.keys),
                notes = listOf(
                    if (found.secret) ct("core_pgpi_secret_file")
                    else ct("core_pgpi_public_file"),
                ),
            )
        }
        val content = found.literal
        if (content != null) {
            val infos = sigs.mapIndexed { i, s -> verify(s, content, keyring, label(i, sigs.size, ct("core_pgpi_signed_message")), now) }
            return report.copy(
                signatures = infos,
                openPgp = OpenPgpReport(
                    if (sigs.isEmpty() && !found.onePass) OpenPgpKind.LITERAL else OpenPgpKind.SIGNED_MESSAGE,
                    literalName = found.literalName, literalSize = content.size.toLong(), signers = signers(sigs),
                ),
                notes = listOf(ct("core_pgpi_content_start") + (found.literalName ?: ct("core_pgpi_unnamed")) + ct("core_pgpi_content_end", content.size)),
            )
        }
        if (sigs.isEmpty()) return report.copy(problems = listOf(ct("core_pgpi_nothing")))
        val infos = sigs.mapIndexed { i, s ->
            if (detached == null) missingContent(s, label(i, sigs.size, ct("core_pgpi_detached")))
            else verify(s, detached, keyring, label(i, sigs.size, ct("core_pgpi_detached")), now)
        }
        return report.copy(
            signatures = infos,
            openPgp = OpenPgpReport(OpenPgpKind.DETACHED_SIGNATURE, signers = signers(sigs)),
            notes = if (detached == null) listOf(ct("core_pgpi_detached_choose")) else emptyList(),
        )
    }

    private fun label(i: Int, n: Int, what: String) = if (n > 1) "$what ${i + 1}" else what

    private fun signers(sigs: List<PgpSigFacts>): List<String> = sigs.mapNotNull { s ->
        s.issuerFingerprints.firstOrNull()?.let { PgpFacts.hex(it) }
            ?: s.issuerKeyIds.firstOrNull()?.takeIf { id -> id.any { it != 0.toByte() } }?.let { PgpFacts.hex(it) }
    }.distinct()

    /** A cleartext signed message (RFC 9580 7): dash-escaping removed, trailing whitespace dropped, CRLF lines. */
    private fun cleartext(text: String, base: DocumentReport, keyring: Keyring, now: Instant): DocumentReport {
        val lines = text.trimStart().split("\n").map { it.removeSuffix("\r") }
        var i = 1
        while (i < lines.size && lines[i].isNotEmpty()) i++
        i++
        val body = ArrayList<String>()
        while (i < lines.size && lines[i] != "-----BEGIN PGP SIGNATURE-----") {
            body.add(lines[i].let { if (it.startsWith("- ")) it.substring(2) else it }.trimEnd(' ', '\t'))
            i++
        }
        if (i >= lines.size) return base.copy(format = DocumentFormat.OPENPGP, problems = listOf(ct("core_pgpi_clear_no_block")))
        val signed = body.joinToString("\r\n")
        val armored = lines.subList(i, lines.size).joinToString("\n").encodeToByteArray()
        val sigs = runCatching { keyring.engine.read(OpenPgpArmor.first(armored)).signatures }.getOrDefault(emptyList())
        val infos = sigs.mapIndexed { n, s -> verify(s, signed.encodeToByteArray(), keyring, label(n, sigs.size, ct("core_pgpi_cleartext")), now) }
        return base.copy(
            format = DocumentFormat.OPENPGP,
            signatures = infos,
            openPgp = OpenPgpReport(OpenPgpKind.CLEARTEXT_SIGNED, clearText = body.joinToString("\n"), signers = signers(sigs)),
            problems = if (sigs.isEmpty()) listOf(ct("core_pgpi_clear_bad_block")) else emptyList(),
        )
    }

    /** Recipients from the PKESK and SKESK packets, protection from the encrypted data packet. */
    private fun encryptedReport(f: PgpFileFacts, report: DocumentReport): DocumentReport {
        val recipients = f.recipients.map { r ->
            if (r.passphrase) OpenPgpRecipient(ct("core_pgpi_passphrase"), ct("core_pgpi_skesk", r.skeskVersion))
            else OpenPgpRecipient(PgpFacts.hex(r.key), OpenPgp.publicKeyAlgorithmName(r.algorithm))
        }
        val protection = when (f.protection) {
            PgpFileFacts.Protection.SED -> ct("core_pgpi_sed")
            PgpFileFacts.Protection.SEIPD_V1 -> ct("core_pgpi_seipd1")
            PgpFileFacts.Protection.SEIPD_V2, PgpFileFacts.Protection.GNUPG_AEAD -> ct("core_pgpi_aead")
            PgpFileFacts.Protection.NONE -> null
        }?.takeIf { recipients.isNotEmpty() }
        return report.copy(
            encrypted = true,
            openPgp = OpenPgpReport(OpenPgpKind.ENCRYPTED, recipients = recipients, encryption = protection),
            notes = listOf(ct("core_pgpi_encrypted", recipients.size)),
            problems = if (protection?.startsWith(ct("core_pgpi_legacy")) == true) listOf(ct("core_pgpi_no_integrity")) else emptyList(),
        )
    }

    private fun algorithmOf(s: PgpSigFacts) = OpenPgp.publicKeyAlgorithmName(s.keyAlgorithm) + " / " + OpenPgp.hashName(s.hashAlgorithm)

    private fun missingContent(s: PgpSigFacts, label: String) = SignatureInfo(
        format = SignatureFormat.OPENPGP,
        label = label,
        algorithm = algorithmOf(s),
        signer = null,
        chain = emptyList(),
        integrity = Check.NOT_CHECKED,
        coversWholeDocument = null,
        claimedTime = s.created,
        trust = null,
        certificateValidity = Check.NOT_CHECKED,
        problems = listOf(ct("core_pgpi_detached_needs")),
    )

    /** Verifies [s] over [content] with the list's certificates and judges the key's validity at the signing time. */
    private fun verify(s: PgpSigFacts, content: ByteArray, keyring: Keyring, label: String, now: Instant): SignatureInfo {
        val created = s.created
        val algorithm = algorithmOf(s)
        val type = when (s.type) {
            0x00 -> ct("core_pgpi_binary")
            0x01 -> ct("core_pgpi_text")
            else -> ct("core_pgpi_type") + s.type.toString(16)
        }
        val found = keyring.find(s) ?: return SignatureInfo(
            format = SignatureFormat.OPENPGP,
            label = label,
            algorithm = algorithm,
            signer = null,
            chain = emptyList(),
            integrity = Check.NOT_CHECKED,
            coversWholeDocument = true,
            claimedTime = created,
            trust = null,
            certificateValidity = Check.NOT_CHECKED,
            problems = listOf(
                ct("core_pgpi_no_signer_key") + (signers(listOf(s)).firstOrNull() ?: ct("core_pgpi_unlabeled")) +
                    ct("core_pgpi_no_signer_key_end"),
            ),
            notes = listOf(ct("core_pgpi_sig_type", type)),
        )
        val (entry, key) = found
        val cert = entry.cert
        val master = cert.primary
        val isMaster = key.primary
        val problems = ArrayList<String>()
        val notes = ArrayList<String>()
        notes += ct("core_pgpi_sig_type", type)
        notes += ct("core_pgpi_signing_key") + OpenPgpPackets.fingerprintText(key.fingerprint) + ct("core_paren_open_space") + PgpFacts.algorithmName(key) + ct("core_paren_close")
        if (!isMaster) notes += ct("core_pgpi_primary_key") + OpenPgpPackets.fingerprintText(master.fingerprint)

        val checked: Boolean? = runCatching { keyring.engine.verify(cert.encoded, key.fingerprint, s.packet, content) }.getOrElse { false }
        val integrity = checked == true
        if (checked == null) problems += ct("core_pgpi_unverifiable") + algorithm
        var integrityCheck = if (integrity) Check.PASS else Check.FAIL
        if (integrity && s.hashAlgorithm in setOf(1, 2, 3)) {
            integrityCheck = Check.WARN
            problems += ct("core_pgpi_uses") + OpenPgp.hashName(s.hashAlgorithm) + ct("core_pgpi_insecure")
        }
        if (!integrity) problems += ct("core_pgpi_mismatch")

        var validity = Check.PASS
        val keyCreated = key.created
        val validSeconds = key.validSeconds
        if (created < keyCreated) { validity = Check.FAIL; problems += ct("core_pgpi_before_key") }
        if (validSeconds > 0 && created > keyCreated + validSeconds) { validity = Check.FAIL; problems += ct("core_pgpi_key_expired") }
        if (s.expiration > 0 && now.epochSeconds > created + s.expiration) {
            validity = Check.FAIL
            problems += ct("core_pgpi_sig_expired")
        }
        // Only a key the wallet read from the holder's card may lack a binding; anything else could be a foreign
        // subkey placed under a trusted primary key in a copy stripped of its signatures.
        if (!isMaster && key.hex !in entry.key.cardKeys) {
            if (!key.bound) { validity = Check.FAIL; problems += ct("core_pgpi_subkey_unbound") }
            else {
                val flags = key.flags
                if (flags != 0 && flags and PgpFacts.FLAG_SIGN == 0) { validity = Check.FAIL; problems += ct("core_pgpi_subkey_no_sign") }
            }
        }
        for (k in listOfNotNull(master, key.takeIf { !isMaster })) {
            if (!k.revoked) continue
            val soft = soft(k.revocationReason)
            val kIsMaster = k.primary
            if (!soft || created >= k.revokedAt) {
                validity = Check.FAIL
                problems += (if (kIsMaster) ct("core_pgpi_primary") else ct("core_pgpi_subkey")) + ct("core_pgpi_revoked") + (if (soft) ct("core_pgpi_signed_after") else ct("core_pgpi_compromised"))
            } else notes += (if (kIsMaster) ct("core_pgpi_primary") else ct("core_pgpi_subkey")) + ct("core_pgpi_retired")
        }

        val (tier, anchor) = tierOf(entry, keyring, now)
        if (entry.key.trust == OpenPgpTrust.DISTRUSTED) problems += ct("core_pgpi_distrusted")
        if (tier == "T3") problems += ct("core_pgpi_unverified")
        val uid = cert.userIds.firstOrNull()
        val expires = validSeconds.takeIf { it > 0 }?.let { keyCreated + it } ?: 253402300799L
        val signer = CertInfo(
            subject = uid ?: entry.key.name,
            issuer = ct("core_pgpi_issuer_start") + entry.key.trust.title + ct("core_paren_close"),
            commonName = uid ?: entry.key.name,
            serialHex = key.hex,
            notBefore = keyCreated,
            notAfter = expires,
            der = "",
            publicKey = PgpFacts.algorithmName(key),
        )
        return SignatureInfo(
            format = SignatureFormat.OPENPGP,
            label = label,
            algorithm = algorithm,
            signer = signer,
            chain = listOf(signer),
            integrity = integrityCheck,
            coversWholeDocument = true,
            claimedTime = created,
            trust = TrustSummary(tier, null, false, anchor, if (tier == "T4") listOf("UNKNOWN_ANCHOR") else listOf("USER_ANCHOR")),
            certificateValidity = validity,
            signerName = uid,
            problems = problems,
            notes = notes,
        )
    }

    /** A revocation for a superseded (1), retired (3) or no longer used (32) key: signatures made before it stay valid. */
    private fun soft(reason: Int?): Boolean = reason in setOf(1, 3, 32)

    /**
     * The tier of a signature by [entry]: the user's own trust, raised from unverified to T2 when a user ID carries a
     * valid certification by a key the user verified and made an introducer.
     */
    private fun tierOf(entry: Keyring.Entry, keyring: Keyring, now: Instant): Pair<String, String> = when (entry.key.trust) {
        OpenPgpTrust.OWN_CARD, OpenPgpTrust.VERIFIED -> "T2" to entry.key.name + ct("core_paren_open_space") + entry.key.trust.title + ct("core_paren_close")
        OpenPgpTrust.DISTRUSTED -> "T4" to entry.key.name + ct("core_pgpi_anchor_distrusted")
        OpenPgpTrust.UNVERIFIED -> {
            val introducer = introducerOf(entry, keyring, now)
            if (introducer != null) "T2" to entry.key.name + ct("core_pgpi_certified_by") + introducer + ct("core_pgpi_certified_end")
            else "T3" to entry.key.name + ct("core_pgpi_anchor_unverified")
        }
    }

    /**
     * The introducer whose certification of one of [entry]'s user IDs holds: made by the introducer's primary key while
     * it was valid (created, not expired, not revoked as compromised, or made before a retirement), not expired itself,
     * and not withdrawn by a later certification revocation from the same key.
     */
    private fun introducerOf(entry: Keyring.Entry, keyring: Keyring, now: Instant): String? {
        val introducers = keyring.entries.filter { it.key.introducer && (it.key.trust == OpenPgpTrust.VERIFIED || it.key.trust == OpenPgpTrust.OWN_CARD) && it !== entry }
        for (intro in introducers) {
            val made = runCatching { keyring.engine.certifications(entry.cert.encoded, intro.cert.encoded) }.getOrNull() ?: emptyList()
            for (c in made) {
                if (c.type !in 0x10..0x13) continue
                if (!introducerValidAt(intro.cert, c, now)) continue
                val withdrawn = made.any { r -> r.type == 0x30 && r.userIndex == c.userIndex && r.created >= c.created }
                if (!withdrawn) return intro.key.name
            }
        }
        return null
    }

    /** Whether the introducer's primary key could certify when [c] was made, and [c] has not expired. */
    private fun introducerValidAt(intro: PgpCertFacts, c: PgpCertification, now: Instant): Boolean {
        val made = c.created
        val master = intro.primary
        if (made < master.created) return false
        val valid = master.validSeconds
        if (valid > 0 && made > master.created + valid) return false
        if (c.expiration > 0 && now.epochSeconds > made + c.expiration) return false
        if (!master.revoked) return true
        return soft(master.revocationReason) && made < master.revokedAt
    }
}
