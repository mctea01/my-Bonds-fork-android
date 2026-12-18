package diw.wallet.core.document.pgp

import diw.wallet.core.i18n.ct

/**
 * A transferable public key (RFC 9580 10.1): the primary key, its direct signatures, user IDs and user attributes
 * with their signatures, and subkeys with theirs. Read from a public or a secret key sequence; a secret key keeps only
 * its public part. Signatures are only trusted once they verify: expiry, key flags, bindings and revocations all come
 * from signatures checked against the primary key.
 */
internal class PgpCert(
    val primary: PgpKey,
    val keySigs: List<PgpSig>,
    val users: List<User>,
    val subkeys: List<Sub>,
    val hadSecret: Boolean = false,
) {
    /** A user ID (tag 13) or user attribute (tag 17) with its signatures. */
    class User(val tag: Int, val body: ByteArray, val sigs: List<PgpSig>) {
        val text: String? get() = if (tag == 13) body.decodeToString() else null

        /** The user ID as a certification hashes it (RFC 9580 5.2.4). */
        fun hashed(sigVersion: Int): ByteArray =
            if (sigVersion < 4) body else byteArrayOf(if (tag == 13) 0xB4.toByte() else 0xD1.toByte()) + PgpBytes.u32(body.size.toLong()) + body
    }

    class Sub(val key: PgpKey, val sigs: List<PgpSig>)

    val userIds: List<String> get() = users.mapNotNull { it.text }

    val keys: List<PgpKey> get() = listOf(primary) + subkeys.map { it.key }

    fun isPrimary(k: PgpKey) = k === primary

    /** The binary certificate: new-format packets, without trust packets. */
    fun encode(): ByteArray {
        val parts = ArrayList<ByteArray>()
        parts.add(OpenPgpPackets.packet(6, primary.body))
        keySigs.forEach { parts.add(OpenPgpPackets.packet(2, it.body)) }
        users.forEach { u ->
            parts.add(OpenPgpPackets.packet(u.tag, u.body))
            u.sigs.forEach { parts.add(OpenPgpPackets.packet(2, it.body)) }
        }
        subkeys.forEach { s ->
            parts.add(OpenPgpPackets.packet(14, s.key.body))
            s.sigs.forEach { parts.add(OpenPgpPackets.packet(2, it.body)) }
        }
        return PgpBytes.concat(parts)
    }

    // ---------------------------------------------------------------- verification

    private val checked = HashMap<Pair<PgpSig, PgpKey>, Boolean>()

    /** Whether [sig] by [signer] verifies over [data] (prepared key and user ID material); results are cached. */
    private fun verifies(sig: PgpSig, signer: PgpKey, data: () -> ByteArray): Boolean = checked.getOrPut(sig to signer) {
        runCatching {
            val hash = sig.digest(data()) ?: return@runCatching false
            PgpAlgorithms.verify(signer, sig, hash) == true
        }.getOrDefault(false)
    }

    /** A self-signature over the primary key alone (direct key 0x1F or key revocation 0x20). */
    private fun verifiesKeySig(sig: PgpSig): Boolean = verifies(sig, primary) { primary.hashed() }

    /** A certification of [user] by [signer] (the primary key for self-certifications). */
    fun verifiesCertification(sig: PgpSig, user: User, signer: PgpKey): Boolean =
        verifies(sig, signer) { primary.hashed() + user.hashed(sig.version) }

    /** A subkey binding (0x18) or subkey revocation (0x28) of [sub] by the primary key. */
    private fun verifiesSubkeySig(sig: PgpSig, sub: Sub): Boolean = verifies(sig, primary) { primary.hashed() + sub.key.hashed() }

    /** The self-certifications of user IDs that verify, in packet order. */
    private fun selfCertifications(): List<PgpSig> = users.flatMap { u ->
        u.sigs.filter { it.isCertification && it.issuedBy(primary) && verifiesCertification(it, u, primary) }
    }

    private fun directKeySigs(): List<PgpSig> = keySigs.filter { it.type == 0x1F && it.issuedBy(primary) && verifiesKeySig(it) }

    /** The first subkey binding of [sub] that verifies with the primary key. */
    fun validBinding(sub: Sub): PgpSig? = sub.sigs.firstOrNull { it.type == 0x18 && verifiesSubkeySig(it, sub) }

    fun subOf(key: PgpKey): Sub? = subkeys.firstOrNull { it.key === key }

    /** A revocation of [key] (key revocation for the primary key, subkey revocation otherwise) that verifies. */
    fun revocation(key: PgpKey): PgpSig? {
        if (isPrimary(key)) return keySigs.firstOrNull { it.type == 0x20 && verifiesKeySig(it) }
        val sub = subOf(key) ?: return null
        return sub.sigs.firstOrNull { it.type == 0x28 && verifiesSubkeySig(it, sub) }
    }

    /**
     * Key flags of the primary key: from the verified direct-key signatures, then the user ID self-certifications;
     * the first that carries flags.
     */
    fun primaryFlags(): Int = (directKeySigs() + selfCertifications()).map { it.keyFlags }.firstOrNull { it != 0 } ?: 0

    /**
     * Seconds the key is valid after its creation, 0 for no limit: v3 keys carry days; the primary key takes the key
     * expiration of its newest self-certification (positive, casual, persona, generic in that order) and then of its
     * newest direct-key signature; a subkey takes that of its newest verified binding.
     */
    fun validSeconds(key: PgpKey): Long {
        if (key.version < 4) return key.v3Days * 86_400L
        fun newest(sigs: List<PgpSig>): Long? = sigs.filter { it.keyExpiration != null }.maxByOrNull { it.created }?.keyExpiration
        if (isPrimary(key)) {
            val certs = selfCertifications()
            for (type in intArrayOf(0x13, 0x12, 0x11, 0x10)) newest(certs.filter { it.type == type })?.let { return it }
            newest(directKeySigs())?.let { return it }
            return 0
        }
        val sub = subOf(key) ?: return 0
        return newest(sub.sigs.filter { it.type == 0x18 && verifiesSubkeySig(it, sub) }) ?: 0
    }

    /** Expiry as epoch seconds, or null for none. */
    fun expires(key: PgpKey): Long? = validSeconds(key).takeIf { it > 0 }?.let { key.created + it }

    // ---------------------------------------------------------------- description

    /** The wallet's view of this certificate; a subkey without a valid binding is usable for nothing, unless in [cardKeys]. */
    fun describe(cardKeys: Set<String> = emptySet()): OpenPgpKeyInfo = OpenPgpKeyInfo(
        fingerprint = PgpBytes.hex(primary.fingerprint),
        version = primary.version,
        userIds = userIds,
        primary = keyInfo(primary, primaryFlags()),
        subkeys = subkeys.map { s ->
            keyInfo(s.key, validBinding(s)?.keyFlags ?: if (PgpBytes.hex(s.key.fingerprint) in cardKeys) 0 else -1)
        },
        hadSecret = hadSecret,
    )

    /** [flags] -1 marks a subkey whose binding does not verify: listed, but usable for nothing. */
    private fun keyInfo(k: PgpKey, flags: Int): OpenPgpSubkeyInfo = OpenPgpSubkeyInfo(
        fingerprint = PgpBytes.hex(k.fingerprint),
        algorithm = algorithmName(k),
        created = k.created,
        expires = expires(k),
        revoked = revocation(k) != null,
        canSign = flags != -1 && k.canSignAlgorithm && (flags == 0 || flags and FLAG_SIGN != 0),
        canEncrypt = flags != -1 && k.canEncryptAlgorithm && (flags == 0 || flags and FLAG_ENCRYPT != 0),
    )

    /**
     * The key to encrypt to: a subkey whose binding allows encryption and that is neither revoked nor expired, else
     * the primary key under the same rules. A subkey the wallet read from the holder's card ([cardKeys]) needs no
     * binding; a certificate the wallet built from a card has none.
     */
    fun encryptionKey(cardKeys: Set<String>, now: Long): PgpKey? {
        val primaryRevoked = revocation(primary) != null
        subkeys.firstOrNull { s ->
            s.key.canEncryptAlgorithm && PgpBytes.hex(s.key.fingerprint) in cardKeys && validBinding(s) == null &&
                revocation(s.key) == null && !primaryRevoked
        }?.let { return it.key }
        if (primaryRevoked) return null
        fun usable(k: PgpKey, flags: Int): Boolean = k.canEncryptAlgorithm && revocation(k) == null &&
            (expires(k)?.let { it > now } ?: true) && (flags == 0 || flags and FLAG_ENCRYPT != 0)
        for (s in subkeys) {
            val binding = validBinding(s) ?: continue
            if (binding.keyFlags != 0 && usable(s.key, binding.keyFlags)) return s.key
        }
        val flags = primaryFlags()
        return primary.takeIf { flags != 0 && usable(it, flags) }
    }

    companion object {
        const val FLAG_SIGN = 0x02
        const val FLAG_ENCRYPT = 0x04 or 0x08

        /**
         * The certificates in a packet sequence (public or secret keys). Reading stops at the first packet that
         * belongs to neither; a malformed key ends the sequence the way Bouncy Castle's object factory does.
         */
        fun read(packets: List<PgpPacket>): List<PgpCert> {
            val out = ArrayList<PgpCert>()
            var i = 0
            while (i < packets.size) {
                val p = packets[i]
                when (p.tag) {
                    10, 12 -> { i++; continue }
                    5, 6 -> {}
                    else -> return out
                }
                val secret = p.tag == 5
                val primary = runCatching { if (secret) PgpKey.parseSecret(p.body) else PgpKey.parse(p.body) }.getOrNull() ?: return out
                i++
                val keySigs = ArrayList<PgpSig>()
                val users = ArrayList<Triple<Int, ByteArray, ArrayList<PgpSig>>>()
                val subs = ArrayList<Pair<PgpKey?, ArrayList<PgpSig>>>()
                var target: ArrayList<PgpSig> = keySigs
                while (i < packets.size) {
                    val q = packets[i]
                    when (q.tag) {
                        2 -> runCatching { PgpSig.parse(q.body) }.getOrNull()?.let { target.add(it) }
                        12, 10 -> {}
                        13, 17 -> {
                            val list = ArrayList<PgpSig>()
                            users.add(Triple(q.tag, q.body, list))
                            target = list
                        }
                        7, 14 -> {
                            val list = ArrayList<PgpSig>()
                            val key = runCatching { if (q.tag == 7) PgpKey.parseSecret(q.body) else PgpKey.parse(q.body) }.getOrNull()
                            subs.add(key to list)
                            target = list
                        }
                        else -> break
                    }
                    i++
                }
                out.add(
                    PgpCert(
                        primary, keySigs,
                        users.map { (tag, body, sigs) -> User(tag, body, sigs) },
                        subs.mapNotNull { (k, sigs) -> k?.let { Sub(it, sigs) } },
                        secret,
                    ),
                )
                if (i < packets.size && packets[i].tag !in setOf(5, 6, 10, 12)) return out
            }
            return out
        }

        /** The first certificate of a binary or armored certificate, or null. */
        fun first(data: ByteArray): PgpCert? = read(PgpReader.packets(OpenPgpArmor.dearmor(data), lenient = true)).firstOrNull()

        /** A certificate holding only the key packet body [keyBody], as a card key without signatures. */
        fun bare(keyBody: ByteArray): PgpCert = PgpCert(PgpKey.parse(keyBody), emptyList(), emptyList(), emptyList())

        /**
         * [old] and [update] joined: every user ID, subkey and signature of both, so that a newer copy that leaves out
         * a revocation cannot remove it. Both must have the same primary key.
         */
        fun merge(old: PgpCert, update: PgpCert): PgpCert {
            if (!old.primary.fingerprint.contentEquals(update.primary.fingerprint)) {
                throw IllegalArgumentException("different primary keys " + PgpBytes.hex(old.primary.fingerprint) + " / " + PgpBytes.hex(update.primary.fingerprint))
            }
            fun join(a: List<PgpSig>, b: List<PgpSig>): List<PgpSig> {
                val out = ArrayList(a)
                b.forEach { s -> if (out.none { it.body.contentEquals(s.body) }) out.add(s) }
                return out
            }
            val users = ArrayList<User>()
            for (u in old.users + update.users) {
                val i = users.indexOfFirst { it.tag == u.tag && it.body.contentEquals(u.body) }
                if (i < 0) users.add(User(u.tag, u.body, u.sigs)) else users[i] = User(u.tag, u.body, join(users[i].sigs, u.sigs))
            }
            val subs = ArrayList<Sub>()
            for (s in old.subkeys + update.subkeys) {
                val i = subs.indexOfFirst { it.key.fingerprint.contentEquals(s.key.fingerprint) }
                if (i < 0) subs.add(s) else subs[i] = Sub(subs[i].key, join(subs[i].sigs, s.sigs))
            }
            return PgpCert(old.primary, join(old.keySigs, update.keySigs), users, subs)
        }

        private val CURVES = mapOf(
            "1.2.840.10045.3.1.7" to "NIST P-256",
            "1.3.132.0.34" to "NIST P-384",
            "1.3.132.0.35" to "NIST P-521",
            "1.3.36.3.3.2.8.1.1.7" to "brainpoolP256r1",
            "1.3.36.3.3.2.8.1.1.11" to "brainpoolP384r1",
            "1.3.36.3.3.2.8.1.1.13" to "brainpoolP512r1",
            "1.3.6.1.4.1.11591.15.1" to "Ed25519",
            "1.3.6.1.4.1.3029.1.5.1" to "Curve25519",
            "1.3.101.112" to "Ed25519",
            "1.3.101.110" to "X25519",
        )

        fun algorithmName(k: PgpKey): String {
            val curve = k.curveOid?.let { PgpBytes.oidText(it) }?.let { CURVES[it] ?: it }
            return when (k.algorithm) {
                1, 2, 3 -> "RSA ${k.bits}"
                17 -> "DSA ${k.bits}"
                16, 20 -> "ElGamal ${k.bits}"
                19 -> "ECDSA $curve"
                18 -> "ECDH $curve"
                22 -> "EdDSA $curve"
                27 -> "Ed25519"
                28 -> "Ed448"
                25 -> "X25519"
                26 -> "X448"
                else -> ct("core_pgpj_algorithm", k.algorithm)
            }
        }
    }
}
