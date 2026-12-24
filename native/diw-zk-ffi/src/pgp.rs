//! OpenPGP for the wallet (RFC 9580, with v3 keys and GnuPG's AEAD packet for reading) on rPGP, the maintained
//! Rust implementation: packet parsing, signature verification, decompression, decryption and encryption all come
//! from the crate. This file only groups packets into certificates and messages and reports what they hold; what the
//! facts mean for trust (tiers, introducers, revocation reasons) is decided on the Kotlin side, for this engine and for
//! the Bouncy Castle one alike.
//!
//! Contract with the Kotlin side:
//! - Inputs may be binary or one ASCII-armored block; Kotlin splits files with several blocks.
//! - Unreadable packets are skipped, as GnuPG does when listing; nothing here trusts a signature it has not verified.
//! - What rPGP does not offer is reported as such, so the JVM can ask Bouncy Castle instead: a verification is `None`,
//!   certificate facts carry `complete = false`, and encryption fails with `ZkError::Unsupported`. That covers ECDSA on
//!   brainpool curves, ECDSA P-384 and P-521 signatures over hashes shorter than half the curve size, ElGamal
//!   encryption and GnuPG's AEAD packet in EAX mode.
//! - Errors of `pgp_decrypt` carry a code in `InvalidInput.reason`: `not_encrypted`, `no_pk_recipient`,
//!   `sed_refused`, `integrity`, `session:<detail>`, `too_large`, `too_deep`, `no_data`.

use crate::ZkError;
use pgp::armor::Dearmor;
use pgp::composed::RawSessionKey;
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::errors::Error as PgpError;
use pgp::packet::{
    GnupgAeadDataConfig, LiteralData, Packet, PacketParser, PacketTrait, PublicKey, PublicKeyEncryptedSessionKey,
    PublicSubkey, Signature, StreamDecryptor, SymEncryptedProtectedData, SymEncryptedProtectedDataConfig, UserAttribute,
    UserId,
};
use pgp::ser::Serialize;
use pgp::types::{EcdsaPublicParams, KeyDetails, PublicParams, Tag};
use std::cell::Cell;
use rand10::Rng;
use std::io::Read;
use zeroize::Zeroizing;

/// Literal data larger than this is refused, so a compressed message cannot exhaust memory.
const MAX_LITERAL: u64 = 256 * 1024 * 1024;
/// Nesting of compressed data and of the packets inside a decrypted message.
const MAX_DEPTH: usize = 4;

/// One key of a certificate. Times are epoch seconds.
#[derive(uniffi::Record)]
pub struct PgpKeyFacts {
    pub fingerprint: Vec<u8>,
    pub key_id: Vec<u8>,
    pub version: u8,
    /// The public key packet body.
    pub body: Vec<u8>,
    pub algorithm: u8,
    /// Size of RSA, DSA and ElGamal keys.
    pub bits: u32,
    /// Curve OID (dotted) of ECDSA, ECDH and legacy EdDSA keys.
    pub curve: Option<String>,
    pub created: i64,
    /// Seconds the key is valid after its creation, 0 for no limit.
    pub valid_seconds: i64,
    pub primary: bool,
    /// The primary key, or a subkey with a binding signature that verifies.
    pub bound: bool,
    /// Key flags (first two octets) of the primary key's self-signatures or of the subkey's binding; 0 when none.
    pub flags: u32,
    /// A revocation that verifies: its creation time and reason code (none when it gives no reason).
    pub revoked: bool,
    pub revoked_at: i64,
    pub revocation_reason: Option<u8>,
}

/// A transferable public key: its keys, user IDs and the binary public certificate.
#[derive(uniffi::Record)]
pub struct PgpCertFacts {
    pub keys: Vec<PgpKeyFacts>,
    pub user_ids: Vec<String>,
    pub had_secret: bool,
    pub encoded: Vec<u8>,
    /// Every self-signature could be checked; false when one needs what rPGP does not offer.
    pub complete: bool,
}

/// A signature packet and the fields the wallet shows or matches keys with. Expiration 0 is none.
#[derive(uniffi::Record)]
pub struct PgpSigFacts {
    pub packet: Vec<u8>,
    pub version: u8,
    pub sig_type: u8,
    pub created: i64,
    pub expiration: i64,
    pub hash_algorithm: u8,
    pub key_algorithm: u8,
    pub issuer_fingerprints: Vec<Vec<u8>>,
    pub issuer_key_ids: Vec<Vec<u8>>,
}

/// A recipient of an encrypted message: a key (key ID or fingerprint, zeros when hidden) or a passphrase.
#[derive(uniffi::Record)]
pub struct PgpRecipientFacts {
    pub key: Vec<u8>,
    pub algorithm: u8,
    pub passphrase: bool,
    pub skesk_version: u8,
}

/// What one block of OpenPGP data holds. `protection`: 0 none found, 1 SED (no integrity), 2 SEIPD v1,
/// 3 SEIPD v2, 4 GnuPG AEAD.
#[derive(uniffi::Record)]
pub struct PgpFileFacts {
    pub signatures: Vec<PgpSigFacts>,
    pub certificates: Vec<PgpCertFacts>,
    pub secret: bool,
    pub literal: Option<Vec<u8>>,
    pub literal_name: Option<String>,
    pub one_pass: bool,
    pub encrypted: bool,
    pub recipients: Vec<PgpRecipientFacts>,
    pub protection: u8,
}

/// The content of a message: literal data and the signatures that were inside, as a detached signature.
#[derive(uniffi::Record)]
pub struct PgpPlainFacts {
    pub file_name: Option<String>,
    pub data: Vec<u8>,
    pub signatures: Option<Vec<u8>>,
}

/// A certification of one of a certificate's user IDs (index among the user ID packets) by another key that
/// verifies: a certification (0x10 to 0x13) or a certification revocation (0x30).
#[derive(uniffi::Record)]
pub struct PgpCertificationFacts {
    pub user_index: u32,
    pub sig_type: u8,
    pub created: i64,
    pub expiration: i64,
}

/// A key to encrypt to: the certificate and the fingerprint of the chosen key in it.
#[derive(uniffi::Record)]
pub struct PgpRecipientKey {
    pub certificate: Vec<u8>,
    pub fingerprint: Vec<u8>,
}

fn invalid(reason: impl Into<String>) -> ZkError {
    ZkError::InvalidInput { reason: reason.into() }
}

// ---------------------------------------------------------------- packets

/// A packet in the new format (RFC 9580 4.2.1).
fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(0xC0 | tag);
    let n = body.len();
    if n < 192 {
        out.push(n as u8);
    } else if n < 8384 {
        let m = n - 192;
        out.push(((m >> 8) + 192) as u8);
        out.push((m & 0xFF) as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn body<T: Serialize>(p: &T) -> Vec<u8> {
    p.to_bytes().unwrap_or_default()
}

/// The binary content of one armored block, or the data itself when it is binary.
fn dearmor(data: &[u8]) -> Vec<u8> {
    let start = data.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(data.len());
    let rest = &data[start..];
    if rest.starts_with(b"-----BEGIN PGP ") {
        let mut out = Vec::new();
        let mut reader = Dearmor::new(rest);
        return match reader.read_to_end(&mut out) {
            Ok(_) => out,
            Err(_) => Vec::new(),
        };
    }
    data.to_vec()
}

/// The packets of binary data; packets that do not parse are skipped.
fn packets(data: &[u8]) -> Vec<Packet> {
    PacketParser::new(data).filter_map(|p| p.ok()).collect()
}

fn secs(t: Option<pgp::types::Timestamp>) -> i64 {
    t.map(|t| i64::from(t.as_secs())).unwrap_or(0)
}

/// Whether `sig` names `key` as its issuer: by issuer fingerprint when it has one, else by key ID.
fn issued_by(sig: &Signature, key: &impl KeyDetails) -> bool {
    let fprs = sig.issuer_fingerprint();
    if !fprs.is_empty() {
        return fprs.iter().any(|f| **f == key.fingerprint());
    }
    sig.issuer_key_id().iter().any(|id| **id == key.legacy_key_id())
}

fn typ(sig: &Signature) -> Option<u8> {
    sig.typ().map(u8::from)
}

fn is_certification(sig: &Signature) -> bool {
    matches!(typ(sig), Some(0x10..=0x13))
}

fn key_flags(sig: &Signature) -> u32 {
    let b = sig.key_flags().to_bytes().unwrap_or_default();
    u32::from(b.first().copied().unwrap_or(0)) | (u32::from(b.get(1).copied().unwrap_or(0)) << 8)
}

/// Key expiration in seconds of a signature that carries the subpacket (0 for "never"), none without it.
fn key_expiration(sig: &Signature) -> Option<i64> {
    sig.key_expiration_time().map(|e| e.as_secs().map(i64::from).unwrap_or(0))
}

fn sig_facts(s: &Signature) -> Option<PgpSigFacts> {
    let config = s.config()?;
    Some(PgpSigFacts {
        packet: frame(2, &body(s)),
        version: u8::from(s.version()),
        sig_type: u8::from(config.typ),
        created: secs(s.created()),
        expiration: s.signature_expiration_time().and_then(|e| e.as_secs()).map(i64::from).unwrap_or(0),
        hash_algorithm: u8::from(config.hash_alg),
        key_algorithm: u8::from(config.pub_alg),
        issuer_fingerprints: s.issuer_fingerprint().iter().map(|f| f.as_bytes().to_vec()).collect(),
        issuer_key_ids: s.issuer_key_id().iter().map(|id| id.as_ref().to_vec()).collect(),
    })
}

/// Whether rPGP can check `sig` made by `key`: a known signature version, and for ECDSA a curve it implements and a
/// hash of at least half the curve size (the crate's ECDSA refuses shorter ones for P-384 and P-521).
fn checkable(sig: &Signature, key: &impl KeyDetails) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    let size = config.hash_alg.digest_size().unwrap_or(0);
    // rPGP applies RFC 9580 5.2.3.2: an ECDSA hash at least as long as the curve's field, 64 bytes for P-521. Older
    // signatures with a shorter hash are left to the platform engine, and the wallet's weak-algorithm rules.
    match key.public_params() {
        PublicParams::ECDSA(EcdsaPublicParams::P384 { .. } | EcdsaPublicParams::BrainpoolP384 { .. }) => size >= 48,
        PublicParams::ECDSA(EcdsaPublicParams::P521 { .. }) => size >= 64,
        PublicParams::ECDSA(EcdsaPublicParams::Unsupported { .. }) => false,
        PublicParams::ECDSA(_) => size >= 32,
        PublicParams::Unknown { .. } => false,
        _ => true,
    }
}

/// `Some(true)` verified, `Some(false)` checked and wrong, `None` an algorithm or version the crate does not offer.
fn outcome(sig: &Signature, key: &impl KeyDetails, check: impl FnOnce() -> pgp::errors::Result<()>) -> Option<bool> {
    if !checkable(sig, key) {
        return None;
    }
    match check() {
        Ok(()) => Some(true),
        Err(PgpError::Unsupported { .. }) | Err(PgpError::Unimplemented { .. }) => None,
        Err(_) => Some(false),
    }
}

// ---------------------------------------------------------------- certificates

enum Ident {
    Id(UserId),
    Attr(UserAttribute),
}

struct User {
    ident: Ident,
    sigs: Vec<Signature>,
}

struct Sub {
    key: PublicSubkey,
    sigs: Vec<Signature>,
}

struct Cert {
    primary: PublicKey,
    key_sigs: Vec<Signature>,
    users: Vec<User>,
    subs: Vec<Sub>,
    had_secret: bool,
    /// Set when a self-signature could not be checked here.
    incomplete: Cell<bool>,
}

/// A key of a certificate, for verifying with it.
enum Key<'a> {
    Primary(&'a PublicKey),
    Sub(&'a PublicSubkey),
}

impl Key<'_> {
    fn verify(&self, sig: &Signature, data: &[u8]) -> Option<bool> {
        match self {
            Key::Primary(k) => outcome(sig, *k, || sig.verify(*k, data)),
            Key::Sub(k) => outcome(sig, *k, || sig.verify(*k, data)),
        }
    }
}

fn verify_user(sig: &Signature, signee: &PublicKey, signer: &PublicKey, user: &User) -> Option<bool> {
    outcome(sig, signer, || match &user.ident {
        Ident::Id(u) => sig.verify_third_party_certification(signee, signer, Tag::UserId, u),
        Ident::Attr(a) => sig.verify_third_party_certification(signee, signer, Tag::UserAttribute, a),
    })
}

/// The certificates of a packet sequence (public or secret keys). Reading stops at the first packet that belongs to
/// neither; a secret key keeps only its public part.
fn read_certs(packets: &[Packet]) -> Vec<Cert> {
    enum Target {
        Key,
        User(usize),
        Sub(usize),
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < packets.len() {
        let (primary, secret) = match &packets[i] {
            Packet::Marker(_) | Packet::Trust(_) => {
                i += 1;
                continue;
            }
            Packet::PublicKey(k) => (k.clone(), false),
            Packet::SecretKey(k) => (k.public_key().clone(), true),
            _ => return out,
        };
        i += 1;
        let mut key_sigs = Vec::new();
        let mut users: Vec<User> = Vec::new();
        let mut subs: Vec<Sub> = Vec::new();
        let mut target = Target::Key;
        while i < packets.len() {
            match &packets[i] {
                Packet::Signature(s) => match target {
                    Target::Key => key_sigs.push(s.clone()),
                    Target::User(n) => users[n].sigs.push(s.clone()),
                    Target::Sub(n) => subs[n].sigs.push(s.clone()),
                },
                Packet::Trust(_) | Packet::Marker(_) => {}
                Packet::UserId(u) => {
                    users.push(User { ident: Ident::Id(u.clone()), sigs: Vec::new() });
                    target = Target::User(users.len() - 1);
                }
                Packet::UserAttribute(a) => {
                    users.push(User { ident: Ident::Attr(a.clone()), sigs: Vec::new() });
                    target = Target::User(users.len() - 1);
                }
                Packet::PublicSubkey(k) => {
                    subs.push(Sub { key: k.clone(), sigs: Vec::new() });
                    target = Target::Sub(subs.len() - 1);
                }
                Packet::SecretSubkey(k) => {
                    subs.push(Sub { key: k.public_key().clone(), sigs: Vec::new() });
                    target = Target::Sub(subs.len() - 1);
                }
                _ => break,
            }
            i += 1;
        }
        out.push(Cert { primary, key_sigs, users, subs, had_secret: secret, incomplete: Cell::new(false) });
        if i < packets.len()
            && !matches!(
                packets[i],
                Packet::PublicKey(_) | Packet::SecretKey(_) | Packet::Marker(_) | Packet::Trust(_)
            )
        {
            return out;
        }
    }
    out
}

fn first_cert(data: &[u8]) -> Option<Cert> {
    read_certs(&packets(&dearmor(data))).into_iter().next()
}

impl Cert {
    /// Whether a check holds; one that cannot be made here marks the certificate incomplete.
    fn holds(&self, result: Option<bool>) -> bool {
        match result {
            Some(ok) => ok,
            None => {
                self.incomplete.set(true);
                false
            }
        }
    }

    fn key_sig(&self, s: &Signature) -> bool {
        self.holds(outcome(s, &self.primary, || s.verify_key(&self.primary)))
    }

    fn sub_sig(&self, s: &Signature, sub: &Sub) -> bool {
        self.holds(outcome(s, &self.primary, || s.verify_subkey_binding(&self.primary, &sub.key)))
    }

    fn self_certifications(&self) -> Vec<&Signature> {
        self.users
            .iter()
            .flat_map(|u| {
                u.sigs.iter().filter(move |s| {
                    is_certification(s)
                        && issued_by(s, &self.primary)
                        && self.holds(verify_user(s, &self.primary, &self.primary, u))
                })
            })
            .collect()
    }

    fn direct_key_sigs(&self) -> Vec<&Signature> {
        self.key_sigs
            .iter()
            .filter(|s| typ(s) == Some(0x1F) && issued_by(s, &self.primary) && self.key_sig(s))
            .collect()
    }

    fn binding<'a>(&self, sub: &'a Sub) -> Option<&'a Signature> {
        sub.sigs.iter().find(|s| typ(s) == Some(0x18) && self.sub_sig(s, sub))
    }

    fn primary_revocation(&self) -> Option<&Signature> {
        self.key_sigs.iter().find(|s| typ(s) == Some(0x20) && self.key_sig(s))
    }

    fn sub_revocation<'a>(&self, sub: &'a Sub) -> Option<&'a Signature> {
        sub.sigs.iter().find(|s| typ(s) == Some(0x28) && self.sub_sig(s, sub))
    }

    /// Key flags of the primary key: from the verified direct-key signatures, then the user ID self-certifications;
    /// the first that carries flags.
    fn primary_flags(&self) -> u32 {
        self.direct_key_sigs()
            .into_iter()
            .chain(self.self_certifications())
            .map(key_flags)
            .find(|f| *f != 0)
            .unwrap_or(0)
    }

    /// The key expiration of the newest of `sigs` that carries one.
    fn newest(sigs: &[&Signature]) -> Option<i64> {
        sigs.iter()
            .filter(|s| key_expiration(s).is_some())
            .max_by_key(|s| secs(s.created()))
            .and_then(|s| key_expiration(s))
    }

    /// The primary key's validity after creation: v3 keys carry days; otherwise the key expiration of the newest
    /// self-certification (positive, casual, persona, generic in that order), then of the newest direct-key signature.
    fn primary_valid_seconds(&self) -> i64 {
        if let Some(days) = self.primary.legacy_v3_expiration_days() {
            return i64::from(days) * 86_400;
        }
        let certs = self.self_certifications();
        for t in [0x13u8, 0x12, 0x11, 0x10] {
            let of: Vec<&Signature> = certs.iter().copied().filter(|s| typ(s) == Some(t)).collect();
            if let Some(v) = Self::newest(&of) {
                return v;
            }
        }
        Self::newest(&self.direct_key_sigs()).unwrap_or(0)
    }

    fn sub_valid_seconds(&self, sub: &Sub) -> i64 {
        if let Some(days) = sub.key.legacy_v3_expiration_days() {
            return i64::from(days) * 86_400;
        }
        let bindings: Vec<&Signature> =
            sub.sigs.iter().filter(|s| typ(s) == Some(0x18) && self.sub_sig(s, sub)).collect();
        Self::newest(&bindings).unwrap_or(0)
    }

    fn key(&self, fingerprint: &[u8]) -> Option<Key<'_>> {
        if self.primary.fingerprint().as_bytes() == fingerprint {
            return Some(Key::Primary(&self.primary));
        }
        self.subs
            .iter()
            .find(|s| s.key.fingerprint().as_bytes() == fingerprint)
            .map(|s| Key::Sub(&s.key))
    }

    /// The binary certificate: new-format packets, without trust packets.
    fn encode(&self) -> Vec<u8> {
        let mut out = frame(6, &body(&self.primary));
        for s in &self.key_sigs {
            out.extend(frame(2, &body(s)));
        }
        for u in &self.users {
            match &u.ident {
                Ident::Id(id) => out.extend(frame(13, &body(id))),
                Ident::Attr(a) => out.extend(frame(17, &body(a))),
            }
            for s in &u.sigs {
                out.extend(frame(2, &body(s)));
            }
        }
        for sub in &self.subs {
            out.extend(frame(14, &body(&sub.key)));
            for s in &sub.sigs {
                out.extend(frame(2, &body(s)));
            }
        }
        out
    }

    fn facts(&self) -> PgpCertFacts {
        let mut keys = vec![key_facts(
            &self.primary,
            true,
            true,
            self.primary_flags(),
            self.primary_valid_seconds(),
            self.primary_revocation(),
        )];
        for sub in &self.subs {
            let binding = self.binding(sub);
            keys.push(key_facts(
                &sub.key,
                false,
                binding.is_some(),
                binding.map(key_flags).unwrap_or(0),
                self.sub_valid_seconds(sub),
                self.sub_revocation(sub),
            ));
        }
        let user_ids = self
                .users
                .iter()
                .filter_map(|u| match &u.ident {
                    Ident::Id(id) => Some(String::from_utf8_lossy(id.id()).into_owned()),
                    Ident::Attr(_) => None,
                })
                .collect();
        PgpCertFacts {
            keys,
            user_ids,
            had_secret: self.had_secret,
            encoded: self.encode(),
            complete: !self.incomplete.get(),
        }
    }
}

fn bits(params: &PublicParams) -> u32 {
    match params {
        PublicParams::RSA(_) | PublicParams::DSA(_) | PublicParams::Elgamal(_) => {
            // The first field is an MPI (the modulus or the prime), whose first two octets are its length in bits.
            let b = params.to_bytes().unwrap_or_default();
            if b.len() >= 2 {
                u32::from(u16::from_be_bytes([b[0], b[1]]))
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn curve(params: &PublicParams) -> Option<String> {
    match params {
        PublicParams::ECDSA(p) => Some(p.curve().oid_str()),
        PublicParams::ECDH(p) => Some(p.curve_params.curve().oid_str()),
        PublicParams::EdDSALegacy(p) => Some(p.curve().oid_str()),
        _ => None,
    }
}

fn key_facts<K: KeyDetails + Serialize>(
    k: &K,
    primary: bool,
    bound: bool,
    flags: u32,
    valid_seconds: i64,
    revocation: Option<&Signature>,
) -> PgpKeyFacts {
    PgpKeyFacts {
        fingerprint: k.fingerprint().as_bytes().to_vec(),
        key_id: k.legacy_key_id().as_ref().to_vec(),
        version: u8::from(k.version()),
        body: body(k),
        algorithm: u8::from(k.algorithm()),
        bits: bits(k.public_params()),
        curve: curve(k.public_params()),
        created: i64::from(k.created_at().as_secs()),
        valid_seconds,
        primary,
        bound,
        flags,
        revoked: revocation.is_some(),
        revoked_at: secs(revocation.and_then(|r| r.created())),
        revocation_reason: revocation.and_then(|r| r.revocation_reason_code()).map(|c| u8::from(*c)),
    }
}

/// The certificates in one block (armored or binary), each with its binary public part.
#[uniffi::export]
pub fn pgp_certificates(data: Vec<u8>) -> Vec<PgpCertFacts> {
    read_certs(&packets(&dearmor(&data))).iter().map(Cert::facts).collect()
}

/// `old` and `update` (certificates of the same primary key) joined: every user ID, subkey and signature of both, so
/// that a newer copy that leaves out a revocation cannot remove it.
#[uniffi::export]
pub fn pgp_merge(old: Vec<u8>, update: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    let mut a = first_cert(&old).ok_or_else(|| invalid("no certificate"))?;
    let b = first_cert(&update).ok_or_else(|| invalid("no certificate"))?;
    if a.primary.fingerprint() != b.primary.fingerprint() {
        return Err(invalid(format!(
            "different primary keys {:X} / {:X}",
            a.primary.fingerprint(),
            b.primary.fingerprint()
        )));
    }
    fn join(into: &mut Vec<Signature>, from: Vec<Signature>) {
        for s in from {
            let bytes = body(&s);
            if !into.iter().any(|t| body(t) == bytes) {
                into.push(s);
            }
        }
    }
    join(&mut a.key_sigs, b.key_sigs);
    for u in b.users {
        let same = a.users.iter_mut().find(|v| match (&v.ident, &u.ident) {
            (Ident::Id(x), Ident::Id(y)) => body(x) == body(y),
            (Ident::Attr(x), Ident::Attr(y)) => body(x) == body(y),
            _ => false,
        });
        match same {
            Some(v) => join(&mut v.sigs, u.sigs),
            None => a.users.push(u),
        }
    }
    for s in b.subs {
        match a.subs.iter_mut().find(|t| t.key.fingerprint() == s.key.fingerprint()) {
            Some(t) => join(&mut t.sigs, s.sigs),
            None => a.subs.push(s),
        }
    }
    Ok(a.encode())
}

/// Whether the signature (first signature packet of `signature`, armored or binary) by the key `fingerprint` of
/// `certificate` verifies over `content`; none for an algorithm or version the crate does not offer.
#[uniffi::export]
pub fn pgp_verify(certificate: Vec<u8>, fingerprint: Vec<u8>, signature: Vec<u8>, content: Vec<u8>) -> Option<bool> {
    let cert = first_cert(&certificate)?;
    let key = cert.key(&fingerprint)?;
    let sig = first_signature(&signature)?;
    key.verify(&sig, &content)
}

fn first_signature(data: &[u8]) -> Option<Signature> {
    packets(&dearmor(data)).into_iter().find_map(|p| match p {
        Packet::Signature(s) => Some(s),
        _ => None,
    })
}

/// Whether `signature` verifies over `data` with the key packet body `key_body` (a key read from a card); none when
/// rPGP cannot check it.
#[uniffi::export]
pub fn pgp_verify_key_body(key_body: Vec<u8>, data: Vec<u8>, signature: Vec<u8>) -> Option<bool> {
    let Some(key) = packets(&frame(6, &key_body)).into_iter().find_map(|p| match p {
        Packet::PublicKey(k) => Some(k),
        _ => None,
    }) else {
        return Some(false);
    };
    let Some(sig) = first_signature(&signature) else {
        return Some(false);
    };
    outcome(&sig, &key, || sig.verify(&key, &data[..]))
}

/// The certifications and certification revocations of `certificate`'s user IDs by the primary key of `issuer`
/// that verify; none when one of them cannot be checked here.
#[uniffi::export]
pub fn pgp_certifications(certificate: Vec<u8>, issuer: Vec<u8>) -> Option<Vec<PgpCertificationFacts>> {
    let (Some(cert), Some(by)) = (first_cert(&certificate), first_cert(&issuer)) else {
        return Some(Vec::new());
    };
    let mut out = Vec::new();
    let mut index = 0u32;
    for u in &cert.users {
        if !matches!(u.ident, Ident::Id(_)) {
            continue;
        }
        for s in &u.sigs {
            let t = typ(s);
            if !(is_certification(s) || t == Some(0x30)) || !issued_by(s, &by.primary) {
                continue;
            }
            if verify_user(s, &cert.primary, &by.primary, u)? {
                out.push(PgpCertificationFacts {
                    user_index: index,
                    sig_type: t.unwrap_or(0),
                    created: secs(s.created()),
                    expiration: s.signature_expiration_time().and_then(|e| e.as_secs()).map(i64::from).unwrap_or(0),
                });
            }
        }
        index += 1;
    }
    Some(out)
}

/// The tag of the first packet of binary data when that packet parses.
#[uniffi::export]
pub fn pgp_first_packet(data: Vec<u8>) -> Option<u8> {
    match PacketParser::new(&data[..]).next()? {
        Ok(p) => Some(u8::from(p.tag())),
        Err(_) => None,
    }
}

// ---------------------------------------------------------------- messages

fn decompress(c: &pgp::packet::CompressedData) -> Result<Vec<u8>, ZkError> {
    let reader = c.decompress().map_err(|e| invalid(format!("compressed data: {e}")))?;
    let mut out = Vec::new();
    reader
        .take(MAX_LITERAL + 1)
        .read_to_end(&mut out)
        .map_err(|e| invalid(format!("compressed data: {e}")))?;
    if out.len() as u64 > MAX_LITERAL {
        return Err(invalid("too_large"));
    }
    Ok(out)
}

fn literal(l: &pgp::packet::LiteralData) -> Result<(Option<String>, Vec<u8>), ZkError> {
    let data = l.data();
    if data.len() as u64 > MAX_LITERAL {
        return Err(invalid("too_large"));
    }
    let name = String::from_utf8_lossy(l.file_name()).into_owned();
    let name = if name.trim().is_empty() || name == "_CONSOLE" { None } else { Some(name) };
    Ok((name, data.to_vec()))
}

/// Walks one block: signatures, literal data (through compression), certificates, encrypted messages.
#[uniffi::export]
pub fn pgp_read(data: Vec<u8>) -> PgpFileFacts {
    let mut f = PgpFileFacts {
        signatures: Vec::new(),
        certificates: Vec::new(),
        secret: false,
        literal: None,
        literal_name: None,
        one_pass: false,
        encrypted: false,
        recipients: Vec::new(),
        protection: 0,
    };
    visit(&packets(&dearmor(&data)), 0, &mut f);
    f
}

fn visit(list: &[Packet], depth: usize, f: &mut PgpFileFacts) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut i = 0;
    while i < list.len() {
        match &list[i] {
            Packet::Signature(s) => {
                if let Some(facts) = sig_facts(s) {
                    f.signatures.push(facts);
                }
            }
            Packet::OnePassSignature(_) => f.one_pass = true,
            Packet::CompressedData(c) => {
                if let Ok(inner) = decompress(c) {
                    visit(&packets(&inner), depth + 1, f);
                }
            }
            Packet::LiteralData(l) => {
                if let Ok((name, data)) = literal(l) {
                    f.literal_name = name;
                    f.literal = Some(data);
                }
            }
            Packet::PublicKey(_) | Packet::SecretKey(_) => {
                // A certificate runs until the next primary key or a packet that is not part of one.
                let mut j = i + 1;
                while j < list.len()
                    && matches!(
                        list[j],
                        Packet::Signature(_)
                            | Packet::SecretSubkey(_)
                            | Packet::Marker(_)
                            | Packet::Trust(_)
                            | Packet::UserId(_)
                            | Packet::PublicSubkey(_)
                            | Packet::UserAttribute(_)
                    )
                {
                    j += 1;
                }
                for c in read_certs(&list[i..j]) {
                    f.secret |= c.had_secret;
                    f.certificates.push(c.facts());
                }
                i = j;
                continue;
            }
            Packet::PublicKeyEncryptedSessionKey(_)
            | Packet::SymKeyEncryptedSessionKey(_)
            | Packet::SymEncryptedData(_)
            | Packet::SymEncryptedProtectedData(_)
            | Packet::GnupgAeadData(_) => {
                encrypted(&list[i..], f);
                return;
            }
            _ => {}
        }
        i += 1;
    }
}

/// Recipients from the PKESK and SKESK packets, protection from the encrypted data packet.
fn encrypted(list: &[Packet], f: &mut PgpFileFacts) {
    f.encrypted = true;
    for p in list {
        match p {
            Packet::PublicKeyEncryptedSessionKey(k) => {
                let key = match k.fingerprint() {
                    Ok(Some(fp)) => fp.as_bytes().to_vec(),
                    Ok(None) => match k.id() {
                        Ok(id) => id.as_ref().to_vec(),
                        Err(_) => vec![0u8; 8],
                    },
                    Err(_) => match k.id() {
                        Ok(id) => id.as_ref().to_vec(),
                        Err(_) => vec![0u8; 8],
                    },
                };
                let algorithm = k.algorithm().map(u8::from).unwrap_or(0);
                f.recipients.push(PgpRecipientFacts { key, algorithm, passphrase: false, skesk_version: 0 });
            }
            Packet::SymKeyEncryptedSessionKey(k) => f.recipients.push(PgpRecipientFacts {
                key: Vec::new(),
                algorithm: 0,
                passphrase: true,
                skesk_version: u8::from(k.version()),
            }),
            Packet::SymEncryptedData(_) => {
                f.protection = 1;
                break;
            }
            Packet::SymEncryptedProtectedData(d) => {
                f.protection = if d.version() == 2 { 3 } else { 2 };
                break;
            }
            Packet::GnupgAeadData(_) => {
                f.protection = 4;
                break;
            }
            Packet::Marker(_) => {}
            _ => break,
        }
    }
}

struct Content {
    name: Option<String>,
    data: Option<Vec<u8>>,
    signatures: Vec<u8>,
}

/// Walks a (decrypted) packet sequence: decompresses, takes the literal data and collects the signatures.
fn content(list: &[Packet], depth: usize, c: &mut Content) -> Result<(), ZkError> {
    if depth > MAX_DEPTH {
        return Err(invalid("too_deep"));
    }
    for p in list {
        match p {
            Packet::CompressedData(z) => content(&packets(&decompress(z)?), depth + 1, c)?,
            Packet::LiteralData(l) => {
                let (name, data) = literal(l)?;
                c.name = name;
                c.data = Some(data);
            }
            Packet::Signature(s) => c.signatures.extend(frame(2, &body(s))),
            _ => {}
        }
    }
    Ok(())
}

fn plain(list: &[Packet]) -> Result<PgpPlainFacts, ZkError> {
    let mut c = Content { name: None, data: None, signatures: Vec::new() };
    content(list, 0, &mut c)?;
    Ok(PgpPlainFacts {
        file_name: c.name,
        data: c.data.ok_or_else(|| invalid("no_data"))?,
        signatures: if c.signatures.is_empty() { None } else { Some(c.signatures) },
    })
}

/// The literal data of an unencrypted message (plain or signed), or none when it has none.
#[uniffi::export]
pub fn pgp_literal(message: Vec<u8>) -> Option<PgpPlainFacts> {
    plain(&packets(&dearmor(&message))).ok().filter(|p| p.file_name.is_some() || !p.data.is_empty())
}

fn decrypt_error(e: PgpError) -> ZkError {
    match e {
        PgpError::MdcError | PgpError::Aead { .. } => invalid("integrity"),
        e => invalid(format!("session:{e}")),
    }
}

/// Decrypts `message` with a session key a card recovered (`algorithm`, 0 for AES-256, and `key`). SEIPD v1 must
/// pass its MDC, SEIPD v2 and GnuPG's AEAD packet their tags; SED without integrity is refused.
#[uniffi::export]
pub fn pgp_decrypt(message: Vec<u8>, algorithm: u8, key: Vec<u8>) -> Result<PgpPlainFacts, ZkError> {
    let list = packets(&dearmor(&message));
    let data = list
        .iter()
        .find(|p| {
            matches!(
                p,
                Packet::SymEncryptedData(_) | Packet::SymEncryptedProtectedData(_) | Packet::GnupgAeadData(_)
            )
        })
        .ok_or_else(|| invalid("not_encrypted"))?;
    if !list.iter().any(|p| matches!(p, Packet::PublicKeyEncryptedSessionKey(_))) {
        return Err(invalid("no_pk_recipient"));
    }
    let inner = match data {
        Packet::SymEncryptedData(_) => return Err(invalid("sed_refused")),
        Packet::SymEncryptedProtectedData(d) => {
            let sym = match d.config() {
                SymEncryptedProtectedDataConfig::V1 => {
                    Some(SymmetricKeyAlgorithm::from(if algorithm == 0 { 9 } else { algorithm }))
                }
                _ => None,
            };
            d.decrypt(&key, sym, Default::default()).map_err(decrypt_error)?
        }
        Packet::GnupgAeadData(d) => {
            let raw = body(d);
            let mut rest = &raw[..];
            let config = GnupgAeadDataConfig::try_from_reader(&mut rest).map_err(|e| invalid(format!("session:{e}")))?;
            let mut out = Vec::new();
            StreamDecryptor::gnupg_aead(config.sym_alg, config.aead, config.chunk_size, &key, &config.iv, rest)
                .map_err(decrypt_error)?
                .read_to_end(&mut out)
                .map_err(|_| invalid("integrity"))?;
            out
        }
        _ => return Err(invalid("not_encrypted")),
    };
    plain(&packets(&inner))
}

/// Encrypts `data` to `recipients` with AES-256: SEIPD v1 with an MDC, or SEIPD v2 with OCB when any recipient key is
/// v6 (RFC 9580 5.1 forbids v3 PKESKs for v6 keys). `file_name` goes in the literal data, cut to 255 octets on a
/// character boundary. The result is binary.
#[uniffi::export]
pub fn pgp_encrypt(data: Vec<u8>, file_name: String, recipients: Vec<PgpRecipientKey>) -> Result<Vec<u8>, ZkError> {
    if recipients.is_empty() {
        return Err(invalid("no recipient"));
    }
    let certs: Vec<(Cert, Vec<u8>)> = recipients
        .into_iter()
        .map(|r| first_cert(&r.certificate).map(|c| (c, r.fingerprint)).ok_or_else(|| invalid("no certificate")))
        .collect::<Result<_, _>>()?;
    let mut keys = Vec::new();
    for (cert, fp) in &certs {
        keys.push(cert.key(fp).ok_or_else(|| invalid("no such key"))?);
    }
    let mut name = file_name.into_bytes();
    if name.len() > 255 {
        let mut n = 255;
        while n > 0 && (name[n] & 0xC0) == 0x80 {
            n -= 1;
        }
        name.truncate(n);
    }
    let v6 = keys.iter().any(|k| match k {
        Key::Primary(p) => u8::from(p.version()) == 6,
        Key::Sub(s) => u8::from(s.version()) == 6,
    });
    let fail = |e: PgpError| match e {
        PgpError::Unsupported { .. } | PgpError::Unimplemented { .. } => ZkError::Unsupported { reason: format!("{e}") },
        e => invalid(format!("encrypt: {e}")),
    };
    // Built from packets rather than with MessageBuilder, which leaves the literal data's file name empty.
    let sym = SymmetricKeyAlgorithm::AES256;
    let mut rng = rand10::rng();
    let mut raw = Zeroizing::new(vec![0u8; sym.key_size()]);
    rng.fill_bytes(&mut raw);
    let session = RawSessionKey::from(&raw[..]);
    let mut out = Vec::new();
    for k in &keys {
        let pkesk = match (v6, k) {
            (true, Key::Primary(p)) => PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &session, *p, false),
            (true, Key::Sub(s)) => PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &session, *s, false),
            (false, Key::Primary(p)) => PublicKeyEncryptedSessionKey::from_session_key_v3(&mut rng, &session, sym, *p, false),
            (false, Key::Sub(s)) => PublicKeyEncryptedSessionKey::from_session_key_v3(&mut rng, &session, sym, *s, false),
        }
        .map_err(fail)?;
        pkesk.to_writer_with_header(&mut out).map_err(fail)?;
    }
    let mut plain = Zeroizing::new(Vec::new());
    LiteralData::from_bytes(name, data.into())
        .map_err(fail)?
        .to_writer_with_header(&mut *plain)
        .map_err(fail)?;
    let seipd = if v6 {
        SymEncryptedProtectedData::encrypt_seipdv2(&mut rng, sym, AeadAlgorithm::Ocb, ChunkSize::default(), &raw, &plain)
    } else {
        SymEncryptedProtectedData::encrypt_seipdv1(&mut rng, sym, &raw, &plain)
    }
    .map_err(fail)?;
    seipd.to_writer_with_header(&mut out).map_err(fail)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_lengths_in_every_form() {
        assert_eq!(frame(2, &[0u8; 10])[..2], [0xC2, 10]);
        assert_eq!(frame(2, &vec![0u8; 200])[..3], [0xC2, 192, 8]);
        assert_eq!(frame(2, &vec![0u8; 9000])[..6], [0xC2, 0xFF, 0, 0, 0x23, 0x28]);
    }

    #[test]
    fn literal_keeps_its_name() {
        let mut out = Vec::new();
        LiteralData::from_bytes("報告.pdf".as_bytes().to_vec(), b"hello".to_vec().into())
            .unwrap()
            .to_writer_with_header(&mut out)
            .unwrap();
        let p = plain(&packets(&out)).unwrap();
        assert_eq!(p.file_name.as_deref(), Some("報告.pdf"));
        assert_eq!(p.data, b"hello");
    }

    #[test]
    fn nothing_in_random_bytes() {
        let f = pgp_read(vec![0x00, 0x01, 0x02, 0x03]);
        assert!(f.signatures.is_empty() && f.certificates.is_empty() && f.literal.is_none());
        assert!(pgp_certificates(b"not a key".to_vec()).is_empty());
        assert!(pgp_decrypt(vec![0x00], 9, vec![0; 32]).is_err());
    }
}

