//! Public-key verification, digests and block ciphers for the wallet's crypto chain: this library first, then the
//! maintained Kotlin libraries, then the JVM providers. Everything here comes from maintained RustCrypto crates (and
//! ed25519-dalek); this file only maps names and byte layouts onto them.
//!
//! Contract with the Kotlin side:
//! - `ZkError::Unsupported` means "not here, try the next backend": an unknown algorithm or curve, a key the crate
//!   refuses to build (size limits, exponent limits, a point it cannot decode), or a combination it does not offer.
//! - `Ok(false)` is a checked signature that does not verify, and is final.
//! - Only public values are handled, except the symmetric keys of `crypto_block_cipher` and the private scalars of
//!   `crypto_ecdsa_sign` and `crypto_sm2_sign`, which go to constant-time crate code. RSA private keys are not taken
//!   here (the rsa crate's private operations are not constant time, RUSTSEC-2023-0071): the platform signs with them.

use crate::ZkError;
use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use des::{TdesEde2, TdesEde3};
use rsa::{BoxedUint, Pkcs1v15Sign, Pss};
use sha2_next::Digest;

fn unsupported(reason: &str) -> ZkError {
    ZkError::Unsupported {
        reason: reason.into(),
    }
}

fn invalid(reason: &str) -> ZkError {
    ZkError::InvalidInput {
        reason: reason.into(),
    }
}

/// The digest of `data`. Names: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384,
/// SHA3-512, SM3, KECCAK-256 (case and dashes ignored).
#[uniffi::export]
pub fn crypto_digest(algorithm: String, data: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    fn run<D: Digest>(data: &[u8]) -> Vec<u8> {
        D::digest(data).to_vec()
    }
    Ok(match normalize(&algorithm).as_str() {
        "MD5" => run::<md5::Md5>(&data),
        "SHA1" => run::<sha1::Sha1>(&data),
        "SHA224" => run::<sha2_next::Sha224>(&data),
        "SHA256" => run::<sha2_next::Sha256>(&data),
        "SHA384" => run::<sha2_next::Sha384>(&data),
        "SHA512" => run::<sha2_next::Sha512>(&data),
        "SHA3224" => run::<sha3::Sha3_224>(&data),
        "SHA3256" => run::<sha3::Sha3_256>(&data),
        "SHA3384" => run::<sha3::Sha3_384>(&data),
        "SHA3512" => run::<sha3::Sha3_512>(&data),
        "SM3" => run::<sm3::Sm3>(&data),
        "KECCAK256" => run::<sha3::Keccak256>(&data),
        _ => return Err(unsupported("digest")),
    })
}

fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '/')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// DER content octets of the digest OIDs RSA PKCS #1 v1.5 DigestInfo names.
fn digest_oid(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "MD5" => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
        "SHA1" => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
        "SHA224" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
        "SHA256" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        "SHA384" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        "SHA512" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        "SHA3224" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07],
        "SHA3256" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08],
        "SHA3384" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09],
        "SHA3512" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a],
        "SM3" => &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x11],
        _ => return None,
    })
}

/// The DigestInfo bytes before the hash: SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING } with the NULL parameter,
/// or without it (RFC 8017 9.2 note 2: verifiers should accept both).
fn digest_info_prefix(oid: &[u8], hash_len: usize, with_null: bool) -> Vec<u8> {
    let alg_len = 2 + oid.len() + if with_null { 2 } else { 0 };
    let total = 2 + alg_len + 2 + hash_len;
    let mut out = vec![0x30, total as u8, 0x30, alg_len as u8, 0x06, oid.len() as u8];
    out.extend_from_slice(oid);
    if with_null {
        out.extend_from_slice(&[0x05, 0x00]);
    }
    out.extend_from_slice(&[0x04, hash_len as u8]);
    out
}

fn rsa_key(modulus: &[u8], exponent: &[u8]) -> Result<rsa::PublicKey, ZkError> {
    let n = strip(modulus);
    let e = strip(exponent);
    if n.is_empty() || e.is_empty() {
        return Err(unsupported("rsa_key"));
    }
    let n = BoxedUint::from_be_slice(n, (n.len() * 8) as u32).map_err(|_| unsupported("rsa_key"))?;
    let e = BoxedUint::from_be_slice(e, (e.len() * 8) as u32).map_err(|_| unsupported("rsa_key"))?;
    // Old signers used 512 to 1024 bit keys and some issuers 8192 or more; the caller judges key strength.
    rsa::PublicKey::new_with_size_limits(n, e, 512..=16384).map_err(|_| unsupported("rsa_key"))
}

fn strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[start..]
}

/// The signature as exactly k bytes: leading zeros removed or added (some signers drop or add one).
fn rsa_signature(key: &rsa::PublicKey, signature: &[u8]) -> Option<Vec<u8>> {
    use rsa::traits::PublicKeyParts;
    let k = key.size();
    let s = strip(signature);
    if s.len() > k || signature.is_empty() {
        return None;
    }
    let mut out = vec![0u8; k - s.len()];
    out.extend_from_slice(s);
    Some(out)
}

/// RSASSA-PKCS1-v1_5 over an already computed `hash` made with `digest`; the DigestInfo NULL may be absent.
#[uniffi::export]
pub fn crypto_rsa_pkcs1_verify(
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    digest: String,
    hash: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, ZkError> {
    let oid = digest_oid(&normalize(&digest)).ok_or_else(|| unsupported("digest"))?;
    if hash.len() > 64 {
        return Ok(false);
    }
    let key = rsa_key(&modulus, &exponent)?;
    let Some(sig) = rsa_signature(&key, &signature) else {
        return Ok(false);
    };
    for with_null in [true, false] {
        let scheme = Pkcs1v15Sign {
            hash_len: Some(hash.len()),
            prefix: digest_info_prefix(oid, hash.len(), with_null).into_boxed_slice(),
        };
        if key.verify(scheme, &hash, &sig).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// RSASSA-PSS over an already computed `hash`; MGF1 must use the same digest, trailer field 1.
#[uniffi::export]
pub fn crypto_rsa_pss_verify(
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    digest: String,
    mgf_digest: String,
    salt_length: u32,
    hash: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, ZkError> {
    let name = normalize(&digest);
    if name != normalize(&mgf_digest) {
        return Err(unsupported("pss_mgf"));
    }
    let key = rsa_key(&modulus, &exponent)?;
    let Some(sig) = rsa_signature(&key, &signature) else {
        return Ok(false);
    };
    let salt = salt_length as usize;
    let result = match name.as_str() {
        "SHA1" => key.verify(Pss::<sha1::Sha1>::new_with_salt(salt), &hash, &sig),
        "SHA224" => key.verify(Pss::<sha2_next::Sha224>::new_with_salt(salt), &hash, &sig),
        "SHA256" => key.verify(Pss::<sha2_next::Sha256>::new_with_salt(salt), &hash, &sig),
        "SHA384" => key.verify(Pss::<sha2_next::Sha384>::new_with_salt(salt), &hash, &sig),
        "SHA512" => key.verify(Pss::<sha2_next::Sha512>::new_with_salt(salt), &hash, &sig),
        "SHA3224" => key.verify(Pss::<sha3::Sha3_224>::new_with_salt(salt), &hash, &sig),
        "SHA3256" => key.verify(Pss::<sha3::Sha3_256>::new_with_salt(salt), &hash, &sig),
        "SHA3384" => key.verify(Pss::<sha3::Sha3_384>::new_with_salt(salt), &hash, &sig),
        "SHA3512" => key.verify(Pss::<sha3::Sha3_512>::new_with_salt(salt), &hash, &sig),
        _ => return Err(unsupported("digest")),
    };
    Ok(result.is_ok())
}

macro_rules! ecdsa_verify {
    ($curve:ty, $point:expr, $hash:expr, $sig:expr) => {{
        let key = ecdsa::VerifyingKey::<$curve>::from_sec1_bytes($point).map_err(|_| unsupported("ec_point"))?;
        match ecdsa::Signature::<$curve>::from_slice($sig) {
            // (r, s) and (r, n - s) verify alike; some curves' verifiers only take the low form.
            Ok(sig) => Ok(ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&key, $hash, &sig.normalize_s()).is_ok()),
            Err(_) => Ok(false),
        }
    }};
}

/// ECDSA over an already computed `hash`. `curve` is the named-curve OID (P-256, P-384, P-521, secp256k1,
/// brainpoolP256r1, brainpoolP384r1); `point` is a SEC 1 point (compressed or not); `signature` is raw r || s.
#[uniffi::export]
pub fn crypto_ecdsa_verify(curve: String, point: Vec<u8>, hash: Vec<u8>, signature: Vec<u8>) -> Result<bool, ZkError> {
    if hash.is_empty() {
        return Ok(false);
    }
    match curve.as_str() {
        "1.2.840.10045.3.1.7" => ecdsa_verify!(p256::NistP256, &point, &hash, &signature),
        "1.3.132.0.34" => ecdsa_verify!(p384::NistP384, &point, &hash, &signature),
        "1.3.132.0.35" => ecdsa_verify!(p521::NistP521, &point, &hash, &signature),
        "1.3.132.0.10" => ecdsa_verify!(k256::Secp256k1, &point, &hash, &signature),
        "1.3.36.3.3.2.8.1.1.7" => ecdsa_verify!(bp256::BrainpoolP256r1, &point, &hash, &signature),
        "1.3.36.3.3.2.8.1.1.11" => ecdsa_verify!(bp384::BrainpoolP384r1, &point, &hash, &signature),
        _ => Err(unsupported("curve")),
    }
}

/// SM2 (GB/T 32918.2) over the message itself, with the signer's distinguishing identifier `id` (UTF-8).
#[uniffi::export]
pub fn crypto_sm2_verify(point: Vec<u8>, id: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<bool, ZkError> {
    let id = std::str::from_utf8(&id).map_err(|_| unsupported("sm2_id"))?;
    let key = sm2::dsa::VerifyingKey::from_sec1_bytes(id, &point).map_err(|_| unsupported("ec_point"))?;
    match sm2::dsa::Signature::from_slice(&signature) {
        Ok(sig) => Ok(signature::Verifier::verify(&key, &message, &sig).is_ok()),
        Err(_) => Ok(false),
    }
}

/// Ed25519 (RFC 8032) with the strict checks: canonical encodings, no small-order key or R.
#[uniffi::export]
pub fn crypto_ed25519_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<bool, ZkError> {
    let Ok(pk) = <[u8; 32]>::try_from(public_key.as_slice()) else {
        return Ok(false);
    };
    let Ok(sig) = <[u8; 64]>::try_from(signature.as_slice()) else {
        return Ok(false);
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
        return Ok(false);
    };
    if key.is_weak() {
        return Ok(false);
    }
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    Ok(key.verify_strict(&message, &sig).is_ok())
}

/// ML-DSA (FIPS 204), pure with an empty context, for parameter set `level` 44, 65 or 87. A key or signature of the
/// wrong length for the set is a signature that does not verify.
#[uniffi::export]
pub fn crypto_ml_dsa_verify(level: u32, public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<bool, ZkError> {
    fn run<P: ml_dsa::MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(enc) = ml_dsa::EncodedVerifyingKey::<P>::try_from(public_key) else {
            return false;
        };
        let Ok(sig) = ml_dsa::Signature::<P>::try_from(signature) else {
            return false;
        };
        ml_dsa::VerifyingKey::<P>::decode(&enc).verify_with_context(message, &[], &sig)
    }
    Ok(match level {
        44 => run::<ml_dsa::MlDsa44>(&public_key, &message, &signature),
        65 => run::<ml_dsa::MlDsa65>(&public_key, &message, &signature),
        87 => run::<ml_dsa::MlDsa87>(&public_key, &message, &signature),
        _ => return Err(unsupported("ml_dsa_level")),
    })
}

/// ML-DSA (FIPS 204) signature of `message`, pure with an empty context and deterministic, for parameter set `level`
/// 44, 65 or 87, with the key given by its 32-byte `seed` (RFC 9881's seed form; an expanded key alone is refused, as
/// decoding one unchecked can panic). With `sign` false, returns the encoded public key instead.
#[uniffi::export]
pub fn crypto_ml_dsa_sign(level: u32, seed: Vec<u8>, message: Vec<u8>, sign: bool) -> Result<Vec<u8>, ZkError> {
    fn run<P: ml_dsa::MlDsaParams>(seed: &[u8], message: &[u8], sign: bool) -> Result<Vec<u8>, ZkError> {
        let seed = ml_dsa::B32::try_from(seed).map_err(|_| invalid("key"))?;
        let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed);
        if !sign {
            return Ok(key.verifying_key().encode().to_vec());
        }
        let signature = key.sign_deterministic(message, &[]).map_err(|_| invalid("sign"))?;
        Ok(signature.encode().to_vec())
    }
    match level {
        44 => run::<ml_dsa::MlDsa44>(&seed, &message, sign),
        65 => run::<ml_dsa::MlDsa65>(&seed, &message, sign),
        87 => run::<ml_dsa::MlDsa87>(&seed, &message, sign),
        _ => Err(unsupported("ml_dsa_level")),
    }
}

/// ECDSA signature (raw r || s) over an already computed `hash` with the private scalar `scalar` (big-endian, the
/// curve's size), deterministic (RFC 6979). Curves: P-256, P-384, P-521 by OID. The scalar is the one secret this file
/// takes; it goes to constant-time crate code only.
#[uniffi::export]
pub fn crypto_ecdsa_sign(curve: String, scalar: Vec<u8>, hash: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    macro_rules! sign {
        ($curve:ty) => {{
            let key = ecdsa::SigningKey::<$curve>::from_slice(&scalar).map_err(|_| invalid("ec_scalar"))?;
            let sig: ecdsa::Signature<$curve> =
                ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&key, &hash).map_err(|_| invalid("ec_hash"))?;
            Ok(sig.to_bytes().to_vec())
        }};
    }
    if hash.is_empty() {
        return Err(invalid("ec_hash"));
    }
    match curve.as_str() {
        "1.2.840.10045.3.1.7" => sign!(p256::NistP256),
        "1.3.132.0.34" => sign!(p384::NistP384),
        "1.3.132.0.35" => sign!(p521::NistP521),
        _ => Err(unsupported("curve")),
    }
}

/// SM2 signature (GB/T 32918.2, raw r || s) over the message itself with the private scalar `scalar` and the signer's
/// distinguishing identifier `id` (UTF-8), deterministic (RFC 6979 nonce).
#[uniffi::export]
pub fn crypto_sm2_sign(scalar: Vec<u8>, id: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    let id = std::str::from_utf8(&id).map_err(|_| unsupported("sm2_id"))?;
    let secret = sm2::SecretKey::from_slice(&scalar).map_err(|_| invalid("ec_scalar"))?;
    let key = sm2::dsa::SigningKey::new(id, &secret).map_err(|_| invalid("ec_scalar"))?;
    let sig: sm2::dsa::Signature = signature::Signer::try_sign(&key, &message).map_err(|_| invalid("sm2_sign"))?;
    Ok(sig.to_bytes().to_vec())
}

/// The uncompressed SEC 1 public point of the private scalar `scalar` on P-256, P-384, P-521, secp256k1 or the SM2
/// curve (OIDs as in [crypto_ecdsa_verify], SM2 1.2.156.10197.1.301).
#[uniffi::export]
pub fn crypto_ec_public_key(curve: String, scalar: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    macro_rules! public {
        ($curve:ty) => {{
            let key = ecdsa::SigningKey::<$curve>::from_slice(&scalar).map_err(|_| invalid("ec_scalar"))?;
            Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
        }};
    }
    match curve.as_str() {
        "1.2.840.10045.3.1.7" => public!(p256::NistP256),
        "1.3.132.0.34" => public!(p384::NistP384),
        "1.3.132.0.35" => public!(p521::NistP521),
        "1.3.132.0.10" => public!(k256::Secp256k1),
        "1.2.156.10197.1.301" => {
            let secret = sm2::SecretKey::from_slice(&scalar).map_err(|_| invalid("ec_scalar"))?;
            Ok(sm2::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false).as_bytes().to_vec())
        }
        _ => Err(unsupported("curve")),
    }
}

/// The uncompressed SEC 1 point `scalar` times `point` (a SEC 1 point) on P-256, P-384 or secp256k1 (OIDs as in
/// [crypto_ecdsa_verify]): plain ECDH (SEC 1 3.3.1) is its X coordinate; protocols that key on the compressed shared
/// point (zkPassport's bridge) need its Y too.
#[uniffi::export]
pub fn crypto_ec_multiply(curve: String, scalar: Vec<u8>, point: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    macro_rules! multiply {
        ($c:ident) => {{
            use $c::elliptic_curve::sec1::ToSec1Point;
            let secret = $c::SecretKey::from_slice(&scalar).map_err(|_| invalid("ec_scalar"))?;
            let public = $c::PublicKey::from_sec1_bytes(&point).map_err(|_| invalid("ec_point"))?;
            let product = (public.to_projective() * *secret.to_nonzero_scalar()).to_affine();
            let shared = $c::PublicKey::from_affine(product).map_err(|_| invalid("ec_point"))?;
            Ok(shared.to_sec1_point(false).as_bytes().to_vec())
        }};
    }
    match curve.as_str() {
        "1.2.840.10045.3.1.7" => multiply!(p256),
        "1.3.132.0.34" => multiply!(p384),
        "1.3.132.0.10" => multiply!(k256),
        _ => Err(unsupported("curve")),
    }
}

/// The uncompressed SEC 1 form of a point on a named curve (OID as in [crypto_ecdsa_verify]).
#[uniffi::export]
pub fn crypto_ec_uncompress(curve: String, point: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    macro_rules! expand {
        ($curve:ty) => {{
            let key = ecdsa::VerifyingKey::<$curve>::from_sec1_bytes(&point).map_err(|_| invalid("ec_point"))?;
            Ok(key.to_sec1_point(false).as_bytes().to_vec())
        }};
    }
    match curve.as_str() {
        "1.2.840.10045.3.1.7" => expand!(p256::NistP256),
        "1.3.132.0.34" => expand!(p384::NistP384),
        "1.3.132.0.35" => expand!(p521::NistP521),
        "1.3.132.0.10" => expand!(k256::Secp256k1),
        "1.3.36.3.3.2.8.1.1.7" => expand!(bp256::BrainpoolP256r1),
        "1.3.36.3.3.2.8.1.1.11" => expand!(bp384::BrainpoolP384r1),
        _ => Err(unsupported("curve")),
    }
}

/// The uncompressed secp256k1 key that made `signature` (r || s || v, v 0/1 or 27/28) over the 32-byte `hash`, as
/// Ethereum's ecrecover; None when no key recovers.
#[uniffi::export]
pub fn crypto_secp256k1_recover(hash: Vec<u8>, signature: Vec<u8>) -> Result<Option<Vec<u8>>, ZkError> {
    if hash.len() != 32 || signature.len() != 65 {
        return Ok(None);
    }
    let v = match signature[64] {
        0 | 27 => 0,
        1 | 28 => 1,
        _ => return Ok(None),
    };
    let Ok(sig) = k256::ecdsa::Signature::from_slice(&signature[..64]) else {
        return Ok(None);
    };
    let Some(id) = k256::ecdsa::RecoveryId::from_byte(v) else {
        return Ok(None);
    };
    Ok(k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &sig, id)
        .ok()
        .map(|k| k.to_sec1_point(false).as_bytes().to_vec()))
}

/// AES-GCM with a 16-byte tag (NIST SP 800-38D), a 16, 24 or 32 byte `key` and a 12-byte `nonce`: `encrypt` returns
/// ciphertext || tag; otherwise `data` is ciphertext || tag and a tag that does not check is InvalidInput "gcm_tag".
#[uniffi::export]
pub fn crypto_aes_gcm(encrypt: bool, key: Vec<u8>, nonce: Vec<u8>, aad: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    if nonce.len() != 12 {
        return Err(invalid("gcm_nonce"));
    }
    macro_rules! run {
        ($c:ty) => {{
            let cipher = <$c>::new_from_slice(&key).map_err(|_| invalid("aes_key"))?;
            let n = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::try_from(&nonce[..]).map_err(|_| invalid("gcm_nonce"))?;
            let payload = Payload { msg: &data, aad: &aad };
            if encrypt {
                cipher.encrypt(&n, payload).map_err(|_| invalid("gcm"))
            } else {
                cipher.decrypt(&n, payload).map_err(|_| invalid("gcm_tag"))
            }
        }};
    }
    match key.len() {
        16 => run!(aes_gcm::Aes128Gcm),
        24 => run!(aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>),
        32 => run!(aes_gcm::Aes256Gcm),
        _ => Err(invalid("aes_key")),
    }
}

/// A block cipher without padding: `cipher` AES (16, 24 or 32 byte key), DESede (16 or 24 byte key), RC2 (1 to 128
/// byte key, effective key size that of the key) or SM4 (16 byte key), `mode` CBC
/// (with `iv`) or ECB; `data` is a whole number of blocks. Mode KW is AES Key Wrap (RFC 3394, default IV): `encrypt`
/// wraps, otherwise `data` is unwrapped and its integrity check must pass.
#[uniffi::export]
pub fn crypto_block_cipher(
    cipher: String,
    mode: String,
    encrypt: bool,
    key: Vec<u8>,
    iv: Option<Vec<u8>>,
    data: Vec<u8>,
) -> Result<Vec<u8>, ZkError> {
    macro_rules! run {
        ($c:ty, $block:expr) => {{
            if data.len() % $block != 0 {
                return Err(invalid("block_size"));
            }
            match normalize(&mode).as_str() {
                "CBC" => {
                    let iv = iv.as_deref().ok_or_else(|| invalid("iv"))?;
                    if encrypt {
                        let c = cbc::Encryptor::<$c>::new_from_slices(&key, iv).map_err(|_| invalid("key"))?;
                        Ok(c.encrypt_padded_vec::<NoPadding>(&data))
                    } else {
                        let c = cbc::Decryptor::<$c>::new_from_slices(&key, iv).map_err(|_| invalid("key"))?;
                        c.decrypt_padded_vec::<NoPadding>(&data).map_err(|_| invalid("data"))
                    }
                }
                "ECB" => {
                    if encrypt {
                        let c = ecb::Encryptor::<$c>::new_from_slice(&key).map_err(|_| invalid("key"))?;
                        Ok(c.encrypt_padded_vec::<NoPadding>(&data))
                    } else {
                        let c = ecb::Decryptor::<$c>::new_from_slice(&key).map_err(|_| invalid("key"))?;
                        c.decrypt_padded_vec::<NoPadding>(&data).map_err(|_| invalid("data"))
                    }
                }
                _ => Err(unsupported("mode")),
            }
        }};
    }
    if normalize(&mode) == "KW" {
        if normalize(&cipher) != "AES" {
            return Err(unsupported("cipher"));
        }
        return key_wrap(encrypt, &key, &data);
    }
    match (normalize(&cipher).as_str(), key.len()) {
        ("AES", 16) => run!(Aes128, 16),
        ("AES", 24) => run!(Aes192, 16),
        ("AES", 32) => run!(Aes256, 16),
        ("DESEDE", 16) => run!(TdesEde2, 8),
        ("DESEDE", 24) => run!(TdesEde3, 8),
        // RC2 with the effective key size of the key itself (RFC 2268), as PKCS #12 uses it (40 or 128 bits).
        ("RC2", 1..=128) => run!(rc2::Rc2, 8),
        ("SM4", 16) => run!(sm4::Sm4, 16),
        _ => Err(unsupported("cipher")),
    }
}

fn key_wrap(wrap: bool, key: &[u8], data: &[u8]) -> Result<Vec<u8>, ZkError> {
    use aes_kw::cipher::KeyInit;
    if data.len() % 8 != 0 || data.len() < if wrap { 16 } else { 24 } {
        return Err(invalid("block_size"));
    }
    let mut out = vec![0u8; if wrap { data.len() + 8 } else { data.len() - 8 }];
    macro_rules! kw {
        ($k:ty) => {{
            let kw = <$k>::new_from_slice(key).map_err(|_| invalid("key"))?;
            if wrap {
                kw.wrap_key(data, &mut out).map_err(|_| invalid("data"))?;
            } else {
                kw.unwrap_key(data, &mut out).map_err(|_| invalid("integrity"))?;
            }
        }};
    }
    match key.len() {
        16 => kw!(aes_kw::KwAes128),
        24 => kw!(aes_kw::KwAes192),
        32 => kw!(aes_kw::KwAes256),
        _ => return Err(invalid("key")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn ml_dsa_keys_sign_from_their_seed() {
        for level in [44, 65, 87] {
            let seed = vec![7u8; 32];
            let pk = super::crypto_ml_dsa_sign(level, seed.clone(), Vec::new(), false).unwrap();
            let sig = super::crypto_ml_dsa_sign(level, seed.clone(), b"message".to_vec(), true).unwrap();
            assert!(super::crypto_ml_dsa_verify(level, pk.clone(), b"message".to_vec(), sig.clone()).unwrap());
            assert!(!super::crypto_ml_dsa_verify(level, pk, b"other".to_vec(), sig).unwrap());
        }
        assert!(super::crypto_ml_dsa_sign(44, vec![0u8; 31], Vec::new(), true).is_err());
    }

    #[test]
    fn sm4_matches_the_standard_vector() {
        // GB/T 32907-2016 example 1.
        let key = hex("0123456789abcdeffedcba9876543210");
        let out = super::crypto_block_cipher("SM4".into(), "ECB".into(), true, key.clone(), None, key.clone()).unwrap();
        assert_eq!(out, hex("681edf34d206965e86b3e94f536e4246"));
        let iv = vec![0u8; 16];
        let data = [key.clone(), key.clone()].concat();
        let enc = super::crypto_block_cipher("SM4".into(), "CBC".into(), true, key.clone(), Some(iv.clone()), data.clone()).unwrap();
        assert_eq!(super::crypto_block_cipher("SM4".into(), "CBC".into(), false, key, Some(iv), enc).unwrap(), data);
    }

    #[test]
    fn aes_gcm_matches_the_nist_vector() {
        // NIST GCM test case 4 (AES-128, 60-byte plaintext, 20-byte AAD).
        let key = hex("feffe9928665731c6d6a8f9467308308");
        let iv = hex("cafebabefacedbaddecaf888");
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plain = hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        let sealed = super::crypto_aes_gcm(true, key.clone(), iv.clone(), aad.clone(), plain.clone()).unwrap();
        assert_eq!(sealed, hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"));
        assert_eq!(super::crypto_aes_gcm(false, key.clone(), iv.clone(), aad.clone(), sealed.clone()).unwrap(), plain);
        let mut bad = sealed;
        bad[0] ^= 1;
        assert!(super::crypto_aes_gcm(false, key, iv, aad, bad).is_err());
    }

    #[test]
    fn ec_multiply_agrees_on_every_curve() {
        for (curve, size) in [("1.2.840.10045.3.1.7", 32), ("1.3.132.0.34", 48), ("1.3.132.0.10", 32)] {
            let a = vec![3u8; size];
            let b = vec![5u8; size];
            let pa = super::crypto_ec_public_key(curve.into(), a.clone()).unwrap();
            let pb = super::crypto_ec_public_key(curve.into(), b.clone()).unwrap();
            let ab = super::crypto_ec_multiply(curve.into(), a, pb).unwrap();
            assert_eq!(ab.len(), 1 + 2 * size);
            assert_eq!(ab, super::crypto_ec_multiply(curve.into(), b, pa).unwrap());
        }
        assert!(super::crypto_ec_multiply("1.3.132.0.10".into(), vec![1; 32], vec![4; 65]).is_err());
    }

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn aes_key_wrap_matches_rfc3394() {
        // RFC 3394 4.1: 128-bit key data with a 128-bit KEK.
        let kek = hex("000102030405060708090A0B0C0D0E0F");
        let data = hex("00112233445566778899AABBCCDDEEFF");
        let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(crypto_block_cipher("AES".into(), "KW".into(), true, kek.clone(), None, data.clone()).unwrap(), wrapped);
        assert_eq!(crypto_block_cipher("AES".into(), "KW".into(), false, kek.clone(), None, wrapped.clone()).unwrap(), data);
        let mut bad = wrapped;
        bad[5] ^= 1;
        assert!(crypto_block_cipher("AES".into(), "KW".into(), false, kek, None, bad).is_err());
    }

    #[test]
    fn digests_match_known_answers() {
        let abc = b"abc".to_vec();
        assert_eq!(crypto_digest("SHA-256".into(), abc.clone()).unwrap(), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(crypto_digest("SHA3-256".into(), abc.clone()).unwrap(), hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
        assert_eq!(crypto_digest("SM3".into(), abc.clone()).unwrap(), hex("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"));
        assert_eq!(crypto_digest("keccak-256".into(), Vec::new()).unwrap(), hex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"));
        assert!(matches!(crypto_digest("WHIRLPOOL".into(), abc), Err(ZkError::Unsupported { .. })));
    }

    #[test]
    fn aes_and_tdes_round_trip() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let pt = hex("00112233445566778899aabbccddeeff");
        let ct = crypto_block_cipher("AES".into(), "ECB".into(), true, key.clone(), None, pt.clone()).unwrap();
        assert_eq!(ct, hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
        let iv = vec![7u8; 16];
        let data = [pt.clone(), pt.clone()].concat();
        let enc = crypto_block_cipher("AES".into(), "CBC".into(), true, key.clone(), Some(iv.clone()), data.clone()).unwrap();
        assert_eq!(crypto_block_cipher("AES".into(), "CBC".into(), false, key, Some(iv), enc).unwrap(), data);
        let k2 = hex("0123456789abcdeffedcba9876543210");
        let enc = crypto_block_cipher("DESede".into(), "CBC".into(), true, k2.clone(), Some(vec![0; 8]), vec![1; 16]).unwrap();
        assert_eq!(crypto_block_cipher("DESede".into(), "CBC".into(), false, k2, Some(vec![0; 8]), enc).unwrap(), vec![1; 16]);
    }

    #[test]
    fn ed25519_rfc8032_vector() {
        let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assert!(crypto_ed25519_verify(pk.clone(), Vec::new(), sig.clone()).unwrap());
        assert!(!crypto_ed25519_verify(pk, b"x".to_vec(), sig).unwrap());
    }
}
