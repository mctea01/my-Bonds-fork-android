//! FaceMatch for the wallet's own zkPassport answers: the statement an Android keystore key signs, the Play Integrity
//! nonce bound to it, and the circuit inputs for zkPassport's Android circuits under this app's own Play Integrity key
//! (`platform`) and for this project's key attestation and self-declared circuits (native/circuits-zkpassport). The
//! document part of the inputs is zkPassport's disclosure prologue from the vendored input
//! generation, with the private nullifier hidden: a FaceMatch proof never carries the holder's identifier.
use crate::ZkError;

#[cfg(feature = "zkpdf")]
mod build {
    use base64::Engine;
    use num_bigint::BigUint;
    use serde_json::{json, Map, Value};
    use zkpassport_core::bytes::{left_pad_with_zeros, right_pad_with_zeros};
    use zkpassport_core::commitments::{
        calculate_private_nullifier, hash_salt_dg1_dg2_hash_private_nullifier, normalize_dg2_hash, salted_value_hash_scalar,
    };
    use zkpassport_core::der::{Reader, Tlv};
    use zkpassport_core::disclosure::hash_algorithm_id_from_length;
    use zkpassport_core::facematch::{build_facematch_client_data, pack_and_hash_poseidon2, AttestationType};
    use zkpassport_core::input_gen::{
        expiry_from_mrz, hash_data_group, mrz_from_dg1, processed_sod_signature, scope_hash, InputGenSalts,
    };
    use zkpassport_core::integrity::{DG1_INPUT_SIZE, E_CONTENT_INPUT_SIZE};
    use zkpassport_core::poseidon2::poseidon2_hash;
    use zkpassport_core::signature::process_ecdsa_signature;
    use zkpassport_core::sod::parse_sod;
    use zkpassport_verify::revocation;

    /// The self-declared circuit, small enough to ship in the library.
    const SELF_CIRCUIT: &str = include_str!("../../circuits-zkpassport/artifacts/diw_facematch_self.json");
    const SELF: &str = "diw_facematch_self";
    const KEY_ATTESTATION: &str = "diw_facematch_keyattest_";
    const PLATFORM: &str = "facematch_android_";
    const INTEGRITY_TOKEN_MAX: usize = 1024;
    // Production as zkPassport's circuits decide it from the token (lib/facematch/src/android/token.nr).
    const RECOGNIZED: &str = "PLAY_RECOGNIZED";
    const DEVICE_VERDICTS: [&str; 2] = ["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"];
    // Sizes of the circuits' inputs (lib/facematch constants and tools/keyattest.py).
    const INTERMEDIATE_TBS_MAX: usize = 700;
    const CREDENTIAL_TBS_MAX: usize = 1000;
    const CLIENT_DATA_MAX: usize = 169;
    const APP_ID_MAX: usize = 100;
    const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

    type Res<T> = Result<T, String>;

    fn text<'a>(request: &'a Value, key: &str) -> Res<&'a str> {
        request.get(key).and_then(Value::as_str).ok_or_else(|| format!("request_{key}"))
    }

    fn b64(value: &str, what: &str) -> Res<Vec<u8>> {
        base64::engine::general_purpose::STANDARD.decode(value).map_err(|_| format!("request_{what}"))
    }

    fn hex_min(x: &BigUint) -> String {
        format!("0x{x:x}")
    }

    fn hex32(x: &BigUint) -> String {
        format!("0x{x:064x}")
    }

    fn mode(request: &Value) -> Res<u8> {
        match text(request, "mode")? {
            "regular" => Ok(1),
            "strict" => Ok(2),
            _ => Err("request_mode".into()),
        }
    }

    /// The DG2 hash the security object lists. When the photo file is given it must hash to it, so the photo
    /// the wallet compared is the one the proofs are about.
    fn dg2_hash(request: &Value, sod: &[u8]) -> Res<Vec<u8>> {
        let parsed = parse_sod(sod).map_err(|_| "sod".to_string())?;
        let listed = parsed.dg_hashes.iter().find(|(n, _)| *n == 2).map(|(_, h)| h.clone()).ok_or("dg2_hash")?;
        if let Some(dg2) = request.get("dg2").and_then(Value::as_str) {
            let hashed = hash_data_group(&b64(dg2, "dg2")?, &parsed.dg_hash_alg).map_err(|_| "dg2_hash".to_string())?;
            if hashed != listed {
                return Err("dg2_mismatch".into());
            }
        }
        Ok(listed)
    }

    /// zkPassport's disclosure prologue for this document, without the private nullifier.
    fn prologue(request: &Value) -> Res<Map<String, Value>> {
        let sod = b64(text(request, "sod")?, "sod")?;
        let dg1 = b64(text(request, "dg1")?, "dg1")?;
        let parsed = parse_sod(&sod).map_err(|_| "sod".to_string())?;
        let dg2_hash = dg2_hash(request, &sod)?;
        let master: BigUint = text(request, "salt")?.parse().map_err(|_| "request_salt".to_string())?;
        let salts = InputGenSalts::from_master(master).disclosure;
        let signature = processed_sod_signature(&parsed).map_err(|_| "sod".to_string())?;
        let mrz = mrz_from_dg1(&dg1).map_err(|_| "dg1".to_string())?;
        let expiry = expiry_from_mrz(&mrz).map_err(|_| "dg1".to_string())?;
        let dg1_padded = right_pad_with_zeros(&dg1, DG1_INPUT_SIZE);
        let e_content = right_pad_with_zeros(&parsed.e_content, E_CONTENT_INPUT_SIZE);
        let dg2_normalized = normalize_dg2_hash(&dg2_hash);
        let dg2_type = hash_algorithm_id_from_length(dg2_hash.len()).map_err(|_| "dg2_hash".to_string())?;
        let private_nullifier = calculate_private_nullifier(&dg1_padded, &e_content, &signature);
        let comm_in =
            hash_salt_dg1_dg2_hash_private_nullifier(&salts, &dg1_padded, &expiry, &dg2_normalized, dg2_type, &private_nullifier);
        let date = request.get("current_date_timestamp").and_then(Value::as_u64).ok_or("request_current_date_timestamp")?;
        let scope = request.get("service_scope").and_then(Value::as_str).unwrap_or("");
        let subscope = request.get("service_subscope").and_then(Value::as_str).unwrap_or("");
        let salted = |value: Value, salt: &BigUint| json!({ "value": value, "salt": hex_min(salt), "hash": "0x0" });
        let comm = format!("{comm_in:x}");
        let inputs = json!({
            "comm_in": format!("0x{}{comm}", if comm.len() % 2 == 1 { "0" } else { "" }),
            "current_date": date,
            // Only its salted hash: the circuit then returns no scoped nullifier.
            "salted_private_nullifier": {
                "value": "0x0",
                "salt": "0x0",
                "hash": hex_min(&salted_value_hash_scalar(&salts.private_nullifier_salt, &private_nullifier)),
            },
            "salted_expiry_date": salted(json!(expiry.as_bytes()), &salts.expiry_date_salt),
            "salted_dg1": salted(json!(dg1_padded), &salts.dg1_salt),
            "salted_dg2_hash": salted(json!(hex_min(&dg2_normalized)), &salts.dg2_hash_salt),
            "salted_dg2_hash_type": salted(json!(hex_min(&BigUint::from(dg2_type))), &salts.dg2_hash_salt),
            "nullifier_secret": "0x0",
            "service_scope": hex_min(&scope_hash(scope)),
            "service_subscope": hex_min(&scope_hash(subscope)),
        });
        match inputs {
            Value::Object(map) => Ok(map),
            _ => Err("inputs".into()),
        }
    }

    fn hash_packed(bytes: &[u8]) -> BigUint {
        BigUint::from_bytes_be(&pack_and_hash_poseidon2(bytes))
    }

    /// The parameter commitment: five parameters, and from zkPassport's circuits 0.23.0 the revocation root as a sixth.
    fn commitment(root: &BigUint, environment: u8, app: &BigUint, fourth: &BigUint, mode: u8, revocation: Option<&BigUint>) -> String {
        let n = |v: u64| BigUint::from(v);
        let mut params = vec![n(10), n(5), root.clone(), n(environment.into()), app.clone(), fourth.clone(), n(mode.into())];
        if let Some(r) = revocation {
            params[1] = n(6);
            params.push(r.clone());
        }
        hex32(&poseidon2_hash(&params))
    }

    /// The commitment of the self-declared circuit: no root, no environment, no signer.
    pub fn self_commitment(app_id: &str, mode: u8) -> String {
        let zero = BigUint::from(0u8);
        commitment(&zero, 0, &hash_packed(app_id.as_bytes()), &zero, mode, None)
    }

    fn app_id(request: &Value) -> Res<&str> {
        let id = text(request, "app_id")?;
        if id.is_empty() || id.len() > APP_ID_MAX {
            return Err("request_app_id".into());
        }
        Ok(id)
    }

    /// The statement the keystore key signs: zkPassport's `ZKPassportAppAttest` for a face comparison, and the
    /// 32 bytes to sign with SHA256withECDSA.
    pub fn statement(request: &Value) -> Res<Value> {
        let sod = b64(text(request, "sod")?, "sod")?;
        let digest = dg2_hash(request, &sod)?;
        let embedding = request.get("embedding").and_then(Value::as_array).filter(|e| !e.is_empty()).ok_or("request_embedding")?;
        let mut floats = Vec::with_capacity(embedding.len() * 4);
        for value in embedding {
            let x = value.as_f64().filter(|x| x.is_finite()).ok_or("request_embedding")? as f32;
            floats.extend_from_slice(&(if x == 0.0 { 0.0f32 } else { x }).to_be_bytes());
        }
        let number = |key: &str| request.get(key).and_then(Value::as_i64).ok_or_else(|| format!("request_{key}"));
        let data = build_facematch_client_data(
            AttestationType::FaceMatch,
            text(request, "app_version")?,
            mode(request)?,
            &digest,
            &pack_and_hash_poseidon2(&floats),
            number("cosine")?,
            Some(number("threshold")?),
        )
        .map_err(|_| "statement".to_string())?;
        if data.len() > CLIENT_DATA_MAX {
            return Err("statement_size".into());
        }
        let to_sign = left_pad_with_zeros(&pack_and_hash_poseidon2(&data), 32);
        Ok(json!({
            "clientData": base64::engine::general_purpose::STANDARD.encode(&data),
            "toSign": base64::engine::general_purpose::STANDARD.encode(to_sign),
        }))
    }

    enum Key {
        Ec(Vec<u8>),
        Rsa(Vec<u8>),
    }

    struct Certificate<'a> {
        tbs: &'a [u8],
        algorithm: String,
        signature: &'a [u8],
        key: Key,
    }

    fn child<'a>(parent: &Tlv<'a>, index: usize) -> Res<Tlv<'a>> {
        parent.children().map_err(|_| "chain".to_string())?.into_iter().nth(index).ok_or_else(|| "chain".to_string())
    }

    fn certificate(der: &[u8]) -> Res<Certificate<'_>> {
        let bad = |_| "chain".to_string();
        let whole = Reader::new(der).read().map_err(bad)?;
        let tbs = child(&whole, 0)?;
        let algorithm = child(&child(&whole, 1)?, 0)?.as_oid().map_err(bad)?;
        let signature = child(&whole, 2)?.bit_string_bytes().map_err(bad)?;
        let fields = tbs.children().map_err(bad)?;
        let first = usize::from(fields.first().map(|f| f.tag) == Some(0xa0));
        let spki = fields.get(first + 5).ok_or("chain")?;
        let kind = child(&child(spki, 0)?, 0)?.as_oid().map_err(bad)?;
        let bits = child(spki, 1)?.bit_string_bytes().map_err(bad)?;
        let key = match kind.as_str() {
            "1.2.840.10045.2.1" if bits.first() == Some(&4) && (bits.len() == 65 || bits.len() == 97) => Key::Ec(bits[1..].to_vec()),
            "1.2.840.113549.1.1.1" => {
                let pair = Reader::new(bits).read().map_err(bad)?;
                let modulus = child(&pair, 0)?.as_biguint();
                let exponent = child(&pair, 1)?.as_biguint();
                if modulus.bits() != 4096 || exponent != BigUint::from(65537u32) {
                    return Err("chain_unsupported".into());
                }
                Key::Rsa(modulus.to_bytes_be())
            }
            _ => return Err("chain_unsupported".into()),
        };
        Ok(Certificate { tbs: tbs.raw, algorithm, signature, key })
    }

    /// The signature of a certificate as the circuit of its signer reads it, and the digest it was made with.
    fn signed_by(signer: &Key, subject: &Certificate) -> Res<(Vec<u8>, &'static str)> {
        match (signer, subject.algorithm.as_str()) {
            (Key::Rsa(_), "1.2.840.113549.1.1.11") if subject.signature.len() <= 512 => {
                Ok((left_pad_with_zeros(subject.signature, 512), "sha256"))
            }
            (Key::Ec(point), algorithm @ ("1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3")) => {
                let size = point.len() / 2;
                let order = BigUint::parse_bytes(if size == 32 { P256_ORDER } else { P384_ORDER }.as_bytes(), 16).ok_or("chain")?;
                let raw = process_ecdsa_signature(subject.signature, size, &order);
                if raw.len() != size * 2 {
                    return Err("chain".into());
                }
                Ok((raw, if algorithm.ends_with(".2") { "sha256" } else { "sha384" }))
            }
            _ => Err("chain_unsupported".into()),
        }
    }

    fn padded(bytes: &[u8], size: usize) -> Res<Vec<u8>> {
        if bytes.len() > size {
            return Err("chain_unsupported".into());
        }
        Ok(right_pad_with_zeros(bytes, size))
    }

    /// An attestation chain as the circuits take it: the root's kind and key, and per intermediate from the root down
    /// its curve and the digest it signs the next certificate with.
    struct Chain {
        root_kind: &'static str,
        root_key: Vec<u8>,
        intermediates: Vec<(&'static str, &'static str)>,
        /// The serial numbers of the intermediates from the root down, which revocation is checked by.
        serials: Vec<BigUint>,
    }

    /// The serial number of a certificate: the first field of its TBS after the optional version.
    fn serial(tbs: &[u8]) -> Res<BigUint> {
        let fields = Reader::new(tbs).read().and_then(|t| t.children()).map_err(|_| "chain".to_string())?;
        let first = usize::from(fields.first().map(|f| f.tag) == Some(0xa0));
        let field = fields.get(first).filter(|f| f.tag == 0x02).ok_or("chain")?;
        Ok(field.as_biguint())
    }

    /// Puts the chain (leaf first, root last, as the keystore returns it) and the signed statement into [inputs].
    fn chain_inputs(request: &Value, inputs: &mut Map<String, Value>) -> Res<Chain> {
        let list = request.get("chain").and_then(Value::as_array).ok_or("request_chain")?;
        let ders = list.iter().map(|c| c.as_str().ok_or("request_chain".to_string()).and_then(|c| b64(c, "chain"))).collect::<Res<Vec<_>>>()?;
        // One to three intermediates between the credential certificate and the root.
        if !(3..=5).contains(&ders.len()) {
            return Err("chain_unsupported".into());
        }
        let certificates = ders.iter().map(|d| certificate(d)).collect::<Res<Vec<_>>>()?;
        let (credential, root) = (&certificates[0], &certificates[certificates.len() - 1]);
        let Key::Ec(credential_key) = &credential.key else { return Err("chain_unsupported".into()) };
        if credential_key.len() != 64 {
            return Err("chain_unsupported".into());
        }
        let (root_kind, root_key) = match &root.key {
            Key::Rsa(modulus) => {
                let redc: BigUint = (BigUint::from(1u8) << (2 * 4096 + 6usize)) / BigUint::from_bytes_be(modulus);
                inputs.insert("root_key_redc_param".into(), json!(left_pad_with_zeros(&redc.to_bytes_be(), 513)));
                ("rsa", modulus.clone())
            }
            Key::Ec(point) if point.len() == 96 => ("ecdsa", point.clone()),
            Key::Ec(_) => return Err("chain_unsupported".into()),
        };
        inputs.insert("root_key".into(), json!(root_key));
        let mut shape = Vec::new();
        // From the root down: each certificate under the key of the one above it.
        let mut signer = &root.key;
        let intermediates: Vec<&Certificate> = certificates[1..certificates.len() - 1].iter().rev().collect();
        for (i, intermediate) in intermediates.iter().enumerate() {
            let (signature, digest) = signed_by(signer, intermediate)?;
            if i == 0 && digest != if root_kind == "rsa" { "sha256" } else { "sha384" } {
                return Err("chain_unsupported".into());
            }
            let Key::Ec(point) = &intermediate.key else { return Err("chain_unsupported".into()) };
            let below = intermediates.get(i + 1).copied().unwrap_or(credential);
            let (_, next_digest) = signed_by(&intermediate.key, below)?;
            let curve = if point.len() == 64 { "p256" } else { "p384" };
            if curve == "p256" && next_digest != "sha256" {
                return Err("chain_unsupported".into());
            }
            shape.push((curve, next_digest));
            let n = i + 1;
            inputs.insert(format!("intermediate_{n}_key"), json!(point));
            inputs.insert(format!("intermediate_{n}_tbs"), json!(padded(intermediate.tbs, INTERMEDIATE_TBS_MAX)?));
            inputs.insert(format!("intermediate_{n}_sig"), json!(signature));
            signer = &intermediate.key;
        }
        let (signature, _) = signed_by(signer, credential)?;
        inputs.insert("credential_key".into(), json!(credential_key));
        inputs.insert("credential_tbs".into(), json!(padded(credential.tbs, CREDENTIAL_TBS_MAX)?));
        inputs.insert("credential_sig".into(), json!(signature));

        let data = b64(text(request, "client_data")?, "client_data")?;
        if data.len() > CLIENT_DATA_MAX {
            return Err("statement_size".into());
        }
        let data_signature = raw_signature(request)?;
        inputs.insert("client_data".into(), json!(right_pad_with_zeros(&data, CLIENT_DATA_MAX)));
        inputs.insert("client_data_sig".into(), json!(data_signature));
        let serials = intermediates.iter().map(|c| serial(c.tbs)).collect::<Res<Vec<_>>>()?;
        Ok(Chain { root_kind, root_key, intermediates: shape, serials })
    }

    /// The registry leaf of an attestation root key (key type 2, Google).
    fn root_leaf(root_key: &[u8]) -> BigUint {
        let mut leaf_input = vec![2u8];
        leaf_input.extend_from_slice(root_key);
        hash_packed(&leaf_input)
    }

    /// The circuit and inputs of this project's key attestation circuits.
    fn key_attestation(request: &Value, inputs: &mut Map<String, Value>) -> Res<(String, Value, Value)> {
        let chain = chain_inputs(request, inputs)?;
        let mut name = format!("{KEY_ATTESTATION}rk_{}", chain.root_kind);
        for (curve, digest) in &chain.intermediates {
            name.push_str(&format!("_ik_{curve}_{digest}"));
        }
        let root_key = chain.root_key;

        // What the verifier is told. The app and its signer are the wallet's own; the circuit reads them from
        // the attestation, so a wrong value here only makes the proof's commitment match no environment.
        let id = app_id(request)?;
        let signer_digest = hex::decode(text(request, "signer_digest")?).ok().filter(|d| d.len() == 32).ok_or("request_signer_digest")?;
        let leaf = root_leaf(&root_key);
        let (app, signer_hash, mode) = (hash_packed(id.as_bytes()), hash_packed(&signer_digest), mode(request)?);
        let committed = json!({
            "mode": text(request, "mode")?,
            "appId": id,
            "rootKeyLeaf": hex32(&leaf),
            "signerDigest": hex::encode(&signer_digest),
        });
        let environments = json!({
            "production": commitment(&leaf, 1, &app, &signer_hash, mode, None),
            "self_signed": commitment(&leaf, 2, &app, &signer_hash, mode, None),
            "development": commitment(&leaf, 0, &app, &signer_hash, mode, None),
        });
        Ok((name, committed, environments))
    }

    /// A P-256 signature given as r and s (64 bytes) with s in the lower half of the order: the circuits' ECDSA check
    /// refuses the upper half, which about half of all signatures fall in.
    fn low_s(mut signature: Vec<u8>) -> Res<Vec<u8>> {
        let order = BigUint::parse_bytes(P256_ORDER.as_bytes(), 16).ok_or("chain")?;
        let s = BigUint::from_bytes_be(&signature[32..]);
        if s > &order >> 1 && s < order {
            signature.truncate(32);
            signature.extend(left_pad_with_zeros(&(order - s).to_bytes_be(), 32));
        }
        Ok(signature)
    }

    /// The statement's signature as the circuits read it (r and s, s normalised).
    fn raw_signature(request: &Value) -> Res<Vec<u8>> {
        let order = BigUint::parse_bytes(P256_ORDER.as_bytes(), 16).ok_or("chain")?;
        let raw = process_ecdsa_signature(&b64(text(request, "signature")?, "signature")?, 32, &order);
        if raw.len() != 64 {
            return Err("request_signature".into());
        }
        Ok(raw)
    }

    /// SHA-256 of the statement's hash and its signature: the nonce zkPassport's Android circuits require the Play
    /// Integrity token to carry (`verify_nonce`).
    fn nonce_bytes(request: &Value) -> Res<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let data = b64(text(request, "client_data")?, "client_data")?;
        if data.len() > CLIENT_DATA_MAX {
            return Err("statement_size".into());
        }
        let mut hasher = Sha256::new();
        hasher.update(left_pad_with_zeros(&pack_and_hash_poseidon2(&data), 32));
        hasher.update(raw_signature(request)?);
        Ok(hasher.finalize().into())
    }

    /// The nonce for a classic Play Integrity request bound to a signed statement (`client_data`, `signature`):
    /// URL-safe base64 with padding, as zkPassport's app sends it.
    pub fn nonce(request: &Value) -> Res<Value> {
        let nonce = base64::engine::general_purpose::URL_SAFE.encode(nonce_bytes(request)?);
        Ok(json!({ "nonce": nonce }))
    }

    /// The environment zkPassport's circuits find in a Play Integrity payload: production (1) when Play recognises
    /// the app and the device meets device or strong integrity, otherwise development (0). Checks the package name
    /// and the nonce first, so a token of another app or statement fails here rather than in the prover.
    fn integrity_environment(payload: &[u8], app_id: &str, nonce: &[u8; 32]) -> Res<u8> {
        let token: Value = serde_json::from_slice(payload).map_err(|_| "integrity_token".to_string())?;
        let field = |object: &str, key: &str| token.get(object).and_then(|o| o.get(key)).and_then(Value::as_str);
        if field("requestDetails", "requestPackageName") != Some(app_id) || field("appIntegrity", "packageName") != Some(app_id) {
            return Err("integrity_package".into());
        }
        let stated = field("requestDetails", "nonce").ok_or("integrity_nonce")?;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(stated.trim_end_matches('='))
            .map_err(|_| "integrity_nonce".to_string())?;
        if decoded != nonce {
            return Err("integrity_nonce".into());
        }
        let recognized = field("appIntegrity", "appRecognitionVerdict") == Some(RECOGNIZED);
        let device = token
            .get("deviceIntegrity")
            .and_then(|d| d.get("deviceRecognitionVerdict"))
            .and_then(Value::as_array)
            .is_some_and(|list| list.iter().take(3).any(|v| v.as_str().is_some_and(|v| DEVICE_VERDICTS.contains(&v))));
        Ok(u8::from(recognized && device))
    }

    /// The circuit and inputs of zkPassport's Android circuits for this app: the chain and statement as for key
    /// attestation, and the Play Integrity payload (`integrity_payload`, the JSON the token signs), its signature
    /// (`integrity_signature`, r and s) and the app's verification key (`integrity_key`, x and y), base64.
    fn platform(request: &Value, inputs: &mut Map<String, Value>) -> Res<(String, Value, Value)> {
        let chain = chain_inputs(request, inputs)?;
        let mut name = format!("{PLATFORM}rk_{}_ik_count_{}", chain.root_kind, chain.intermediates.len());
        for (curve, digest) in &chain.intermediates {
            name.push_str(&format!("_ik_ecdsa_{curve}_{digest}"));
        }
        let id = app_id(request)?;
        let payload = b64(text(request, "integrity_payload")?, "integrity_payload")?;
        if payload.len() > INTEGRITY_TOKEN_MAX {
            return Err("integrity_token_size".into());
        }
        let signature = b64(text(request, "integrity_signature")?, "integrity_signature")?;
        let key = b64(text(request, "integrity_key")?, "integrity_key")?;
        if signature.len() != 64 {
            return Err("request_integrity_signature".into());
        }
        let key_hash = zkpassport_verify::integrity_key_hash(&key).ok_or("request_integrity_key")?;
        let environment = integrity_environment(&payload, id, &nonce_bytes(request)?)?;
        inputs.insert("environment".into(), json!(environment));
        inputs.insert("app_id".into(), json!(right_pad_with_zeros(id.as_bytes(), APP_ID_MAX)));
        inputs.insert("integrity_token".into(), json!(right_pad_with_zeros(&payload, INTEGRITY_TOKEN_MAX)));
        inputs.insert("integrity_token_signature".into(), json!(low_s(signature)?));
        inputs.insert("play_integrity_public_key".into(), json!(key));

        let leaf = root_leaf(&chain.root_key);
        let key_field = BigUint::parse_bytes(key_hash.trim_start_matches("0x").as_bytes(), 16).ok_or("request_integrity_key")?;
        let (app, mode) = (hash_packed(id.as_bytes()), mode(request)?);
        let mut committed = json!({
            "mode": text(request, "mode")?,
            "appId": id,
            "rootKeyLeaf": hex32(&leaf),
            "integrityKeyHash": key_hash,
        });
        // From 0.23.0 the circuits prove that no intermediate is revoked and commit to the tree's root.
        let version = request.get("version").and_then(Value::as_str).unwrap_or("");
        let revocation = if revocation::commits_root(version) {
            let tree = revocation::Tree::new(&revoked(request)?)?;
            for (i, serial) in chain.serials.iter().enumerate() {
                inputs.insert(format!("intermediate_{}_revocation_proof", i + 1), tree.non_membership(serial)?);
            }
            inputs.insert("revocation_root".into(), json!(hex32(tree.root())));
            committed["revocationRoot"] = json!(hex32(tree.root()));
            Some(tree.root().clone())
        } else {
            None
        };
        let environments = json!({
            "production": commitment(&leaf, 1, &app, &key_field, mode, revocation.as_ref()),
            "development": commitment(&leaf, 0, &app, &key_field, mode, revocation.as_ref()),
        });
        Ok((name, committed, environments))
    }

    /// The revoked attestation serials the request lists (`revoked_serials`, 0x hex), none when it lists none.
    fn revoked(request: &Value) -> Res<Vec<BigUint>> {
        let Some(list) = request.get("revoked_serials") else { return Ok(Vec::new()) };
        list.as_array()
            .ok_or("request_revoked_serials")?
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|h| BigUint::parse_bytes(h.trim_start_matches("0x").as_bytes(), 16))
                    .ok_or_else(|| "request_revoked_serials".to_string())
            })
            .collect()
    }

    #[cfg(test)]
    pub fn platform_for_tests(request: &Value, inputs: &mut Map<String, Value>) -> Res<(String, Value, Value)> {
        platform(request, inputs)
    }

    #[cfg(test)]
    pub fn key_attestation_for_tests(request: &Value, inputs: &mut Map<String, Value>) -> Res<(String, Value, Value)> {
        key_attestation(request, inputs)
    }

    /// The circuit name, its inputs, the committed inputs for the verifier and, by environment, the parameter
    /// commitment the proof returns: the caller reads the environment the circuit found from the proof.
    pub fn inputs(request: &Value) -> Res<Value> {
        let mut inputs = prologue(request)?;
        let mode_number = mode(request)?;
        inputs.insert("facematch_mode".into(), json!(mode_number));
        match text(request, "kind")? {
            "self" => {
                let id = app_id(request)?;
                inputs.insert("app_id".into(), json!(right_pad_with_zeros(id.as_bytes(), APP_ID_MAX)));
                inputs.insert("app_id_length".into(), json!(id.len()));
                Ok(json!({
                    "name": SELF,
                    "circuit": SELF_CIRCUIT,
                    "inputs": inputs,
                    "committed": { "mode": text(request, "mode")?, "appId": id },
                    "environments": { "development": self_commitment(id, mode_number) },
                }))
            }
            kind @ ("keyattest" | "platform") => {
                let (name, committed, environments) =
                    if kind == "keyattest" { key_attestation(request, &mut inputs)? } else { platform(request, &mut inputs)? };
                Ok(json!({ "name": name, "inputs": inputs, "committed": committed, "environments": environments }))
            }
            _ => Err("request_kind".into()),
        }
    }
}

#[cfg(feature = "zkpdf")]
fn run(request_json: String, work: fn(&serde_json::Value) -> Result<serde_json::Value, String>) -> Result<String, ZkError> {
    crate::run_worker(16 * 1024 * 1024, crate::ZkCancelToken::new(), move |_| {
        let invalid = |reason: String| ZkError::InvalidInput { reason };
        let request = serde_json::from_str(&request_json).map_err(|_| invalid("request_json".into()))?;
        work(&request).map(|v| v.to_string()).map_err(invalid)
    })
}

#[cfg(not(feature = "zkpdf"))]
fn disabled() -> ZkError {
    ZkError::Unsupported { reason: "zkpassport_disabled".into() }
}

/// The verification key hashes of this project's FaceMatch circuits: `{"version", "circuits": {name: hash}}`.
#[uniffi::export]
pub fn zkpassport_facematch_circuits() -> Result<String, ZkError> {
    #[cfg(feature = "zkcheck")]
    {
        Ok(zkpassport_verify::diw_circuits_json().to_string())
    }
    #[cfg(not(feature = "zkcheck"))]
    {
        Err(disabled())
    }
}

/// The statement of a face comparison for the keystore key to sign. The request carries `sod` and optionally
/// `dg2` (base64), `app_version`, `mode` (`regular` or `strict`), the reference `embedding`, and the `cosine`
/// score and `threshold` as integers; the answer `clientData` and the 32 bytes `toSign` (base64).
#[uniffi::export]
pub fn zkpassport_facematch_statement(request_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkpdf")]
    {
        run(request_json, build::statement)
    }
    #[cfg(not(feature = "zkpdf"))]
    {
        let _ = request_json;
        Err(disabled())
    }
}

/// The Play Integrity nonce for a signed statement: the request carries `client_data` and `signature` (base64, the
/// signature DER as the keystore makes it); the answer `nonce`, for a classic integrity request.
#[uniffi::export]
pub fn zkpassport_facematch_nonce(request_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkpdf")]
    {
        run(request_json, build::nonce)
    }
    #[cfg(not(feature = "zkpdf"))]
    {
        let _ = request_json;
        Err(disabled())
    }
}

/// The inputs of a FaceMatch circuit for a document. The request carries `kind` (`self`, `keyattest` or `platform`), the
/// document and service fields of the proof session (`sod`, `dg1`, `dg2`, `salt`, `service_scope`,
/// `service_subscope`, `current_date_timestamp`), `mode` and `app_id`; for `keyattest` also `chain` (base64 DER,
/// leaf first), `client_data`, `signature` and `signer_digest`; for `platform` the chain, `client_data` and
/// `signature`, and `integrity_payload`, `integrity_signature` and `integrity_key`. The answer names the circuit (and holds the
/// self-declared one), its `inputs`, the `committed` inputs and the commitment per `environments`.
#[uniffi::export]
pub fn zkpassport_facematch_inputs(request_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkpdf")]
    {
        run(request_json, build::inputs)
    }
    #[cfg(not(feature = "zkpdf"))]
    {
        let _ = request_json;
        Err(disabled())
    }
}

#[cfg(all(test, feature = "zkpdf"))]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// Chains made by native/circuits-zkpassport/tools/keyattest.py (`walletfixture`), with the inputs its own
    /// circuit checks use: the builder must read the same values out of the certificates.
    #[test]
    fn key_attestation_inputs_match_the_circuit_fixtures() {
        let cases: Value = serde_json::from_str(include_str!("../tests/data/keyattest-chains.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let mut request = case.clone();
            request["mode"] = json!("regular");
            let mut inputs = serde_json::Map::new();
            let (name, committed, environments) = build::key_attestation_for_tests(&request, &mut inputs).unwrap();
            assert_eq!(json!(name), case["name"]);
            for (key, expected) in case["inputs"].as_object().unwrap() {
                assert_eq!(inputs.get(key), Some(expected), "{name}: {key}");
            }
            assert_eq!(inputs.len(), case["inputs"].as_object().unwrap().len(), "{name}");
            assert_eq!(committed["appId"], "diw.wallet.fixture");
            let distinct: std::collections::HashSet<&str> =
                environments.as_object().unwrap().values().map(|v| v.as_str().unwrap()).collect();
            assert_eq!(distinct.len(), 3);
            // The verifier, from the committed inputs alone, expects the commitment computed here for each
            // environment: a proof the holder matched to one of them passes the checker's parameter check.
            for (environment, expected) in environments.as_object().unwrap() {
                let mut stated = committed.clone();
                stated["environment"] = json!(environment);
                assert_eq!(zkpassport_verify::facematch_commitment(&name, &stated, "0.22.0").as_deref(), expected.as_str(), "{name}: {environment}");
            }

            // A chain in another order, a missing root and a statement signed over other bytes are refused or differ.
            let mut reversed = request.clone();
            reversed["chain"].as_array_mut().unwrap().reverse();
            assert!(build::key_attestation_for_tests(&reversed, &mut serde_json::Map::new()).is_err());
            let mut short = request.clone();
            short["chain"].as_array_mut().unwrap().pop();
            assert!(build::key_attestation_for_tests(&short, &mut serde_json::Map::new()).is_err());
            let mut unsigned = request.clone();
            unsigned["signature"] = json!("AAAA");
            assert_eq!(build::key_attestation_for_tests(&unsigned, &mut serde_json::Map::new()).unwrap_err(), "request_signature");
        }
    }

    /// Inputs that come from the document and the session, not from the attestation.
    const SESSION_INPUTS: [&str; 11] = [
        "comm_in", "current_date", "salted_private_nullifier", "salted_expiry_date", "salted_dg1", "salted_dg2_hash",
        "salted_dg2_hash_type", "facematch_mode", "nullifier_secret", "service_scope", "service_subscope",
    ];

    /// Whether [value] has the form [declared] names: `[u8;64]`, `Field`, `u8` or an object of those.
    fn fits(declared: &Value, value: &Value) -> bool {
        if let Some(fields) = declared.as_object() {
            let Some(given) = value.as_object() else { return false };
            return fields.len() == given.len() && fields.iter().all(|(k, t)| given.get(k).is_some_and(|v| fits(t, v)));
        }
        let declared = declared.as_str().unwrap();
        match declared.strip_prefix('[').and_then(|d| d.strip_suffix(']')).and_then(|d| d.rsplit_once(';')) {
            Some((of, length)) => value
                .as_array()
                .is_some_and(|list| list.len() == length.parse::<usize>().unwrap() && list.iter().all(|v| fits(&json!(of), v))),
            None => value.is_number() || value.is_string(),
        }
    }

    /// The same chains under zkPassport's Android circuits, with a Play Integrity payload made for the statement.
    #[test]
    fn platform_inputs_follow_zkpassports_android_circuits() {
        use base64::Engine;
        let cases: Value = serde_json::from_str(include_str!("../tests/data/keyattest-chains.json")).unwrap();
        let key = [7u8; 64];
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        for case in cases.as_array().unwrap() {
            let mut request = case.clone();
            request["mode"] = json!("strict");
            let nonce = build::nonce(&request).unwrap()["nonce"].as_str().unwrap().to_string();
            let payload = |nonce: &str, recognition: &str, package: &str| {
                json!({
                    "requestDetails": { "requestPackageName": package, "timestampMillis": "1760262881732", "nonce": nonce },
                    "appIntegrity": { "appRecognitionVerdict": recognition, "packageName": package, "versionCode": "42" },
                    "deviceIntegrity": { "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"] },
                })
                .to_string()
            };
            request["integrity_payload"] = json!(b64(payload(&nonce, "PLAY_RECOGNIZED", "diw.wallet.fixture").as_bytes()));
            request["integrity_signature"] = json!(b64(&[1u8; 64]));
            request["integrity_key"] = json!(b64(&key));
            let mut inputs = serde_json::Map::new();
            let (name, committed, environments) = build::platform_for_tests(&request, &mut inputs).unwrap();
            // The shape names the official circuit of the same chain.
            let shape = case["name"].as_str().unwrap().trim_start_matches("diw_facematch_keyattest_").to_string();
            let count = shape.matches("_ik_").count();
            // The inputs the official circuits of each version declare (their published ABI), no more and no fewer.
            let declared: Value = serde_json::from_str(include_str!("../tests/data/facematch-android-inputs.json")).unwrap();
            for (version, circuits) in declared.as_object().unwrap() {
                let mut versioned = request.clone();
                versioned["version"] = json!(version);
                let mut inputs = serde_json::Map::new();
                let (name, _, _) = build::platform_for_tests(&versioned, &mut inputs).unwrap();
                let abi = circuits[&name]["inputs"].as_object().unwrap_or_else(|| panic!("{version}: {name}"));
                for (key, value) in &inputs {
                    assert!(abi.get(key).is_some_and(|t| fits(t, value)), "{version} {name}: {key}");
                }
                let missing: Vec<&String> = abi.keys().filter(|k| !inputs.contains_key(*k) && !SESSION_INPUTS.contains(&k.as_str())).collect();
                assert!(missing.is_empty(), "{version} {name}: {missing:?}");
            }
            let expected = format!("facematch_android_{}", shape.replacen("_ik_", &format!("_ik_count_{count}_ik_"), 1).replace("_ik_p", "_ik_ecdsa_p"));
            assert_eq!(name, expected);
            assert_eq!(inputs["environment"], json!(1));
            assert_eq!(inputs["integrity_token"].as_array().unwrap().len(), 1024);
            assert_eq!(inputs["app_id"].as_array().unwrap().len(), 100);
            for key in ["root_key", "credential_tbs", "client_data", "client_data_sig"] {
                assert_eq!(inputs.get(key), case["inputs"].get(key), "{name}: {key}");
            }
            assert_eq!(committed["integrityKeyHash"].as_str(), zkpassport_verify::integrity_key_hash(&key).as_deref());
            for (environment, expected) in environments.as_object().unwrap() {
                let mut stated = committed.clone();
                stated["environment"] = json!(environment);
                assert_eq!(zkpassport_verify::facematch_commitment(&name, &stated, "0.22.0").as_deref(), expected.as_str(), "{name}: {environment}");
            }

            // From 0.23.0: the empty revocation tree's proof and root, which the verifier takes as the sixth parameter.
            let mut current = request.clone();
            current["version"] = json!("0.23.0");
            let mut inputs = serde_json::Map::new();
            let (_, committed, environments) = build::platform_for_tests(&current, &mut inputs).unwrap();
            assert_eq!(committed["revocationRoot"], json!(zkpassport_verify::revocation::EMPTY_ROOT));
            assert_eq!(inputs["revocation_root"], committed["revocationRoot"]);
            for n in 1..=count {
                assert_eq!(inputs[&format!("intermediate_{n}_revocation_proof")]["right"]["leaf_index"], json!(format!("0x{:0>64}", "1")));
            }
            for (environment, expected) in environments.as_object().unwrap() {
                let mut stated = committed.clone();
                stated["environment"] = json!(environment);
                assert_eq!(zkpassport_verify::facematch_commitment(&name, &stated, "0.23.0").as_deref(), expected.as_str(), "{name}: {environment}");
                assert_ne!(zkpassport_verify::facematch_commitment(&name, &stated, "0.22.0").as_deref(), expected.as_str());
            }
            // A revoked intermediate has no proof, whichever it is.
            for certificate in &current["chain"].as_array().unwrap()[1..=count] {
                let der = base64::engine::general_purpose::STANDARD.decode(certificate.as_str().unwrap()).unwrap();
                let tbs = zkpassport_core::der::Reader::new(&der).read().unwrap().children().unwrap()[0].raw.to_vec();
                let fields = zkpassport_core::der::Reader::new(&tbs).read().unwrap().children().unwrap();
                let first = usize::from(fields[0].tag == 0xa0);
                let serial = fields[first].as_biguint();
                let mut revoked = current.clone();
                revoked["revoked_serials"] = json!([format!("0x{}", serial.to_str_radix(16))]);
                assert_eq!(build::platform_for_tests(&revoked, &mut serde_json::Map::new()).unwrap_err(), "attestation_revoked");
            }

            // Google's signature with s in the upper half of the order goes in with the lower one.
            let order = num_bigint::BigUint::parse_bytes(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16).unwrap();
            let low = [[1u8; 32], [1u8; 32]].concat();
            let high = [[1u8; 32].to_vec(), (order - num_bigint::BigUint::from_bytes_be(&low[32..])).to_bytes_be()].concat();
            let mut upper = current.clone();
            upper["integrity_signature"] = json!(b64(&high));
            let mut inputs = serde_json::Map::new();
            build::platform_for_tests(&upper, &mut inputs).unwrap();
            assert_eq!(inputs["integrity_token_signature"], json!(low));

            // Not recognised by Play: development. Another app's token or another statement's nonce: refused.
            let mut unrecognized = request.clone();
            unrecognized["integrity_payload"] = json!(b64(payload(&nonce, "UNRECOGNIZED_VERSION", "diw.wallet.fixture").as_bytes()));
            let mut inputs = serde_json::Map::new();
            build::platform_for_tests(&unrecognized, &mut inputs).unwrap();
            assert_eq!(inputs["environment"], json!(0));
            let mut other_app = request.clone();
            other_app["integrity_payload"] = json!(b64(payload(&nonce, "PLAY_RECOGNIZED", "app.zkpassport.zkpassport").as_bytes()));
            assert_eq!(build::platform_for_tests(&other_app, &mut serde_json::Map::new()).unwrap_err(), "integrity_package");
            let mut other_nonce = request.clone();
            other_nonce["integrity_payload"] = json!(b64(payload("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "PLAY_RECOGNIZED", "diw.wallet.fixture").as_bytes()));
            assert_eq!(build::platform_for_tests(&other_nonce, &mut serde_json::Map::new()).unwrap_err(), "integrity_nonce");
        }
    }

    #[test]
    fn the_verifier_expects_the_self_declared_commitment() {
        for (mode, number) in [("regular", 1), ("strict", 2)] {
            let stated = json!({ "mode": mode, "appId": "diw.wallet.app" });
            assert_eq!(
                zkpassport_verify::facematch_commitment("diw_facematch_self", &stated, "0.22.0"),
                Some(build::self_commitment("diw.wallet.app", number))
            );
        }
    }

    #[test]
    fn requests_are_checked_before_any_work() {
        assert!(zkpassport_facematch_circuits().unwrap().contains("diw_facematch_self"));
        for request in ["{", "{}", r#"{"kind":"self","sod":"AA==","dg1":"AA==","mode":"regular","app_id":"a","salt":"1"}"#] {
            assert!(matches!(zkpassport_facematch_inputs(request.into()), Err(ZkError::InvalidInput { .. })));
            assert!(matches!(zkpassport_facematch_statement(request.into()), Err(ZkError::InvalidInput { .. })));
        }
    }
}
