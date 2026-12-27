//! zkPassport verifier exports (Z2). Bundles hold only public data. The statement checks need the
//! `zkcheck` feature; verifying the proofs uses the zkPDF Barretenberg build, so it needs `zkpdf`.
use crate::{run_worker, ZkCancelToken, ZkError};

#[cfg(feature = "zkcheck")]
fn invalid(reason: String) -> ZkError {
    ZkError::InvalidInput { reason }
}

#[cfg(not(feature = "zkpdf"))]
fn disabled() -> ZkError {
    ZkError::Unsupported {
        reason: "zkpassport_disabled".into(),
    }
}

/// Version, circuit names, certificate registry root and proof date of a JSON array of proofs.
#[uniffi::export]
pub fn zkpassport_inspect(proofs_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkcheck")]
    {
        zkpassport_verify::inspect_json(&proofs_json).map_err(invalid)
    }
    #[cfg(not(feature = "zkcheck"))]
    {
        let _ = proofs_json;
        Err(disabled())
    }
}

/// The circuit registry root a manifest hashes to; fails when it differs from the declared root.
#[uniffi::export]
pub fn zkpassport_circuit_root(manifest_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkcheck")]
    {
        zkpassport_verify::circuit_root_json(&manifest_json).map_err(invalid)
    }
    #[cfg(not(feature = "zkcheck"))]
    {
        let _ = manifest_json;
        Err(disabled())
    }
}

/// The certificate registry root a packaged certificates file hashes to, and its CSCA keys by country, as JSON.
#[uniffi::export]
pub fn zkpassport_certificates(package_json: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkcheck")]
    {
        zkpassport_verify::certificates::package_json(&package_json).map_err(invalid)
    }
    #[cfg(not(feature = "zkcheck"))]
    {
        let _ = package_json;
        Err(disabled())
    }
}

/// Checks a bundle and verifies every proof with Barretenberg. `crs_dir` is the zkPDF asset directory when
/// its full CRS is installed, so proving keeps working afterwards; without it only the two CRS points
/// verification needs are loaded. The JSON result carries `verified` and the error codes.
#[uniffi::export]
pub fn zkpassport_verify(request_json: String, crs_dir: Option<String>) -> Result<String, ZkError> {
    run_worker(64 * 1024 * 1024, ZkCancelToken::new(), move |_| {
        #[cfg(feature = "zkpdf")]
        {
            let dir = crs_dir.map(std::path::PathBuf::from);
            zkpassport_verify::verify_json(&request_json, |vk, proof, public| {
                zkpdf_prover::verify_ultrahonk(dir.as_deref(), vk, proof, public)
                    .map_err(|e| e.0.to_string())
            })
            .map_err(invalid)
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            let _ = (request_json, crs_dir);
            Err(disabled())
        }
    })
}

/// Every check of [zkpassport_verify] except the proofs themselves, for a host without Barretenberg:
/// `{"whenProven": result, "proofs": [{"name", "vk", "proof", "publicInputs"}]}` (base64). `whenProven` is what
/// [zkpassport_verify] answers once every listed proof verifies under its key; the list is empty when a check failed.
#[uniffi::export]
pub fn zkpassport_plan(request_json: String) -> Result<String, ZkError> {
    run_worker(64 * 1024 * 1024, ZkCancelToken::new(), move |_| {
        #[cfg(feature = "zkcheck")]
        {
            zkpassport_verify::plan_json(&request_json).map_err(invalid)
        }
        #[cfg(not(feature = "zkcheck"))]
        {
            let _ = request_json;
            Err(disabled())
        }
    })
}

/// Verifies one zero-knowledge UltraHonk (Poseidon2) proof under `vk` and nothing else: whoever asks decides what the
/// public inputs mean. `legacy` uses the Barretenberg 5 library [zkpassport_legacy_backend] opened. False when the
/// proof does not verify or is malformed; an error when this build cannot tell.
#[uniffi::export]
pub fn ultrahonk_verify(legacy: bool, vk: Vec<u8>, proof: Vec<u8>, public_inputs: Vec<u8>, crs_dir: Option<String>) -> Result<bool, ZkError> {
    run_worker(64 * 1024 * 1024, ZkCancelToken::new(), move |_| {
        #[cfg(feature = "zkpdf")]
        {
            let checked = if legacy {
                legacy::verify(&vk, &proof, &public_inputs)
            } else {
                let dir = crs_dir.map(std::path::PathBuf::from);
                zkpdf_prover::verify_ultrahonk(dir.as_deref(), &vk, &proof, &public_inputs).map_err(|e| e.0.to_string())
            };
            match checked.as_ref().map_err(String::as_str) {
                Ok(()) => Ok(true),
                Err("proof_rejected" | "proof_invalid" | "proof_encoding" | "public_length" | "public_noncanonical") => Ok(false),
                Err(reason) => Err(ZkError::Unsupported { reason: reason.into() }),
            }
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            let _ = (legacy, vk, proof, public_inputs, crs_dir);
            Err(disabled())
        }
    })
}

/// The optional Barretenberg 5 library (zkpassport-bb5), opened once and kept for the life of the process.
#[cfg(feature = "zkpdf")]
mod legacy {
    use std::sync::Mutex;

    pub type Verify = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> i32;
    const ABI: u32 = 1;

    pub struct Backend {
        _library: libloading::Library,
        pub verify: Verify,
        pub revision: String,
    }

    pub static BACKEND: Mutex<Option<&'static Backend>> = Mutex::new(None);

    pub fn open(library: &str) -> Result<&'static Backend, String> {
        let mut slot = BACKEND.lock().map_err(|_| "backend_state".to_string())?;
        if let Some(backend) = *slot {
            return Ok(backend);
        }
        // SAFETY: the library is the project's own zkpassport-bb5 build; its initializers only set up
        // Barretenberg's statics, and the ABI version is checked before any other symbol is used.
        let backend = unsafe {
            let library = libloading::Library::new(library).map_err(|_| "legacy_backend_missing".to_string())?;
            let abi: libloading::Symbol<unsafe extern "C" fn() -> u32> =
                library.get(b"diw_bb5_abi\0").map_err(|_| "legacy_backend_abi".to_string())?;
            if abi() != ABI {
                return Err("legacy_backend_abi".into());
            }
            let revision: libloading::Symbol<unsafe extern "C" fn() -> *const std::os::raw::c_char> =
                library.get(b"diw_bb5_revision\0").map_err(|_| "legacy_backend_abi".to_string())?;
            let revision = std::ffi::CStr::from_ptr(revision()).to_string_lossy().into_owned();
            let verify: libloading::Symbol<Verify> =
                library.get(b"diw_bb5_verify\0").map_err(|_| "legacy_backend_abi".to_string())?;
            let verify = *verify;
            Backend { _library: library, verify, revision }
        };
        let backend: &'static Backend = Box::leak(Box::new(backend));
        *slot = Some(backend);
        Ok(backend)
    }

    pub fn loaded() -> Option<&'static Backend> {
        BACKEND.lock().ok().and_then(|slot| *slot)
    }

    /// Verifies one proof with the opened library.
    pub fn verify(vk: &[u8], proof: &[u8], public: &[u8]) -> Result<(), String> {
        let backend = loaded().ok_or("legacy_backend_missing")?;
        // SAFETY: the slices are live for the call and the library copies them.
        let status = unsafe { (backend.verify)(vk.as_ptr(), vk.len(), proof.as_ptr(), proof.len(), public.as_ptr(), public.len()) };
        match status {
            0 => Ok(()),
            1 => Err("proof_rejected".into()),
            2 => Err("proof_encoding".into()),
            _ => Err("backend_failure".into()),
        }
    }
}

/// Opens the Barretenberg 5 library at [library] (a path, or a name the platform loader already loaded) for
/// [zkpassport_verify_legacy]; returns its Barretenberg revision. Later calls return the library opened first.
#[uniffi::export]
pub fn zkpassport_legacy_backend(library: String) -> Result<String, ZkError> {
    #[cfg(feature = "zkpdf")]
    {
        legacy::open(&library).map(|b| b.revision.clone()).map_err(|reason| ZkError::Unsupported { reason })
    }
    #[cfg(not(feature = "zkpdf"))]
    {
        let _ = library;
        Err(disabled())
    }
}

/// [zkpassport_verify] for bundles of circuit versions before 0.22.0, with the Barretenberg 5 library that
/// [zkpassport_legacy_backend] opened. Every check other than the proofs themselves is the same.
#[uniffi::export]
pub fn zkpassport_verify_legacy(request_json: String) -> Result<String, ZkError> {
    run_worker(64 * 1024 * 1024, ZkCancelToken::new(), move |_| {
        #[cfg(feature = "zkpdf")]
        {
            if legacy::loaded().is_none() {
                return Err(ZkError::Unsupported { reason: "legacy_backend_missing".into() });
            }
            zkpassport_verify::verify_json(&request_json, legacy::verify)
            .map_err(invalid)
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            let _ = request_json;
            Err(disabled())
        }
    })
}

/// zkPassport's proving pipeline (Z3), sequenced by its own sans-IO driver: `next` returns the command as JSON
/// (`fetch`, `prove`, `bridge_send`, `done`, `error` or `await`) and `provide` feeds back a fetched body or, for
/// `prove`, the hex of public inputs and proof that [zkpassport_prove] returns. The config carries the request
/// (`query`, `service_scope`, `chain_id`, `circuit_version`, `certificates_root`, ...) and the chip files.
#[derive(uniffi::Object)]
pub struct ZkPassportProofSession {
    #[cfg(feature = "zkpdf")]
    inner: std::sync::Mutex<zkpassport_ffi::driver::Session>,
}

#[uniffi::export]
impl ZkPassportProofSession {
    #[uniffi::constructor]
    pub fn new(config_json: String) -> Result<std::sync::Arc<Self>, ZkError> {
        #[cfg(feature = "zkpdf")]
        {
            let session = zkpassport_ffi::driver::Session::new(&config_json).map_err(invalid)?;
            Ok(std::sync::Arc::new(Self {
                inner: std::sync::Mutex::new(session),
            }))
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            let _ = config_json;
            Err(disabled())
        }
    }

    /// The next command as JSON.
    pub fn next(&self) -> String {
        #[cfg(feature = "zkpdf")]
        {
            match self.inner.lock() {
                Ok(mut s) => s.next().to_string(),
                Err(_) => r#"{"action":"error","message":"session_state"}"#.into(),
            }
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            r#"{"action":"error","message":"zkpassport_disabled"}"#.into()
        }
    }

    /// Feeds back the result of the command named [id]. Input generation runs here once the certificates and the
    /// manifest are both in, so the call runs on a worker with a large stack.
    pub fn provide(self: std::sync::Arc<Self>, id: String, data: String) -> Result<(), ZkError> {
        run_worker(64 * 1024 * 1024, ZkCancelToken::new(), move |_| {
            #[cfg(feature = "zkpdf")]
            {
                let mut s = self
                    .inner
                    .lock()
                    .map_err(|_| invalid("session_state".into()))?;
                s.provide(&id, &data).map_err(invalid)
            }
            #[cfg(not(feature = "zkpdf"))]
            {
                let _ = (self, id, data);
                Err(disabled())
            }
        })
    }
}

/// Proves one `prove` command of [ZkPassportProofSession] with the full CRS in `crs_dir`. The key this
/// Barretenberg derives from the command's packaged circuit must hash to `vkey_hash`, the circuit's leaf in a
/// manifest already checked against the circuit registry, before the circuit runs on the chip data: a circuit the
/// registry does not list could make private data public. Circuits keyed by another Barretenberg fail here too.
/// Returns JSON with `proof` (hex of public inputs then proof, as the driver and the bridge expect) and `vkey`.
#[uniffi::export]
pub fn zkpassport_prove(
    command_json: String,
    vkey_hash: String,
    crs_dir: String,
    cancel: std::sync::Arc<ZkCancelToken>,
) -> Result<String, ZkError> {
    run_worker(64 * 1024 * 1024, cancel, move |token| {
        #[cfg(feature = "zkpdf")]
        {
            let command: serde_json::Value =
                serde_json::from_str(&command_json).map_err(|_| invalid("command_json".into()))?;
            let circuit = command["circuit"]
                .as_str()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| invalid("command_circuit".into()))?;
            let inputs = command
                .get("inputs")
                .filter(|i| i.is_object())
                .ok_or_else(|| invalid("command_inputs".into()))?;
            let expected = vkey_hash
                .trim()
                .trim_start_matches("0x")
                .to_ascii_lowercase();
            if expected.is_empty()
                || expected.len() > 64
                || !expected.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("vkey_hash".into()));
            }
            let crs = std::path::Path::new(&crs_dir);
            let vk = zkpdf_prover::write_vk(crs, circuit.as_bytes())
                .map_err(|e| invalid(e.0.to_string()))?;
            if format!("{:064x}", zkpassport_verify::vkey_hash(&vk)) != format!("{expected:0>64}") {
                return Err(invalid("circuit_vkey_mismatch".into()));
            }
            token.check()?;
            let (proof, public, vk) =
                zkpdf_prover::prove_ultrahonk(crs, circuit.as_bytes(), Some(&vk), inputs)
                    .map_err(|e| invalid(e.0.to_string()))?;
            // A proof that does not verify under the key just checked must not leave this device as an answer.
            zkpdf_prover::verify_ultrahonk(Some(crs), &vk, &proof, &public)
                .map_err(|_| invalid("proof_self_check".into()))?;
            token.check()?;
            let mut joined = public;
            joined.extend_from_slice(&proof);
            Ok(serde_json::json!({
                "proof": hex::encode(joined),
                "vkey": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &vk),
            })
            .to_string())
        }
        #[cfg(not(feature = "zkpdf"))]
        {
            let _ = (command_json, vkey_hash, crs_dir, token);
            Err(disabled())
        }
    })
}

#[cfg(all(test, feature = "zkpdf"))]
mod tests {
    use super::*;

    #[test]
    fn session_starts_by_fetching_the_registry() {
        let config = serde_json::json!({
            "mode": "fast", "chain_id": 1, "circuit_version": "0.21.1", "certificates_root": "0xabc",
        });
        let session = ZkPassportProofSession::new(config.to_string()).unwrap();
        let first: serde_json::Value = serde_json::from_str(&session.next()).unwrap();
        assert_eq!(first["action"], "fetch");
        let urls: Vec<&str> = first["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["url"].as_str().unwrap())
            .collect();
        assert_eq!(urls.len(), 2);
        assert!(urls[0].starts_with("https://certificates.zkpassport.id/mainnet"));
        assert!(urls[1].starts_with("https://circuits2.zkpassport.id/mainnet"));
        assert!(ZkPassportProofSession::new("{".into()).is_err());
        assert!(
            zkpassport_prove("{}".into(), "0x1".into(), ".".into(), ZkCancelToken::new()).is_err()
        );
    }

    /// zkPassport's SDK reads a disclosed date in the query result as a date: an ISO string, its century chosen from
    /// the proof's current date as the SDK's parseDate does, never the MRZ's YYMMDD.
    #[test]
    fn disclosed_dates_reach_the_query_result_as_iso_dates() {
        let query = serde_json::json!({
            "expiry_date": {"disclose": true}, "birthdate": {"disclose": true}, "nationality": {"disclose": true},
            "age": {"gte": 18},
        });
        let disclosed = serde_json::json!({"expiry_date": "330422", "birthdate": "900101", "nationality": "TWN"});
        // 2026-11-19T00:00:00Z
        let result = zkpassport_core::query::build_query_result(&query, &disclosed, 1_795_046_400);
        assert_eq!(result["expiry_date"]["disclose"]["result"], "2033-04-22T00:00:00.000Z");
        assert_eq!(result["birthdate"]["disclose"]["result"], "1990-01-01T00:00:00.000Z");
        assert_eq!(result["nationality"]["disclose"]["result"], "TWN");
        assert_eq!(result["age"]["gte"]["result"], true);
        // More than ten years ahead is the previous century, as in the SDK.
        let late = zkpassport_core::query::build_query_result(&query, &serde_json::json!({"expiry_date": "400101"}), 1_795_046_400);
        assert_eq!(late["expiry_date"]["disclose"]["result"], "1940-01-01T00:00:00.000Z");
        let bad = zkpassport_core::query::build_query_result(&query, &serde_json::json!({"expiry_date": "33"}), 1_795_046_400);
        assert!(bad["expiry_date"]["disclose"]["result"].is_null());
    }

    /// Opens the Barretenberg 5 library named by DIW_BB5_LIBRARY next to this library's Barretenberg 6 and runs a
    /// legacy verification: a bundle with no proofs is refused by the checks, not by either backend.
    #[test]
    fn a_bare_date_disclosure_has_no_date_proof() {
        // The SDK rejects a compare_expiry proof the query did not ask bounds for.
        let q = serde_json::json!({
            "expiry_date": {"disclose": true},
            "birthdate": {"disclose": true, "lte": 946_684_800_000_i64},
        });
        assert!(zkpassport_core::query::resolve_date_bounds(&q, "expiry_date").is_none());
        let b = zkpassport_core::query::resolve_date_bounds(&q, "birthdate").unwrap();
        assert_eq!((b.min, b.max), (None, Some(946_684_800)));
    }

    #[test]
    #[ignore = "requires a zkpassport-bb5 build"]
    fn legacy_backend_loads_beside_barretenberg_6() {
        assert!(zkpassport_legacy_backend("/nonexistent/libdiw_bb5.so".into()).is_err());
        let library = std::env::var("DIW_BB5_LIBRARY").expect("DIW_BB5_LIBRARY");
        let revision = zkpassport_legacy_backend(library.clone()).unwrap();
        assert!(revision.starts_with("5.0.0+"));
        assert_eq!(zkpassport_legacy_backend(library).unwrap(), revision);
        let backend = legacy::loaded().unwrap();
        let forged = vec![1u8; 32 * 458];
        // SAFETY: live slices for the call.
        let status = unsafe { (backend.verify)(forged.as_ptr(), forged.len(), forged.as_ptr(), forged.len(), forged.as_ptr(), 32) };
        assert!(status == 1 || status == 3, "{status}");
        assert!(zkpassport_verify_legacy("{".into()).is_err());
    }

    /// Proves a published zkPassport circuit and verifies the proof under the returned key:
    /// ZKPASSPORT_CIRCUIT is the packaged circuit, ZKPASSPORT_INPUTS its inputs, ZKPASSPORT_VKEY_HASH the hash of the
    /// key this Barretenberg derives (its manifest leaf for circuits built with it; derived here when unset) and
    /// ZKPDF_ASSETS_DIR the CRS. A wrong hash must stop before proving.
    #[test]
    #[ignore = "requires a packaged circuit, its inputs and the full CRS"]
    fn proves_a_packaged_circuit() {
        let read =
            |name: &str| std::fs::read_to_string(std::env::var_os(name).expect(name)).unwrap();
        let crs = std::env::var("ZKPDF_ASSETS_DIR").expect("ZKPDF_ASSETS_DIR");
        let hash = std::env::var("ZKPASSPORT_VKEY_HASH").unwrap_or_else(|_| {
            let vk = zkpdf_prover::write_vk(
                std::path::Path::new(&crs),
                read("ZKPASSPORT_CIRCUIT").as_bytes(),
            )
            .unwrap();
            format!("0x{:x}", zkpassport_verify::vkey_hash(&vk))
        });
        let inputs: serde_json::Value = serde_json::from_str(&read("ZKPASSPORT_INPUTS")).unwrap();
        let command = serde_json::json!({ "action": "prove", "id": 0, "circuit": read("ZKPASSPORT_CIRCUIT"), "inputs": inputs });
        let wrong = zkpassport_prove(
            command.to_string(),
            "0x1".into(),
            crs.clone(),
            ZkCancelToken::new(),
        );
        assert!(
            matches!(wrong, Err(ZkError::InvalidInput { reason }) if reason == "circuit_vkey_mismatch")
        );
        let out: serde_json::Value = serde_json::from_str(
            &zkpassport_prove(command.to_string(), hash, crs.clone(), ZkCancelToken::new())
                .unwrap(),
        )
        .unwrap();
        let joined = hex::decode(out["proof"].as_str().unwrap()).unwrap();
        let vk = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            out["vkey"].as_str().unwrap(),
        )
        .unwrap();
        let (pi, proof) = joined.split_at(joined.len() - zkpdf_prover::PROOF_BYTES);
        assert!(!pi.is_empty() && pi.len() % 32 == 0);
        zkpdf_prover::verify_ultrahonk(Some(std::path::Path::new(&crs)), &vk, proof, pi).unwrap();
    }
}
