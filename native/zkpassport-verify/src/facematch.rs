//! FaceMatch proofs. zkPassport's own prove that its attested app signed the statement (mode, photo hash); the same
//! Android circuits proved by another app with its own Play Integrity key are the `platform` kind; this project's
//! alternatives (native/circuits-zkpassport) prove the same statement signed under an Android key attestation
//! without Play Integrity, or carry it as the wallet's own unattested claim. All share one public
//! interface and one commitment formula; what the committed values mean and who vouches for them differs, so
//! [check] reports the `kind` and a verifier accepts only the kinds its policy lists. From circuits 0.23.0
//! zkPassport's circuits also commit to the root of the Android attestation revocation tree (crate::revocation),
//! a sixth parameter; this project's circuits keep the five of their own build.

use crate::revocation;
use crate::zk::{hash_packed, poseidon2_hash};
use crate::{big, field, hex32};
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

/// The key under which a FaceMatch proof's committed inputs travel, whatever the circuit's name.
pub(crate) const COMMITTED_KEY: &str = "facematch";
const SELF: &str = "diw_facematch_self";
const KEY_ATTESTATION: &str = "diw_facematch_keyattest_";
const PROOF_TYPE: u64 = 10;

// zkPassport SDK constants (zkpassport-sdk/src/constants.ts, zkpassport-utils/src/circuits/facematch.ts): the
// registry leaves of the attestation roots, the hashes of the official app ids and of Play Integrity's key.
const APPLE_ROOT: &str = "0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b";
const GOOGLE_RSA_ROOT: &str = "0x16700a2d9168a194fc85f237af5829b5a2be05b8ae8ac4879ada34cf54a9c211";
const GOOGLE_P384_ROOT: &str = "0x0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0";
const OFFICIAL_IOS_APP: &str = "0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b";
const OFFICIAL_ANDROID_APP: &str = "0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d";
const PLAY_INTEGRITY_KEY: &str = "8544227306600425492560068004835614964118871262589609739238120993689090208159";

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Kind {
    /// zkPassport's circuits: App Attest or key attestation with Play Integrity, of the official app.
    Official,
    /// zkPassport's Android circuits proved by another app: key attestation and that app's Play Integrity key.
    Platform,
    /// This project's key attestation circuits: a hardware key of a named app, without Play Integrity.
    KeyAttestation,
    /// This project's self-declared circuit: nothing attests the app or the device.
    SelfDeclared,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Official => "official",
            Kind::Platform => "platform",
            Kind::KeyAttestation => "keyattest",
            Kind::SelfDeclared => "self",
        }
    }
}

pub(crate) fn kind(name: &str) -> Option<Kind> {
    if name == SELF {
        Some(Kind::SelfDeclared)
    } else if name.starts_with(KEY_ATTESTATION) {
        Some(Kind::KeyAttestation)
    } else if name.starts_with("facematch") && !name.ends_with("_evm") {
        Some(Kind::Official)
    } else {
        None
    }
}

/// The verification key hashes of this project's FaceMatch circuits, as built from native/circuits-zkpassport:
/// `{"version": 1, "circuits": {name: hash}}`. They are not in zkPassport's manifest, so this list pins them.
pub fn diw_circuits_json() -> &'static str {
    include_str!("../../circuits-zkpassport/circuits.json")
}

pub(crate) fn diw_hash(name: &str) -> Option<BigUint> {
    static CIRCUITS: OnceLock<Value> = OnceLock::new();
    let circuits = CIRCUITS.get_or_init(|| serde_json::from_str(diw_circuits_json()).unwrap_or(Value::Null));
    circuits.get("circuits")?.get(name)?.as_str().and_then(field)
}

/// An app a verifier trusts to have made the comparison: its package name and the SHA-256 digests (hex) of the
/// certificates that may sign it.
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FaceMatchApp {
    pub app_id: String,
    #[serde(default)]
    pub signers: Vec<String>,
}

/// An app a verifier trusts for `platform` proofs: its package name and the hash of its Play Integrity verification
/// key as the circuits commit to it (a field element, 0x hex or decimal; [integrity_key_hash] computes it).
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FaceMatchPlatformApp {
    pub app_id: String,
    pub integrity_key_hash: String,
}

/// The hash zkPassport's Android circuits commit to for a Play Integrity verification key: the packed Poseidon2 hash
/// of its point (x and y, 32 bytes each), 0x and 64 hex digits; None for another length.
pub fn integrity_key_hash(point: &[u8]) -> Option<String> {
    (point.len() == 64).then(|| hex32(&hash_packed(point)))
}

/// What a verifier accepts as FaceMatch. Without a policy only zkPassport's own proofs are accepted.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct FaceMatchPolicy {
    /// Accepted kinds: `official`, `platform`, `keyattest`, `self`.
    pub accept: Vec<String>,
    /// The apps accepted for `platform`; a proof of any other app or key is refused.
    pub platform: Vec<FaceMatchPlatformApp>,
    /// The apps accepted for `keyattest`; a proof of any other app is refused.
    pub apps: Vec<FaceMatchApp>,
    /// Accept a locked device whose system is signed with the owner's key (no Google-verified boot).
    pub allow_self_signed: bool,
    /// Attestation roots (registry leaves) accepted besides Google's, for test devices.
    pub roots: Vec<String>,
}

fn commitment(root: &BigUint, environment: u64, app: &BigUint, fourth: &BigUint, mode: u64, revocation: Option<&BigUint>) -> BigUint {
    let mut params = vec![big(PROOF_TYPE), big(5), root.clone(), big(environment), app.clone(), fourth.clone(), big(mode)];
    if let Some(r) = revocation {
        params[1] = big(6);
        params.push(r.clone());
    }
    poseidon2_hash(&params)
}

/// Whether a proof of [kind] and these committed inputs is zkPassport's Android circuit, whose revocation root a
/// verifier must find in the registry: the official or platform kind under a Google root.
fn android(kind: Kind, committed: &Value) -> bool {
    matches!(kind, Kind::Official | Kind::Platform)
        && !among(committed.get("rootKeyLeaf").and_then(Value::as_str).and_then(field).as_ref(), &[APPLE_ROOT])
}

/// The revocation root a FaceMatch proof of circuit `name` and `version` commits to, when it is zkPassport's Android
/// circuit of a version that commits one: what the caller asks the attestation revocation registry about.
pub fn revocation_root(name: &str, committed: &Value, version: &str) -> Option<String> {
    let kind = refine(kind(name)?, committed);
    (revocation::commits_root(version) && android(kind, committed))
        .then(|| hex32(&committed.get("revocationRoot").and_then(Value::as_str).and_then(field).unwrap_or_default()))
}

fn among(value: Option<&BigUint>, list: &[&str]) -> bool {
    value.is_some_and(|v| list.iter().any(|l| field(l).as_ref() == Some(v)))
}

/// What a FaceMatch proof's committed inputs say, in the forms the commitment and the policy take them.
struct Stated<'a> {
    mode: Option<u64>,
    environment: Option<u64>,
    root: Option<BigUint>,
    app_id: Option<&'a str>,
    app: Option<BigUint>,
    signer: Option<Vec<u8>>,
    fourth: Option<BigUint>,
    /// The sixth parameter of zkPassport's circuits from 0.23.0; None for earlier versions and this project's.
    revocation: Option<BigUint>,
}

/// The kind of a proof of circuit kind [kind]: zkPassport's circuits proved by an app other than the official ones
/// are `platform`.
pub(crate) fn refine(kind: Kind, committed: &Value) -> Kind {
    let stated = Stated::read(kind, committed, "");
    if kind == Kind::Official && !among(stated.app.as_ref(), &[OFFICIAL_IOS_APP, OFFICIAL_ANDROID_APP]) && stated.app_id.is_some() {
        Kind::Platform
    } else {
        kind
    }
}

impl<'a> Stated<'a> {
    fn read(kind: Kind, committed: &'a Value, version: &str) -> Self {
        let text = |key: &str| committed.get(key).and_then(Value::as_str);
        let mode = match text("mode") {
            Some("regular") => Some(1),
            Some("strict") => Some(2),
            _ => None,
        };
        let environment = match (kind, text("environment")) {
            (Kind::SelfDeclared, _) => Some(0),
            (_, Some("development")) => Some(0),
            (_, Some("production")) => Some(1),
            (Kind::KeyAttestation, Some("self_signed")) => Some(2),
            _ => None,
        };
        let root = match kind {
            Kind::SelfDeclared => Some(big(0)),
            _ => text("rootKeyLeaf").and_then(field),
        };
        let app_id = text("appId").filter(|a| !a.is_empty() && a.len() <= 100);
        let app = match kind {
            Kind::Official => text("appIdHash").and_then(field).or_else(|| app_id.map(|a| hash_packed(a.as_bytes()))),
            _ => app_id.map(|a| hash_packed(a.as_bytes())),
        };
        let signer = text("signerDigest").and_then(|d| hex::decode(d).ok()).filter(|d| d.len() == 32);
        let fourth = match kind {
            // As the SDK does: Android proofs of the official app commit to Play Integrity's key.
            Kind::Official if among(app.as_ref(), &[OFFICIAL_ANDROID_APP]) => PLAY_INTEGRITY_KEY.parse().ok(),
            // Another app's Android proof commits to that app's own key, which the proof states.
            Kind::Official | Kind::Platform if text("integrityKeyHash").is_some() => text("integrityKeyHash").and_then(field),
            Kind::KeyAttestation => signer.as_deref().map(hash_packed),
            _ => Some(big(0)),
        };
        // As the SDK: a missing root counts as 0, which an Android proof's registry check then refuses.
        let revocation = (matches!(kind, Kind::Official | Kind::Platform) && revocation::commits_root(version))
            .then(|| text("revocationRoot").and_then(field).unwrap_or_default());
        Stated { mode, environment, root, app_id, app, signer, fourth, revocation }
    }

    fn commitment(&self) -> Option<BigUint> {
        match (&self.root, self.environment, &self.app, &self.fourth, self.mode) {
            (Some(r), Some(e), Some(a), Some(f), Some(m)) => Some(commitment(r, e, a, f, m, self.revocation.as_ref())),
            _ => None,
        }
    }
}

/// The parameter commitment a proof of circuit `name` and `version` must return for [check] to accept these
/// committed inputs (0x and 64 hex digits), or None when they are incomplete: what a holder compares its proof with.
pub fn expected_commitment(name: &str, committed: &Value, version: &str) -> Option<String> {
    let kind = refine(kind(name)?, committed);
    Stated::read(kind, committed, version).commitment().map(|c| hex32(&c))
}

/// Checks a FaceMatch proof's committed inputs against its parameter commitment and the verifier's policy,
/// adding error codes, and returns what the proof states. `committed` is the proof's `facematch` object:
/// `mode`, `environment`, and for zkPassport's circuits `rootKeyLeaf` and `appIdHash`; this project's circuits
/// carry the app id itself (`appId`), and the key attestation ones `rootKeyLeaf` and `signerDigest`. zkPassport's
/// Android circuits proved by another app carry `appId`, `rootKeyLeaf` and `integrityKeyHash`. From 0.23.0
/// zkPassport's circuits carry `revocationRoot` too: 0 on iOS, and on Android a root `revocation_valid` says the
/// attestation revocation registry accepted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    name: &str,
    kind: Kind,
    committed: &Value,
    proven: &BigUint,
    version: &str,
    revocation_valid: Option<bool>,
    policy: Option<&FaceMatchPolicy>,
    dev_mode: bool,
    errors: &mut Vec<String>,
) -> Value {
    let text = |key: &str| committed.get(key).and_then(Value::as_str);
    let kind = refine(kind, committed);
    let stated = Stated::read(kind, committed, version);
    if stated.commitment().as_ref() != Some(proven) {
        errors.push(format!("parameters:{name}"));
    }
    let Stated { environment, root, app_id, app, signer, fourth, revocation, .. } = stated;
    if let Some(r) = &revocation {
        let accepted = if android(kind, committed) { revocation_valid == Some(true) } else { *r == big(0) };
        if !accepted {
            errors.push("facematch_revocation".into());
        }
    }

    let fallback = FaceMatchPolicy { accept: vec![Kind::Official.label().into()], ..Default::default() };
    let policy = policy.unwrap_or(&fallback);
    if !policy.accept.iter().any(|a| a == kind.label()) {
        errors.push(format!("facematch_level:{}", kind.label()));
    }
    match kind {
        Kind::Official => {
            if !among(root.as_ref(), &[APPLE_ROOT, GOOGLE_RSA_ROOT, GOOGLE_P384_ROOT]) {
                errors.push("facematch_root".into());
            }
            if !among(app.as_ref(), &[OFFICIAL_IOS_APP, OFFICIAL_ANDROID_APP]) {
                errors.push("facematch_app".into());
            }
            if environment != Some(1) && !dev_mode {
                errors.push("facematch_environment".into());
            }
        }
        Kind::Platform => {
            // Play Integrity exists on Android only, and the circuits take Google's attestation roots.
            if !among(root.as_ref(), &[GOOGLE_RSA_ROOT, GOOGLE_P384_ROOT]) {
                errors.push("facematch_root".into());
            }
            let trusted = policy.platform.iter().any(|a| {
                Some(a.app_id.as_str()) == app_id && field(&a.integrity_key_hash).is_some_and(|h| Some(&h) == fourth.as_ref())
            });
            if !trusted {
                errors.push("facematch_app".into());
            }
            if environment != Some(1) && !dev_mode {
                errors.push("facematch_environment".into());
            }
        }
        Kind::KeyAttestation => {
            let extra: Vec<&str> = policy.roots.iter().map(String::as_str).collect();
            if !among(root.as_ref(), &[GOOGLE_RSA_ROOT, GOOGLE_P384_ROOT]) && !among(root.as_ref(), &extra) {
                errors.push("facematch_root".into());
            }
            let trusted = policy.apps.iter().any(|a| {
                Some(a.app_id.as_str()) == app_id
                    && a.signers.iter().any(|s| hex::decode(s).ok().as_deref() == signer.as_deref() && signer.is_some())
            });
            if !trusted {
                errors.push("facematch_app".into());
            }
            let accepted = match environment {
                Some(1) => true,
                Some(2) => policy.allow_self_signed,
                _ => dev_mode,
            };
            if !accepted {
                errors.push("facematch_environment".into());
            }
        }
        Kind::SelfDeclared => {}
    }

    let mut report = json!({
        "kind": kind.label(),
        "circuit": name,
        "mode": text("mode"),
        "environment": match environment {
            Some(1) => "production",
            Some(2) => "self_signed",
            _ => "development",
        },
    });
    if let Some(a) = &app {
        report["appIdHash"] = json!(hex32(a));
    }
    match kind {
        Kind::Official => {
            let platform = if among(root.as_ref(), &[APPLE_ROOT]) { "ios" } else { "android" };
            report["platform"] = json!(platform);
        }
        Kind::Platform => {
            report["platform"] = json!("android");
            report["appId"] = json!(app_id);
            report["integrityKeyHash"] = json!(fourth.as_ref().map(hex32));
        }
        _ => {
            report["appId"] = json!(app_id);
            if kind == Kind::KeyAttestation {
                report["signerDigest"] = json!(signer.map(hex::encode));
            }
        }
    }
    if let (Some(r), true) = (&root, kind != Kind::SelfDeclared) {
        report["rootKeyLeaf"] = json!(hex32(r));
    }
    if let Some(r) = &revocation {
        report["revocationRoot"] = json!(hex32(r));
    }
    report
}

/// `mode` a query asks FaceMatch for, when it asks.
pub(crate) fn asked_mode(query: &Value) -> Option<&str> {
    query.get(COMMITTED_KEY)?.get("mode")?.as_str()
}
