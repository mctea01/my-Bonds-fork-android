//! The tree of revoked Android attestation certificates. zkPassport's Android FaceMatch circuits of 0.23.0 and later
//! prove that the serial of every intermediate certificate is not in it, one proof each (lib/facematch/src/android/revocation.nr
//! and utils/ordered_mt.nr) and commit to its root; the attestation revocation registry lists the accepted roots and
//! answers 0 while nothing was ever revoked. The tree is an ordered binary Poseidon2 tree of depth 20 over the sorted
//! serials between the sentinels 0 and [MAX], as the SDK's `getAttestationRevocationProofs` builds it.

use crate::hex32;
use crate::zk::{has_verification_method, poseidon2_hash};
use num_bigint::BigUint;
use serde_json::{json, Value};

pub const DEPTH: usize = 20;
/// The upper sentinel leaf (`MAX_FIELD_VALUE` of the SDK's ordered tree).
const MAX: &str = "2523648240000001ba344d80000000086121000000000013a700000000000012";
/// The root of the tree with no serial: what a proof commits to while the registry lists none.
pub const EMPTY_ROOT: &str = "0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525";
/// The registry id of the attestation revocation roots in zkPassport's root registry.
pub const REGISTRY_ID: u64 = 4;

/// Whether FaceMatch proofs of circuit `version` commit to a revocation root (`commitsAttestationRevocationRoot`).
pub fn commits_root(version: &str) -> bool {
    has_verification_method(version)
}

pub struct Tree {
    layers: Vec<Vec<BigUint>>,
    zeros: Vec<BigUint>,
}

impl Tree {
    /// The tree over `serials` (duplicates dropped); each must lie strictly between the sentinels.
    pub fn new(serials: &[BigUint]) -> Result<Self, String> {
        let zero = BigUint::from(0u8);
        let max = BigUint::parse_bytes(MAX.as_bytes(), 16).ok_or("revocation")?;
        let mut leaves: Vec<BigUint> = serials.to_vec();
        leaves.sort();
        leaves.dedup();
        if leaves.iter().any(|s| *s == zero || *s >= max) || leaves.len() + 2 > 1 << DEPTH {
            return Err("revocation_serial".into());
        }
        leaves.insert(0, zero.clone());
        leaves.push(max);
        let mut layers = vec![leaves];
        let mut zeros = vec![zero];
        for d in 0..DEPTH {
            let level = &layers[d];
            let next = level
                .chunks(2)
                .map(|pair| poseidon2_hash(&[pair[0].clone(), pair.get(1).unwrap_or(&zeros[d]).clone()]))
                .collect();
            zeros.push(poseidon2_hash(&[zeros[d].clone(), zeros[d].clone()]));
            layers.push(next);
        }
        Ok(Self { layers, zeros })
    }

    pub fn root(&self) -> &BigUint {
        &self.layers[DEPTH][0]
    }

    fn inclusion(&self, index: usize) -> Value {
        let mut path = Vec::with_capacity(DEPTH);
        let mut p = index;
        for d in 0..DEPTH {
            path.push(hex32(self.layers[d].get(p ^ 1).unwrap_or(&self.zeros[d])));
            p >>= 1;
        }
        json!({
            "leaf": hex32(&self.layers[0][index]),
            "leaf_index": hex32(&BigUint::from(index)),
            "sibling_path": path,
        })
    }

    /// The circuit's `OrderedMerkleTreeProof` that `serial` is not revoked: the two adjacent leaves around it.
    pub fn non_membership(&self, serial: &BigUint) -> Result<Value, String> {
        let leaves = &self.layers[0];
        match leaves.iter().position(|l| l > serial) {
            Some(d) if d > 0 && &leaves[d - 1] != serial => Ok(json!({ "left": self.inclusion(d - 1), "right": self.inclusion(d) })),
            _ => Err("attestation_revoked".into()),
        }
    }
}
