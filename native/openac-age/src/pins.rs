//! The pinned assets of each profile. The same host source is compiled twice: this crate is
//! `openac-age-v2` (zkID v6.0.0, Spartan2 0578977) and `../openac-age-v1` builds it with the `v1`
//! feature as Bonds' `openac-age-v1` (zkID v5.0.0, Spartan2 d687dbb). The two profiles' proofs do
//! not verify against each other's keys.

/// An installed file's exact length and SHA-256.
pub type Pin = (u64, &'static str);

#[cfg(not(feature = "v1"))]
mod profile {
    use super::Pin;
    pub const PROFILE: &str = "openac-age-v2";
    pub const ZKID_REVISION: &str = "df6b190aaa23d204017aba84a433fc1f8986802b";
    pub const JWT_R1CS: Pin = (
        413900768,
        "499989c21e19d1b3134a652a35a5f1df00e55c81072e47b84998943fbb1606d0",
    );
    pub const SHOW_R1CS: Pin = (
        4075928,
        "3c2e7c71419cbc66be9c8d6171b7f85fbd2ed2971a5903f9088db5db5d1acbc2",
    );
    pub const PREPARE_PROVING_KEY: Pin = (
        471528314,
        "5c812c01686f495cfd6eb350471b94546039d4095105341e8c9663ee346d236a",
    );
    pub const PREPARE_VERIFYING_KEY: Pin = (
        471528282,
        "a3d7c020d2a33d48f5ea2dc1ad0b4612460995d4f03b997857b7fa9e52b33a45",
    );
    pub const SHOW_PROVING_KEY: Pin = (
        4921098,
        "2f8c3a3ed83410047a8b46f2a74a97d3fa819fd81766563408109138a53cdb96",
    );
    pub const SHOW_VERIFYING_KEY: Pin = (
        4921066,
        "c88d52e2e1cb7a27e1ba950c85bca50fdd80663b7a4a70a32097a77113b8c7ac",
    );
    pub const JWT_GRAPH: Pin = (
        100217520,
        "664333b6084c3b6441eb5ad89c7f204426771725b7229d0be6881d12920c4522",
    );
    pub const SHOW_GRAPH: Pin = (
        558653,
        "4104e6f0bcc08874e2fd06155edd64c82384669b2794196b8383309068ed6317",
    );
}

#[cfg(feature = "v1")]
mod profile {
    use super::Pin;
    pub const PROFILE: &str = "openac-age-v1";
    pub const ZKID_REVISION: &str = "b395e09c225ff45b003f0087c28e2e208e22f944";
    pub const JWT_R1CS: Pin = (
        374342852,
        "d4f8b34dfd454234872a34f47ea486545cb4d989c41ed75f856268718251dc6a",
    );
    pub const SHOW_R1CS: Pin = (
        4017428,
        "3809e70502fa90f2038760da5f1399a1e3eb17923e5af872edf3dfa0b7d37a9a",
    );
    pub const PREPARE_PROVING_KEY: Pin = (
        431866474,
        "853657d2e701215a65c5d97ab3cf5640e9aa8379ac6d106b7c82dc9b9d078e79",
    );
    pub const PREPARE_VERIFYING_KEY: Pin = (
        431866442,
        "9b45cc7462a236b1056d21c19e1e4dfc2cf52fd20538d43fbe072d9ed106e9d6",
    );
    pub const SHOW_PROVING_KEY: Pin = (
        4862778,
        "809f24ca6ee003b684e2282b77f5a47279528edee7654a3801770a2ffca67831",
    );
    pub const SHOW_VERIFYING_KEY: Pin = (
        4862746,
        "f0c447a9757d182e8aa23083bc3dba5a9a22f3e0fcbb344724568cc3c83352d8",
    );
    pub const JWT_GRAPH: Pin = (
        93459128,
        "cc49cb201e406a03089d72217718b38941c893a970d5d809996605148a2ed63c",
    );
    pub const SHOW_GRAPH: Pin = (
        551178,
        "352eeef11b56b48d2ffe71ea6f4a7c305fa4840cd2c111ae10878722891482a3",
    );
}

pub use profile::*;
