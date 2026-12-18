# OpenAC age profile

This package hosts the OpenAC age proof on WP0's shared `diw_zk` library in two
profiles that share one host source:

- `openac-age` (this directory) is the default `openac-age-v2` profile: zkID tag
  v6.0.0 (`df6b190a`) with Spartan2 `0578977f`, used unmodified. `VERSIONS.json`
  pins both R1CS, the four Spartan2 keys and both witness graphs.
- `../openac-age-v1` compiles the same `src` with feature `v1` against the
  Bonds-compatible zkID v5.0.0 tree (`b395e09`, original Bonds overlay in
  `patches/zkid-mobile.patch`) and Spartan2 `d687dbb6`. Its `VERSIONS.json` keeps
  the Bonds `openac-age-v1` pins. The App downloads these files only on request.

Proofs of one profile do not verify with the other's keys. Both keep the same
circuit inputs and public-signal layout (Prepare 6, Show 156 fields). The FFI
picks the profile from the length of `keys/show_verifying.key`; the chosen
profile then checks every file against its own pins. Upstream v6 writes a
Spartan digest sidecar next to each key; the host ignores it and derives the
digest from the pinned key, because restoring it made honest proofs fail.

The application uses the MIT circom-witnesscalc runtime at
`d48eb7c97857d46b8a75c94ab96f769207263245`, with Claude's checked-in secq256r1
patch. It does not use Mopro, witnesscalc-adapter, C++ witnesscalc or GMP.
The vendored runtime contains the patched library source, protobuf definitions,
header and build script. Standalone compiler/CLI workspaces and their test
harness are excluded. Wallet hosting disables diagnostics and builds only an
rlib; the mathematical changes are exactly the checked-in patch.
`prepare.py` checks the upstream revision, patch, patched source files and the
vendored runtime hashes. It rejects unexpected changes instead of updating pins.

The startup self-test embeds a 161-byte graph generated from this package's
Apache-2.0 `tests/fixtures/self_test.circom` (no circomlib). It evaluates `2 + 1`
in the secq256r1 field and checks the complete witness `[1, 3, 2]`. The production
OpenAC graphs remain separate downloads. `tests/generate_self_test.py` reproduces
the embedded vector using the already built graph compiler.

## Build the native library

Install the Rust version pinned in `native/rust-toolchain.toml` (1.99.1), Python 3.11.8 or newer, Git, protoc and libclang. The native
library does not require a Circom compiler, GMP or a C++ runtime. Android uses
cargo-ndk 4.1.2 and NDK 28.2.13676358.

```sh
./native/openac-age/build.sh host
./native/openac-age/build.sh android
```

Desktop targets are Linux x86_64, Windows x86_64 (MSVC or GNU), and macOS arm64.
Use the target's normal linker/SDK. Runtime dependencies and source are portable;
platform execution results belong in the PR handoff, not an assumed support claim.
Outputs use WP0's existing `native/dist` layout. Use `-Pdiw.zkNative=skip` with
Gradle after preparing the OpenAC libraries so the default runtime-only build
does not overwrite them.

Expanded Kotlin and Python bindings are generated in this package's `build`
directory. This package does not overwrite WP0's checked-in Kotlin source;
Claude owns that integration. Existing runtime API signatures remain compatible.
Python is used only on the development host for builds and test orchestration.
Android calls Rust through Kotlin/UniFFI; no Python interpreter or Python
bindings are packaged or executed on the device.

## Build and package separate assets

Asset generation additionally needs Node/Corepack and Circom 2.2.3. Sources use
the pinned yarn lockfile of zkID. The graph compiler is built with its upstream
Cargo.lock (Circom revision `ad44e915a12bb047b05745c2884aad9cc8326bc6`).

```sh
./native/openac-age/build-graphs.sh   # the two witness graphs only
./native/openac-age/build-assets.sh   # all eight openac-age-v2 files
```

`build-assets.sh` checks both R1CS hashes, builds both graphs, runs the setup
tool of the pinned zkID tree (`show setup` and `prepare setup`, size 2k) and
checks every output against `VERSIONS.json`. `package_assets.py` writes
reproducible gzip archives and `build/release/assets.fragment.json`.
The files stay outside Git and outside the native library. These scripts do not
publish Releases: the `ZK assets` workflow (target `openac`) rebuilds and
publishes `openac-age-v2`; target `openac-v1` mirrors the Bonds files and the
existing `openac-age-graph-v1` graphs to `openac-age-v1` (docs/release-assets.md).

The native engine loads graphs from `<documents>/graphs/jwt_2k.graph` and
`<documents>/graphs/show.graph`, checking their SHA-256 before evaluation.
`install_assets.py --profile v2|v1` installs one profile in this layout: it uses
verified local builds first and otherwise downloads with compressed/expanded size
and hash checks. It is a test installer, not the App downloader.

## Synthetic acceptance

```sh
python3 -I native/openac-age/tests/generate_wasm_vectors.py
python3 -I native/openac-age/install_assets.py native/openac-age/build/assets/circom
python3 -I native/openac-age/install_assets.py native/openac-age/build/assets-v1/circom --profile v1
OPENAC_TEST_ASSETS="$PWD/native/openac-age/build/assets-v1/circom" \
  cargo test --release --locked --manifest-path native/Cargo.toml -p openac-age-v1 -- --include-ignored
cargo test --release --locked --manifest-path native/Cargo.toml -p openac-age
OPENAC_TEST_ASSETS="$PWD/native/openac-age/build/assets/circom" \
  cargo test --release --locked --manifest-path native/Cargo.toml -p openac-age \
  pinned_graphs_match_circom_wasm_vectors -- --ignored
OPENAC_TEST_ASSETS="$PWD/native/openac-age/build/assets/circom" \
OPENAC_FFI_OUTPUT="$PWD/native/openac-age/build/ffi-proof/circom" \
  cargo test --release --locked --manifest-path native/Cargo.toml -p openac-age \
  synthetic_prepare_show_reblind_and_independent_policy -- --ignored --nocapture
python3 -I native/openac-age/tests/verify_ffi.py \
  native/openac-age/build/python native/openac-age/build/ffi-proof/circom \
  --assets native/openac-age/build/assets/circom
```

Rust tests generate ES256 issuer/holder keys, an SD-JWT and birth-date disclosure.
The fixed upstream synthetic inputs required by WP7 are fetched at the pinned
zkID revision; their reference witness hashes are reproduced with Circom wasm.
No real credentials are stored. Tests cover graph-hash rejection, full Prepare,
Show and shared reblinding, authenticated public signals, changed cutoff, issuer
key and nonce, and rejection of proofs using different shared randomness.
The Python test exercises the generated UniFFI C ABI, including a fresh proof
through every export. Only timings and sizes are printed.

The verifier independently pins both verifying keys. Its public-signal reader
verifies both proofs and their shared-commitment linkage, returning Prepare's
6 and Show's 156 decimal fields. This does not replace the age-policy check.
Each serialized proof is limited to 2,000,000 bytes.

With an x86_64 emulator using at least 4 GB RAM, run
`./native/openac-age/test-android.sh` for the same full synthetic native test.
`./native/test-android.sh` separately checks native loading/self-test through the
actual R8 release APK. Use physical devices for performance measurements.

## Private workers and cancellation

Each operation uses a dedicated 64 MB thread and an isolated Rayon pool.
Private worker panic payloads and upstream runtime diagnostics are suppressed.
UniFFI errors use fixed codes. Private inputs and witness artifacts use
owner-only files on Unix; input writes are atomic.

Long exports take WP0's cancellation token. Hashing polls it in bounded chunks;
computation phases check it before publishing. Graph evaluation and Spartan's
synchronous calls cannot be interrupted internally: the worker is joined before
returning cancellation. Reblinding retains the original per-operation private
instance/witness because the pinned upstream reblinder returns stale blind-value
metadata. Only the newly verified proof is published, allowing another reblind
without changing Spartan or the constraints. The caller must use a private
operation directory and delete private inputs/caches after completion or cancellation.

## Licensing

The App's runtime is MIT/Apache-compatible source plus the existing WP0 bindings;
GPL/LGPL witnesscalc and GMP are absent. Circom and the linked `build-circuit`
compiler are GPL build tools, not application dependencies.

The separately downloaded R1CS, keys and graphs of both profiles compile MIT zkID circuits and
GPL-3.0-or-later circomlib templates. The design distributes these assets
under GPL-3.0 separately from the App; this is the design's licensing inference,
not a legal opinion. NOTICE lists corresponding source and rebuild instructions.
License copies are in `licenses`. The original Bonds predicate/patch retain
their Apache-2.0 attribution; hosting changes do not change their statements.
