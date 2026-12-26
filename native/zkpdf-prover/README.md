# zkPDF v1 native runtime

This crate implements the frozen segmented WP3b interface. It accepts windows,
records and slot boundaries, not PDF files. Kotlin remains responsible for signed
revision selection, CMS trust, SHA continuation between windows and V5–V7/V10.
`PUBLIC_SPEC.md` remains the verifier contract.

The runtime uses official Noir 1.0.0-rc.3 Rust crates at
`5a7ee9bf5ed8973076df7bb0d2b723024db09ae7` and a static Barretenberg 6.0.0 at
`0219f11d8133970df3974fe5ae65e006bf8c193a` (aztec-packages v6.0.0, which pairs with Noir rc.3). The C++ bridge fixes the flavor to
zero-knowledge UltraHonk and Poseidon2. Proofs use one thread per available
CPU (`src/workers.rs`), at most eight, and two on phones. The bridge catches
C++ exceptions, suppresses upstream diagnostic hooks, disables polynomial disk
spilling and uses an authenticated memory CRS factory. No runtime download or
CLI subprocess is used. Noir foreign calls are rejected. Witness encoding is
nargo's default compact msgpack plus gzip, independent of environment settings.
See `NOTICE` and `../Cargo.lock` for licenses and dependency pins.

## Build on Linux

Prerequisites: the Rust version pinned in `../rust-toolchain.toml` (1.99.1), clang (tested 18; the build script selects it), CMake, Ninja, Git and
Python 3. Full workspace tests additionally need protoc and libclang for OpenAC.
The C++ build tool fetches pinned sources during this explicit build step only.

```sh
cd native
python3 -I zkpdf-prover/tools/build_bb.py \
  --target x86_64-unknown-linux-gnu --build "$PWD/target/bb-x86_64-unknown-linux-gnu"
export ZKPDF_BB_SOURCE="$PWD/target/bb-source"
export ZKPDF_BB_BUILD="$PWD/target/bb-x86_64-unknown-linux-gnu"
DIW_ZK_FEATURES=zkpdf ./build.sh host
RUST_MIN_STACK=67108864 cargo test --workspace --locked --features diw-zk-ffi/zkpdf
./generate-bindings.sh
cd ..
```

`generate-bindings.sh` emits all exports in a runtime-only build. It does not
need to link a proof backend to generate the identical transport API.

Linux builds use clang, as upstream does. A backend built with GCC 13 derives
different verification keys for circuits that use the secp256r1 ECDSA black box
(zkPassport's Android FaceMatch circuits and this project's key attestation
circuits) than the upstream bb CLI, clang builds and zkPassport's registry;
every other circuit checked agreed. The build keeps two upstream warnings from
being errors (missing aggregate initializers and vector insertion array-bounds
diagnostics), retains the other diagnostics and does not alter circuit or proof
code.

For macOS arm64, run the same build on a macOS arm64 host using
`--target aarch64-apple-darwin` and AppleClang. For Android, install the pinned
NDK/cargo-ndk from `native/README.md`, then run
`DIW_ZK_FEATURES=zkpdf native/build.sh android`; each ABI requires its own CMake
build directory. `build.sh` supplies the API-29 NDK wrapper through
`ZKPDF_CXX`/`ZKPDF_AR`, independently of cargo-ndk's rewritten `CXX` and
`CXXFLAGS`. It reports elapsed seconds and library bytes for each ABI.
Android build results are recorded in `docs/research/p4-benchmarks.md`.
macOS has not been built in this Linux workspace.

Linux arm64 (`--target aarch64-unknown-linux-gnu`) builds natively on an arm64 host and, on an x86_64 host, with
the distribution's GNU cross compiler (`g++-aarch64-linux-gnu`); `native/build.sh aarch64-unknown-linux-gnu`
sets the matching linker and bridge compiler.

Windows x86_64 (`--target x86_64-pc-windows-gnullvm`) is cross-built on Linux, the way upstream builds it. Upstream
uses zig; here it is llvm-mingw, the same components (clang, lld, libc++, libunwind, compiler-rt, mingw-w64 UCRT)
as a release pinned by SHA-256 (`tools/llvm_mingw.py`, `tools/windows_mingw.cmake`). All of them have permissive
licences, and no GCC runtime is linked: with the distribution's MinGW-w64 the library would contain libstdc++ and
libgcc (GPL with the GCC Runtime Library Exception). `-Werror` is dropped for this target because the toolchain's
clang is newer than the one upstream builds with. `native/build.sh x86_64-pc-windows-gnullvm` builds Barretenberg
and the whole library this way; the result depends on system DLLs only. A Windows host cannot build the zkPDF
backend.

On Windows every call into Barretenberg runs on one thread that lives as long as the process
(`src/bbthread.rs`). Barretenberg keeps its worker pool in a thread-local whose destructor joins the workers;
Windows runs it while the calling thread exits, under the loader lock, where the workers cannot finish exiting.

32-bit targets are not supported: Barretenberg needs 128-bit integers and a 64-bit `size_t`.

### The x86-64-v3 library

`build_bb.py --x86 v3` compiles Barretenberg for x86-64-v3 (AVX2, BMI2) instead of x86-64-v2, and
`ZKPDF_BB_X86=v3` makes this crate's build compile the bridge the same way. `native/build.sh` does both for the
additional `linux-x86_64-v3` and `windows-x86_64-v3` libraries. Keys and proofs are the same as the baseline's.
Upstream's x86_64 field assembly stays off (`DISABLE_ASM`): it was not faster than what clang makes for v3
(`docs/research/native-dependencies/x86-avx2-benchmark.md`).

## Assets

Install the ten `pdf_*.json` ACIR artifacts, their ten `pdf_*.vk` files and
`bn254_g1.dat`/`bn254_g2.dat` directly in `assets_dir`. The G1 prefix contains
2^21+1 points (134,217,792 bytes); G2 is 128 bytes. The flat layout matches the
existing Kotlin asset store's identifier restrictions. Runtime verifies the
exact bytes it passes to ACVM/Barretenberg. ACIR/VK hashes are read at compile
time from `VERSIONS`; CRS hashes and sizes are checked against `assets.json` by
the asset build tool.

```sh
python3 -I native/circuits/tools/build_assets.py --download-crs
```

This requires pinned nargo 1.0.0-rc.3 and bb 6.0.0 on PATH, or `NARGO`/`BB`.
nargo rc.3 has no release binary; build it with
`cargo install --locked --git https://github.com/noir-lang/noir --tag v1.0.0-rc.3 nargo_cli`.
Without the bb CLI, `--vk-tool target/release/zkpdf-vk` derives each key through this
crate's own Barretenberg link (`cargo build --release -p zkpdf-prover --features bb --bin zkpdf-vk`);
the CI asset workflow uses the upstream CLI, so both must produce the pinned hashes.
`--repin` writes new hashes into `VERSIONS` and `assets.json` for a deliberate toolchain upgrade.
`--download-crs` is an explicit build-time option; omit it for offline rebuilding
with existing CRS. The tool verifies all frozen hashes and package catalog
entries, including deterministic gzip files. Because frozen ACIR JSON contains
absolute debug source paths, it canonicalizes only `file_map` paths to the
frozen compilation root before checking the complete file hash.

The catalog URLs point to the `zkpdf-v1-bb6` release (the bb 2.1.9 assets of `zkpdf-v1` are no longer read), which the
`ZK assets` workflow (`.github/workflows/zk-assets.yml`, run by hand with target `zkpdf`; docs/release-assets.md) builds with this tool
and publishes without ever replacing a published file. Both Gradle feature
allowlists accept zkpdf. To require the host backend and execute the Kotlin test:

```sh
DIW_ZK_FEATURES=zkpdf ZKPDF_ASSETS_DIR="$PWD/native/circuits/target/zkpdf-assets" \
  ./gradlew :core:compileKotlinJvm :app:compileKotlinDesktop :test-servers:test \
  -Pdiw.zkNative=require
```

## API behavior

`check` performs bounded decompression, lexical/profile validation and advice
preparation, then returns exact segment counts and encoded size estimates. It
does not load assets, execute ACVM or produce proofs. Predicate truth is checked
by the circuit during proof generation. All failures expose fixed codes only.

`prove` generates a fresh 248-bit commitment salt, authenticates assets, runs
ACVM and generates/self-verifies each segment sequentially. It polls cancellation
before work, between ACVM/proving and before publishing results. C++ proving is
not interruptible mid-segment. Calls share a backend mutex because upstream CRS
and workers are process-global. Progress carries the kind, one-based position
in the whole composition and total segment count.

`verify` first reconstructs all verifier-owned fields and checks canonical field
encodings, segment order/flags/counts and every commitment join. It then verifies
every proof against the pinned composition-specific key. It never accepts a
policy-only result as a proof. `verify_opening` separately checks a disclosed
slot's frozen SHA-256 opening; the consumer must use a digest returned by a
successful proof verification.

WP3b leaves some record definitions implicit. The implementation makes
`WindowPublic.blocks`, anchor ordinal/total and slot indices `u32`;
`ZkPdfPlan` provides composition, counts for each segment family, total segments,
estimated proof bytes and public input bytes. `AnchorInput.ordinal` is a required one-based occurrence of the exact v2 record.
Zero or an unavailable occurrence fails with `anchor_ordinal` during both check
and prove preparation, before asset access or progress callbacks. The independent
verifier's ordinal/total policy is still mandatory. SHA segments follow the
verifier's ordered windows: one content window and up to 15 opaque windows per
statement (`MAX_WINDOWS`, 16), so a multi-page document keeps the streams of the
pages it does not prove private; each proven page is its own statement
(docs/design/p4-circuits.md 3.13). Inflate/lex segmentation is fixed by composition and
actual plaintext length; the latter remains private and is enforced by the
circuits' full non-final segments and final/end checks.

## Synthetic tests and measurements

```sh
python3 -I native/circuits/tools/pdf_fixture_chain.py \
  --export-json test-servers/src/test/resources/zkpdf
export ZKPDF_ASSETS_DIR="$PWD/native/circuits/target/zkpdf-assets"
cargo test --manifest-path native/Cargo.toml --release -p zkpdf-prover \
  --features bb --locked execute_synthetic_acvm -- --ignored --nocapture
cargo test --manifest-path native/Cargo.toml --release -p zkpdf-prover \
  --features bb --locked z9_and_z13 -- --ignored
cargo build --manifest-path native/Cargo.toml --release -p zkpdf-prover \
  --features bb --locked --example synthetic_bench
native/target/release/examples/synthetic_bench student "$ZKPDF_ASSETS_DIR" /tmp/zkpdf-rust/student
native/target/release/examples/synthetic_bench travel-rc4 "$ZKPDF_ASSETS_DIR" /tmp/zkpdf-rust/travel-rc4
ZKPDF_SYNTHETIC_OUTPUT=/tmp/zkpdf-rust cargo test --manifest-path native/Cargo.toml \
  --release -p zkpdf-prover --features bb --locked real_proof_rejections -- --ignored
```

The benchmark accepts only the two embedded fictional documents. An optional
fourth argument selects `zkpdf-v1-desktop` for additional composition coverage. It reports
per-segment ACVM, proving, self-verification time, proof/public-input bytes and
Linux RSS. On Linux it resets VmHWM via `/proc/self/clear_refs` at each segment;
the maximum is reported for the complete proof. Total wall time also includes
bounded advice generation, asset verification and CRS initialization. Run the
two commands sequentially, without concurrent builds or proofs, for measurements.
The additional phone/desktop vectors test cross-segment inflate history and
lexical state. No real documents or personal information are used.

For both interoperability directions, set `ZKPDF_SYNTHETIC_OUTPUT` while running
`execute_synthetic_acvm` to save its synthetic gzip witnesses, then run
`python3 -I native/circuits/tools/rust_cli_interop.py --assets "$ZKPDF_ASSETS_DIR"
--rust /tmp/zkpdf-rust --acvm /tmp/zkpdf-acvm --output /tmp/zkpdf-cli`.
Set `ZKPDF_CLI_PROOFS=/tmp/zkpdf-cli` for `real_proof_rejections` to require Rust
verification of all CLI proofs as well as the real-bundle negative cases.

`claim_records` and `claim_digests` have twelve entries indexed by slot; disabled
records are empty and disabled digests are zero. Anchor ordinal/total vectors
follow the supplied enabled-anchor order. The optional `ZKPDF_DESKTOP_BUNDLE`
path on `real_proof_rejections` adds validation of a separately generated desktop
student bundle and rejects mixing its inflate/lex proofs into the phone bundle.

## Accepted empty-tail boundary

The frozen circuits accept one additional empty final inflate segment (and its
matching lexical segment) when plaintext length is a multiple of `SEG_PLAIN`.
The generator consumes the end marker eagerly and `check` excludes that empty
pair. Public-input policy accepts both forms, including at `MAX_PLAIN=40960`;
proof verification remains mandatory. Never identify or deduplicate a document
by segment count, proof bundle bytes or their hash.

Ordinary Rust regressions cover phone and desktop boundaries, second-occurrence
slot selection, independent verifier ordinals and fixed pre-generation errors.
The following opt-in tests also execute frozen constraints:

```sh
ZKPDF_ASSETS_DIR="$PWD/native/circuits/target/zkpdf-assets" cargo test \
  --manifest-path native/Cargo.toml --release -p zkpdf-prover --features bb \
  --locked frozen_empty_final_segment_boundary -- --ignored
ZKPDF_ASSETS_DIR="$PWD/native/circuits/target/zkpdf-assets" cargo test \
  --manifest-path native/Cargo.toml --release -p zkpdf-prover --features bb \
  --locked second_occurrence_executes_frozen_acvm -- --ignored
```

## Worker measurements

`ZKPDF_BENCH_WORKERS` sets the number of threads for the benchmark program only; the library decides by itself
(`src/workers.rs`). Run the processes one after another, without other builds or proofs. Metrics include the count
used; results are in `docs/research/p4-benchmarks.md` and
`docs/research/native-dependencies/x86-avx2-benchmark.md`.

```sh
cargo build --manifest-path native/Cargo.toml --release --locked -p zkpdf-prover --features bb --example synthetic_bench
for workers in 1 2 4; do
  ZKPDF_BENCH_WORKERS="$workers" native/target/release/examples/synthetic_bench student "$ZKPDF_ASSETS_DIR" \
    "/tmp/zkpdf-workers-$workers"
done
```
