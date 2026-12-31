# ZK native runtime

The native runtime uses the Rust version pinned in rust-toolchain.toml (1.100.1; the workspace minimum of
1.95 comes from TLSNotary), UniFFI 0.29.4, cargo-ndk 4.1.2,
and Android NDK 28.2.13676358. Dependencies are locked in Cargo.lock.
Install the toolchain through rustup, install cargo-ndk with
`cargo install cargo-ndk --version 4.1.2 --locked`, and install the pinned
NDK through Android SDK Manager. Set ANDROID_HOME to the SDK directory.

From the repository root:

```sh
native/build.sh host
native/build.sh android
native/generate-bindings.sh
(cd native && cargo test --workspace --locked)
./gradlew :core:compileKotlinJvm :app:compileKotlinDesktop :test-servers:test
./gradlew :app:assembleRelease
```

`generate-bindings.sh` writes two sets of Kotlin bindings from the same library: UniFFI's own JNA bindings for
the JVM and Android (`core/src/jvmCommonMain`, `diw-zk-ffi/uniffi.toml`) and Gobley's Kotlin/Native bindings
for iOS (`zk-native-ios`, `diw-zk-ffi/gobley.toml`; it installs `gobley-uniffi-bindgen` 0.3.7, which follows
the same UniFFI 0.29.4, under `target/gobley`). On macOS, `native/ios-staticlib.sh iphoneos|iphonesimulator`
builds `libdiw_zk.a` (default features) for the iOS app; the Xcode project runs it before Gradle.

Every build of `diw_zk` (also the runtime-only and compatibility builds) carries `diw-zk-ffi/src/crypto.rs`: digests,
AES and triple DES, RSA PKCS #1 v1.5 and PSS, ECDSA, SM2, Ed25519, point decompression and secp256k1 key recovery
from maintained RustCrypto crates and ed25519-dalek. It is the first step of core's crypto chain (`CryptoChain`:
this library, then cryptography-kotlin and KotlinCrypto, then Bouncy Castle on the JVM or CommonCrypto on iOS);
`ZkException.Unsupported` hands the call to the next step. `test-servers`' `CryptoChainTest` checks every step
against Bouncy Castle; with `DIW_ZK_NATIVE=skip`, point `DIW_ZK_NATIVE_LIBRARY` at `target/release/libdiw_zk.so`
to include this one.

The Gradle JVM resource task builds the host library; the Android JNI merge
task builds arm64-v8a and x86_64. `-Pdiw.zkNative` (or `DIW_ZK_NATIVE`) picks
how: `auto` (default) builds only when bash and cargo (and, for Android,
cargo-ndk 4.1.2 and the pinned NDK under ANDROID_HOME) are installed and
otherwise packages no library, so the app reports ZK as unavailable; `require`
always builds and fails without the tools; `skip` never builds; `prebuilt`
never builds but fails unless the libraries are already in `native/dist` (CI
builds them in separate jobs and passes them in as artifacts).
`DIW_ZK_ANDROID_ABIS` (default `arm64-v8a,x86_64`) limits `native/build.sh
android` to some ABIs. Each 64-bit ABI also builds the runtime-only library
of its 32-bit sibling (`armeabi-v7a`, `x86`, about 1 MB): the app installs on
32-bit devices and decodes JPEG 2000 portraits with it, but no proof backend
exists there (Barretenberg needs 128-bit integers and a 64-bit `size_t`,
Multipaz ships no 32-bit Longfellow, and the provers need more memory than a
32-bit process has).
Next to every library it builds, `build.sh` writes `<library>.third-party.json`
with `third_party.py`: the Rust crates linked into that library (no
proc-macro, build-only or project crates), their license files and the
runtimes linked with them. The app build turns these into the About page's
third-party list (`third-party/README.md`); keep them with the library when
copying `native/dist`, because a CI build fails on a library without its list.
On Windows the tasks run Git for Windows' bash, because `bash` there starts WSL. Both use release Rust libraries. The Android
application uses its existing R8 release build plus native/zk.pro. Do not edit
the generated Kotlin binding. It uses the JNA cleaner on both platforms,
including Android versions without java.lang.ref.Cleaner.

`native/build.sh all` requests Linux x86_64, Windows x86_64, macOS arm64, and
the two Android ABIs. Cross compiling requires the appropriate platform SDK
and Cargo linker configuration. It fails if any requested target cannot be
built; it never silently substitutes a host binary.

Two desktop targets are cross-built on a Linux x86_64 host, and `build.sh`
sets the linker and compilers for them:

- `native/build.sh aarch64-unknown-linux-gnu` (`linux-aarch64`): needs
  `g++-aarch64-linux-gnu`; clang compiles Barretenberg against it. An arm64
  host builds it as `host`. Linux builds of Barretenberg need clang (see
  `zkpdf-prover/README.md`).
- `native/build.sh x86_64-pc-windows-gnullvm` (`windows-x86_64`): uses
  llvm-mingw (clang, lld, libc++, libunwind, compiler-rt and the mingw-w64
  UCRT), which `zkpdf-prover/tools/llvm_mingw.py` fetches as a release pinned
  by SHA-256 into `target/`; `LLVM_MINGW_ROOT` names an existing copy instead.
  This is the only way to get the zkPDF backend on Windows (see
  `zkpdf-prover/README.md`). The script checks that the DLLs import Windows
  system libraries only (the UCRT is part of Windows 10 and later) and that
  nothing built by GCC is in them, so they carry no libstdc++ or libgcc. A
  Windows host still builds its own MSVC library without zkPDF.

Linux hosts and older distributions or processors:

- The full Linux library is linked on the build host, so it needs that host's
  glibc and libstdc++ (built on Ubuntu 24.04: glibc 2.38, GLIBCXX 3.4.31), and
  its Barretenberg is compiled for x86-64-v2 (SSE4.2, POPCNT).
- `host` on Linux also builds `<triple>-compat`
  (`dist/resources/zk/native/linux-x86_64-compat`; `DIW_ZK_COMPAT=0` leaves it
  out): the same exports without Barretenberg (no zkPDF, zkPassport or bb5;
  `tlsn`, `oprf`, `openac` and `zkcheck` stay), the baseline instruction set, and linked
  by Zig (`cargo-zigbuild` 0.20.1, Zig fetched and pinned by
  `zkpdf-prover/tools/zig.py`; `ZIG_ROOT` names an existing copy) against
  glibc 2.28 with no C++ runtime. The script fails if the result needs
  libstdc++, libc++ or a newer glibc symbol.
- `DIW_ZK_LINUX_LIBCXX=1` builds the full Linux library with Zig as well:
  Barretenberg and the bridges compile with `zig c++` against Zig's libc++,
  linked statically (Apache-2.0 with LLVM exceptions), for glibc 2.28; the
  instruction set stays x86-64-v2. Barretenberg goes to
  `target/bb-<triple>-libcxx`, Cargo to `target/libcxx`. Barretenberg's memory
  profile calls `mallinfo2` (glibc 2.33); the bridges then define it from
  `mallinfo` (`DIW_GLIBC_FLOOR`), and the floor check also fails on any strong
  undefined symbol without a glibc version. Checked on 2026-11-19 (x86_64):
  `zkpdf-vk` built this way derives the published keys of `pdf_claim_v1`,
  `pdf_pred_v1` and `pdf_sha_opaque_v1` and the `circuits.json` hashes of two
  FaceMatch P-256 key attestation circuits, the bb5 tests pass, and both
  libraries open on Debian 10 and Ubuntu 22.04. The option is still off by
  default.
- With `zkpdf`, the x86_64 desktop targets (`host` on Linux, and
  `x86_64-pc-windows-gnullvm`) also build `<triple>-v3`
  (`dist/resources/zk/native/linux-x86_64-v3`, `windows-x86_64-v3`;
  `DIW_ZK_X86_V3=0` leaves it out): the full library with Barretenberg
  compiled for x86-64-v3 (AVX2, BMI2), whose proofs take a few percent less
  time. bb5 only verifies and is taken from the baseline directory.
- `ZkNative` prefers `-v3` on a CPU that has all of x86-64-v3: Linux reads
  `/proc/cpuinfo`; Windows asks `IsProcessorFeaturePresent` for AVX2 and then
  the baseline library's `diw_zk_cpu_v3`. A `-v3` library is never opened
  otherwise.
- `ZkNative` on Linux tries the full library next and then `-compat`. It
  reads `/proc/cpuinfo` and never opens the full x86_64 library on a CPU
  without x86-64-v2 (its code would stop the process with SIGILL); a library
  the C library cannot satisfy fails to open and the next one is tried.
  `ZkNative.variant` names the one loaded and `ZkNative.loadFailure` why the
  others were not. `diw.zk.native.library` (or `DIW_ZK_NATIVE_LIBRARY`) names
  a library file built separately for the host instead; bb5 is then not used.

CI (`.github/workflows/github-actions-ci.yml`) builds the libraries in their
own jobs: `native-android` runs `android` on Linux once per ABI
(`DIW_ZK_ANDROID_ABIS`), `native-linux` runs `host` on Linux x86_64,
`native-windows` cross-builds `x86_64-pc-windows-gnullvm` on Linux, and
`native-desktop` runs `host` on macOS arm64.
Each uploads only `dist/android/<abi>/libdiw_zk.so` or `dist/resources` as a
`zk-native-*` artifact; the Gradle jobs download them back into the same
`native/dist` paths and run with `DIW_ZK_NATIVE=prebuilt`, so they need no
Rust, NDK, protoc, libclang or CMake. Local builds are unchanged: without
`prebuilt` Gradle still runs `native/build.sh` itself.

Before invoking generated bindings, call `ZkNative.load(appPrivateDirectory)`.
On desktop it verifies the packaged library digest and atomically extracts a
versioned copy into that directory. Android resolves the library from APK JNI
directories through JNA. The core runtime does not query platform APIs; the
app supplies platform information.

`native_info()` advertises only the backends compiled in. The Cargo features
`openac` (age proof), `tlsn` (zkTLS), `zkpdf` (zkPDF, zkPassport verification
and proving; it implies `oprf` and `zkcheck`), `zkcheck` (what zkPDF and
zkPassport proofs state, without verifying the proofs), `oprf` (the project
OPRF alone) and `bb5`
(the separate Barretenberg 5 library for zkPassport circuits before 0.22.0,
needs `zkpdf`) select them; `DIW_ZK_FEATURES` passes
the list to `build.sh`, and release builds use `openac,tlsn,zkpdf` plus `bb5`
where that library ships. A library built without a feature keeps the
exported functions and answers `Unsupported`. Which platform carries which
backend is in `docs/STATUS.md` (section 3.5). `self_test()` runs the
shared SHA-256 known-answer test on a dedicated worker. Backend work must use
`run_worker`, poll `ZkCancelToken::check()` at bounded intervals, and self-verify
before returning proof output. The caller chooses the stack size (64 MiB for
OpenAC). Workers are joined even when cancelled. Backend errors must contain
fixed codes, never private input; do not panic with private data or log it.

The asset resource `zk/assets.json` is generated from native/assets.json.
Its SHA-256 is pinned in ZkAssetManifest.
`FileZkAssetStore.bundled` verifies that digest before accepting the manifest.
The explicit catalog constructor is for synthetic tests or another independently
verified catalog; do not pass catalogs from credentials, URLs, or user input.
Interrupted transfers retain a partial compressed file and resume with Range.
Malformed responses, integrity failures, installation errors, and cancellation
delete temporary files. Cancellation propagates CancellationException, preserving
structured coroutine cancellation. Only files with the expected installed hash
are returned from `path`. The app owns the original HttpClient; close the store
when no longer needed to release its child client's resources.

Memory tiers are recommendations. Low RAM and disk space do not remove loaded
backends; unsupported ABIs or missing engines do. Longfellow is supplied by
Multipaz separately and must be included in ZkNativeStatus only after it loads.
Windows callers should use the qualified `windows-x86_64` ABI identifier so
capability evaluation can explain its unavailable Longfellow library.
