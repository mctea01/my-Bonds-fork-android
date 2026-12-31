#!/usr/bin/env bash
# Builds the wallet's Rust library (diw-zk-ffi) as a static library for iOS:
#   native/ios-staticlib.sh iphoneos|iphonesimulator [Release|Debug]
# With the proof backends of DIW_ZK_IOS_FEATURES (openac, tlsn, zkpdf, oprf): by default OpenAC age proofs, zkTLS and
# zkPDF for devices, and the same without zkPDF for the simulator, whose Barretenberg build would double the time of a
# build on CI. zkpdf builds Barretenberg 6 with Xcode's clang (zkpdf-prover/tools/build_bb.py) once per platform.
# -> native/target/<rust target>/release/libdiw_zk.a, which the Xcode project links (iosApp/project.yml) next to the
# static Kotlin framework; zk-native-ios holds the Kotlin/Native bindings. Needs macOS with Xcode and rustup.
# Also writes the crates linked into it to dist/ios/<platform>/arm64/libdiw_zk.a.third-party.json, which the app
# build turns into the About page's third-party list (generateThirdPartyIos in app/third-party.gradle.kts).
set -euo pipefail
cd "$(dirname "$0")"
platform=${1:?usage: native/ios-staticlib.sh iphoneos|iphonesimulator}
case "$platform" in
    iphoneos) target=aarch64-apple-ios ;;
    iphonesimulator) target=aarch64-apple-ios-sim ;;
    *) echo "Unknown platform: $platform" >&2; exit 2 ;;
esac
if [ "$(uname)" != Darwin ]; then echo "Building the iOS library needs macOS with Xcode" >&2; exit 1; fi
# Xcode's build phases run with a reduced PATH (rustup, and Homebrew for the build tools below).
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
# The pinned toolchain of rust-toolchain.toml, with the iOS standard library (both no-ops once installed).
channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
rustup toolchain install "$channel" --profile minimal >/dev/null
rustup target add --toolchain "$channel" "$target" >/dev/null
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.4}"
case "$platform" in
    iphoneos) features=${DIW_ZK_IOS_FEATURES-openac,tlsn,zkpdf} ;;
    *) features=${DIW_ZK_IOS_FEATURES-openac,tlsn} ;;
esac
IFS=',' read -ra backends <<< "$features"
for backend in ${backends[@]+"${backends[@]}"}; do
    case "$backend" in
        openac|tlsn|zkpdf|oprf) ;;
        *) echo "Unknown iOS feature: $backend" >&2; exit 2 ;;
    esac
done
# Build tools: protoc for OpenAC's witness runtime, CMake and Ninja for Barretenberg. The iOS workflow's runner gets
# them from Homebrew here; elsewhere they are named for the developer to install.
needed=()
[[ ",$features," != *,openac,* ]] || needed+=(protoc)
[[ ",$features," != *,zkpdf,* ]] || needed+=(cmake ninja)
for tool in ${needed[@]+"${needed[@]}"}; do
    command -v "$tool" > /dev/null && continue
    formula=$tool
    [ "$tool" != protoc ] || formula=protobuf
    if [ "${GITHUB_ACTIONS:-}" = true ]; then
        brew install "$formula" > /dev/null
    else
        echo "$tool is missing (brew install $formula), or set DIW_ZK_IOS_FEATURES without the backend that needs it" >&2
        exit 1
    fi
done
# Xcode exports its own SDK settings; cargo's build scripts must pick the SDK of the Rust target.
unset SDKROOT
sdk=$(xcrun --sdk "$platform" --show-sdk-path)
# bindgen (OpenAC's witness runtime) parses its C header for the Rust target, against the platform's SDK.
export "BINDGEN_EXTRA_CLANG_ARGS_${target//-/_}=-isysroot $sdk"
if [[ ",$features," == *,zkpdf,* ]]; then
    export ZKPDF_BB_SOURCE="$PWD/target/bb-source"
    export ZKPDF_BB_BUILD="$PWD/target/bb-$target"
    if [[ ! -f "$ZKPDF_BB_BUILD/lib/libbarretenberg.a" || ! -f "$ZKPDF_BB_BUILD/_deps/libdeflate-build/libdeflate.a" ]]; then
        python3 -I zkpdf-prover/tools/build_bb.py --source "$ZKPDF_BB_SOURCE" --build "$ZKPDF_BB_BUILD" --target "$target" \
            --jobs "$(sysctl -n hw.ncpu)"
    fi
    # The bridge with the same compiler and SDK as Barretenberg (zkpdf-prover/build.rs adds the target and sysroot).
    export ZKPDF_CXX
    ZKPDF_CXX=$(xcrun --sdk "$platform" -f clang++)
    export ZKPDF_AR
    ZKPDF_AR=$(xcrun --sdk "$platform" -f ar)
fi
feature_args=()
[[ -z "$features" ]] || feature_args=(--features "$features")
list="dist/ios/$platform/arm64/libdiw_zk.a.third-party.json"
rm -f "$list"
cargo rustc --release --locked -p diw-zk-ffi --lib --target "$target" ${feature_args[@]+"${feature_args[@]}"} --crate-type staticlib
runtimes=rust-std
[[ ",$features," != *,zkpdf,* ]] || runtimes=rust-std,barretenberg-6
python3 -I third_party.py --library libdiw_zk.a --out "$list" --package diw-zk-ffi --features "$features" --target "$target" \
    --runtime "$runtimes"
echo "$PWD/target/$target/release/libdiw_zk.a"
