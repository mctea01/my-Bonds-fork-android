#!/usr/bin/env bash
# Builds the wallet's Rust library (diw-zk-ffi, default features: BBS and JPEG 2000) as a static library for iOS:
#   native/ios-staticlib.sh iphoneos|iphonesimulator [Release|Debug]
# -> native/target/<rust target>/release/libdiw_zk.a, which the Xcode project links (iosApp/project.yml) next to the
# static Kotlin framework; zk-native-ios holds the Kotlin/Native bindings. Needs macOS with Xcode and rustup.
set -euo pipefail
cd "$(dirname "$0")"
platform=${1:?usage: native/ios-staticlib.sh iphoneos|iphonesimulator}
case "$platform" in
    iphoneos) target=aarch64-apple-ios ;;
    iphonesimulator) target=aarch64-apple-ios-sim ;;
    *) echo "Unknown platform: $platform" >&2; exit 2 ;;
esac
if [ "$(uname)" != Darwin ]; then echo "Building the iOS library needs macOS with Xcode" >&2; exit 1; fi
# Xcode's build phases run with a reduced PATH.
export PATH="$HOME/.cargo/bin:$PATH"
# The pinned toolchain of rust-toolchain.toml, with the iOS standard library (both no-ops once installed).
channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
rustup toolchain install "$channel" --profile minimal >/dev/null
rustup target add --toolchain "$channel" "$target" >/dev/null
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
# Xcode exports its own SDK settings; cargo's build scripts must pick the SDK of the Rust target.
unset SDKROOT
cargo rustc --release --locked -p diw-zk-ffi --lib --target "$target" --crate-type staticlib
echo "$PWD/target/$target/release/libdiw_zk.a"
