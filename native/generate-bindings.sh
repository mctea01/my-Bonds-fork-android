#!/usr/bin/env bash
# Regenerates the Kotlin bindings of native/diw-zk-ffi:
#  - JVM and Android (JNA): UniFFI's own generator, into core/src/jvmCommonMain (uniffi.toml);
#  - iOS (Kotlin/Native cinterop): Gobley's gobley-uniffi-bindgen, into zk-native-ios (gobley.toml).
# Both generators follow UniFFI 0.29.4, the version in Cargo.toml.
set -euo pipefail
cd "$(dirname "$0")"
GOBLEY_VERSION=0.3.7
cargo build --release --locked -p diw-zk-ffi
case "$(uname -s)" in
    Linux*) library=target/release/libdiw_zk.so ;;
    Darwin*) library=target/release/libdiw_zk.dylib ;;
    MINGW*|MSYS*) library=target/release/diw_zk.dll ;;
    *) echo "Unsupported host" >&2; exit 1 ;;
esac
cargo run --locked -p diw-zk-ffi --features bindgen --bin uniffi-bindgen -- generate \
    --library "$library" --language kotlin --config diw-zk-ffi/uniffi.toml \
    --out-dir ../core/src/jvmCommonMain/kotlin/diw/wallet/core/zk/native/generated

gobley=target/gobley/bin/gobley-uniffi-bindgen
if [ ! -x "$gobley" ] || [ "$("$gobley" --version | awk '{print $2}')" != "$GOBLEY_VERSION" ]; then
    cargo install --locked --force --root target/gobley "gobley-uniffi-bindgen@$GOBLEY_VERSION"
fi
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
"$gobley" --library --crate diw_zk --config diw-zk-ffi/gobley.toml --out-dir "$out" "$library"
ios=../zk-native-ios/src
package=diw/wallet/zknative/bindings
mkdir -p "$ios/commonMain/kotlin/$package" "$ios/iosMain/kotlin/$package" "$ios/nativeInterop/cinterop/headers/diw_zk"
cp "$out/commonMain/kotlin/$package/diw_zk.common.kt" "$ios/commonMain/kotlin/$package/"
cp "$out/nativeMain/kotlin/$package/diw_zk.native.kt" "$ios/iosMain/kotlin/$package/"
cp "$out/nativeInterop/cinterop/headers/diw_zk/diw_zk.h" "$ios/nativeInterop/cinterop/headers/diw_zk/"

# The platform-neutral facade over both bindings for core's commonMain (core/.../zk/ffi/ZkFfi.kt) and its two bridges.
python3 -I generate-ffi-facade.py "$ios/commonMain/kotlin/$package/diw_zk.common.kt" ..
