#!/usr/bin/env bash
# Rebuilds every openac-age-v2 file from the pinned sources: both R1CS (circom 2.2.3), both witness
# graphs (build-graphs.sh), and the four Spartan2 keys with the setup tool of the pinned zkID tree.
# Each file must equal VERSIONS.json byte for byte; GPL compiler tools run here only.
set -euo pipefail
cd "$(dirname "$0")"
python3 -I prepare.py
./build-graphs.sh
zkid="$PWD/.cache/zkid/wallet-unit-poc"
# The setup tool reads ../circom/build/<name>/<name>_js/<name>.r1cs and writes keys/2k_*.
for name in jwt_2k show; do
    cp "$zkid/circom/build/$name/$name.r1cs" "$zkid/circom/build/$name/${name}_js/$name.r1cs"
done
rm -rf "$zkid/ecdsa-spartan2/keys"
# Upstream's lock file; the C++ witness generator stays off, as in the app. Inside native/ cargo would take the tool
# for a member of the wallet workspace, so a copy outside it is built.
tool="$(mktemp -d)"
trap 'rm -rf "$tool"' EXIT
cp -R "$zkid/ecdsa-spartan2/." "$tool/"
export CARGO_TARGET_DIR="$PWD/build/setup-tool"
cargo build --release --locked --no-default-features --manifest-path "$tool/Cargo.toml" --bin ecdsa-spartan2
(cd "$zkid/ecdsa-spartan2" && "$CARGO_TARGET_DIR/release/ecdsa-spartan2" show setup --size 2k \
    && "$CARGO_TARGET_DIR/release/ecdsa-spartan2" prepare setup --size 2k)
python3 -I package_assets.py
