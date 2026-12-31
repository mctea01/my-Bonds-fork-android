#!/usr/bin/env bash
# Builds the iOS app on macOS with Xcode and XcodeGen (brew install xcodegen).
#   tools/ios-build.sh device [Release|Debug]     -> build/ios/dist/DiwWallet-<version>-ios-arm64.ipa (ad-hoc signed, unencrypted)
#   tools/ios-build.sh simulator [Debug|Release]  -> build/ios/dist/DiwWallet-<version>-ios-simulator.zip (.app for Apple silicon)
# The device .ipa is what iDroid installs ("Install in iOS"); sideloading tools re-sign it with the user's own
# certificate. The version follows tools/app-version.sh (needs the full git history).
set -euo pipefail
cd "$(dirname "$0")/.."
kind=${1:-device}
config=${2:-}
if [ "$(uname)" != Darwin ]; then echo "Building the iOS app needs macOS with Xcode" >&2; exit 1; fi
command -v xcodegen >/dev/null || { echo "XcodeGen is missing: brew install xcodegen" >&2; exit 1; }

# Multipaz 0.103 links IdentityDocumentServices APIs of the iOS 27.3 SDK (VerifiableCredentialRegistration). When the
# selected Xcode has an older SDK and DEVELOPER_DIR is not set, the newest installed Xcode with a new enough SDK is used
# (the xcode-27 runner image defaults to Xcode 27.1 and also carries 27.3).
min_sdk=27.3
sdk_at_least() { [ "$(printf '%s\n%s\n' "$min_sdk" "$1" | sort -V | head -n1)" = "$min_sdk" ]; }
if [ -z "${DEVELOPER_DIR:-}" ] && ! sdk_at_least "$(xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || echo 0)"; then
    for candidate in $(ls -d /Applications/Xcode*.app 2>/dev/null | sort -rV); do
        sdk=$(DEVELOPER_DIR="$candidate/Contents/Developer" xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || echo 0)
        if sdk_at_least "$sdk"; then export DEVELOPER_DIR="$candidate/Contents/Developer"; break; fi
    done
    if [ -z "${DEVELOPER_DIR:-}" ]; then echo "Building the iOS app needs an Xcode with the iOS $min_sdk SDK or later" >&2; exit 1; fi
fi
echo "Xcode: $(xcodebuild -version | head -n1) (iOS SDK $(xcrun --sdk iphoneos --show-sdk-version))"

version=$(tools/app-version.sh | sed -n 's/^APP_VERSION=//p')
base=${version%%-*}
IFS=. read -r major minor patch <<< "$base"
code=$((major * 1000000 + minor * 10000 + patch))
export DIW_ZK_NATIVE="${DIW_ZK_NATIVE:-skip}"

xcodegen generate --spec iosApp/project.yml --quiet
mkdir -p build/ios/dist
derived=build/ios
common=(-project iosApp/DiwWallet.xcodeproj -scheme DiwWallet -derivedDataPath "$derived"
    MARKETING_VERSION="$base" CURRENT_PROJECT_VERSION="$code")

case "$kind" in
    device)
        config=${config:-Release}
        xcodebuild "${common[@]}" -configuration "$config" -sdk iphoneos -destination 'generic/platform=iOS' \
            CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build
        app="$derived/Build/Products/$config-iphoneos/DiwWallet.app"
        # Ad-hoc signature: iDroid and sideloading tools take it; App Store and TestFlight need a real one.
        codesign --force --sign - --timestamp=none "$app"
        staging=$(mktemp -d)
        mkdir -p "$staging/Payload"
        cp -R "$app" "$staging/Payload/"
        out="$PWD/build/ios/dist/DiwWallet-$version-ios-arm64.ipa"
        rm -f "$out"
        (cd "$staging" && zip -qry "$out" Payload)
        rm -rf "$staging"
        echo "$out"
        ;;
    simulator)
        config=${config:-Debug}
        xcodebuild "${common[@]}" -configuration "$config" -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
            ARCHS=arm64 ONLY_ACTIVE_ARCH=NO build
        app="$derived/Build/Products/$config-iphonesimulator/DiwWallet.app"
        out="$PWD/build/ios/dist/DiwWallet-$version-ios-simulator.zip"
        rm -f "$out"
        (cd "$(dirname "$app")" && zip -qry "$out" DiwWallet.app)
        echo "$out"
        ;;
    *)
        echo "usage: tools/ios-build.sh device|simulator [Release|Debug]" >&2
        exit 2
        ;;
esac
