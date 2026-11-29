#!/bin/bash
set -euo pipefail
umask 077

: "${BUILD_CERTIFICATE_BASE64:?Set BUILD_CERTIFICATE_BASE64 in GitHub Actions secrets.}"
: "${P12_PASSWORD:?Set P12_PASSWORD in GitHub Actions secrets. Export the certificate with a password.}"
: "${BUILD_PROVISION_PROFILE_BASE64:?Set BUILD_PROVISION_PROFILE_BASE64 in GitHub Actions secrets.}"

signing_dir="$(mktemp -d "$RUNNER_TEMP/kontur-sign.XXXXXX")"
keychain="$signing_dir/ci.keychain-db"
certificate="$signing_dir/certificate.p12"
profile="$signing_dir/kontur.mobileprovision"
profile_plist="$signing_dir/profile.plist"
installed_profile=

cleanup() {
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
    if [[ -n "$installed_profile" ]]; then
        rm -f -- "$installed_profile"
    fi
    rm -f -- "$certificate" "$profile" "$profile_plist" "$signing_dir/ExportOptions.plist"
}
trap cleanup EXIT

printf '%s' "$BUILD_CERTIFICATE_BASE64" | base64 -D -o "$certificate"
printf '%s' "$BUILD_PROVISION_PROFILE_BASE64" | base64 -D -o "$profile"
unset BUILD_CERTIFICATE_BASE64 BUILD_PROVISION_PROFILE_BASE64
security cms -D -i "$profile" > "$profile_plist"

plist_buddy=/usr/libexec/PlistBuddy
profile_uuid="$("$plist_buddy" -c 'Print :UUID' "$profile_plist")"
team="$("$plist_buddy" -c 'Print :TeamIdentifier:0' "$profile_plist")"
app_identifier="$("$plist_buddy" -c 'Print :Entitlements:application-identifier' "$profile_plist")"
bundle_id="${app_identifier#*.}"
if [[ ! "$profile_uuid" =~ ^[A-Fa-f0-9-]{36}$ || ! "$team" =~ ^[A-Z0-9]{10}$ ||
      "$app_identifier" == "$bundle_id" || ! "$bundle_id" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then
    echo "Use an iOS provisioning profile with an explicit App ID for Kontur." >&2
    exit 1
fi
if ! "$plist_buddy" -c 'Print :ProvisionedDevices:0' "$profile_plist" >/dev/null; then
    echo "Use a Development or Ad Hoc profile that includes your iPhone." >&2
    exit 1
fi
method=release-testing
if [[ "$("$plist_buddy" -c 'Print :Entitlements:get-task-allow' "$profile_plist" 2>/dev/null || true)" == true ]]; then
    method=debugging
fi

keychain_password="$(openssl rand -hex 32)"
printf '::add-mask::%s\n' "$keychain_password"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$certificate" -P "$P12_PASSWORD" -f pkcs12 -k "$keychain" \
    -T /usr/bin/codesign -T /usr/bin/security
unset P12_PASSWORD
rm -f -- "$certificate"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain"
security list-keychains -d user -s "$keychain"
identity="$(security find-identity -v -p codesigning "$keychain" | awk '/^[[:space:]]*[0-9]+\)/ {print $2}')"
if [[ ! "$identity" =~ ^[A-Fa-f0-9]{40}$ ]]; then
    echo "The .p12 must contain one valid Apple signing certificate and its private key." >&2
    exit 1
fi

profile_dir="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
mkdir -p "$profile_dir"
if [[ -e "$profile_dir/$profile_uuid.mobileprovision" ]]; then
    echo "A provisioning profile with this UUID is already installed on the runner." >&2
    exit 1
fi
installed_profile="$profile_dir/$profile_uuid.mobileprovision"
cp "$profile" "$installed_profile"

archive="$RUNNER_TEMP/Kontur.xcarchive"
xcodebuild -project ios/Kontur.xcodeproj -scheme Kontur -configuration Release \
    -destination 'generic/platform=iOS' -archivePath "$archive" \
    CODE_SIGN_STYLE=Manual "CODE_SIGN_IDENTITY=$identity" "DEVELOPMENT_TEAM=$team" \
    "PRODUCT_BUNDLE_IDENTIFIER=$bundle_id" "PROVISIONING_PROFILE_SPECIFIER=$profile_uuid" \
    COMPILER_INDEX_STORE_ENABLE=NO archive

export_options="$signing_dir/ExportOptions.plist"
python3 - "$export_options" "$method" "$team" "$identity" "$bundle_id" "$profile_uuid" <<'PY'
import plistlib
import sys

path, method, team, identity, bundle, profile = sys.argv[1:]
with open(path, "wb") as output:
    plistlib.dump({
        "method": method,
        "destination": "export",
        "signingStyle": "manual",
        "teamID": team,
        "signingCertificate": identity,
        "provisioningProfiles": {bundle: profile},
    }, output)
PY

export_path="$RUNNER_TEMP/kontur-export"
xcodebuild -exportArchive -archivePath "$archive" -exportOptionsPlist "$export_options" \
    -exportPath "$export_path"
ipa_files=("$export_path"/*.ipa)
if [[ "${#ipa_files[@]}" -ne 1 || ! -f "${ipa_files[0]}" ]]; then
    echo "Xcode did not export exactly one IPA." >&2
    exit 1
fi
cp "${ipa_files[0]}" "$RUNNER_TEMP/Kontur.ipa"
