#!/bin/bash
set -euo pipefail

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export IPHONEOS_DEPLOYMENT_TARGET

if ! command -v cargo >/dev/null; then
    echo "error: Install Rust with rustup before building Kontur." >&2
    exit 1
fi

manifest="$SRCROOT/../core/Cargo.toml"
output="$DERIVED_FILE_DIR/libkontur_core.a"
export CARGO_TARGET_DIR="$PROJECT_TEMP_DIR/kontur-cargo"
mkdir -p "$DERIVED_FILE_DIR"

libraries=()
for arch in $ARCHS; do
    case "$PLATFORM_NAME:$arch" in
        iphoneos:arm64) target=aarch64-apple-ios ;;
        iphonesimulator:arm64) target=aarch64-apple-ios-sim ;;
        iphonesimulator:x86_64) target=x86_64-apple-ios ;;
        *) echo "error: Unsupported target $PLATFORM_NAME:$arch" >&2; exit 1 ;;
    esac

    if ! rustup target list --installed | grep -Fxq "$target"; then
        echo "error: Run rustup target add $target" >&2
        exit 1
    fi
    cargo build --manifest-path "$manifest" --locked --lib --release --target "$target"
    libraries+=("$CARGO_TARGET_DIR/$target/release/libkontur_core.a")
done

if [ "${#libraries[@]}" -eq 1 ]; then
    cp "${libraries[0]}" "$output"
else
    xcrun lipo -create "${libraries[@]}" -output "$output"
fi
