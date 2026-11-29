#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ANDROID_DIR="$ROOT_DIR/apps/android"
JNI_LIBS="$ANDROID_DIR/app/src/main/jniLibs"
KOTLIN_OUT="$ANDROID_DIR/app/src/main/java"

mkdir -p "$JNI_LIBS" "$KOTLIN_OUT"

echo "Building meshvault-ffi for Android ABIs via cargo-ndk..."
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o "$JNI_LIBS" \
  build --manifest-path "$ROOT_DIR/Cargo.toml" -p meshvault-ffi --release

echo "Generating UniFFI Kotlin bindings..."
HOST_LIB="$ROOT_DIR/target/release/libmeshvault_ffi.so"
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p meshvault-ffi --release

cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p meshvault-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$HOST_LIB" --language kotlin --out-dir "$KOTLIN_OUT"

echo "Done. Native libs placed in $JNI_LIBS and Kotlin bindings in $KOTLIN_OUT"
