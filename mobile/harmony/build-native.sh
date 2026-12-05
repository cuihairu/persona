#!/usr/bin/env bash
# Build the shared Rust library and N-API adapter for the HAP.
set -euo pipefail

harmony_dir=$(cd "$(dirname "$0")" && pwd)
repo_dir=$(cd "$harmony_dir/../.." && pwd)
sdk=${OHOS_NATIVE_SDK:?Set OHOS_NATIVE_SDK to the native directory in the HarmonyOS SDK}
sdk=$(cd "$sdk" && pwd)
target_dir=${CARGO_TARGET_DIR:-"$repo_dir/target"}
mkdir -p "$target_dir"
target_dir=$(cd "$target_dir" && pwd)

cd "$repo_dir"
if (( $# == 0 )); then
    set -- arm64-v8a
fi
for abi in "$@"; do
    case "$abi" in
        arm64-v8a) triple=aarch64-unknown-linux-ohos ;;
        x86_64) triple=x86_64-unknown-linux-ohos ;;
        *) echo "Unsupported HarmonyOS ABI: $abi" >&2; exit 2 ;;
    esac

    target_env=${triple//-/_}
    linker="$sdk/llvm/bin/$triple-clang"
    env "CC_$target_env=$linker" "AR_$target_env=$sdk/llvm/bin/llvm-ar" \
        "CARGO_TARGET_${target_env^^}_LINKER=$linker" CARGO_TARGET_DIR="$target_dir" \
        cargo build --locked -p persona-mobile --profile mobile-ffi --target "$triple"

    rust_lib="$target_dir/$triple/mobile-ffi/libpersona_mobile.so"
    adapter_dir="$target_dir/harmony-napi/$abi"
    cmake -S "$harmony_dir/entry/src/main/cpp" -B "$adapter_dir" \
        -DCMAKE_TOOLCHAIN_FILE="$sdk/build/cmake/ohos.toolchain.cmake" \
        -DOHOS_ARCH="$abi" -DOHOS_STL=c++_static -DCMAKE_BUILD_TYPE=Release \
        -DPERSONA_MOBILE_LIBRARY="$rust_lib"
    cmake --build "$adapter_dir" --parallel

    destination="$harmony_dir/entry/libs/$abi"
    mkdir -p "$destination"
    cp "$rust_lib" "$adapter_dir/libpersona_bridge.so" "$destination/"
done
