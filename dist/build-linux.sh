#!/bin/sh
# Reproducible static (musl) Linux build in a pinned Rust image.
#
#   dist/build-linux.sh <x86_64|aarch64> <out-dir>      writes <out-dir>/uvsign
#
# Needs podman or docker (CONTAINER_ENGINE); aarch64 on x86_64 needs qemu-user binfmt.
set -eu

# rust:1.97.1-alpine, multi-arch index digest; bump together with rust-toolchain.toml.
IMAGE="docker.io/library/rust:1.97.1-alpine@sha256:3c38f3f82c2f3d73da3b38e18d279393a04cb43ddded0e35088a8c3324d40900"
TOOLCHAIN="1.97.1"
# Kernel headers for the vendored libusb, pinned so a package change fails the build.
APK="linux-headers=7.0.0-r1"
FEATURES="trezor"

arch=${1:?usage: build-linux.sh <x86_64|aarch64> <out-dir>}
out=${2:?usage: build-linux.sh <x86_64|aarch64> <out-dir>}
case "$arch" in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
  *) echo "unknown arch: $arch" >&2; exit 1 ;;
esac
target="$arch-unknown-linux-musl"
src=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
engine=${CONTAINER_ENGINE:-$(command -v podman || command -v docker || true)}
[ -n "$engine" ] || { echo "needs podman or docker" >&2; exit 1; }

# shellcheck disable=SC2016 # expanded inside the container
"$engine" run --rm --platform "$platform" \
  -v "$src":/src:ro,z -v "$out":/out:z \
  -e RUSTUP_TOOLCHAIN="$TOOLCHAIN" -e TARGET="$target" -e FEATURES="$FEATURES" -e APK="$APK" \
  "$IMAGE" sh -euc '
    apk add --no-cache $APK >/dev/null
    mkdir /build
    tar -C /src --exclude=./target --exclude=./.git -cf - . | tar -C /build -xf -
    cd /build
    export SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols
    export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/build=. --remap-path-prefix=/usr/local/cargo=cargo"
    cargo build --release --locked --features "$FEATURES" --target "$TARGET"
    cp "target/$TARGET/release/uvsign" /out/uvsign
    chown "$(stat -c %u:%g /out)" /out/uvsign 2>/dev/null || true
  '
sha256sum "$out/uvsign" 2>/dev/null || shasum -a 256 "$out/uvsign"
