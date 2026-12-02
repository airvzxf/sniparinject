#!/usr/bin/env bash
# Build the static executable for Linux x86_64 (musl and libpcap linked in)
# in an Alpine container, and write it to dist/.
set -euo pipefail

cd "$(dirname "${0}")/.."

IMAGE="docker.io/library/alpine:3.24@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395"
TARGET="x86_64-unknown-linux-musl"
ENGINE="${CONTAINER_ENGINE:-$(command -v docker || command -v podman)}"

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
name="sniparinject-${version}-linux-x86_64"

mkdir -p dist
"${ENGINE}" run --rm \
  --volume "${PWD}:/source:ro,z" \
  --volume "${PWD}/dist:/dist:z" \
  "${IMAGE}" sh -euc "
    apk add --no-cache build-base libpcap-dev rustup >/dev/null
    rustup-init -y --quiet --profile minimal --target ${TARGET}
    . \"\${HOME}/.cargo/env\"
    cp -r /source /build
    cd /build
    rm -rf target
    cargo build --release --locked --target ${TARGET}
    strip target/${TARGET}/release/sniparinject
    cp target/${TARGET}/release/sniparinject /dist/${name}
  "

cd dist
sha256sum "${name}" > "${name}.sha256"
echo "dist/${name}"
