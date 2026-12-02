#!/usr/bin/env bash
# Check the static executable of dist/: it has no dynamic dependencies, its
# version is the one of Cargo.toml, and it reads the test capture.
set -euo pipefail

cd "$(dirname "${0}")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
executable="${PWD}/dist/sniparinject-${version}-linux-x86_64"

(cd dist && sha256sum --check "$(basename "${executable}").sha256")

if ! file "${executable}" | grep --quiet "static-pie linked\|statically linked"; then
  file "${executable}"
  echo "The executable is not static."
  exit 1
fi

actual=$("${executable}" --version)
if [ "${actual}" != "sniparinject ${version}" ]; then
  echo "The executable shows '${actual}', not 'sniparinject ${version}'."
  exit 1
fi

cd tests/data/sniffer
"${executable}" --check settings.yml
"${executable}" settings.yml | tail -n "$(wc -l < expected.txt)" | diff - expected.txt
echo "${executable}: OK"
