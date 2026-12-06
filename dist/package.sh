#!/usr/bin/env bash
# Bare binary plus .tar.gz (.zip on Windows) with docs and licences, for one target.
#
#   dist/package.sh <target> <binary> <out-dir>
set -euo pipefail
target=${1:?target}; bin=${2:?binary}; out=${3:?out dir}
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n1)
name="uvsign-$version-$target"
exe=""; [[ "$target" == *windows* ]] && exe=".exe"
mkdir -p "$out"
cp "$bin" "$out/$name$exe"
chmod 755 "$out/$name$exe"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
cp "$bin" "$stage/$name/uvsign$exe"
chmod 755 "$stage/$name/uvsign$exe"
cp "$root"/{README.md,CHANGELOG.md,LICENSE-MIT,LICENSE-APACHE,LICENSES.md,SECURITY.md} "$stage/$name/"
if [[ -n "$exe" ]]; then
  (cd "$stage" && /c/Windows/System32/tar.exe -a -cf "$name.zip" "$name")
  mv "$stage/$name.zip" "$out/"
else
  (cd "$stage" && tar -cf - "$name" | gzip -n -9 > "$name.tar.gz")
  mv "$stage/$name.tar.gz" "$out/"
fi
ls -l "$out"
