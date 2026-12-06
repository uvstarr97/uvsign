#!/bin/sh
# Writes the release public key everywhere it is embedded; then run `cargo test --test dist`.
#
#   dist/set-release-key.sh <key.pub>
set -eu
pub=${1:?usage: set-release-key.sh <key.pub>}
root=$(cd "$(dirname "$0")/.." && pwd)
[ "$(grep -c . "$pub")" = 1 ] || { echo "$pub must hold exactly one key line" >&2; exit 1; }
ssh-keygen -lf "$pub" >/dev/null 2>&1 || { echo "ssh-keygen cannot read $pub as a public key" >&2; exit 1; }
new=$(awk 'NF {print $1" "$2" uvsign-release"; exit}' "$pub")
case "$new" in
  *"
"*) echo "not one line: $pub" >&2; exit 1 ;;
  ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5AAAA*) ;;
  *) echo "not an ssh-ed25519 public key: $pub" >&2; exit 1 ;;
esac
old=$(cat "$root/dist/release-key.pub")
for f in src/update.rs dist/install.sh dist/install.ps1 README.md; do
  grep -qF "$old" "$root/$f" || { echo "$f does not hold the current key" >&2; exit 1; }
done
for f in src/update.rs dist/install.sh dist/install.ps1 README.md; do
  OLD="$old" NEW="$new" perl -0pi -e 's/\Q$ENV{OLD}\E/$ENV{NEW}/g' "$root/$f"
done
printf '%s\n' "$new" > "$root/dist/release-key.pub"
echo "Release key set to: $new"
ssh-keygen -lf "$root/dist/release-key.pub"
