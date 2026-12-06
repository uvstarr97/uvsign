#!/usr/bin/env bash
# Signs and publishes a draft release on the maintainer's machine; CI never holds the key.
#
#   dist/release-sign.sh vX.Y.Z
#
# Stops at the first failure: tag mismatch with GitHub, private markers in the tree
# (dist/public-check.sh), unexpected draft files, Linux binaries that do not rebuild
# byte for byte, missing build attestations, unexpected archive contents, or a key
# other than the one built in at the tag.
#
# Environment: UVSIGN_RELEASE_KEY (default ~/.uvsign-release/uvsign-release-key; with
# ssh-agent the .pub is enough), UVSIGN_RELEASE_REPO (local clone with the tag,
# default ~/uvsign-release), UVSIGN_REPO (default uvstarr97/uvsign), CONTAINER_ENGINE.
set -euo pipefail

tag=${1:?usage: release-sign.sh vX.Y.Z}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "tag must look like v0.2.4" >&2; exit 1; }
version=${tag#v}
repo=${UVSIGN_REPO:-uvstarr97/uvsign}
local_repo=${UVSIGN_RELEASE_REPO:-$HOME/uvsign-release}
key=${UVSIGN_RELEASE_KEY:-$HOME/.uvsign-release/uvsign-release-key}
ns=uvsign-release
targets_linux=(x86_64 aarch64)
targets_other=(aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-msvc)

step() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok  %s\n' "$*"; }
die() { printf '\nSTOP: %s\nNothing was signed.\n' "$*" >&2; exit 1; }
for c in gh git ssh-keygen sha256sum tar unzip cmp; do command -v "$c" >/dev/null || die "needs $c"; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

step "1. The tag"
local_commit=$(git -C "$local_repo" rev-parse "$tag^{commit}") || die "no $tag in $local_repo"
refs=$(git ls-remote "https://github.com/$repo" "refs/tags/$tag" "refs/tags/$tag^{}")
# An annotated tag also lists its commit as refs/tags/<tag>^{}; a lightweight one only itself.
remote_commit=$(awk -v r="refs/tags/$tag^{}" '$2 == r {print $1}' <<<"$refs")
[[ -n "$remote_commit" ]] || remote_commit=$(awk -v r="refs/tags/$tag" '$2 == r {print $1}' <<<"$refs")
[[ "$remote_commit" == "$local_commit" ]] || die "GitHub's $tag is ${remote_commit:-missing}, yours is $local_commit"
ok "$tag = $local_commit on GitHub and locally"
src="$work/src"
mkdir "$src"
git -C "$local_repo" archive "$tag" | tar -x -C "$src"
[[ "$(sed -n 's/^version = "\(.*\)"$/\1/p' "$src/Cargo.toml" | head -n1)" == "$version" ]] || die "Cargo.toml at $tag is not $version"
bash "$src/dist/public-check.sh" "$src" >/dev/null || die "private markers in the tree at $tag (run dist/public-check.sh)"
ok "public-check clean"

step "2. The draft release"
[[ "$(gh release view "$tag" --repo "$repo" --json isDraft --jq '.isDraft')" == true ]] || die "$tag is not a draft release (already published?)"
assets="$work/assets"
mkdir "$assets"
gh release download "$tag" --repo "$repo" --dir "$assets"
[[ ! -e "$assets/SHA256SUMS.sig" ]] || die "the draft already has a SHA256SUMS.sig; delete it first if you mean to re-sign"
expected=(SHA256SUMS "uvsign-$version-CHANGELOG.md")
for a in "${targets_linux[@]}"; do expected+=("uvsign-$version-$a-unknown-linux-musl" "uvsign-$version-$a-unknown-linux-musl.tar.gz"); done
for t in aarch64-apple-darwin x86_64-apple-darwin; do expected+=("uvsign-$version-$t" "uvsign-$version-$t.tar.gz"); done
expected+=("uvsign-$version-x86_64-pc-windows-msvc.exe" "uvsign-$version-x86_64-pc-windows-msvc.zip")
# shellcheck disable=SC2012 # plain release file names
[[ "$(ls "$assets" | sort)" == "$(printf '%s\n' "${expected[@]}" | sort)" ]] || { ls "$assets"; die "the draft's files are not exactly the expected set"; }
(cd "$assets" && sha256sum --strict -c SHA256SUMS >/dev/null) || die "SHA256SUMS does not match the files"
[[ "$(awk '{print $2}' "$assets/SHA256SUMS" | sort)" == "$(printf '%s\n' "${expected[@]}" | grep -v '^SHA256SUMS$' | sort)" ]] || die "SHA256SUMS does not list exactly the release files"
ok "${#expected[@]} files, SHA256SUMS matches"

step "3. Rebuild the Linux binaries from your tag"
for a in "${targets_linux[@]}"; do
  f="$assets/uvsign-$version-$a-unknown-linux-musl"
  if "$src/dist/build-linux.sh" "$a" "$work/build-$a" > "$work/build-$a.log" 2>&1; then
    cmp -s "$work/build-$a/uvsign" "$f" || die "$a: the rebuilt binary differs from the release ($(sha256sum < "$work/build-$a/uvsign" | cut -c1-16) vs $(sha256sum < "$f" | cut -c1-16)); see $work/build-$a.log"
    ok "$a: reproduced byte for byte"
  else
    tail -n 5 "$work/build-$a.log"
    [[ "$a" == aarch64 ]] || die "$a: the build failed"
    # Attestation fallback only where aarch64 cannot run at all.
    if [[ "$(uname -m)" == aarch64 || -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]]; then
      die "aarch64: the build failed although this machine can run aarch64; see $work/build-$a.log"
    fi
    printf '   !!  aarch64 cannot be built here (no qemu-user binfmt). It will be checked by its attestation only.\n'
    read -r -p "   Accept that for aarch64? Type yes: " r
    [[ "$r" == yes ]] || die "aarch64 not reproduced"
    targets_other+=("aarch64-unknown-linux-musl")
  fi
done

step "4. Build attestations (GitHub Actions, this repo's release workflow, this tag)"
for t in "${targets_other[@]}"; do
  f="$assets/uvsign-$version-$t"; [[ "$t" == *windows* ]] && f="$f.exe"
  gh attestation verify "$f" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$local_commit" --deny-self-hosted-runners >/dev/null 2>&1 \
    || die "$t: no valid attestation from the release workflow at $tag"
  ok "$t: built by the release workflow at $local_commit"
done

step "5. Archives and changelog"
cmp -s "$assets/uvsign-$version-CHANGELOG.md" "$src/CHANGELOG.md" || die "the changelog file is not CHANGELOG.md at $tag"
for t in "${targets_linux[@]/%/-unknown-linux-musl}" aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-msvc; do
  name="uvsign-$version-$t"; x="$work/x-$t"; mkdir "$x"
  if [[ "$t" == *windows* ]]; then unzip -q "$assets/$name.zip" -d "$x"; exe=.exe; else tar -xzf "$assets/$name.tar.gz" -C "$x"; exe=; fi
  [[ "$(cd "$x" && find . -type f | sort | tr '\n' ' ')" == "$(printf "./$name/%s\n" CHANGELOG.md LICENSE-APACHE LICENSE-MIT LICENSES.md README.md SECURITY.md "uvsign$exe" | sort | tr '\n' ' ')" ]] || die "$name: unexpected archive contents"
  # Regular files only: no symlinks, devices or hard links in a signed archive.
  [[ -z "$(cd "$x" && find . ! -type f ! -type d)" ]] || die "$name: the archive holds entries that are not regular files"
  [[ -z "$(cd "$x" && find . -type f -links +1)" ]] || die "$name: the archive holds hard links"
  [[ "$(cd "$x" && find . -type d | sort | tr '\n' ' ')" == ". ./$name " ]] || die "$name: unexpected folders in the archive"
  cmp -s "$x/$name/uvsign$exe" "$assets/$name$exe" || die "$name: the archive's binary is not the release binary"
  for d in CHANGELOG.md LICENSE-APACHE LICENSE-MIT LICENSES.md README.md SECURITY.md; do cmp -s "$x/$name/$d" "$src/$d" || die "$name: $d differs from the tag"; done
  ok "$name archive"
done

step "6. The key"
pub="$key.pub"; [[ -f "$pub" ]] || die "no public key at $pub"
publine=$(awk '{print $1" "$2}' "$pub")
[[ "$publine" == ssh-ed25519\ * ]] || die "$pub is not an ssh-ed25519 key"
grep -qF "pub const RELEASE_KEY: &str = \"$publine" "$src/src/update.rs" || die "the key built into uvsign at $tag is not $pub"
grep -qF "RELEASE_KEY='$publine" "$src/dist/install.sh" || die "install.sh at $tag has another key"
grep -qF "\$ReleaseKey = '$publine" "$src/dist/install.ps1" || die "install.ps1 at $tag has another key"
ok "$(ssh-keygen -lf "$pub")"

step "Sign"
echo "   Release:  uvsign $version ($local_commit)"
echo "   Signing:  SHA256SUMS ($(sha256sum < "$assets/SHA256SUMS" | cut -c1-16)…)"
read -r -p "   Type the version ($version) to sign: " r
[[ "$r" == "$version" ]] || die "not confirmed"
if [[ -f "$key" ]]; then
  ssh-keygen -q -Y sign -n "$ns" -f "$key" "$assets/SHA256SUMS"
else
  ssh-keygen -q -Y sign -n "$ns" -f "$pub" "$assets/SHA256SUMS"   # key in ssh-agent
fi
printf '%s namespaces="%s" %s\n' "$ns" "$ns" "$publine" > "$work/allowed_signers"
ssh-keygen -Y verify -f "$work/allowed_signers" -I "$ns" -n "$ns" -s "$assets/SHA256SUMS.sig" < "$assets/SHA256SUMS" >/dev/null \
  || die "the new signature does not verify"
ok "SHA256SUMS.sig made and verified"

step "Upload and publish"
gh release upload "$tag" "$assets/SHA256SUMS.sig" --repo "$repo"
ok "SHA256SUMS.sig uploaded to the draft"
read -r -p "   Publish $tag now (installers and uvsign update see it at once)? Type publish: " r
if [[ "$r" == publish ]]; then
  awk -v v="$version" '$0 ~ "^## "v"( |$)" {p=1; next} /^## / {p=0} p' "$src/CHANGELOG.md" > "$work/notes.md"
  # shellcheck disable=SC2016 # literal backticks
  printf '\nInstall: see the README. Every file is listed in SHA256SUMS, signed with the release key (SHA256SUMS.sig, `ssh-keygen -Y verify`).\n' >> "$work/notes.md"
  # "Latest" only moves forward.
  cur=$(gh release view --repo "$repo" --json tagName --jq '.tagName' 2>/dev/null || true)
  cur=${cur#v}
  if [[ -z "$cur" || ( "$cur" != "$version" && "$(printf '%s\n%s\n' "$cur" "$version" | sort -V | tail -n1)" == "$version" ) ]]; then
    latest=--latest
  else
    latest=--latest=false
    printf '   !!  %s is not newer than the current latest (%s): published, but not marked latest.\n' "$version" "$cur"
  fi
  gh release edit "$tag" --repo "$repo" --notes-file "$work/notes.md" --draft=false "$latest"
  ok "published: https://github.com/$repo/releases/tag/$tag"
  echo "   Next: on a clean machine, run the one-line installer and uvsign update --check."
else
  echo "   Left as a signed draft. Publish later: gh release edit $tag --repo $repo --draft=false --latest"
fi
