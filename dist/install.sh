#!/bin/sh
# uvsign installer for Linux and macOS.
#
#   curl -fsSL https://uvstack.xyz/install.sh | sh
#
# What it does, in order (read it before you run it):
#   1. picks the build for this system (Linux x86_64/aarch64, macOS arm64/x86_64);
#   2. downloads SHA256SUMS and SHA256SUMS.sig from the uvsign GitHub release;
#   3. checks the signature with ssh-keygen against the release key below,
#      which is also printed in the README and built into uvsign itself;
#   4. downloads the binary and checks its SHA-256 against the signed list;
#   5. refuses to replace a newer installed uvsign with an older release
#      (unless UVSIGN_VERSION asks for that release);
#   6. runs the new binary's --version before installing it, then installs it
#      to ~/.local/bin/uvsign (no sudo), keeping the old one as uvsign.prev,
#      and tells you the next step.
# Any failed check stops it before anything is installed.
#
# Settings (environment):
#   UVSIGN_VERSION=0.2.4        a given release instead of the latest (also
#                               to go back to an older one on purpose)
#   UVSIGN_INSTALL_DIR=<dir>    instead of ~/.local/bin
#   UVSIGN_TOR=1                download through Tor (socks5h://127.0.0.1:9050)
#
# Everything runs inside main(), so a download cut short runs nothing.

RELEASE_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID13RU4V3zE8uRQ/y6X+sbyB+76eSkhKSc2r/jttKmVG uvsign-release'
NAMESPACE='uvsign-release'
RELEASES='https://github.com/uvstarr97/uvsign/releases'

main() {
    set -eu
    say() { printf '%s\n' "$*"; }
    die() { printf 'uvsign install: %s\n' "$*" >&2; exit 1; }

    case "$RELEASE_KEY" in
        ssh-ed25519\ *) ;;
        *) die "this installer has no release key yet, so it cannot check a download. Build from source: https://github.com/uvstarr97/uvsign#build-from-source" ;;
    esac

    os=$(uname -s)
    arch=$(uname -m)
    case "$os/$arch" in
        Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
        Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
        Darwin/arm64) target=aarch64-apple-darwin ;;
        Darwin/x86_64)
            # An Intel shell on Apple silicon (Rosetta) still gets the native build.
            if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then target=aarch64-apple-darwin; else target=x86_64-apple-darwin; fi ;;
        *) die "no release build for $os $arch. Build from source: https://github.com/uvstarr97/uvsign#build-from-source" ;;
    esac

    command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is needed to check the release signature (package openssh-client / openssh)."
    # curl only: its --proto '=https' also holds on every redirect, which
    # wget's --https-only does not.
    command -v curl >/dev/null 2>&1 || die "needs curl (package curl)."
    fetch() { curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL ${UVSIGN_TOR:+--socks5-hostname 127.0.0.1:9050} -o "$2" "$1"; }
    if command -v sha256sum >/dev/null 2>&1; then
        sha256() { sha256sum "$1" | cut -d' ' -f1; }
    elif command -v shasum >/dev/null 2>&1; then
        sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
    else
        die "needs sha256sum or shasum."
    fi

    tmp=$(mktemp -d 2>/dev/null || mktemp -d -t uvsign)
    trap 'rm -rf "$tmp"' EXIT INT TERM

    # x.y.z, digits only (case, not grep: a value with a newline must not pass).
    is_version() {
        case "$1" in '' | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
        [ "$(printf '%s' "$1" | tr -cd . | wc -c)" -eq 2 ]
    }
    # 0 when $1 > $2 (both x.y.z).
    newer() {
        a1=${1%%.*}; r=${1#*.}; a2=${r%%.*}; a3=${r#*.}
        b1=${2%%.*}; r=${2#*.}; b2=${r%%.*}; b3=${r#*.}
        [ "$a1" -gt "$b1" ] && return 0; [ "$a1" -lt "$b1" ] && return 1
        [ "$a2" -gt "$b2" ] && return 0; [ "$a2" -lt "$b2" ] && return 1
        [ "$a3" -gt "$b3" ]
    }

    if [ -n "${UVSIGN_VERSION:-}" ]; then
        is_version "$UVSIGN_VERSION" || die "UVSIGN_VERSION must look like 0.2.4"
        base="$RELEASES/download/v$UVSIGN_VERSION"
    else
        base="$RELEASES/latest/download"
    fi

    say "Downloading the signed file list"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download SHA256SUMS."
    fetch "$base/SHA256SUMS.sig" "$tmp/SHA256SUMS.sig" || die "could not download SHA256SUMS.sig (an unsigned release is never installed)."

    printf '%s namespaces="%s" %s\n' "$NAMESPACE" "$NAMESPACE" "$RELEASE_KEY" > "$tmp/allowed_signers"
    if ! ssh-keygen -Y verify -f "$tmp/allowed_signers" -I "$NAMESPACE" -n "$NAMESPACE" -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" > "$tmp/verify.log" 2>&1; then
        cat "$tmp/verify.log" >&2
        die "the release signature does NOT verify. Nothing was installed. Please report this (SECURITY.md)."
    fi
    say "  signature ok"

    # The one line for this system's binary: uvsign-<version>-<target>.
    line=$(grep -E "^[0-9a-f]{64}  uvsign-[0-9]+\.[0-9]+\.[0-9]+-$target\$" "$tmp/SHA256SUMS" || true)
    [ "$(printf '%s\n' "$line" | grep -c .)" = 1 ] || die "the release has no single build for $target."
    want=${line%%  *}
    name=${line#*  }
    version=${name#uvsign-}
    version=${version%%-*}
    if [ -n "${UVSIGN_VERSION:-}" ] && [ "$version" != "$UVSIGN_VERSION" ]; then
        die "asked for $UVSIGN_VERSION, the signed list is for $version."
    fi

    say "Downloading uvsign $version ($target)"
    fetch "$RELEASES/download/v$version/$name" "$tmp/uvsign" || die "could not download $name."
    got=$(sha256 "$tmp/uvsign")
    [ "$got" = "$want" ] || die "the download does not match the signed SHA-256 (got $got, want $want). Nothing was installed."
    say "  SHA-256 ok"

    dir=${UVSIGN_INSTALL_DIR:-$HOME/.local/bin}

    # Never a silent downgrade: whoever can re-point "latest" at an older,
    # validly signed release must not get it installed over a newer one.
    if [ -z "${UVSIGN_VERSION:-}" ] && [ -x "$dir/uvsign" ]; then
        have=$("$dir/uvsign" --version 2>/dev/null </dev/null | sed -n 's/^uvsign \([0-9][0-9.]*\)$/\1/p' | head -n 1 || true)
        if [ -n "$have" ] && is_version "$have" && newer "$have" "$version"; then
            die "uvsign $have is installed, newer than the release offered ($version). Nothing was changed. To install $version anyway: UVSIGN_VERSION=$version"
        fi
    fi

    mkdir -p "$dir"
    # Into the target folder first, checked, then one rename: never half a
    # binary, and never one that does not run.
    new="$dir/.uvsign-new-$$"
    cp "$tmp/uvsign" "$new"
    chmod 755 "$new"
    ran=$("$new" --version 2>/dev/null </dev/null || true)
    if [ "$ran" != "uvsign $version" ]; then
        rm -f "$new"
        die "the new binary does not run on this system or reports another version (\"$ran\"). Nothing was installed."
    fi
    if [ -e "$dir/uvsign" ]; then
        cp -p "$dir/uvsign" "$dir/uvsign.prev"
    fi
    mv -f "$new" "$dir/uvsign"

    say ""
    say "uvsign $version installed: $dir/uvsign"
    case ":$PATH:" in
        *":$dir:"*) run=uvsign ;;
        *)
            run="$dir/uvsign"
            say ""
            say "$dir is not on your PATH. Add it, e.g. in ~/.profile or ~/.zshrc:"
            say "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
    say ""
    say "Next: run  $run  for the guided setup (wallet, MCP clients)."
    say "Later updates: $run update"
}

main "$@"
