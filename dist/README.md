# Releasing uvsign

| File | Purpose |
| --- | --- |
| `../.github/workflows/release.yml` | On a `vX.Y.Z` tag: builds every binary, packages, attests, writes an **unsigned** `SHA256SUMS` and creates a **draft** release. Holds no signing key. |
| `build-linux.sh` | Reproducible static Linux build in a Rust image pinned by digest. Used by CI and `release-sign.sh`. |
| `package.sh` | Bare binary plus `.tar.gz`/`.zip` (binary, docs, licences) for one target. |
| `release-sign.sh` | Runs on the maintainer's machine: checks the draft, rebuilds Linux, verifies attestations, signs `SHA256SUMS`, publishes. |
| `public-check.sh` | Fails on private paths, hosts or development notes in the tree. `release-sign.sh` runs it on the tag. |
| `set-release-key.sh` | Writes the release public key into `src/update.rs`, the installers, `release-key.pub` and the README. |
| `install.sh`, `install.ps1` | The one-line installers. |
| `release-key.pub` | The release public key. |
| `scoop/uvsign.json` | Scoop manifest (not published). |

## Design

CI builds but cannot sign. A release is installable only with `SHA256SUMS.sig`, an OpenSSH Ed25519
signature (`ssh-keygen -Y sign -n uvsign-release`) made with a key held only by the maintainer. The
installers verify it with the system `ssh-keygen` (macOS, Windows 10/11, Linux); `uvsign update`
verifies it with the same public key compiled into uvsign. The version is read from the file names
inside the signed `SHA256SUMS`, so a signed release cannot be passed off as another version.

## Release key

Generated once, offline, with a passphrase:

```sh
mkdir -m 700 -p ~/.uvsign-release
ssh-keygen -t ed25519 -a 200 -C uvsign-release -f ~/.uvsign-release/uvsign-release-key
dist/set-release-key.sh ~/.uvsign-release/uvsign-release-key.pub
cargo test --test dist
```

The private key never goes into CI, a server or a synced folder; it is backed up encrypted on offline
media. Only plain `ssh-ed25519` keys are accepted (no `-sk` hardware keys).

## Every release

1. Bump `version` in `Cargo.toml`, date the CHANGELOG section, run `cargo test` and `dist/public-check.sh`.
2. Tag (`git tag -a vX.Y.Z -m vX.Y.Z`) and push the tag. The workflow ends with a draft release.
3. On the maintainer's machine: `dist/release-sign.sh vX.Y.Z`. It stops, signing nothing, if the tag
   differs from GitHub's, the tree fails `public-check.sh`, the draft's files are not exactly the
   expected set, a Linux binary does not rebuild byte for byte, a macOS/Windows binary lacks an
   attestation from the release workflow at that commit, an archive holds anything unexpected, or the
   key differs from the one built in at the tag. Then it signs, verifies, uploads `SHA256SUMS.sig` and
   publishes after confirmation.
4. Smoke test per OS: the one-line installer, `uvsign --version`, `uvsign update --check`; on a machine
   with the previous version, `uvsign update`, `--rollback`, `update`.

If a check fails, delete the draft and the tag, fix the cause, and tag again.

## Key rotation and compromise

uvsign trusts exactly one compiled-in key. To rotate, release N (signed with the old key) ships the
new key, and N+1 onward is signed with the new one. There is no remote revocation: if the key leaks,
a security advisory tells users to reinstall with the new installer. Installed copies keep trusting
the old key until then, which is why `auto_update` is off by default.

## Threat model

| Attacker controls | Can ship a malicious uvsign? | Why |
| --- | --- | --- |
| Network path, mirror, CDN | No | Signed `SHA256SUMS`, SHA-256 per file, HTTPS. They can withhold updates but not downgrade. |
| GitHub Actions | Not alone | CI never sees the key. Linux builds are reproduced independently. macOS/Windows rely on attestations, which prove the workflow and commit, not a clean runner. |
| The GitHub account | Not alone | Can push or edit drafts but cannot produce `SHA256SUMS.sig`; `release-sign.sh` refuses a moved tag. |
| The installer host | Yes, for new installs | It serves the installer and the key it checks. Existing installs update with the compiled-in key. |
| The release key | Yes | Everything trusts it. With `auto_update = false` (default) users decide when to update. |

`uvsign update` sends only the requests for the public release files (`User-Agent: uvsign`), follows
redirects only to GitHub hosts over HTTPS, caps download sizes, runs the new binary's `--version`
(10 s limit) before swapping, never runs while a confirmation or signing is open, and under `--tor`
goes only through Tor.

## Code signing

The binaries are not code-signed by Apple or Microsoft; integrity comes from the release signature.
The release workflow has optional, disabled steps for an Apple Developer ID (`UVSIGN_MACOS_SIGN`) and
Authenticode (`UVSIGN_WINDOWS_SIGN`).
