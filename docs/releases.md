# Releases, updates and verification

## Verify a download

Every release has `SHA256SUMS` and `SHA256SUMS.sig`, signed with the release key in the
[README](../README.md#release-key) (fingerprint `SHA256:OWyR9MpbxVXL5Zzz0BYlKZbpz3SqV4m8pwBSQEdkWco`):

```sh
echo 'uvsign-release namespaces="uvsign-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID13RU4V3zE8uRQ/y6X+sbyB+76eSkhKSc2r/jttKmVG' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I uvsign-release -n uvsign-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
```

Installer settings: `UVSIGN_VERSION=x.y.z` installs a given release (also to downgrade on purpose),
`UVSIGN_INSTALL_DIR` changes the target folder, `UVSIGN_TOR=1` makes `install.sh` download through Tor.

## Updating

```sh
uvsign update             # shows the new version and changelog, asks, installs
uvsign update --check
uvsign update --rollback  # back to the previous version
```

`uvsign update` verifies the signature with the key built into your uvsign, refuses releases that are
not newer, checks the binary's SHA-256 and runs it once before replacing itself; the previous binary
is kept as `uvsign.prev`. It waits until no confirmation or signing is open.

Once a day uvsign checks for a new release and mentions it in `uvsign status` and on stderr at
`serve` start, never in a tool answer. `update_check = false` turns this off. `auto_update = true`
installs new releases by itself; it is off by default because a stolen release key could then reach
every machine without anyone reviewing the release.

## Unsigned by Apple and Microsoft

The binaries are not code-signed by Apple or Microsoft; integrity comes from the release signature.
Installs through the one-line installers and `uvsign update` carry no download mark, so neither
SmartScreen nor Gatekeeper prompts. A browser-downloaded archive is marked: on Windows choose
"More info > Run anyway", on macOS "Open Anyway" in Privacy & Security. Windows Smart App Control may
block unsigned programs outright; build from source in that case.

## Reproducible Linux builds

```sh
git clone https://github.com/uvstarr97/uvsign && cd uvsign && git checkout v0.2.4
dist/build-linux.sh x86_64 out
sha256sum out/uvsign      # compare with uvsign-0.2.4-x86_64-unknown-linux-musl in SHA256SUMS
```

macOS and Windows binaries carry a GitHub build attestation:
`gh attestation verify uvsign-0.2.4-aarch64-apple-darwin --repo uvstarr97/uvsign`.
