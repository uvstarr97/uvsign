# Changelog

## 0.2.4 (2026-12-06)

- Prebuilt, signed binaries for Linux x86_64/aarch64 (static), macOS arm64/x86_64 and Windows x64, with
  one-line installers that verify the release signature and SHA-256. Installers refuse downgrades unless
  `UVSIGN_VERSION` names the release, and run the new binary before installing it.
- `uvsign update` (`--check`, `--rollback`): verifies the release signature with the built-in key,
  refuses older releases, keeps the previous binary. Its self-test of the new binary times out after 10 s.
- Daily new-release notice in `status` and at `serve` start (`update_check = false` turns it off);
  optional `auto_update`, off by default.
- The config is read only from a home that belongs to the user and is not writable by others.
- Ledger swaps tested on a real device on Linux and Windows.
- Release public key built in: `SHA256:OWyR9MpbxVXL5Zzz0BYlKZbpz3SqV4m8pwBSQEdkWco`.

## 0.2.3 (2026-12-06)

- ERC-8021 referral tags (`uv.<code>`) after swap or redeem calldata are accepted and shown as a
  "Referral" row; malformed tags are refused.
- `uvsign --ref=CODE` saves a referral code in the config.

## 0.2.2 (2026-12-06)

- Windows: every junction on the way to a private folder must belong to the user or the system; new
  keystores are staged in a private folder and never replace an existing file; stale temp files are
  removed; clearer errors for folders the user cannot control.
- Client config merges keep key order and file permissions, and write through a temp file.
- `keystore import` refuses a non-ASCII key string instead of panicking.
- OpenCode setup uses the 2.x config layout.

## 0.2.1 (2026-12-05)

- Windows 10/11 support (x86_64, MSVC), with Ledger and Trezor. Secret files get a user + SYSTEM only
  access list; the config lives in `%LOCALAPPDATA%\uvsign`.
- Setup for Gemini CLI, Codex CLI, OpenCode and Hermes Agent.
- Console colours on Windows 10+, with ASCII fallbacks for the classic console.

## 0.2.0 (2026-12-04)

- Signing live on Base with UvRouter 1.2.0 (`0x0Dc5Cf7AeD22AC4D0D03eC4f28227A1BCC571261`), checked by
  code hash before every swap or approval.
- Only Chainlink authorizes a price. Pairs without feeds are signed only up to `unpriced_max_usd` ($25)
  unless your own wallet opts in for one swap. uvsign's own on-chain quote is advisory and fails closed.
- Default price tolerance 1% (at most 3%); route hops limited to WETH, USDC and cbBTC on Base; fee
  capped at 0.3%; approvals of 2^128 or more refused.
- Budgets on Base require UvRouter's spend cap and price floor enforcers; redemptions past the cap are
  refused before signing.
- `uvsign verify` runs the same on-chain checks as signing.

## 0.1.0 (2026-11-27)

- First release, source only: local MCP server passing uvmcp's tools through, with `sign_and_send`,
  `sign_limits`, `confirm_status`, `wallet_info` and `burner_close`.
- Local decode and checks of UvRouter swaps and approvals; confirm page on 127.0.0.1 for keystore,
  Ledger, Trezor and browser wallets (EIP-6963).
- Budget mode (MetaMask Delegation Framework) and burner mode, with per-chain fee caps.
- Chainlink price floor with the L2 sequencer check on Base.
- `--tor`, `verify`, `status`, `setup` and a first-run wizard.
