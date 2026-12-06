# uvsign

uvsign is a local signer for [uvmcp](https://uvstack.xyz/mcp/), a hosted MCP server that gives AI
agents swap and wallet tools but only returns unsigned transactions. uvsign runs next to your agent as
a local MCP server: it passes uvmcp's tools through and adds `sign_and_send`, which decodes each
transaction on your machine, checks it against what was asked for, and only then asks you to approve
it. Your key stays on your computer. uvsign connects only to the uvmcp URL, your chain RPC and, once a
day, GitHub's release page; it has no telemetry and writes no logs.

## Install

Linux and macOS:

```sh
curl -fsSL https://uvstack.xyz/install.sh | sh
```

Windows (PowerShell, Windows 10/11):

```powershell
irm https://uvstack.xyz/install.ps1 | iex
```

The installers verify the release signature with `ssh-keygen` and the binary's SHA-256 before
installing to `~/.local/bin` or `%LOCALAPPDATA%\uvsign\bin`, without administrator rights. They refuse
to downgrade unless `UVSIGN_VERSION` names the release. See [docs/releases.md](docs/releases.md) for
manual verification, updates and reproducible builds.

From source (Rust; the toolchain is pinned in `rust-toolchain.toml`):

```sh
cargo install --locked --git https://github.com/uvstarr97/uvsign --tag v0.2.5                     # Ledger
cargo install --locked --git https://github.com/uvstarr97/uvsign --tag v0.2.5 --features trezor  # Ledger and Trezor
```

Linux builds with Ledger need the libudev headers; Windows builds need the Visual Studio Build Tools
("Desktop development with C++").

### Release key

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID13RU4V3zE8uRQ/y6X+sbyB+76eSkhKSc2r/jttKmVG uvsign-release
```

Fingerprint `SHA256:OWyR9MpbxVXL5Zzz0BYlKZbpz3SqV4m8pwBSQEdkWco`. The same key is built into uvsign
and both installers.

## Setup

```sh
uvsign
```

The first run asks how the agent may act and how you sign, and adds uvsign to your MCP client.
`uvsign setup` prints the client config instead; `uvsign status` checks the connection, RPCs and keys.

Supported MCP clients: Claude Desktop, Claude Code, Cursor, Gemini CLI, Codex CLI, OpenCode and
Hermes Agent.

## Signers

- **Browser wallet** (MetaMask, Rabby, …, through EIP-6963): a local page asks the wallet to send the
  checked transaction.
- **Ledger** and **Trezor** (Trezor with `--features trezor`; release builds have both): approve on the
  page, then confirm on the device.
- **Keystore**: an encrypted key file; the password is typed on the confirm page.

## Modes

- **Own wallet.** Every transaction opens a confirm page on 127.0.0.1 showing uvsign's own decoded
  summary. Nothing is signed until you approve.
- **Budget** (`uvsign agent-key new`). The agent gets its own key and a delegation you sign with your
  main wallet (MetaMask Delegation Framework, EIP-7702). Budget mode upgrades your main account with
  EIP-7702 to MetaMask's delegator code: a lasting change to the account. On Base an on-chain spend cap and Chainlink
  price floor limit it; most you can lose is about cap × (tolerance + oracle gap).
- **Burner** (`uvsign burner new --fund 50 USDC --expires 24h`). A fresh hot key funded from your
  wallet that may only swap to itself through the pinned router and send back to you. Most you can lose
  is what you fund.

Details: [docs/how-it-works.md](docs/how-it-works.md) and [docs/budget-and-burner.md](docs/budget-and-burner.md).

## Security model

uvsign checks, locally, that each transaction is on the requested chain, calls the pinned UvRouter
(code hash verified on chain), is canonically encoded, pays out to you, sells and buys what was
requested, has a minimum output at or above the Chainlink floor, sends no unexpected value, approves
no unknown spender, and pays a capped network fee. Refusals use fixed sentences only, never text from
the server or chain. The confirm page loads nothing from the network and needs a human act the agent
cannot perform.

It cannot protect you from a compromised machine: malware running as your user or as administrator
can read hot keys (agent key, burners) and watch what you approve. Keep your main key in a hardware
wallet or an encrypted keystore, and do not give the agent your password.

An agent that can run shell commands (Claude Code, Codex, Gemini CLI, OpenCode, …) is local software
running as you, and nothing running as you can be fully protected from it: it can replace the uvsign
binary, rewrite its files and fake its pages. uvsign removes the easy paths. Hot keys (agent key,
burners) are encrypted with a hot-key password that uvsign keeps in memory only and asks for once per
run; their records and the main address they pay back to are sealed with it, so they cannot be
rewritten without it. `--password-file` keeps the password on disk for unattended use, and `uvsign
hot-keys lock` moves keys from older versions off their password files (treat those keys as exposed).
The security-relevant settings (RPCs, server, routers, address, signer, keystore path, price limits)
must match an approval signed by your main wallet; hot keys additionally require that wallet to be the
one they are bound to. When you configure your own RPC, Chainlink prices are also read from uvsign's
built-in RPC and the two must agree within 0.5%, and a node more than two minutes behind is refused.
See [SECURITY.md](SECURITY.md#an-agent-with-a-shell) for what this does not cover. The safe setups
are ask-every-time with a hardware wallet, or budget mode, whose on-chain limits hold even if the agent
key leaks. Use burners only with amounts you can lose. Pairs without Chainlink feeds are signed only
up to `unpriced_max_usd` ($25).

The deadline check accepts a deadline up to 60 seconds in the past (clock tolerance) and at most
10 minutes ahead.

uvsign has had internal security reviews only, no external audit. See [SECURITY.md](SECURITY.md).

## Wallet support

✓ tested, ○ should work but not tested, ? unknown, ✗ not possible.

| Wallet | Swaps | Fund a burner | Budget mode |
|---|---|---|---|
| Keystore | ✓ on anvil | ✓ on anvil | ✓ on a local test chain (anvil) with the real Delegation Framework bytecode |
| Ledger | ✓ real device, Linux and Windows | ○ | ? the Ethereum app signs EIP-7702 authorizations only for contracts Ledger allows |
| Trezor | ○ | ○ | ✗ cannot sign typed data or EIP-7702 authorizations |
| MetaMask | ✓ page flow with a stand-in EIP-6963 wallet; ○ real extension | ○ | ○ if the account is already a MetaMask smart account |
| Rabby, Rainbow, Frame | ○ | ○ | ? |
| Ambire | ○ | ○ | ✗ its EIP-7702 upgrade points to its own contract |
| Coinbase Wallet | ○ | ○ | ✗ contract wallet |
| Mobile wallets | ✗ the page only talks to extensions in the same browser | ✗ | ✗ |

Burner wallets are also tested on a real network (Windows). Budget mode is tested with a keystore on a
local test chain; with other wallets it is untested, as above. Budget mode upgrades your main account
with EIP-7702 to MetaMask's delegator code, which is a lasting change to the account.

## Development

```sh
cargo test        # chain tests need anvil (Foundry) and are skipped without it
cargo clippy --all-targets -- -D warnings
dist/public-check.sh
```

## More

- [CHANGELOG.md](CHANGELOG.md)
- [SECURITY.md](SECURITY.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [dist/README.md](dist/README.md): how releases are built and signed

## License

MIT or Apache-2.0, at your option. Third-party licences: [LICENSES.md](LICENSES.md).
