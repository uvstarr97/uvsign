# uvsign

uvsign is a local signer for [uvmcp](https://uvstack.xyz/mcp/), a hosted MCP server that gives AI agents
swap and wallet tools. uvmcp only ever returns unsigned transactions. MCP clients such as Claude Desktop,
Claude Code and Cursor cannot sign, and you should not hand an agent your key, so something on your own
machine has to sign. That is uvsign.

It runs as a local MCP server next to your agent. It passes uvmcp's tools through, and it adds a
`sign_and_send` tool that decodes each transaction on your machine and checks it against what you asked
for. Only then does it ask you to approve, in your browser wallet, on a Ledger or Trezor, or with a
keystore password. The key stays on your computer.

uvsign makes no network connections except to the uvmcp URL and the chain RPC you configure. It has no
telemetry and writes no logs.

## What a review looks like

```
$ uvsign verify swap.json --router 0x5c0f…8b7C --from 0x8ba1…BA72 --sell 0x8335…2913 --amount 25000000 --buy native
╭─ Transaction 2 of 2 ────────────────────────────────────────────────────╮
│ Chain             Base (8453)                                           │
│ Action            Swap through UvRouter                                 │
│ You send          25 USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)  │
│ You get at least  0.006612 ETH                                          │
│ Recipient         0x8ba1f109551bD432803012645Ac136ddd64DBA72 (you)      │
│ Fee               0.10%                                                 │
│ Router            0x5c0f2b7d1e3a4B9C8D7E6F5a4b3C2D1E0F9a8b7C (pinned ✓) │
│ Router pin        from config.toml                                      │
│ Route             USDC → WETH                                           │
│ Deadline          2026-11-27 18:28 UTC                                  │
│                                                                         │
│ ✓ chain id matches                                                      │
│ ✓ calls the pinned UvRouter                                             │
│ ✓ canonical ABI encoding                                                │
│ ✓ recipient is you                                                      │
│ ✓ sell token and amount match the agent's stated request                │
│ ✓ buy token matches the agent's stated request                          │
│ ✓ minimum output set                                                    │
│ ✓ no native coin sent                                                   │
│ ✓ fee within 0.3%                                                       │
│ ✓ deadline within 10 minutes                                            │
│ ✓ no approval to unknown spenders                                       │
╰─────────────────────────────────────────────────────────────────────────╯
```

The confirm page in your browser shows the same summary. When a check fails, you get one fixed sentence:

```
╭─ Transaction 1 of 1 ────────────────────────────────────────╮
│ ✗ not signed: the swap's output does not go to your address │
│   RECIPIENT                                                 │
╰─────────────────────────────────────────────────────────────╯
```

## Install

From source, with Rust installed (the toolchain version is pinned in `rust-toolchain.toml`):

```sh
cargo install --locked --git https://github.com/uvstarr97/uvsign
```

Or from a clone:

```sh
git clone https://github.com/uvstarr97/uvsign && cd uvsign
cargo install --locked --path .                          # with Ledger support
cargo install --locked --path . --features trezor        # with Ledger and Trezor
cargo install --locked --path . --no-default-features    # no hardware wallets
```

Ledger support on Linux needs the libudev headers (`libudev-dev` on Debian and Ubuntu, `systemd-devel`
on Fedora).

### Checking a build

There are no binary releases yet; build from source. To check that a build matches this source,
rebuild it in the official Rust image for the pinned toolchain and compare hashes. Paths are remapped
so the build directory does not end up in the binary:

```sh
git checkout v0.2.0
podman run --rm -v "$PWD":/src:ro,z -w /build docker.io/library/rust:1.97.1-slim-bookworm sh -euc '
  apt-get update -qq && apt-get install -y -qq libudev-dev pkg-config >/dev/null
  cp -r /src/. /build
  RUSTFLAGS="--remap-path-prefix=/build=. --remap-path-prefix=/usr/local/cargo=cargo" \
    cargo build --release --locked
  sha256sum target/release/uvsign'
```

Binary releases will come with `SHA256SUMS` from the public release on. Docker works the same way as
podman here.

## Setup

Run `uvsign` with no arguments the first time:

```
$ uvsign
╭─ uvsign ────────────────────────────────────────────────────────────────╮
│ The local signer for uvmcp.                                             │
│ Your agent builds swaps with uvmcp; uvsign checks each one here and you │
│ approve it.                                                             │
│ Your key never leaves this computer.                                    │
╰─────────────────────────────────────────────────────────────────────────╯

? What should your agent be able to do?
  1. Ask me every time  you approve each transaction
  2. Burner wallet      a small funded hot wallet the agent uses alone; most you can lose = what you fund
  3. Budget             the agent swaps from your wallet within on-chain limits; most you can lose = the budget
  choose 1-3 › 1
? How do you sign?
  1. Browser wallet  MetaMask, Rabby, Coinbase Wallet, … through a local page
  2. Ledger          the device screen confirms
  3. Trezor          not in this build (cargo install --features trezor)
  4. Keystore file   an encrypted key on this computer; password per signature
  choose 1-4 › 1
? Your wallet address 0x… › 0x8ba1f109551bD432803012645Ac136ddd64DBA72
✓ Main wallet 0x8ba1f109551bD432803012645Ac136ddd64DBA72

? Route everything through Tor? (needs Tor running on 127.0.0.1:9050) (y/N) › n
✓ Saved /home/you/.config/uvsign/config.toml

? Which app runs your agent?
  1. Claude Desktop  not found
  2. Claude Code     found
  3. Cursor          found
  4. Skip            print the config with uvsign setup later
  choose 1-4 › 3

  /home/you/.cursor/mcp.json
  + {
  +   "uvsign": {
  +     "args": [
  +       "serve"
  +     ],
  +     "command": "/home/you/.cargo/bin/uvsign"
  +   }
  + }
? Write this change? (Y/n) › y
  backup: /home/you/.cursor/mcp.json.bak-1795802058
✓ wrote /home/you/.cursor/mcp.json

╭─ ready ──────────────────────────────────────────────────────────────╮
│ ✓ You're ready.                                                      │
│                                                                      │
│ Restart Cursor, then try:                                            │
│   "Swap 10 USDC for ETH on Base with uvmcp and send it with uvsign." │
│                                                                      │
│ uvsign status    check the connection, chains and wallets            │
│ uvsign setup     print the client config again                       │
╰──────────────────────────────────────────────────────────────────────╯
```

`uvsign setup` prints the config entry for each client instead of writing it. For Claude Code it is
`claude mcp add --scope user uvsign -- /path/to/uvsign serve`. `uvsign status` checks the connection, the
RPCs and your keys:

```
$ uvsign status
✗ uvmcp      https://mcp.uvstack.xyz/mcp · not reachable (local tools still work)
✓ Base       · rpc ok · router 0x0Dc5…1261 pinned ✓
✗ BNB Chain  · rpc ok · router not set: every swap is refused
✓ Signer     browser · 0x8ba1f109551bD432803012645Ac136ddd64DBA72
✓ Agent key  0xbB642df72ABC894EF0DbE406d1b617194FA1B35c · 0 active budget(s)
  No open burners.
```

Output is plain when it goes to a pipe or `NO_COLOR` is set, and `--json` works for `status`, `setup`,
`verify` and `burner`.

The config lives in `~/.config/uvsign/config.toml`, or in `$UVSIGN_HOME`:

```toml
server_url = "https://mcp.uvstack.xyz/mcp"
# ref = "yourcode"            # kept on the URL as ?ref=yourcode
signer = "browser"            # browser, ledger, trezor or keystore
address = "0x…"               # your main wallet; every signer is checked against it
# keystore = "/home/you/.config/uvsign/keystore.json"
# hd_index = 0                # Ledger Live / Trezor account index
confirm_timeout_secs = 300
price_tolerance_bps = 100     # how far below Chainlink and uvsign's own quote a minimum output may be (max 300)
unpriced_max_usd = 25.0       # a pair without Chainlink feeds is signed only up to this, by any key

[rpc]                         # optional; public endpoints otherwise
"8453" = "https://mainnet.base.org"
"56" = "https://bsc-dataseed.bnbchain.org"
```

## How signing works

uvmcp's tools appear to the agent as `uvmcp_*` (only plain lowercase names are passed on, and their
descriptions are shortened). Their answers come back wrapped and labelled as untrusted data, with any
field that could pass for one of uvsign's own (`status`, `id`, `txHash`, `confirm_url`, `next`)
renamed. Links in remote text are replaced with "[link removed by uvsign]".

uvsign never asks you to open a link from the chat. Its approval page opens by itself; if an agent or a
message gives you a link to "approve", do not open it.

The agent builds a swap with `uvmcp_swap_build`, then passes each transaction to `sign_and_send` along
with the request it was given (what to sell, how much, what to buy). uvsign checks it. If you have to
approve, the tool answers right away with `pending` and an id, and uvsign opens the confirm page for
you. The agent never sees the page's address. It polls `confirm_status` until the answer is `approved`
(with the transaction hash), `rejected`, `expired` or `failed`. MCP clients time out long tool calls,
which is why nothing waits for you inside a single call. Only one confirmation can be open at a time.

The request comes from the agent, so the page says so: "matches the agent's stated request". What you
should check is the summary itself, which is decoded from the transaction.

These are the checks, all done locally:

| Check | Refused when |
|---|---|
| Chain | the transaction's chain id is not the requested one, or the RPC is on another chain |
| Contract | `to` is not the UvRouter address pinned in uvsign for that chain, or (on Base) the code at that address is not the verified UvRouter |
| Encoding | the calldata is not a canonical `swapWithAllowance` or `swapNative` call; it must re-encode to the same bytes |
| Recipient | the output does not go to you (for a burner, to the burner) |
| Sell side | the token or amount differs from your request |
| Buy side | another output token; a minimum output of zero, below your own minimum, or below the Chainlink value minus the tolerance |
| Value | the native coin sent does not match exactly |
| Approvals | the spender is not the pinned UvRouter; the amount is more than you sell; the token is in a live agent budget |
| Revokes | a zero approval is accepted only on a contract with an ERC-20 `allowance()` that is nonzero for that spender |
| Limits | fee above 0.3%, a hop token other than WETH/USDC/cbBTC (Base), an approval of 2^128 or more, an empty or long route, a deadline in the past or more than 10 minutes out, gas above 3M |
| Network fee | the base fee is above the chain's cap; the RPC's priority fee is cut to the chain's cap; an agent key or burner would pay more than its per-transaction cap |

A refusal never contains text from the server, the chain or a revert. Such text could be written to
steer the agent, so uvsign only uses its own fixed sentences.

The Chainlink floor applies when both tokens have a feed: on Base ETH, USDC and cbBTC, on BNB Chain
USDT, USDC, BTCB and ETH (the BNB Chain feeds are not vetted yet, see Status). A feed is used only if
its `description()` matches, its answer is recent, and on Base the L2 sequencer has been up for at least
an hour. When a pair has feeds but they cannot be used right now, an agent key or burner refuses the
swap, even if unpriced swaps are allowed; the confirm page for your own wallet says the price could not
be checked.

Every page shows the most the network fee can be, and the router's address with where it came from
(built in, or your config file).

## Approving

The confirm page runs on 127.0.0.1, on a random port and a random one-time path. It shows uvsign's own
summary of the decoded transaction and nothing from the server or the agent. It loads nothing from
the network: the Content-Security-Policy is `default-src 'none'` and all code is inline. Only the first
visit gets a session. A later visit is told the page is already open elsewhere and that, if that was not
you, you should reject on your device or in your wallet. Every button needs the page's session and form
token. Nothing is approved by default; an unanswered page expires after five minutes.

uvsign opens the page through a small file in its own directory (readable only by you) that redirects
to it, because command lines can be read by other users on the same machine. Without a browser it prints
that file's path to stderr.

With a browser wallet, the page lists the wallets your browser offers (EIP-6963). You pick one and press
Approve. The connected account must be your configured address. The page switches the wallet to the
right chain and asks it to send exactly the checked transaction, or to sign typed data for spending
limits. The wallet's own popup is where you confirm. Afterwards uvsign looks the transaction up on chain:
a hash it cannot find, or a transaction that differs from the checked one, is reported as a failure.

With a Ledger or Trezor you press Approve on the page and then confirm on the device. With a keystore
you type the password on the page; you get three tries.

### Wallet support

✓ tested, ○ should work but not tested, ? unknown, ✗ not possible.

| Wallet | Swaps | Fund a burner | Budget mode |
|---|---|---|---|
| Keystore | ✓ on anvil, through the page | ✓ on anvil | ✓ on anvil with the real Delegation Framework bytecode |
| Ledger | ○ | ○ | ? the Ethereum app signs EIP-7702 authorizations only for contracts Ledger allows |
| Trezor | ○ (builds) | ○ | ✗ the Trezor signer cannot sign typed data or 7702 authorizations |
| MetaMask | ✓ page flow with a stand-in EIP-6963 wallet in Chromium; ○ real extension | ○ | ○ if the account is already a MetaMask smart account |
| Rabby, Rainbow, Frame | ○ | ○ | ? |
| Ambire | ○ | ○ | ✗ its 7702 upgrade points to Ambire's own contract |
| Coinbase Wallet | ○ | ○ | ✗ the smart wallet is a contract wallet |
| Mobile wallets | ✗ the page only talks to extensions in the same browser | ✗ | ✗ |

Budget mode needs an ordinary account that is, or can be, upgraded with EIP-7702 to MetaMask's
EIP7702StatelessDeleGator. uvsign can do that upgrade for a keystore or a Ledger. A browser wallet must
already be upgraded, and uvsign checks the account's code before it goes on.

## Letting the agent act alone

There are two ways. In both, what you can lose is capped and you choose the cap.

### Budget mode

```sh
uvsign agent-key new
```

creates a separate key for the agent. Send it a little native coin for gas. The agent asks uvmcp for
spending limits with `uvmcp_limits_build` and passes the answer to `sign_limits`. uvsign reads the
limits back from the delegation itself and refuses anything outside one shape: calls to UvRouter's
`swapWithAllowance` only, no native coin, a single pool, output to you, an expiry within 90 days, a
limited number of swaps. Before signing it also checks that the Delegation Framework contracts on that
chain are the expected code. You approve on the page and sign with your main wallet.

On Base every budget also carries two UvRouter enforcers, and uvsign refuses a budget without exactly
one of each:

- a spend cap (UvSpendCapEnforcer): the total the agent may sell of each token over the life of the
  limits. It must list exactly the tokens the agent may sell, at most 16, each with a cap above zero,
  and each budget approval must equal its token's cap. The page shows each cap and what is left of it,
  read on chain.
- a price floor (UvPriceFloorEnforcer): each swap's minimum output must be worth at least the input
  less the tolerance at Chainlink prices. uvsign accepts a tolerance of at most 3%, only the pinned
  Chainlink feeds (ETH, USDC and cbBTC on Base) with their pinned maximum age, every token the agent
  may sell or buy listed, and output to you only.

Both contracts, and UvRouter itself, are checked against pinned code hashes before uvsign signs limits
or a redemption.

The budget is your ERC-20 allowance to UvRouter for each token the agent may sell, because that is what
UvRouter can take. So uvsign reads your current allowance for each of those tokens and shows it. Every
such token needs its budget approval in the request, and if an allowance is already above the budget
(an old unlimited approval, say), uvsign refuses until you lower or revoke it. After the approvals it
reads the allowances again before it signs. While the limits are live, uvsign refuses any approval of
those tokens to UvRouter from your main wallet, because that would raise what the agent can spend.
Other apps do not know about the limits, so do not approve those tokens to UvRouter elsewhere; revoke
the limits first.

From then on `sign_and_send` signs the agent's redemptions without asking you, as long as each one uses
a delegation you signed, passes the checks above, and sends the output to you. On Base it also reads how
much the agent has already sold under the delegation and refuses a swap that would go past the cap.
MetaMask's audited Delegation Framework contracts enforce the limits on chain.

On Base, with the cap and the floor, a stolen or tricked agent key can lose about cap × (tolerance + the
gap between the Chainlink price and the market price), not the whole cap.

On chains without these enforcers, the budget is the most you can lose. A stolen or tricked agent key can lose all of it through a swap at
a bad price, because the agent chooses the minimum output and nothing on chain checks the price. uvsign
refuses redemptions below the Chainlink floor, and refuses pairs without a feed unless you allowed them
when you created the key (`uvsign agent-key new --allow-unpriced`, or `uvsign agent-key unpriced on`);
even then only up to `unpriced_max_usd` ($25) per swap. A
stolen key does not go through uvsign, though. The agent key's own network fee per transaction is capped
too.

### Burner mode

```sh
uvsign burner new --fund 50 USDC --expires 24h [--gas 0.002] [--chain 8453] [--allow-unpriced]
```

creates a fresh key and moves the tokens plus a little native coin for gas into it from your main
wallet. For a token that takes two transactions, which you approve together. The page states what it
moves, that you can lose up to that amount, when the burner expires, and the most the network fee can
be. If you reject the page, the key is deleted. Once funding may have been sent, the key is always kept:
if uvsign cannot see the funding arrive, the burner is listed as not funded yet, checked again whenever
uvsign runs, and can be closed like any other.

The burner key may only swap through the pinned UvRouter with the output going to itself, approve the
pinned UvRouter, and send funds back to the address that funded it. Everything else is refused,
including transfers to anyone else, other contracts, permits and EIP-7702. A swap must also clear the
Chainlink floor; pairs without feeds are refused unless the burner was created with `--allow-unpriced`,
and even then only up to `unpriced_max_usd` ($25) per swap.

**Pairs without Chainlink feeds.** Only Chainlink authorizes a swap. A pair where either token lacks a
feed (on Base: anything but ETH/WETH, USDC and cbBTC) is signed only up to `unpriced_max_usd` ($25),
valued at the sell token's feed (a sell token without a feed: refused), whichever key signs. uvsign's own
on-chain quote is shown as advisory: it can refuse a minimum output below it, never approve a swap. Your
own wallet may go above the limit for one swap: the agent passes `allowUnpriced` with that request, and
the page warns you in capitals. Approve it only if you asked for it and checked the minimum output.
Its network fee per transaction is capped.

```
$ uvsign burner list
╭─ burner 0x7a1D3c9e2B5F4a6c8E0D1F3b5a7c9E1D3f5b7A9c ────────╮
│ Chain     Base                                             │
│ Funder    0x8ba1f109551bD432803012645Ac136ddd64DBA72 (you) │
│ Balances  0 ETH, 0 USDC                                    │
│ Expires   2026-11-28 12:46 UTC (in 19h 11m)                │
│ Funded    50 USDC + 0.002 ETH                              │
╰────────────────────────────────────────────────────────────╯
```

`uvsign burner close` sends every token the burner was funded with or touched in a swap (including
intermediate tokens and the input, in case of a refund), then the leftover native coin, back to the
funder and lists what came back. `uvsign burner sweep <token>` sends back any other token that ended up
there. A burner past its expiry is closed the next time uvsign runs, and every minute while it serves
your agent. A few cents of native coin stay behind for gas.

### Which to pick

| | Budget | Burner |
|---|---|---|
| Funds sit in | your main wallet | a separate hot wallet |
| Limits enforced by | contracts on chain, and uvsign | uvsign only |
| Chains | where UvRouter and uvmcp's limits run (Base today) | any chain uvmcp swaps on |
| Setup | an EIP-7702 upgrade, approvals, one signature | one funding approval |
| Most you can lose | on Base about cap × (tolerance + oracle gap); elsewhere the budget | the funded amount |

A budget keeps the funds in your wallet behind on-chain limits. A burner is simpler and fully separate
from your wallet, but it is a hot key holding the funds, and anyone who gets that key file gets them.

## Tor

With `--tor`, uvsign sends both the uvmcp traffic and the RPC calls through a local Tor SOCKS proxy.
Names are resolved through Tor as well (`socks5h`).

1. Install and start Tor, for example `sudo apt install tor` or `brew install tor && brew services start tor`.
   It listens on 127.0.0.1:9050. Tor Browser uses 9150; set `tor_proxy = "socks5h://127.0.0.1:9150"`
   in that case.
2. Set `onion_url` in the config to uvmcp's onion address:
   `http://2eenvkcyb2j2hdlkyicleim4l3lln3dsqlqq3yarvkdrb3prnrwhbcyd.onion/mcp`.
3. Use `serve --tor` in your MCP client's config. The setup does this if you answer yes to Tor.

uvsign does not start in Tor mode if the proxy is unreachable, is not a `socks5h://` URL, or no onion
address is set, and it never falls back to a direct connection. A browser wallet sends transactions
through its own connection, outside Tor, so Tor mode refuses it; use a keystore, Ledger or Trezor. Some
public RPCs block Tor exit nodes; use one that does not, or your own node.

## uvsign verify

```sh
uvsign verify tx.json --from 0xYOU [--sell TOKEN --amount N --buy TOKEN [--min-out N]]
some-command | uvsign verify -
```

decodes one transaction, or every transaction in a `swap_build` answer, and runs the same checks as
signing: the decode and policy checks, then on your RPC the chain id, UvRouter's code hash, Chainlink and
uvsign's own on-chain quote. It signs nothing. The exit code is 1 if anything would be refused or could
not be checked.

## Trust model

You rely on uvmcp to find a good route. You do not rely on it for the price: uvsign quotes the same
pools itself on your RPC and checks Chainlink where both tokens have feeds, and refuses a minimum
output more than 1% below either. Pool prices can still be pushed by someone who controls a thin
pool; where nothing prices a swap, your wallet signs it only below $25. You also rely on uvmcp being
up, and on its privacy policy; use `--tor` if you do not want it to see your IP address.

You do not rely on uvmcp for your key, which it never sees, or for knowing what a transaction does,
which uvsign works out on your machine from the public UvRouter ABI and the addresses pinned in its
source. Nothing uvmcp sends is shown on the confirm page or used in a refusal.

You do rely on uvsign and on your computer. An agent cannot approve on the page, because approving
takes your password, a button on your hardware wallet, or your browser wallet's popup. An agent that
can run commands as your user (Claude Code can) could in principle read uvsign's memory or your
keystore file, but it would still need your password to decrypt the keystore, and a hardware wallet's
key never leaves the device. Do not give the agent your keystore password.

The agent key and burner keys are encrypted, but their passwords sit next to them in files only your user
can read, because the agent has to use them without you. Treat them as hot keys.

Check the router addresses in `src/chains.rs` against the published list before you rely on a release.

## Security

Keys are decrypted only to sign, held in memory that is wiped when dropped, and never logged or returned
by a tool. Key files, the config file and its directory are readable only by your user. Dependencies are pinned in
`Cargo.lock`, `LICENSES.md` lists their licences (all permissive), and `deny.toml` is set up for
`cargo deny check`. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Status

v0.2.0 signs on Base. UvRouter 1.2.0 (`0x0Dc5Cf7AeD22AC4D0D03eC4f28227A1BCC571261`, source verified on
Sourcify) and its two enforcers are built in with their code hashes; a router in the config's
`[routers]` table never replaces a built-in one. UvRouter's fee is capped at 0.5% in the contract, and
uvsign refuses any swap above that cap and shows the fee on every page.

BNB Chain is not live yet: its router address is zero, so every swap, approval, burner and budget there
is refused. (You can set an address in the config's `[routers]` table for testing; every page then says
the router comes from your config.)

The BNB Chain price feeds are not vetted yet: they are checked only by their on-chain description and
decimals, and BNB itself has no feed.

`cargo audit` reports RUSTSEC-2026-0387 (timing variability in crypto-bigint 0.5), which comes in through
k256 0.13, the secp256k1 library alloy uses. The fix needs alloy to move to k256 0.14. Keystore, agent
key and burner signatures are computed with it on your machine; Ledger and Trezor sign on the device.

## Development

```sh
cargo test        # the chain tests need anvil (Foundry) and are skipped without it
cargo clippy --all-targets
```

`tests/verify.rs` covers the decoder and policy checks, including malicious variants. `tests/confirm.rs`
covers the confirm page's token, session, Host and Origin checks. `tests/proxy.rs` runs the proxy against
a stub uvmcp server. `tests/audit.rs` holds one regression test per finding of the November 2026 internal review.
`tests/chain.rs` runs on anvil: burners, the price floor and sequencer check, the
keystore flow through the page, an unset router, and budget mode against the real Delegation Framework
bytecode. `tests/base.rs` covers Base: the pins, the spend cap and price floor rules, and a budget on
anvil with the deployed UvRouter and enforcer bytecode; `UVSIGN_BASE_RPC=<url> cargo test --test base live`
also checks the pins against a Base node. `wallet_page_e2e` is a manual test for a real browser.

## License

MIT or Apache-2.0, at your option.
