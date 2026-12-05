# Changelog

## 0.2.0 (2026-12-04)

Signing goes live on Base.

After the 2026-12-04 audit (H1, M1, L2, L3):

- uvsign prices every swap itself: its own on-chain quote (`src/route.rs`, the same route search uvmcp
  uses, over UvRouter's venues and WETH/USDC/cbBTC hops, read from the DEXes' quoters on your RPC),
  and Chainlink where both tokens have feeds. A minimum output more than `price_tolerance_bps` below
  either is refused (`BELOW_QUOTE`, `BELOW_PRICE_FLOOR`). The default tolerance is now 1% (was 3%);
  at most 3% is used.
- Nothing prices the swap (no feed, no route): your own wallet signs it only if it is worth at most
  `unpriced_max_usd` (default $25), else `NO_PRICE_REFERENCE`.
- Through the built-in UvRouter a route may pass only through WETH, USDC or cbBTC on Base (`HOP_TOKEN`).
- Approvals of 2^128 base units or more are refused (`APPROVAL_UNBOUNDED`), and one above your balance
  is flagged on the page.
- The fee uvsign signs is capped at 0.3%, as the site states (UvRouter allows 0.5%).
- `uvsign verify` reads your RPC and runs the same checks as signing (chain id, code hashes, price);
  it exits 1 when anything cannot be checked.

After the recheck (R1, R3):

- The own quote fails closed. Only pools that exist and hold liquidity are quoted, each quote in its own
  `eth_call` with its own gas (6M), so an empty or heavy pool can no longer starve the others. If a pool's
  quote fails while that pool holds more of the output token than the best answer, there is no reference
  (as when no route exists), and `uvsign verify` shows no own-quote check.
- Burner and agent keys refuse pairs without Chainlink feeds before any own quote, unless created with
  `--allow-unpriced` (agents: unpriced allowed), as the README says. 0.2.0 before this fix signed them.

After recheck #2 (R4), the launch policy:

- Only Chainlink authorizes. A pair without feeds for both tokens (or with a feed that cannot be used now)
  is signed only up to `unpriced_max_usd` ($25), valued at the sell token's feed, for every key, your own
  wallet included. Above it, refused (`NO_PRICE_REFERENCE`), unless your own wallet's request carries
  `allowUnpriced` for that one swap; the page then warns in capitals.
- uvsign's own on-chain quote is advisory ("own quote (advisory)" on the page): it refuses a minimum output
  below it (`BELOW_QUOTE`), never approves one.
- The route search quotes every pool that holds any of the output token, in range or not (R4), and gives
  no own quote when Uniswap V4 (not searched) holds the token.

- UvRouter 1.2.0 on Base is built in: `0x0Dc5Cf7AeD22AC4D0D03eC4f28227A1BCC571261`, with its code hash.
  uvsign checks the code at that address before it signs any swap or approval to it (`ROUTER_MISMATCH`).
  A router in the config's `[routers]` table never replaces a built-in one. BNB Chain stays off.
- Budget mode on Base requires UvRouter's two caveat enforcers, both pinned by address and code hash and
  checked with the Delegation Framework before limits or a redemption are signed:
  - UvSpendCapEnforcer (`0x6C805c7A51e975b7dBE5eAacEb51Bd3192334b6D`): exactly one top-level cap caveat,
    for the pinned UvRouter, 1 to 16 tokens, no duplicates, each cap above zero, and exactly the tokens
    the agent may sell (`LIMITS_CAP`). Each budget approval must equal its token's cap
    (`LIMITS_BUDGET_NOT_CAP`). The page shows each cap and what is left of it, read from the enforcer's
    `spent()` for the pinned DelegationManager.
  - UvPriceFloorEnforcer (`0x98ac73737236Ccf0ED7fFcc9cc351e784E5D8cE5`): exactly one top-level floor
    caveat, for the pinned UvRouter, a tolerance of at most 3%, only pinned Chainlink feeds with at most
    their pinned maximum age, every token sold or bought listed, and output to you only (`LIMITS_FLOOR`).
    The page shows the floor.
- The agent's redemptions on Base read what the delegation has already sold and are refused before
  signing when the swap would go past the cap (`OVER_CAP`); the result shows the cap left.
- On Base the stated most-you-can-lose is about cap × (tolerance + the gap between the Chainlink price
  and the market), not the whole budget. Chains without the enforcers keep the old shape and wording.
- `CONTRACT_MISMATCH` now also covers UvRouter and the enforcers.

## 0.1.0 beta (2026-11-27)

First release. Source only; signing stays off until the UvRouter addresses ship with the public release.

- Local MCP server that passes uvmcp's tools through and adds `sign_and_send`, `sign_limits`,
  `confirm_status`, `wallet_info` and `burner_close`.
- Independent decode and checks of UvRouter swaps and approvals before anything is signed.
- Confirm page on 127.0.0.1 for keystore, Ledger, Trezor and browser wallets (EIP-6963).
- Budget mode: an agent key limited on chain by MetaMask's Delegation Framework, with the framework's
  code hashes pinned per chain.
- Burner mode: a funded hot key that may only swap to itself, approve UvRouter and send back to its funder.
- Chainlink price floor for swaps, with the L2 sequencer check on Base.
- `--tor`, `verify`, `status`, `setup` and a first-run wizard.

Fixes from the pre-release internal review (2026-11-27), each with a regression test in `tests/audit.rs`:

- Budget mode reads the UvRouter allowance of every budgeted token, requires its budget approval, refuses
  when an allowance is already above the budget, and refuses main-wallet approvals that would raise a
  live budget.
- A burner's key is never deleted once its funding may have been sent; unconfirmed funding is
  reconciled later.
- Priority fee and base fee are capped per chain, every page shows the maximum network fee, and agent
  keys and burners have a per-transaction fee cap.
- The agent no longer receives the confirm page's address; a second visit to the page is warned and
  cannot act; wallet results are checked on chain; one confirmation at a time.
- An unusable Chainlink feed is told apart from a missing one and always refused for agent keys and
  burners.
- Remote tools are listed as `uvmcp_*` with plain names and clipped descriptions, and their answers are
  labelled untrusted, with uvsign's own field names renamed.
- A zero approval is accepted only as a verifiable ERC-20 revoke.
- Request checks are worded as matching the agent's stated request.
- Delegations are stored and looked up by chain and hash.
- The browser is opened through a 0600 launcher file, not a URL on the command line.
- Burners track every token a swap can leave behind; `burner sweep` returns any token.
- The config file is written 0600 and the home directory 0700.
- Tor mode refuses a browser wallet and `socks5://`.
- Pages show whether the router address is built in or from the config.

From the recheck:

- A revoke of agent limits only removes the local record (and its approval guard) after a receipt with
  status 1 and `disabledDelegations(hash)` true on chain; until then it stays, marked pending, and is
  checked again on each run. The agent's gas for a revoke is ignored.
- Links in remote text are replaced with "[link removed by uvsign]"; uvsign never asks you to open a link.
- Delegation files from before chain-keyed storage are ignored for everything.
