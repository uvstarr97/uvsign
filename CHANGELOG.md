# Changelog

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
