# Security

## Reporting

Please report privately, not in a public issue:

- GitHub: [report a vulnerability](https://github.com/uvstarr97/uvsign/security/advisories/new)
- X: direct message to [@uvstack](https://x.com/uvstack)

Include what you found and how to reproduce it. You will get an answer within a few days, updates
while it is fixed, and credit in the changelog if you want it.

## Scope

In scope:

- anything that gets uvsign to sign or send a transaction its checks should refuse, or that the user
  did not approve;
- ways for an agent or a web page to approve, or to read the confirm page's tokens;
- a burner or agent key signing outside its rules;
- budget limits on Base signed without a valid spend cap and price floor, or outside the documented rules;
- leaks of key material, passwords or the confirm token (logs, tool output, loose file permissions);
- network connections other than the configured uvmcp URL, RPC and release check, or Tor mode leaking
  outside Tor;
- the release signature, installers and `uvsign update`.

Out of scope:

- the hosted uvmcp server and UvRouter (report them through the same channels);
- attacks that already need code execution as the user;
- bad prices on pairs without a Chainlink feed, a documented limit.

## What uvsign protects against

uvsign decodes and checks every transaction locally against pinned contracts, Chainlink prices and
the stated request, and a person approves on a local page or device. Budget and burner keys are limited
by uvsign and, for budgets on Base, by on-chain enforcers.

It does not protect against a compromised machine: malware running as your user or as administrator
can read hot keys and interfere with what you approve. Your main key is safe only in a hardware wallet
or behind a keystore password the agent does not know.

## An agent with a shell

An agent that can run commands runs as you, so it is local software in the sense above. It can replace
the uvsign binary, change its environment and read or rewrite every file in the uvsign home. uvsign
raises the bar without claiming more:

- **Hot keys.** New agent and burner keys have no password file. Their hot-key password is typed once
  per run on the confirm page (or in the terminal) and kept in memory, and the keystores use scrypt
  with n = 2^18. Use a password of its own; uvsign refuses your main keystore's. Main keystores
  that uvsign creates use the same cost; `uvsign keystore strengthen` re-encrypts an older one. `--password-file`
  is an explicit opt-in, and pages that give such a key power warn about it. Keys from 0.2.4 and older
  had their password in a file: `uvsign hot-keys lock` moves them off it, but treat them as exposed.
  Close old burners, use a new agent key (the command offers one), sign new limits and revoke the old
  ones. The OS keychains were considered: Windows DPAPI and Credential Manager and the Linux Secret
  Service hand secrets to any process of the same user, so they would not help.
- **Records.** The hot keys are bound to your main address. The first binding needs the hot-key
  password at a terminal and a signature by that main wallet on the confirm page. Moving it to another
  address also needs a typed confirmation and a signature by the wallet it is bound to now, which an
  agent that only edits config.toml cannot give. The binding and every burner record carry HMACs under
  a key derived from the hot-key password: one over everything a swap depends on (funder, expiry,
  chain, unpriced swaps), one over where funds go back to. A burner swaps only if the first verifies
  and the record belongs to its key, the configured address is the bound one, and that address's
  wallet approved the settings; it closes or sweeps only if the second verifies, and only to the bound
  address. `uvsign hot-keys lock` seals records only when it migrates a home from 0.2.4 whose password
  files really open their keys; it never re-seals an edited record. A missing or modified binding
  file is reported as tampering and cannot be moved.
- **Recovery.** If the binding file was modified, or the wallet the hot keys are bound to is lost,
  start over with new hot keys: move the uvsign home aside, run uvsign again, and fund new burners.
  Old burner keystores are standard keystore files encrypted with your hot-key password; import them
  into another wallet (for example `cast wallet import`) to move what they hold.
- **Settings.** The approval is a message your main wallet signs over a fingerprint of the settings.
  A forged or rewritten approval does not verify. A config that names another address can be
  "approved" by that address's key, but then your wallet signs nothing and the hot keys refuse, as
  they are bound to your address. A first or changed approval lists every unusual value as a warning.
  Not covered: restoring an older set of settings you approved before, and likewise restoring an
  older binding file with its records, which can only send burner funds to a main address you bound
  earlier.
- **Prices.** With your own RPC, Chainlink answers and the chain id are cross-checked against uvsign's
  built-in RPC; the feed addresses are pinned in the binary. A lying RPC is refused unless both lie the
  same way; within the 0.5% tolerance the stricter price is used.
- **Pages.** Any program running as you can fake a confirm page, read the launcher file that opens it
  (deleted as soon as the page loads), or open the page first. The page and the agent's answer show the
  same request id, which helps against other programs but not against the agent that asked for the
  signature: it can read the launcher and relay the id itself. A page you did not expect, or one that
  asks for a password out of turn, is a reason to stop. Only a hardware wallet's screen cannot be
  faked this way.
- **Memory.** On Linux uvsign marks every run non-dumpable, so other processes of yours cannot read
  the password or keys from its memory; on macOS it denies debugger attachment. On Windows any process
  of the same user can read uvsign's memory, so there the in-memory password does not stop an agent
  that reads process memory.

Use `--password-file` and burners from before 0.2.5 only with amounts you can lose. Recommended:
ask-every-time with a hardware wallet, or budget mode, whose on-chain limits hold even if the agent
key leaks. Burners only with small amounts.

uvsign has had internal security reviews only. It has not been externally audited.

## Verifying releases

Releases are signed with an OpenSSH Ed25519 key held by the maintainer, never in CI. Fingerprint:

```
SHA256:OWyR9MpbxVXL5Zzz0BYlKZbpz3SqV4m8pwBSQEdkWco
```

The full key is in the [README](README.md#release-key). To verify:

```sh
echo 'uvsign-release namespaces="uvsign-release" <key from the README>' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I uvsign-release -n uvsign-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```
