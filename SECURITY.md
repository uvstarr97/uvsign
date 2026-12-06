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
