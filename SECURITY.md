# Security

uvsign signs transactions, so we treat bugs in it seriously.

## Reporting

Please report privately, not in a public issue:

- GitHub: [report a vulnerability](https://github.com/uvstarr97/uvsign/security/advisories/new) (private)
- X: direct message to [@uvstack](https://x.com/uvstack)

Say what you found and how to reproduce it. We will answer within a few days, keep you posted while we
fix it, and credit you in the changelog if you want.

## Scope

In scope:

- anything that gets uvsign to sign or send a transaction the checks should have refused, or that the
  user did not approve;
- ways for an agent or a web page to approve, or to read the confirm page's tokens;
- a burner or agent key signing outside its rules;
- budget limits on Base signed without a valid spend cap and price floor, or with caps, feeds,
  tolerance or recipients other than the documented rules allow;
- leaks of key material, passwords or the confirm token (logs, tool output, files with loose permissions);
- network connections other than the configured uvmcp URL and RPC, or Tor mode leaking outside Tor.

Out of scope:

- the hosted uvmcp server and UvRouter (report those through the same channels, but they are not this code);
- attacks that already need code execution as the user, beyond what the README's trust model describes;
- bad prices on pairs without a Chainlink feed, which the README documents as a known limit.
