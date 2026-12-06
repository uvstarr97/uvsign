# Contributing

## Proposals

Changes start as an issue with the **Improvement proposal** form. After discussion the maintainer
accepts or declines it. Bugs use the bug report form. Security vulnerabilities go only through the
private channel in [SECURITY.md](SECURITY.md).

## Pull requests

A pull request references an accepted proposal or a bug. Before submitting:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
dist/public-check.sh
```

Keep comments minimal: only what the code cannot say. A change to what uvsign checks or signs needs a
regression test.

## License

uvsign is dual-licensed under MIT or Apache-2.0. Contributions are accepted under the same terms.
