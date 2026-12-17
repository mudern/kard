# Verification

The release pipeline runs the Rust workspace tests and builds both clients on
Linux x86-64, Apple Silicon, Intel macOS, and Windows x86-64. It also checks
formatting, runs Clippy, and compiles the Worker for
`wasm32-unknown-unknown`. Tagged builds attach the four client archives and a
SHA-256 manifest to a GitHub Release draft.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --locked -p kard-relay --target wasm32-unknown-unknown
```

The core tests cover deterministic v1 test vectors and comparisons with
upstream X-Wing and Ed25519 test vectors. The relay tests include WebSocket
loopback connections, routing, authentication, and rate limiting. Test
vectors contain deterministic test identities only.

## Terminal integration tests

Build the clients in release mode and follow the tool setup in
[Run a relay](../README.md#run-a-relay). On Linux, run:

```sh
cargo build --release --locked -p kard-cli -p kard-tui
python3 scripts/local-e2e.py --token
python3 scripts/tui-e2e.py --token
```

The scripts launch a local Worker and create disposable identities. The TUI
script runs real clients in pseudo-terminals and checks the screen as well as
the data exchanged. Coverage includes direct and group messages, forward
status, configuration reload, Unicode wrapping, reconnection, and terminal
restoration. Set `WASM_OPT_BIN` if the local Worker build needs an existing
wasm-opt binary.

These checks describe tested behavior. An independent security audit and
load testing are separate work.
