# kard

kard is a terminal messenger that addresses people by public key. Messages are
encrypted and signed on the sender's machine, then forwarded through a relay
to recipients who are online.

## Quick start

Build both clients with stable Rust. Keep the two binaries in the same
directory so `kard <config>` can launch `kard-tui`.

```sh
cargo build --release --locked -p kard-cli -p kard-tui
```

The binaries are in `target/release/`. Add that directory to your PATH or
invoke them by path. Release packages are built for Linux x86-64, Apple
Silicon and Intel macOS, and Windows x86-64. Windows binaries have the
`.exe` suffix. [Releases](https://github.com/mudern/kard/releases)

### Send a message

Start a [local relay](#run-a-relay) or use an existing kard relay that both
clients can reach. Generate an identity and export its public key:

```sh
kard keygen --out alice.key
kard export --key alice.key --out alice.pub
kard id --pub alice.pub
```

Bob runs the same commands with `bob` in place of `alice`. Exchange the
`.pub` files and compare full fingerprints through a trusted channel. Keep
each `.key` file on its owner's machine.

Save this as `alice.config` next to `alice.key`. Bob creates `bob.config`
using his own name and key. Use the same relay URL in both files.

```ini
name = alice
relay = ws://localhost:8787/v1/ws
key = alice.key
```

On Linux and macOS, set the config's permissions with
`chmod 600 alice.config`. On Windows, keep the config and key in a directory
whose ACL grants access only to your account.

```sh
kard alice.config
```

In Alice's client, type `:add bob.pub` and press Enter. The command saves Bob's
public key to the config and opens his conversation. Press `i`, type a
message, and press Enter. Bob can add Alice with `:add alice.pub`.

## Terminal controls

The conversation list is on the left. The selected conversation and composer
are on the right. The bottom line is for commands.

| Keys or command | Action |
| --- | --- |
| `j` / `k`, `g` / `G` | Move through conversations or jump to the first or last |
| `i`, Enter, Esc | Compose, send, or return to Normal mode with the draft intact |
| `:`, Tab | Open the command line and cycle through completions |
| `:open bob`, `:open #friends` | Jump to a person or group |
| `:add bob.pub`, `:add`, `:forget` | Import a public key, open the import dialog, or remove a contact |
| `:cc bob`, `:clearcc` | Toggle a copy to Bob or clear all copies |
| `:forward` | Select a message, then choose recipients |
| `:reload` | Reload contacts and groups after editing the config |
| `:help`, `:q` | View controls and connection details, or quit |

The header shows the current identity, relay label, and connection state.
Each message shows its author and the local time. A green check mark means
the relay reported that it forwarded the packet.

### Configuration

Paths in the config are relative to the config file. For a private relay,
add `token-file = relay.token` and put the access token on one line in that
file. The `:settings` dialog also supports SOCKS5 and HTTP CONNECT proxies.
To carry the identity in one file, use `private-key =` with the hex-encoded
bytes from `kard keygen` in place of `key =`. The config then contains the
private key in plaintext.

Group members are names from your address book. A group send encrypts a copy
for each member.

```ini
[group friends]
members = bob, carol
```

Save manual address-book edits and run `:reload`. Restart the client after a
change to its identity, relay, or proxy.

## Run a relay

The relay is a Rust Cloudflare Worker backed by a Durable Object. For local
development, install Node.js, Wrangler's locked dependencies, and the Rust
WASM build tools:

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
cd crates/kard-relay
npm ci
npx wrangler dev --local --ip 127.0.0.1 --port 8787 \
  --var KARD_ENDPOINT:ws://localhost:8787/v1/ws
```

If the wasm-opt download fails, point `WASM_OPT_BIN` at a local wasm-opt
executable. The loopback relay is useful for two clients on the same machine.

For deployment, set `KARD_ENDPOINT` in `crates/kard-relay/wrangler.toml` to the
actual `wss://…/v1/ws` URL. Clients must use that endpoint because it is part
of connection authentication. To restrict access, set
`KARD_ACCESS_TOKEN` with `npx wrangler secret put KARD_ACCESS_TOKEN`.
Deploy with `npx wrangler deploy`.

## Repository layout

| Crate | Role |
| --- | --- |
| `kard-core` | Identities, signatures, and encrypted packets |
| `kard-transport` | WebSocket transport and proxy support |
| `kard-client` | Shared client session, reconnects, and key files |
| `kard-relay` | Worker entry point and in-memory relay |
| `kard-cli` | Commands and line-oriented chat |
| `kard-tui` | Modal terminal interface |

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check --locked -p kard-relay --target wasm32-unknown-unknown
```

After building the release clients and installing the relay tools, run
`python3 scripts/tui-e2e.py --token` on Linux for a two-client terminal test.
[Protocol and architecture](docs/protocol.md) ·
[Verification notes](docs/verification-log.md)

## Known limitations

- This is experimental software. The implementation has yet to undergo an
  independent security audit.
- Messages and routes are held in memory. Recipients must be online, and
  clients lose their local history when they exit.
- The relay sees connection metadata, packet sizes and timing, and the
  destination fingerprint. Compromise of a long-term recipient key can
  expose previously recorded packets.
