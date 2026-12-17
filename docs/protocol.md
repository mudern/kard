# Protocol and architecture

kard v1 carries independently encrypted datagrams. A sender uses the
recipient's public identity to seal a packet. The relay reads the destination
fingerprint and routes the ciphertext to an authenticated WebSocket
connection. The receiving client opens the packet and verifies both
signatures before handing the message to the application.

```text
Sender application → kard-client → kard-core (seal)
                   → kard-transport → relay → kard-transport
                   → kard-core (open) → receiving application
```

The core owns identities, packet encoding, signatures, and encryption. It
receives randomness from its caller and has no network or file-system
responsibilities. The transport owns WebSocket authentication and routing.
The shared client layer owns key files, session backoff, rate limiting, and
duplicate detection. Both the line-oriented CLI and the modal TUI use it.

## Identity and cryptographic suite

| Purpose | Algorithm or format |
| --- | --- |
| Encapsulation | X-Wing (X25519 and ML-KEM-768) |
| Encryption | HPKE Base mode, single-use context |
| HPKE KDF and AEAD | HKDF-SHA256 and ChaCha20-Poly1305 |
| Signatures | Ed25519 and ML-DSA-65 |
| Identity fingerprint | SHA3-256 |

The v1 public identity is the concatenation of a one-byte version
(`0x01`), a 1,216-byte X-Wing public key, a 32-byte Ed25519 public key,
and a 1,952-byte ML-DSA-65 verification key.

```text
IdentityId = SHA3-256("kard/identity/v1\0" || encoded_public_identity)
```

The fingerprint is 32 bytes on the wire and 64 lowercase hexadecimal digits
in the CLI. The secret-key file contains a version byte, three independent
32-byte seeds, and the matching public identity. The loader reconstructs
the public identity from the seeds and checks that it matches the stored one.
Changing a public key changes the fingerprint. Public key exchange and
fingerprint verification take place out of band.

The suite is tied to the implementation and vectors in
[`kard-core`](https://github.com/mudern/kard/tree/v0.1.0/crates/kard-core). It
uses the X-Wing variant that rejects a
non-contributory X25519 shared secret. kard signs the same domain-separated
bytes with both keys and requires both signatures to verify.

## Packet format

Concatenate the fields in order. Integers use big-endian encoding. The
packet has a 16 KiB upper bound and the plaintext content is limited to
4,096 bytes.

| Outer field | Encoding |
| --- | --- |
| Version | `u8`, value `1` |
| Destination | 32-byte recipient fingerprint |
| Encapsulation | 1,120-byte X-Wing encapsulation |
| Ciphertext | The remaining bytes, including a 16-byte authentication tag |

HPKE uses the ASCII label `kard/hpke/v1\0` as its `info`.
The associated data is the version byte followed by the destination.
In these labels, `\0` denotes a single NUL byte.

| Decrypted field | Encoding |
| --- | --- |
| Sender | Encoded public identity |
| Recipient | 32-byte fingerprint |
| Message ID | 16 random bytes |
| Content length | `u32` |
| Content | Bytes of the stated length |
| Ed25519 signature | 64 bytes |
| ML-DSA-65 signature | 3,309 bytes |

The signature input is `kard/message/v1\0` followed by the decrypted fields
from sender through content, in order. The receiver checks that the inner and
outer recipient both match its own identity. Packet framing, version, length,
and signature checks must all pass before the application sees the content.

## WebSocket transport

The endpoint uses the path `/v1/ws` and the WebSocket subprotocol
`kard-relay.v1`. WSS protects connections to remote relays. Plain WebSocket
connections are available on loopback for local development. Each WebSocket
binary message starts with one frame-type byte.

| Type | Frame | Direction | Body |
| --- | --- | --- | --- |
| `0x01` | HELLO | Client → relay | Encoded public identity |
| `0x02` | CHALLENGE | Relay → client | 32-byte nonce |
| `0x03` | AUTH | Client → relay | Ed25519 signature followed by ML-DSA-65 signature |
| `0x04` | AUTH_OK | Relay → client | Empty |
| `0x10` | SEND | Client → relay | `u64` request ID followed by the packet |
| `0x11` | STATUS | Relay → client | `u64` request ID followed by a status byte |
| `0x12` | DATA | Relay → client | Packet |

A status byte of `0` means the relay reported forwarding the packet to
the destination socket. `1` means the recipient currently has no route.
`2` means a resource or rate limit was reached. A timeout or disconnect
can leave the outcome unknown. Request IDs correlate a SEND with its
STATUS on the current connection. They are separate from the encrypted
message ID.

The authentication transcript contains the following bytes:

```text
"kard/relay-bind/v1\0" || identity_id || nonce || endpoint_length:u16 || endpoint
```

The endpoint is the canonical relay URL configured by both parties. Its
scheme and host are lowercase, default ports are omitted, and the path is
fixed to `/v1/ws`. The client builds this transcript locally from its
configured endpoint. The relay accepts a proof only for the live
connection's challenge. The challenge expires after five seconds and is
consumed on authentication. A new connection replaces an identity's
previous route after successful authentication.

Both clients can tunnel through SOCKS5 or HTTP CONNECT. The proxy can
resolve the relay hostname. TLS continues through the tunnel to the relay.
Authenticated proxies use credentials read from a config or a separate
proxy file.

## Relay and client limits

The Worker routes WebSocket connections to a single Durable Object. The
object uses the ordinary WebSocket API and maintains routes in memory.
A connection drop or object restart requires another authentication
handshake. Clients reconnect with backoff and jitter. Resending a message
requires an explicit application action.

| Limit | Default |
| --- | --- |
| Total connections | 100 |
| Unauthenticated connections | 16 |
| Active connections per identity | 1 |
| SEND rate per connection | 5 packets/s, burst of 10 |
| Receive rate per destination | 20 packets/s, burst of 40 |
| Traffic rate per connection | 64 KiB/s in each direction |
| Outstanding SENDs on a client connection | 16 |

The relay forwards packets as opaque bytes and keeps no delivery queue.
The client limits decryption work and remembers recent sender/message ID
pairs to suppress duplicates. The TUI keeps conversation history in memory.

## Security boundaries

The design assumes uncompromised clients and authenticated public key
exchange. The relay can see routing fingerprints, connection addresses,
packet sizes, and timing. It can drop, delay, repeat, or misroute traffic.
A forwarding status is a report from the relay. The protocol has no
end-to-end delivery receipt.

Recorded packets can become readable if the recipient's long-term private
key is compromised. Recent duplicate detection offers limited replay
protection within a running session. The application clears it on exit.
The release is experimental and has yet to undergo independent security
review.

## References

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
- [X-Wing KEM](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [RFC 8032: EdDSA](https://www.rfc-editor.org/rfc/rfc8032.html)
- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 6455: WebSocket](https://www.rfc-editor.org/rfc/rfc6455.html)
