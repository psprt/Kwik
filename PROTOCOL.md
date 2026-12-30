# Kwik Proxy Protocol (KPP/1)

KPP/1 is a lightweight, zero-dependency, anti-active-probing encrypted proxy protocol built in pure Go. Unlike KTP/1 (which targets P2P/WebRTC file & media sharing in Kwikr), KPP/1 is engineered specifically for proxy transport: standard outer TLS 1.3 encapsulation, X25519 forward secrecy, active-probe fallback splicing, random length padding, Full-Cone UDP multiplexing, and 3-tier QoS scheduling.

## 1. Transport Layer

- **Outer Transport**: Standard **TLS 1.3** (ALPN `h2`, `http/1.1`).
- **Active-Probe Fallback**: The server wraps accepted TLS streams in a `PeekConn`. If the client's first bytes fail magic/version check, fail HMAC-SHA256 PSK authentication, carry a timestamp outside `±90s`, or replay a previously observed handshake token, the server transparently splices the buffered bytes + live bidirectional stream to a configured `fallback` HTTP/HTTPS decoy backend without leaking any protocol signature or abrupt RST.

## 2. Client → Server Handshake Preface

Unencrypted inside TLS 1.3, fixed header + variable random padding:

| Field | Size | Description |
| :--- | :--- | :--- |
| `magic` | 2 B | `0x4B, 0x50` (`"KP"`) |
| `version` | 1 B | `0x01` (KPP/1) |
| `flags` | 1 B | Reserved (`0x00`) |
| `timestamp` | 8 B | Unix seconds, big-endian uint64 (window `±90s`) |
| `clientPub` | 32 B | Ephemeral **X25519** public key |
| `clientSalt` | 16 B | Random nonce salt |
| `padLen` | 1 B | Length `P` of random padding (`0..255`) |
| `padding` | `P` B | Cryptographically random bytes |
| `authTag` | 32 B | `HMAC-SHA256(PSK, header[0:61] \|\| padding)` |

## 3. Server → Client Handshake Response

| Field | Size | Description |
| :--- | :--- | :--- |
| `magic` | 2 B | `0x4B, 0x50` |
| `version` | 1 B | `0x01` |
| `serverPub` | 32 B | Ephemeral **X25519** public key |
| `serverSalt` | 16 B | Random nonce salt |
| `padLen` | 1 B | Length `Q` of random padding (`0..255`) |
| `padding` | `Q` B | Random bytes |
| `authTag` | 32 B | `HMAC-SHA256(PSK, clientAuthTag \|\| respHeader \|\| padding)` |

## 4. Session Key Derivation

Using Go standard library `crypto/ecdh` + `crypto/hkdf`:

- `shared = X25519(ephemeralPriv, peerEphemeralPub)`
- `salt = clientSalt \|\| serverSalt`
- `c2sKey (32B) = HKDF-SHA256(shared, salt, "KPP1 c2s key")`
- `s2cKey (32B) = HKDF-SHA256(shared, salt, "KPP1 s2c key")`
- `c2sIvSalt (4B) = HKDF-SHA256(shared, salt, "KPP1 c2s iv")`
- `s2cIvSalt (4B) = HKDF-SHA256(shared, salt, "KPP1 s2c iv")`

Each record uses **AES-256-GCM** with deterministic 96-bit counter nonce `ivSalt(4B) \|\| seq(8B big-endian)`.

## 5. Encrypted Record & Multiplexed Framing

Outer encrypted record: `[cipherLen(u16 BE), AES-256-GCM(plaintextFrame)]`.

Plaintext inner frame:

| Field | Size | Description |
| :--- | :--- | :--- |
| `type` | 1 B | `0x01 OPEN_TCP`, `0x02 DATA_TCP`, `0x03 CLOSE_TCP`, `0x04 UDP_PACKET`, `0x05 PING`, `0x06 PONG`, `0x07 GOAWAY` |
| `qos` | 1 B | `0` Realtime (DNS/UDP/ctrl), `1` Interactive (small TCP/handshake), `2` Bulk (large data) |
| `streamID` | 4 B | Multiplexed stream identifier (uint32 BE) |
| `payloadLen` | 2 B | Payload length `N` (uint16 BE) |
| `padLen` | 1 B | Random trailing padding `P` (`0..127`) |
| `payload` | `N` B | Frame payload |
| `padding` | `P` B | Random bytes |

### Payloads
- `OPEN_TCP`: `[addrType(1B: 1=IPv4, 3=Domain, 4=IPv6), addr..., port(2B BE)]`
- `DATA_TCP`: raw stream bytes
- `CLOSE_TCP`: empty or optional 1B reason
- `UDP_PACKET`: `[addrType(1B), addr..., port(2B BE), datagram...]` (Full-Cone relay per `streamID`)
- `PING` / `PONG`: `[timestampNs(8B BE)]`

## 6. 3-Tier QoS Scheduler

The mux writer maintains three priority queues (`Tier 0 > Tier 1 > Tier 2`). Control frames (`PING`/`PONG`/`OPEN_TCP`/`CLOSE_TCP`) and `UDP_PACKET` frames use Tier 0; small TCP writes (`<= 1400 B`) use Tier 1; bulk TCP writes use Tier 2.
