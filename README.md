# Kwik

Lightweight, self-owned multi-protocol proxy engine in pure Go (`CGO_ENABLED=0`), designed around **KPP/1** (Kwik Proxy Protocol v1) with **Route A-Lite** compatibility for mainstream airport protocols.

## Supported Protocols (v0.3.0-m3)

| Protocol | Transport Composition | TCP | UDP | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **KPP/1** (Self-owned) | TLS 1.3 / uTLS / REALITY + QUIC/H3 (`dual` / `auto` fallback) | Yes | Yes | Mutual PSK HMAC auth, replay cache, active-probe passthrough |
| **Shadowsocks** (AEAD & SIP022 2022) | `tcp`, `tls`, `utls`, `reality`, `ws`, `ws+tls`, `ws+utls`, `ws+reality` | Yes | Yes | Pure-Go BLAKE3-256, `aes-*-gcm`, `chacha20-ietf-poly1305`, `2022-blake3-*`, SIP023 EIH |
| **AnyTLS v2** | `tls`, `utls`, `reality`, `ws+tls` | Yes | Yes (UoT v2) | SHA-256 auth, dynamic padding scheme + MD5 update, `cmdSYN`→`cmdPSH(SocksAddr)` |
| **TUIC v5** ("QUIC v5") | QUIC / TLS 1.3 | Yes | Yes (`native` / `quic`) | RFC 5705 `ExportKeyingMaterial` auth, fragmentation, `Dissociate`, `Heartbeat` |
| **Hysteria2** | QUIC / HTTP/3 | Yes | Yes (Datagram) | HTTP/3 `POST /auth` (`233`), `0x401` varint TCP, fragmented UDP datagrams |

## Outer Transport Credits

- Browser TLS fingerprint mimicry: [`github.com/refraction-networking/utls`](https://github.com/refraction-networking/utls) (`v1.8.2`)
- QUIC / HTTP/3 & RFC 9221 Datagrams: [`github.com/quic-go/quic-go`](https://github.com/quic-go/quic-go) (`v0.51.0`)
- Standard `XTLS REALITY` client handshake, pure-Go RFC 6455 WebSocket wrapper, and pure-Go BLAKE3-256 are implemented directly in this repo with zero extra dependencies.

## CLI Usage

```bash
# Build slim static binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik

# Run with JSONC config
./kwik check -c examples/client.jsonc
./kwik run -c examples/client.jsonc

# Instant local proxy from a single airport URI
./kwik quick -u 'anytls://password@host:443?sni=www.microsoft.com&fp=chrome#node' -l 127.0.0.1:7890

# Convert an airport URI into JSONC client config
./kwik import-uri 'tuic://uuid:pass@host:443?sni=example.com&alpn=h3#node'

# Parse any share URI / generate KPP/1 + REALITY keys
./kwik parse-uri 'ss://...'
./kwik keygen
```

## Milestones

- **Milestone 1 (`f35f870`)**: KPP/1 wire protocol, JSONC config parser, mixed SOCKS5/HTTP inbound, rule router, E2E loopback tests.
- **Milestone 2 (`385f29f`)**: Dual outer transports (`uTLS/REALITY` TCP passthrough + `QUIC/H3` UDP with `"dual"` server & `"auto"` fallback), `pkg/sub` URI/subscription parser.
- **Milestone 3 (Route A-Lite)**: Self-owned `XTLS REALITY` client, pure-Go WebSocket, pure-Go BLAKE3-256, `Shadowsocks` (AEAD + SIP022 2022 + EIH), `AnyTLS v2`, `TUIC v5`, `Hysteria2`, `import-uri` & `quick` CLI modes.
