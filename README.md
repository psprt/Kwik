# Kwik

Lightweight, single-binary proxy client & server implementing **KPP/1 (Kwik Proxy Protocol v1)** with **JSONC** configuration and **zero external Go dependencies**.

## Milestone 1 Features
- **KPP/1 Protocol** ([PROTOCOL.md](PROTOCOL.md)): TLS 1.3 outer transport, ephemeral X25519 + HKDF-SHA256 + AES-256-GCM AEAD, HMAC-SHA256 PSK auth with `±90s` window & replay cache, random length padding, seamless active-probe **fallback splicing** to any decoy HTTP/HTTPS backend, multiplexed TCP + Full-Cone UDP streams, and 3-tier QoS write scheduling.
- **JSONC Config** (`pkg/config`): Supports `//` line comments, `/* ... */` block comments, and trailing commas with strict schema validation.
- **Mixed Inbound** (`pkg/inbound`): Single-port auto-detecting SOCKS5 (TCP `CONNECT` + `UDP ASSOCIATE`) and HTTP (`CONNECT` tunnel + plain HTTP proxy).
- **Rule Router** (`pkg/router`): Matches `domain`, `domain_suffix`, `domain_keyword`, `ip_cidr`, `port`, and `final`.
- **Single-Binary CLI** (`cmd/kwik`):
  - `kwik run -c config.jsonc`
  - `kwik check -c config.jsonc`
  - `kwik keygen`
  - `kwik version`

## Quick Start

```bash
go test -v -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/kwik ./cmd/kwik
./bin/kwik keygen
./bin/kwik check -c examples/server.jsonc
./bin/kwik check -c examples/client.jsonc
```
