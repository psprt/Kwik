# Kwik

Lightweight, self-owned multi-protocol proxy engine in pure Go (`CGO_ENABLED=0`), designed around **KPP/1** (Kwik Proxy Protocol v1) with **Route A-Lite** compatibility for standard proxy/transport protocols.

Documentation: **[https://kwik.psprt.workers.dev](https://kwik.psprt.workers.dev)**

## Supported Protocols & Subsystems (v0.6.0-alpha.1)

| Protocol | Transport Composition | TCP | UDP | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **KPP/1** (Self-owned) | TLS 1.3 / uTLS / REALITY + QUIC/H3 (`dual` / `auto` fallback) | Yes | Yes | Mutual PSK HMAC auth, replay cache, active-probe passthrough |
| **Shadowsocks** (AEAD & SIP022 2022) | `tcp`, `tls`, `utls`, `reality`, `ws`, `ws+tls`, `ws+utls`, `ws+reality` | Yes | Yes | Pure-Go BLAKE3-256, `aes-*-gcm`, `chacha20-ietf-poly1305`, `2022-blake3-*`, SIP023 EIH |
| **AnyTLS v2** | `tls`, `utls`, `reality`, `ws+tls` | Yes | Yes (UoT v2) | SHA-256 auth, dynamic padding scheme + MD5 update, `cmdSYN`→`cmdPSH(SocksAddr)` |
| **TUIC v5** | QUIC / TLS 1.3 | Yes | Yes (`native` / `quic`) | RFC 5705 `ExportKeyingMaterial` auth, fragmentation, `Dissociate`, `Heartbeat` |
| **Hysteria2** | QUIC / HTTP/3 | Yes | Yes (Datagram) | HTTP/3 `POST /auth` (`233`), `0x401` varint TCP, fragmented UDP datagrams |
| **TUN + Fake-IP DNS** | Pure-Go L3 (`pkg/tun`, `pkg/dns`) | Yes | Yes | Self-owned lean pure-Go userspace TCP/UDP engine, zero gVisor/CGo: Linux `/dev/net/tun`, macOS `utun`, Windows dynamic `wintun.dll`, `OpenFromFD` & `SetSocketProtector` + Fake-IP `198.18.0.0/15` |
| **Rule Engine + `.srs`** | `pkg/ruleset`, `pkg/router`, `pkg/sniff` | — | — | Native binary `.srs` (v1–v3) reader, `.list`/JSONC, succinct domain trie, binary-search IP intervals, TLS/HTTP/QUIC SNI sniffing |
| **Embedded Kwikr (`KTP/1`)** | `pkg/ktp` (stdlib-only) | WS/E2EE | Yes (UoT) | Optional in-process `KTP/1` Hub, headless `EdgePeer` (Drive/Inbox/WOL), `/tcp` gateway, **`KTP Egress`** (TCP + UDP exit node `/ktp-exit`, outbound type `ktp`), **`KTP Grants`** (scoped expiring ACL tokens), **`KTP Funnel`** (`/ktp-funnel/<name>/...`), and **`KTP Shell`** (`/ktp-ssh` + `kwik ssh-proxy`) |
| **MCP + NL Rules + Sandbox** | `pkg/mcp`, `pkg/nlrule`, `pkg/engine` | HTTP/stdio | — | Zero-dep MCP server (`kwik mcp` & `POST /mcp`), bilingual NL rule compiler (`kwik nl-rule`), AI Agent Sandbox (`:10815`), sticky `urltest`/`fallback`/`selector` groups |

## Outer Transport Credits

- Browser TLS fingerprint mimicry: [`github.com/refraction-networking/utls`](https://github.com/refraction-networking/utls) (`v1.8.2`)
- QUIC / HTTP/3 & RFC 9221 Datagrams: [`github.com/quic-go/quic-go`](https://github.com/quic-go/quic-go) (`v0.51.0`)
- Standard `XTLS REALITY` client handshake, pure-Go RFC 6455 WebSocket wrapper, and pure-Go BLAKE3-256 are implemented directly in this repo with zero extra dependencies.

## Default Port Scheme

| Component | Default | Description |
| :--- | :--- | :--- |
| `mixed` inbound | `127.0.0.1:10810` | SOCKS5 + HTTP mixed local proxy (replaces generic `7890`) |
| `api_listen` | `127.0.0.1:10811` | Local HTTP test/control/MCP API (`/health`, `/explain`, `/probe`, `/select`, `/nl-rule`, `/sandbox/audit`, `/mcp`) |
| `agent_sandbox` | `127.0.0.1:10815` | Isolated mixed proxy for local AI agents (blocks private/loopback/metadata IPs) |
| `kwikr` (`KTP/1`) | `127.0.0.1:8787` | Embedded Kwikr Hub + EdgePeer + `/tcp` gateway (retains Kwikr native port) |
| `tun` interface | `kwik0` / `172.24.0.1/30` | Pure-Go L3 TUN + Fake-IP `198.18.0.0/15` |

## CLI Usage

```bash
# Build slim static binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik

# Run with JSONC config
./kwik check -c examples/client.jsonc
./kwik run -c examples/client.jsonc

# Test proxy / exit IP / route match directly (works even behind a router proxy)
./kwik test -c examples/client.jsonc -match www.baidu.cn
./kwik test -u 'anytls://password@host:443?sni=www.microsoft.com&fp=chrome#node' -ip

# Instant local proxy from a single node URI
./kwik quick -u 'anytls://password@host:443?sni=www.microsoft.com&fp=chrome#node' -l 127.0.0.1:10810

# Convert a node URI into JSONC client config
./kwik import-uri 'tuic://uuid:pass@host:443?sni=example.com&alpn=h3#node'

# OpenSSH ProxyCommand over KTP Shell (/ktp-ssh)
./kwik ssh-proxy -server host:8787 -target home-box -token GRANT_SECRET

# AI-era tools: compile NL rules, import subscription, start stdio MCP server
./kwik nl-rule "把 OpenAI 和 Claude 都走 us-node"
./kwik sub-import https://example.com/sub
./kwik mcp -c examples/client.jsonc

# Parse any share URI / inspect .srs rule-set / generate KPP/1 + REALITY keys
./kwik parse-uri 'ss://...'
./kwik ruleset-info geosite-cn.srs
./kwik keygen
```

## Milestones

- **Milestone 1 (`f35f870`)**: KPP/1 wire protocol, JSONC config parser, mixed SOCKS5/HTTP inbound, rule router, E2E loopback tests.
- **Milestone 2 (`385f29f`)**: Dual outer transports (`uTLS/REALITY` TCP passthrough + `QUIC/H3` UDP with `"dual"` server & `"auto"` fallback), `pkg/sub` URI/subscription parser.
- **Milestone 3 (`2a10cac`)**: Self-owned `XTLS REALITY` client, pure-Go WebSocket, pure-Go BLAKE3-256, `Shadowsocks` (AEAD + SIP022 2022 + EIH), `AnyTLS v2`, `TUIC v5`, `Hysteria2`, `import-uri` & `quick` CLI modes.
- **Milestone 4 (Route A-Lite)**: Pure-Go TUN + userspace TCP/UDP stack (`pkg/tun`) & Fake-IP DNS (`pkg/dns`), native binary `.srs` v1–v3 rule-sets + succinct domain trie + binary-search IP interval router (`pkg/ruleset`, `pkg/router`), TLS/HTTP/QUIC Initial SNI sniffer (`pkg/sniff`), and embedded Kwikr `KTP/1` Hub + `EdgePeer` (`pkg/ktp`).
- **Milestone 5 (`v0.5.1-alpha.1`)**: Native MCP control plane (`kwik mcp` & `POST /mcp`), bilingual NL rule compiler (`kwik nl-rule`), AI Agent Sandbox (`:10815`), sticky `urltest`/`fallback`/`selector` groups, subscription importer (`kwik sub-import`), automated 5-platform GitHub Releases, and editorial docs hosted at [kwik.psprt.workers.dev](https://kwik.psprt.workers.dev).
- **Milestone 6 (`v0.6.0-alpha.1`)**: Full `KTP/1` remote-access suite (`KTP Grants`, `KTP Egress` TCP+UDP, `KTP Funnel`, `KTP Shell` + `kwik ssh-proxy`), cached per-session AEAD + 32 KB `sync.Pool`, macOS `utun` non-blocking FD & Windows `Wintun` read/write lock hardening, `SetSocketProtector` dialer wiring, and `TUIC v5` wording cleanup.
