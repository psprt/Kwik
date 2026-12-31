# Kwik

Self-hosted, pure-Go (`CGO_ENABLED=0`) **programmable network workbench, observability gateway, AI agent egress sandbox, and `KTP/1` private remote access kernel**.

Documentation (ZH / EN): **[https://kwik.psprt.workers.dev](https://kwik.psprt.workers.dev)**

> **Acceptable Use & Disclaimer:** Kwik is open-source networking infrastructure research software released under the [MIT License](LICENSE). It is intended strictly for **lawful self-hosted network engineering, traffic observability, local AI agent egress governance, and private remote administration** of infrastructure you own or are authorized to manage. Kwik does **not** bundle public endpoints, node directories, or third-party service recommendations. Users are solely responsible for complying with applicable laws and regulations.

## Core Highlights (`v0.6.1-alpha.1`)

| Pillar | Packages | Highlights |
| :--- | :--- | :--- |
| **Observability & Live Control** | `pkg/engine`, `cmd/kwik/ctl.go`, `web-board/` | Active connection tracker (`/connections`, `Kill`), 500-entry request inspector (`/requests`), real-time SSE (`/events`), Prometheus `/metrics`, `kwik ctl` & `kwik top` terminal monitor, CORS/PNA + optional `api_secret` auth, standalone bilingual `web-board/` |
| **AI Agent Sandbox & MCP** | `pkg/mcp`, `pkg/nlrule`, `pkg/engine/sandbox.go` | Zero-dependency MCP server (`kwik mcp` & `POST /mcp`, 8 tools), bilingual NL rule compiler (`kwik nl-rule`), isolated egress sandbox (`:10815`) blocking loopback/RFC1918/metadata IPs with 200-entry audit log |
| **Private Remote Access (`KTP/1`)** | `pkg/ktp`, `pkg/outbound/ktp_exit.go` | Zero-driver app-layer E2EE suite (P-256 ECDH + cached AES-256-GCM + 32 KB `sync.Pool`): **`KTP Egress`** (TCP + UDP-over-KTP + **`KTP Direct`** UDP upgrade with automatic WS fallback), **`KTP Grants`** (scoped expiring ACLs + masked `/api/grants`), **`KTP Funnel`** (`/ktp-funnel/<name>/...`), **`KTP Shell`** (`/ktp-ssh` + `kwik ssh-proxy`), Drive/Inbox/WOL |
| **Gateway Mode, DNS & Hot-Reload** | `pkg/dns`, `pkg/ruleset`, `pkg/engine/{gateway,reload}.go` | LAN Gateway Mode DNS server (`gateway.dns_listen`, dynamic `/gateway` toggle), exact & wildcard `*.suffix` static `dns.hosts` (IPv4/IPv6), Fake-IP `198.18.0.0/15`, atomic zero-drop router swap (`SIGHUP`, `POST /reload`, `watch_config`, `rule_set_update_sec`), native binary `.srs` (v1–v3) + succinct domain trie + binary-search IP intervals |
| **Pure-Go Dual-Stack L3 TUN** | `pkg/tun`, `pkg/sniff` | Self-owned lean pure-Go IPv4 + **IPv6** userspace TCP/UDP engine (zero gVisor/CGo) with `sync.Pool` packet buffers: Linux `/dev/net/tun`, macOS `utun`, Windows dynamic `wintun.dll`, `OpenFromFD` & `SetSocketProtector` hooks, TLS/HTTP/QUIC SNI sniffing |
| **Modular Transport Adapters** | `pkg/kpp`, `pkg/transport`, `pkg/outbound` | Native `KPP/1` (`tls` / `reality` / `quic` / `dual` / `auto`) plus interoperable adapters for `Shadowsocks` (AEAD + SIP022 2022 + EIH), `AnyTLS v2`, `TUIC v5`, and `Hysteria2` |

## Separate CLI vs GUI Distributions

- **Pure CLI Core (`cmd/kwik`, English-only, zero GUI):**
  `kwik-linux-amd64`, `kwik-linux-arm64`, `kwik-darwin-amd64`, `kwik-darwin-arm64`, `kwik-windows-amd64.exe`, **`kwik-windows-arm64.exe`**
- **Desktop GUI Bundle (`clients/desktop`, bilingual ZH/EN, embeds `web-board/`):**
  `kwik-desktop-linux-amd64`, `kwik-desktop-linux-arm64`, `kwik-desktop-darwin-amd64`, `kwik-desktop-darwin-arm64`, `kwik-desktop-windows-amd64.exe`, **`kwik-desktop-windows-arm64.exe`**
- **Mobile & Native Menu Bar Source (`kwik-mobile-macos-src.tar.gz`):**
  - `clients/android/` — `gomobile` Go bridge (`libkwik`, tested with `-race`) + Kotlin/Material 3 `VpnService` app (ZH/EN)
  - `clients/macos-menubar/` — Native SwiftUI macOS menu-bar companion (ZH/EN, ad-hoc signing instructions)
- **Standalone Static Board (`web-board/`):** Bilingual warm-paper/obsidian control console with built-in Demo Mode (preview locally with `python3 -m http.server -d web-board 8090`).

## Default Port Scheme

| Component | Default | Description |
| :--- | :--- | :--- |
| `mixed` inbound | `127.0.0.1:10810` | SOCKS5 + HTTP local listener |
| `api_listen` | `127.0.0.1:10811` | Control API (`/health`, `/connections`, `/requests`, `/events`, `/metrics`, `/reload`, `/gateway`, `/ktp/status`, `/mcp`) |
| `agent_sandbox` | `127.0.0.1:10815` | Isolated egress proxy for local AI agents |
| `gateway.dns_listen` | `:1053` | Optional LAN Gateway DNS listener |
| `kwikr` (`KTP/1`) | `127.0.0.1:8787` | Embedded KTP/1 Hub, EdgePeer, Egress, Funnel, Shell, Grants & WOL |
| `kwik-desktop` UI | `127.0.0.1:10819` | Desktop embedded control UI listener |
| `tun` interface | `kwik0` / `172.24.0.1/30` | Pure-Go IPv4 + IPv6 L3 TUN + Fake-IP `198.18.0.0/15` |

## CLI Usage (English-Only)

```bash
# Build slim static CLI binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik

# Validate & run (SIGHUP triggers atomic rule reload)
./kwik check -c examples/ktp-suite.jsonc
./kwik run -c examples/ktp-suite.jsonc

# Live control & terminal monitor
./kwik ctl -api http://127.0.0.1:10811 status
./kwik ctl -api http://127.0.0.1:10811 reload
./kwik ctl -api http://127.0.0.1:10811 gateway on
./kwik ctl -api http://127.0.0.1:10811 metrics
./kwik top -api http://127.0.0.1:10811

# Route matching, outbound probing, NL rules, MCP stdio, KTP Shell
./kwik test -c examples/client.jsonc -match api.example.com:443
./kwik nl-rule "route github through direct"
./kwik ssh-proxy -server host:8787 -target home-box -token GRANT_SECRET
./kwik mcp -c examples/client.jsonc
./kwik ruleset-info ./rules/domains.srs
./kwik keygen
```

## Transport Library Credits

- Browser TLS fingerprint mimicry: [`github.com/refraction-networking/utls`](https://github.com/refraction-networking/utls) (`v1.8.2`)
- QUIC / HTTP/3 & RFC 9221 Datagrams: [`github.com/quic-go/quic-go`](https://github.com/quic-go/quic-go) (`v0.51.0`)
- Standard XTLS REALITY client handshake, pure-Go RFC 6455 WebSocket wrapper, and pure-Go BLAKE3-256 are implemented directly in this repository with zero extra dependencies.

## Milestones

- **Milestone 1 (`f35f870`)**: `KPP/1` wire protocol, JSONC config parser, mixed inbound, rule router, loopback E2E tests.
- **Milestone 2 (`385f29f`)**: Dual outer transports (`uTLS/REALITY` TCP + `QUIC/H3` UDP), `pkg/sub` URI parser.
- **Milestone 3 (`2a10cac`)**: Self-owned XTLS REALITY client, pure-Go WebSocket & BLAKE3-256, modular transport adapters (`Shadowsocks`, `AnyTLS v2`, `TUIC v5`, `Hysteria2`), `import-uri` & `quick`.
- **Milestone 4 (`v0.4.0-alpha.1`)**: Pure-Go TUN & Fake-IP DNS, binary `.srs` v1–v3 rule-sets + succinct domain trie + binary-search IP intervals, SNI sniffer, embedded `KTP/1` EdgePeer.
- **Milestone 5 (`v0.5.1-alpha.1`)**: Native MCP server (`stdio` + `/mcp`), bilingual NL rule compiler, AI Agent Sandbox (`:10815`), sticky outbound groups, subscription importer, reference docs.
- **Milestone 6 (`v0.6.1-alpha.1`)**: Full observability (`/connections`, `/requests`, `/events` SSE, Prometheus `/metrics`, `kwik ctl`, `kwik top`), Gateway Mode + static `dns.hosts` (IPv4/IPv6), atomic hot-reload (`SIGHUP`, `POST /reload`, `watch_config`, `rule_set_update_sec`), dual-stack IPv6 TUN + `sync.Pool`, `KTP Direct` UDP upgrade + masked `/api/grants`, standalone bilingual `web-board/`, separate `clients/desktop` (6 targets incl. `windows/arm64`), `clients/android`, `clients/macos-menubar`, bilingual `docs-site/`, MIT `LICENSE`.
