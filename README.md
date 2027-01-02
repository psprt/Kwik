# Kwik

Self-hosted, pure-Go (`CGO_ENABLED=0`) **programmable network workbench, observability gateway, AI agent egress sandbox, and `KTP/1` private remote access kernel**.

Documentation (ZH / EN): **[https://kwik.psprt.workers.dev](https://kwik.psprt.workers.dev)**

> **Acceptable Use & Disclaimer:** Kwik is open-source networking infrastructure research software released under the [MIT License](LICENSE). It is intended strictly for **lawful self-hosted network engineering, traffic observability, local AI agent egress governance, and private remote administration** of infrastructure you own or are authorized to manage. Kwik does **not** bundle public endpoints, node directories, or third-party service recommendations. Users are solely responsible for complying with applicable laws and regulations.

## Core Highlights (`v1.0.0-beta.2` Beta — Cross-Platform CLI & OpenWrt)

| Pillar | Packages | Highlights |
| :--- | :--- | :--- |
| **Observability & Embedded Board** | `pkg/engine`, `cmd/kwik/ctl.go`, `pkg/engine/ui/` | Active connection tracker with **`ConnTrace`** lifecycle events (`/connections/{id}/trace`, `/subrequests`), 500-entry request inspector, SSE (`/events`), Prometheus `/metrics`, External Controller API, same-origin embedded **`Kwik Board`** (`/ui/`), `kwik ctl` & `kwik top` |
| **MITM Inspection & Rewrite** | `pkg/mitm` | Pure-Go local CA (`kwik ca`), Gzip/Deflate/Brotli body rewrite, `reject-tinygif`, structured `RewriteDiff`, parent `conn_id`/`seq` sub-request correlation, and live `/mitm/rules` CRUD |
| **AI Agent Sandbox & MCP** | `pkg/mcp`, `pkg/nlrule`, `pkg/dlp`, `pkg/llm`, `pkg/engine/sandbox.go` | Zero-dependency MCP server (`kwik mcp`, `POST /mcp`, remote **`/ktp-mcp`** + `kwik mcp-remote`, **10 tools** incl. `kwik_llm_stats`), **Egress DLP** (`block`/`redact`/`audit`), **Semantic LLM Observer** (OpenAI/Anthropic/Gemini/Ollama JSON & SSE, TTFT, cost, `429`/`529` failover), **Cassette Record & Replay**, **HITL real-time approval queue**, App-Aware Smart Routing, and `kwik evolve` |
| **Private Remote Access (`KTP/1`)** | `pkg/ktp`, `pkg/outbound/ktp_exit.go` | Zero-driver app-layer E2EE suite (P-256 ECDH + cached AES-256-GCM + 32 KB `sync.Pool`): **`KTP Egress`** (TCP + UDP-over-KTP + **`KTP Direct`** UDP upgrade with automatic WS fallback), **`KTP Grants`**, **`KTP Funnel`**, **`KTP Shell`** (`kwik ssh-proxy`), Drive/Inbox/WOL |
| **DNS v3, Profiles & State Cache** | `pkg/dns`, `pkg/cachefile`, `pkg/config` | Single-template **`profiles`** (`--profile`/`--set`), atomic `cache_file` (`/tmp` RAM mode), dual-stack **Fake-IP (`198.18.0.0/15` + `fc00::/18`)**, `udp/tcp/tls/https/quic` upstreams with `detour`, ordered `dns.rules`, `auto_aaaa_reject`, `optimistic` SWR cache, batch `{tag}` rule-sets, and zero-drop reload |
| **Router v3, Groups & Dual-Stack TUN** | `pkg/router`, `pkg/tun`, `pkg/fw`, `pkg/engine/group.go` | Declarative `action` rules, `subnet_rules`, **`smart`** (EWMA TTFB + sticky) & **`load-balance`** groups, pure-Go IPv4/IPv6 TUN (RFC 7323 4 MiB), Linux `REDIRECT/TPROXY` with `fe80::/10` link-local passthrough exclusion, `low_memory` & `kwik-ram.sh` |
| **Interoperable Transport Adapters** | `pkg/kpp`, `pkg/transport`, `pkg/outbound` | Native `KPP/1` (`dual`/`auto`) plus modular adapters: `VLESS` (Vision), `Trojan`, `Shadowsocks`/SIP022 2022, `AnyTLS v2` (idle pool), `TUIC v5` (0-RTT/CC), `Hysteria2`, `WireGuard`, `MASQUE` (RFC 9114/9298), `NaiveProxy` (H2/H3), `ShadowTLS v3`, `TLS Fragment`, `SSH`, `SOCKS5`/`HTTP(S)`, universal `detour`, and inbound auth + TLS |

## Release Distributions (`v1.0.0-beta.2` Beta — CLI & OpenWrt, No GUI)

- **Core CLI (`cmd/kwik`, `CGO_ENABLED=0`, headless, Beta):**
  - Linux: `kwik-linux-amd64`, `kwik-linux-arm64`, `kwik-linux-armv7`, `kwik-linux-386`, `kwik-linux-riscv64`
  - macOS: `kwik-darwin-amd64`, `kwik-darwin-arm64`
  - Windows: `kwik-windows-amd64.exe`, `kwik-windows-arm64.exe`
  *(Linux & OpenWrt are real-hardware verified; macOS & Windows core/`mixed` share the same cross-platform engine, while `utun`/Wintun dual-stack `inet6_address` auto-route is code-complete and awaiting live host verification before `v1.0.0` GA.)*
- **OpenWrt (`packaging/openwrt`, OpenWrt 21.02–24.x, 7 architectures, Beta):**
  `kwik-openwrt-{arm64,armv7,amd64,386,mipsle-softfloat,mips-softfloat,riscv64}.{ipk,tar.gz}` (includes `procd` init script with `SIGHUP` hot-reload, `kwik-ram.sh` zero-flash-wear launcher, and starter `/etc/kwik/config.jsonc`; e.g. `opkg install kwik-openwrt-arm64.ipk` on ARM64 OpenWrt routers)
- **GUI / Mobile Previews (excluded from `v1.0.0-beta.2`; optional `workflow_dispatch` with `include_gui=true`):**
  `clients/desktop`, ABI-split `clients/android`, `clients/macos-menubar`, and standalone `web-board/` remain available in-repo (preview web board locally via `python3 -m http.server -d web-board 8090`).

## Default Port Scheme

| Component | Default | Description |
| :--- | :--- | :--- |
| `mixed` inbound | `127.0.0.1:10810` | SOCKS5 + HTTP local listener |
| `api_listen` | `127.0.0.1:10811` | Control API (`/health`, `/connections`, `/connections/{id}/trace`, `/mitm/*`, `/requests`, `/events`, `/metrics`, `/reload`, `/gateway`, `/ktp/status`, `/mcp`) |
| `controller` | `127.0.0.1:10812` | Optional separate External Controller API listener (`api_listen` `127.0.0.1:10811` also serves `/ui/`) |
| `agent_sandbox` | `127.0.0.1:10815` | Isolated egress proxy for local AI agents |
| `gateway.dns_listen` | `:1053` | Optional LAN Gateway DNS listener |
| `kwikr` (`KTP/1`) | `127.0.0.1:8787` | Embedded KTP/1 Hub, EdgePeer, Egress, Funnel, Shell, Grants & WOL |
| `kwik-desktop` UI | `127.0.0.1:10819` | Desktop embedded control UI listener |
| `tun` interface | `kwik0` / `172.24.0.1/30` | Pure-Go IPv4 + IPv6 L3 TUN + dual-stack Fake-IP (`198.18.0.0/15` & `fc00::/18`) |

## CLI Usage

```bash
# Build slim static CLI binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik

# Validate & run with single-template profiles (SIGHUP triggers atomic reload)
./kwik check -c examples/multi-profile.jsonc --profile openwrt
./kwik run -c examples/multi-profile.jsonc --profile desktop

# Live control, ConnTrace, MITM CA & terminal monitor
./kwik ca -out ./certs
./kwik ctl -api http://127.0.0.1:10811 -json status
./kwik ctl -api http://127.0.0.1:10811 conns -outbound proxy -network tcp
./kwik ctl -api http://127.0.0.1:10811 trace 42 -follow
./kwik ctl -api http://127.0.0.1:10811 mitm rules list
./kwik ctl -api http://127.0.0.1:10811 subscriptions status
./kwik ctl -api http://127.0.0.1:10811 subscriptions refresh
./kwik ctl -api http://127.0.0.1:10811 cache status
./kwik ctl -api http://127.0.0.1:10811 ebpf status
./kwik ctl -api http://127.0.0.1:10811 doctor -system
./kwik doctor -api http://127.0.0.1:10811 -system
./kwik ctl -api http://127.0.0.1:10811 bench run
./kwik ctl -api http://127.0.0.1:10811 groups
./kwik ctl -api http://127.0.0.1:10811 captures
./kwik ctl -api http://127.0.0.1:10811 doctor cloudflare.com
./kwik diff -c config.jsonc -profile openwrt
./kwik bench -mb 32 -tun-mb 4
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
- **Milestone 7 (`v0.6.1-alpha.3`)**: Hex Gateway logo rollout (SVG + Android adaptive VectorDrawable), runtime global outbound mode switching (`rule` / `global` / `direct` / custom modes, `POST /mode`, `GET/PATCH /configs`, `kwik ctl mode`), Linux transparent proxy (`redirect` & `tproxy`), `SO_MARK` loop bypass & `splice(2)` zero-copy relay, dual `nftables` / OpenWrt 21 `iptables` auto-firewall (`pkg/fw`), RFC 7323 Window Scaling (4 MiB) + opt-in `IFF_VNET_HDR` + policy-routing table exclusion in `pkg/tun`, optional Linux 5.8+ eBPF probe/fast-path (`pkg/ebpf`), optional pure-Go DHCPv4 server (`pkg/gateway`), and `kwik bench`.
- **Milestone 8 (`v0.6.1-alpha.4`)**: JSON Schema (`kwik.schema.json`), comment-preserving JSONC formatter (`kwik fmt`, `POST /config/format`, `POST /config/validate`, UI Format/Validate buttons), modular `includes` globs, `sub.Manager` auto-refresh with last-known-good rollback, dual-stack IPv6 `nftables`/`ip6tables`, Fake-IPv6 (`fc00::/18`) + pure-Go DoT/DoH/DoQ + split DNS + TTL cache, `src_ip_cidr`/`in_interface`/`process_name` routing, per-connection `dns_ms`/`dial_ms` TTFB, `kwik doctor` + `GET /doctor` + 9th MCP tool `kwik_doctor`, and AI Agent Sandbox temporary domain grants + sliding-window `max_req_per_min` rate limiting.
- **Milestone 9 (`v0.6.1-alpha.5`)**: Single-template `profiles` (`--profile`/`--set`), atomic `cache_file`, batch `{tag}` rule-sets, DNS v3 (`detour`, ordered rules, `auto_aaaa_reject`, `optimistic`), Router v3 (`action`, `subnet_rules`, `outbound_mode` scalar/array), `smart` (EWMA TTFB + sticky) & `load-balance` groups, full interoperable transport adapters (`VLESS` Vision, `Trojan`, `WireGuard`, `MASQUE`, `NaiveProxy`, `ShadowTLS v3`, `TLS Fragment`, `SSH`, `SOCKS5`/`HTTP(S)`, universal `detour`, inbound auth + TLS), MITM inspection (`Brotli`/`Deflate`, `reject-tinygif`, `RewriteDiff`, live `/mitm/rules`), `ConnTrace` & sub-request tracing, External Controller API + embedded same-origin `Kwik Board` (`/ui/`), OpenWrt `fe80::/10` exclusion + `low_memory` + `kwik-ram.sh` + `doctor` `security_warnings`, and Android strategy-group probing & `ImportURI` fixes.
- **Milestone 10 (`v0.7.0-alpha.1`)**: End-to-end dual-stack `Fake-IPv6` wiring (`pkg/tun`, `dialTCPMeta`, `cache_file`), pure-Go `HTTPUpgrade` & `gRPC` (`GunService/Tun`) outer transports (`httpupgrade+*`, `grpc+*`, `grpc_service_name`), embedded `Kwik Board` **`ConnTrace` Timeline Drawer** & **MITM `RewriteDiff` highlight diff view** (online & `/ui/`), mobile-optimized documentation site, and Kwik-native default ports (`10811` / `10812`).
- **CLI Hardening & Interop (`main`)**: Pure-Go **`XHTTP` (SplitHTTP)** (`stream-one`, `stream-up` & `packet-up` with `X-Padding`, pooled H2 multiplexing with idle reaper via `xhttp_max_conns`/`xhttp_max_reuse`/`xhttp_idle_timeout_sec`, plus native `kpp` `xhttp`/`xhttp+tls` server inbound), **post-quantum hybrid `KPP/1`** (`X25519 + ML-KEM-768 + PSK` via stdlib `crypto/mlkem`, backward-compatible with legacy `0x00`), multi-record PQ `X25519MLKEM768` ClientHello hardening in `pkg/sniff` & `REALITY`, hardened interop (`VLESS Vision`, `MASQUE`, `NaiveProxy`, `WireGuard`), upgraded `kwik ctl` (`-json`, `conns` filters, `trace -follow`, `mitm rules`, `subscriptions`, `cache`, `ebpf`, `bench`, `doctor -system`, `dlp`, `llm`, `sandbox`, `cassette`, `evolve`), **`kwik diff`**, subscription hot-group refresh, persistent `bench` history in `cache_file` + **SVG dual-line trend chart**, **`kwik doctor -system`** (+ MCP `kwik_doctor system=true`), hot-reload dry-run rollback with `Kwik Board` `reload_error` alert banner & Subscriptions/Cache/eBPF cards, and shared **KTP/1 Go/JS conformance vectors**.
- **AI-Era Agent Workbench (`main`)**: Pure-Go **Egress DLP** (`pkg/dlp`, `block`/`redact`/`audit`), **Semantic LLM Observer** (`pkg/llm`, OpenAI/Anthropic/Gemini/Ollama JSON & SSE, TTFT, tok/s, USD cost, `429`/`529`/`503` failover), **Deterministic Cassette Record & Replay** (`pkg/mitm/cassette.go`), **HITL Sandbox Approval Queue** (SSE `sandbox_approval_pending` + `Kwik Board` banner; private/SSRF IPs remain unconditionally blocked), **App-Aware Smart Routing** (`ClassifyProfile` per-profile EWMA), **Remote MCP Federation** (`/ktp-mcp` + `kwik mcp-remote`), **Intent-Driven Config Evolution** (`POST /config/evolve` + `kwik evolve` with backup/dry-run/rollback), 10th MCP tool **`kwik_llm_stats`**, Prometheus AI/DLP metrics, and **AI Gateway Card** across all 3 `Kwik Board` surfaces.
- **Milestone 11 (`v1.0.0-beta.2` Beta — Cross-Platform CLI & OpenWrt)**: Real-hardware verified on OpenWrt 21.02 (`aarch64` MT7987) with automatic `nft` → dual-stack `iptables`/`ip6tables` fallback, transparent `REDIRECT`/`TPROXY` HTTP Host & TLS SNI sniffing, full `SO_MARK` / `DialContext` propagation across QUIC/UDP (`DialQUIC`/`DialQUICEarly`), outer transports, and internal DNS (`NewResolver` + `resolveUDPAddr`), `ensureDNSServer()` `RuleSets` + `DialForDetour` + case-insensitive `ShouldFake`, `ProbeOutbound` HTTPS TLS wrapping for non-`net.Conn` adapters (TUIC/Hy2/KPP/KTP), `Kwik Board` group/member/collapse/connections fixes, dual-stack TUN (`inet4_address` + `inet6_address` + zero-residue route teardown across Linux, macOS `utun`, and Windows `Wintun`), `REALITY` `"random"` fingerprint X25519 hardening + `MlkemEcdhe` fallback, `/ui/` GET/HEAD exemption from `api_secret`, Agent Sandbox HTTP `403` / SOCKS5 `0x02` policy denials, inline-preserving multi-file `kwik fmt`, `kwik-ram.sh` bundled in OpenWrt `.ipk`/`.tar.gz` artifacts, and full 9-target CLI pre-release pipeline (GUI/APK excluded; `v1.0.0` GA reserved until 24h OpenWrt soak and macOS/Windows host verification complete).
