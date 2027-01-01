# KPP/1 & Route A-Lite Protocol Architecture

## 1. KPP/1 Native Protocol

KPP/1 (Kwik Proxy Protocol v1) supports **dual composable outer transports**:

- **TCP Path (`tls` / `reality`)**: TLS 1.3 or uTLS browser-fingerprinted handshake with REALITY-style **v2 ECDH-AEAD encrypted** 32-byte `SessionID` (ephemeral X25519 `key_share` ECDH + HKDF-SHA-256 `info="KPP1-REALITY-v2"` + AES-256-GCM sealing `[0x02, 0x00, 0x00, 0x00, uint32BE(unixTime), shortID(8B)]` with the zeroed-SessionID `ClientHello` as AAD — zero plaintext timestamp or shortID leakage). Unauthorized TCP probes and replay/tamper attempts are transparently spliced untouched to the configured `dest` / `fallback` decoy host.
- **UDP Path (`quic`)**: QUIC / HTTP/3 (`quic-go v0.51.0`). Control stream `0` performs the KPP/1 mutual PSK handshake; unauthorized probes close quietly with standard HTTP/3 `H3_NO_ERROR (0x100)` and empty reason. Each proxied TCP connection maps to an independent bidirectional QUIC stream (zero head-of-line blocking), and UDP relays over native RFC 9221 unreliable datagrams.
- **Combined Modes**: Server `"dual"` binds TCP and UDP on the same port; client `"auto"` races/attempts QUIC first (2s timeout) and transparently falls back to uTLS/REALITY TCP.

## 2. Standard XTLS REALITY Client (`pkg/transport/xtls_reality.go`)

For interoperating with standard upstream proxy servers:
- Accepts Base64URL or hex 32-byte X25519 `public_key` (`pbk`) and hex `short_id` (`sid`).
- Uses uTLS `HelloCustom` + preset `ClientHello`, extracts ephemeral X25519 private key from `State13.KeyShareKeys.Ecdhe`, computes ECDH shared secret.
- Derives 32-byte `authKey = HKDF-SHA256(ikm=shared, salt=Random[:20], info="REALITY")`.
- Encrypts `[1, 8, 24, 0, uint32BE(unixTime), shortID(8B)]` into `SessionId` via AES-256-GCM (`nonce=Random[20:32]`, `aad=ClientHelloRaw` with `Raw[39:71]` zeroed).
- Authenticates server's ephemeral Ed25519 certificate via `HMAC-SHA512(authKey, ed25519Pub)`.

## 3. Route A-Lite Priority Outbounds (`pkg/outbound/`)

- **Shadowsocks / SIP022 2022 (`shadowsocks.go`)**: Legacy AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SIP022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) with optional SIP023 multi-user EIH identity headers, composable over `tcp`, `tls`, `utls`, `reality`, and `ws+*`.
- **AnyTLS v2 (`anytls.go`)**: `sha256(password) || uint16BE(pad0Len) || pad0`, `cmdSettings(4)` with MD5 of padding scheme, `cmdSYN(1)` (`dataLen=0`) immediately followed by `SocksAddr` in first `cmdPSH(2)`, handles `cmdSYNACK(7)`, `cmdWaste(0)`, `cmdAlert(5)`, `cmdUpdatePaddingScheme(6)`, `cmdHeartRequest(8)`/`cmdHeartResponse(9)`, `cmdServerSettings(10)`, plus UoT v2 UDP relay.
- **TUIC v5 (`tuic.go`)**: `Authenticate(0x00)` with RFC 5705 `ExportKeyingMaterial(string(uuid[16]), []byte(password), 32)`, `Connect(0x01)` with TUIC address encoding (`0x00` FQDN / `0x01` IPv4 / `0x02` IPv6 / `0xff` None), `Packet(0x02)` in `native` (datagram) or `quic` (uni-stream) modes with fragmentation, `Dissociate(0x03)`, and periodic `Heartbeat(0x04)`.
- **Hysteria2 (`hysteria2.go`)**: HTTP/3 `POST https://hysteria/auth` (`Hysteria-Auth`, expects HTTP `233`), QUIC varint `0x401` TCP request stream, and fragmented QUIC datagram UDP relay.

## 4. Pure-Go TUN, Fake-IP DNS, Sniffing & Rule-Sets

- **Sniffer (`pkg/sniff`)**: Bounds-checked TLS ClientHello SNI parser (TCP record + raw QUIC CRYPTO frame), HTTP/1.x `Host` extractor, and RFC 9001 QUIC v1 Initial packet decryptor (HKDF-SHA256 + AES-128-ECB header protection + AES-128-GCM).
- **Rule-Sets (`pkg/ruleset`)**: Byte-accurate pure-Go decoder/encoder for standard binary `.srs` rule-sets (v1–v3, zlib + `uvarint` rules + succinct reversed-label domain trie + merged sorted IPv4/IPv6 interval tables with big-endian `uint64` count + AdGuard matcher + logical AND/OR/invert), plus text `.list` and JSONC source formats.
- **DNS & Gateway Mode (`pkg/dns`, `pkg/engine/gateway.go`)**: Static exact and wildcard `*.suffix` `dns.hosts` (IPv4/IPv6) evaluated first, followed by RFC 2544 Fake-IP pool (`198.18.0.0/15`) synthesizing `A` (TTL 1s) and `AAAA` NODATA while forwarding direct domains upstream. Gateway Mode exposes `ServeUDP` on `gateway.dns_listen` with dynamic toggle via `POST /gateway`.
- **Dual-Stack TUN Stack (`pkg/tun`)**: Kwik's self-owned lean pure-Go IPv4 + **IPv6** L3→stream engine (no gVisor, no CGo) with `sync.Pool` packet buffers. Supports Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), macOS native `utun` (`PF_SYSTEM`/`SYSPROTO_CONTROL` with non-blocking FD and 4-byte `AF_INET`/`AF_INET6` framing), Windows dynamic `wintun.dll` (`syscall.NewLazyDLL` with `sessionMu` R/W guard), generic `OpenFromFD` + `SetSocketProtector` hooks for mobile `VpnService`/`NetworkExtension` integration, and in-memory `PipeDevice` for unprivileged tests.

## 5. Embedded Kwikr (`KTP/1`) Subsystem (`pkg/ktp`)

Pure stdlib Go embedding of Kwikr's `KTP/1` edge daemon (distinct from a Layer-3 WireGuard mesh VPN):
- Ephemeral P-256 ECDH + HKDF-SHA-256 + AES-256-GCM encrypted `KTP/1` signaling & `0x12` binary relay frames over `/ws`.
- In-process headless `EdgePeer` (`/status`, `/wol`, LAN Drive, Drop-to-Home Inbox).
- Optional SSRF-hardened `/tcp` WebSocket bridge that can route through Kwik's router when `route_via_kwik: true`.
- **`KTP Egress` Exit Node (`/ktp-exit`, `/ktp-exit/info`)**: Authenticated, ephemeral P-256 ECDH + HKDF-SHA-256 + cached AES-256-GCM (`SessionCipher` + 32 KB `sync.Pool`, 10s handshake deadline) full-duplex **TCP and UDP-over-KTP (UoT)** egress proxy with optional **`KTP Direct`** authenticated UDP upgrade (600ms probe with automatic WebSocket relay fallback). Blocks loopback, link-local, cloud metadata (`100.100.100.200`), and RFC1918/CGNAT ranges per connection and per UDP datagram by default.
- **`KTP Grants` (`grants`, `GET /api/grants`)**: Scoped, optionally expiring ACL tokens (`id`, `secret`, `scopes`, `allowed_cidrs`, `allowed_ports`, `expires_at`) verified with constant-time comparison; `/api/grants` exposes masked metadata only (never secrets).
- **`KTP Funnel` (`/ktp-funnel/<name>/...`)**: Authenticated HTTP/WS reverse proxy exposing named local services while stripping path prefixes and never forwarding `token` / `X-Kwikr-Token` upstream.
- **`KTP Shell` (`/ktp-ssh`)**: Ephemeral P-256 ECDH + cached AES-256-GCM named-target SSH/TCP relay (`ssh_targets`). Refuses arbitrary host dialing, exposes only target names in `/api/health`, and pairs with `kwik ssh-proxy` as an OpenSSH `ProxyCommand`.
- `/api/health` and `/api/wol` HTTP endpoints in the same slim static binary.

## 6. Control Plane, Observability, Hot-Reload & Sandbox (v0.6.1-alpha.2)

- **Release Distributions**: Core CLI `cmd/kwik` (`CGO_ENABLED=0`) supports both `"mode": "client"` and `"mode": "server"`. Desktop GUI (`clients/desktop`), ABI-split Android APKs (`arm64-v8a` / `armeabi-v7a` / `x86_64`, no universal), 7-arch OpenWrt `.ipk` / `.tar.gz` bundles (`packaging/openwrt/`), macOS menu bar (`clients/macos-menubar`), and standalone `web-board/` ship as separate bilingual (ZH/EN) packages.
- **Observability & Live Control**: `ConnTracker` tracks active streams (`/connections`, `DELETE /connections/{id}`, `POST /connections/kill`), 500-entry request ring buffer (`/requests`), SSE `/events`, Prometheus `/metrics`, CORS + Private Network Access headers, optional `api_secret` constant-time auth, plus `kwik ctl` & `kwik top`.
- **Atomic Hot-Reload (`pkg/engine/reload.go`)**: `atomic.Pointer[router.Router]` swaps compiled rules and local/remote rule-sets with zero connection drop via `SIGHUP`, `POST /reload`, `route.watch_config`, or `route.rule_set_update_sec`.
- **Sticky Outbound Groups (`pkg/engine/group.go`)**: `"selector"`, `"fallback"`, and `"urltest"` with per-host sticky affinity (`sticky_ttl_sec`, default 600s) and 30s failure cooldown with automatic failover.
- **Rule Compiler (`pkg/nlrule`)**: Bilingual (ZH/EN) intent parser expanding 12 built-in presets into `config.Rule`.
- **Agent Sandbox (`pkg/engine/sandbox.go`)**: Isolated mixed proxy (`127.0.0.1:10815`) enforcing DNS-resolved private/loopback/CGNAT/link-local/metadata IP denial, optional domain/preset allowlists, and a 200-entry audit ring buffer (`GET /sandbox/audit`).
- **MCP Server (`pkg/mcp`)**: Zero-dependency JSON-RPC 2.0 server (`protocolVersion: 2024-11-05`) exposed over stdio (`kwik mcp -c <cfg>`) and HTTP (`POST /mcp`) with 9 tools (`kwik_health`, `kwik_route_explain`, `kwik_probe`, `kwik_select_outbound`, `kwik_compile_nl_rule`, `kwik_sandbox_audit`, `kwik_connections`, `kwik_reload_rules`, `kwik_doctor`).

## 7. Release & Milestone History

| Milestone | Tag / Ref | Summary |
| :--- | :--- | :--- |
| **Milestone 1** | `f35f870` | `KPP/1` wire protocol, JSONC config parser, mixed SOCKS5/HTTP inbound, rule router, loopback E2E tests |
| **Milestone 2** | `385f29f` | Dual outer transports (`uTLS/REALITY` TCP passthrough + `QUIC/H3` UDP with `"dual"` / `"auto"` fallback), `pkg/sub` URI parser |
| **Milestone 3** | `2a10cac` | Self-owned `XTLS REALITY` client, pure-Go WebSocket, pure-Go BLAKE3-256, `Shadowsocks` (AEAD + SIP022 2022 + EIH), `AnyTLS v2`, `TUIC v5`, `Hysteria2`, `import-uri` / `quick` |
| **Milestone 4** | `v0.4.0-alpha.1` | Pure-Go TUN + Fake-IP DNS, binary `.srs` v1–v3 rule-sets + succinct domain trie + IP interval binary search, TLS/HTTP/QUIC SNI sniffer, embedded Kwikr `KTP/1`, custom ports (`10810` / `10811` / `8787`) |
| **Milestone 5** | `v0.5.1-alpha.1` | Control API (`/health`, `/explain`, `/probe`, `/select`, `/nl-rule`, `/sandbox/audit`), MCP server (stdio + HTTP `/mcp`), rule compiler, Agent Sandbox (`:10815`), sticky outbound groups, subscription importer, developer reference docs ([kwik.psprt.workers.dev](https://kwik.psprt.workers.dev)), tag-only GitHub Release workflow |
| **Milestone 6** | `v0.6.1-alpha.1` | Observability (`/connections`, `/requests`, `/events`, `/metrics`, `kwik ctl`, `kwik top`), Gateway Mode + static `dns.hosts`, atomic hot-reload, dual-stack IPv6 TUN + `sync.Pool`, `KTP Direct` UDP upgrade + masked `/api/grants`, standalone bilingual `web-board/`, separate `clients/desktop` (incl. `windows/arm64`), `clients/android`, `clients/macos-menubar`, bilingual `docs-site/`, MIT `LICENSE` |
| **Milestone 7** | `v0.6.1-alpha.3` | Hex Gateway brand mark, runtime global outbound modes (`rule`/`global`/`direct`/custom + `POST /mode` + `GET/PATCH /configs`), Linux `redirect`/`tproxy` + `SO_MARK` + `splice(2)` zero-copy, dual `nftables`/`iptables` auto-firewall (`pkg/fw`), RFC 7323 Window Scaling (4 MiB) & `IFF_VNET_HDR` TUN, optional eBPF probe (`pkg/ebpf`), pure-Go DHCPv4 (`pkg/gateway`), `kwik bench`, ABI-split Android APKs & 7-arch OpenWrt `.ipk`/`.tar.gz` |
| **Milestone 8** | `v0.6.1-alpha.4` | JSON Schema (`kwik.schema.json`), comment-preserving JSONC formatter (`kwik fmt`, `POST /config/format`, `POST /config/validate`), modular `includes` globs, `sub.Manager` rollback cache, dual-stack IPv6 `nftables`/`ip6tables`, Fake-IPv6 (`fc00::/18`) + pure-Go DoT/DoH/DoQ + split DNS + TTL cache, `src_ip_cidr`/`in_interface`/`process_name` routing, per-connection `dns_ms`/`dial_ms`, `kwik doctor` + `GET /doctor` + 9th MCP tool `kwik_doctor`, Sandbox temporary grants & `max_req_per_min` rate limiting |
