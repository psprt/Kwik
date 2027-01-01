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

## 3. Interoperable Transport Adapters (`pkg/outbound/`, `pkg/transport/`)

- **Shadowsocks / SIP022 2022 (`shadowsocks.go`)**: Legacy AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) and SIP022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) with optional SIP023 multi-user EIH identity headers, composable over `tcp`, `tls`, `utls`, `reality`, and `ws+*`.
- **AnyTLS v2 (`anytls.go`)**: `sha256(password) || uint16BE(pad0Len) || pad0`, `cmdSettings(4)` with MD5 of padding scheme, `cmdSYN(1)` (`dataLen=0`) immediately followed by `SocksAddr` in first `cmdPSH(2)`, handles `cmdSYNACK(7)`, `cmdWaste(0)`, `cmdAlert(5)`, `cmdUpdatePaddingScheme(6)`, `cmdHeartRequest(8)`/`cmdHeartResponse(9)`, `cmdServerSettings(10)`, `min_idle_session` warmed pool, plus UoT v2 UDP relay.
- **TUIC v5 (`tuic.go`)**: `Authenticate(0x00)` with RFC 5705 `ExportKeyingMaterial(string(uuid[16]), []byte(password), 32)`, `Connect(0x01)` with TUIC address encoding, `Packet(0x02)` in `native` (datagram) or `quic` (uni-stream) modes with fragmentation, `Dissociate(0x03)`, `Heartbeat(0x04)`, `zero_rtt_handshake`, and `congestion_control` (`bbr`/`cubic`/`new_reno`).
- **Hysteria2 (`hysteria2.go`)**: HTTP/3 `POST https://hysteria/auth` (`Hysteria-Auth`, expects HTTP `233`), QUIC varint `0x401` TCP request stream, fragmented QUIC datagram UDP relay, optional Salamander obfs, and `up_mbps`/`down_mbps` CC hints.
- **VLESS (`vless.go`) & Trojan (`trojan.go`)**: Pure-Go VLESS (including `xtls-rprx-vision` protobuf negotiation and `packet_encoding`) and Trojan (SHA-224 auth), composable over TLS/uTLS/REALITY/WS.
- **WireGuard (`wireguard.go`)**: Pure-Go `Noise_IKpsk2` tunnel with `local_address`, `mtu`, 3-byte `reserved` field, and `keepalive_sec`.
- **MASQUE (`masque.go`) & NaiveProxy (`naive.go`)**: HTTP/3 CONNECT (RFC 9114) and CONNECT-UDP capsules (RFC 9298); HTTP/2 & HTTP/3 padded NaiveProxy tunnels with `extra_headers`.
- **SSH (`ssh.go`), SOCKS5 (`socks.go`), HTTP(S) (`http.go`) & Transport Wrappers**: Universal `detour` chaining across TCP/TLS adapters, `ShadowTLS v3` (`pkg/transport/shadowtls.go`), and `TLS Record Fragment`.
- **Inbound Auth & TLS (`pkg/inbound/mixed.go`)**: `mixed`/`http`/`socks` support multi-user auth (HTTP 407 Basic + SOCKS5 RFC 1929) and TLS termination (including `auto_tls`).

## 4. Pure-Go TUN, Fake-IP DNS, Sniffing & Rule-Sets

- **Sniffer (`pkg/sniff`)**: Bounds-checked TLS ClientHello SNI parser (TCP record + raw QUIC CRYPTO frame), HTTP/1.x `Host` extractor, and RFC 9001 QUIC v1 Initial packet decryptor (HKDF-SHA256 + AES-128-ECB header protection + AES-128-GCM).
- **Rule-Sets (`pkg/ruleset`)**: Byte-accurate pure-Go decoder/encoder for standard binary `.srs` rule-sets (v1–v3, zlib + `uvarint` rules + succinct reversed-label domain trie + merged sorted IPv4/IPv6 interval tables with big-endian `uint64` count + AdGuard matcher + logical AND/OR/invert), plus text `.list` and JSONC source formats.
- **DNS v3, Gateway Mode & Atomic Cache (`pkg/dns`, `pkg/cachefile`, `pkg/engine/gateway.go`)**: Static exact and wildcard `*.suffix` `dns.hosts` (IPv4/IPv6) evaluated first, followed by dual-stack Fake-IP (`198.18.0.0/15`, optional `fc00::/18`), `optimistic` stale-while-revalidate TTL cache, `auto_aaaa_reject`, and ordered `dns.rules` (`query_type`, `action`, `rcode`, `match_response`) routing across `udp://`/`tcp://`/`tls://`/`https://`/`quic://` with per-server `detour`. `cache_file` atomically persists Fake-IP and selected groups (use `/tmp/kwik-cache.json` on OpenWrt). Gateway Mode exposes `ServeUDP` on `gateway.dns_listen` with dynamic toggle via `POST /gateway`.
- **Router v3 & Firewall Hardening (`pkg/router`, `pkg/fw`)**: Declarative actions (`sniff`, `hijack-dns`, `resolve`, `reject`, `bypass`, `route`), `ip_is_private`, `inbound`, `outbound_mode` scalar/array matching, `network: ["icmp"]`, `subnet_rules` automatic mode switching, batch `rule_set` `{tag}` expansion, and `fe80::/10` source/destination link-local exclusion across `ip6tables` and `nftables`.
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

## 6. Control Plane, MITM Inspection, ConnTrace & Sandbox (`v0.6.1-alpha.5`)

- **Release Distributions**: Core CLI `cmd/kwik` (`CGO_ENABLED=0`) supports both `"mode": "client"` and `"mode": "server"` with single-template `profiles` + `--profile`/`--set` overrides and `low_memory` compaction. Desktop GUI (`clients/desktop`), ABI-split Android APKs (`arm64-v8a` / `armeabi-v7a` / `x86_64`, no universal), 7-arch OpenWrt `.ipk` / `.tar.gz` bundles (`packaging/openwrt/`, incl. `kwik-ram.sh`), macOS menu bar (`clients/macos-menubar`), and standalone `web-board/` ship separately.
- **MITM Inspection & ConnTrace (`pkg/mitm`, `pkg/engine/tracker.go`)**: Pure-Go HTTP/HTTPS inspection engine with Gzip/Deflate/Brotli body rewrite, `reject-tinygif`, structured `RewriteDiff`, live `/mitm/rules` CRUD, parent `conn_id`/`seq` sub-request correlation, and `ConnTrace` lifecycle events (`accept → route → dns → dial → close/killed`) exposed via `/connections/{id}/trace` and `/connections/{id}/subrequests`.
- **External Controller API & Embedded `Kwik Board` (`pkg/engine/controller_api.go`)**: Embeds the bilingual standalone `Kwik Board` (`pkg/engine/ui/index.html`) directly at same-origin `/ui/` (avoiding HTTPS→HTTP Mixed Content on mobile Safari) alongside `/version`, `/rules`, `/proxies`, `/proxies/{name}/delay`, `/group/{name}/delay`, `/dns/query`, and `POST /cache/fakeip/flush`.
- **Observability & Live Control**: `ConnTracker` tracks active streams (`/connections`, `DELETE /connections/{id}`, `POST /connections/kill`), 500-entry request ring buffer (`/requests`), SSE `/events`, Prometheus `/metrics`, CORS + Private Network Access headers, optional `api_secret` constant-time auth, plus `kwik ctl` (`groups`, `trace`, `captures`, `flush-fakeip`, `doctor`) & `kwik top`.
- **Atomic Hot-Reload (`pkg/engine/reload.go`)**: `atomic.Pointer[router.Router]` swaps compiled rules and local/remote rule-sets with zero connection drop via `SIGHUP`, `POST /reload`, `route.watch_config`, or `route.rule_set_update_sec`.
- **Policy Groups (`pkg/engine/group.go`)**: `"selector"`, `"fallback"`, `"urltest"`, `"smart"` (EWMA TTFB + success rate + failure penalty + sticky affinity), and `"load-balance"` (`round-robin` / `consistent-hashing`), with RE2 `filter`/`exclude_filter` and `interrupt_exist_connections`.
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
| **Milestone 9** | `v0.6.1-alpha.5` | Single-template `profiles` + `--profile`/`--set`, atomic `cache_file`, batch `{tag}` rule-sets, DNS v3 (`detour`, ordered rules, `auto_aaaa_reject`, `optimistic`), Router v3 (`action`, `subnet_rules`, `outbound_mode` scalar/array), `smart` (EWMA TTFB) & `load-balance` groups, full interoperable adapters (`VLESS` Vision, `Trojan`, `WireGuard`, `MASQUE`, `NaiveProxy`, `ShadowTLS v3`, `TLS Fragment`, `SSH`, `SOCKS5`/`HTTP(S)`, universal `detour`, inbound auth+TLS), MITM (`Brotli`/`Deflate`, `reject-tinygif`, `RewriteDiff`, `/mitm/rules`), `ConnTrace` & sub-request tracing, External Controller API + embedded `Kwik Board` (`/ui/`), OpenWrt `fe80::/10` exclusion + `low_memory` + `kwik-ram.sh` + `doctor` `security_warnings`, Android group probe & `ImportURI` fixes |
