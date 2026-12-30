# KPP/1 & Route A-Lite Protocol Architecture

## 1. KPP/1 Native Protocol

KPP/1 (Kwik Proxy Protocol v1) supports **dual composable outer transports**:

- **TCP Path (`tls` / `reality`)**: TLS 1.3 or uTLS browser-fingerprinted handshake with REALITY-style 32-byte `SessionID` HMAC authentication (`[shortID(8B) || timestamp(8B BE) || hmac(16B)]`). Unauthorized TCP probes are transparently spliced untouched to the configured `dest` / `fallback` decoy host.
- **UDP Path (`quic`)**: QUIC / HTTP/3 (`quic-go v0.51.0`). Control stream `0` performs the KPP/1 mutual PSK handshake; each proxied TCP connection maps to an independent bidirectional QUIC stream (zero head-of-line blocking), and UDP relays over native RFC 9221 unreliable datagrams.
- **Combined Modes**: Server `"dual"` binds TCP and UDP on the same port; client `"auto"` races/attempts QUIC first (2s timeout) and transparently falls back to uTLS/REALITY TCP.

## 2. Standard XTLS REALITY Client (`pkg/transport/xtls_reality.go`)

For interoperating with existing Xray / transparent proxy / mihomo airport servers:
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

## 4. Pure-Go TUN, Fake-IP DNS, Sniffing & Rule-Sets (Milestone 4)

- **Sniffer (`pkg/sniff`)**: Bounds-checked TLS ClientHello SNI parser (TCP record + raw QUIC CRYPTO frame), HTTP/1.x `Host` extractor, and RFC 9001 QUIC v1 Initial packet decryptor (HKDF-SHA256 + AES-128-ECB header protection + AES-128-GCM).
- **Rule-Sets (`pkg/ruleset`)**: Byte-accurate pure-Go decoder/encoder for `transparent proxy` binary `.srs` v1–v3 (zlib + `uvarint` rules + succinct reversed-label domain trie + merged sorted IPv4/IPv6 interval tables with big-endian `uint64` count + AdGuard matcher + logical AND/OR/invert), plus Clash/Surge `.list` and JSONC source formats.
- **Fake-IP DNS (`pkg/dns`)**: RFC 2544 pool (`198.18.0.0/15`) with bidirectional domain↔IPv4 ring mapping; synthesizes `A` (TTL 1s) and `AAAA` NODATA for proxied domains while forwarding direct domains upstream.
- **TUN Stack (`pkg/tun`)**: `lean userspace TUN`-inspired lean pure-Go L3→stream engine (no gVisor). Handles Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) and in-memory `PipeDevice` for unprivileged tests, with userspace TCP handshake/ACK/retransmission/FIN, NAT UDP session table, UDP `:53` DNS hijack, Fake-IP restoration, and SNI sniffing.

## 5. Embedded Kwikr (`KTP/1`) Subsystem (`pkg/ktp`)

Pure stdlib Go embedding of Kwikr's `KTP/1` edge daemon (distinct from a Layer-3 WireGuard mesh VPN like Tailscale):
- Ephemeral P-256 ECDH + HKDF-SHA-256 + AES-256-GCM encrypted `KTP/1` signaling & `0x12` binary relay frames over `/ws`.
- In-process headless `EdgePeer` (`/status`, `/wol`, LAN Drive, Drop-to-Home Inbox).
- Optional SSRF-hardened `/tcp` WebSocket bridge that can route through Kwik's router when `route_via_kwik: true`.
- `/api/health` and `/api/wol` HTTP endpoints in the same slim static binary.

## 6. AI-Era Control Plane, Sticky Groups & Sandbox (v0.5.0-alpha.1)

- **Single Binary Client/Server**: `kwik` uses one static binary for both `"mode": "client"` and `"mode": "server"` (no separate server binary).
- **Sticky Outbound Groups (`pkg/engine/group.go`)**: `"selector"`, `"fallback"`, and `"urltest"` with per-host sticky affinity (`sticky_ttl_sec`, default 600s) so long-lived LLM SSE/WebSocket sessions stay pinned to a stable healthy exit IP with automatic failover on dial errors.
- **Natural-Language Rule Compiler (`pkg/nlrule`)**: Bilingual (ZH/EN) intent parser expanding presets (`openai`, `anthropic`, `gemini`, `cursor`, `github`, `ai`, `cn`, `ads`, `lan`, `youtube`, `telegram`, `bilibili`), explicit domains, CIDRs, ports, networks, and protocols into valid JSONC `config.Rule`.
- **AI Agent Sandbox (`pkg/engine/sandbox.go`)**: Dedicated isolated mixed proxy (`127.0.0.1:10815`) enforcing DNS-resolved private/loopback/CGNAT/metadata IP denial, optional domain/preset allowlists, and a 200-entry audit ring buffer (`/sandbox/audit`).
- **Native MCP Server (`pkg/mcp`)**: Zero-dependency JSON-RPC 2.0 server (`protocolVersion: 2024-11-05`) exposed over both stdio (`kwik mcp -c <cfg>`) and HTTP (`POST /mcp`) with 6 tools (`kwik_health`, `kwik_route_explain`, `kwik_probe`, `kwik_select_outbound`, `kwik_compile_nl_rule`, `kwik_sandbox_audit`).
