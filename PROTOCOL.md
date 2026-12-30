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
