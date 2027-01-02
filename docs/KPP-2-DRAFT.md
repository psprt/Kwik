# KPP/2（Kwik Proxy Protocol v2）协议草案规范

> **状态**：Draft v0.1（架构设计蓝图，尚未实现代码）
> **目标包路径**：`github.com/psprt/kwik/pkg/kpp2`
> **前代参考**：`pkg/kpp/{wire.go,crypto.go,handshake.go,mux.go}`（KPP/1）
> **日期**：2027-01-02
> **编写原则**：零歧义、自包含——即使完全脱离历史对话，仅凭本文档即可 100% 还原协议语义、字节级线格式、密钥调度、Go 接口与分阶段验收标准。

---

## 1. 背景、定位与 KPP/1 现存瓶颈审计

KPP/1 已在 `pkg/kpp` 中验证了纯 Go（`CGO_ENABLED=0`）、零外部依赖、混合抗量子（`X25519 + ML-KEM-768 + PSK`）、主动探测透明回落（`PeekConn` + `SpliceFallback`）与三层 QoS 多路复用的可行性。但在面向**高吞吐、低内存路由器（512 MiB ARM64/MIPS）、强 DPI 对抗与移动端弱网漫游**时，对照当前源码仍存在 10 项结构性瓶颈：

| 编号 | 现有实现位置（KPP/1） | 具体瓶颈 / 缺陷 | KPP/2 解决策略 |
| :--- | :--- | :--- | :--- |
| B-01 | `handshake.go:15-17,84-90` | 握手首包前 3 字节为明文魔数 `0x4B 0x50 0x01`（`"KP\x01"`），时间戳 `hdr[4:12]` 与 `padLen` 明文传输，存在静态特征风险 | **全密文信封头（Encrypted Envelope Header）**：首包从字节 0 起即不可区分于均匀随机字节流 |
| B-02 | `handshake.go:58-137` | 必须完整 1-RTT 握手后才能发送 `FrameOpenTCP`，冷启动首字节延迟偏高 | **0-RTT 会话票据（`ResumptionTicket`）**：在 Flight 1 携带早期数据与首个 `OpenTCP` |
| B-03 | `crypto.go:62-70` | 单一全局 `PSK`，无法区分多用户、无法做按用户限速/配额/吊销 | **多用户标识 `uTag`**：每人独立 32B `user_key`，O(1) 常量时间查找 + 独立 ACL/配额 |
| B-04 | `wire.go:55-68` | 固定 `writeRecord` + 每次加密分配 `plain`/`ct` 新切片；无 `writev` 批量合并 | **`sync.Pool` 零分配缓冲池 + `net.Buffers`（`writev`）合批刷写** |
| B-05 | `mux.go:28-30,104-122` | `queues[3]` 无上限切片，单条慢流可引发连接级队头阻塞（HoL）甚至 OOM | **双级信用流控（`FrameWindowUpdate`）+ 有界 4 级 DRR 公平调度器** |
| B-06 | `mux.go:381-394` | 仅有粗粒度 `FrameCloseTCP`，无半关闭（half-close）与结构化错误码 | **显式拆分 `FrameFin`（有序半关闭）与 `FrameRst`（带 `0x00..0x08` 错误码）** |
| B-07 | `crypto.go:82-92` | 仅支持 `AES-256-GCM`，在无 AES-NI/CE 的 MIPS/softfloat 老路由上吞吐受限 | **AEAD 密码套件协商**：`0x01 = AES-256-GCM`，`0x02 = ChaCha20-Poly1305` |
| B-08 | `wire.go:58-63` | 固定简单随机填充（`<1024B` 填 `0..48B`），未针对内层 TLS 1.3 握手包长分布塑形 | **可编程填充引擎（`FramePaddingPolicy`）+ 空闲噪声帧（`FrameChaff`）** |
| B-09 | `mux.go` 全局 | 内层已加密 TLS 1.3 仍再经外层 AES-GCM 二次加密，产生 TLS-in-TLS 双重加密特征与 CPU 浪费 | **内层 TLS 1.3 自动直通（`ModeDirectSplice`）**：双向确认屏障后零拷贝直通 |
| B-10 | `mux.go` 全局 | 无会话迁移与长连接密钥轮换；单条 TCP 断流即丢弃全部复用子流 | **传输无关 `SessionID(16B)` + `FrameMigrate` + `FrameKeyUpdate` 连续前向安全** |

---

## 2. 核心设计目标、威胁模型与非目标

### 2.1 设计目标（Goals）
1. **抗主动探测与 DPI 不可区分性**：任何未持有合法 `group_key`/`user_key` 的探测者、重放者、篡改者均无法从字节流、响应时间或关闭行为区分 KPP/2 与后端伪装服务（`dest`/`fallback`）。
2. **抗“先存储后解密”（HNDL）量子威胁**：强制默认混合后量子密钥交换 `X25519 + ML-KEM-768`（Go 标准库 `crypto/mlkem`），可选升级 `ML-KEM-1024`。
3. **高吞吐与低内存兼得**：在 Linux `x86_64` 与 OpenWrt ARM64（512 MiB 内存，`low_memory: true`）上，目标吞吐达 KPP/1 的 **2× 以上**，稳态常驻 RSS **`<= 16 MiB`**。
4. **移动弱网零断流漫游**：Wi-Fi ↔ 5G 切换、NAT 重绑定或底层 TCP/XHTTP 连接断开时，依托 `SessionID` 与重放缓冲环实现子流无损续传。
5. **内建 AI 时代与分布式可观测性**：支持可选加密的 `MetaTLV`（`AppProfile`、`TraceParent`、`EgressHint`），默认关闭保障最小元数据暴露。
6. **平滑兼容 KPP/1**：服务端支持 `"version": "auto" | "1" | "2"` 同端口双栈共存，零额外 RTT，无迁移断层。

### 2.2 威胁模型（Threat Model）
- **被动观察者**：可全量记录流量、包长分布、包间到达间隔（IAT），未来可能拥有容错量子计算机。
- **主动探测者**：可向服务端重放历史抓包、翻转任意比特、发送畸形长度/HTTP/TLS 探针并比对延迟与 FIN/RST 特征。
- **恶意/泄露单用户**：单用户凭据泄露不得影响其他用户密钥隔离，也不得读取服务端 `group_key` 外的其他会话。
- **非目标（Non-Goals）**：KPP/2 不取代操作系统级全盘加密或端到端应用层身份认证，也不内置公共节点发现/订阅目录。

---

## 3. 密码学原语与密钥调度（Crypto Suite & Key Schedule）

### 3.1 密钥交换与密码套件枚举

| 字段 | 枚举值 | 算法 | 适用场景 |
| :--- | :--- | :--- | :--- |
| `kex_suite` | `0x01`（默认强制） | `X25519 + ML-KEM-768` | 全平台默认，兼顾抗量子与握手体积（`ek=1184B, ct=1088B`） |
| `kex_suite` | `0x02`（可选高安全） | `X25519 + ML-KEM-1024` | 对安全余量要求极高的专线场景（`ek=1568B, ct=1568B`） |
| `aead_suite` | `0x01` | `AES-256-GCM` | `x86_64`（AES-NI）、ARM64（Crypto Ext）首选 |
| `aead_suite` | `0x02` | `ChaCha20-Poly1305` | MIPS/softfloat、无硬件 AES 加速的嵌入式设备首选 |

### 3.2 多用户密钥层次与 `uTag` 认证
每个部署配置一个 32 字节 **`group_key`**（用于信封头加密，避免首包泄露用户身份），以及一个或多个 32 字节 **`user_key`**（对应唯一 `user_id` 字符串、ACL、速率与配额）：

```text
hdr_key   = HKDF-SHA256(ikm = group_key,   salt = client_nonce[16B], info = "KPP2-HDR-KEY", 32)
uTag      = HMAC-SHA256(key = user_key,    msg  = client_nonce[16B] || "KPP2-UID")[:8]
```

- 服务端在解密内层信封头后，用预建 `map[[8]byte]*UserEntry`（或按时间桶预计算的索引）完成常量时间验证；查无此 `uTag` 或超额/过期/吊销时，立即返回 `ErrFallback` 并把完整 `PeekConn` 字节流原样拼接入伪装后端 `fallback`。
- **单用户兼容简写**：若仅配置单个 `psk`，则自动派生 `group_key = HKDF(psk, nil, "KPP2-GROUP", 32)`、`user_key = HKDF(psk, nil, "KPP2-USER0", 32)`。

### 3.3 全转录绑定会话密钥派生（Transcript-Bound KDF）
记客户端握手明文帧字节（含加密头与随机填充）为 `C_init`，服务端响应完整字节为 `S_resp`：

```text
transcript_hash = SHA256(C_init || S_resp)
ecdh_shared     = X25519(priv, peer_pub)          // 32B
pq_shared       = ML-KEM.Decapsulate(dk, ct)      // 32B
ikm             = ecdh_shared || pq_shared || user_key

master_secret   = HKDF-Extract(salt = client_nonce || server_nonce, ikm = ikm)
c2s_secret      = HKDF-Expand(master_secret, "KPP2 c2s traffic" || transcript_hash, 32)
s2c_secret      = HKDF-Expand(master_secret, "KPP2 s2c traffic" || transcript_hash, 32)
c2s_iv_salt     = HKDF-Expand(master_secret, "KPP2 c2s iv"      || transcript_hash, 4)
s2c_iv_salt     = HKDF-Expand(master_secret, "KPP2 s2c iv"      || transcript_hash, 4)
exporter_base   = HKDF-Expand(master_secret, "KPP2 exporter"    || transcript_hash, 32)
```

- 确定性 12 字节 Nonce：`nonce = iv_salt[0:4] || uint64BE(seq)`（严格递增，禁止复用）。
- 记录层 AAD（Associated Data）：每帧的 2 字节外层密文长度前缀 `len_be[0:2]` 作为 AAD 参与 AEAD 校验，防止长度篡改与跨记录剪切攻击。

### 3.4 连续前向安全密钥轮换（`FrameKeyUpdate 0x0E`）
为防止超长连接密钥寿命过长或单方向流量逼近 GCM 安全性边界：
- **触发阈值（任一满足）**：单方向发送字节达到 **`1 GiB`**（`1 << 30`）、距上次轮换超过 **`3600 秒`**，或累计帧数达到 **`2^24`**。
- **轮换公式**：
```text
next_secret = HKDF-Expand(cur_secret, "KPP2-KEY-UPD", 32)
next_iv     = HKDF-Expand(cur_secret, "KPP2-IV-UPD",  4)
// 新密钥启用后 seq 归零，epoch += 1
```
- `FrameKeyUpdate` 载荷：`epoch (uint32BE)` + `req_reply (uint8)`。发送方在写入该帧后**立即**切换发送端密钥；接收方解密该帧后**立即**切换接收端密钥；若 `req_reply == 1`，接收方必须在 `Control` 最高优先级队列回送一条 `req_reply == 0` 的 `KeyUpdate`。

---

## 4. 握手流程、0-RTT 早期数据与会话恢复

### 4.1 1-RTT 完整握手线格式（ClientInit / ServerResp）

```text
Client (C)                                                Server (S)
  |-- ClientInit: nonce(16B) || AEAD_hdr(inner_hdr) ------>|  (解密失败 -> PeekConn 透明回落)
  |               || ek_pq || pad || auth_tag(32B)         |  (查 uTag / 时窗 / 防重放缓存)
  |<-- ServerResp: s_nonce(16B) || AEAD_hdr(s_inner) ------|  (Encapsulate -> ct_pq)
  |                || ct_pq || s_pad || s_tag(32B)         |
  |<== 双向加密帧（AEAD_c2s / AEAD_s2c，seq 从 0 开始） ===>|
```

**`ClientInit` 字节布局：**

| 偏移 / 字段 | 长度 | 加密方式 | 说明 |
| :--- | :--- | :--- | :--- |
| `client_nonce` | 16B | 明文随机 | CSPRNG 生成，同时作为 `hdr_key` 盐与 `AEAD_hdr` 前 12B Nonce |
| `hdr_ct_len` | 2B（`enc`） | 可隐式固定 | 内层定长头密封后为固定 `72B + 16B tag = 88B`（无需明文长度！） |
| `inner_hdr`（明文共 72B） | 88B 密文 | `AEAD(hdr_key, nonce=client_nonce[:12], aad=client_nonce)` | 含下列字段，**完全隐藏版本号、时间戳与 `uTag`**： |
| ├─ `ver` | 1B | 信封内 | 固定 `0x02` |
| ├─ `flags` | 1B | 信封内 | `0x01=PQ768`, `0x02=PQ1024`, `0x04=HAS_TICKET(0-RTT)`, `0x08=MIGRATE`, `0x10=SPLICE_CAP` |
| ├─ `aead_suite` | 1B | 信封内 | `0x01=AES-256-GCM`, `0x02=ChaCha20-Poly1305` |
| ├─ `reserved` | 1B | 信封内 | 置 `0x00`（未来扩展保留） |
| ├─ `unix_sec` | 8B | 信封内 | 大端 `uint64` 秒级时间戳，容忍 `±90s` 时钟漂移 |
| ├─ `uTag` | 8B | 信封内 | 用户认证标签，用于 O(1) 查找 `user_key` |
| ├─ `c_x25519_pub` | 32B | 信封内 | 客户端临时 X25519 公钥 |
| ├─ `session_id` | 16B | 信封内 | 本次会话唯一 ID（或迁移目标 `SessionID`） |
| ├─ `pad_len` | 2B | 信封内 | 大端 `uint16`，随机填充长度 `0..1024`（或按策略） |
| ├─ `early_len` | 2B | 信封内 | 仅当 `flags & 0x04` 时非零，紧随 `pad` 的 0-RTT 密文长度 |
| `ek_pq` | 1184B / 1568B | 原始公钥 | ML-KEM-768（1184B）或 ML-KEM-1024（1568B）封装公钥 |
| `pad` | `pad_len` B | 随机字节 | CSPRNG 噪声填充，破坏包长特征 |
| `auth_tag` | 32B | HMAC | `HMAC-SHA256(user_key, client_nonce || inner_hdr_ct || ek_pq || pad)` |

> **关键防探测细节**：内层头总长度严格固定（解密前无需读取任何长度字段），若 `AEAD(hdr_key)` 解密失败、`ver != 0x02`、时间戳超窗、`uTag` 未知或 `auth_tag` 校验失败，服务端**不得**回写任何错误字节或立即 RST，而是以 `PeekConn` 携全部已读字节透明拼接到伪装后端 `fallback`。

**`ServerResp` 字节布局：**

| 字段 | 长度 | 说明 |
| :--- | :--- | :--- |
| `server_nonce` | 16B | CSPRNG 随机盐（前 12B 兼作服务端头 AEAD Nonce） |
| `s_inner_ct` | 54B + 16B tag | `AEAD(hdr_key, s_nonce[:12], aad=auth_tag)` 加密：`ver(1B) || flags(1B) || aead_suite(1B) || s_x25519_pub(32B) || pad_len(2B) || ticket_len(2B) || policy_flags(1B) || reserved(14B)` |
| `ct_pq` | 1088B / 1568B | ML-KEM 密文 |
| `s_pad` | `pad_len` B | 服务端随机填充 |
| `s_tag` | 32B | `HMAC-SHA256(user_key, auth_tag || server_nonce || s_inner_ct || ct_pq || s_pad)` |

### 4.2 会话票据（`ResumptionTicket`）与 0-RTT 早期数据
- **票据签发**：服务端维护 6 小时自动轮换的 `ticket_epoch_key[2]`（保留当前与上一代），在握手成功后可通过 `ticket` 载荷下发加密票据：
  `ticket = epoch_id(4B) || nonce(12B) || AEAD(ticket_epoch_key, {uTag, psk_resumption(32B), expiry, max_early_bytes})`。
- **0-RTT 早期数据流程**：
  1. 客户端携带 `flags |= 0x04`、`ticket` 及用 `early_key = HKDF(psk_resumption, client_nonce, "KPP2-0RTT", 32)` 加密的 `early_payload`（通常为首个 `FrameOpenTCP` 及其首段幂等数据，默认上限 `16 KiB`）。
  2. **重放防护**：服务端将 `(uTag, ticket_nonce, client_nonce)` 写入单次使用 Strike Register（双代滚动 Bloom/Map，窗口覆盖票据有效期）。若命中重复，则**静默拒绝 0-RTT 载荷**并退回正常 1-RTT 握手，绝不断开或暴露原因。
  3. **应用安全约束**：仅允许对**幂等操作**（如 TLS ClientHello、DNS 查询、HTTP GET/HEAD）启用 0-RTT；服务端在 `ServerResp` 中以 `policy_flags & 0x01` 告知 0-RTT 是否被接受。

---

## 5. 帧格式与多路复用引擎 v2（Wire Format & Mux v2）

### 5.1 记录层与帧头格式
外层记录采用 **`len_be(2B) || AEAD(payload_frame, aad=len_be)`**，单帧最大有效载荷 `MaxPayloadSize = 32768`（32 KiB），支持 **`sync.Pool` 分级缓冲池**（`2 KiB` / `8 KiB` / `36 KiB` 三档）与 **`net.Buffers`（`writev`）批量写出**，将小帧合并为一次系统调用。

解密后的帧头固定 **10 字节**：

```text
 0       1       2       3       4       5       6       7       8       9
+-------+-------+-------+-------+-------+-------+-------+-------+-------+-------+
| Type  | Flags |           StreamID (uint32BE)         | Len (uint16BE)| PadLen|
+-------+-------+-------+-------+-------+-------+-------+-------+-------+-------+
|                  Payload (Len bytes)                  |   Pad (PadLen bytes)  |
+-------------------------------------------------------+-----------------------+
```

- `Flags`：bit 0 = `FIN`（附带半关闭，省去额外一帧），bit 1 = `HAS_META`（`OpenTCP`/`OpenUDP` 载荷尾部携带可选 `MetaTLV`），bit 2..3 = `QoS`（`0=Control`, `1=Realtime`, `2=Interactive`, `3=Bulk`）。
- `PadLen`：单字节 `0..255`（配合 `FramePaddingPolicy` 时允许填充至完整 MTU 边界，最大单帧总长不超过 `65535 - 16`）。

### 5.2 完整帧操作码表（18 个 Opcode）

| Opcode | 名称 | QoS 级别 | StreamID | 载荷摘要 |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `FrameOpenTCP` | Realtime | 子流 ID | `Addr` + `[MetaTLV]`（客户端奇数 ID，服务端偶数 ID） |
| `0x02` | `FrameDataTCP` | Interactive/Bulk | 子流 ID | 原始 TCP 字节流（可附 `Flags=FIN`） |
| `0x03` | `FrameFin` | 同最后数据帧 | 子流 ID | 有序半关闭（只关写方向，读方向继续接收直至对端 `Fin`） |
| `0x04` | `FrameOpenUDP` | Realtime | 子流 ID | `uint8 mode`（`0=FullCone`, `1=Connected`）+ `[MetaTLV]` |
| `0x05` | `FrameUDPData` | Realtime | 子流 ID | `frag_hdr(4B)` + `Addr` + UDP 数据报载荷（见 §7.3） |
| `0x06` | `FrameUDPClose` | Realtime | 子流 ID | 释放 UDP 会话与远端 socket |
| `0x07` | `FramePing` | Control | `0` | `uint64BE ts_ns`（可选附带随机填充） |
| `0x08` | `FramePong` | Control | `0` | 回显 `ts_ns` + 接收端估计排队延迟 `uint16BE queue_ms` |
| `0x09` | `FrameWindowUpdate` | Control | `0` 或子流 ID | `uint32BE delta_bytes`（`0`=连接级窗口，非 `0`=子流窗口） |
| `0x0A` | `FrameRst` | Control | 子流 ID | `uint8 err_code` + 可选 UTF-8 短消息（见错误码表） |
| `0x0B` | `FrameSpliceReady` | Control | 子流 ID | `uint8 dir` + `uint64BE offset`（请求切换直通免二次加密，见 §6.1） |
| `0x0C` | `FrameSpliceAck` | Control | 子流 ID | 确认切换屏障，`offset` 后字节直接透传 |
| `0x0D` | `FramePaddingPolicy` | Control | `0` | 服务端动态下发前 N 包填充分布与噪声参数（见 §6.2） |
| `0x0E` | `FrameKeyUpdate` | Control | `0` | `uint32BE epoch` + `uint8 req_reply`（见 §3.4） |
| `0x0F` | `FrameMigrate` | Control | `0` | `session_id(16B)` + `uint64BE last_recv_seq` + `hmac_proof(32B)` |
| `0x10` | `FrameChaff` | Bulk | `0` | 纯随机填充诱饵帧，接收端解密校验后静默丢弃 |
| `0x11` | `FrameGoAway` | Control | `0` | `uint32BE last_stream_id` + `uint8 reason`（优雅排空重启） |
| `0x12` | `FrameTelemetry` | Bulk | `0` | 可选加密 JSON/CBOR 摘要（RTT/丢包/版本协商/FEC 状态） |

**`FrameRst` 结构化错误码：** `0x00=OK/NoError`, `0x01=ConnRefused`, `0x02=HostUnreachable`, `0x03=PolicyDenied`, `0x04=Timeout`, `0x05=FlowControlViolation`, `0x06=QuotaExceeded`, `0x07=ProtocolError`, `0x08=ServerShutdown`。

### 5.3 双级信用流控与有界 4 级 DRR 调度器
- **初始接收窗口**：
  - `low_memory: true`（如 512 MiB OpenWrt）：每子流 **`64 KiB`**，连接总窗口 **`512 KiB`**。
  - 默认模式：每子流 **`256 KiB`**，连接总窗口 **`4 MiB`**（按 RTT×带宽 BDP 自动放大，上限 `4 MiB / 16 MiB`）。
- **回补时机**：当已消费且未回报字节 `>= 初始窗口 / 2` 时发送 `FrameWindowUpdate`。发送方在信用归零时挂起该子流写协程，绝不阻塞同连接上的其他子流。
- **4 级 DRR（Deficit Round-Robin）出站调度**：
  - Tier 0 `Control`（权重绝对优先，但总配额受限防饥饿）
  - Tier 1 `Realtime`（quantum = `4 KiB`，DNS/UDP/SSH/OpenTCP）
  - Tier 2 `Interactive`（quantum = `16 KiB`，网页/API/LLM SSE）
  - Tier 3 `Bulk`（quantum = `64 KiB`，大文件下载/同步）
  - 所有队列设硬上限（默认 `low_memory: 2 MiB`，常规 `16 MiB`），彻底消除 KPP/1 无界切片导致的 OOM 风险。

---

## 6. 反探测、流量整形与直通免双重加密（Anti-DPI & Direct-Splice）

### 6.1 内层 TLS 1.3 自动直通（`ModeDirectSplice`）
参考流式直通设计思想，消除 **TLS-in-TLS 双重加密特征**并大幅降低路由器 CPU 占用：

```text
[状态 0: INSPECTING]
  客户端监听子流前 12 个数据包，检查是否为内层 TLS 1.3 握手（ClientHello / ServerHello）
  且协商 CipherSuite 属于 TLS_AES_128_GCM / TLS_AES_256_GCM / TLS_CHACHA20_POLY1305。
       |
       v (双方均观察到 ServerHello + 首个 ChangeCipherSpec/ApplicationData)
[状态 1: SPLICE_BARRIER]
  仅在“单一独立外层 TCP 流”模式（非多路复用共享流）且 flags & SPLICE_CAP 时触发：
  发送 FrameSpliceReady(offset) ---> 收到 FrameSpliceAck(offset)
       |
       v (offset 之后的字节跳过 KPP/2 AEAD 加解密)
[状态 2: DIRECT_SPLICE]
  Linux 上直接移交 splice(2) 零拷贝转发；其余平台使用 io.CopyBuffer(32KB sync.Pool)。
  若外层为多路复用连接（共享多子流），则自动保留记录层加密仅启用零填充快速通道。
```

### 6.2 可编程填充与噪声引擎（`FramePaddingPolicy`）
服务端可在握手后主动推送填充策略（按用户或域名分组配置），避免客户端硬编码静态指纹：
- `first_n_packets`（默认 `8`）：连接建立后前 N 个业务帧按给定区间集合 `[min, max]` 随机补齐（如模拟常见 HTTPS 握手记录长度分布 `100..200`, `400..650`, `1100..1380`）。
- `coalesce_ms`（默认 `0`，高隐蔽模式 `2..6ms`）：短暂合并微小连续写入，扰乱应用层交互指纹。
- `mtu_target`（默认 `1380`）：在 IPv6/PPPoE 环境下防止外层二次分片。
- `chaff_idle_sec`（默认 `0` 关闭）：按指数分布间隔发送随机长度 `FrameChaff`，对抗静默期流量分析。

---

## 7. 传输层适配、多路径与无缝连接迁移

### 7.1 外层传输适配矩阵

| 传输模式 | 底层载体 | 适用场景 | 特色增强 |
| :--- | :--- | :--- | :--- |
| `reality` | TCP + uTLS 指纹 | 直连 VPS 首选 | 零证书、透明回落伪装站点、支持 `ModeDirectSplice` |
| `quic` | QUIC / HTTP/3 | 弱网/丢包/移动 | 原生流隔离、RFC 9221 数据报、内置连接迁移 |
| `xhttp` | SplitHTTP（H2/H3） | CDN / 严格防火墙 | 上下行分离路径、`X-Padding`、`xmux` 连接池复用 |
| `masque` | RFC 9298 CONNECT-UDP | 标准 HTTP/3 网关 | 与标准基础设施完全兼容 |
| `dual` / `auto` | `quic` + `reality` | 全场景默认 | Happy-Eyeballs v2 并行/阶梯竞速 + EWMA 历史优先 |

### 7.2 传输无关会话迁移（`FrameMigrate 0x0F`）
即使底层是 TCP 或 XHTTP，也能实现 Wi-Fi ↔ 5G 切换零断流：
1. 双方为每条逻辑会话维护一个 **`256 KiB` 环形未确认发送缓冲**（`low_memory` 降为 `64 KiB`）与 `last_recv_seq`。
2. 底层断线后，客户端在 `15s` 保活窗口内建立新物理连接，携带 `flags |= 0x08`、`session_id(16B)`、`last_recv_seq` 及：
   `hmac_proof = HMAC-SHA256(exporter_base, "KPP2-MIGRATE" || session_id || uint64BE(last_recv_seq))`。
3. 服务端校验通过后直接把新物理连接挂回原 `MuxSession`，从对方 `last_recv_seq + 1` 重发缺失帧，所有 TCP/UDP 子流对上层完全无感。

### 7.3 Full-Cone UDP v2、分片与可选 FEC
`FrameUDPData` 载荷前增加 4 字节 **`frag_hdr`**：
- `frag_id (uint16BE)`、`frag_idx (uint8)`、`frag_total (uint8)`（`frag_total == 1` 表示未分片，零额外等待）。
- `frag_total > 1` 时在接收端按 `(stream_id, frag_id)` 重组，超时 `1.5s` 自动丢弃防内存堆积。
- **可选轻量 XOR FEC（`udp_fec: "xor-4"`）**：在高丢包无线/跨洲链路上，每 4 个 UDP 包附带 1 个 XOR 奇偶校验包，单包丢失免重传原地恢复，延迟远优于 TCP。

---

## 8. AI 时代与可观测性原生扩展（Opt-In `MetaTLV`）

当 `Flags & HAS_META` 置位时，`FrameOpenTCP` / `FrameOpenUDP` 地址后紧跟可选 TLV 列表（默认全部关闭，仅在隧道密文内部传输，零外部可见性）：

| TLV Type | 名称 | 值格式 | 用途 |
| :--- | :--- | :--- | :--- |
| `0x01` | `AppProfile` | `uint8` (`0=default, 1=llm-sse, 2=ssh, 3=dns, 4=media, 5=bulk`) | 通知服务端直接对齐 DRR QoS 等级与 `llm` 语义观测/故障转移 |
| `0x02` | `TraceParent` | `uint16 len` + ASCII `conn_id`（如 `c-1042`） | 打通客户端 ↔ 服务端分布式 `ConnTrace`，单抽屉查看双端耗时与丢包 |
| `0x03` | `EgressHint` | `uint8` (`0=auto, 1=ipv4-only, 2=ipv6-only, 3=prefer-v4, 4=prefer-v6`) | 允许客户端按策略指定远端出口双栈偏好 |
| `0x04` | `DeadlineMS` | `uint16BE` | 请求服务端在该预算内完成出站拨号，超时立即回 `FrameRst(0x04)` |

---

## 9. KPP/1 兼容共存、JSONC 配置 Schema 与 Go 工程蓝图

### 9.1 同端口 KPP/1 ↔ KPP/2 自动协商
服务端 `"version": "auto"`（默认兼容）在读入连接首字节后执行零额外 RTT 判定：
1. 先按 KPP/2 固定信封头尝试 `AEAD(group_key)` 解密与 `ver == 0x02` 校验；
2. 若失败且前 3 字节恰好为 `0x4B 0x50 0x01`（KPP/1），则将 `PeekConn` 无损交给现有 `kpp.ServerHandshake`；
3. 两者均失败则立即以 `PeekConn` 透明拼接到伪装后端 `fallback`。

### 9.2 JSONC 配置 Schema 示例（克制、向后兼容）

```jsonc
// 客户端出站示例
{
  "tag": "kpp2-edge",
  "type": "kpp",
  "version": "2",                 // "1" | "2" | "auto"
  "transport": "auto",            // "reality" | "quic" | "xhttp" | "masque" | "dual" | "auto"
  "server": "edge.example.com:443",
  "group_key": "<32B hex/b64>",   // 信封头加密密钥
  "user_key": "<32B hex/b64>",    // 独立用户认证密钥
  "kex_suite": "x25519-mlkem768", // 或 "x25519-mlkem1024"
  "aead_suite": "auto",           // "aes-256-gcm" | "chacha20-poly1305" | "auto"
  "zero_rtt": true,               // 仅幂等首包启用
  "direct_splice": true,          // 内层 TLS 1.3 直通免双重加密
  "migrate": true,                // Wi-Fi <-> 5G 会话迁移
  "udp_fec": "off",               // "off" | "xor-4"
  "padding_profile": "balanced",  // "off" | "balanced" | "strict"
  "send_meta_tlv": false          // 可选：透传 AppProfile / TraceParent
}

// 服务端入站示例
{
  "tag": "kpp-in",
  "type": "kpp",
  "version": "auto",              // 同端口同时接受 KPP/2 与 KPP/1
  "transport": "dual",
  "listen": "0.0.0.0:443",
  "group_key": "<32B hex/b64>",
  "users": [
    { "name": "alice", "key": "<32B hex/b64>", "max_mbps": 0, "quota_gb": 0 },
    { "name": "bob",   "key": "<32B hex/b64>", "max_mbps": 50, "quota_gb": 100 }
  ],
  "fallback": "127.0.0.1:8443",
  "allow_zero_rtt": true,
  "allow_direct_splice": true,
  "allow_migrate": true,
  "key_update_gib": 1,
  "key_update_sec": 3600
}
```

### 9.3 Go 包目录与核心接口蓝图（`pkg/kpp2/`）

```text
pkg/kpp2/
├── crypto.go        // KEX(ML-KEM-768/1024+X25519), uTag, hdr_key, AEAD(AES/ChaCha), KeyUpdate
├── handshake.go     // ClientInit, ServerResp, Transcript Hash, 双代防重放缓存, ErrFallback
├── ticket.go        // ResumptionTicket 签发/验证, 6h epoch 轮换, 0-RTT Strike Register
├── wire.go          // 18 种 Opcode 编解码, MetaTLV, sync.Pool 分级池, net.Buffers writev
├── flow.go          // 连接级/子流级信用窗口, WindowUpdate, 有界 4 级 DRR 调度器
├── mux.go           // MuxSession, MuxStream(Fin/Rst), Half-Close 状态机, GoAway 排空
├── padding.go       // 可编程填充分布引擎, Burst Coalesce, Idle Chaff 调度
├── splice.go        // 内层 TLS 1.3 状态机检测, SpliceReady/Ack 屏障, Linux splice(2)
├── udp.go           // Full-Cone UDP v2, 分片重组, 可选 XOR-4 FEC
├── migrate.go       // SessionID 表, 256KiB 重放环, FrameMigrate 认证恢复
├── vectors_test.go  // 确定性密钥调度、线格式、票据与迁移一致性测试向量
└── kpp2_test.go     // 环回 E2E、主动探测回落、抗重放、竞态(-race)、基准 Benchmark
```

核心接口约定：
- `HandshakeClient(ctx, conn, cfg) (*Session, error)`
- `HandshakeServer(ctx, conn, cfg, replay) (*kpp.PeekConn, *Session, error)`（失败必返 `*PeekConn` + `ErrFallback`）
- `(*Session).OpenTCP(ctx, addr, opts) (*Stream, error)`（`opts` 含 `MetaTLV` / `EarlyData`）
- `(*Session).OpenUDP(ctx, mode, opts) (*UDPSession, error)`
- `(*Session).Migrate(ctx, newConn) error`

---

## 10. 分阶段开发路线与封版验收标准（DoD）

| 阶段 | 交付内容 | 硬性验收标准（Definition of Done） |
| :--- | :--- | :--- |
| **Phase 0（契约）** | 本草案定稿 + `vectors_test.go` 固定测试向量 + `pkg/kpp2/crypto.go` | `hdr_key`、`uTag`、`transcript_hash`、AES/ChaCha、ML-KEM-768/1024 向量全绿 |
| **Phase 1（MVP）** | `handshake.go` + `wire.go` + `mux.go` + `flow.go`（含 `Fin`/`Rst`/DRR/`sync.Pool`） | 环回 `-race` 零竞态；任意 1 比特篡改/重放/HTTP 探针 100% 触发 `PeekConn` 透明回落；`auto` 同端口同时互通 KPP/1 & KPP/2 |
| **Phase 2（性能与隐蔽）** | `splice.go`（Direct-Splice）+ `padding.go`（分布填充 & Chaff）+ `KeyUpdate` | 1 GiB / 3600s 密钥轮换零丢包；内层 TLS 1.3 直通后 `kwik bench` 吞吐 `>= 2×` KPP/1 |
| **Phase 3（弱网与 0-RTT）** | `ticket.go`（0-RTT）+ `migrate.go`（迁移）+ `udp.go`（分片 & XOR-4 FEC） | 模拟断开底层 TCP 后 500ms 内迁移恢复且大文件 SHA-256 校验一致；10% 随机丢包下 `xor-4` 语音/DNS 恢复率 `> 95%` |
| **Phase 4（集成与压测）** | 接入 `pkg/engine`、`pkg/inbound`、`pkg/outbound`、`MetaTLV` 与 `Kwik Board` 指标 | OpenWrt ARM64（`low_memory: true`）24h 持续压测稳态 RSS **`<= 16 MiB`**、无 FD/goroutine 泄漏；双端 `ConnTrace` 可见 `kpp2` 阶段与 `epoch` |
