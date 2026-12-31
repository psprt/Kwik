const GROUPS = [
  {
    title: 'GETTING STARTED',
    items: [
      { id: 'overview', title: '概览与架构' },
      { id: 'install', title: '安装、构建与服务部署' },
      { id: 'quickstart', title: '最小配置与校验' }
    ]
  },
  {
    title: 'CONFIGURATION',
    items: [
      { id: 'config-root', title: 'JSONC 与顶层结构' },
      { id: 'inbounds', title: 'Inbounds 与 Agent Sandbox' },
      { id: 'outbounds', title: 'Outbounds 与分组策略' },
      { id: 'routing', title: 'Route、RuleSet 与嗅探' },
      { id: 'dns', title: 'DNS 与 Fake-IP' },
      { id: 'ktp', title: 'Kwikr (KTP/1) 子系统' }
    ]
  },
  {
    title: 'REFERENCE',
    items: [
      { id: 'cli', title: 'CLI 命令行参考' },
      { id: 'http-api', title: 'HTTP Control API' },
      { id: 'mcp', title: 'MCP JSON-RPC 规范' },
      { id: 'nlrule', title: '规则编译器与预设表' }
    ]
  }
];

function code(lang, text) {
  const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<div class="code-card"><div class="code-bar"><span>${lang}</span><button class="copy-btn" type="button" data-copy>复制</button></div><pre><code>${esc}</code></pre></div>`;
}

function fieldTable(rows) {
  return `<div class="table-card"><table><thead><tr><th>字段</th><th>类型</th><th>必填 / 默认</th><th>说明</th></tr></thead><tbody>${rows.map(([k, t, r, d]) =>
    `<tr><td><code>${k}</code></td><td><span class="type-tag">${t}</span></td><td>${r}</td><td>${d}</td></tr>`
  ).join('')}</tbody></table></div>`;
}

const REQ = '<span class="req">required</span>';
const OPT = (def) => `<span class="opt">${def || 'optional'}</span>`;

const HERO_SVG = `
<svg viewBox="0 0 360 220" fill="none" role="img" aria-label="Kwik data and control plane architecture">
  <rect x="4" y="4" width="352" height="212" rx="12" fill="var(--card)" stroke="var(--line-strong)" stroke-width="1"/>
  <path d="M16 40h328" stroke="var(--line)" stroke-width="1"/>
  <circle cx="20" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="31" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="42" cy="22" r="3" fill="var(--line-strong)"/>
  <text x="56" y="25.5" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="var(--muted)">kwik v0.6.0-alpha.1 · data / control plane</text>

  <rect x="18" y="56" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.4" font-weight="600" fill="var(--ink)">mixed :10810</text>
  <rect x="18" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.4" font-weight="600" fill="var(--ink)">tun kwik0</text>
  <rect x="18" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line-strong)"/>
  <text x="63" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink-2)">sandbox :10815</text>

  <path d="M108 71 L132 111 M108 111 L132 111 M108 151 L132 111" stroke="var(--line-strong)" stroke-width="1.2"/>
  <rect x="132" y="70" width="96" height="82" rx="10" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.2"/>
  <text x="180" y="91" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.6" font-weight="700" fill="var(--accent)">ROUTER</text>
  <text x="180" y="109" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.6" fill="var(--ink-2)">.srs Trie / IP</text>
  <text x="180" y="123" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.6" fill="var(--ink-2)">TLS / HTTP / QUIC</text>
  <text x="180" y="138" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.4" fill="var(--muted)">API / MCP :10811</text>

  <path d="M228 111 L252 71 M228 111 L252 111 M228 111 L252 151" stroke="var(--accent)" stroke-width="1.2"/>
  <rect x="252" y="56" width="90" height="30" rx="7" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1"/>
  <text x="297" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.3" font-weight="600" fill="var(--accent)">kpp / auto</text>
  <rect x="252" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink)">ss / anytls</text>
  <rect x="252" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink)">tuic / hy2</text>

  <rect x="18" y="178" width="324" height="24" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="180" y="193.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.8" fill="var(--muted)">Optional: dns fakeip 198.18.0.0/15 · kwikr KTP/1 :8787</text>
</svg>`;

const PAGES = {
  overview: {
    isHome: true,
    title: '概览与架构',
    lead: 'Kwik v0.6.0-alpha.1 技术参考手册：单一静态二进制（CGO_ENABLED=0），通过配置文件 mode 区分 client 与 server 角色。',
    html: `
      <div class="hero-card">
        <div>
          <div class="hero-eyebrow">REFERENCE MANUAL · V0.6.0-ALPHA.1</div>
          <div class="hero-title-row">
            <img src="icon.svg" alt="Kwik logo" width="38" height="38" style="border-radius:10px;display:block;box-shadow:0 2px 8px rgba(0,0,0,0.16);" />
            <h1>Kwik</h1>
          </div>
          <p class="hero-desc">纯 Go 编写的多协议代理与路由内核。支持原生 <code>KPP/1</code> 双外层协议、主流出站协议互操作、用户态 TUN / Fake-IP DNS、二进制 <code>.srs</code> 规则集、进程内 <code>KTP/1</code> 子系统、HTTP 控制 API 与 JSON-RPC 2.0 MCP 接口。</p>
          <div class="hero-btns">
            <a class="btn btn-primary" href="#config-root">配置参考</a>
            <a class="btn btn-ghost" href="#cli">CLI 参考</a>
            <a class="btn btn-ghost" href="#http-api">HTTP API</a>
          </div>
        </div>
        <div class="hero-diagram">${HERO_SVG}</div>
      </div>

      <h2>协议与子系统矩阵</h2>
      <div class="table-card"><table>
        <thead><tr><th>模块 / 协议</th><th>包路径</th><th>TCP</th><th>UDP</th><th>实现说明</th></tr></thead>
        <tbody>
          <tr><td><strong>KPP/1</strong></td><td><code>pkg/kpp</code>, <code>pkg/transport</code></td><td>Yes</td><td>Yes</td><td>TLS 1.3 / uTLS / REALITY 与 QUIC/H3 双外层，服务端 <code>dual</code>，客户端 <code>auto</code> 回落，PSK HMAC 认证与防重放</td></tr>
          <tr><td><strong>Shadowsocks</strong></td><td><code>pkg/outbound/shadowsocks.go</code></td><td>Yes</td><td>Yes</td><td>Legacy AEAD 与 SIP022 2022（含 SIP023 EIH），纯 Go BLAKE3-256，可组合 <code>tcp</code> / <code>tls</code> / <code>utls</code> / <code>reality</code> / <code>ws+*</code></td></tr>
          <tr><td><strong>AnyTLS v2</strong></td><td><code>pkg/outbound/anytls.go</code></td><td>Yes</td><td>Yes (UoT v2)</td><td>SHA-256 认证、动态填充方案与 MD5 协商、<code>cmdSYN</code> / <code>cmdPSH</code> 多路复用</td></tr>
          <tr><td><strong>TUIC v5</strong></td><td><code>pkg/outbound/tuic.go</code></td><td>Yes</td><td>Yes</td><td>RFC 5705 EKM 认证，<code>native</code> (datagram) / <code>quic</code> (uni-stream) 分片 UDP 转发</td></tr>
          <tr><td><strong>Hysteria2</strong></td><td><code>pkg/outbound/hysteria2.go</code></td><td>Yes</td><td>Yes</td><td>HTTP/3 <code>POST /auth</code> (HTTP 233)，<code>0x401</code> varint TCP 流与分片 QUIC datagram</td></tr>
          <tr><td><strong>TUN + Fake-IP</strong></td><td><code>pkg/tun</code>, <code>pkg/dns</code></td><td>Yes</td><td>Yes</td><td>纯 Go 用户态 TCP/UDP 状态机（无 gVisor），支持 Linux <code>/dev/net/tun</code>、macOS <code>utun</code>、Windows <code>wintun.dll</code> 动态加载、<code>OpenFromFD</code> 与 <code>PipeDevice</code>，默认池 <code>198.18.0.0/15</code></td></tr>
          <tr><td><strong>RuleSet / Sniff</strong></td><td><code>pkg/ruleset</code>, <code>pkg/router</code>, <code>pkg/sniff</code></td><td>—</td><td>—</td><td>二进制 <code>.srs</code> v1–v3 编解码、<code>.list</code>、JSONC source，Succinct 域名后缀 Trie，IPv4/IPv6 合并区间二分检索，TLS / HTTP / QUIC Initial SNI 提取</td></tr>
          <tr><td><strong>Kwikr (KTP/1)</strong></td><td><code>pkg/ktp</code>, <code>pkg/outbound/ktp_exit.go</code></td><td>WS / E2EE</td><td>Yes (UoT)</td><td>可选进程内 P-256 ECDH + AES-256-GCM（会话级 AEAD 缓存与 32 KB 缓冲池），提供 <strong>KTP Egress</strong>（TCP + UDP <code>/ktp-exit</code>）、<strong>KTP Grants</strong>（ACL 令牌）、<strong>KTP Funnel</strong>（<code>/ktp-funnel/</code>）、<strong>KTP Shell</strong>（<code>/ktp-ssh</code> + <code>kwik ssh-proxy</code>）</td></tr>
          <tr><td><strong>Control / MCP</strong></td><td><code>pkg/engine</code>, <code>pkg/mcp</code>, <code>pkg/nlrule</code></td><td>HTTP / stdio</td><td>—</td><td>控制 API（<code>/health</code>、<code>/explain</code>、<code>/probe</code>、<code>/select</code>、<code>/nl-rule</code>、<code>/sandbox/audit</code>）与 MCP <code>2024-11-05</code></td></tr>
        </tbody>
      </table></div>

      <h2>单二进制角色与默认端口</h2>
      <p>Kwik 不区分客户端与服务端可执行文件。通过顶层字段 <code>"mode": "client"</code> 或 <code>"mode": "server"</code> 切换运行行为。</p>
      <div class="table-card"><table>
        <thead><tr><th>组件</th><th>默认地址 / 名称</th><th>配置字段</th><th>用途</th></tr></thead>
        <tbody>
          <tr><td><code>mixed</code> inbound</td><td>无（显式填写，推荐 <code>127.0.0.1:10810</code>）</td><td><code>inbounds[].listen</code></td><td>SOCKS5 + HTTP 混合代理监听</td></tr>
          <tr><td><code>api_listen</code></td><td>可选（推荐 <code>127.0.0.1:10811</code>）</td><td><code>api_listen</code></td><td>HTTP 控制 API 与 <code>POST /mcp</code></td></tr>
          <tr><td><code>agent_sandbox</code></td><td><code>127.0.0.1:10815</code></td><td><code>agent_sandbox.listen</code></td><td>隔离 mixed 代理，默认拒绝私网/回环/元数据 IP</td></tr>
          <tr><td><code>kwikr</code> (KTP/1)</td><td><code>127.0.0.1:8787</code></td><td><code>kwikr.listen</code></td><td>内置 KTP/1 Hub 与 <code>EdgePeer</code></td></tr>
          <tr><td><code>tun</code> interface</td><td><code>kwik0</code> / <code>172.24.0.1/30</code></td><td><code>inbounds[].interface_name</code>, <code>inet4_address</code></td><td>L3 TUN 虚拟网卡，MTU 默认 <code>1500</code></td></tr>
          <tr><td><code>dns</code> Fake-IP</td><td><code>198.18.0.0/15</code></td><td><code>dns.fakeip_cidr</code></td><td>RFC 2544 虚拟 IP 映射池</td></tr>
        </tbody>
      </table></div>

      <div class="callout"><strong>版本策略：</strong>当前处于 <code>0.x</code> 预发布阶段（Alpha → Beta）。配置字段和 HTTP/MCP 响应结构在 <code>1.0.0</code> 前可能随子版本调整，请以对应 Tag 文档为准。</div>
    `
  },
  install: {
    title: '安装、构建与服务部署',
    lead: '获取预编译静态二进制、从源码构建，以及在 Linux 上配置最小权限运行环境。',
    html: `
      <h2>预编译发布包</h2>
      <p>从 <a href="https://github.com/psprt/Kwik/releases" target="_blank" rel="noopener noreferrer">GitHub Releases</a> 获取对应平台的 <code>CGO_ENABLED=0</code> 静态二进制，并使用 <code>SHA256SUMS.txt</code> 校验完整性：</p>
      <div class="table-card"><table>
        <thead><tr><th>文件名</th><th>GOOS / GOARCH</th><th>适用环境</th></tr></thead>
        <tbody>
          <tr><td><code>kwik-linux-amd64</code></td><td><code>linux/amd64</code></td><td>x86_64 Linux 服务器 / 桌面</td></tr>
          <tr><td><code>kwik-linux-arm64</code></td><td><code>linux/arm64</code></td><td>ARM64 Linux 设备 / 云主机</td></tr>
          <tr><td><code>kwik-darwin-amd64</code></td><td><code>darwin/amd64</code></td><td>macOS (Intel)</td></tr>
          <tr><td><code>kwik-darwin-arm64</code></td><td><code>darwin/arm64</code></td><td>macOS (Apple Silicon)</td></tr>
          <tr><td><code>kwik-windows-amd64.exe</code></td><td><code>windows/amd64</code></td><td>Windows 10/11 x64</td></tr>
        </tbody>
      </table></div>
      ${code('bash', 'sha256sum -c SHA256SUMS.txt --ignore-missing\ninstall -m 0755 kwik-linux-amd64 /usr/local/bin/kwik\nkwik version')}

      <h2>从源码构建</h2>
      <p>要求 Go <code>1.24+</code>：</p>
      ${code('bash', 'git clone https://github.com/psprt/Kwik.git\ncd Kwik\ngo test -race -timeout 60s ./...\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik')}

      <h2>Linux TUN 最小权限</h2>
      <p>仅在启用 <code>"type": "tun"</code> 入站时需要创建虚拟网卡权限，建议授予 <code>CAP_NET_ADMIN</code> 而非以 <code>root</code> 全权运行：</p>
      ${code('bash', 'sudo setcap cap_net_admin+ep /usr/local/bin/kwik')}

      <h2>systemd Unit 示例</h2>
      ${code('ini', '[Unit]\nDescription=Kwik Proxy Engine\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/usr/local/bin/kwik run -c /etc/kwik/config.jsonc\nRestart=on-failure\nRestartSec=3\nAmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\nNoNewPrivileges=true\n\n[Install]\nWantedBy=multi-user.target')}
    `
  },
  quickstart: {
    title: '最小配置与校验',
    lead: '客户端与服务端最小可用配置模板，以及启动前的离线校验与探活命令。',
    html: `
      <h2>1. 生成密钥（KPP/1 场景）</h2>
      ${code('bash', 'kwik keygen\n# 输出：\n# PSK:        <64 hex>\n# PublicKey:  <X25519 pub>\n# PrivateKey: <X25519 priv>\n# ShortID:    <16 hex>')}

      <h2>2. 最小客户端配置（client.jsonc）</h2>
      ${code('jsonc', '{\n  "mode": "client",\n  "log_level": "info",\n  "api_listen": "127.0.0.1:10811",\n\n  "inbounds": [\n    { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }\n  ],\n\n  "outbounds": [\n    {\n      "tag": "kpp-auto",\n      "type": "kpp",\n      "transport": "auto",\n      "server": "server.example.com:443",\n      "server_name": "www.microsoft.com",\n      "fingerprint": "chrome",\n      "psk": "YOUR_64_HEX_PSK",\n      "reality": {\n        "enabled": true,\n        "public_key": "YOUR_SERVER_PUBLIC_KEY",\n        "short_id": "YOUR_SHORT_ID",\n        "server_name": "www.microsoft.com"\n      }\n    },\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block", "type": "block" }\n  ],\n\n  "route": {\n    "rules": [\n      { "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"], "outbound": "direct" },\n      { "domain_suffix": ["local", "lan"], "outbound": "direct" }\n    ],\n    "final": "kpp-auto"\n  }\n}')}

      <h2>3. 最小服务端配置（server.jsonc）</h2>
      ${code('jsonc', '{\n  "mode": "server",\n  "log_level": "info",\n\n  "inbounds": [\n    {\n      "tag": "kpp-in",\n      "type": "kpp",\n      "transport": "dual",\n      "listen": ":443",\n      "psk": "YOUR_64_HEX_PSK",\n      "tls_cert": "/etc/kwik/fullchain.pem",\n      "tls_key": "/etc/kwik/privkey.pem",\n      "fallback": "127.0.0.1:8080",\n      "reality": {\n        "enabled": true,\n        "private_key": "YOUR_SERVER_PRIVATE_KEY",\n        "short_ids": ["YOUR_SHORT_ID"],\n        "dest": "www.microsoft.com:443",\n        "server_names": ["www.microsoft.com"]\n      }\n    }\n  ],\n\n  "outbounds": [\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block", "type": "block" }\n  ],\n\n  "route": {\n    "rules": [],\n    "final": "direct"\n  }\n}')}

      <h2>4. 校验、路由匹配与探活</h2>
      ${code('bash', '# 语法与引用完整性校验\nkwik check -c client.jsonc\n\n# 离线验证路由规则命中（不发起网络请求）\nkwik test -c client.jsonc -match api.example.com:443\n\n# 通过指定出站实测出口 IP 与往返延迟\nkwik test -c client.jsonc -outbound kpp-auto -ip\n\n# 启动服务\nkwik run -c client.jsonc')}
    `
  },
  'config-root': {
    title: 'JSONC 与顶层结构',
    lead: '对应源码 pkg/config/jsonc.go 中的 Config 结构体与 StripJSONC / Validate 语义。',
    html: `
      <h2>JSONC 语法规则</h2>
      <p>配置文件使用 UTF-8 编码的 JSONC 格式，解析前由 <code>config.StripJSONC</code> 预处理，支持：</p>
      <ul>
        <li>单行注释 <code>// ...</code>（保留字符串字面量内的 <code>//</code>）</li>
        <li>块注释 <code>/* ... */</code>（必须闭合，否则返回 <code>unterminated block comment in JSONC</code>）</li>
        <li>对象 <code>}</code> 或数组 <code>]</code> 前的尾随逗号</li>
      </ul>

      <h2>顶层字段</h2>
      ${fieldTable([
        ['mode', 'string', REQ, '运行角色：<code>"client"</code> 或 <code>"server"</code>。'],
        ['log_level', 'string', OPT('info'), '日志级别：<code>"debug"</code>、<code>"info"</code>、<code>"warn"</code>、<code>"error"</code>。'],
        ['api_listen', 'string', OPT('disabled'), 'HTTP 控制 API 与 Streamable HTTP <code>/mcp</code> 监听地址，如 <code>"127.0.0.1:10811"</code>。留空则不启动。'],
        ['agent_sandbox', 'object', OPT('disabled'), '本地进程隔离 mixed 代理配置，见 <a href="#inbounds">Inbounds 与 Agent Sandbox</a>。'],
        ['dns', 'object', OPT('auto'), 'Fake-IP DNS 解析器配置，见 <a href="#dns">DNS 与 Fake-IP</a>。'],
        ['kwikr', 'object', OPT('disabled'), '内嵌 Kwikr (<code>KTP/1</code>) 边缘节点配置，见 <a href="#ktp">Kwikr (KTP/1) 子系统</a>。'],
        ['inbounds', 'Inbound[]', REQ, '入站监听或虚拟网卡列表；每个条目的 <code>tag</code> 必须全局唯一。'],
        ['outbounds', 'Outbound[]', REQ, '出站协议或分组策略列表；每个条目的 <code>tag</code> 必须全局唯一。'],
        ['route', 'Route', REQ, '外部规则集、有序匹配规则与兜底出站 <code>final</code>。']
      ])}

      <h2>Validate() 校验约束</h2>
      <ul>
        <li>所有 <code>inbounds[].tag</code>、<code>outbounds[].tag</code>、<code>route.rule_set[].tag</code> 在各自作用域内不可重复。</li>
        <li>分组出站（<code>selector</code> / <code>fallback</code> / <code>urltest</code>）的 <code>outbounds</code> 列表不可为空，且每个成员与 <code>default</code> 必须引用已存在的 outbound tag。</li>
        <li><code>route.rules[].outbound</code>、<code>route.final</code> 与 <code>agent_sandbox.outbound</code> 若非空，必须引用已定义的 outbound tag。</li>
        <li><code>route.rules[].rule_set</code> 引用的每个 tag 必须已在 <code>route.rule_set</code> 中声明。</li>
        <li><code>ip_cidr</code>、<code>inet4_address</code> 与 <code>dns.fakeip_cidr</code> 必须为合法 CIDR 前缀（<code>netip.ParsePrefix</code>）。</li>
      </ul>
    `
  },
  inbounds: {
    title: 'Inbounds 与 Agent Sandbox',
    lead: '所有支持的入站类型（mixed、tun、kpp）及隔离代理 agent_sandbox 的完整字段规范。',
    html: `
      <h2>公共字段</h2>
      ${fieldTable([
        ['tag', 'string', REQ, '入站唯一标识符。'],
        ['type', 'string', REQ, '入站类型：<code>"mixed"</code>、<code>"tun"</code> 或 <code>"kpp"</code>。'],
        ['listen', 'string', '除 tun 外必填', 'TCP/UDP 监听地址（<code>host:port</code> 或 <code>:port</code>）。']
      ])}

      <h2>1. mixed — SOCKS5 / HTTP 混合入站</h2>
      <p>单端口自动识别 SOCKS5（含 UDP ASSOCIATE / CONNECT）与 HTTP/HTTPS <code>CONNECT</code> 请求。</p>
      ${code('jsonc', '{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }')}

      <h2>2. tun — 纯 Go L3 虚拟网卡入站</h2>
      <div class="spec-section-meta">实现：pkg/tun · 无 gVisor / CGo 依赖 · 支持 Linux /dev/net/tun、macOS utun、Windows wintun.dll、OpenFromFD 与 PipeDevice</div>
      ${fieldTable([
        ['interface_name', 'string', OPT('"kwik0"'), 'TUN 网卡名称。'],
        ['inet4_address', 'string', OPT('"172.24.0.1/30"'), '网卡 IPv4 CIDR 地址。'],
        ['mtu', 'int', OPT('1500'), '最大传输单元，有效范围 <code>0..65535</code>（<code>0</code> 使用默认 1500）。'],
        ['auto_route', 'bool', OPT('false'), '启用后自动通过 <code>0.0.0.0/1</code> + <code>128.0.0.0/1</code> 配置分流默认路由（Linux 需 <code>CAP_NET_ADMIN</code>，macOS 需 <code>root</code>，Windows 需管理员权限与 <code>wintun.dll</code>）。'],
        ['strict_route', 'bool', OPT('false'), '严格路由约束标志，配合系统策略路由防止流量绕过 TUN。'],
        ['sniff', 'bool', OPT('false'), '启用 TLS ClientHello / HTTP Host / QUIC v1 Initial SNI 嗅探以还原目标域名。']
      ])}
      <p>数据面内置用户态 TCP 状态机（握手/ACK/重传/FIN 及半连接空闲回收）、NAT UDP 会话表、UDP <code>:53</code> DNS 劫持与 Fake-IP 反向还原。运行计数（活跃 TCP/UDP 会话、DNS 查询数、IPv6 丢弃数）可通过 <code>GET /health</code> 的 <code>tun_stats</code> 字段查看。</p>

      <h2>3. kpp — KPP/1 服务端入站</h2>
      ${fieldTable([
        ['transport', 'string', OPT('"tls"'), '外层传输模式：<code>"tls"</code>、<code>"reality"</code>、<code>"quic"</code> 或 <code>"dual"</code>（同端口同时监听 TCP 与 UDP）。'],
        ['psk', 'string', REQ, '预共享密钥（由 <code>kwik keygen</code> 生成），用于控制帧 HMAC-SHA256 双向认证与防重放。'],
        ['tls_cert', 'string', '条件必填', 'TLS 证书文件路径；当 <code>transport != "reality"</code> 且 <code>auto_tls == false</code> 时必填。'],
        ['tls_key', 'string', '条件必填', 'TLS 私钥文件路径；同上。'],
        ['auto_tls', 'bool', OPT('false'), '开发/测试模式下自动生成自签名证书（生产环境请勿开启）。'],
        ['fallback', 'string', OPT('—'), '未通过认证或非 KPP/1 的 TCP 连接透传目标地址（<code>host:port</code>）。'],
        ['reality', 'RealityConfig', OPT('—'), 'REALITY 握手认证与 decoy 透传配置，见下表。']
      ])}
      <h3>reality（服务端字段）</h3>
      ${fieldTable([
        ['enabled', 'bool', OPT('false'), '启用 REALITY 模式；当 <code>transport == "reality"</code> 时亦生效。'],
        ['private_key', 'string', 'REALITY 必填', '服务端 X25519 私钥（hex）。'],
        ['short_ids', 'string[]', OPT('[]'), '允许的 8 字节 Short ID 列表（hex）。'],
        ['dest', 'string', 'REALITY 必填', '未授权探测透传目标 <code>host:port</code>（未填时回退至 <code>fallback</code>）。'],
        ['server_names', 'string[]', OPT('[]'), '允许的 SNI 白名单。']
      ])}

      <h2>4. agent_sandbox — 隔离混合代理</h2>
      <div class="spec-section-meta">顶层字段 · 独立 mixed 监听 · 默认拦截私网与云元数据地址 · 200 条环形审计缓冲</div>
      ${fieldTable([
        ['enabled', 'bool', OPT('false'), '是否启用沙箱入站。'],
        ['listen', 'string', OPT('"127.0.0.1:10815"'), '监听地址。'],
        ['block_private', 'bool', OPT('true'), '在拨号前解析目标 DNS 并拒绝 loopback、RFC1918、CGNAT (<code>100.64.0.0/10</code>)、link-local (<code>169.254.0.0/16</code>) 与云元数据 IP (<code>100.100.100.200</code>)。'],
        ['allowed_domains', 'string[]', OPT('[]'), '可选域名后缀白名单；若与 <code>allowed_presets</code> 同时为空则仅执行 <code>block_private</code> 策略。'],
        ['allowed_presets', 'string[]', OPT('[]'), '引用内置预设名（如 <code>["openai", "anthropic", "github"]</code>），详见 <a href="#nlrule">预设表</a>。'],
        ['outbound', 'string', OPT('route.final'), '放行流量转发的目标出站 tag。']
      ])}
      ${code('jsonc', '"agent_sandbox": {\n  "enabled": true,\n  "listen": "127.0.0.1:10815",\n  "block_private": true,\n  "allowed_presets": ["openai", "anthropic", "github"],\n  "allowed_domains": ["api.example.com"],\n  "outbound": "kpp-auto"\n}')}
    `
  },
  outbounds: {
    title: 'Outbounds 与分组策略',
    lead: '所有支持的出站协议（kpp、shadowsocks、anytls、tuic、hysteria2）、分组策略（selector、fallback、urltest）及内置出站（direct、block）参数规范。',
    html: `
      <h2>公共字段</h2>
      ${fieldTable([
        ['tag', 'string', REQ, '出站唯一标识符。'],
        ['type', 'string', REQ, '<code>"kpp"</code>、<code>"ss"</code> / <code>"shadowsocks"</code>、<code>"anytls"</code>、<code>"tuic"</code>、<code>"hysteria2"</code> / <code>"hy2"</code>、<code>"ktp"</code> / <code>"ktp-exit"</code>、<code>"selector"</code>、<code>"fallback"</code>、<code>"urltest"</code>、<code>"direct"</code> 或 <code>"block"</code>。'],
        ['server', 'string', '协议出站必填', '远端服务地址（<code>host:port</code>）。'],
        ['transport', 'string', OPT('依协议'), '外层传输组合，支持值见各协议小节。'],
        ['server_name', 'string', OPT('—'), 'TLS / QUIC SNI 主机名。'],
        ['fingerprint', 'string', OPT('—'), 'uTLS ClientHello 指纹：<code>"chrome"</code>、<code>"firefox"</code>、<code>"safari"</code>、<code>"ios"</code>、<code>"random"</code>、<code>"go"</code>。'],
        ['alpn', 'string[]', OPT('—'), 'ALPN 协议列表（如 <code>["h2", "http/1.1"]</code> 或 <code>["h3"]</code>）。'],
        ['insecure', 'bool', OPT('false'), '跳过服务端 TLS 证书校验（仅建议调试使用）。']
      ])}

      <h2>1. kpp</h2>
      ${fieldTable([
        ['psk', 'string', REQ, '与服务端一致的预共享密钥。'],
        ['transport', 'string', OPT('"tls"'), '<code>"tcp"</code>、<code>"tls"</code>、<code>"utls"</code>、<code>"reality"</code>、<code>"quic"</code>、<code>"auto"</code>（先尝试 QUIC，2 秒超时后透明回落 TCP/uTLS/REALITY）。'],
        ['reality', 'RealityConfig', OPT('—'), '客户端 REALITY 配置：<code>enabled</code>、<code>public_key</code>（Base64URL 或 hex）、<code>short_id</code>（hex）、<code>server_name</code>。']
      ])}

      <h2>2. shadowsocks / ss</h2>
      <p>支持的 <code>method</code> 枚举（纯 Go 实现，包含 BLAKE3-256）：</p>
      <ul>
        <li>Legacy AEAD：<code>aes-128-gcm</code>、<code>aes-256-gcm</code>、<code>chacha20-ietf-poly1305</code></li>
        <li>SIP022 2022：<code>2022-blake3-aes-128-gcm</code>、<code>2022-blake3-aes-256-gcm</code>、<code>2022-blake3-chacha20-poly1305</code></li>
      </ul>
      ${fieldTable([
        ['method', 'string', REQ, '上述 6 种加密算法之一。'],
        ['password', 'string', REQ, 'Legacy 模式下为明文密码；2022 模式下为 Base64 PSK（支持 <code>serverPSK:userPSK</code> 多用户 SIP023 EIH 格式）。'],
        ['transport', 'string', OPT('"tcp"'), '<code>"tcp"</code>、<code>"tls"</code>、<code>"utls"</code>、<code>"reality"</code>、<code>"ws"</code>、<code>"ws+tls"</code>、<code>"ws+utls"</code>、<code>"ws+reality"</code>。'],
        ['ws_path', 'string', OPT('"/"'), 'WebSocket 传输路径。'],
        ['ws_host', 'string', OPT('—'), 'WebSocket HTTP <code>Host</code> 请求头。'],
        ['reality', 'RealityConfig', OPT('—'), '当 <code>transport</code> 包含 <code>reality</code> 时使用。']
      ])}

      <h2>3. anytls (v2)</h2>
      ${fieldTable([
        ['password', 'string', REQ, '认证密码（握手阶段发送 <code>sha256(password)</code> 与动态填充）。'],
        ['padding_scheme', 'string', OPT('default'), '自定义填充方案字符串；协商时校验 MD5 并响应 <code>cmdUpdatePaddingScheme</code>。'],
        ['transport', 'string', OPT('"tls"'), '<code>"tcp"</code>、<code>"tls"</code>、<code>"utls"</code>、<code>"reality"</code>、<code>"ws"</code>、<code>"ws+tls"</code>、<code>"ws+utls"</code>、<code>"ws+reality"</code>。'],
        ['ws_path', 'string', OPT('"/"'), 'WebSocket 路径。'],
        ['ws_host', 'string', OPT('—'), 'WebSocket <code>Host</code> 头。']
      ])}

      <h2>4. tuic (v5)</h2>
      ${fieldTable([
        ['uuid', 'string', REQ, 'TUIC v5 用户 UUID。'],
        ['password', 'string', OPT('""'), 'TUIC v5 密码，与 UUID 共同用于 RFC 5705 <code>ExportKeyingMaterial</code> 认证。'],
        ['udp_relay_mode', 'string', OPT('"native"'), 'UDP 转发模式：<code>"native"</code>（QUIC datagram）或 <code>"quic"</code>（QUIC uni-stream）。']
      ])}

      <h2>5. hysteria2 / hy2</h2>
      ${fieldTable([
        ['password', 'string', OPT('""'), 'HTTP/3 <code>POST https://hysteria/auth</code> 的 <code>Hysteria-Auth</code> 认证口令（期望状态码 <code>233</code>）。'],
        ['server_name', 'string', OPT('—'), 'QUIC TLS SNI 主机名。'],
        ['alpn', 'string[]', OPT('["h3"]'), 'ALPN 协议列表。']
      ])}

      <h2>6. ktp / ktp-exit — KTP Egress 出口节点出站</h2>
      <div class="spec-section-meta">实现：pkg/outbound/ktp_exit.go · P-256 ECDH + 缓存 AES-256-GCM · 支持 TCP 与 UDP-over-KTP (OpenUDP)</div>
      ${fieldTable([
        ['server', 'string', REQ, '远端 <code>KTP Egress</code> 节点地址（<code>host:port</code>）。'],
        ['password', 'string', OPT('""'), '对应服务端的 <code>kwikr.auth_token</code> 或具备 <code>exit</code> scope 的 <code>grants[].secret</code>（通过 <code>?token=</code> 鉴权）。'],
        ['transport', 'string', OPT('"ws+tls"'), '<code>"ws"</code>、<code>"ws+tls"</code>、<code>"ws+utls"</code>、<code>"ws+reality"</code>（非 <code>ws</code> 前缀会自动补齐）。'],
        ['ws_path', 'string', OPT('"/ktp-exit"'), 'WebSocket 端点路径。'],
        ['server_name', 'string', OPT('—'), 'TLS SNI 主机名。'],
        ['fingerprint', 'string', OPT('—'), 'uTLS 指纹（<code>ws+utls</code> / <code>ws+reality</code> 时生效）。']
      ])}
      ${code('jsonc', '{\n  "tag": "home-exit",\n  "type": "ktp",\n  "server": "exit.example.com:8787",\n  "transport": "ws+tls",\n  "password": "YOUR_AUTH_TOKEN"\n}')}

      <h2>7. 出站分组：selector / fallback / urltest</h2>
      <div class="spec-section-meta">实现：pkg/engine/group.go · 支持 per-host 粘性绑定与失败冷却</div>
      ${fieldTable([
        ['outbounds', 'string[]', REQ, '成员出站 tag 列表（不可为空，且每个成员必须存在）。'],
        ['default', 'string', OPT('outbounds[0]'), '<code>selector</code> / <code>fallback</code> 初始默认成员。'],
        ['url', 'string', OPT('generate_204'), '<code>urltest</code> / <code>fallback</code> 健康探测 URL。'],
        ['interval_sec', 'int', OPT('300'), '后台定时探测间隔（秒）。'],
        ['sticky_ttl_sec', 'int', OPT('600'), '同一目标主机（host）保持在同一健康出站上的粘性时间（秒），用于避免长连接（SSE / WebSocket）中途变更出口 IP。']
      ])}
      <p>当成员拨号失败时，分组将其标记为冷却状态（30 秒后允许重新参与选择）并立即回退到下一个健康成员。运行时可通过 <code>POST /select</code> 或 MCP <code>kwik_select_outbound</code> 显式切换。</p>
      ${code('jsonc', '{\n  "tag": "auto-group",\n  "type": "urltest",\n  "outbounds": ["node-a", "node-b", "direct"],\n  "url": "http://cp.cloudflare.com/generate_204",\n  "interval_sec": 300,\n  "sticky_ttl_sec": 600\n}')}

      <h2>8. 内置出站：direct / block</h2>
      <p>无需额外参数：<code>direct</code> 直接建立出站连接，<code>block</code> 立即丢弃/拒绝连接。</p>
    `
  },
  routing: {
    title: 'Route、RuleSet 与嗅探',
    lead: 'route 字段结构、外部规则集（.srs / .list / JSONC source）、匹配逻辑与协议嗅探行为。',
    html: `
      <h2>route 对象</h2>
      ${fieldTable([
        ['rule_set', 'RuleSetConfig[]', OPT('[]'), '本地或远程规则集声明列表。'],
        ['rules', 'Rule[]', OPT('[]'), '按数组顺序从上到下评估，命中第一条后停止。'],
        ['final', 'string', OPT('—'), '所有规则均未命中时的默认出站 tag。']
      ])}

      <h2>rule_set[] 字段</h2>
      ${fieldTable([
        ['tag', 'string', REQ, '规则集唯一 tag，供规则中 <code>rule_set</code> 数组引用。'],
        ['type', 'string', OPT('"local"'), '<code>"local"</code> 或 <code>"remote"</code>。'],
        ['format', 'string', OPT('auto'), '<code>"binary"</code>（<code>.srs</code> v1–v3）、<code>"source"</code>（JSON/JSONC）或 <code>"list"</code>（文本规则列表）。'],
        ['path', 'string', 'local 必填', '本地文件路径。'],
        ['url', 'string', 'remote 必填', '远程规则集下载地址。'],
        ['cache_path', 'string', OPT('—'), '远程规则集本地缓存文件路径。']
      ])}

      <h2>rules[] 匹配字段</h2>
      ${fieldTable([
        ['type', 'string', OPT('""'), '<code>""</code>（默认规则）或 <code>"logical"</code>（组合逻辑规则）。'],
        ['mode', 'string', 'logical 必填', '<code>"and"</code> 或 <code>"or"</code>。'],
        ['rules', 'Rule[]', OPT('[]'), '当 <code>type == "logical"</code> 时嵌套的子规则列表（最大深度 100）。'],
        ['rule_set', 'string[]', OPT('[]'), '引用的规则集 tag 列表。'],
        ['network', 'string[]', OPT('[]'), '传输层协议：<code>"tcp"</code>、<code>"udp"</code>。'],
        ['protocol', 'string[]', OPT('[]'), '嗅探得到的应用层协议：<code>"tls"</code>、<code>"http"</code>、<code>"quic"</code>。'],
        ['domain', 'string[]', OPT('[]'), '精确域名匹配。'],
        ['domain_suffix', 'string[]', OPT('[]'), '域名后缀匹配（使用 reversed-label succinct Trie）。'],
        ['domain_keyword', 'string[]', OPT('[]'), '域名子串关键词匹配。'],
        ['domain_regex', 'string[]', OPT('[]'), 'Go RE2 正则匹配。'],
        ['ip_cidr', 'string[]', OPT('[]'), 'IPv4 / IPv6 CIDR 区间匹配（合并排序区间二分查找）。'],
        ['port', 'uint16[]', OPT('[]'), '精确目标端口列表。'],
        ['port_range', 'string[]', OPT('[]'), '端口范围语法：<code>"start:end"</code>、<code>":end"</code>、<code>"start:"</code> 或单端口。'],
        ['invert', 'bool', OPT('false'), '对本条规则匹配结果取反。'],
        ['outbound', 'string', REQ, '命中后路由到的出站 tag。']
      ])}

      <h2>匹配语义</h2>
      <ul>
        <li>同一条默认规则内，<strong>不同类别之间为 AND</strong>（例如同时指定 <code>network</code> 和 <code>port</code> 需同时满足）。</li>
        <li>域名条件组（<code>domain</code>、<code>domain_suffix</code>、<code>domain_keyword</code>、<code>domain_regex</code> 及规则集内 AdGuard 规则）内部为 <strong>OR</strong>。</li>
        <li>可通过 <code>kwik test -c cfg -match host:port</code>、<code>GET /explain</code> 或 MCP <code>kwik_route_explain</code> 查看命中的 <code>rule_index</code>、<code>rule_set</code> 与摘要。</li>
      </ul>

      <h2>协议嗅探（pkg/sniff）</h2>
      <ul>
        <li><strong>TLS</strong>：解析 TCP record 中的 ClientHello SNI 扩展，边界检查防止越界读取。</li>
        <li><strong>HTTP</strong>：提取 HTTP/1.x 请求头的 <code>Host</code> 字段。</li>
        <li><strong>QUIC</strong>：支持 RFC 9001 QUIC v1 Initial 数据包解密（HKDF-SHA256 + AES-128-ECB header protection + AES-128-GCM），重组 CRYPTO 帧后提取 ClientHello SNI。</li>
      </ul>

      <h2>配置示例</h2>
      ${code('jsonc', '"route": {\n  "rule_set": [\n    {\n      "tag": "cn-domains",\n      "type": "local",\n      "format": "binary",\n      "path": "./rules/cn-domains.srs"\n    }\n  ],\n  "rules": [\n    {\n      "type": "logical",\n      "mode": "and",\n      "rules": [\n        { "network": ["udp"] },\n        { "port": [443] }\n      ],\n      "outbound": "block"\n    },\n    { "rule_set": ["cn-domains"], "outbound": "direct" },\n    { "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"], "outbound": "direct" }\n  ],\n  "final": "auto-group"\n}')}
    `
  },
  dns: {
    title: 'DNS 与 Fake-IP',
    lead: 'pkg/dns 模块的 Fake-IP 地址池分配、反向还原与直连域名豁免配置。',
    html: `
      <h2>dns 对象</h2>
      ${fieldTable([
        ['fakeip_enabled', 'bool', OPT('false'), '启用 Fake-IP 应答；使用 TUN 入站时默认自动初始化池。'],
        ['fakeip_cidr', 'string', OPT('"198.18.0.0/15"'), 'Fake-IP 分配网段（RFC 2544）。'],
        ['upstream', 'string', OPT('—'), '直连域名或非 Fake-IP 查询的上游 DNS 服务器（<code>ip:port</code>，如 <code>"223.5.5.5:53"</code>）。'],
        ['direct_domains', 'string[]', OPT('[]'), '永不分配 Fake-IP 的域名后缀列表，直接转发至 <code>upstream</code>。']
      ])}
      <h2>工作流程</h2>
      <ul>
        <li>当 TUN 拦截到 UDP <code>:53</code> 查询且域名不在 <code>direct_domains</code> 时，为 <code>A</code> 查询合成 TTL 1s 的池内 IPv4 地址，为 <code>AAAA</code> 返回 NODATA。</li>
        <li>后续 TCP/UDP 连接访问该 Fake-IP 时，Kwik 从双向环形映射表还原原始域名再交由路由规则匹配与远端解析。</li>
      </ul>
      ${code('jsonc', '"dns": {\n  "fakeip_enabled": true,\n  "fakeip_cidr": "198.18.0.0/15",\n  "upstream": "223.5.5.5:53",\n  "direct_domains": ["local", "lan"]\n}')}
    `
  },
  ktp: {
    title: 'Kwikr (KTP/1) 子系统',
    lead: '可选在 Kwik 进程内嵌入纯标准库 Go 实现的 Kwikr (KTP/1) 边缘节点与 WebSocket 中继。',
    html: `
      <div class="callout"><strong>架构区分：</strong>KTP/1 是应用层端到端加密协议（ephemeral P-256 ECDH + HKDF-SHA-256 + AES-256-GCM over WebSocket），用于点对点数据/文件通道、共享盘、收件箱与 WOL，并非 L3 WireGuard 虚拟网卡 VPN。</div>
      <h2>kwikr 对象</h2>
      ${fieldTable([
        ['enabled', 'bool', OPT('false'), '启用内嵌 Kwikr Hub 与 EdgePeer。'],
        ['listen', 'string', OPT('"127.0.0.1:8787"'), 'HTTP / WebSocket 监听地址。'],
        ['auth_token', 'string', OPT('""'), '管理与访问鉴权令牌。'],
        ['name', 'string', OPT('—'), '节点展示名称。'],
        ['device_id', 'string', OPT('auto'), '唯一设备标识，用于重连去重。'],
        ['join_lan', 'bool', OPT('false'), '是否加入局域网发现组。'],
        ['spaces', 'string[]', OPT('[]'), '加入的命名空间 ID 列表。'],
        ['drive_dir', 'string', OPT('""'), '共享目录路径。'],
        ['drive_name', 'string', OPT('""'), '共享盘展示名称。'],
        ['drive_writable', 'bool', OPT('false'), '是否允许对端写入共享目录。'],
        ['inbox_dir', 'string', OPT('""'), '收件箱投递目录路径。'],
        ['auto_accept_inbox', 'bool', OPT('false'), '是否自动接收投递文件。'],
        ['allow_loopback_tcp', 'bool', OPT('false'), '是否允许 <code>/tcp</code> 网关转发至 loopback 目标（默认关闭防 SSRF）。'],
        ['allowed_tcp_cidrs', 'string[]', OPT('[]'), '<code>/tcp</code> 网关允许的目标 CIDR 白名单。'],
        ['route_via_kwik', 'bool', OPT('false'), '启用后 <code>/tcp</code> 与 <code>/ktp-exit</code> 出站流量经过 Kwik 路由引擎分流。'],
        ['exit_node', 'object', OPT('disabled'), '<strong>KTP Egress</strong> 出口节点（TCP + UDP-over-KTP）：<code>enabled</code> (bool)、<code>allow_lan</code> (bool, 默认 false)、<code>allow_loopback</code> (bool, 默认 false)、<code>allowed_cidrs</code> (string[])、<code>max_streams</code> (int, 默认 128)、<code>idle_timeout_sec</code> (int, 默认 300)。'],
        ['grants', 'Grant[]', OPT('[]'), '<strong>KTP Grants</strong> 细粒度 ACL 令牌：<code>id</code>、<code>secret</code>、<code>scopes</code>（如 <code>["exit","funnel","ssh"]</code>）、<code>allowed_cidrs</code>、<code>allowed_ports</code>、<code>expires_at</code> (RFC3339)。常量时间比对；旧 <code>auth_token</code> 保留通配权限。'],
        ['funnels', 'Funnel[]', OPT('[]'), '<strong>KTP Funnel</strong> 反向代理规则：<code>name</code>、<code>target</code> (本地 HTTP/WS URL)、<code>require_auth</code> (默认 true)、<code>strip_prefix</code> (默认 true)。绝不向下游泄漏 <code>token</code> / <code>X-Kwikr-Token</code>。'],
        ['ssh_targets', 'SSHTarget[]', OPT('[]'), '<strong>KTP Shell</strong> 具名 SSH/TCP 目标：<code>name</code>、<code>addr</code> (<code>host:port</code>)。禁止任意主机拨号，<code>/api/health</code> 仅暴露目标名。'],
        ['wol_hosts', 'WOLHost[]', OPT('[]'), 'Wake-on-LAN 主机列表（字段：<code>name</code>, <code>mac</code>, <code>broadcast</code>, <code>port</code>, <code>ip</code>）。']
      ])}
      <h2>KTP 全套能力配置示例</h2>
      ${code('jsonc', '"kwikr": {\n  "enabled": true,\n  "listen": "0.0.0.0:8787",\n  "auth_token": "CHANGE_ME_ADMIN_TOKEN",\n  "route_via_kwik": true,\n  "exit_node": {\n    "enabled": true,\n    "allow_lan": false,\n    "allow_loopback": false,\n    "max_streams": 128,\n    "idle_timeout_sec": 300\n  },\n  "grants": [\n    {\n      "id": "laptop-ssh",\n      "secret": "CHANGE_ME_GRANT_SECRET",\n      "scopes": ["ssh", "funnel"],\n      "expires_at": "2027-01-01T00:00:00Z"\n    }\n  ],\n  "funnels": [\n    { "name": "notes", "target": "http://127.0.0.1:8080", "require_auth": true, "strip_prefix": true }\n  ],\n  "ssh_targets": [\n    { "name": "home-box", "addr": "127.0.0.1:22" }\n  ]\n}')}
      <h2>暴露端点</h2>
      <ul>
        <li><code>/ws</code> — KTP/1 加密信令与 <code>0x12</code> 二进制中继帧。</li>
        <li><code>/tcp</code> — 受 SSRF 策略约束的 WebSocket-to-TCP 网关。</li>
        <li><code>/ktp-exit</code> · <code>/ktp-exit/info</code> — <strong>KTP Egress</strong> 端到端加密 TCP + UDP-over-KTP 出口节点与状态接口。</li>
        <li><code>/ktp-funnel/&lt;name&gt;/...</code> — <strong>KTP Funnel</strong> 鉴权反向代理端点。</li>
        <li><code>/ktp-ssh</code> — <strong>KTP Shell</strong> 具名 SSH/TCP 端到端加密隧道（配合 <code>kwik ssh-proxy</code>）。</li>
        <li><code>/api/health</code> · <code>/api/wol</code> — 健康状态（含能力开关与 <code>ssh_targets</code> 名称列表）与 WOL 触发接口。</li>
      </ul>
    `
  },
  cli: {
    title: 'CLI 命令行参考',
    lead: 'kwik 可执行文件支持的所有子命令与参数说明（来源：cmd/kwik/main.go）。',
    html: `
      <h2>子命令一览</h2>
      <div class="table-card"><table>
        <thead><tr><th>命令</th><th>参数与默认值</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td><code>run</code></td><td><code>-c &lt;config.jsonc&gt;</code></td><td>启动客户端或服务端引擎，捕获 <code>SIGINT</code> / <code>SIGTERM</code> 优雅退出。</td></tr>
          <tr><td><code>check</code></td><td><code>-c &lt;config.jsonc&gt;</code></td><td>解析并校验 JSONC 配置，输出 <code>mode</code>、各组件计数与 <code>final</code>。</td></tr>
          <tr><td><code>test</code></td><td><code>(-c cfg | -u uri) [-outbound tag] [-url http://...] [-ip] [-match host[:port]]</code></td><td>离线验证路由匹配（<code>-match</code>），或实测出站 HTTP 连通性与出口 IP（<code>-ip</code> 等价于 <code>-url http://api.ipify.org</code>）。</td></tr>
          <tr><td><code>quick</code></td><td><code>-u &lt;uri&gt; [-l 127.0.0.1:10810]</code></td><td>不写配置文件，直接从单节点 URI 启动本地 mixed 代理。</td></tr>
          <tr><td><code>import-uri</code></td><td><code>[-listen 127.0.0.1:10810] &lt;uri&gt;</code></td><td>将单节点分享 URI 转换为完整 JSONC 客户端配置输出到 stdout。</td></tr>
          <tr><td><code>ssh-proxy</code></td><td><code>-server h:p -target name [-token tok] [-transport ws+tls] [-sni ...] [-fp ...] [-insecure]</code></td><td>通过 <strong>KTP Shell</strong> (<code>/ktp-ssh</code>) 建立端到端加密 SSH/TCP 隧道，可用作 OpenSSH <code>ProxyCommand</code>。</td></tr>
          <tr><td><code>sub-import</code></td><td><code>[-listen 127.0.0.1:10810] &lt;url&gt;</code></td><td>拉取远程订阅（20s 超时，上限 4 MB），生成含粘性 <code>urltest</code> 分组的 JSONC。</td></tr>
          <tr><td><code>parse-uri</code></td><td><code>&lt;uri&gt;</code></td><td>将任意支持的协议分享 URI 解析为 JSON 结构。</td></tr>
          <tr><td><code>ruleset-info</code></td><td><code>&lt;path.srs|.list|.jsonc&gt;</code></td><td>输出规则集格式、版本、规则数、域名/IP 区间/关键词/正则计数。</td></tr>
          <tr><td><code>keygen</code></td><td>无参数</td><td>生成 KPP/1 <code>PSK</code> 与 REALITY X25519 公私钥对及 <code>ShortID</code>。</td></tr>
          <tr><td><code>nl-rule</code></td><td><code>"&lt;intent&gt;"</code></td><td>将中英文意图编译为单条合法 JSONC <code>Rule</code>。</td></tr>
          <tr><td><code>mcp</code></td><td><code>-c &lt;config.jsonc&gt;</code></td><td>以 stdio 模式启动 JSON-RPC 2.0 MCP 服务（日志强制重定向至 stderr）。</td></tr>
          <tr><td><code>version</code></td><td>别名 <code>-v</code> / <code>--version</code></td><td>打印版本号与构建特性摘要。</td></tr>
        </tbody>
      </table></div>
      <h2>常用示例</h2>
      ${code('bash', 'kwik check -c config.jsonc\nkwik test -c config.jsonc -match api.example.com:443\nkwik test -u "anytls://PASS@host:443?sni=www.microsoft.com&fp=chrome#node" -ip\nkwik ruleset-info ./rules/cn-domains.srs\nkwik sub-import -listen 127.0.0.1:10810 https://example.com/sub > config.jsonc')}
    `
  },
  'http-api': {
    title: 'HTTP Control API',
    lead: '当顶层配置设置 api_listen（如 "127.0.0.1:10811"）时启用的本地控制接口（来源：pkg/engine/engine.go）。所有 JSON 响应附带 Cache-Control: no-store。',
    html: `
      <h2>端点列表</h2>
      <div class="table-card"><table>
        <thead><tr><th>方法</th><th>路径</th><th>参数 / 请求体</th><th>响应说明</th></tr></thead>
        <tbody>
          <tr><td><span class="method-badge">GET</span></td><td><code>/health</code></td><td>无</td><td>返回 <code>ok</code>、<code>version</code>、<code>mode</code>、<code>inbounds</code>、<code>outbounds</code>、<code>groups</code>、<code>tun_stats</code>、<code>sandbox_active</code>。</td></tr>
          <tr><td><span class="method-badge">GET</span></td><td><code>/match</code></td><td><code>host</code>, <code>port</code>, <code>net</code> (<code>tcp</code>), <code>proto</code></td><td><code>/explain</code> 同义端点，返回规则命中详情。</td></tr>
          <tr><td><span class="method-badge">GET</span></td><td><code>/explain</code></td><td><code>host</code>, <code>port</code>, <code>net</code> (<code>tcp</code>), <code>proto</code></td><td>返回 <code>outbound</code>、<code>rule_index</code>、<code>rule_set</code> 及匹配依据。</td></tr>
          <tr><td><span class="method-badge">GET</span></td><td><code>/probe</code></td><td><code>outbound</code>, <code>url</code></td><td>10s 超时探活。成功返回 HTTP <code>200</code>，失败返回 <code>502</code> 与错误详情 JSON。</td></tr>
          <tr><td><span class="method-badge post">POST</span></td><td><code>/select</code></td><td><code>{"group":"...","outbound":"..."}</code></td><td>切换 <code>selector</code> / <code>fallback</code> / <code>urltest</code> 当前激活成员。</td></tr>
          <tr><td><span class="method-badge post">POST</span></td><td><code>/nl-rule</code></td><td><code>{"intent":"..."}</code></td><td>返回规则编译结果（含 <code>summary</code> 与 <code>jsonc</code>）。</td></tr>
          <tr><td><span class="method-badge">GET</span></td><td><code>/sandbox/audit</code></td><td><code>limit</code> (默认 <code>50</code>)</td><td>返回最近沙箱拦截/放行事件数组（最大保留 200 条）。</td></tr>
          <tr><td><span class="method-badge post">POST</span></td><td><code>/mcp</code></td><td>JSON-RPC 2.0 报文</td><td>Streamable HTTP 模式 MCP 服务，请求体上限 4 MB。</td></tr>
        </tbody>
      </table></div>

      <h2>调用示例</h2>
      ${code('bash', '# 健康状态\ncurl -s http://127.0.0.1:10811/health\n\n# 解释路由命中\ncurl -s "http://127.0.0.1:10811/explain?host=api.openai.com&port=443&net=tcp&proto=tls"\n\n# 切换分组节点\ncurl -s -X POST http://127.0.0.1:10811/select \\\n  -H "Content-Type: application/json" \\\n  -d \'{"group":"auto-group","outbound":"node-b"}\'\n\n# 查看沙箱审计日志\ncurl -s "http://127.0.0.1:10811/sandbox/audit?limit=20"')}
    `
  },
  mcp: {
    title: 'MCP JSON-RPC 规范',
    lead: '零依赖 JSON-RPC 2.0 MCP Server（protocolVersion: 2024-11-05），来源：pkg/mcp/mcp.go。',
    html: `
      <h2>传输方式</h2>
      <ul>
        <li><strong>stdio</strong>：<code>kwik mcp -c &lt;config.jsonc&gt;</code>，按行读取 JSON-RPC 报文并写回 stdout；所有日志自动重定向至 <code>stderr</code>。</li>
        <li><strong>Streamable HTTP</strong>：<code>POST http://&lt;api_listen&gt;/mcp</code>，非 <code>POST</code> 返回 <code>405</code>，通知（<code>notifications/*</code>）返回 <code>202 Accepted</code>。</li>
      </ul>

      <h2>支持方法</h2>
      <p><code>initialize</code>、<code>ping</code>、<code>tools/list</code>、<code>tools/call</code>（不支持的方法返回错误码 <code>-32601</code>，JSON 解析错误 <code>-32700</code>，参数错误 <code>-32602</code>）。</p>

      <h2>工具定义（6 个）</h2>
      <div class="table-card"><table>
        <thead><tr><th>工具名</th><th>输入参数</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td><code>kwik_health</code></td><td><code>{}</code></td><td>返回运行状态、版本、入/出站、分组统计与 TUN 计数。</td></tr>
          <tr><td><code>kwik_route_explain</code></td><td><code>host</code> (req), <code>port</code>, <code>network</code> (<code>"tcp"</code>), <code>protocol</code></td><td>解释目标命中的规则索引、<code>rule_set</code> 与出站 tag。</td></tr>
          <tr><td><code>kwik_probe</code></td><td><code>outbound</code>, <code>url</code></td><td>经指定出站发起 HTTP(S) 探活并返回状态码与 <code>latency_ms</code>。</td></tr>
          <tr><td><code>kwik_select_outbound</code></td><td><code>group</code> (req), <code>outbound</code> (req)</td><td>切换分组当前激活成员。</td></tr>
          <tr><td><code>kwik_compile_nl_rule</code></td><td><code>intent</code> (req)</td><td>将中英文意图编译为合法 JSONC 路由规则。</td></tr>
          <tr><td><code>kwik_sandbox_audit</code></td><td><code>limit</code> (默认 <code>50</code>)</td><td>返回最近沙箱允许/拒绝决策记录。</td></tr>
        </tbody>
      </table></div>

      <h2>客户端配置示例（stdio）</h2>
      ${code('json', '{\n  "mcpServers": {\n    "kwik": {\n      "command": "/usr/local/bin/kwik",\n      "args": ["mcp", "-c", "/etc/kwik/config.jsonc"]\n    }\n  }\n}')}
    `
  },
  nlrule: {
    title: '规则编译器与预设表',
    lead: 'pkg/nlrule 模块将中英文自然语言意图解析为标准 JSONC config.Rule，并维护 12 个内置预设字典。',
    html: `
      <h2>内置预设字典</h2>
      <div class="table-card"><table>
        <thead><tr><th>预设名</th><th>展开内容（domains / ip_cidr）</th></tr></thead>
        <tbody>
          <tr><td><code>openai</code></td><td><code>openai.com</code>, <code>chatgpt.com</code>, <code>oaistatic.com</code>, <code>oaiusercontent.com</code></td></tr>
          <tr><td><code>anthropic</code></td><td><code>anthropic.com</code>, <code>claude.ai</code>, <code>claude.com</code>（别名 <code>claude</code>）</td></tr>
          <tr><td><code>gemini</code></td><td><code>generativelanguage.googleapis.com</code>, <code>aistudio.google.com</code>, <code>gemini.google.com</code>, <code>deepmind.google</code>（别名 <code>google-ai</code>）</td></tr>
          <tr><td><code>cursor</code></td><td><code>cursor.sh</code>, <code>cursor.com</code>, <code>api2.cursor.sh</code></td></tr>
          <tr><td><code>github</code></td><td><code>github.com</code>, <code>githubusercontent.com</code>, <code>githubassets.com</code>, <code>copilot.github.com</code></td></tr>
          <tr><td><code>ai</code></td><td>上述 AI 服务并集 + <code>perplexity.ai</code>, <code>groq.com</code>, <code>mistral.ai</code>, <code>x.ai</code></td></tr>
          <tr><td><code>cn</code></td><td><code>cn</code>, <code>baidu.com</code>, <code>qq.com</code>, <code>taobao.com</code>, <code>jd.com</code>, <code>bilibili.com</code>, <code>zhihu.com</code>, <code>aliyun.com</code></td></tr>
          <tr><td><code>ads</code></td><td><code>doubleclick.net</code>, <code>googlesyndication.com</code>, <code>googleadservices.com</code>, <code>adservice.google.com</code>, <code>analytics.google.com</code></td></tr>
          <tr><td><code>lan</code></td><td><code>127.0.0.0/8</code>, <code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>, <code>100.64.0.0/10</code></td></tr>
          <tr><td><code>youtube</code></td><td><code>youtube.com</code>, <code>youtu.be</code>, <code>ytimg.com</code>, <code>googlevideo.com</code></td></tr>
          <tr><td><code>telegram</code></td><td><code>telegram.org</code>, <code>t.me</code>, <code>telegram.me</code>, <code>tdesktop.com</code></td></tr>
          <tr><td><code>bilibili</code></td><td><code>bilibili.com</code>, <code>hdslb.com</code>, <code>b23.tv</code></td></tr>
        </tbody>
      </table></div>

      <h2>交互式规则预览</h2>
      <div class="nl-demo">
        <div class="nl-input-row">
          <input id="nlInput" type="text" value="把 OpenAI 和 Claude 都走 node-us" placeholder="输入意图，例如：拦截 UDP 443" />
          <button class="btn btn-primary" id="nlRunBtn" type="button">生成 JSONC</button>
        </div>
        <div class="nl-chips">
          <button class="nl-chip" data-nl="把 OpenAI 和 Claude 都走 node-us">AI 预设指定出站</button>
          <button class="nl-chip" data-nl="拦截 UDP 443">拦截 UDP 443</button>
          <button class="nl-chip" data-nl="局域网和 .cn 域名直连">LAN 与 .cn 直连</button>
          <button class="nl-chip" data-nl="route example.com through node-hk">英文示例</button>
        </div>
        <div id="nlOutput"></div>
      </div>
    `
  }
};

const NL_PRESETS = {
  openai: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com'],
  anthropic: ['anthropic.com', 'claude.ai', 'claude.com'],
  gemini: ['generativelanguage.googleapis.com', 'aistudio.google.com', 'gemini.google.com', 'deepmind.google'],
  cursor: ['cursor.sh', 'cursor.com', 'api2.cursor.sh'],
  github: ['github.com', 'githubusercontent.com', 'githubassets.com', 'copilot.github.com'],
  lan: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']
};

function compileNLPreview(raw) {
  const s = (raw || '').trim();
  const low = s.toLowerCase();
  let outbound = 'proxy';
  if (/拦截|屏蔽|阻止|block|reject/.test(low)) outbound = 'block';
  else if (/直连|bypass|direct/.test(low)) outbound = 'direct';
  const exp = s.match(/(?:走|用|切换到|指向|via|through|using|route\s+to)\s+([a-zA-Z0-9][a-zA-Z0-9_.-]{1,39})/i);
  if (exp && !/^(tcp|udp|tls|http|quic)$/i.test(exp[1])) outbound = exp[1];
  const doms = new Set();
  const cidrs = new Set();
  if (/openai|chatgpt|gpt/.test(low)) NL_PRESETS.openai.forEach(d => doms.add(d));
  if (/claude|anthropic/.test(low)) NL_PRESETS.anthropic.forEach(d => doms.add(d));
  if (/gemini|aistudio|google[-\s]?ai/.test(low)) NL_PRESETS.gemini.forEach(d => doms.add(d));
  if (/cursor/.test(low)) NL_PRESETS.cursor.forEach(d => doms.add(d));
  if (/github|copilot/.test(low)) NL_PRESETS.github.forEach(d => doms.add(d));
  if (/lan|局域网|内网|本地网段/.test(low)) NL_PRESETS.lan.forEach(c => cidrs.add(c));
  if (/\.cn/.test(low)) doms.add('cn');
  const dm = s.match(/\b[a-z0-9-]+\.[a-z]{2,}\b/gi) || [];
  dm.forEach(d => { if (d.toLowerCase() !== outbound.toLowerCase()) doms.add(d.toLowerCase()); });
  const rule = {};
  if (/udp/.test(low)) rule.network = ['udp'];
  if (/tcp/.test(low)) rule.network = [...(rule.network || []), 'tcp'];
  if (doms.size) rule.domain_suffix = [...doms].sort();
  if (cidrs.size) rule.ip_cidr = [...cidrs].sort();
  const pm = s.match(/(?:端口|port|\b(?:udp|tcp)\s+)[:\s]*(\d{1,5})\b/i);
  if (pm) rule.port = [Number(pm[1])];
  rule.outbound = outbound;
  return JSON.stringify(rule, null, 2);
}

const rail = document.getElementById('rail');
const docView = document.getElementById('docView');
const tocList = document.getElementById('tocList');
const palette = document.getElementById('palette');
const paletteInput = document.getElementById('paletteInput');
const paletteResults = document.getElementById('paletteResults');

function renderRail() {
  rail.innerHTML = '';
  for (const g of GROUPS) {
    const el = document.createElement('div');
    el.className = 'rail-group';
    el.innerHTML = `<button class="rail-title" type="button"><span>${g.title}</span><span>▾</span></button><div class="rail-items">${g.items.map(it => `<a class="rail-link" data-id="${it.id}" href="#${it.id}">${it.title}</a>`).join('')}</div>`;
    el.querySelector('.rail-title').onclick = () => el.classList.toggle('collapsed');
    rail.appendChild(el);
  }
}

function bindCopy(root) {
  root.querySelectorAll('[data-copy]').forEach(btn => {
    btn.onclick = () => {
      const txt = btn.closest('.code-card').querySelector('code').textContent;
      navigator.clipboard?.writeText(txt);
      const old = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => btn.textContent = old, 950);
    };
  });
}

function renderPage(id) {
  const key = PAGES[id] ? id : 'overview';
  const page = PAGES[key];
  document.title = key === 'overview'
    ? 'Kwik Reference Documentation'
    : `${page.title} · Kwik`;
  docView.innerHTML = page.isHome
    ? page.html
    : `<h1 class="page-title">${page.title}</h1><p class="lead">${page.lead}</p>${page.html}`;
  bindCopy(docView);

  if (key === 'nlrule') {
    const inp = document.getElementById('nlInput');
    const out = document.getElementById('nlOutput');
    const run = () => {
      out.innerHTML = code('jsonc', compileNLPreview(inp.value));
      bindCopy(out);
    };
    document.getElementById('nlRunBtn').onclick = run;
    inp.onkeydown = e => { if (e.key === 'Enter') run(); };
    docView.querySelectorAll('[data-nl]').forEach(c => {
      c.onclick = () => { inp.value = c.dataset.nl; run(); };
    });
    run();
  }

  const heads = [...docView.querySelectorAll('h2')];
  tocList.innerHTML = heads.map((h, i) => {
    const hid = `s-${i}`;
    h.id = hid;
    return `<li><a href="#${hid}" onclick="event.preventDefault();document.getElementById('${hid}').scrollIntoView({behavior:'smooth'})">${h.textContent}</a></li>`;
  }).join('') || '<li><a href="#docView">概览</a></li>';

  rail.querySelectorAll('.rail-link').forEach(a => a.classList.toggle('active', a.dataset.id === key));
  rail.classList.remove('open');
  window.scrollTo({ top: 0 });
}

function openPalette() {
  palette.hidden = false;
  paletteInput.value = '';
  renderPalette('');
  setTimeout(() => paletteInput.focus(), 10);
}
function closePalette() { palette.hidden = true; }
function renderPalette(q) {
  const s = q.trim().toLowerCase();
  const hits = Object.entries(PAGES).filter(([id, p]) => {
    if (!s) return true;
    return (p.title + ' ' + p.lead + ' ' + p.html + ' ' + id).toLowerCase().includes(s);
  });
  paletteResults.innerHTML = hits.length
    ? hits.map(([id, p]) => `<a class="pal-item" href="#${id}" data-pal-id="${id}"><div class="pal-item-title">${p.title}</div><div class="pal-item-sub">${p.lead}</div></a>`).join('')
    : '<div class="pal-item"><div class="pal-item-sub">无匹配条目</div></div>';
  paletteResults.querySelectorAll('[data-pal-id]').forEach(a => {
    a.onclick = () => closePalette();
  });
}

function initSearchShortcutHint() {
  const kbd = document.getElementById('searchKbd');
  if (!kbd) return;
  const ua = navigator.userAgent || '';
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  const isCoarseOnly = Boolean(
    window.matchMedia &&
    window.matchMedia('(pointer: coarse)').matches &&
    !window.matchMedia('(any-pointer: fine)').matches
  );
  const isMobileUA = /Android.*Mobile|iPhone|iPod|BlackBerry|IEMobile|Opera Mini/i.test(ua);
  if (isCoarseOnly || isMobileUA) {
    kbd.hidden = true;
    return;
  }
  const isCrOS = /CrOS/i.test(ua) || /Chrome\s*OS/i.test(platform);
  const isMac = !isCrOS && (/Mac/i.test(platform) || /Macintosh|Mac OS X/i.test(ua));
  kbd.innerHTML = isMac
    ? '<span class="kbd-key">⌘</span><span class="kbd-key">K</span>'
    : '<span class="kbd-key">Ctrl</span><span class="kbd-sep">+</span><span class="kbd-key">K</span>';
  kbd.hidden = false;
}

document.getElementById('searchTrigger').onclick = openPalette;
document.getElementById('paletteClose').onclick = closePalette;
palette.onclick = e => { if (e.target === palette) closePalette(); };
paletteInput.oninput = () => renderPalette(paletteInput.value);
window.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
  if (e.key === 'Escape' && !palette.hidden) closePalette();
});
document.getElementById('menuBtn').onclick = () => rail.classList.toggle('open');
document.getElementById('themeBtn').onclick = () => {
  const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  const m = document.getElementById('metaTheme');
  if (m) m.setAttribute('content', next === 'dark' ? '#0B0D12' : '#F7F6F2');
  try { localStorage.setItem('kwik_docs_theme', next); } catch (_) {}
};
window.addEventListener('hashchange', () => renderPage(location.hash.slice(1)));

initSearchShortcutHint();
renderRail();
renderPage(location.hash.slice(1) || 'overview');
