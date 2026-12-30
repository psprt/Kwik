const GROUPS = [
  {
    title: 'OVERVIEW',
    items: [
      { id: 'overview', title: 'Kwik 概览与架构' },
      { id: 'ports', title: '自主端口与 Client/Server 一体' },
      { id: 'install', title: '安装、Releases 与编译' }
    ]
  },
  {
    title: 'AI-NATIVE',
    items: [
      { id: 'ai-mcp', title: '原生 MCP 控制面' },
      { id: 'ai-nlrule', title: '自然语言规则编译' },
      { id: 'ai-sandbox', title: 'AI Agent 出口沙箱' },
      { id: 'ai-groups', title: '粘性选优与自动故障转移' }
    ]
  },
  {
    title: 'PROTOCOLS & CORE',
    items: [
      { id: 'proto-kpp', title: 'KPP/1 与 XTLS REALITY' },
      { id: 'proto-outbounds', title: '主流出站兼容矩阵' },
      { id: 'core-tun', title: '纯 Go TUN 与 Fake-IP DNS' },
      { id: 'core-srs', title: '.srs 二进制规则集与嗅探' },
      { id: 'core-ktp', title: '内置 Kwikr (KTP/1)' }
    ]
  },
  {
    title: 'GUIDE & ROADMAP',
    items: [
      { id: 'linux-test', title: 'Linux 验证与路由器共存' },
      { id: 'cli', title: 'CLI 与控制 API 参考' },
      { id: 'roadmap', title: '0.x Alpha → Beta 路线图' }
    ]
  }
];

const HERO_SVG = `
<svg viewBox="0 0 360 228" fill="none" role="img" aria-label="Kwik dual transport and AI MCP architecture">
  <rect x="4" y="4" width="352" height="220" rx="12" fill="var(--card)" stroke="var(--line-strong)" stroke-width="1"/>
  <path d="M16 42h328" stroke="var(--line)" stroke-width="1"/>
  <circle cx="20" cy="23" r="3" fill="var(--line-strong)"/>
  <circle cx="31" cy="23" r="3" fill="var(--line-strong)"/>
  <circle cx="42" cy="23" r="3" fill="var(--line-strong)"/>
  <text x="56" y="26.5" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="var(--muted)">Kwik — v0.5.1-alpha.1</text>
  <circle cx="336" cy="23" r="3.5" fill="var(--accent-emerald)"/>

  <rect x="18" y="58" width="90" height="32" rx="8" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="77" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.6" font-weight="600" fill="var(--ink)">mixed :10810</text>
  <rect x="18" y="100" width="90" height="32" rx="8" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="119" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.6" font-weight="600" fill="var(--ink)">TUN kwik0</text>
  <rect x="18" y="142" width="90" height="32" rx="8" fill="var(--emerald-soft)" stroke="var(--accent-emerald)" stroke-width="1"/>
  <text x="63" y="161" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.4" font-weight="600" fill="var(--accent-emerald)">Sandbox :10815</text>

  <path d="M108 74 L132 116 M108 116 L132 116 M108 158 L132 116" stroke="var(--line-strong)" stroke-width="1.3"/>
  <rect x="132" y="78" width="96" height="76" rx="11" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.3"/>
  <text x="180" y="99" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.8" font-weight="700" fill="var(--accent)">KWIK CORE</text>
  <text x="180" y="117" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.8" fill="var(--ink-2)">.srs Trie · IP B-Search</text>
  <text x="180" y="131" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.8" fill="var(--ink-2)">SNI · Sticky Groups</text>
  <text x="180" y="145" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.6" fill="var(--muted)">API / MCP :10811</text>

  <path d="M228 116 L252 74 M228 116 L252 116 M228 116 L252 158" stroke="var(--accent)" stroke-width="1.3"/>
  <rect x="252" y="58" width="90" height="32" rx="8" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1"/>
  <text x="297" y="77" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.4" font-weight="600" fill="var(--accent)">KPP/1 auto</text>
  <rect x="252" y="100" width="90" height="32" rx="8" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="119" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">SS22 · AnyTLS</text>
  <rect x="252" y="142" width="90" height="32" rx="8" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="161" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">TUIC v5 · Hy2</text>

  <rect x="18" y="186" width="324" height="24" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="180" y="201.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8" fill="var(--muted)">Embedded Kwikr KTP/1 (:8787) · Single Static Binary Client &amp; Server</text>
</svg>`;

const PAGES = {
  overview: {
    isHome: true,
    title: 'Kwik 概览与架构',
    lead: '轻量、纯 Go 自研（Route A-Lite，约 12 MB 静态二进制）的多协议代理与 AI 互联内核。',
    html: `
      <div class="hero-card">
        <div>
          <div class="hero-eyebrow">ROUTE A-LITE · PURE GO · ALPHA</div>
          <div class="hero-title-row">
            <img src="icon.svg" alt="Kwik" width="40" height="40" style="border-radius:10px;box-shadow:0 4px 12px rgba(0,0,0,0.18);" />
            <h1>Kwik</h1>
          </div>
          <p class="hero-desc">原生 <code>KPP/1</code> 双外层协议、主流机场协议互通、零 gVisor 纯 Go TUN 与 <code>.srs</code> 二进制规则引擎，并为 AI Agent 时代原生内置 <strong>MCP 控制面</strong>、<strong>自然语言写规则</strong> 与 <strong>出口安全沙箱</strong>。</p>
          <div class="hero-btns">
            <a class="btn btn-primary" href="#install">快速开始</a>
            <a class="btn btn-ghost" href="#ai-mcp">AI 能力总览</a>
          </div>
        </div>
        <div class="hero-diagram">${HERO_SVG}</div>
      </div>

      <div class="bento-grid">
        <div class="bento-item"><div class="bento-val">~12 MB</div><div class="bento-lbl">CGO_ENABLED=0 静态包</div></div>
        <div class="bento-item"><div class="bento-val">13.4 ns</div><div class="bento-lbl">IP 区间二分（0 alloc）</div></div>
        <div class="bento-item"><div class="bento-val">391 ns</div><div class="bento-lbl">Succinct 域名后缀 Trie</div></div>
        <div class="bento-item"><div class="bento-val">6 Tools</div><div class="bento-lbl">原生 MCP（stdio + HTTP）</div></div>
      </div>

      <h2>为什么选择 Route A-Lite</h2>
      <div class="feat-grid">
        <div class="feat-card"><div class="feat-tag">SELF-OWNED CORE</div><h3>自研精简数据面</h3><p>KPP/1、纯 Go TUN 用户态 TCP/UDP 栈、Fake-IP DNS、.srs 二进制编解码器、BLAKE3 与 XTLS REALITY 客户端全部自研，零外部重型内核或 gVisor 依赖。</p></div>
        <div class="feat-card"><div class="feat-tag">MAINSTREAM INTEROP</div><h3>主流机场即开即测</h3><p>优先支持 Shadowsocks（AEAD + SIP022 2022）、AnyTLS v2、TUIC v5 与 Hysteria2，配合订阅导入直接生成带粘性测速组的 JSONC。</p></div>
        <div class="feat-card"><div class="feat-tag">AI-ERA CONTROL PLANE</div><h3>MCP + 自然语言规则</h3><p>内置零依赖 MCP Server（<code>kwik mcp</code> 与 <code>POST /mcp</code>），支持路由解释、出站探活、节点切换与双语自然语言规则编译。</p></div>
        <div class="feat-card"><div class="feat-tag">SECURITY ISOLATION</div><h3>AI Agent 出口沙箱</h3><p>独立监听 <code>:10815</code>，在拨号前强制拦截 loopback / RFC1918 / CGNAT / 云元数据 IP，并支持域名白名单与审计日志。</p></div>
      </div>
    `
  },
  ports: {
    title: '自主端口与 Client/Server 一体',
    lead: 'Kwik 采用完全自主的端口体系（彻底移除 7890），并且客户端与服务端共享同一个静态二进制。',
    html: `
      <h2>Client 端与 Server 端是否区分？</h2>
      <div class="callout emerald"><strong>不区分二进制！</strong><code>kwik</code> 只有一个静态可执行文件，仅通过 JSONC 配置中的 <code>"mode": "client"</code> 或 <code>"mode": "server"</code> 切换运行角色：客户端启 <code>mixed</code>/<code>tun</code>/<code>agent_sandbox</code>；服务端启 <code>kpp</code>（支持 <code>tls</code>/<code>reality</code>/<code>quic</code>/<code>dual</code> 双外层）并自动将未授权探测透传给 decoy 站点。</div>

      <h2>默认端口与虚拟网段</h2>
      <div class="table-card"><table>
        <thead><tr><th>组件</th><th>默认地址</th><th>用途</th></tr></thead>
        <tbody>
          <tr><td><code>mixed</code> 入站</td><td><code>127.0.0.1:10810</code></td><td>SOCKS5 + HTTP 混合代理（替代常见 7890）</td></tr>
          <tr><td><code>api_listen</code></td><td><code>127.0.0.1:10811</code></td><td>控制、诊断、自然语言规则与 Streamable HTTP <code>/mcp</code></td></tr>
          <tr><td><code>agent_sandbox</code></td><td><code>127.0.0.1:10815</code></td><td>本地 AI Agent 专用隔离代理（拦截私网/元数据 IP）</td></tr>
          <tr><td><code>kwikr</code> (<code>KTP/1</code>)</td><td><code>127.0.0.1:8787</code></td><td>沿袭 Kwikr 原生默认端口（<code>/ws</code>、<code>/tcp</code>、<code>/api/wol</code>）</td></tr>
          <tr><td><code>tun</code> 网卡</td><td><code>kwik0</code> / <code>172.24.0.1/30</code></td><td>纯 Go L3 TUN（Fake-IP 默认 <code>198.18.0.0/15</code>）</td></tr>
        </tbody>
      </table></div>

      <h2>最小服务端示例 (<code>examples/server.jsonc</code>)</h2>
      ${code('jsonc', '{\n  "mode": "server",\n  "inbounds": [\n    {\n      "tag": "kpp-in",\n      "type": "kpp",\n      "transport": "dual", // 同时监听 TCP (TLS/REALITY) + UDP (QUIC/H3)\n      "listen": ":443",\n      "psk": "YOUR_64_HEX_PSK",\n      "auto_tls": true\n    }\n  ]\n}')}
    `
  },
  install: {
    title: '安装、Releases 与编译',
    lead: '每次推送 v* Tag 会由 GitHub Actions 自动跑完 -race 测试并发布五平台静态二进制（Alpha 自动标记为 Pre-Release）。',
    html: `
      <h2>GitHub Releases 预编译包</h2>
      <p>前往 <a href="https://github.com/psprt/Kwik/releases" target="_blank" rel="noopener noreferrer">psprt/Kwik Releases</a> 下载：</p>
      <ul>
        <li><code>kwik-linux-amd64</code> / <code>kwik-linux-arm64</code>（OpenWrt / Linux 服务器）</li>
        <li><code>kwik-darwin-amd64</code> / <code>kwik-darwin-arm64</code>（macOS Intel / Apple Silicon）</li>
        <li><code>kwik-windows-amd64.exe</code> + <code>SHA256SUMS.txt</code></li>
      </ul>
      <h2>从源码静态编译</h2>
      ${code('bash', 'git clone https://github.com/psprt/Kwik.git && cd Kwik\ngo test -race -timeout 60s ./...\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik\n./kwik version')}
    `
  },
  'ai-mcp': {
    title: '原生 MCP 控制面',
    lead: '零依赖 JSON-RPC 2.0 MCP Server（protocolVersion: 2024-11-05），同时支持 stdio 与 HTTP POST /mcp。',
    html: `
      <h2>内置 6 个强类型工具</h2>
      <div class="table-card"><table>
        <thead><tr><th>工具名</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td><code>kwik_health</code></td><td>获取版本、模式、入站/出站、粘性组健康度与 TUN 实时计数</td></tr>
          <tr><td><code>kwik_route_explain</code></td><td>解释某域名/IP/端口/协议命中了第几条规则与哪个 <code>rule_set</code></td></tr>
          <tr><td><code>kwik_probe</code></td><td>经指定出站实测 HTTP(S) 状态码、RTT 延迟与响应摘要</td></tr>
          <tr><td><code>kwik_select_outbound</code></td><td>动态切换 <code>selector</code> / <code>fallback</code> / <code>urltest</code> 组成员</td></tr>
          <tr><td><code>kwik_compile_nl_rule</code></td><td>把中英文意图编译为合法 JSONC 路由规则</td></tr>
          <tr><td><code>kwik_sandbox_audit</code></td><td>查询 AI Agent 沙箱最近拦截/放行审计记录</td></tr>
        </tbody>
      </table></div>
      <h2>启动 stdio MCP（Claude Desktop / Cursor 等）</h2>
      ${code('json', '{\n  "mcpServers": {\n    "kwik": {\n      "command": "/usr/local/bin/kwik",\n      "args": ["mcp", "-c", "/path/to/client.jsonc"]\n    }\n  }\n}')}
      <div class="callout amber">stdio 模式下 Kwik 自动把所有日志重定向到 <code>stderr</code>，确保 <code>stdout</code> 仅输出纯净 JSON-RPC 帧。</div>
      <h2>HTTP <code>POST /mcp</code> 调用示例</h2>
      ${code('bash', 'curl -s http://127.0.0.1:10811/mcp \\\n  -H "Content-Type: application/json" \\\n  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kwik_route_explain","arguments":{"host":"api.openai.com","port":443}}}\'')}
    `
  },
  'ai-nlrule': {
    title: '自然语言规则编译',
    lead: '用一句中文或英文描述分流意图，立即生成可粘贴进 JSONC 的合法规则。内置 openai、anthropic、gemini、cursor、github、ai、cn、ads、lan、youtube、telegram、bilibili 预设。',
    html: `
      <h2>交互式预览</h2>
      <div class="nl-demo">
        <div class="nl-input-row">
          <input id="nlInput" type="text" value="把 OpenAI 和 Claude 都走 us-node" placeholder="输入意图，如：拦截 UDP 443" />
          <button class="btn btn-primary" id="nlRunBtn" type="button">编译规则</button>
        </div>
        <div class="nl-chips">
          <button class="nl-chip" data-nl="把 OpenAI 和 Claude 都走 us-node">AI 走指定节点</button>
          <button class="nl-chip" data-nl="拦截 UDP 443">拦截 UDP 443</button>
          <button class="nl-chip" data-nl="局域网和 .cn 域名直连">LAN 与 .cn 直连</button>
          <button class="nl-chip" data-nl="route example.com through hk-anytls">英文规则</button>
        </div>
        <div id="nlOutput"></div>
      </div>
      <h2>CLI 与 API 调用</h2>
      ${code('bash', './kwik nl-rule "把 OpenAI 和 Claude 都走 us-node"\ncurl -s http://127.0.0.1:10811/nl-rule -d \'{"intent":"拦截 UDP 443"}\'')}
    `
  },
  'ai-sandbox': {
    title: 'AI Agent 出口沙箱',
    lead: '为本地 AI Agent（Claude Code、Codex、自定义 MCP 脚本）提供独立代理入口（默认 127.0.0.1:10815），防止提示词注入访问内网或云元数据。',
    html: `
      <h2>配置示例</h2>
      ${code('jsonc', '"agent_sandbox": {\n  "enabled": true,\n  "listen": "127.0.0.1:10815",\n  "block_private": true, // 解析域名后拦截 127/8、10/8、172.16/12、192.168/16、100.64/10、169.254/16 与 100.100.100.200\n  "allowed_presets": ["openai", "anthropic", "github"],\n  "allowed_domains": ["api.example.com"],\n  "outbound": "kpp-auto"\n}')}
      <h2>查看审计日志</h2>
      ${code('bash', 'HTTP_PROXY=http://127.0.0.1:10815 HTTPS_PROXY=http://127.0.0.1:10815 your-agent\ncurl -s http://127.0.0.1:10811/sandbox/audit?limit=20')}
    `
  },
  'ai-groups': {
    title: '粘性选优与自动故障转移',
    lead: '专为 LLM 流式 SSE / WebSocket 长连接设计的 per-host 粘性 affinity（默认 sticky_ttl_sec: 600），避免中途跳 IP 导致会话断开或风控。',
    html: `
      ${code('jsonc', '{\n  "tag": "auto",\n  "type": "urltest", // 可选: "selector" | "fallback" | "urltest"\n  "outbounds": ["hk-anytls", "sg-tuic", "us-hy2"],\n  "url": "http://cp.cloudflare.com/generate_204",\n  "interval_sec": 300,\n  "sticky_ttl_sec": 600\n}')}
      <p>当某个节点拨号失败时，<code>OutboundGroup</code> 会自动标记冷却（30 秒后可恢复），并立即无缝切换至下一个健康节点；也可以通过 <code>POST /select</code> 或 MCP <code>kwik_select_outbound</code> 手动切换。</p>
    `
  },
  'proto-kpp': {
    title: 'KPP/1 与 XTLS REALITY',
    lead: 'KPP/1 支持 TCP（TLS 1.3 / uTLS / REALITY）与 UDP（QUIC/H3）双外层组合与 auto 自动回落。',
    html: `
      <p>控制流使用双向 PSK HMAC-SHA256 认证与防重放窗口；未授权探测会被透明回落至 <code>dest</code> decoy 站点。XTLS REALITY 客户端基于 uTLS <code>HelloCustom</code> 与 HKDF-SHA256 自研实现。</p>
      ${code('bash', './kwik keygen  # 一次生成 KPP/1 PSK 与 X25519 REALITY 密钥对')}
    `
  },
  'proto-outbounds': {
    title: '主流出站兼容矩阵',
    lead: '第一优先级覆盖常用机场协议与传输组合。',
    html: `
      <div class="table-card"><table>
        <thead><tr><th>协议</th><th>传输组合</th><th>UDP</th><th>亮点</th></tr></thead>
        <tbody>
          <tr><td><strong>KPP/1</strong></td><td><code>tls</code> / <code>reality</code> / <code>quic</code> / <code>auto</code></td><td>Yes</td><td>自研双外层 + 防探测透传</td></tr>
          <tr><td><strong>Shadowsocks</strong></td><td><code>tcp</code> / <code>tls</code> / <code>utls</code> / <code>reality</code> / <code>ws+*</code></td><td>Yes</td><td>AEAD + SIP022 2022 + EIH + 纯 Go BLAKE3</td></tr>
          <tr><td><strong>AnyTLS v2</strong></td><td><code>tls</code> / <code>utls</code> / <code>reality</code> / <code>ws+tls</code></td><td>Yes (UoT)</td><td>动态填充方案 + MD5 更新</td></tr>
          <tr><td><strong>TUIC v5</strong></td><td>QUIC / TLS 1.3</td><td>Yes</td><td>RFC 5705 认证 + 分片/Dissociate</td></tr>
          <tr><td><strong>Hysteria2</strong></td><td>QUIC / HTTP/3</td><td>Yes</td><td><code>POST /auth</code> + <code>0x401</code> TCP + Datagram UDP</td></tr>
        </tbody>
      </table></div>
    `
  },
  'core-tun': {
    title: '纯 Go TUN 与 Fake-IP DNS',
    lead: '自研轻量化代理特化纯 Go 用户态协议栈，零 gVisor 依赖，自带半连接/空闲 TCP 回收与实时统计。',
    html: `
      ${code('jsonc', '"dns": { "fakeip_enabled": true, "fakeip_cidr": "198.18.0.0/15", "upstream": "223.5.5.5:53" },\n"inbounds": [{\n  "tag": "tun-in", "type": "tun", "interface_name": "kwik0",\n  "inet4_address": "172.24.0.1/30", "mtu": 1500, "auto_route": true, "sniff": true\n}]')}
      <p><code>pkg/tun</code> 支持 Linux <code>/dev/net/tun</code>（需 <code>CAP_NET_ADMIN</code>）与无特权测试用内存网卡 <code>PipeDevice</code>，内置 <code>Stats()</code> 暴露活跃 TCP/UDP 数、DNS 查询量与 IPv6 丢弃计数。</p>
    `
  },
  'core-srs': {
    title: '.srs 二进制规则集与嗅探',
    lead: '原生字节级编解码标准二进制 .srs (v1–v3) 规则集，也支持 .list 与 JSONC source。',
    html: `
      <p><code>pkg/sniff</code> 在 TCP 握手或 QUIC Initial 阶段无损提取 TLS SNI、HTTP Host 与 RFC 9001 QUIC v1 Initial SNI，让纯 IP 的 TUN 流量同样精确命中域名规则。</p>
      ${code('bash', './kwik ruleset-info ./rules/geosite-cn.srs')}
    `
  },
  'core-ktp': {
    title: '内置 Kwikr (KTP/1)',
    lead: '把零依赖纯标准库 Go 版 Kwikr 边缘节点内嵌进同一个 Kwik 进程（默认 127.0.0.1:8787）。',
    html: `
      <div class="callout">定位说明：Tailscale 是 <strong>L3 层 WireGuard 虚拟网段 VPN</strong>；Kwikr <code>KTP/1</code> 是 <strong>应用层抗代理 E2EE（P-256 + AES-256-GCM）</strong>设备互传、共享盘、WOL 与 <code>/tcp</code> 网关协议，两者互补而非等同。</div>
    `
  },
  'linux-test': {
    title: 'Linux 验证与路由器共存',
    lead: '无需把家里路由器整体切到 direct，即可直接验证 Kwik 节点是否生效。',
    html: `
      ${code('bash', '# 1. 零网络验证路由规则解释\n./kwik test -c examples/client.jsonc -match www.baidu.cn\n\n# 2. 直接通过指定节点 URI 探测出口 IP 与延迟\n./kwik test -u "anytls://PASS@HOST:443?sni=www.microsoft.com&fp=chrome#node" -ip\n\n# 3. 批量拉取机场订阅并自动生成带粘性 urltest 组的配置\n./kwik sub-import https://example.com/sub > client.jsonc')}
    `
  },
  cli: {
    title: 'CLI 与控制 API 参考',
    lead: '所有子命令与 HTTP 控制端点一览。',
    html: `
      ${code('bash', 'kwik run -c <config.jsonc>          # 启动客户端或服务端\nkwik test (-c cfg | -u uri) [opts]  # 探测延迟/出口 IP/路由命中\nkwik mcp -c <config.jsonc>          # 启动零依赖 stdio MCP Server\nkwik nl-rule "<intent>"             # 自然语言编译 JSONC 路由规则\nkwik sub-import [-listen :10810] <url> # 拉取订阅生成配置\nkwik quick -u <uri> [-l :10810]     # 单节点一键启动本地代理\nkwik import-uri [-listen :10810] <uri> # 转换单节点 URI 为 JSONC\nkwik ruleset-info <file>            # 查看 .srs / .list / .jsonc 统计\nkwik check -c <config.jsonc>        # 校验配置\nkwik keygen                         # 生成 PSK 与 REALITY 密钥对\nkwik version                        # 查看版本号')}
      <h2>HTTP 控制端点（默认 <code>127.0.0.1:10811</code>）</h2>
      <ul>
        <li><code>GET /health</code> · <code>GET /match</code> · <code>GET /explain</code> · <code>GET /probe</code></li>
        <li><code>POST /select</code> · <code>POST /nl-rule</code> · <code>GET /sandbox/audit</code> · <code>POST /mcp</code></li>
      </ul>
    `
  },
  roadmap: {
    title: '0.x Alpha → Beta 路线图',
    lead: '内测阶段始终保持 0.x 版本号，稳步推进 Alpha → Beta。',
    html: `
      <ul>
        <li><strong>v0.4.0-alpha.1</strong>：自主端口体系、纯 Go TUN + Fake-IP、<code>.srs</code> 二进制规则集、内嵌 Kwikr <code>KTP/1</code>、<code>kwik test</code>。</li>
        <li><strong>v0.5.1-alpha.1（当前）</strong>：五平台 GitHub Release 自动化、原生 MCP Server（stdio + HTTP）、双语自然语言规则编译、AI Agent 出口沙箱、粘性 <code>urltest</code>/<code>fallback</code>/<code>selector</code> 组、订阅拉取、TUN 连接回收统计、自研文档站与跨平台快捷键提示。</li>
        <li><strong>后续 Beta</strong>：完整 IPv6 TUN 数据面、图形化桌面/移动端外壳（Win/macOS/Android + iOS 侧载评估）、规则热重载。</li>
      </ul>
    `
  }
};

function code(lang, text) {
  const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<div class="code-card"><div class="code-bar"><span>${lang}</span><button class="copy-btn" type="button" data-copy>复制</button></div><pre><code>${esc}</code></pre></div>`;
}

// Client-side preview matching pkg/nlrule presets
const NL_PRESETS = {
  openai: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com'],
  anthropic: ['anthropic.com', 'claude.ai', 'claude.com'],
  gemini: ['generativelanguage.googleapis.com', 'aistudio.google.com', 'gemini.google.com'],
  cursor: ['cursor.sh', 'cursor.com', 'api2.cursor.sh'],
  github: ['github.com', 'githubusercontent.com', 'copilot.github.com'],
  lan: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']
};

function compileNLPreview(raw) {
  const s = (raw || '').trim();
  const low = s.toLowerCase();
  let outbound = 'proxy';
  if (/拦截|屏蔽|阻止|block|reject/.test(low)) outbound = 'block';
  else if (/直连|bypass|direct/.test(low)) outbound = 'direct';
  const exp = s.match(/(?:走|用|via|through|using)\s+([a-zA-Z0-9_.-]+)/i);
  if (exp && !/^(tcp|udp|tls|http|quic)$/i.test(exp[1])) outbound = exp[1];
  const doms = new Set();
  const cidrs = new Set();
  if (/openai|chatgpt|gpt/.test(low)) NL_PRESETS.openai.forEach(d => doms.add(d));
  if (/claude|anthropic/.test(low)) NL_PRESETS.anthropic.forEach(d => doms.add(d));
  if (/gemini|aistudio/.test(low)) NL_PRESETS.gemini.forEach(d => doms.add(d));
  if (/cursor/.test(low)) NL_PRESETS.cursor.forEach(d => doms.add(d));
  if (/github|copilot/.test(low)) NL_PRESETS.github.forEach(d => doms.add(d));
  if (/lan|局域网|内网/.test(low)) NL_PRESETS.lan.forEach(c => cidrs.add(c));
  if (/\.cn/.test(low)) doms.add('cn');
  const dm = s.match(/\b[a-z0-9-]+\.[a-z]{2,}\b/gi) || [];
  dm.forEach(d => { if (d.toLowerCase() !== outbound.toLowerCase()) doms.add(d.toLowerCase()); });
  const rule = {};
  if (/udp/.test(low)) rule.network = ['udp'];
  if (/tcp/.test(low)) rule.network = [...(rule.network || []), 'tcp'];
  if (doms.size) rule.domain_suffix = [...doms].sort();
  if (cidrs.size) rule.ip_cidr = [...cidrs].sort();
  const pm = s.match(/(?:端口|port|udp|tcp)\s*(\d{1,5})/i);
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
    ? 'Kwik — 轻量纯 Go 多协议代理与 AI 互联内核文档'
    : `${page.title} · Kwik`;
  docView.innerHTML = page.isHome
    ? page.html
    : `<h1 class="page-title">${page.title}</h1><p class="lead">${page.lead}</p>${page.html}`;
  bindCopy(docView);

  if (key === 'ai-nlrule') {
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
    : '<div class="pal-item"><div class="pal-item-sub">没有匹配的文档页面</div></div>';
  paletteResults.querySelectorAll('[data-pal-id]').forEach(a => {
    a.onclick = () => closePalette();
  });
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
    ? '<span>⌘</span><span>K</span>'
    : '<span>Ctrl</span><span class="kbd-sep">+</span><span>K</span>';
  kbd.hidden = false;
}

initSearchShortcutHint();
renderRail();
renderPage(location.hash.slice(1) || 'overview');
