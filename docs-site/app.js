const LANG_KEY = 'kwik_docs_lang';
let CUR_LANG = (function () {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === 'en' || saved === 'zh') return saved;
  } catch (_) {}
  return 'zh';
})();

const UI_TEXT = {
  zh: {
    searchPlaceholder: '搜索配置字段、协议、API 或 CLI…',
    palettePlaceholder: '输入字段名、命令、端点或协议，如：api_secret、/metrics、ktp…',
    onThisPage: 'ON THIS PAGE',
    copy: '复制',
    copied: '已复制',
    noMatch: '无匹配条目',
    footLeft: '<strong>Kwik</strong> · v0.6.0-alpha.1 · Self-Hosted Network Workbench &amp; Control Plane',
    footRight: 'MIT License · Lawful self-hosted research only · 0.x Pre-release',
    switchTo: 'EN'
  },
  en: {
    searchPlaceholder: 'Search fields, protocols, API, or CLI…',
    palettePlaceholder: 'Type a field, command, endpoint, or protocol (e.g. api_secret, /metrics, ktp)…',
    onThisPage: 'ON THIS PAGE',
    copy: 'Copy',
    copied: 'Copied',
    noMatch: 'No matching entries',
    footLeft: '<strong>Kwik</strong> · v0.6.0-alpha.1 · Self-Hosted Network Workbench &amp; Control Plane',
    footRight: 'MIT License · Lawful self-hosted research only · 0.x Pre-release',
    switchTo: '中文'
  }
};

function getGroups(lang) {
  const zh = lang === 'zh';
  return [
    {
      title: zh ? '开始使用' : 'GETTING STARTED',
      items: [
        { id: 'overview', title: zh ? '概览与架构' : 'Overview & Architecture' },
        { id: 'install', title: zh ? '安装、CLI 与 GUI 分包' : 'Install, CLI & GUI Releases' },
        { id: 'quickstart', title: zh ? '最小配置与校验' : 'Minimal Config & Validation' }
      ]
    },
    {
      title: zh ? '配置参考' : 'CONFIGURATION',
      items: [
        { id: 'config-root', title: zh ? 'JSONC、网关与热重载' : 'JSONC, Gateway & Hot-Reload' },
        { id: 'inbounds', title: zh ? 'Inbounds 与 AI 沙箱' : 'Inbounds & Agent Sandbox' },
        { id: 'outbounds', title: zh ? 'Outbounds 与传输适配' : 'Outbounds & Adapters' },
        { id: 'routing', title: zh ? 'Route、RuleSet 与嗅探' : 'Route, RuleSet & Sniffing' },
        { id: 'dns', title: zh ? 'DNS、Static Hosts 与 Fake-IP' : 'DNS, Static Hosts & Fake-IP' },
        { id: 'ktp', title: zh ? 'KTP/1 远程访问套件' : 'KTP/1 Remote Access Suite' }
      ]
    },
    {
      title: zh ? '接口与工具' : 'REFERENCE',
      items: [
        { id: 'cli', title: zh ? 'CLI 参考（纯英文）' : 'CLI Reference (English-only)' },
        { id: 'http-api', title: zh ? 'HTTP Control API 与指标' : 'HTTP Control API & Metrics' },
        { id: 'mcp', title: zh ? 'MCP JSON-RPC 规范' : 'MCP JSON-RPC Specification' },
        { id: 'license', title: zh ? '许可证与合规声明' : 'License & Acceptable Use' }
      ]
    }
  ];
}

function code(lang, text) {
  const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const lbl = UI_TEXT[CUR_LANG].copy;
  return `<div class="code-card"><div class="code-bar"><span>${lang}</span><button class="copy-btn" type="button" data-copy>${lbl}</button></div><pre><code>${esc}</code></pre></div>`;
}

function fieldTable(rows, lang) {
  const hdr = lang === 'zh'
    ? ['字段', '类型', '必填 / 默认', '说明']
    : ['Field', 'Type', 'Required / Default', 'Description'];
  return `<div class="table-card"><table><thead><tr>${hdr.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(([k, t, r, d]) =>
    `<tr><td><code>${k}</code></td><td><span class="type-tag">${t}</span></td><td>${r}</td><td>${d}</td></tr>`
  ).join('')}</tbody></table></div>`;
}

const REQ = '<span class="req">required</span>';
const OPT = (def) => `<span class="opt">${def || 'optional'}</span>`;

const HERO_SVG = `
<svg viewBox="0 0 360 220" fill="none" role="img" aria-label="Kwik workbench architecture">
  <rect x="4" y="4" width="352" height="212" rx="12" fill="var(--card)" stroke="var(--line-strong)" stroke-width="1"/>
  <path d="M16 40h328" stroke="var(--line)" stroke-width="1"/>
  <circle cx="20" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="31" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="42" cy="22" r="3" fill="var(--line-strong)"/>
  <text x="56" y="25.5" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="var(--muted)">kwik v0.6.0-alpha.1 · workbench / control plane</text>

  <rect x="18" y="56" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">mixed :10810</text>
  <rect x="18" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">tun v4/v6</text>
  <rect x="18" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line-strong)"/>
  <text x="63" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8" font-weight="600" fill="var(--ink-2)">sandbox :10815</text>

  <path d="M108 71 L132 111 M108 111 L132 111 M108 151 L132 111" stroke="var(--line-strong)" stroke-width="1.2"/>
  <rect x="132" y="66" width="96" height="90" rx="10" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.2"/>
  <text x="180" y="88" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.5" font-weight="700" fill="var(--accent)">CORE ENGINE</text>
  <text x="180" y="106" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.4" fill="var(--ink-2)">Atomic Hot-Reload</text>
  <text x="180" y="121" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.4" fill="var(--ink-2)">SSE / Metrics / Logs</text>
  <text x="180" y="137" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.3" fill="var(--muted)">API / MCP :10811</text>

  <path d="M228 111 L252 71 M228 111 L252 111 M228 111 L252 151" stroke="var(--accent)" stroke-width="1.2"/>
  <rect x="252" y="56" width="90" height="30" rx="7" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1"/>
  <text x="297" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--accent)">KTP/1 Suite</text>
  <rect x="252" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink)">KPP/1 · auto</text>
  <rect x="252" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8" font-weight="600" fill="var(--ink)">Adapters</text>

  <rect x="18" y="178" width="324" height="24" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="180" y="193.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.6" fill="var(--muted)">Gateway DNS :1053 · Static Hosts · web-board / Desktop / Android</text>
</svg>`;

function getPages(lang) {
  const zh = lang === 'zh';
  return {
    overview: {
      isHome: true,
      title: zh ? '概览与架构' : 'Overview & Architecture',
      lead: zh
        ? 'Kwik v0.6.0-alpha.1：自托管可编程网络工作台、可观测性网关、AI Agent 出口沙箱与 KTP/1 私有远程访问内核。'
        : 'Kwik v0.6.0-alpha.1: self-hosted programmable network workbench, observability gateway, AI agent egress sandbox, and KTP/1 private remote access kernel.',
      html: `
        <div class="hero-card">
          <div>
            <div class="hero-eyebrow">REFERENCE MANUAL · V0.6.0-ALPHA.1</div>
            <div class="hero-title-row">
              <img src="icon.svg" alt="Kwik logo" width="38" height="38" style="border-radius:10px;display:block;box-shadow:0 2px 8px rgba(0,0,0,0.16);" />
              <h1>Kwik</h1>
            </div>
            <p class="hero-desc">${zh
              ? '纯 Go（<code>CGO_ENABLED=0</code>）无 gVisor 轻量化内核。主打<strong>实时可观测与控制平面（SSE / Prometheus / <code>kwik top</code>）</strong>、<strong>AI Agent Sandbox 与 8 工具 MCP 服务</strong>、<strong><code>KTP/1</code> 零驱动私有远程访问套件</strong>、<strong>Gateway Mode 与零断流热重载</strong>，并模块化兼容多种传输协议适配器。'
              : 'Pure-Go (<code>CGO_ENABLED=0</code>), gVisor-free lightweight kernel built around <strong>real-time observability (SSE / Prometheus / <code>kwik top</code>)</strong>, <strong>AI Agent Sandbox &amp; 8-tool MCP server</strong>, <strong>zero-driver <code>KTP/1</code> private remote access</strong>, <strong>Gateway Mode &amp; atomic hot-reload</strong>, and modular transport adapters.'}</p>
            <div class="hero-btns">
              <a class="btn btn-primary" href="#config-root">${zh ? '配置参考' : 'Config Schema'}</a>
              <a class="btn btn-ghost" href="#http-api">${zh ? '控制 API' : 'Control API'}</a>
              <a class="btn btn-ghost" href="#ktp">KTP/1</a>
            </div>
          </div>
          <div class="hero-diagram">${HERO_SVG}</div>
        </div>

        <h2>${zh ? '核心子系统矩阵' : 'Core Subsystems'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '模块' : 'Module'}</th><th>${zh ? '包路径' : 'Packages'}</th><th>${zh ? '核心能力' : 'Capabilities'}</th></tr></thead>
          <tbody>
            <tr><td><strong>${zh ? '可观测性与控制平面' : 'Observability &amp; Control'}</strong></td><td><code>pkg/engine</code>, <code>cmd/kwik/ctl.go</code>, <code>web-board/</code></td><td>${zh ? '活跃连接追踪与断开、500 条请求检查器、SSE <code>/events</code>、Prometheus <code>/metrics</code>、<code>kwik ctl</code> / <code>kwik top</code>、独立双语 <code>web-board/</code>' : 'Active connection tracker &amp; kill, 500-entry request log, SSE <code>/events</code>, Prometheus <code>/metrics</code>, <code>kwik ctl</code> / <code>kwik top</code>, standalone bilingual <code>web-board/</code>'}</td></tr>
            <tr><td><strong>AI Sandbox &amp; MCP</strong></td><td><code>pkg/mcp</code>, <code>pkg/nlrule</code>, <code>pkg/engine/sandbox.go</code></td><td>${zh ? '8 工具零依赖 MCP（stdio + <code>POST /mcp</code>）、双语自然语言规则编译器、隔离出口沙箱（<code>:10815</code>）与 200 条审计日志' : '8-tool zero-dep MCP (stdio + <code>POST /mcp</code>), bilingual NL rule compiler, isolated egress sandbox (<code>:10815</code>) with 200-entry audit log'}</td></tr>
            <tr><td><strong>KTP/1 ${zh ? '远程访问套件' : 'Suite'}</strong></td><td><code>pkg/ktp</code>, <code>pkg/outbound/ktp_exit.go</code></td><td>${zh ? '<strong>KTP Egress</strong>（TCP + UDP + <strong>KTP Direct</strong> UDP 直连升级）、<strong>KTP Grants</strong>（细粒度过期 ACL + 脱敏 <code>/api/grants</code>）、<strong>KTP Funnel</strong>、<strong>KTP Shell</strong>（<code>kwik ssh-proxy</code>）' : '<strong>KTP Egress</strong> (TCP + UDP + <strong>KTP Direct</strong> UDP upgrade), <strong>KTP Grants</strong> (scoped expiring ACLs + masked <code>/api/grants</code>), <strong>KTP Funnel</strong>, <strong>KTP Shell</strong> (<code>kwik ssh-proxy</code>)'}</td></tr>
            <tr><td><strong>Gateway / DNS / Reload</strong></td><td><code>pkg/dns</code>, <code>pkg/ruleset</code>, <code>pkg/engine</code></td><td>${zh ? '局域网 Gateway DNS（<code>:1053</code>，<code>/gateway</code> 动态开关）、精确与通配符静态 <code>dns.hosts</code>（IPv4/IPv6）、Fake-IP、零断流原子热重载（<code>SIGHUP</code> / <code>POST /reload</code> / <code>watch_config</code>）' : 'LAN Gateway DNS (<code>:1053</code>, dynamic <code>/gateway</code>), exact &amp; wildcard static <code>dns.hosts</code> (IPv4/IPv6), Fake-IP, atomic zero-drop hot-reload (<code>SIGHUP</code> / <code>POST /reload</code> / <code>watch_config</code>)'}</td></tr>
            <tr><td><strong>${zh ? '双栈纯 Go TUN' : 'Dual-Stack Go TUN'}</strong></td><td><code>pkg/tun</code>, <code>pkg/sniff</code></td><td>${zh ? '自研 IPv4 + <strong>IPv6</strong> 用户态 TCP/UDP 引擎（<code>sync.Pool</code> 缓冲复用），Linux <code>/dev/net/tun</code>、macOS <code>utun</code>、Windows <code>wintun.dll</code>、<code>OpenFromFD</code> 与 <code>SetSocketProtector</code>' : 'Self-owned IPv4 + <strong>IPv6</strong> userspace TCP/UDP engine with <code>sync.Pool</code> buffers: Linux, macOS <code>utun</code>, Windows <code>wintun.dll</code>, <code>OpenFromFD</code>, and <code>SetSocketProtector</code>'}</td></tr>
            <tr><td><strong>${zh ? '模块化传输适配器' : 'Transport Adapters'}</strong></td><td><code>pkg/kpp</code>, <code>pkg/transport</code>, <code>pkg/outbound</code></td><td>${zh ? '原生 <code>KPP/1</code>（<code>tls</code> / <code>reality</code> / <code>quic</code> / <code>dual</code> / <code>auto</code>），以及 <code>Shadowsocks</code> (AEAD + SIP022 2022)、<code>AnyTLS v2</code>、<code>TUIC v5</code>、<code>Hysteria2</code> 互操作适配器' : 'Native <code>KPP/1</code> (<code>tls</code> / <code>reality</code> / <code>quic</code> / <code>dual</code> / <code>auto</code>), plus interoperable <code>Shadowsocks</code> (AEAD + SIP022 2022), <code>AnyTLS v2</code>, <code>TUIC v5</code>, and <code>Hysteria2</code>'}</td></tr>
          </tbody>
        </table></div>
      `
    },
    install: {
      title: zh ? '安装、CLI 与 GUI 分包' : 'Install, CLI & GUI Releases',
      lead: zh
        ? '纯命令行核心（仅英文、零 GUI）与桌面 GUI 包（双语、内嵌控制面板）独立发布，均支持 windows/arm64。'
        : 'Pure CLI core binaries (English-only, zero GUI) and Desktop GUI binaries (bilingual, embedded board) ship separately, including windows/arm64.',
      html: `
        <h2>${zh ? '发布产物矩阵（v0.6.0-alpha.1）' : 'Release Artifacts (v0.6.0-alpha.1)'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '类别' : 'Track'}</th><th>${zh ? '文件' : 'Artifacts'}</th><th>${zh ? '语言与说明' : 'Notes'}</th></tr></thead>
          <tbody>
            <tr><td><strong>Pure CLI</strong></td><td><code>kwik-{linux,darwin,windows}-{amd64,arm64}[.exe]</code></td><td>${zh ? '纯英文、零 GUI、<code>CGO_ENABLED=0</code> 静态二进制（含 <code>windows/arm64</code>）' : 'English-only, zero GUI, static <code>CGO_ENABLED=0</code> (incl. <code>windows/arm64</code>)'}</td></tr>
            <tr><td><strong>Desktop GUI</strong></td><td><code>kwik-desktop-{linux,darwin,windows}-{amd64,arm64}[.exe]</code></td><td>${zh ? '双语 ZH/EN，内嵌 <code>web-board/</code> 与 JSONC 配置编辑器' : 'Bilingual ZH/EN, embeds <code>web-board/</code> and live JSONC editor'}</td></tr>
            <tr><td><strong>Mobile &amp; macOS</strong></td><td><code>kwik-mobile-macos-src.tar.gz</code></td><td>${zh ? '含 Android <code>libkwik</code> (<code>gomobile</code>) + Kotlin <code>VpnService</code> 与 macOS SwiftUI 菜单栏源码' : 'Android <code>libkwik</code> (<code>gomobile</code>) + Kotlin <code>VpnService</code> &amp; macOS SwiftUI menu bar source'}</td></tr>
            <tr><td><strong>Checksums</strong></td><td><code>SHA256SUMS.txt</code></td><td>${zh ? '全量二进制 SHA-256 校验' : 'SHA-256 digest for every release asset'}</td></tr>
          </tbody>
        </table></div>
        <h2>${zh ? '从源码构建' : 'Build from Source'}</h2>
        ${code('bash', 'git clone https://github.com/psprt/Kwik.git && cd Kwik\ngo test -race -count=1 ./...\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik-desktop ./clients/desktop')}
        <h2>${zh ? '本地预览独立控制面板' : 'Local Web Board Preview'}</h2>
        ${code('bash', 'python3 -m http.server -d web-board 8090\n# Open http://127.0.0.1:8090 and click "Preview Demo" or connect to http://127.0.0.1:10811')}
      `
    },
    quickstart: {
      title: zh ? '最小配置与校验' : 'Minimal Config & Validation',
      lead: zh
        ? '参见仓库 examples/ktp-suite.jsonc 获取含网关模式、静态 DNS、AI 沙箱与全套 KTP/1 能力的完整模板。'
        : 'See examples/ktp-suite.jsonc for a full reference config with Gateway Mode, static DNS hosts, AI Sandbox, and the KTP/1 suite.',
      html: `
        ${code('jsonc', '{\n  "mode": "client",\n  "api_listen": "127.0.0.1:10811",\n  "api_secret": "CHANGE_ME_SECRET",\n  "gateway": { "enabled": true, "dns_listen": "127.0.0.1:1053", "allow_lan": true },\n  "dns": {\n    "fakeip_enabled": true,\n    "hosts": { "nas.lan": "192.168.10.20", "*.dev.local": "127.0.0.1" }\n  },\n  "inbounds": [\n    { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }\n  ],\n  "outbounds": [\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block", "type": "block" }\n  ],\n  "route": { "watch_config": true, "rules": [], "final": "direct" }\n}')}
        ${code('bash', 'kwik check -c examples/ktp-suite.jsonc\nkwik run -c examples/ktp-suite.jsonc\nkwik top -api http://127.0.0.1:10811 -secret CHANGE_ME_SECRET')}
      `
    },
    'config-root': {
      title: zh ? 'JSONC、网关与热重载' : 'JSONC, Gateway & Hot-Reload',
      lead: zh ? '顶层字段、API 鉴权、Gateway Mode 与零断流原子热重载配置。' : 'Top-level schema, API authentication, Gateway Mode, and atomic rule reload options.',
      html: fieldTable([
        ['mode', 'string', REQ, zh ? '<code>"client"</code> 或 <code>"server"</code>。' : '<code>"client"</code> or <code>"server"</code>.'],
        ['api_listen', 'string', OPT('disabled'), zh ? '控制 API、SSE <code>/events</code>、<code>/metrics</code> 与 <code>/mcp</code> 监听地址。' : 'Control API, SSE <code>/events</code>, <code>/metrics</code>, and <code>/mcp</code> address.'],
        ['api_secret', 'string', OPT('""'), zh ? '可选密钥，常量时间校验 <code>X-Kwik-Secret</code> / <code>Bearer</code> / <code>?secret=</code>。' : 'Optional secret verified in constant time via <code>X-Kwik-Secret</code> / <code>Bearer</code> / <code>?secret=</code>.'],
        ['gateway', 'object', OPT('disabled'), zh ? '<code>enabled</code>、<code>dns_listen</code>（默认 <code>:1053</code>）、<code>allow_lan</code>、<code>hijack_dns</code>、<code>lan_interface</code>。' : '<code>enabled</code>, <code>dns_listen</code> (default <code>:1053</code>), <code>allow_lan</code>, <code>hijack_dns</code>, <code>lan_interface</code>.'],
        ['route.watch_config', 'bool', OPT('false'), zh ? '轮询配置文件 mtime 自动原子重载规则。' : 'Poll config mtime to trigger atomic rule reload.'],
        ['route.rule_set_update_sec', 'int', OPT('0'), zh ? '定时刷新远程规则集周期（秒）。' : 'Periodic remote rule-set refresh interval (seconds).']
      ], lang)
    },
    inbounds: {
      title: zh ? 'Inbounds 与 AI 沙箱' : 'Inbounds & Agent Sandbox',
      lead: zh ? 'mixed、双栈 IPv4/IPv6 tun、kpp 入站及隔离代理 agent_sandbox。' : 'mixed, dual-stack IPv4/IPv6 tun, kpp inbounds, and isolated agent_sandbox.',
      html: fieldTable([
        ['mixed', 'inbound', 'listen', zh ? 'SOCKS5 + HTTP 混合本地监听（默认推荐 <code>127.0.0.1:10810</code>）。' : 'Combined SOCKS5 + HTTP listener (recommended <code>127.0.0.1:10810</code>).'],
        ['tun', 'inbound', 'auto_route / sniff', zh ? '纯 Go IPv4 + <strong>IPv6</strong> 用户态 TCP/UDP 栈（<code>sync.Pool</code>），零 gVisor 依赖。' : 'Pure-Go IPv4 + <strong>IPv6</strong> userspace TCP/UDP stack with <code>sync.Pool</code> buffers.'],
        ['kpp', 'inbound', 'psk / transport', zh ? '原生 <code>KPP/1</code> 服务端入站（<code>tls</code> / <code>reality</code> / <code>quic</code> / <code>dual</code>）。' : 'Native <code>KPP/1</code> server inbound (<code>tls</code> / <code>reality</code> / <code>quic</code> / <code>dual</code>).'],
        ['agent_sandbox', 'top-level', OPT('127.0.0.1:10815'), zh ? '拦截私网/回环/CGNAT/云元数据 IP，支持域名/预设白名单与 200 条审计日志。' : 'Denies private/loopback/CGNAT/metadata IPs with optional allowlists and 200-entry audit log.']
      ], lang)
    },
    outbounds: {
      title: zh ? 'Outbounds 与传输适配' : 'Outbounds & Adapters',
      lead: zh ? '原生 KPP/1、KTP Egress 与模块化传输适配器及粘性策略组。' : 'Native KPP/1, KTP Egress, modular transport adapters, and sticky policy groups.',
      html: fieldTable([
        ['kpp', 'outbound', 'server / psk', zh ? '双外层传输，<code>auto</code> 模式 2s 超时回落。' : 'Dual outer transport; <code>auto</code> falls back after 2s.'],
        ['ktp / ktp-exit', 'outbound', 'server / password', zh ? '通过 <code>/ktp-exit</code> 进行 E2EE TCP + UDP-over-KTP（支持 <strong>KTP Direct</strong> UDP 升级）。' : 'E2EE TCP + UDP-over-KTP via <code>/ktp-exit</code> with optional <strong>KTP Direct</strong> UDP upgrade.'],
        ['ss / anytls / tuic / hy2', 'outbound', 'adapter', zh ? '模块化互操作适配器（纯 Go BLAKE3、AnyTLS v2、TUIC v5、Hysteria2）。' : 'Interoperable adapters (pure-Go BLAKE3, AnyTLS v2, TUIC v5, Hysteria2).'],
        ['selector / fallback / urltest', 'group', 'outbounds[]', zh ? 'per-host 粘性绑定（<code>sticky_ttl_sec</code>）与 30s 失败冷却。' : 'Per-host sticky affinity (<code>sticky_ttl_sec</code>) and 30s failure cooldown.']
      ], lang)
    },
    routing: {
      title: zh ? 'Route、RuleSet 与嗅探' : 'Route, RuleSet & Sniffing',
      lead: zh ? '原生支持二进制 .srs (v1–v3)、文本 .list 与 JSONC source 规则集，零断流原子热重载。' : 'Binary .srs (v1–v3), text .list, and JSONC source rule-sets with atomic zero-drop hot-reload.',
      html: `<p>${zh
        ? '规则按顺序评估，支持逻辑 <code>and</code> / <code>or</code>、<code>invert</code>、<code>domain_suffix</code>（Succinct Trie）、<code>ip_cidr</code>（区间二分查找）、<code>port_range</code> 与 TLS/HTTP/QUIC SNI 嗅探。'
        : 'Rules evaluate top-to-bottom with logical <code>and</code>/<code>or</code>, <code>invert</code>, succinct reversed-label domain trie, binary-search IP interval tables, <code>port_range</code>, and TLS/HTTP/QUIC SNI sniffing.'}</p>`
    },
    dns: {
      title: zh ? 'DNS、Static Hosts 与 Fake-IP' : 'DNS, Static Hosts & Fake-IP',
      lead: zh ? '优先级：静态 Hosts（精确/通配符 IPv4/IPv6） → Fake-IP (198.18.0.0/15) → 上游 DNS。' : 'Priority: Static Hosts (exact/wildcard IPv4/IPv6) → Fake-IP (198.18.0.0/15) → Upstream DNS.',
      html: fieldTable([
        ['hosts', 'map[string]string', OPT('{}'), zh ? '支持精确域名（<code>"nas.lan"</code>）与通配符（<code>"*.dev.local"</code>）映射 IPv4/IPv6。' : 'Exact domains (<code>"nas.lan"</code>) or wildcards (<code>"*.dev.local"</code>) mapped to IPv4/IPv6.'],
        ['fakeip_enabled', 'bool', OPT('false'), zh ? '合成 <code>A</code> 记录（TTL 1s），<code>AAAA</code> 返回 NODATA。' : 'Synthesizes <code>A</code> records (TTL 1s) and returns NODATA for <code>AAAA</code>.'],
        ['fakeip_cidr', 'string', OPT('"198.18.0.0/15"'), zh ? 'RFC 2544 虚拟地址池。' : 'RFC 2544 synthetic IPv4 pool.'],
        ['upstream', 'string', OPT('"223.5.5.5:53"'), zh ? '直连域名上游 DNS。' : 'Upstream resolver for direct domains.']
      ], lang)
    },
    ktp: {
      title: zh ? 'KTP/1 远程访问套件' : 'KTP/1 Remote Access Suite',
      lead: zh ? '零驱动应用层 E2EE（P-256 ECDH + 缓存 AES-256-GCM + 32 KB sync.Pool），无需内核虚拟网卡。' : 'Zero-driver app-layer E2EE (P-256 ECDH + cached AES-256-GCM + 32 KB sync.Pool).',
      html: fieldTable([
        ['exit_node', 'object', '/ktp-exit', zh ? 'TCP + UDP-over-KTP 出口，新增 <code>direct_enabled</code> / <code>direct_udp_listen</code> 支持 <strong>KTP Direct</strong> 600ms UDP 直连探测与自动 WS 回落。' : 'TCP + UDP-over-KTP egress with <code>direct_enabled</code> / <code>direct_udp_listen</code> for <strong>KTP Direct</strong> 600ms UDP upgrade and WS fallback.'],
        ['grants', 'Grant[]', '/api/grants', zh ? '细粒度可过期 ACL 令牌；<code>GET /api/grants</code> 仅返回脱敏元数据，绝不返回 <code>secret</code>。' : 'Scoped expiring ACL tokens; <code>GET /api/grants</code> exposes masked metadata only (never secrets).'],
        ['funnels', 'Funnel[]', '/ktp-funnel/&lt;name&gt;/', zh ? '鉴权反向代理，剥离前缀且绝不泄漏 Token 至下游。' : 'Auth-gated reverse proxy stripping prefixes and never forwarding tokens upstream.'],
        ['ssh_targets', 'SSHTarget[]', '/ktp-ssh', zh ? '具名 SSH/TCP 目标隧道，配合 <code>kwik ssh-proxy</code> 使用。' : 'Named SSH/TCP relay paired with <code>kwik ssh-proxy</code>.']
      ], lang)
    },
    cli: {
      title: zh ? 'CLI 参考（纯英文）' : 'CLI Reference (English-only)',
      lead: zh ? 'cmd/kwik 保持纯英文、零 GUI 的极简终端交互体验。' : 'cmd/kwik stays strictly English-only with zero GUI dependencies.',
      html: `<div class="table-card"><table>
        <thead><tr><th>${zh ? '命令' : 'Command'}</th><th>${zh ? '说明' : 'Description'}</th></tr></thead>
        <tbody>
          <tr><td><code>kwik run -c cfg</code></td><td>${zh ? '启动内核（<code>SIGHUP</code> 触发原子规则重载）' : 'Start core engine (<code>SIGHUP</code> triggers atomic reload)'}</td></tr>
          <tr><td><code>kwik ctl [-api url] [-secret tok] &lt;action&gt;</code></td><td><code>status | conns | kill &lt;id|all&gt; | logs | reload | select &lt;g&gt; &lt;m&gt; | gateway [on|off] | metrics | probe</code></td></tr>
          <tr><td><code>kwik top [-api url] [-secret tok] [-interval 1s]</code></td><td>${zh ? '实时终端流量与连接监控面板' : 'Live terminal throughput &amp; connection monitor'}</td></tr>
          <tr><td><code>kwik ssh-proxy -server h:p -target n</code></td><td>${zh ? 'OpenSSH <code>ProxyCommand</code>（KTP Shell）' : 'OpenSSH <code>ProxyCommand</code> over KTP Shell'}</td></tr>
          <tr><td><code>kwik mcp -c cfg</code></td><td>${zh ? 'stdio 模式 8 工具 MCP 服务' : '8-tool MCP server over stdio'}</td></tr>
          <tr><td><code>kwik nl-rule "&lt;intent&gt;"</code></td><td>${zh ? '自然语言编译为 JSONC 规则' : 'Compile natural-language intent into JSONC rule'}</td></tr>
          <tr><td><code>kwik check / test / quick / import-uri / sub-import / ruleset-info / keygen</code></td><td>${zh ? '配置校验、探活、URI 导入与密钥生成' : 'Validation, probing, URI import, rule-set inspection, and key generation'}</td></tr>
        </tbody>
      </table></div>`
    },
    'http-api': {
      title: zh ? 'HTTP Control API 与指标' : 'HTTP Control API & Metrics',
      lead: zh ? '默认支持 CORS 与 Chrome Private Network Access 预检，供独立静态面板安全直连。' : 'CORS and Private Network Access headers enabled by default for standalone static boards.',
      html: `<div class="table-card"><table>
        <thead><tr><th>${zh ? '方法' : 'Method'}</th><th>${zh ? '路径' : 'Path'}</th><th>${zh ? '说明' : 'Description'}</th></tr></thead>
        <tbody>
          <tr><td><code>GET</code></td><td><code>/health</code></td><td>${zh ? '状态、版本、TUN IPv4/IPv6、网关状态、重载计数与总流量' : 'Health, version, TUN IPv4/IPv6, gateway, reload count, and totals'}</td></tr>
          <tr><td><code>GET</code></td><td><code>/connections</code></td><td>${zh ? '活跃连接列表与 TX/RX 字节统计' : 'Active connections and TX/RX byte counters'}</td></tr>
          <tr><td><code>DELETE / POST</code></td><td><code>/connections/{id}</code> · <code>/connections/kill</code></td><td>${zh ? '断开指定连接或 <code>"all"</code>' : 'Terminate a specific connection or <code>"all"</code>'}</td></tr>
          <tr><td><code>GET</code></td><td><code>/requests?limit=100</code></td><td>${zh ? '最近 500 条请求检查器环形日志' : '500-entry request inspector ring buffer'}</td></tr>
          <tr><td><code>GET</code></td><td><code>/events</code></td><td>${zh ? 'SSE 实时事件流（<code>metrics</code> / <code>request</code> / <code>reload</code> / <code>gateway</code>）' : 'Server-Sent Events stream (<code>metrics</code> / <code>request</code> / <code>reload</code> / <code>gateway</code>)'}</td></tr>
          <tr><td><code>GET</code></td><td><code>/metrics</code></td><td>${zh ? 'Prometheus <code>text/plain; version=0.0.4</code> 指标' : 'Prometheus <code>text/plain; version=0.0.4</code> metrics'}</td></tr>
          <tr><td><code>POST</code></td><td><code>/reload</code></td><td>${zh ? '触发零断流原子规则热重载' : 'Trigger atomic zero-drop rule reload'}</td></tr>
          <tr><td><code>GET / POST</code></td><td><code>/gateway</code></td><td>${zh ? '查询或动态切换局域网网关 DNS 模式' : 'Query or toggle LAN Gateway DNS mode'}</td></tr>
          <tr><td><code>GET</code></td><td><code>/ktp/status</code></td><td>${zh ? '内嵌 KTP/1 能力、脱敏 Grants、Funnel 与 SSH 目标' : 'Embedded KTP/1 capabilities, masked Grants, Funnels, and SSH targets'}</td></tr>
          <tr><td><code>GET / POST</code></td><td><code>/explain</code> · <code>/probe</code> · <code>/select</code> · <code>/nl-rule</code> · <code>/sandbox/audit</code> · <code>/mcp</code></td><td>${zh ? '路由解释、探活、分组切换、NL 编译、沙箱审计与 MCP' : 'Explain, probe, select, NL compile, sandbox audit, and MCP'}</td></tr>
        </tbody>
      </table></div>`
    },
    mcp: {
      title: zh ? 'MCP JSON-RPC 规范' : 'MCP JSON-RPC Specification',
      lead: 'protocolVersion: 2024-11-05 · stdio & Streamable HTTP POST /mcp',
      html: `<p>${zh ? '共暴露 8 个工具：' : 'Exposes 8 tools: '}<code>kwik_health</code>, <code>kwik_route_explain</code>, <code>kwik_probe</code>, <code>kwik_select_outbound</code>, <code>kwik_compile_nl_rule</code>, <code>kwik_sandbox_audit</code>, <code>kwik_connections</code>, <code>kwik_reload_rules</code>.</p>`
    },
    license: {
      title: zh ? '许可证与合规声明' : 'License & Acceptable Use',
      lead: 'MIT License · Copyright (c) 2026 psprt',
      html: `<div class="callout">${zh
        ? '<strong>合法用途声明：</strong>本项目采用 MIT 开源协议，<strong>仅限合法的自建网络研究、可观测性网关、AI Agent 出口治理与自有设备远程管理</strong>，严禁用于任何违反当地法律法规的用途。仓库绝不内置任何公共节点、服务推荐或第三方订阅源。'
        : '<strong>Acceptable Use:</strong> Released under the MIT License strictly for <strong>lawful self-hosted network engineering, observability, local AI agent egress governance, and authorized private remote access</strong>. Kwik never bundles public endpoints, node directories, or third-party service recommendations.'}</div>`
    }
  };
}

const rail = document.getElementById('rail');
const docView = document.getElementById('docView');
const tocList = document.getElementById('tocList');
const palette = document.getElementById('palette');
const paletteInput = document.getElementById('paletteInput');
const paletteResults = document.getElementById('paletteResults');
const langBtn = document.getElementById('langBtn');

function applyStaticChrome() {
  const txt = UI_TEXT[CUR_LANG];
  document.documentElement.lang = CUR_LANG === 'zh' ? 'zh-CN' : 'en';
  document.querySelector('.search-label').textContent = txt.searchPlaceholder;
  paletteInput.placeholder = txt.palettePlaceholder;
  document.querySelector('.toc-head').textContent = txt.onThisPage;
  const foot = document.querySelectorAll('.doc-foot span');
  if (foot[0]) foot[0].innerHTML = txt.footLeft;
  if (foot[1]) foot[1].textContent = txt.footRight;
  if (langBtn) langBtn.textContent = txt.switchTo;
}

function renderRail() {
  rail.innerHTML = '';
  for (const g of getGroups(CUR_LANG)) {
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
      btn.textContent = UI_TEXT[CUR_LANG].copied;
      setTimeout(() => btn.textContent = old, 950);
    };
  });
}

function renderPage(id) {
  const pages = getPages(CUR_LANG);
  const key = pages[id] ? id : 'overview';
  const page = pages[key];
  document.title = key === 'overview' ? 'Kwik Reference Documentation' : `${page.title} · Kwik`;
  docView.innerHTML = page.isHome ? page.html : `<h1 class="page-title">${page.title}</h1><p class="lead">${page.lead}</p>${page.html}`;
  bindCopy(docView);
  const heads = [...docView.querySelectorAll('h2')];
  tocList.innerHTML = heads.map((h, i) => {
    const hid = `s-${i}`; h.id = hid;
    return `<li><a href="#${hid}" onclick="event.preventDefault();document.getElementById('${hid}').scrollIntoView({behavior:'smooth'})">${h.textContent}</a></li>`;
  }).join('') || `<li><a href="#docView">${CUR_LANG === 'zh' ? '概览' : 'Overview'}</a></li>`;
  rail.querySelectorAll('.rail-link').forEach(a => a.classList.toggle('active', a.dataset.id === key));
  rail.classList.remove('open');
  window.scrollTo({ top: 0 });
}

function openPalette() {
  palette.hidden = false; paletteInput.value = ''; renderPalette('');
  setTimeout(() => paletteInput.focus(), 10);
}
function closePalette() { palette.hidden = true; }
function renderPalette(q) {
  const s = q.trim().toLowerCase();
  const hits = Object.entries(getPages(CUR_LANG)).filter(([id, p]) => !s || (p.title + ' ' + p.lead + ' ' + p.html + ' ' + id).toLowerCase().includes(s));
  paletteResults.innerHTML = hits.length
    ? hits.map(([id, p]) => `<a class="pal-item" href="#${id}" data-pal-id="${id}"><div class="pal-item-title">${p.title}</div><div class="pal-item-sub">${p.lead}</div></a>`).join('')
    : `<div class="pal-item"><div class="pal-item-sub">${UI_TEXT[CUR_LANG].noMatch}</div></div>`;
  paletteResults.querySelectorAll('[data-pal-id]').forEach(a => { a.onclick = () => closePalette(); });
}

function initSearchShortcutHint() {
  const kbd = document.getElementById('searchKbd');
  if (!kbd) return;
  const ua = navigator.userAgent || '';
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  const isCoarseOnly = Boolean(window.matchMedia && window.matchMedia('(pointer: coarse)').matches && !window.matchMedia('(any-pointer: fine)').matches);
  const isMobileUA = /Android.*Mobile|iPhone|iPod|BlackBerry|IEMobile|Opera Mini/i.test(ua);
  if (isCoarseOnly || isMobileUA) { kbd.hidden = true; return; }
  const isCrOS = /CrOS/i.test(ua) || /Chrome\s*OS/i.test(platform);
  const isMac = !isCrOS && (/Mac/i.test(platform) || /Macintosh|Mac OS X/i.test(ua));
  kbd.innerHTML = isMac
    ? '<span class="kbd-key">⌘</span><span class="kbd-key">K</span>'
    : '<span class="kbd-key">Ctrl</span><span class="kbd-sep">+</span><span class="kbd-key">K</span>';
  kbd.hidden = false;
}

if (langBtn) {
  langBtn.onclick = () => {
    CUR_LANG = CUR_LANG === 'zh' ? 'en' : 'zh';
    try { localStorage.setItem(LANG_KEY, CUR_LANG); } catch (_) {}
    applyStaticChrome();
    renderRail();
    renderPage(location.hash.slice(1) || 'overview');
  };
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

applyStaticChrome();
initSearchShortcutHint();
renderRail();
renderPage(location.hash.slice(1) || 'overview');
