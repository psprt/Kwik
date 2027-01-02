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
    palettePlaceholder: '输入字段名、命令、端点或协议（如 api_secret、/metrics、ktp、anytls）…',
    onThisPage: '本页目录',
    copy: '复制',
    copied: '已复制',
    noMatch: '无匹配条目',
    footLeft: '<strong>Kwik</strong> · v1.0.0-beta.2 · Technical Reference Manual',
    footRight: 'MIT License · Beta Pre-release',
    switchTo: 'EN'
  },
  en: {
    searchPlaceholder: 'Search fields, protocols, API, or CLI…',
    palettePlaceholder: 'Type a field, command, endpoint, or protocol (e.g. api_secret, /metrics, ktp, anytls)…',
    onThisPage: 'ON THIS PAGE',
    copy: 'Copy',
    copied: 'Copied',
    noMatch: 'No matching entries',
    footLeft: '<strong>Kwik</strong> · v1.0.0-beta.2 · Technical Reference Manual',
    footRight: 'MIT License · Beta Pre-release',
    switchTo: '中文'
  }
};

function getGroups(lang) {
  const zh = lang === 'zh';
  return [
    {
      title: zh ? '入门指南' : 'GETTING STARTED',
      items: [
        { id: 'overview', title: zh ? '概览与架构' : 'Overview & Architecture' },
        { id: 'install', title: zh ? '安装、构建与发布包' : 'Install, Build & Releases' },
        { id: 'quickstart', title: zh ? '最小配置与校验' : 'Minimal Config & Validation' },
        { id: 'examples', title: zh ? '进阶配置示例' : 'Production Recipes' }
      ]
    },
    {
      title: zh ? '配置参考' : 'CONFIGURATION',
      items: [
        { id: 'config-root', title: zh ? 'JSONC 与顶层结构' : 'JSONC & Top-Level Schema' },
        { id: 'inbounds', title: zh ? 'Inbounds 与 Agent Sandbox' : 'Inbounds & Agent Sandbox' },
        { id: 'outbounds', title: zh ? 'Outbounds 与分组策略' : 'Outbounds & Policy Groups' },
        { id: 'routing', title: zh ? 'Route、RuleSet 与嗅探' : 'Route, RuleSet & Sniffing' },
        { id: 'dns', title: zh ? 'DNS v3、Hosts 与 Fake-IP' : 'DNS v3, Hosts & Fake-IP' },
        { id: 'mitm', title: zh ? 'MITM、改写与逐连接追踪' : 'MITM, Rewrite & ConnTrace' },
        { id: 'ktp', title: zh ? 'KTP/1 远程访问子系统' : 'KTP/1 Remote Access' }
      ]
    },
    {
      title: zh ? '接口参考' : 'REFERENCE',
      items: [
        { id: 'cli', title: zh ? 'CLI 命令行参考' : 'CLI Reference' },
        { id: 'http-api', title: zh ? 'HTTP Control API 与指标' : 'HTTP Control API & Metrics' },
        { id: 'mcp', title: zh ? 'MCP JSON-RPC 规范' : 'MCP JSON-RPC Specification' },
        { id: 'nlrule', title: zh ? '规则编译器与预设表' : 'Rule Compiler & Presets' },
        { id: 'license', title: zh ? '许可证与使用条款' : 'License & Acceptable Use' }
      ]
    }
  ];
}

function code(langLabel, text) {
  const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<div class="code-card"><div class="code-bar"><span>${langLabel}</span><button class="copy-btn" type="button" data-copy>${UI_TEXT[CUR_LANG].copy}</button></div><pre><code>${esc}</code></pre></div>`;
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
<svg viewBox="0 0 360 220" fill="none" role="img" aria-label="Kwik data and control plane architecture">
  <rect x="4" y="4" width="352" height="212" rx="12" fill="var(--card)" stroke="var(--line-strong)" stroke-width="1"/>
  <path d="M16 40h328" stroke="var(--line)" stroke-width="1"/>
  <circle cx="20" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="31" cy="22" r="3" fill="var(--line-strong)"/>
  <circle cx="42" cy="22" r="3" fill="var(--line-strong)"/>
  <text x="56" y="25.5" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="var(--muted)">kwik v1.0.0-beta.2 · data / control plane</text>

  <rect x="18" y="56" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">mixed :10810</text>
  <rect x="18" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="63" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.2" font-weight="600" fill="var(--ink)">tun v4/v6</text>
  <rect x="18" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line-strong)"/>
  <text x="63" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8" font-weight="600" fill="var(--ink-2)">sandbox :10815</text>

  <path d="M108 71 L132 111 M108 111 L132 111 M108 151 L132 111" stroke="var(--line-strong)" stroke-width="1.2"/>
  <rect x="132" y="66" width="96" height="90" rx="10" fill="var(--surface)" stroke="var(--accent)" stroke-width="1.2"/>
  <text x="180" y="88" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.5" font-weight="700" fill="var(--accent)">CORE ENGINE</text>
  <text x="180" y="106" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.4" fill="var(--ink-2)">Atomic Reload</text>
  <text x="180" y="121" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.4" fill="var(--ink-2)">SSE / Metrics</text>
  <text x="180" y="137" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.3" fill="var(--muted)">API / MCP :10811</text>

  <path d="M228 111 L252 71 M228 111 L252 111 M228 111 L252 151" stroke="var(--accent)" stroke-width="1.2"/>
  <rect x="252" y="56" width="90" height="30" rx="7" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1"/>
  <text x="297" y="74.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--accent)">KTP/1 Suite</text>
  <rect x="252" y="96" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="114.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink)">KPP/1 · auto</text>
  <rect x="252" y="136" width="90" height="30" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="297" y="154.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="8.1" font-weight="600" fill="var(--ink)">Adapters</text>

  <rect x="18" y="178" width="324" height="24" rx="7" fill="var(--surface)" stroke="var(--line)"/>
  <text x="180" y="193.5" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="7.3" fill="var(--muted)">Gateway DNS :1053 · Hosts · Fake-IP v4/v6 (198.18.0.0/15 · fc00::/18)</text>
</svg>`;

function getPages(lang) {
  const zh = lang === 'zh';
  return {
    overview: {
      isHome: true,
      title: zh ? '概览与架构' : 'Overview & Architecture',
      lead: zh
        ? 'Kwik v1.0.0-beta.2 技术参考手册：基于纯 Go（CGO_ENABLED=0）的自托管网络工作台、可观测性与 MITM 检查网关、AI Agent 出口沙箱与 KTP/1 远程访问内核。'
        : 'Kwik v1.0.0-beta.2 technical reference manual: pure-Go (CGO_ENABLED=0) self-hosted network workbench, observability & MITM inspection gateway, AI agent egress sandbox, and KTP/1 remote access kernel.',
      html: `
        <div class="hero-card">
          <div>
            <div class="hero-eyebrow">REFERENCE MANUAL · V1.0.0-BETA.2</div>
            <div class="hero-title-row">
              <img src="icon.svg" alt="Kwik logo" width="38" height="38" style="border-radius:10px;display:block;box-shadow:0 2px 8px rgba(0,0,0,0.16);" />
              <h1>Kwik</h1>
            </div>
            <p class="hero-desc">${zh
              ? '单一静态核心二进制通过配置字段 <code>mode</code> 区分 <code>client</code> 与 <code>server</code> 角色，支持 <code>profiles</code> 单模板多端覆写。集成实时可观测控制平面（SSE / Prometheus / <code>ConnTrace</code> / <code>kwik top</code> / <code>kwik doctor</code>）、内置同源 <code>Kwik Board</code>（<code>/ui/</code>）、HTTP/HTTPS MITM 与改写检查器、隔离出口沙箱与 10 工具 MCP 服务（含 Egress DLP、LLM 语义观测、Cassette 录制回放、HITL 审批队列、<code>/ktp-mcp</code> 与 <code>kwik evolve</code>）、零驱动 <code>KTP/1</code> 远程访问套件、DNS v3 与双栈 Fake-IP（IPv4/IPv6）、双栈用户态 TUN 与模块化传输适配器。'
              : 'A single static core binary switches between <code>client</code> and <code>server</code> roles via <code>mode</code>, with single-template <code>profiles</code> overrides. Integrates live observability (SSE, Prometheus, <code>ConnTrace</code>, <code>kwik top</code>, <code>kwik doctor</code>), embedded same-origin <code>Kwik Board</code> (<code>/ui/</code>), HTTP/HTTPS MITM inspection &amp; rewrite, an isolated egress sandbox with a 10-tool MCP server (Egress DLP, Semantic LLM Observer, Cassette replay, HITL approval queue, <code>/ktp-mcp</code>, and <code>kwik evolve</code>), zero-driver <code>KTP/1</code> private networking, DNS v3 with dual-stack Fake-IP (IPv4/IPv6), dual-stack userspace TUN, and modular interoperable transport adapters.'}</p>
            <div class="hero-btns">
              <a class="btn btn-primary" href="#config-root">${zh ? '配置参考' : 'Config Schema'}</a>
              <a class="btn btn-ghost" href="#cli">${zh ? 'CLI 参考' : 'CLI Reference'}</a>
              <a class="btn btn-ghost" href="#http-api">${zh ? 'HTTP API' : 'Control API'}</a>
            </div>
          </div>
          <div class="hero-diagram">${HERO_SVG}</div>
        </div>

        <h2>${zh ? '子系统与协议矩阵' : 'Subsystem & Protocol Matrix'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '模块 / 协议' : 'Module / Protocol'}</th><th>${zh ? '包路径' : 'Packages'}</th><th>TCP</th><th>UDP</th><th>${zh ? '实现摘要' : 'Summary'}</th></tr></thead>
          <tbody>
            <tr><td><strong>${zh ? '控制平面与 Kwik Board' : 'Control Plane &amp; Kwik Board'}</strong></td><td><code>pkg/engine</code>, <code>cmd/kwik/ctl.go</code></td><td>HTTP</td><td>—</td><td>${zh ? '连接追踪与 <code>ConnTrace</code> 生命周期链、500 条请求检查器、SSE <code>/events</code>、Prometheus <code>/metrics</code>、标准 Controller API、同源内嵌 <code>/ui/</code> 面板、<code>kwik ctl</code> / <code>kwik top</code>' : 'Active connection tracking &amp; <code>ConnTrace</code> lifecycle, 500-entry request log, SSE <code>/events</code>, Prometheus <code>/metrics</code>, Controller API, embedded <code>/ui/</code> board, <code>kwik ctl</code> / <code>kwik top</code>'}</td></tr>
            <tr><td><strong>MITM &amp; Rewrite</strong></td><td><code>pkg/mitm</code></td><td>HTTPS</td><td>—</td><td>${zh ? '纯 Go 本地 CA 签发、Header/Body 重写（Gzip / Deflate / Brotli）、<code>reject-tinygif</code>、<code>RewriteDiff</code>、子请求 <code>conn_id/seq</code> 与运行时 <code>/mitm/rules</code> 热增删' : 'Pure-Go local CA, Header/Body rewrite (Gzip / Deflate / Brotli), <code>reject-tinygif</code>, <code>RewriteDiff</code>, sub-request <code>conn_id/seq</code>, and live <code>/mitm/rules</code> CRUD'}</td></tr>
            <tr><td><strong>Agent Sandbox &amp; MCP</strong></td><td><code>pkg/engine/sandbox.go</code>, <code>pkg/dlp</code>, <code>pkg/llm</code>, <code>pkg/mcp</code></td><td>HTTP / stdio</td><td>—</td><td>${zh ? '独立隔离入站（<code>:10815</code>），拦截私网/回环/元数据 IP，HITL 实时审批队列、<strong>Egress DLP</strong>、<strong>Semantic LLM Observer</strong>、<strong>Cassette 回放</strong>、<code>kwik evolve</code>、远程 <code>/ktp-mcp</code>，JSON-RPC 2.0 MCP（10 工具，含 <code>kwik_llm_stats</code>）与双语规则编译器' : 'Isolated inbound (<code>:10815</code>) blocking private/loopback/metadata IPs, HITL approval queue, <strong>Egress DLP</strong>, <strong>Semantic LLM Observer</strong>, <strong>Cassette replay</strong>, <code>kwik evolve</code>, remote <code>/ktp-mcp</code>, JSON-RPC 2.0 MCP (10 tools incl. <code>kwik_llm_stats</code>), and bilingual NL rule compiler'}</td></tr>
            <tr><td><strong>KTP/1 ${zh ? '远程访问套件' : 'Remote Access'}</strong></td><td><code>pkg/ktp</code>, <code>pkg/outbound/ktp_exit.go</code></td><td>WS / E2EE</td><td>UoT / Direct</td><td>${zh ? 'P-256 ECDH + 缓存 AES-256-GCM + 32 KB <code>sync.Pool</code>：<strong>KTP Egress</strong>（TCP + UDP + <strong>KTP Direct</strong> UDP 直连升级）、<strong>KTP Grants</strong>（过期 ACL + 脱敏 <code>/api/grants</code>）、<strong>KTP Funnel</strong>、<strong>KTP Shell</strong>（<code>kwik ssh-proxy</code>）' : 'P-256 ECDH + cached AES-256-GCM + 32 KB <code>sync.Pool</code>: <strong>KTP Egress</strong> (TCP + UDP + <strong>KTP Direct</strong> upgrade), <strong>KTP Grants</strong> (expiring ACLs + masked <code>/api/grants</code>), <strong>KTP Funnel</strong>, <strong>KTP Shell</strong> (<code>kwik ssh-proxy</code>)'}</td></tr>
            <tr><td><strong>DNS v3 / RuleSet / Cache</strong></td><td><code>pkg/dns</code>, <code>pkg/ruleset</code>, <code>pkg/cachefile</code></td><td>TCP / TLS / H2</td><td>UDP / QUIC</td><td>${zh ? '双栈 <strong>Fake-IP（<code>198.18.0.0/15</code> + <code>fc00::/18</code>）</strong>、<code>udp/tcp/tls/https/quic</code> 上游 + <code>detour</code>、有序 <code>dns.rules</code>、<code>auto_aaaa_reject</code>、<code>optimistic</code> 缓存、原子 <code>cache_file</code>、批量 <code>{tag}</code> 规则集展开与零断流热重载' : 'Dual-stack <strong>Fake-IP (<code>198.18.0.0/15</code> + <code>fc00::/18</code>)</strong>, <code>udp/tcp/tls/https/quic</code> upstreams with <code>detour</code>, ordered <code>dns.rules</code>, <code>auto_aaaa_reject</code>, <code>optimistic</code> cache, atomic <code>cache_file</code>, batch <code>{tag}</code> rule-sets, and atomic reload'}</td></tr>
            <tr><td><strong>Dual-Stack TUN &amp; Router v3</strong></td><td><code>pkg/tun</code>, <code>pkg/fw</code>, <code>pkg/router</code></td><td>Yes</td><td>Yes</td><td>${zh ? '纯 Go IPv4 + IPv6 用户态 TCP/UDP 栈（RFC 7323 4 MiB）、Linux <code>REDIRECT/TPROXY</code> 放行 <code>fe80::/10</code>、声明式 <code>action</code>、<code>subnet_rules</code> 与 <code>smart</code>/<code>load-balance</code> 策略组' : 'Pure-Go IPv4 + IPv6 userspace stack (RFC 7323 4 MiB), Linux <code>REDIRECT/TPROXY</code> excluding <code>fe80::/10</code>, declarative <code>action</code>, <code>subnet_rules</code>, and <code>smart</code>/<code>load-balance</code> groups'}</td></tr>
            <tr><td><strong>KPP/1 &amp; ${zh ? '互操作传输适配器' : 'Transport Adapters'}</strong></td><td><code>pkg/kpp</code>, <code>pkg/transport</code>, <code>pkg/outbound</code></td><td>Yes</td><td>Yes</td><td>${zh ? '原生 <code>KPP/1</code>（混合抗量子 <code>X25519 + ML-KEM-768 + PSK</code>，兼容旧版 <code>0x00</code>；支持 <code>xhttp+tls</code>/<code>dual</code>/<code>auto</code>）及模块化适配器：<code>VLESS</code>（Vision）、<code>Trojan</code>、<code>Shadowsocks</code>/2022、<code>AnyTLS v2</code>、<code>TUIC v5</code>、<code>Hysteria2</code>、<code>WireGuard</code>、<code>MASQUE</code>（RFC 9114/9298）、<code>NaiveProxy</code>（H2/H3）、<code>ShadowTLS v3</code>、<code>SSH</code>、<code>SOCKS5</code>/<code>HTTP(S)</code> 与通用 <code>detour</code>' : 'Native <code>KPP/1</code> (hybrid PQ <code>X25519 + ML-KEM-768 + PSK</code>, legacy <code>0x00</code> compatible; supports <code>xhttp+tls</code>/<code>dual</code>/<code>auto</code>) plus modular adapters: <code>VLESS</code> (Vision), <code>Trojan</code>, <code>Shadowsocks</code>/2022, <code>AnyTLS v2</code>, <code>TUIC v5</code>, <code>Hysteria2</code>, <code>WireGuard</code>, <code>MASQUE</code> (RFC 9114/9298), <code>NaiveProxy</code> (H2/H3), <code>ShadowTLS v3</code>, <code>SSH</code>, <code>SOCKS5</code>/<code>HTTP(S)</code>, and universal <code>detour</code>'}</td></tr>
          </tbody>
        </table></div>

        <h2>${zh ? '默认端口与接口分配' : 'Default Ports & Interfaces'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '组件' : 'Component'}</th><th>${zh ? '默认值' : 'Default'}</th><th>${zh ? '配置字段' : 'Config Key'}</th><th>${zh ? '用途' : 'Purpose'}</th></tr></thead>
          <tbody>
            <tr><td><code>mixed</code> inbound</td><td><code>127.0.0.1:10810</code></td><td><code>inbounds[].listen</code></td><td>${zh ? 'SOCKS5 + HTTP 混合监听' : 'SOCKS5 + HTTP combined listener'}</td></tr>
            <tr><td><code>api_listen</code></td><td><code>127.0.0.1:10811</code></td><td><code>api_listen</code></td><td>${zh ? 'HTTP 控制 API、SSE、Prometheus <code>/metrics</code> 与 <code>POST /mcp</code>' : 'HTTP Control API, SSE, Prometheus <code>/metrics</code>, and <code>POST /mcp</code>'}</td></tr>
            <tr><td><code>agent_sandbox</code></td><td><code>127.0.0.1:10815</code></td><td><code>agent_sandbox.listen</code></td><td>${zh ? '隔离出站代理（默认拦截私网/回环/元数据 IP）' : 'Isolated egress proxy (blocks private/loopback/metadata IPs)'}</td></tr>
            <tr><td><code>gateway.dns_listen</code></td><td><code>:1053</code></td><td><code>gateway.dns_listen</code></td><td>${zh ? '局域网网关 DNS UDP 监听' : 'LAN Gateway DNS UDP listener'}</td></tr>
            <tr><td><code>kwikr</code> (KTP/1)</td><td><code>127.0.0.1:8787</code></td><td><code>kwikr.listen</code></td><td>${zh ? '内嵌 KTP/1 Hub、EdgePeer、Egress、Funnel、Shell 与 WOL' : 'Embedded KTP/1 Hub, EdgePeer, Egress, Funnel, Shell, and WOL'}</td></tr>
            <tr><td><code>kwik-desktop</code> UI</td><td><code>127.0.0.1:10819</code></td><td><code>-ui-listen</code></td><td>${zh ? '桌面客户端内嵌 Web UI 端口' : 'Desktop client embedded Web UI address'}</td></tr>
            <tr><td><code>tun</code> interface</td><td><code>kwik0</code> / <code>172.24.0.1/30</code></td><td><code>inbounds[].interface_name</code></td><td>${zh ? '双栈 L3 TUN 网卡（默认 MTU <code>1500</code>）' : 'Dual-stack L3 TUN device (default MTU <code>1500</code>)'}</td></tr>
            <tr><td><code>dns</code> Fake-IP</td><td><code>198.18.0.0/15</code> · <code>fc00::/18</code></td><td><code>dns.fakeip_cidr</code> / <code>dns.fakeip6_cidr</code></td><td>${zh ? '双栈虚拟 IPv4 (RFC 2544) 与 IPv6 (ULA) 分配池' : 'Dual-stack synthetic IPv4 (RFC 2544) &amp; IPv6 (ULA) pools'}</td></tr>
          </tbody>
        </table></div>
        <div class="callout"><strong>${zh ? 'v1.0.0-beta.2 说明：' : 'v1.0.0-beta.2 Status: '}</strong>${zh ? '修复 Beryl 7（MT7987 ARM64）实机压测暴露的 4 项核心缺陷（<code>SO_MARK</code> DNS 解析防回环、<code>ensureDNSServer</code> 规则集/<code>detour</code> 绑定、<code>ShouldFake</code> 大小写不敏感与模式感知、<code>ProbeOutbound</code> HTTPS over QUIC/TUIC TLS 包装）及 <code>Kwik Board</code> 策略组/折叠/连接记录修复。<code>v1.0.0</code> 正式版将在 24 小时 OpenWrt 压测及 macOS / Windows 真机终验完成后发布。' : 'Fixes 4 core defects caught during Beryl 7 (MT7987 ARM64) soak testing (<code>SO_MARK</code> DNS resolver loop prevention, <code>ensureDNSServer</code> rule-set/<code>detour</code> wiring, case-insensitive mode-aware <code>ShouldFake</code>, and <code>ProbeOutbound</code> HTTPS-over-QUIC/TUIC TLS wrapping) plus <code>Kwik Board</code> group/collapse/connections fixes. <code>v1.0.0</code> GA awaits 24h OpenWrt soak testing and live macOS/Windows host verification.'}</div>

        <h2>${zh ? '实测性能与资源基准（kwik bench）' : 'Hardware Benchmark &amp; Footprint (kwik bench)'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '平台' : 'Platform'}</th><th><code>tcp-splice</code> ${zh ? '零拷贝' : 'Zero-Copy'}</th><th><code>tun-userspace</code></th><th>${zh ? '全功能常驻 RSS' : 'Active RSS'}</th></tr></thead>
          <tbody>
            <tr><td><strong>Linux x86_64</strong> (<code>go1.24.13</code>)</td><td><code>3448 MiB/s</code> (<code>28.9 Gbps</code>) · <code>p50=0.022ms</code></td><td><code>324 MiB/s</code> (<code>2.72 Gbps</code>) · <code>p50=0.008ms</code></td><td><code>13.5–17.9 MiB</code></td></tr>
            <tr><td><strong>OpenWrt 21 · MT7987 ARM64</strong></td><td><code>653 MiB/s</code> (<code>5.48 Gbps</code>) · <code>p50=0.111ms</code></td><td><code>116 MiB/s</code> (<code>0.97 Gbps</code>) · <code>p50=0.031ms</code></td><td><code>13.2 MiB</code> (<code>low_memory</code>) / <code>18.5 MiB</code><sup>*</sup></td></tr>
          </tbody>
        </table></div>
        <p style="font-size:12.5px;color:var(--muted);margin-top:-6px;">${zh ? '<sup>*</sup> MT7987 内存数据同时加载 6 份真实二进制 <code>.srs</code>（<code>71,767</code> 域名 + <code>6,211</code> IP 段）、10 个 TUIC v5 节点、Control API、Agent Sandbox 与内嵌 Kwikr。' : '<sup>*</sup> MT7987 RSS measured with 6 real binary <code>.srs</code> rule-sets (<code>71,767</code> domains + <code>6,211</code> IP ranges), 10 TUIC v5 outbounds, Control API, Agent Sandbox, and embedded Kwikr loaded.'}</p>
      `
    },
    install: {
      title: zh ? '安装、构建与发布包' : 'Install, Build & Releases',
      lead: zh
        ? '命令行核心、桌面 GUI 与 Android APK 独立分发，所有二进制均附带 SHA-256 校验清单。'
        : 'CLI core binaries, Desktop GUI bundles, and the Android APK ship as distinct release assets verified by SHA-256 checksums.',
      html: `
        <h2>${zh ? '发布产物（v1.0.0-beta.2 — 全平台 CLI 与 OpenWrt，不含 GUI）' : 'Release Assets (v1.0.0-beta.2 — CLI &amp; OpenWrt, No GUI)'}</h2>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '分类' : 'Track'}</th><th>${zh ? '文件名' : 'Assets'}</th><th>${zh ? '规格说明' : 'Details'}</th></tr></thead>
          <tbody>
            <tr><td><strong>Core CLI (Linux)</strong></td><td><code>kwik-linux-{amd64,arm64,armv7,386,riscv64}</code></td><td>${zh ? '无 GUI，<code>CGO_ENABLED=0</code> 静态构建（5 架构，实机全量验证）' : 'Headless static <code>CGO_ENABLED=0</code> builds (5 arches, hardware-verified)'}</td></tr>
            <tr><td><strong>Core CLI (macOS / Win)</strong></td><td><code>kwik-{darwin,windows}-{amd64,arm64}[.exe]</code></td><td>${zh ? '无 GUI，<code>CGO_ENABLED=0</code> 静态构建（4 架构，含 <code>windows/arm64</code>）' : 'Headless static <code>CGO_ENABLED=0</code> builds (4 arches incl. <code>windows/arm64</code>)'}</td></tr>
            <tr><td><strong>OpenWrt</strong></td><td><code>kwik-openwrt-{arm64,armv7,amd64,386,mipsle-softfloat,mips-softfloat,riscv64}.{ipk,tar.gz}</code></td><td>${zh ? '适配 OpenWrt 21.02–24.x（7 架构），内置 <code>procd</code> 自启动、<code>/usr/bin/kwik-ram.sh</code> 与 <code>SIGHUP</code> 热重载脚本' : 'OpenWrt 21.02–24.x packages (7 arches) with <code>procd</code> init script, <code>/usr/bin/kwik-ram.sh</code>, and <code>SIGHUP</code> reload'}</td></tr>
            <tr><td><strong>Checksums</strong></td><td><code>SHA256SUMS.txt</code></td><td>${zh ? '全量发布产物 SHA-256 摘要' : 'SHA-256 digests for all release artifacts'}</td></tr>
          </tbody>
        </table></div>
        <div class="callout"><strong>${zh ? 'GUI 说明：' : 'GUI Note: '}</strong>${zh ? '<code>clients/desktop</code>、<code>clients/android</code> 与 <code>clients/macos-menubar</code> 仍处于预览迭代阶段，不包含在 <code>v1.0.0-beta.2</code> 预发布包中（可在仓库 Actions 中勾选 <code>include_gui=true</code> 手动构建）。' : '<code>clients/desktop</code>, <code>clients/android</code>, and <code>clients/macos-menubar</code> remain preview tracks excluded from <code>v1.0.0-beta.2</code> (trigger manually via <code>include_gui=true</code> in Actions).'}</div>
        ${code('bash', 'sha256sum -c SHA256SUMS.txt --ignore-missing\ninstall -m 0755 kwik-linux-amd64 /usr/local/bin/kwik\nkwik version\n\n# OpenWrt 21+ (e.g. ARM64 router)\nopkg install kwik-openwrt-arm64.ipk\nkwik check -c /etc/kwik/config.jsonc --profile openwrt\n/etc/init.d/kwik start')}

        <h2>${zh ? 'OpenWrt 零闪存磨损内存运行' : 'OpenWrt Zero-Flash-Wear RAM Mode'}</h2>
        <p>${zh ? '将二进制、配置与 <code>cache_file</code> 全部指向 <code>/tmp</code>，配合 <code>low_memory: true</code> 与 <code>packaging/openwrt/kwik-ram.sh</code> 控制 GC 内存上限，不磨损路由器闪存；控制面板直接通过同源 <code>http://&lt;router-ip&gt;:10811/ui/</code>（或独立控制器端口 <code>:10812/ui/</code>）访问，iOS / Mac Safari 零 Mixed Content 拦截。' : 'Store binary, config, and <code>cache_file</code> under <code>/tmp</code> with <code>low_memory: true</code> and <code>packaging/openwrt/kwik-ram.sh</code> to avoid flash wear; open the embedded board at same-origin <code>http://&lt;router-ip&gt;:10811/ui/</code> (or optional <code>:10812/ui/</code>) for zero Mixed Content on iOS/macOS Safari.'}</p>
        ${code('sh', '# Run in RAM with bounded GC (80 MiB limit)\n/tmp/kwik check -c /tmp/config.jsonc --profile openwrt\nGOGC=30 GOMEMLIMIT=80MiB sh /etc/kwik/kwik-ram.sh /tmp/config.jsonc openwrt')}

        <h2>${zh ? '从源码构建' : 'Build from Source'}</h2>
        <p>${zh ? '环境要求：Go <code>1.24+</code>。' : 'Requirement: Go <code>1.24+</code>.'}</p>
        ${code('bash', 'git clone https://github.com/psprt/Kwik.git\ncd Kwik\ngo test -race -count=1 -timeout 120s ./...\n\n# Core CLI\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik\n\n# Desktop GUI\nCGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik-desktop ./clients/desktop')}

        <h2>${zh ? 'Linux TUN 最小权限与 systemd 部署' : 'Linux TUN Capabilities & systemd'}</h2>
        ${code('bash', 'sudo setcap cap_net_admin+ep /usr/local/bin/kwik')}
        ${code('ini', '[Unit]\nDescription=Kwik Network Engine\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/usr/local/bin/kwik run -c /etc/kwik/config.jsonc\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\nRestartSec=3\nAmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\nNoNewPrivileges=true\n\n[Install]\nWantedBy=multi-user.target')}
      `
    },
    quickstart: {
      title: zh ? '最小配置与校验' : 'Minimal Config & Validation',
      lead: zh
        ? '客户端、服务端与完整功能模板（examples/ktp-suite.jsonc），以及离线校验和实时监控命令。'
        : 'Minimal client/server templates, the full KTP/1 reference config (examples/ktp-suite.jsonc), and validation commands.',
      html: `
        <h2>${zh ? '1. 生成密钥（KPP/1）' : '1. Generate Keys (KPP/1)'}</h2>
        ${code('bash', 'kwik keygen\n# Outputs: PSK (64 hex), X25519 PublicKey/PrivateKey, ShortID (16 hex)')}

        <h2>${zh ? '2. 最小客户端配置（client.jsonc）' : '2. Minimal Client Config (client.jsonc)'}</h2>
        ${code('jsonc', '{\n  "mode": "client",\n  "log_level": "info",\n  "api_listen": "127.0.0.1:10811",\n  "api_secret": "CHANGE_ME_CONTROL_SECRET",\n\n  "gateway": {\n    "enabled": true,\n    "dns_listen": "127.0.0.1:1053",\n    "allow_lan": true\n  },\n\n  "dns": {\n    "fakeip_enabled": true,\n    "fakeip_cidr": "198.18.0.0/15",\n    "fakeip6_cidr": "fc00::/18",\n    "upstream": "223.5.5.5:53",\n    "hosts": {\n      "nas.lan": "192.168.10.20",\n      "*.dev.local": "127.0.0.1"\n    }\n  },\n\n  "inbounds": [\n    { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }\n  ],\n\n  "outbounds": [\n    {\n      "tag": "kpp-auto",\n      "type": "kpp",\n      "transport": "auto",\n      "server": "server.example.com:443",\n      "server_name": "www.microsoft.com",\n      "fingerprint": "chrome",\n      "psk": "YOUR_64_HEX_PSK",\n      "reality": {\n        "enabled": true,\n        "public_key": "YOUR_SERVER_PUBLIC_KEY",\n        "short_id": "YOUR_SHORT_ID",\n        "server_name": "www.microsoft.com"\n      }\n    },\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block", "type": "block" }\n  ],\n\n  "route": {\n    "watch_config": true,\n    "rules": [\n      { "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"], "outbound": "direct" },\n      { "domain_suffix": ["local", "lan"], "outbound": "direct" }\n    ],\n    "final": "kpp-auto"\n  }\n}')}

        <h2>${zh ? '3. 最小服务端配置（server.jsonc）' : '3. Minimal Server Config (server.jsonc)'}</h2>
        ${code('jsonc', '{\n  "mode": "server",\n  "log_level": "info",\n  "inbounds": [\n    {\n      "tag": "kpp-in",\n      "type": "kpp",\n      "transport": "dual",\n      "listen": ":443",\n      "psk": "YOUR_64_HEX_PSK",\n      "tls_cert": "/etc/kwik/fullchain.pem",\n      "tls_key": "/etc/kwik/privkey.pem",\n      "fallback": "127.0.0.1:8080",\n      "reality": {\n        "enabled": true,\n        "private_key": "YOUR_SERVER_PRIVATE_KEY",\n        "short_ids": ["YOUR_SHORT_ID"],\n        "dest": "www.microsoft.com:443",\n        "server_names": ["www.microsoft.com"]\n      }\n    }\n  ],\n  "outbounds": [\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block", "type": "block" }\n  ],\n  "route": { "rules": [], "final": "direct" }\n}')}

        <h2>${zh ? '4. 校验、运行与实时观测' : '4. Validate, Run & Observe'}</h2>
        ${code('bash', 'kwik check -c examples/ktp-suite.jsonc\nkwik check -c examples/multi-profile.jsonc --profile openwrt\nkwik test -c client.jsonc -match api.example.com:443\nkwik test -c client.jsonc -outbound kpp-auto -ip\nkwik run -c examples/multi-profile.jsonc --profile desktop\nkwik top -api http://127.0.0.1:10811 -secret CHANGE_ME_CONTROL_SECRET')}
      `
    },
    examples: {
      title: zh ? '进阶配置示例' : 'Production Recipes',
      lead: zh
        ? '面向多端部署的克制、模块化 JSONC 范例（仓库完整版见 examples/multi-profile.jsonc），均已通过 kwik check 验证。'
        : 'Clean, disciplined JSONC templates for multi-platform deployments (full file: examples/multi-profile.jsonc), verified with kwik check.',
      html: `
        <h2>${zh ? '1. 单模板多端覆写（profiles）' : '1. Single-Template Multi-Profile'}</h2>
        <p>${zh ? '同一份 JSONC 通过顶层 <code>profiles</code> 与 CLI <code>--profile</code> / <code>--set</code> 切换 OpenWrt、桌面与沙箱角色，无需维护多份副本或使用 <code>sed</code>。' : 'Share one clean JSONC file across OpenWrt, Desktop, and Sandbox using top-level <code>profiles</code> and <code>--profile</code> / <code>--set</code> — zero brittle text substitution.'}</p>
        ${code('jsonc', '{\n  "$schema": "https://kwik.psprt.workers.dev/kwik.schema.json",\n  "mode": "client",\n  "log_level": "info",\n  "api_listen": "127.0.0.1:10811",\n  "cache_file": { "enabled": true, "path": "./kwik-cache.json" },\n  "controller": { "external_controller": "127.0.0.1:10812", "external_ui": "builtin" },\n  "profiles": {\n    "openwrt": {\n      "low_memory": true,\n      "cache_file": { "enabled": true, "path": "/tmp/kwik-cache.json" },\n      "controller": { "external_controller": "192.168.8.1:10812", "external_ui": "builtin" },\n      "gateway": { "enabled": true, "dns_listen": ":1053", "allow_lan": true, "hijack_dns": true },\n      "inbounds": [{ "tag": "tp-in", "type": "tproxy", "listen": "0.0.0.0:10813", "network": "both", "auto_firewall": "auto", "enable_ipv6": true, "tproxy_mark": 1, "route_table": 100 }],\n      "route": { "routing_mark": 255 }\n    },\n    "desktop": {\n      "inbounds": [\n        { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" },\n        { "tag": "tun-in", "type": "tun", "interface_name": "kwik0", "auto_route": true, "sniff": true }\n      ]\n    }\n  }\n}')}
        ${code('bash', 'kwik run -c examples/multi-profile.jsonc --profile openwrt\nkwik run -c examples/multi-profile.jsonc --profile desktop --set log_level=debug')}

        <h2>${zh ? '2. 批量 Rule-Set 与声明式路由动作' : '2. Batch Rule-Set & Declarative Actions'}</h2>
        <p>${zh ? '支持 <code>tag</code> 数组自动展开 <code>{tag}</code> URL，且 <code>rule_set</code>、<code>network</code>、<code>outbound_mode</code> 等字段兼容单值或数组写法。' : 'Expand <code>{tag}</code> URLs from an array of tags, and write scalar or array values seamlessly for <code>rule_set</code>, <code>network</code>, and <code>outbound_mode</code>.'}</p>
        ${code('jsonc', '"route": {\n  "outbound_mode": "rule",\n  "outbound_modes": ["direct", "global"],\n  "rule_set": [\n    {\n      "tag": ["geosite-cn", "geoip-cn"],\n      "type": "remote",\n      "format": "binary",\n      "url": "https://example.com/rules/{tag}.srs",\n      "cache_path": "/tmp/rules/{tag}.srs",\n      "download_detour": "direct"\n    }\n  ],\n  "rules": [\n    { "action": "sniff" },\n    { "protocol": "dns", "action": "hijack-dns" },\n    { "ip_is_private": true, "outbound": "direct" },\n    { "network": "udp", "port": [443], "action": "reject" },\n    { "outbound_mode": "direct", "outbound": "direct" },\n    { "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" }\n  ],\n  "final": "smart-group"\n}')}

        <h2>${zh ? '3. 开发调试：MITM 检查与 AI 沙箱' : '3. Dev Inspection: MITM & AI Sandbox'}</h2>
        ${code('jsonc', '{\n  "mitm": {\n    "enabled": true,\n    "auto_generate_ca": true,\n    "hostnames": ["httpbin.org", "-*.apple.com"],\n    "capture_enabled": true,\n    "capture_sensitive": false,\n    "rules": [\n      { "name": "add-trace", "match_url": "^https://httpbin\\\\.org/.*", "request_headers": [{ "op": "set", "name": "X-Debug-By", "value": "kwik" }] },\n      { "name": "tinygif", "match_url": "^https://metrics\\\\.example\\\\.com/pixel\\\\.gif", "action": "reject-tinygif" }\n    ]\n  },\n  "agent_sandbox": {\n    "enabled": true,\n    "listen": "127.0.0.1:10815",\n    "block_private": true,\n    "allowed_presets": ["openai", "anthropic", "github"],\n    "max_req_per_min": 60,\n    "outbound": "smart-group"\n  }\n}')}
      `
    },
    'config-root': {
      title: zh ? 'JSONC 与顶层结构' : 'JSONC & Top-Level Schema',
      lead: zh
        ? '对应 pkg/config/jsonc.go 中的 Config、GatewayConfig 与 Validate() 校验语义。'
        : 'Maps directly to Config, GatewayConfig, and Validate() in pkg/config/jsonc.go.',
      html: `
        <h2>${zh ? 'JSONC 预处理规则' : 'JSONC Syntax Rules'}</h2>
        <ul>
          <li>${zh ? '支持单行注释 <code>// ...</code>（保留字符串字面量内的 <code>//</code>）' : 'Single-line comments <code>// ...</code> (preserves <code>//</code> inside string literals)'}</li>
          <li>${zh ? '支持块注释 <code>/* ... */</code>（未闭合将报错 <code>unterminated block comment in JSONC</code>）' : 'Block comments <code>/* ... */</code> (unterminated blocks return an explicit parse error)'}</li>
          <li>${zh ? '支持对象 <code>}</code> 或数组 <code>]</code> 前的尾随逗号' : 'Trailing commas before <code>}</code> or <code>]</code>'}</li>
        </ul>

        <h2>${zh ? '顶层字段表' : 'Top-Level Fields'}</h2>
        <p>${zh ? 'JSON Schema 校验地址：<code>https://kwik.psprt.workers.dev/kwik.schema.json</code>（可在配置首行添加 <code>"$schema"</code> 启用编辑器补全与校验）。' : 'JSON Schema URL: <code>https://kwik.psprt.workers.dev/kwik.schema.json</code> (set <code>"$schema"</code> for editor autocomplete and validation).'}</p>
        ${fieldTable([
          ['$schema', 'string', OPT('""'), zh ? 'JSON Schema URL（推荐 <code>https://kwik.psprt.workers.dev/kwik.schema.json</code>）。' : 'JSON Schema URL (recommended: <code>https://kwik.psprt.workers.dev/kwik.schema.json</code>).'],
          ['includes', 'string[]', OPT('[]'), zh ? '模块化 JSONC 分片或 glob 列表（按字典序合并，自动检测循环引用）。' : 'Modular JSONC file/glob includes (merged in sorted order with cycle detection).'],
          ['subscriptions', 'SubscriptionConfig[]', OPT('[]'), zh ? '自动刷新的远程订阅列表（原子缓存写入与 last-known-good 失败回滚）。' : 'Auto-refreshing subscriptions with atomic cache writes and last-known-good rollback.'],
          ['mode', 'string', REQ, zh ? '运行角色：<code>"client"</code> 或 <code>"server"</code>。' : 'Role: <code>"client"</code> or <code>"server"</code>.'],
          ['log_level', 'string', OPT('"info"'), zh ? '日志级别：<code>debug</code> / <code>info</code> / <code>warn</code> / <code>error</code>。' : 'Log level: <code>debug</code> / <code>info</code> / <code>warn</code> / <code>error</code>.'],
          ['api_listen', 'string', OPT('disabled'), zh ? 'HTTP 控制 API、SSE <code>/events</code>、<code>/metrics</code> 与 <code>/mcp</code> 监听地址。' : 'Control API, SSE <code>/events</code>, <code>/metrics</code>, and <code>/mcp</code> listen address.'],
          ['api_secret', 'string', OPT('""'), zh ? '控制 API 鉴权密钥（常量时间比对 <code>X-Kwik-Secret</code>、<code>Authorization: Bearer</code> 或 <code>?secret=</code>）。' : 'Optional control API secret verified in constant time via <code>X-Kwik-Secret</code>, <code>Bearer</code>, or <code>?secret=</code>.'],
          ['cache_file', 'CacheFileConfig', OPT('disabled'), zh ? '原子状态持久化：<code>enabled</code>、<code>path</code>（OpenWrt 建议 <code>/tmp/kwik-cache.json</code>）、<code>store_fakeip</code>、<code>store_dns</code>、<code>store_selected</code>。' : 'Atomic persistence for Fake-IP, DNS cache, and selected policy groups.'],
          ['controller', 'ControllerConfig', OPT('disabled'), zh ? 'External Controller API 与内置面板：<code>external_controller</code>、<code>secret</code>、<code>external_ui</code>（<code>"builtin"</code> 挂载于 <code>/ui/</code>）、<code>default_mode</code>。' : 'External Controller API with embedded <code>Kwik Board</code> (<code>external_ui: "builtin"</code> at <code>/ui/</code>).'],
          ['profiles', 'map[string]object', OPT('{}'), zh ? '按平台命名的深度合并覆写块，通过 CLI <code>--profile &lt;name&gt;</code> 激活。' : 'Named deep-merge overrides activated via <code>--profile &lt;name&gt;</code>.'],
          ['subnet_rules', 'SubnetRule[]', OPT('[]'), zh ? '按局域网 CIDR 或网卡自动切换 <code>outbound_mode</code>。' : 'Auto-switch <code>outbound_mode</code> based on local subnet CIDR or interface.'],
          ['low_memory', 'bool', OPT('false'), zh ? '低内存模式：收紧追踪缓冲（150 条）与 DNS 缓存（512 条），适配 512 MB 路由器。' : 'Compact buffers/caches for constrained 512 MB routers.'],
          ['mitm', 'MITMConfig', OPT('disabled'), zh ? '纯 Go HTTP/HTTPS 检查、改写与 Mock 引擎，见 <a href="#mitm">MITM 与逐连接追踪</a>。' : 'HTTP/HTTPS inspection, rewrite &amp; mock engine (see <a href="#mitm">MITM &amp; ConnTrace</a>).'],
          ['gateway', 'GatewayConfig', OPT('disabled'), zh ? '局域网网关模式配置，见下表。' : 'LAN Gateway Mode configuration (see below).'],
          ['agent_sandbox', 'object', OPT('disabled'), zh ? '隔离混合代理入站，见 <a href="#inbounds">Inbounds</a>。' : 'Isolated agent egress proxy (see <a href="#inbounds">Inbounds</a>).'],
          ['ebpf', 'EBPFConfig', OPT('disabled'), zh ? '可选 Linux 5.8+ eBPF BTF/tc 直连快路径探测（旧内核自动回退 <code>iptables/nftables</code>）。' : 'Optional Linux 5.8+ eBPF BTF/tc fast-path probe (gracefully falls back on older kernels).'],
          ['dns', 'DNSConfig', OPT('auto'), zh ? '静态 hosts 与 Fake-IP DNS 配置，见 <a href="#dns">DNS</a>。' : 'Static hosts &amp; Fake-IP DNS config (see <a href="#dns">DNS</a>).'],
          ['kwikr', 'KwikrConfig', OPT('disabled'), zh ? '内嵌 KTP/1 子系统配置，见 <a href="#ktp">KTP/1</a>。' : 'Embedded KTP/1 subsystem config (see <a href="#ktp">KTP/1</a>).'],
          ['inbounds', 'Inbound[]', REQ, zh ? '入站监听列表（<code>mixed</code> / <code>tun</code> / <code>redirect</code> / <code>tproxy</code> / <code>kpp</code>）；<code>tag</code> 唯一。' : 'Inbounds list (<code>mixed</code>, <code>tun</code>, <code>redirect</code>, <code>tproxy</code>, <code>kpp</code>); unique <code>tag</code>.'],
          ['outbounds', 'Outbound[]', REQ, zh ? '出站或策略组列表；<code>tag</code> 必须全局唯一。' : 'Outbounds/groups list; <code>tag</code> must be unique.'],
          ['route', 'Route', REQ, zh ? '全局出站模式（<code>outbound_mode</code> / <code>outbound_modes</code>）、<code>routing_mark</code>、规则集、规则与热重载。' : 'Global outbound modes (<code>outbound_mode</code> / <code>outbound_modes</code>), <code>routing_mark</code>, rules, and reload policy.']
        ], lang)}

        <h2>${zh ? 'gateway 对象字段' : 'gateway Object Fields'}</h2>
        ${fieldTable([
          ['enabled', 'bool', OPT('false'), zh ? '是否启用局域网网关模式。' : 'Enable LAN Gateway Mode.'],
          ['dns_listen', 'string', OPT('":1053"'), zh ? 'UDP DNS 监听地址（需含 <code>:port</code>）。' : 'UDP DNS listener address (<code>host:port</code> or <code>:port</code>).'],
          ['allow_lan', 'bool', OPT('false'), zh ? '允许局域网客户端接入标记。' : 'Allow LAN client flag.'],
          ['hijack_dns', 'bool', OPT('false'), zh ? 'DNS 劫持策略标记。' : 'DNS hijack policy flag.'],
          ['lan_interface', 'string', OPT('""'), zh ? '绑定的局域网网卡名（可选）。' : 'Optional LAN interface name.'],
          ['dhcp', 'DHCPConfig', OPT('disabled'), zh ? '可选纯 Go RFC 2131 DHCPv4 服务（桌面旁路由使用；OpenWrt 保持关闭以免冲突 <code>dnsmasq</code>）。' : 'Optional pure-Go RFC 2131 DHCPv4 server (leave disabled on OpenWrt routers using <code>dnsmasq</code>).']
        ], lang)}

        <h2>${zh ? 'Validate() 校验约束' : 'Validate() Invariants'}</h2>
        <ul>
          <li>${zh ? '<code>inbounds[].tag</code>、<code>outbounds[].tag</code>、<code>route.rule_set[].tag</code> 在各自作用域内不可重复。' : 'Tags in <code>inbounds</code>, <code>outbounds</code>, and <code>route.rule_set</code> must be unique.'}</li>
          <li>${zh ? '分组出站（<code>selector</code> / <code>fallback</code> / <code>urltest</code>）成员不可为空，且每个成员与 <code>default</code> 必须存在。' : 'Policy groups must declare non-empty existing member tags and valid <code>default</code>.'}</li>
          <li>${zh ? '<code>route.rules[].outbound</code>、<code>route.final</code>、<code>agent_sandbox.outbound</code> 必须指向已声明的 outbound。' : 'All referenced outbound tags must be defined.'}</li>
          <li>${zh ? '<code>ip_cidr</code>、<code>inet4_address</code>、<code>dns.fakeip_cidr</code>、<code>dns.fakeip6_cidr</code> 必须为合法 CIDR；<code>dns.hosts</code> 值必须为合法 IPv4/IPv6 地址。' : 'All CIDR prefixes (incl. <code>dns.fakeip_cidr</code> and <code>dns.fakeip6_cidr</code>) and <code>dns.hosts</code> IP values are strictly validated via <code>netip</code>.'}</li>
        </ul>
      `
    },
    inbounds: {
      title: zh ? 'Inbounds 与 Agent Sandbox' : 'Inbounds & Agent Sandbox',
      lead: zh
        ? 'mixed、双栈 IPv4/IPv6 tun、kpp 服务端入站及 agent_sandbox 的完整字段说明。'
        : 'Field specifications for mixed, dual-stack IPv4/IPv6 tun, kpp server inbounds, and agent_sandbox.',
      html: `
        <h2>${zh ? '公共字段' : 'Common Fields'}</h2>
        ${fieldTable([
          ['tag', 'string', REQ, zh ? '入站唯一标识符。' : 'Unique inbound tag.'],
          ['type', 'string', REQ, '<code>"mixed"</code>, <code>"tun"</code>, <code>"redirect"</code>, <code>"tproxy"</code>, or <code>"kpp"</code>.'],
          ['listen', 'string', zh ? '除 tun 外必填' : 'req except tun', zh ? 'TCP/UDP 监听地址（<code>host:port</code> 或 <code>:port</code>）。' : 'Listen address (<code>host:port</code> or <code>:port</code>).']
        ], lang)}

        <h2>1. mixed / http / socks — ${zh ? '代理入站（支持鉴权与 TLS）' : 'Proxy Inbounds (Auth &amp; TLS)'}</h2>
        ${fieldTable([
          ['users', 'UserPass[]', OPT('[]'), zh ? '多用户鉴权（HTTP 407 Basic 与 SOCKS5 RFC 1929），防止公网监听裸奔。' : 'Multi-user auth (HTTP 407 Basic + SOCKS5 RFC 1929).'],
          ['tls', 'InboundTLS', OPT('disabled'), zh ? '<code>enabled</code>、<code>cert_path</code>、<code>key_path</code>、<code>auto_tls</code>（自签调试证书）。' : 'Inbound TLS termination with optional <code>auto_tls</code>.']
        ], lang)}
        ${code('jsonc', '{\n  "tag": "mixed-in",\n  "type": "mixed",\n  "listen": "127.0.0.1:10810",\n  "users": [{ "username": "dev", "password": "CHANGE_ME" }],\n  "tls": { "enabled": false, "auto_tls": true }\n}')}

        <h2>2. tun — ${zh ? '纯 Go 双栈虚拟网卡' : 'Pure-Go Dual-Stack TUN'}</h2>
        <div class="spec-section-meta">pkg/tun · IPv4 + IPv6 TCP/UDP · sync.Pool · Linux /dev/net/tun · macOS utun · Windows wintun.dll · OpenFromFD</div>
        ${fieldTable([
          ['interface_name', 'string', OPT('"kwik0"'), zh ? '虚拟网卡名称。' : 'TUN interface name.'],
          ['inet4_address', 'string', OPT('"172.24.0.1/30"'), zh ? '网卡 IPv4 CIDR 地址。' : 'Interface IPv4 CIDR.'],
          ['inet6_address', 'string', OPT('—'), zh ? '可选网卡 IPv6 CIDR（如 <code>"fdfe:dcba:9876::1/126"</code>），Linux/macOS/Windows 全支持自动配置与退出零残留清理。' : 'Optional interface IPv6 CIDR (e.g. <code>"fdfe:dcba:9876::1/126"</code>) with automatic dual-stack setup &amp; zero-residue teardown across Linux, macOS, and Windows.'],
          ['mtu', 'int', OPT('1500'), zh ? '有效范围 <code>0..65535</code>（<code>0</code> 使用默认 1500）。' : 'Range <code>0..65535</code> (<code>0</code> defaults to 1500).'],
          ['auto_route', 'bool', OPT('false'), zh ? '自动配置分流默认路由（指定 <code>route_table</code> / <code>routing_mark</code> 时走策略路由表排除，否则走 <code>/1</code>）。' : 'Install policy-routing table exclusion when <code>route_table</code>/<code>routing_mark</code> is set, else split <code>/1</code> routes.'],
          ['vnet_hdr', 'bool', OPT('false'), zh ? 'Linux 可选 <code>IFF_VNET_HDR</code> 帧头（内核不支持时自动回退标准 L3 TUN）。' : 'Optional Linux <code>IFF_VNET_HDR</code> framing (auto-fallback if unsupported).'],
          ['route_table', 'int', OPT('200'), zh ? 'Linux 策略路由表编号。' : 'Linux policy-routing table ID.'],
          ['exclude_cidrs', 'string[]', OPT('[]'), zh ? '从 <code>auto_route</code> / <code>auto_firewall</code> 排除的 CIDR 列表。' : 'CIDRs bypassed from <code>auto_route</code> / <code>auto_firewall</code>.'],
          ['strict_route', 'bool', OPT('false'), zh ? '严格路由约束标志。' : 'Strict route enforcement flag.'],
          ['sniff', 'bool', OPT('false'), zh ? '启用 TLS ClientHello / HTTP Host / QUIC v1 Initial SNI 嗅探。' : 'Enable TLS/HTTP/QUIC SNI sniffing.']
        ], lang)}
        <p>${zh ? '用户态 TCP 栈已支持 RFC 7323 窗口缩放（<code>WScale=6</code>，有效接收窗口 4 MiB）与 SACK Permitted 协商，并通过 <code>GET /health</code> / <code>GET /metrics</code> 暴露实时计数。' : 'The userspace TCP stack negotiates RFC 7323 Window Scaling (<code>WScale=6</code>, 4 MiB effective receive window) and SACK-Permitted, exposing counters via <code>/health</code> and <code>/metrics</code>.'}</p>

        <h2>${zh ? '2b. redirect / tproxy — Linux 零拷贝透明代理' : '2b. redirect / tproxy — Linux Zero-Copy Transparent Proxy'}</h2>
        <div class="spec-section-meta">pkg/inbound · pkg/fw · splice(2) · SO_MARK · nftables (OpenWrt 22+) · iptables (OpenWrt 21)</div>
        ${fieldTable([
          ['network', 'string', OPT('"both"'), zh ? '<code>"tcp"</code>、<code>"udp"</code> 或 <code>"both"</code>（<code>redirect</code> 为 TCP，<code>tproxy</code> 支持 TCP/UDP）。' : '<code>"tcp"</code>, <code>"udp"</code>, or <code>"both"</code>.'],
          ['auto_firewall', 'string', OPT('"auto"'), zh ? '<code>"auto"</code>（OpenWrt 22+ 走 <code>nftables</code>，OpenWrt 21 自动检测失败并无缝回退至双栈 <code>iptables</code>+<code>ip6tables</code>）、<code>"nftables"</code>、<code>"iptables"</code> 或 <code>"none"</code>；退出时连同策略路由一并清理。' : '<code>"auto"</code> (<code>nftables</code> on OpenWrt 22+, automatic dual-stack <code>iptables</code>+<code>ip6tables</code> fallback on OpenWrt 21), <code>"nftables"</code>, <code>"iptables"</code>, or <code>"none"</code>; cleaned up with policy routes on shutdown.'],
          ['sniff', 'bool', OPT('false'), zh ? '启用透明 TCP 连接 HTTP <code>Host</code> / TLS <code>SNI</code> 嗅探（使域名规则集在 <code>redirect</code> / <code>tproxy</code> 下精准生效）。' : 'Enable HTTP <code>Host</code> / TLS <code>SNI</code> peeking on transparent TCP connections so domain rule-sets work accurately in <code>redirect</code> / <code>tproxy</code>.'],
          ['enable_ipv6', 'bool', OPT('true'), zh ? '双栈 IPv6 透明防火墙（<code>nftables</code> 与 OpenWrt 21 <code>ip6tables</code>），显式放行源/目的 <code>fe80::/10</code> 链路本地流量避免 IPv6 Passthrough 掉包。' : 'Dual-stack IPv6 firewall excluding source/dest <code>fe80::/10</code> link-local traffic for safe IPv6 Passthrough.'],
          ['tproxy_mark', 'uint32', OPT('1'), zh ? 'TPROXY 策略路由标记（配合 <code>route_table</code> 默认 100）。' : 'TPROXY fwmark for policy routing (default table 100).'],
          ['route.routing_mark', 'uint32', OPT('0'), zh ? '应用到 Kwik 自身 TCP/QUIC/UDP 全链路出站 socket 的 Linux <code>SO_MARK</code>，避免 TUN/TPROXY/REDIRECT 回环。' : 'Linux <code>SO_MARK</code> applied to all TCP/QUIC/UDP outbound sockets to prevent TUN/TPROXY/REDIRECT routing loops.']
        ], lang)}
        ${code('jsonc', '{\n  "inbounds": [\n    { "tag": "tp-in", "type": "tproxy", "listen": "0.0.0.0:10813", "network": "both", "auto_firewall": "auto", "tproxy_mark": 1, "route_table": 100 }\n  ],\n  "route": { "outbound_mode": "rule", "outbound_modes": ["home-lab"], "routing_mark": 255, "rules": [], "final": "direct" }\n}')}

        <h2>3. kpp — ${zh ? 'KPP/1 服务端入站' : 'KPP/1 Server Inbound'}</h2>
        ${fieldTable([
          ['transport', 'string', OPT('"tls"'), '<code>"tls"</code>, <code>"reality"</code>, <code>"quic"</code>, or <code>"dual"</code>.'],
          ['psk', 'string', REQ, zh ? '预共享密钥（由 <code>kwik keygen</code> 生成）。' : 'Pre-shared key generated by <code>kwik keygen</code>.'],
          ['tls_cert / tls_key', 'string', zh ? '条件必填' : 'conditional', zh ? '当 <code>transport != "reality"</code> 且 <code>auto_tls == false</code> 时必填。' : 'Required unless <code>transport == "reality"</code> or <code>auto_tls == true</code>.'],
          ['auto_tls', 'bool', OPT('false'), zh ? '开发测试用自签名证书。' : 'Generate ephemeral self-signed cert (dev only).'],
          ['fallback', 'string', OPT('—'), zh ? '未授权探测透传目标 <code>host:port</code>。' : 'Unauthorized probe passthrough <code>host:port</code>.'],
          ['reality', 'RealityConfig', OPT('—'), zh ? '包含 <code>enabled</code>、<code>private_key</code>、<code>short_ids</code>、<code>dest</code>、<code>server_names</code>。' : '<code>enabled</code>, <code>private_key</code>, <code>short_ids</code>, <code>dest</code>, <code>server_names</code>.']
        ], lang)}

        <h2>4. agent_sandbox — ${zh ? 'AI Agent 隔离入站' : 'Isolated Agent Sandbox'}</h2>
        ${fieldTable([
          ['enabled', 'bool', OPT('false'), zh ? '启用隔离 mixed 代理。' : 'Enable sandbox listener.'],
          ['listen', 'string', OPT('"127.0.0.1:10815"'), zh ? '监听地址。' : 'Listen address.'],
          ['block_private', 'bool', OPT('true'), zh ? '解析目标 DNS 并拒绝 loopback、RFC1918、CGNAT、link-local 与云元数据 IP（拦截返回 HTTP <code>403 Forbidden</code> / SOCKS5 <code>0x02</code>）。' : 'DNS-resolve and deny loopback, RFC1918, CGNAT, link-local, and metadata IPs (returns HTTP <code>403 Forbidden</code> / SOCKS5 <code>0x02</code>).'],
          ['allowed_domains', 'string[]', OPT('[]'), zh ? '可选域名后缀白名单。' : 'Optional domain suffix allowlist.'],
          ['allowed_presets', 'string[]', OPT('[]'), zh ? '内置预设白名单（见 <a href="#nlrule">预设表</a>）。' : 'Preset allowlist (see <a href="#nlrule">Presets</a>).'],
          ['outbound', 'string', OPT('route.final'), zh ? '放行流量转发目标出站 tag。' : 'Target outbound tag for allowed traffic.'],
          ['max_req_per_min', 'int', OPT('0'), zh ? '滑动窗口每分钟最大请求数（<code>0</code> 表示不限流；超限返回 <code>rate_limited</code>）。' : 'Sliding-window request limit per minute (<code>0</code> = unlimited; returns <code>rate_limited</code> when exceeded).']
        ], lang)}
        ${code('jsonc', '"agent_sandbox": {\n  "enabled": true,\n  "listen": "127.0.0.1:10815",\n  "block_private": true,\n  "allowed_presets": ["openai", "anthropic", "github"],\n  "outbound": "direct"\n}')}
      `
    },
    outbounds: {
      title: zh ? 'Outbounds 与分组策略' : 'Outbounds & Policy Groups',
      lead: zh
        ? '全量互操作传输适配器（kpp、vless、trojan、ss、anytls、tuic、hysteria2、wireguard、masque、naive、ssh、socks5、http、ktp）、通用 detour 链式拨号与智能策略组（selector、fallback、urltest、smart、load-balance）。'
        : 'Full interoperable transport adapter catalog, universal detour chaining, and intelligent policy groups (selector, fallback, urltest, smart, load-balance).',
      html: `
        <h2>${zh ? '公共字段' : 'Common Fields'}</h2>
        ${fieldTable([
          ['tag', 'string', REQ, zh ? '出站唯一标识。' : 'Unique outbound tag.'],
          ['type', 'string', REQ, '<code>kpp</code>, <code>vless</code>, <code>trojan</code>, <code>ss</code>, <code>anytls</code>, <code>tuic</code>, <code>hysteria2</code>, <code>wireguard</code>/<code>wg</code>, <code>masque</code>, <code>naive</code>, <code>ssh</code>, <code>socks5</code>, <code>http</code>/<code>https</code>, <code>ktp</code>, <code>selector</code>, <code>fallback</code>, <code>urltest</code>, <code>smart</code>, <code>load-balance</code>, <code>direct</code>, <code>block</code>.'],
          ['detour', 'string', OPT('""'), zh ? '链式拨号目标出站 tag（所有 TCP/TLS 适配器通用）。' : 'Chain this dialer through another outbound tag (universal across TCP/TLS adapters).'],
          ['server', 'string', zh ? '协议出站必填' : 'req for dialers', '<code>host:port</code>'],
          ['transport', 'string', OPT('by protocol'), zh ? '外层传输组合（<code>tcp</code>/<code>tls</code>/<code>utls</code>/<code>reality</code>/<code>ws+*</code>/<code>httpupgrade+*</code>/<code>grpc+*</code>/<code>xhttp+*</code>/<code>shadowtls</code>/<code>quic</code>/<code>auto</code>）。' : 'Outer transport composition (<code>tcp</code>, <code>tls</code>, <code>utls</code>, <code>reality</code>, <code>ws+*</code>, <code>httpupgrade+*</code>, <code>grpc+*</code>, <code>xhttp+*</code>, <code>shadowtls</code>, <code>quic</code>, <code>auto</code>).'],
          ['grpc_service_name', 'string', OPT('"GunService"'), zh ? '<code>grpc+*</code> 传输使用的 gRPC Service 名称。' : 'Service name for <code>grpc+*</code> outer transport (default <code>GunService</code>).'],
          ['xhttp_mode', 'string', OPT('"stream-one"'), zh ? '<code>xhttp+*</code>（SplitHTTP）模式：<code>stream-one</code>（单 H2 POST）、<code>stream-up</code>（GET 下行 + 流式 POST 上行）或 <code>packet-up</code>（GET 下行 + 分片 POST 上行）。' : '<code>xhttp+*</code> (SplitHTTP) mode: <code>stream-one</code>, <code>stream-up</code>, or <code>packet-up</code>.'],
          ['xhttp_path', 'string', OPT('"/xhttp"'), zh ? '<code>xhttp+*</code> 传输使用的 HTTP 路径前缀。' : 'HTTP path prefix for <code>xhttp+*</code> outer transport.'],
          ['xhttp_max_conns', 'integer', OPT('0'), zh ? '<code>xhttp+*</code> H2 连接池最大连接数（启用复用）。' : 'Max pooled HTTP/2 connections for <code>xhttp+*</code> multiplexing.'],
          ['xhttp_max_reuse', 'integer', OPT('0'), zh ? '单条 <code>xhttp+*</code> 池化 H2 连接最多复用的流数量。' : 'Max streams reused per pooled HTTP/2 connection for <code>xhttp+*</code>.'],
          ['xhttp_idle_timeout_sec', 'integer', OPT('60'), zh ? '池化 <code>xhttp+*</code> H2 连接空闲回收超时（秒）。' : 'Idle TTL (seconds) for pooled <code>xhttp+*</code> H2 connections.'],
          ['tls_fragment', 'bool', OPT('false'), zh ? '可选 TLS Record 分片（配合 <code>tls_fragment_size</code> 与 <code>tls_fragment_delay_ms</code>）。' : 'Optional TLS record fragmentation (<code>tls_fragment_size</code>, <code>tls_fragment_delay_ms</code>).'],
          ['shadowtls_version', 'int', OPT('0'), zh ? '设为 <code>3</code> 启用 ShadowTLS v3 包装（配合 <code>shadowtls_password</code> 与 <code>shadowtls_sni</code>）。' : 'Set to <code>3</code> for ShadowTLS v3 wrapping (with <code>shadowtls_password</code> / <code>shadowtls_sni</code>).'],
          ['fingerprint', 'string', OPT('—'), '<code>chrome</code>, <code>firefox</code>, <code>safari</code>, <code>ios</code>, <code>random</code>, <code>go</code>.'],
          ['alpn', 'string[]', OPT('—'), zh ? 'ALPN 列表。' : 'ALPN protocol list.'],
          ['insecure', 'bool', OPT('false'), zh ? '跳过 TLS 证书校验（仅调试）。' : 'Skip TLS verification (debug only).']
        ], lang)}

        <h2>1. kpp / 2. ktp (ktp-exit)</h2>
        ${fieldTable([
          ['kpp.psk', 'string', REQ, zh ? 'KPP/1 预共享密钥；<code>transport</code> 支持 <code>tcp</code>/<code>tls</code>/<code>utls</code>/<code>reality</code>/<code>quic</code>/<code>auto</code>。' : 'KPP/1 PSK; <code>transport</code> accepts <code>tcp</code>/<code>tls</code>/<code>utls</code>/<code>reality</code>/<code>quic</code>/<code>auto</code>.'],
          ['ktp.password', 'string', OPT('""'), zh ? '远端 <code>auth_token</code> 或具 <code>exit</code> scope 的 Grant secret。' : 'Remote <code>auth_token</code> or Grant secret with <code>exit</code> scope.'],
          ['ktp.transport', 'string', OPT('"ws+tls"'), '<code>ws</code>, <code>ws+tls</code>, <code>ws+utls</code>, <code>ws+reality</code>; <code>ws_path</code> defaults to <code>/ktp-exit</code>.']
        ], lang)}

        <h2>3. ${zh ? '互操作传输适配器' : 'Interoperable Transport Adapters'}</h2>
        ${fieldTable([
          ['vless', 'uuid, flow', OPT('—'), zh ? '支持 <code>flow: "xtls-rprx-vision"</code> 与 <code>packet_encoding</code>，可叠加 TLS/uTLS/REALITY/WS。' : 'Supports <code>xtls-rprx-vision</code> and <code>packet_encoding</code> over TLS/uTLS/REALITY/WS.'],
          ['trojan', 'password', REQ, zh ? '标准 SHA-224 认证，支持 TCP/UDP 与 WS/TLS/REALITY 外层。' : 'Standard SHA-224 auth with TCP/UDP over WS/TLS/REALITY.'],
          ['ss (shadowsocks)', 'method, password', REQ, 'Legacy AEAD &amp; SIP022 <code>2022-blake3-*</code> (supports <code>serverPSK:userPSK</code> EIH).'],
          ['anytls', 'password, min_idle_session', OPT('default'), zh ? '动态填充方案（校验 MD5）与预热空闲会话池。' : 'Dynamic padding scheme and warmed idle session pool.'],
          ['tuic (v5)', 'uuid, password', REQ, zh ? 'RFC 5705 EKM 认证，支持 <code>udp_relay_mode</code>（<code>native</code>|<code>quic</code>）、<code>zero_rtt_handshake</code>、<code>congestion_control</code>（<code>bbr</code>/<code>cubic</code>/<code>new_reno</code>）与 <code>heartbeat_sec</code>。' : 'RFC 5705 EKM auth with <code>zero_rtt_handshake</code>, <code>congestion_control</code>, and <code>heartbeat_sec</code>.'],
          ['hysteria2 (hy2)', 'password, down_mbps', OPT('""'), zh ? 'HTTP/3 <code>POST /auth</code>（期望 <code>233</code>），支持 <code>obfs_type</code>（<code>salamander</code>）/<code>obfs_password</code> 与拥塞控制提示。' : 'HTTP/3 <code>POST /auth</code> (<code>233</code>) with optional Salamander obfs and <code>up_mbps</code>/<code>down_mbps</code> CC hints.'],
          ['wireguard (wg)', 'private_key, peer_public_key', REQ, zh ? '纯 Go Noise_IKpsk2，支持 <code>local_address</code>、<code>mtu</code>、<code>reserved</code>（3 字节）与 <code>keepalive_sec</code>。' : 'Pure-Go Noise_IKpsk2 with <code>local_address</code>, <code>mtu</code>, <code>reserved</code>, and <code>keepalive_sec</code>.'],
          ['masque', 'server, uri, headers', REQ, zh ? 'HTTP/3 CONNECT（RFC 9114）与 CONNECT-UDP 胶囊（RFC 9298）。' : 'HTTP/3 CONNECT (RFC 9114) and CONNECT-UDP capsules (RFC 9298).'],
          ['naive', 'username, password, quic', REQ, zh ? 'HTTP/2 / HTTP/3 Padding 隧道，支持 <code>extra_headers</code> 与 <code>insecure_concurrency</code>。' : 'HTTP/2 &amp; HTTP/3 padded tunnel with <code>extra_headers</code>.'],
          ['ssh / socks5 / http(s)', 'username, password', OPT('—'), zh ? '原生 SSH（支持 <code>private_key</code> / <code>host_key</code>）、SOCKS5 与 HTTP(S) 代理出站。' : 'Native SSH (key/host-key auth), SOCKS5, and HTTP(S) outbounds.']
        ], lang)}

        <h2>4. selector / fallback / urltest / smart / load-balance</h2>
        ${fieldTable([
          ['outbounds', 'string[]', REQ, zh ? '成员出站 tag 列表。' : 'Member outbound tags.'],
          ['default', 'string', OPT('outbounds[0]'), zh ? '初始默认成员。' : 'Initial default member.'],
          ['url / interval_sec', 'string / int', OPT('generate_204 / 300'), zh ? '健康探测 URL 与后台周期（秒）。' : 'Probe URL and interval in seconds.'],
          ['sticky_ttl_sec', 'int', OPT('600'), zh ? 'per-host 粘性绑定时间（秒）。' : 'Per-host sticky affinity duration in seconds.'],
          ['smart', 'type', OPT('—'), zh ? '基于真实拨号 EWMA TTFB + 历史成功率 + 连续失败惩罚与域名粘性自适应优选。' : 'Adaptive EWMA TTFB + success-rate + failure-penalty selection with sticky affinity.'],
          ['strategy', 'string', OPT('"round-robin"'), zh ? '<code>load-balance</code> 模式：<code>round-robin</code> 或 <code>consistent-hashing</code>。' : '<code>load-balance</code> strategy: <code>round-robin</code> or <code>consistent-hashing</code>.'],
          ['filter / exclude_filter', 'string (RE2)', OPT('""'), zh ? '正则筛选或排除成员标签。' : 'RE2 regex include/exclude filters on member tags.'],
          ['interrupt_exist_connections', 'bool', OPT('false'), zh ? '切换成员时是否中断既有长连接。' : 'Close existing connections when switching active member.']
        ], lang)}
        ${code('jsonc', '{\n  "tag": "smart-group",\n  "type": "smart",\n  "outbounds": ["kpp-primary", "tuic-backup", "direct"],\n  "url": "http://cp.cloudflare.com/generate_204",\n  "interval_sec": 300,\n  "sticky_ttl_sec": 600,\n  "interrupt_exist_connections": false\n}')}
      `
    },
    routing: {
      title: zh ? 'Route、RuleSet 与嗅探' : 'Route, RuleSet & Sniffing',
      lead: zh
        ? 'route 规则评估语义、外部规则集（.srs / .list / JSONC source）、SNI 嗅探与原子热重载。'
        : 'Rule evaluation semantics, external rule-sets (.srs / .list / JSONC), SNI sniffing, and atomic hot-reload.',
      html: `
        <h2>${zh ? 'route 对象字段' : 'route Object Fields'}</h2>
        ${fieldTable([
          ['rule_set', 'RuleSetConfig[]', OPT('[]'), zh ? '外部规则集声明列表（<code>tag</code>, <code>type</code>: <code>local</code>|<code>remote</code>, <code>format</code>: <code>binary</code>|<code>source</code>|<code>list</code>, <code>path</code>, <code>url</code>, <code>cache_path</code>）。' : 'External rule-sets (<code>tag</code>, <code>type</code>, <code>format</code>, <code>path</code>, <code>url</code>, <code>cache_path</code>).'],
          ['rules', 'Rule[]', OPT('[]'), zh ? '按声明顺序匹配，命中第一条后停止。' : 'Evaluated top-to-bottom; first match wins.'],
          ['final', 'string', OPT('—'), zh ? '未命中任何规则时的兜底出站 tag。' : 'Fallback outbound tag when no rule matches.'],
          ['watch_config', 'bool', OPT('false'), zh ? '轮询配置文件 mtime，变动后零断流原子替换路由表。' : 'Poll config file mtime for atomic zero-drop reload.'],
          ['rule_set_update_sec', 'int', OPT('0'), zh ? '定时刷新远程规则集间隔（秒，最小 10s）。' : 'Periodic remote rule-set refresh interval (seconds, min 10s).']
        ], lang)}

        <h2>${zh ? 'rules[] 匹配字段' : 'rules[] Match Fields'}</h2>
        ${fieldTable([
          ['type / mode / rules', 'logical', OPT('""'), zh ? '<code>type: "logical"</code> 配合 <code>mode: "and"|"or"</code> 与嵌套 <code>rules[]</code>（最大深度 100）。' : 'Nested logical grouping (<code>and</code>/<code>or</code>, max depth 100).'],
          ['action', 'string', OPT('""'), zh ? '声明式动作：<code>sniff</code>、<code>hijack-dns</code>、<code>resolve</code>、<code>reject</code>（配合 <code>reject_method: "drop"</code>）、<code>bypass</code>、<code>route</code>。' : 'Declarative action: <code>sniff</code>, <code>hijack-dns</code>, <code>resolve</code>, <code>reject</code>, <code>bypass</code>, <code>route</code>.'],
          ['rule_set', 'string | string[]', OPT('[]'), zh ? '引用已声明的规则集 tag（支持批量 <code>{tag}</code> 模板与 <code>download_detour</code>）。' : 'Referenced rule-set tags (supports batch <code>{tag}</code> expansion &amp; <code>download_detour</code>).'],
          ['network / protocol', 'string | string[]', OPT('[]'), '<code>tcp</code>, <code>udp</code>, <code>icmp</code> / <code>tls</code>, <code>http</code>, <code>quic</code>, <code>dns</code>.'],
          ['outbound_mode', 'string | string[]', OPT('[]'), zh ? '匹配当前运行时出站模式（兼容单字符串与数组）。' : 'Match active outbound mode (accepts scalar or array).'],
          ['inbound', 'string | string[]', OPT('[]'), zh ? '按入站 tag 匹配。' : 'Match inbound tag.'],
          ['domain / domain_suffix', 'string | string[]', OPT('[]'), zh ? '精确域名与反转标签 Succinct Trie 后缀匹配。' : 'Exact and reversed-label succinct trie suffix match.'],
          ['domain_keyword / domain_regex', 'string | string[]', OPT('[]'), zh ? '子串关键词与 Go RE2 正则。' : 'Substring keyword and Go RE2 regex.'],
          ['ip_cidr / ip_is_private', 'string[] / bool', OPT('[] / false'), zh ? '目标 IPv4/IPv6 合并区间二分检索，或内置私网快捷匹配。' : 'Target IPv4/IPv6 interval match or built-in private IP shortcut.'],
          ['src_ip_cidr', 'string[]', OPT('[]'), zh ? '来源客户端 IP CIDR 匹配（支持 IPv4/IPv6）。' : 'Source client IP CIDR match (IPv4/IPv6).'],
          ['in_interface', 'string[]', OPT('[]'), zh ? '入站网络接口名称匹配（如 <code>br-lan</code>）。' : 'Inbound network interface name match (e.g. <code>br-lan</code>).'],
          ['process_name', 'string[]', OPT('[]'), zh ? 'Linux 本地进程名匹配（基于 <code>/proc</code> 套接字反查，不区分大小写）。' : 'Linux local process name match (via <code>/proc</code> socket lookup, case-insensitive).'],
          ['port / port_range', 'uint16[] / string[]', OPT('[]'), zh ? '精确端口或 <code>"start:end"</code>、<code>":end"</code>、<code>"start:"</code>。' : 'Exact ports or ranges (<code>"start:end"</code>).'],
          ['invert', 'bool', OPT('false'), zh ? '对当前规则匹配结果取反。' : 'Invert match result.'],
          ['outbound', 'string', REQ, zh ? '命中后转发的目标 outbound tag。' : 'Destination outbound tag.']
        ], lang)}
        ${code('jsonc', '"route": {\n  "watch_config": true,\n  "rule_set_update_sec": 3600,\n  "rule_set": [\n    { "tag": "lan-extra", "type": "local", "format": "list", "path": "./rules/lan.list" }\n  ],\n  "rules": [\n    { "type": "logical", "mode": "and", "rules": [{ "network": ["udp"] }, { "port": [443] }], "outbound": "block" },\n    { "rule_set": ["lan-extra"], "outbound": "direct" }\n  ],\n  "final": "auto-group"\n}')}
      `
    },
    dns: {
      title: zh ? 'DNS v3、Hosts 与 Fake-IP' : 'DNS v3, Hosts & Fake-IP',
      lead: zh
        ? '解析优先级：静态 hosts（精确 / *.suffix） → 双栈 Fake-IP（IPv4/IPv6） → 乐观 TTL 缓存 → 有序 dns.rules 与加密上游（udp/tcp/DoT/DoH/DoQ + detour）。'
        : 'Resolution precedence: static hosts (exact / *.suffix) → dual-stack Fake-IP (IPv4/IPv6) → optimistic TTL cache → ordered dns.rules & encrypted upstreams with detour.',
      html: `
        ${fieldTable([
          ['fakeip_enabled', 'bool', OPT('false'), zh ? '启用双栈 Fake-IP（<code>A</code> <code>198.18.0.0/15</code> + <code>AAAA</code> <code>fc00::/18</code>，TTL 1s，全链路贯穿 <code>pkg/tun</code>、<code>dialTCPMeta</code> 与 <code>cache_file</code> 反查持久化）。启用 TUN 时自动开启。' : 'Enable dual-stack Fake-IP synthesis (<code>A</code> <code>198.18.0.0/15</code> + <code>AAAA</code> <code>fc00::/18</code>, TTL 1s, wired end-to-end across <code>pkg/tun</code>, <code>dialTCPMeta</code>, and <code>cache_file</code> persistence). Automatically enabled with TUN.'],
          ['fakeip_cidr / fakeip6_cidr', 'string', OPT('198.18.0.0/15 / fc00::/18'), zh ? 'RFC 2544 IPv4 与可选 IPv6（默认 <code>fc00::/18</code>）虚拟地址池。' : 'IPv4 and optional IPv6 (default <code>fc00::/18</code>) Fake-IP pools.'],
          ['upstream / final', 'string', OPT('223.5.5.5:53'), zh ? '默认与兜底上游（支持 <code>udp://</code>、<code>tcp://</code>、<code>tls://</code>、<code>https://</code>、<code>quic://</code>）。' : 'Default and fallback upstream tags/URLs.'],
          ['cache_size / independent_cache', 'int / bool', OPT('2048 / false'), zh ? 'TTL 缓存容量上限及按上游独立分片开关。' : 'TTL cache capacity and per-upstream cache partitioning.'],
          ['optimistic', 'bool', OPT('false'), zh ? '过期缓存秒回并在后台异步刷新（SWR）。' : 'Serve stale entries immediately while refreshing in the background.'],
          ['auto_aaaa_reject', 'bool', OPT('false'), zh ? '无公网 IPv6 时自动抑制外网 AAAA 查询，放行 <code>.local</code>/<code>.lan</code>。' : 'Suppress non-private AAAA queries when host lacks global IPv6.'],
          ['servers', 'DNSServerConfig[]', OPT('[]'), zh ? '命名上游：<code>tag</code>、<code>type</code>、<code>server</code>、<code>server_port</code>、<code>path</code>、<code>detour</code>、<code>insecure</code>。' : 'Named upstreams with optional <code>detour</code> chaining.'],
          ['rules', 'DNSRuleConfig[]', OPT('[]'), zh ? '有序规则：<code>query_type</code>、<code>rule_set</code>、<code>invert</code>、<code>action</code>（<code>route</code>/<code>predefined</code>/<code>reject</code>/<code>evaluate</code>/<code>respond</code>）、<code>rcode</code>、<code>match_response</code>。' : 'Ordered DNS rules supporting <code>query_type</code>, <code>action</code>, <code>rcode</code>, and <code>match_response</code>.'],
          ['direct_domains / hosts', 'string[] / map', OPT('[] / {}'), zh ? '跳过 Fake-IP 的后缀与静态精确 / <code>*.suffix</code> IPv4/IPv6 映射。' : 'Fake-IP bypass suffixes and static IPv4/IPv6 host overrides.']
        ], lang)}
        ${code('jsonc', '"dns": {\n  "fakeip_enabled": true,\n  "fakeip_cidr": "198.18.0.0/15",\n  "fakeip6_cidr": "fc00::/18",\n  "optimistic": true,\n  // auto_aaaa_reject runs before Fake-IP on IPv4-only hosts; set false to test Fake-IPv6 without global IPv6.\n  "auto_aaaa_reject": true,\n  "independent_cache": true,\n  "final": "local",\n  "servers": [\n    { "tag": "local",  "type": "udp",   "server": "223.5.5.5", "server_port": 53 },\n    { "tag": "remote", "type": "https", "server": "1.1.1.1",   "path": "/dns-query", "detour": "smart-group" }\n  ],\n  "rules": [\n    { "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR" },\n    { "domain_suffix": "cn", "server": "local" },\n    { "domain_suffix": ["github.com"], "server": "remote" }\n  ]\n}')}
      `
    },
    mitm: {
      title: zh ? 'MITM、改写与逐连接追踪' : 'MITM, Rewrite & ConnTrace',
      lead: zh
        ? '纯 Go HTTP/HTTPS 流量检查、Header/Body 重写（Gzip / Deflate / Brotli）、Mock 响应与父子连接全生命周期追踪（ConnTrace）。'
        : 'Pure-Go HTTP/HTTPS inspection, Gzip/Deflate/Brotli header & body rewrite, local mock responses, and per-connection sub-request lifecycle tracing (ConnTrace).',
      html: `
        <h2>${zh ? '1. 生成并信任本地 CA' : '1. Generate & Trust Local CA'}</h2>
        ${code('bash', 'kwik ca -out ./certs\n# Or download the active runtime CA certificate:\ncurl -s -o kwik-ca.crt http://127.0.0.1:10811/mitm/ca.crt')}

        <h2>${zh ? '2. mitm 对象字段' : '2. mitm Configuration Fields'}</h2>
        ${fieldTable([
          ['enabled', 'bool', OPT('false'), zh ? '启用 HTTP/HTTPS 检查与重写引擎。' : 'Enable HTTP/HTTPS inspection engine.'],
          ['ca_cert / ca_key / auto_generate_ca', 'mixed', OPT('auto_generate_ca: true'), zh ? '自定义 CA 证书路径或自动在内存生成。' : 'Custom CA paths or automatic generation.'],
          ['hostnames', 'string[]', OPT('[]'), zh ? '匹配模式：精确域名、<code>*.suffix</code>、<code>*</code> 及排除项 <code>-host</code>/<code>-*.suffix</code>。' : 'Include/exclude patterns (supports <code>-host</code> and <code>-*.suffix</code>).'],
          ['capture_enabled / capture_sensitive', 'bool', OPT('false / false'), zh ? '开启抓包环形记录；默认脱敏敏感请求头。' : 'Capture ring buffer with sensitive header masking by default.'],
          ['capture_limit / max_body_bytes', 'int', OPT('300 / 2 MiB'), zh ? '抓包上限与单报文解压重写体积上限。' : 'Capture ring limit and max body size for rewrite.']
        ], lang)}

        <h2>${zh ? '3. rules[] 重写规则字段' : '3. rules[] Rewrite Fields'}</h2>
        ${fieldTable([
          ['name / match_url / methods', 'mixed', REQ + ' match_url', zh ? '规则名、RE2 URL 正则与可选 HTTP 方法筛选。' : 'Rule name, RE2 URL regex, and optional HTTP method filter.'],
          ['action', 'string', OPT('""'), '<code>redirect</code>, <code>reject</code>, <code>reject-200</code>, <code>reject-img</code>, <code>reject-tinygif</code>, <code>reject-dict</code>, <code>reject-array</code>, <code>mock</code>.'],
          ['request_headers / response_headers', 'HeaderOp[]', OPT('[]'), zh ? '<code>op</code> 支持 <code>set</code> / <code>add</code> / <code>del</code> / <code>replace</code>。' : 'Header mutations: <code>set</code>, <code>add</code>, <code>del</code>, <code>replace</code>.'],
          ['request_body_replace / response_body_replace', 'BodyReplace[]', OPT('[]'), zh ? '自动解压 Gzip / Deflate / Brotli 执行字面量或正则替换，并记录 <code>rewrite_diffs</code>。' : 'Decompresses Gzip/Deflate/Brotli, rewrites, and records structured <code>rewrite_diffs</code>.'],
          ['mock_status / mock_headers / mock_body / local_file', 'mixed', OPT('—'), zh ? '本地 Mock 或 Map-Local 文件直返。' : 'Inline mock or local file response.']
        ], lang)}

        <h2>${zh ? '4. ConnTrace 与运行时热更新' : '4. ConnTrace & Live Rule CRUD'}</h2>
        <p>${zh ? '每条连接记录完整事件链（<code>accept → route → dns → dial → close/killed</code>），每条抓包关联父 <code>conn_id</code>、子请求序号 <code>seq</code>、<code>ttfb_ms</code> 与 <code>upstream_ms</code>。' : 'Every connection records lifecycle events (<code>accept → route → dns → dial → close/killed</code>), correlated with sub-requests via <code>conn_id</code>, <code>seq</code>, <code>ttfb_ms</code>, and <code>upstream_ms</code>.'}</p>
        ${code('bash', '# Inspect full timeline + correlated sub-requests for connection #42\nkwik ctl -api http://127.0.0.1:10811 trace 42\nkwik ctl -api http://127.0.0.1:10811 captures\n\n# Live add / list / delete MITM rewrite rules without restart\ncurl -s http://127.0.0.1:10811/mitm/rules\ncurl -s -X POST -H "Content-Type: application/json" \\\n  -d \'{"name":"tag","match_url":"^https://httpbin\\\\.org/.*","request_headers":[{"op":"set","name":"X-Kwik","value":"1"}]}\' \\\n  http://127.0.0.1:10811/mitm/rules')}
      `
    },
    ktp: {
      title: zh ? 'KTP/1 远程访问子系统' : 'KTP/1 Remote Access',
      lead: zh
        ? '零依赖应用层 E2EE（P-256 ECDH + HKDF-SHA-256 + 缓存 AES-256-GCM + 32 KB sync.Pool），无需内核虚拟网卡驱动。'
        : 'Zero-dependency app-layer E2EE (P-256 ECDH + HKDF-SHA-256 + cached AES-256-GCM + 32 KB sync.Pool) requiring no kernel TUN driver.',
      html: `
        <h2>${zh ? 'kwikr 配置字段' : 'kwikr Configuration Fields'}</h2>
        ${fieldTable([
          ['enabled / listen', 'bool / string', OPT('127.0.0.1:8787'), zh ? '启用内嵌 KTP/1 Hub 与监听地址。' : 'Enable embedded Hub and listen address.'],
          ['auth_token', 'string', OPT('""'), zh ? '管理员通配鉴权令牌。' : 'Admin wildcard authentication token.'],
          ['name / device_id / join_lan', 'mixed', OPT('auto'), zh ? '节点名、唯一 ID 与局域网发现开关。' : 'Node display name, ID, and LAN group toggle.'],
          ['drive_dir / inbox_dir', 'string', OPT('""'), zh ? '加密共享盘与投递收件箱目录。' : 'Encrypted Drive and Inbox directories.'],
          ['allow_loopback_tcp / allowed_tcp_cidrs', 'mixed', OPT('false'), zh ? '<code>/tcp</code> 网关 SSRF 白名单。' : 'SSRF allowlist for <code>/tcp</code> gateway.'],
          ['route_via_kwik', 'bool', OPT('false'), zh ? '启用后 <code>/tcp</code> 与 <code>/ktp-exit</code> 经 Kwik 路由引擎转发。' : 'Route <code>/tcp</code> and <code>/ktp-exit</code> through Kwik router.'],
          ['exit_node', 'object', OPT('disabled'), zh ? '<code>enabled</code>、<code>allow_lan</code>、<code>allow_loopback</code>、<code>allowed_cidrs</code>、<code>max_streams</code> (128)、<code>idle_timeout_sec</code> (300)、<code>direct_enabled</code>、<code>direct_udp_listen</code>（<strong>KTP Direct</strong> 600ms UDP 直连探测与 WS 回落）。' : 'Egress TCP + UDP-over-KTP plus <code>direct_enabled</code> / <code>direct_udp_listen</code> for <strong>KTP Direct</strong> UDP upgrade with automatic WS fallback.'],
          ['grants', 'Grant[]', OPT('[]'), zh ? '细粒度 ACL：<code>id</code>、<code>secret</code>、<code>scopes</code>、<code>allowed_cidrs</code>、<code>allowed_ports</code>、<code>expires_at</code>（RFC3339）。' : 'Scoped expiring ACL tokens (<code>id</code>, <code>secret</code>, <code>scopes</code>, <code>allowed_cidrs</code>, <code>allowed_ports</code>, <code>expires_at</code>).'],
          ['funnels', 'Funnel[]', OPT('[]'), zh ? '<code>/ktp-funnel/&lt;name&gt;/...</code> 鉴权反向代理，剥离前缀且绝不泄漏令牌至上游。' : 'Auth-gated reverse proxy stripping prefixes and never leaking tokens upstream.'],
          ['ssh_targets', 'SSHTarget[]', OPT('[]'), zh ? '<code>/ktp-ssh</code> 具名 SSH/TCP 目标，禁止任意主机拨号，配套 <code>kwik ssh-proxy</code>。' : 'Named SSH/TCP targets for <code>/ktp-ssh</code> and <code>kwik ssh-proxy</code>.'],
          ['wol_hosts', 'WOLHost[]', OPT('[]'), zh ? 'Wake-on-LAN 目标主机列表。' : 'Wake-on-LAN host targets.']
        ], lang)}
        <h2>${zh ? '暴露端点' : 'Exposed Endpoints'}</h2>
        <ul>
          <li><code>/ws</code> — ${zh ? 'KTP/1 加密信令与 <code>0x12</code> 二进制中继帧。' : 'KTP/1 signaling and <code>0x12</code> binary relay.'}</li>
          <li><code>/tcp</code> — ${zh ? '受 SSRF 策略约束的 WebSocket-to-TCP 网关。' : 'SSRF-hardened WebSocket-to-TCP bridge.'}</li>
          <li><code>/ktp-exit</code> · <code>/ktp-exit/info</code> — ${zh ? 'KTP Egress（TCP + UDP-over-KTP + KTP Direct）。' : 'KTP Egress (TCP + UDP-over-KTP + KTP Direct).'}</li>
          <li><code>/ktp-funnel/&lt;name&gt;/</code> — ${zh ? 'KTP Funnel 反向代理。' : 'KTP Funnel reverse proxy.'}</li>
          <li><code>/ktp-ssh</code> — ${zh ? 'KTP Shell 具名目标隧道。' : 'KTP Shell named-target tunnel.'}</li>
          <li><code>/api/health</code> · <code>/api/grants</code> · <code>/api/wol</code> — ${zh ? '健康状态、脱敏授权列表（不含 secret）与 WOL 触发接口。' : 'Health status, masked grant metadata (never secrets), and WOL API.'}</li>
        </ul>
      `
    },
    cli: {
      title: zh ? 'CLI 命令行参考' : 'CLI Reference',
      lead: zh
        ? 'cmd/kwik 全部子命令、参数默认值与典型调用示例。'
        : 'Complete subcommand reference, flags, defaults, and usage examples for cmd/kwik.',
      html: `
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '命令' : 'Command'}</th><th>${zh ? '参数' : 'Arguments'}</th><th>${zh ? '说明' : 'Description'}</th></tr></thead>
          <tbody>
            <tr><td><code>run</code></td><td><code>-c &lt;config.jsonc&gt; [--profile name] [--set k=v]</code></td><td>${zh ? '启动内核，支持多端覆写与 <code>SIGHUP</code> 零断流热重载。' : 'Start engine with profile/override flags and <code>SIGHUP</code> reload.'}</td></tr>
            <tr><td><code>check</code></td><td><code>-c &lt;config.jsonc&gt; [--profile name] [--set k=v]</code></td><td>${zh ? '校验 JSONC 语法、引用完整性与 CIDR/IP 字段。' : 'Validate JSONC syntax, tag references, and CIDRs/IPs.'}</td></tr>
            <tr><td><code>fmt</code></td><td><code>[-w] [-check] &lt;file.jsonc&gt; [...]</code></td><td>${zh ? '保留行/块注释与短行内对象的多文件 JSONC 格式化器。' : 'Multi-file comment- &amp; inline-preserving JSONC formatter.'}</td></tr>
            <tr><td><code>ca</code></td><td><code>-out &lt;dir&gt;</code></td><td>${zh ? '生成用于本地 MITM 检查的自签名根 CA 证书与私钥。' : 'Generate local CA certificate and key for MITM inspection.'}</td></tr>
            <tr><td><code>doctor</code></td><td><code>[-api url] [-secret tok] [-system] [-json] [host[:port]]</code></td><td>${zh ? '单域名诊断（路由/DNS/沙箱/拨号）或 <code>-system</code> 全机健康巡检与一键修复建议。' : 'Domain diagnosis (route/DNS/sandbox/dial) or <code>-system</code> full health audit with fix recommendations.'}</td></tr>
            <tr><td><code>ctl</code></td><td><code>[-api url] [-secret tok] [-json] &lt;action&gt;</code></td><td><code>status | mode | groups | conns [-outbound t] [-host s] [-network tcp|udp] | trace &lt;id&gt; [-follow] | mitm rules [list|add|del] | dlp [stats|events] | llm [stats|calls] | sandbox [audit|grants|grant|approvals|decide] | cassette [status|record|replay|stop] | evolve [-apply] &lt;intent&gt; | subscriptions [status|refresh [tag]] | cache [status|flush [fakeip|all]] | ebpf [status] | bench [run|history] | captures | kill &lt;id|all&gt; | logs | reload | select &lt;g&gt; &lt;m&gt; | gateway [on|off] | flush-fakeip | doctor [host] | metrics | probe [ob]</code></td></tr>
            <tr><td><code>evolve</code></td><td><code>[-api url] [-secret tok] [-apply] [-json] "&lt;intent&gt;"</code></td><td>${zh ? '将自然语言意图编译为路由规则；<code>-apply</code> 自动备份、dry-run 校验、热重载并在失败时回滚。' : 'Compile NL intent into a route rule; <code>-apply</code> backs up, dry-runs, reloads, and rolls back on failure.'}</td></tr>
            <tr><td><code>diff</code></td><td><code>[-json] [-exit-code] (&lt;a.jsonc&gt; &lt;b.jsonc&gt; | -c cfg [-profile p | -profile-a a -profile-b b] [-set k=v])</code></td><td>${zh ? '结构化对比两份 JSONC 配置或 Profile/覆写合并后的差异。' : 'Structural diff between two JSONC files or merged profile/override configs.'}</td></tr>
            <tr><td><code>bench</code></td><td><code>[-mb 32] [-tun-mb 4] [-lat-iters 50] [-json]</code></td><td>${zh ? '回环对比 <code>TPROXY/splice(2)</code> 与纯 Go 用户态 <code>TUN</code> 的吞吐、p50/p95 延迟、CPU 与 Heap/RSS。' : 'Loopback comparison of <code>TPROXY/splice(2)</code> vs userspace <code>TUN</code> (MiB/s, p50/p95, CPU, Heap/RSS).'}</td></tr>
            <tr><td><code>top</code></td><td><code>[-api url] [-secret tok] [-interval 1s]</code></td><td>${zh ? '终端实时流量、活跃连接与速率监视器。' : 'Live terminal throughput and connection monitor.'}</td></tr>
            <tr><td><code>test</code></td><td><code>(-c cfg | -u uri) [-outbound tag] [-url u] [-ip] [-match host[:port]]</code></td><td>${zh ? '离线路由匹配或出站连通性与出口 IP 实测。' : 'Offline route matching or live outbound probe.'}</td></tr>
            <tr><td><code>quick</code></td><td><code>-u &lt;uri&gt; [-l 127.0.0.1:10810]</code></td><td>${zh ? '无需配置文件，由单节点 URI 直接启动本地 mixed 入站。' : 'Start a local mixed listener directly from one node URI.'}</td></tr>
            <tr><td><code>import-uri</code></td><td><code>[-listen addr] &lt;uri&gt;</code></td><td>${zh ? '转换单节点 URI 为完整 JSONC 客户端配置。' : 'Convert a share URI into JSONC client config.'}</td></tr>
            <tr><td><code>sub-import</code></td><td><code>[-listen addr] &lt;url&gt;</code></td><td>${zh ? '拉取远程订阅（20s 超时，上限 4 MB）并生成粘性分组 JSONC。' : 'Fetch remote subscription and emit JSONC with sticky urltest.'}</td></tr>
            <tr><td><code>ssh-proxy</code></td><td><code>-server h:p -target n [-token t] [-transport ws+tls] [-sni s] [-fp f]</code></td><td>${zh ? 'OpenSSH <code>ProxyCommand</code>（经由 <code>/ktp-ssh</code>）。' : 'OpenSSH <code>ProxyCommand</code> over <code>/ktp-ssh</code>.'}</td></tr>
            <tr><td><code>mcp</code></td><td><code>-c &lt;config.jsonc&gt;</code></td><td>${zh ? 'stdio 模式 JSON-RPC 2.0 MCP 服务（日志写入 stderr，10 工具含 <code>kwik_llm_stats</code>）。' : 'Stdio JSON-RPC 2.0 MCP server (logs directed to stderr, 10 tools incl. <code>kwik_llm_stats</code>).'}</td></tr>
            <tr><td><code>mcp-remote</code></td><td><code>-url &lt;u/ktp-mcp&gt; [-token t]</code></td><td>${zh ? '将本地 stdio MCP 桥接至远端 Kwik 节点的 <code>/ktp-mcp</code> 联邦端点。' : 'Bridge local stdio MCP to a remote Kwik node <code>/ktp-mcp</code> federation endpoint.'}</td></tr>
            <tr><td><code>nl-rule</code></td><td><code>"&lt;intent&gt;"</code></td><td>${zh ? '将自然语言意图编译为单条 JSONC <code>Rule</code>。' : 'Compile natural-language intent into a JSONC <code>Rule</code>.'}</td></tr>
            <tr><td><code>parse-uri</code></td><td><code>&lt;uri&gt;</code></td><td>${zh ? '将分享 URI 解析为规范化 JSON 结构。' : 'Parse share URI into normalized JSON.'}</td></tr>
            <tr><td><code>ruleset-info</code></td><td><code>&lt;file.srs|.list|.jsonc&gt;</code></td><td>${zh ? '输出规则集格式、版本及域名/IP/正则计数。' : 'Inspect rule-set version and entry counts.'}</td></tr>
            <tr><td><code>keygen</code></td><td>—</td><td>${zh ? '生成 KPP/1 PSK、REALITY X25519 密钥对与 ShortID。' : 'Generate KPP/1 PSK, X25519 keypair, and ShortID.'}</td></tr>
            <tr><td><code>version</code></td><td><code>-v | --version</code></td><td>${zh ? '输出版本号与特性摘要。' : 'Print version and enabled subsystem summary.'}</td></tr>
          </tbody>
        </table></div>
        ${code('bash', 'kwik ctl -api http://127.0.0.1:10811 -secret SECRET status\nkwik ctl -api http://127.0.0.1:10811 -secret SECRET reload\nkwik ctl -api http://127.0.0.1:10811 -secret SECRET gateway on\nkwik ctl -api http://127.0.0.1:10811 -secret SECRET kill all\nkwik top -api http://127.0.0.1:10811 -secret SECRET -interval 1s\nssh -o ProxyCommand="kwik ssh-proxy -server host:8787 -target home-box -token GRANT" user@local')}
      `
    },
    'http-api': {
      title: zh ? 'HTTP Control API 与指标' : 'HTTP Control API & Metrics',
      lead: zh
        ? '默认输出 CORS 与 Chrome Private Network Access 响应头；配置 api_secret 后强制常量时间鉴权（OPTIONS 预检免鉴权）。'
        : 'CORS and Chrome Private Network Access headers are enabled by default; configuring api_secret enforces constant-time auth (OPTIONS preflight exempted).',
      html: `
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '方法' : 'Method'}</th><th>${zh ? '路径' : 'Path'}</th><th>${zh ? '参数 / 请求体' : 'Params / Body'}</th><th>${zh ? '说明' : 'Description'}</th></tr></thead>
          <tbody>
            <tr><td><span class="method-badge">GET</span></td><td><code>/health</code></td><td>—</td><td>${zh ? '版本、模式、运行时长、分组、TUN IPv4/IPv6、网关状态、重载计数与累计字节。' : 'Version, mode, uptime, groups, TUN stats, gateway, reload count, totals.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/connections</code></td><td>—</td><td>${zh ? '活跃连接列表及累计 TX/RX 计数。' : 'Active connections list and cumulative TX/RX.'}</td></tr>
            <tr><td><span class="method-badge post">DELETE</span></td><td><code>/connections/{id}</code></td><td><code>id</code> or <code>all</code></td><td>${zh ? '断开指定活跃连接（亦支持 <code>POST /connections/kill {"id":"..."}</code>）。' : 'Close one active connection or <code>all</code>.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/requests</code></td><td><code>limit</code> (100)</td><td>${zh ? '最近 500 条请求检查器环形日志。' : '500-entry request inspector ring buffer.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/events</code></td><td><code>?secret=</code></td><td>${zh ? 'SSE 实时事件流（<code>metrics</code> / <code>request</code> / <code>reload</code> / <code>gateway</code>）。' : 'SSE stream (<code>metrics</code>, <code>request</code>, <code>reload</code>, <code>gateway</code>).'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/metrics</code></td><td>—</td><td>${zh ? 'Prometheus <code>text/plain; version=0.0.4</code>（12 项核心指标）。' : 'Prometheus <code>text/plain; version=0.0.4</code> (12 core metrics).'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/reload</code></td><td><code>{}</code></td><td>${zh ? '原子零断流重载规则集与配置规则。' : 'Atomically reload rules and rule-sets.'}</td></tr>
            <tr><td><span class="method-badge">GET / POST</span></td><td><code>/gateway</code></td><td><code>{"enabled":true}</code></td><td>${zh ? '查询或动态启停网关 DNS 模式。' : 'Query or toggle LAN Gateway DNS mode.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/ktp/status</code></td><td>—</td><td>${zh ? '内嵌 KTP/1 能力、脱敏 Grants、Funnel 与 SSH 目标名。' : 'Embedded KTP/1 capabilities, masked Grants, Funnels, SSH names.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/explain</code> · <code>/match</code></td><td><code>host, port, net, proto</code></td><td>${zh ? '解释规则命中索引、规则集与摘要。' : 'Explain matched rule index, rule-set, and outbound.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/probe</code></td><td><code>outbound, url</code></td><td>${zh ? '10s 超时 HTTP(S) 探活与延迟。' : '10s HTTP(S) latency probe.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/select</code></td><td><code>{"group":"...","outbound":"..."}</code></td><td>${zh ? '切换策略组当前成员。' : 'Switch active policy group member.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/nl-rule</code></td><td><code>{"intent":"..."}</code></td><td>${zh ? '编译自然语言路由规则。' : 'Compile natural-language route rule.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/sandbox/audit</code></td><td><code>limit</code> (50)</td><td>${zh ? '最近 200 条沙箱审计日志。' : 'Recent 200 AI Agent Sandbox audit events.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/sandbox/grants</code> · <code>/sandbox/approvals</code></td><td>—</td><td>${zh ? '列出临时域名授权及待人工审批的 HITL 请求队列。' : 'List temporary domain grants and pending HITL approval tickets.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/sandbox/grant</code> · <code>/sandbox/decide</code></td><td><code>{"id":"...","decision":"allow_10m"}</code></td><td>${zh ? '授予临时放行或实时审批 HITL 请求（<code>allow_once|allow_10m|allow_1h|deny</code>；私网 IP 无条件拦截）。' : 'Grant temporary domain access or resolve HITL tickets (private IPs unconditionally blocked).'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/dlp/stats</code> · <code>/dlp/events</code></td><td><code>limit</code> (50)</td><td>${zh ? '出口 DLP 敏感凭据与 PII 扫描统计（<code>block|redact|audit</code>）及命中事件。' : 'Egress DLP secret/PII scanner metrics and recent finding events.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/llm/stats</code> · <code>/llm/calls</code></td><td><code>limit</code> (50)</td><td>${zh ? '语义 LLM 网关观测统计（Token、TTFT、tok/s、USD 估算成本、<code>429/529</code> 故障切换重试）。' : 'Semantic LLM telemetry (tokens, TTFT, tok/s, USD estimate, 429/529 failover retries).'}</td></tr>
            <tr><td><span class="method-badge post">GET / POST</span></td><td><code>/mitm/cassette</code> · <code>/record</code> · <code>/replay</code> · <code>/stop</code></td><td><code>{"path":"..."}</code></td><td>${zh ? '确定性 HTTP/LLM Cassette 录制与回放（DLP 先于录制脱敏）。' : 'Deterministic HTTP/LLM cassette record &amp; replay (DLP redacts prior to persistence).'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/config/evolve</code></td><td><code>{"intent":"...","apply":false}</code></td><td>${zh ? '意图驱动配置演进（自动备份、dry-run 校验、热重载及失败回滚）。' : 'Intent-driven config evolution with backup, dry-run, reload, and rollback.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/config/format</code></td><td><code>{"content":"..."}</code></td><td>${zh ? '保留注释格式化 JSONC 配置文本。' : 'Format JSONC config preserving comments.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/config/validate</code></td><td><code>{"content":"..."}</code></td><td>${zh ? '校验 JSONC 并返回 1-based 行列诊断。' : 'Validate JSONC with 1-based line/column diagnostics.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/doctor</code></td><td><code>host, port</code></td><td>${zh ? '执行路由/DNS/沙箱/出站拨号全链路诊断。' : 'Run route, DNS, sandbox, and TCP dial diagnostics.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/subscriptions</code></td><td>—</td><td>${zh ? '查看远程订阅状态与回滚标记。' : 'Inspect subscription feed status and rollback flag.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/connections/{id}/trace</code> · <code>/subrequests</code></td><td><code>id</code></td><td>${zh ? '返回主连接完整事件链时间线及关联子请求抓包列表。' : 'Lifecycle event timeline and correlated MITM sub-requests.'}</td></tr>
            <tr><td><span class="method-badge">GET / PATCH</span></td><td><code>/mode</code> · <code>/configs</code></td><td><code>{"mode":"rule"}</code></td><td>${zh ? '查询或动态切换全局出站模式与运行时配置。' : 'Query or patch active outbound mode and runtime settings.'}</td></tr>
            <tr><td><span class="method-badge">GET / POST</span></td><td><code>/mitm/status</code> · <code>/mitm/ca.crt</code> · <code>/mitm/captures</code> · <code>/mitm/toggle</code></td><td>—</td><td>${zh ? 'MITM 状态、下载 CA、查询抓包与运行期开关。' : 'MITM status, CA download, captures, and runtime toggle.'}</td></tr>
            <tr><td><span class="method-badge post">GET / POST / DELETE</span></td><td><code>/mitm/rules</code></td><td><code>Rule</code> / <code>?name=</code></td><td>${zh ? '运行时热增删改查 MITM 重写规则。' : 'Live CRUD for MITM rewrite rules.'}</td></tr>
            <tr><td><span class="method-badge">GET</span></td><td><code>/ebpf/status</code> · <code>/firewall/status</code></td><td>—</td><td>${zh ? 'Linux eBPF BTF 快路径探测与透明防火墙后端状态。' : 'Linux eBPF probe and active firewall backend status.'}</td></tr>
            <tr><td><span class="method-badge">GET / PUT</span></td><td><code>/ui/</code> · <code>/version</code> · <code>/rules</code> · <code>/proxies</code> · <code>/proxies/{name}</code> · <code>/proxies/{name}/delay</code> · <code>/group/{name}/delay</code> · <code>/dns/query</code> · <code>/cache/fakeip/flush</code></td><td>Controller</td><td>${zh ? '内置同源 <code>Kwik Board</code>（<code>GET/HEAD /ui/</code> 豁免 <code>api_secret</code> 以便直接打开登录页，所有 API 仍强制鉴权）与标准 External Controller 接口。' : 'Embedded same-origin <code>Kwik Board</code> (<code>GET/HEAD /ui/</code> exempt from <code>api_secret</code>; all API endpoints stay auth-protected) and standard External Controller endpoints.'}</td></tr>
            <tr><td><span class="method-badge post">POST</span></td><td><code>/mcp</code> · <code>/ktp-mcp</code></td><td>JSON-RPC 2.0</td><td>${zh ? 'Streamable HTTP MCP 入口及 KTP 联邦端点（<code>/ktp-mcp</code> 需 <code>auth_token</code> 或 <code>mcp</code> Grant）。' : 'Streamable HTTP MCP endpoint and KTP federation route (<code>/ktp-mcp</code> requires <code>auth_token</code> or <code>mcp</code> Grant).'}</td></tr>
          </tbody>
        </table></div>
        ${code('bash', 'curl -s -H "X-Kwik-Secret: SECRET" http://127.0.0.1:10811/health\ncurl -s -H "X-Kwik-Secret: SECRET" http://127.0.0.1:10811/metrics\ncurl -s -X POST -H "X-Kwik-Secret: SECRET" -H "Content-Type: application/json" \\\n  -d \'{"enabled":true}\' http://127.0.0.1:10811/gateway')}
      `
    },
    mcp: {
      title: zh ? 'MCP JSON-RPC 规范' : 'MCP JSON-RPC Specification',
      lead: 'protocolVersion: 2024-11-05 · stdio (kwik mcp -c cfg) & Streamable HTTP (POST /mcp)',
      html: `
        <p>${zh ? '支持方法：<code>initialize</code>、<code>ping</code>、<code>tools/list</code>、<code>tools/call</code>（解析错误 <code>-32700</code>，参数错误 <code>-32602</code>，未知方法 <code>-32601</code>；通知返回 <code>202 Accepted</code>）。' : 'Supported methods: <code>initialize</code>, <code>ping</code>, <code>tools/list</code>, <code>tools/call</code> (errors: <code>-32700</code>, <code>-32602</code>, <code>-32601</code>; notifications return <code>202 Accepted</code>).'}</p>
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '工具名' : 'Tool'}</th><th>${zh ? '参数' : 'Arguments'}</th><th>${zh ? '说明' : 'Description'}</th></tr></thead>
          <tbody>
            <tr><td><code>kwik_health</code></td><td><code>{}</code></td><td>${zh ? '运行状态、版本、TUN、网关与累计字节。' : 'Runtime health, TUN, gateway, and totals.'}</td></tr>
            <tr><td><code>kwik_llm_stats</code></td><td><code>{}</code></td><td>${zh ? 'LLM Token/成本/TTFT、DLP 命中、Cassette 状态与待审批 HITL 计数。' : 'LLM tokens/cost/TTFT, DLP hits, cassette status, and pending HITL count.'}</td></tr>
            <tr><td><code>kwik_route_explain</code></td><td><code>host (req), port, network, protocol</code></td><td>${zh ? '返回命中规则索引、规则集与出站。' : 'Explain matched rule and outbound.'}</td></tr>
            <tr><td><code>kwik_probe</code></td><td><code>outbound, url</code></td><td>${zh ? '实测指定出站 HTTP(S) 状态码与延迟。' : 'Probe outbound reachability and latency.'}</td></tr>
            <tr><td><code>kwik_select_outbound</code></td><td><code>group (req), outbound (req)</code></td><td>${zh ? '切换策略组当前激活成员。' : 'Switch active policy group member.'}</td></tr>
            <tr><td><code>kwik_compile_nl_rule</code></td><td><code>intent (req)</code></td><td>${zh ? '编译中英文自然语言意图为 JSONC 规则。' : 'Compile bilingual intent into JSONC rule.'}</td></tr>
            <tr><td><code>kwik_sandbox_audit</code></td><td><code>limit</code> (50)</td><td>${zh ? '返回 AI Agent 沙箱最近审计记录。' : 'Retrieve recent sandbox audit events.'}</td></tr>
            <tr><td><code>kwik_connections</code></td><td><code>{}</code></td><td>${zh ? '列出活跃连接及 TX/RX 计数。' : 'List active connections and byte counters.'}</td></tr>
            <tr><td><code>kwik_reload_rules</code></td><td><code>{}</code></td><td>${zh ? '零断流原子重载规则与外部规则集。' : 'Atomically reload rules and rule-sets.'}</td></tr>
            <tr><td><code>kwik_doctor</code></td><td><code>host (req), port</code></td><td>${zh ? '诊断目标域名路由、DNS 延迟、沙箱判定与拨号耗时。' : 'Diagnose route, DNS latency, sandbox verdict, and dial TTFB.'}</td></tr>
          </tbody>
        </table></div>
        ${code('json', '{\n  "mcpServers": {\n    "kwik": {\n      "command": "/usr/local/bin/kwik",\n      "args": ["mcp", "-c", "/etc/kwik/config.jsonc"]\n    }\n  }\n}')}
      `
    },
    nlrule: {
      title: zh ? '规则编译器与预设表' : 'Rule Compiler & Presets',
      lead: zh
        ? 'pkg/nlrule 解析中英文路由意图并展开 12 个内置预设字典为标准 JSONC config.Rule。'
        : 'pkg/nlrule compiles Chinese or English intents into standard JSONC rules using 12 built-in presets.',
      html: `
        <div class="table-card"><table>
          <thead><tr><th>${zh ? '预设名' : 'Preset'}</th><th>${zh ? '展开内容（domains / ip_cidr）' : 'Expanded Entries'}</th></tr></thead>
          <tbody>
            <tr><td><code>openai</code></td><td><code>openai.com</code>, <code>chatgpt.com</code>, <code>oaistatic.com</code>, <code>oaiusercontent.com</code></td></tr>
            <tr><td><code>anthropic</code></td><td><code>anthropic.com</code>, <code>claude.ai</code>, <code>claude.com</code></td></tr>
            <tr><td><code>gemini</code></td><td><code>generativelanguage.googleapis.com</code>, <code>aistudio.google.com</code>, <code>gemini.google.com</code>, <code>deepmind.google</code></td></tr>
            <tr><td><code>cursor</code></td><td><code>cursor.sh</code>, <code>cursor.com</code>, <code>api2.cursor.sh</code></td></tr>
            <tr><td><code>github</code></td><td><code>github.com</code>, <code>githubusercontent.com</code>, <code>githubassets.com</code>, <code>copilot.github.com</code></td></tr>
            <tr><td><code>ai</code></td><td>${zh ? '上述 AI 预设并集' : 'Union of AI presets'} + <code>perplexity.ai</code>, <code>groq.com</code>, <code>mistral.ai</code>, <code>x.ai</code></td></tr>
            <tr><td><code>cn</code></td><td><code>cn</code>, <code>baidu.com</code>, <code>qq.com</code>, <code>taobao.com</code>, <code>jd.com</code>, <code>bilibili.com</code>, <code>zhihu.com</code>, <code>aliyun.com</code></td></tr>
            <tr><td><code>ads</code></td><td><code>doubleclick.net</code>, <code>googlesyndication.com</code>, <code>googleadservices.com</code>, <code>adservice.google.com</code>, <code>analytics.google.com</code></td></tr>
            <tr><td><code>lan</code></td><td><code>127.0.0.0/8</code>, <code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>, <code>100.64.0.0/10</code></td></tr>
            <tr><td><code>youtube</code></td><td><code>youtube.com</code>, <code>youtu.be</code>, <code>ytimg.com</code>, <code>googlevideo.com</code></td></tr>
            <tr><td><code>telegram</code></td><td><code>telegram.org</code>, <code>t.me</code>, <code>telegram.me</code>, <code>tdesktop.com</code></td></tr>
            <tr><td><code>bilibili</code></td><td><code>bilibili.com</code>, <code>hdslb.com</code>, <code>b23.tv</code></td></tr>
          </tbody>
        </table></div>
        <h2>${zh ? '交互式规则预览' : 'Interactive Rule Preview'}</h2>
        <div class="nl-demo">
          <div class="nl-input-row">
            <input id="nlInput" type="text" value="route github through direct" placeholder="${zh ? '输入意图，例如：拦截 UDP 443' : 'e.g. block UDP 443'}" />
            <button class="btn btn-primary" id="nlRunBtn" type="button">${zh ? '生成 JSONC' : 'Compile'}</button>
          </div>
          <div class="nl-chips">
            <button class="nl-chip" data-nl="把 OpenAI 和 Claude 都走 node-us">${zh ? 'AI 预设指定出站' : 'AI preset'}</button>
            <button class="nl-chip" data-nl="拦截 UDP 443">${zh ? '拦截 UDP 443' : 'Block UDP 443'}</button>
            <button class="nl-chip" data-nl="局域网和 .cn 域名直连">${zh ? 'LAN 与 .cn 直连' : 'LAN & .cn direct'}</button>
            <button class="nl-chip" data-nl="route example.com through node-a">EN example</button>
          </div>
          <div id="nlOutput"></div>
        </div>
      `
    },
    license: {
      title: zh ? '许可证与使用条款' : 'License & Acceptable Use',
      lead: 'MIT License · Copyright (c) 2026 psprt',
      html: `<div class="callout">${zh
        ? '<strong>适用范围声明：</strong>Kwik 以 MIT 协议开源，仅用于合法的自建网络研究、可观测性网关、AI Agent 出口治理与自有设备远程管理。仓库不内置任何公共节点列表、推荐源或第三方服务。使用者须自行确保符合所在地区的法律法规。'
        : '<strong>Acceptable Use:</strong> Kwik is released under the MIT License strictly for lawful self-hosted network engineering, observability, local AI agent egress governance, and authorized private remote administration. No public endpoints or third-party service directories are bundled. Users are solely responsible for legal compliance.'}</div>`
    }
  };
}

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
const railBackdrop = document.getElementById('railBackdrop');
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

function setDrawerOpen(open) {
  rail.classList.toggle('open', open);
  if (railBackdrop) railBackdrop.hidden = !open;
  document.body.classList.toggle('drawer-open', open);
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
  const mob = document.createElement('div');
  mob.className = 'rail-mobile-links';
  mob.innerHTML = `<span class="pill-ver" style="display:inline-flex;">v1.0.0-beta.2</span><a class="nav-pill" href="https://github.com/psprt/Kwik" target="_blank" rel="noopener noreferrer">GitHub</a><a class="nav-pill subtle" style="display:inline-flex;" href="https://github.com/psprt/Kwik/releases" target="_blank" rel="noopener noreferrer">Releases</a>`;
  rail.appendChild(mob);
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
  if (key === 'nlrule') {
    const inp = document.getElementById('nlInput');
    const out = document.getElementById('nlOutput');
    const run = () => { out.innerHTML = code('jsonc', compileNLPreview(inp.value)); bindCopy(out); };
    document.getElementById('nlRunBtn').onclick = run;
    inp.onkeydown = e => { if (e.key === 'Enter') run(); };
    docView.querySelectorAll('[data-nl]').forEach(c => { c.onclick = () => { inp.value = c.dataset.nl; run(); }; });
    run();
  }
  const heads = [...docView.querySelectorAll('h2')];
  tocList.innerHTML = heads.map((h, i) => {
    const hid = `s-${i}`; h.id = hid;
    return `<li><a href="#${hid}" onclick="event.preventDefault();document.getElementById('${hid}').scrollIntoView({behavior:'smooth'})">${h.textContent}</a></li>`;
  }).join('') || `<li><a href="#docView">${CUR_LANG === 'zh' ? '概览' : 'Overview'}</a></li>`;
  rail.querySelectorAll('.rail-link').forEach(a => a.classList.toggle('active', a.dataset.id === key));
  setDrawerOpen(false);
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
  if (e.key === 'Escape') {
    if (!palette.hidden) closePalette();
    if (rail.classList.contains('open')) setDrawerOpen(false);
  }
});
document.getElementById('menuBtn').onclick = () => setDrawerOpen(!rail.classList.contains('open'));
if (railBackdrop) railBackdrop.onclick = () => setDrawerOpen(false);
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
