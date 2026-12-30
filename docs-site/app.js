const DOC_GROUPS = [
  {
    title: '概览',
    items: [
      { id: 'overview-intro', title: '项目简介' },
      { id: 'overview-ports', title: '自主端口规范' },
      { id: 'overview-arch', title: 'Route A-Lite 架构' }
    ]
  },
  {
    title: '快速开始',
    items: [
      { id: 'start-build', title: '编译与安装' },
      { id: 'start-linux-test', title: 'Linux 代理验证与路由器共存' },
      { id: 'start-cli', title: 'CLI 命令参考' }
    ]
  },
  {
    title: '配置参考 (JSONC)',
    items: [
      { id: 'cfg-overview', title: '配置总览' },
      { id: 'cfg-inbounds', title: '入站 mixed / tun / kpp' },
      { id: 'cfg-outbounds', title: '出站协议' },
      { id: 'cfg-route', title: '路由与 .srs 规则集' },
      { id: 'cfg-dns', title: 'Fake-IP DNS' },
      { id: 'cfg-kwikr', title: '内置 Kwikr (KTP/1)' },
      { id: 'cfg-api', title: '控制与测试 API' }
    ]
  },
  {
    title: '协议规范',
    items: [
      { id: 'proto-kpp', title: 'KPP/1 原生协议' },
      { id: 'proto-reality', title: 'XTLS REALITY' },
      { id: 'proto-ktp', title: 'KTP/1 与 Tailscale 区别' }
    ]
  },
  {
    title: '路线图',
    items: [
      { id: 'roadmap-alpha', title: '0.x Alpha → Beta 规划' },
      { id: 'roadmap-ai', title: 'AI 时代代理新特性' }
    ]
  }
];

const PAGES = {
  'overview-intro': {
    title: 'Kwik 文档',
    lead: '轻量、纯 Go 自研（CGO_ENABLED=0）的多协议代理与设备互联内核，当前处于 0.4.0-alpha.1 内测阶段。',
    html: `
      <h2>核心定位</h2>
      <p>Kwik 采用 <strong>Route A-Lite</strong> 路线：坚持自研 <code>KPP/1</code> 协议、纯 Go TUN 用户态栈、<code>transparent proxy</code> <code>.srs</code> 二进制规则集引擎与内置 <code>KTP/1</code> 节点，同时第一优先级兼容主流机场协议（Shadowsocks / SIP022 2022、AnyTLS v2、TUIC v5、Hysteria2）。</p>
      <div class="table-wrap"><table>
        <thead><tr><th>指标</th><th>当前状态</th></tr></thead>
        <tbody>
          <tr><td>静态二进制体积</td><td>~12 MB（<code>CGO_ENABLED=0 -ldflags="-s -w"</code>）</td></tr>
          <tr><td>规则匹配性能</td><td>Succinct 域名 Trie 391 ns/op · IP 区间二分 13.4 ns/op（0 alloc）</td></tr>
          <tr><td>依赖策略</td><td>仅保留 <code>utls</code>、<code>quic-go</code>、<code>x/crypto</code>，零 gVisor / <code>transparent proxy</code> 依赖</td></tr>
          <tr><td>版本策略</td><td>内测期保持 <code>0.x</code>（当前 <code>v0.4.0-alpha.1</code>）</td></tr>
        </tbody>
      </table></div>
      <div class="callout">本文档站点为本地静态草稿（<code>docs-site/</code>），尚未推送或部署至 Cloudflare。</div>
    `
  },
  'overview-ports': {
    title: '自主端口规范',
    lead: '彻底移除通用的 7890 默认端口，采用 Kwik 自身统一的端口段与接口命名。',
    html: `
      <h2>默认端口与虚拟网段</h2>
      <div class="table-wrap"><table>
        <thead><tr><th>组件</th><th>默认值</th><th>说明</th></tr></thead>
        <tbody>
          <tr><td><code>mixed</code> 入站</td><td><code>127.0.0.1:10810</code></td><td>SOCKS5 + HTTP 混合本地代理</td></tr>
          <tr><td><code>api_listen</code> 控制 API</td><td><code>127.0.0.1:10811</code></td><td>内置 <code>/health</code>、<code>/match</code>、<code>/probe</code> 调试与测速接口</td></tr>
          <tr><td><code>kwikr</code> (<code>KTP/1</code>)</td><td><code>127.0.0.1:8787</code></td><td>沿袭 Kwikr 原生默认端口（<code>/ws</code>、<code>/tcp</code>、<code>/api/wol</code>）</td></tr>
          <tr><td><code>tun</code> 网卡</td><td><code>kwik0</code> / <code>172.24.0.1/30</code></td><td>纯 Go L3 TUN（Fake-IP 默认 <code>198.18.0.0/15</code>）</td></tr>
        </tbody>
      </table></div>
    `
  },
  'overview-arch': {
    title: 'Route A-Lite 架构',
    lead: '模块化纯 Go 数据面，每个子包均可独立单测与替换。',
    html: `
      <h2>核心包结构</h2>
      <ul>
        <li><code>pkg/kpp</code>：KPP/1 双向 PSK HMAC 认证、防重放窗口、多路复用 TCP/UDP 流。</li>
        <li><code>pkg/transport</code>：uTLS 浏览器指纹、自研 XTLS REALITY 客户端、QUIC/H3 双外层、纯 Go WebSocket。</li>
        <li><code>pkg/outbound</code>：Shadowsocks（AEAD + SIP022 2022 + EIH + BLAKE3）、AnyTLS v2、TUIC v5、Hysteria2。</li>
        <li><code>pkg/sniff</code>：TLS ClientHello SNI、HTTP Host、RFC 9001 QUIC v1 Initial SNI 解密嗅探。</li>
        <li><code>pkg/ruleset</code> &amp; <code>pkg/router</code>：<code>.srs</code> v1–v3 二进制兼容、<code>.list</code> / JSONC、Succinct Trie 与 IP 区间二分表。</li>
        <li><code>pkg/dns</code> &amp; <code>pkg/tun</code>：Fake-IP DNS + 轻量 <code>lean userspace TUN</code> 思路的用户态 TCP/UDP 栈。</li>
        <li><code>pkg/ktp</code>：纯标准库内嵌 Kwikr <code>KTP/1</code> Hub + 无头 <code>EdgePeer</code>。</li>
      </ul>
    `
  },
  'start-build': {
    title: '编译与安装',
    lead: '纯 Go 静态编译，无 CGO 与外部系统库依赖。',
    html: `
      <h2>静态构建</h2>
      ${codeBlock('bash', 'CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kwik ./cmd/kwik\n./kwik version')}
      <h2>运行测试（含竞态检测）</h2>
      ${codeBlock('bash', 'go test -race -timeout 60s ./...')}
    `
  },
  'start-linux-test': {
    title: 'Linux 代理验证与路由器共存',
    lead: '家庭网络已有路由器跑代理时，不需要把路由器切到 direct 也能验证 Kwik 本身是否生效。',
    html: `
      <h2>方式一：直接探测出站出口 IP（推荐）</h2>
      <p>使用 <code>kwik test</code> 会直接在进程内通过 Kwik 的指定出站发起请求，不会走系统环境变量，且若出站是机场节点，可直接对比返回 IP 与路由器默认出口 IP。</p>
      ${codeBlock('bash', '# 直接测试一条机场节点 URI 的延迟与出口 IP\n./kwik test -u "anytls://PASS@HOST:443?sni=www.microsoft.com&fp=chrome#node" -ip\n\n# 只验证路由规则命中（零网络请求）\n./kwik test -c examples/client.jsonc -match www.baidu.cn')}
      <h2>方式二：显式指定本地 10810 端口</h2>
      ${codeBlock('bash', './kwik run -c examples/client.jsonc &\ncurl -x socks5h://127.0.0.1:10810 https://api.ipify.org\ncurl http://127.0.0.1:10811/probe?outbound=kpp-auto&url=http://api.ipify.org')}
      <div class="callout">如果路由器对目标服务器 IP 本身也做了透明代理，建议在验证 Kwik 时把测试节点域名/服务器 IP 临时加入路由器绕过列表（bypass），或在单次对比时用手机热点验证真直连基线。</div>
    `
  },
  'start-cli': {
    title: 'CLI 命令参考',
    lead: '所有子命令一览。',
    html: `
      ${codeBlock('bash', 'kwik run -c <config.jsonc>          # 启动客户端或服务端\nkwik test (-c cfg | -u uri) [opts]  # 出站连通性/延迟/出口 IP/规则测试\nkwik quick -u <uri> [-l :10810]     # 单节点一键启动本地 mixed 代理\nkwik import-uri [-listen :10810] <uri> # 将机场 URI 转为 JSONC 配置\nkwik check -c <config.jsonc>        # 校验 JSONC 配置\nkwik ruleset-info <file.srs|.list>  # 查看规则集统计信息\nkwik keygen                         # 生成 KPP/1 PSK 与 REALITY 密钥对\nkwik parse-uri <uri>                # 解析分享链接为 JSON\nkwik version                        # 查看版本号与内置能力')}
    `
  },
  'cfg-overview': {
    title: '配置总览 (JSONC)',
    lead: '支持 // 行注释、/* */ 块注释与尾随逗号的严格校验 JSONC 格式。',
    html: `
      ${codeBlock('jsonc', '{\n  "mode": "client",\n  "log_level": "info",\n  "api_listen": "127.0.0.1:10811",\n  "dns": { "fakeip_enabled": false, "fakeip_cidr": "198.18.0.0/15" },\n  "kwikr": { "enabled": false, "listen": "127.0.0.1:8787" },\n  "inbounds": [\n    { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }\n  ],\n  "outbounds": [\n    { "tag": "direct", "type": "direct" },\n    { "tag": "block",  "type": "block" }\n  ],\n  "route": { "rules": [], "final": "direct" }\n}')}
    `
  },
  'cfg-inbounds': {
    title: '入站 mixed / tun / kpp',
    lead: '支持本地 mixed、纯 Go Linux TUN 与服务端 KPP/1 双外层入站。',
    html: `
      <h2>mixed 入站</h2>
      ${codeBlock('jsonc', '{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }')}
      <h2>tun 入站（Linux 需 CAP_NET_ADMIN）</h2>
      ${codeBlock('jsonc', '{\n  "tag": "tun-in",\n  "type": "tun",\n  "interface_name": "kwik0",\n  "inet4_address": "172.24.0.1/30",\n  "mtu": 1500,\n  "auto_route": true,\n  "sniff": true\n}')}
    `
  },
  'cfg-outbounds': {
    title: '出站协议',
    lead: '优先覆盖 KPP/1、Shadowsocks/2022、AnyTLS v2、TUIC v5 与 Hysteria2。',
    html: `
      ${codeBlock('jsonc', '{\n  "tag": "anytls-reality",\n  "type": "anytls",\n  "server": "any.example.com:443",\n  "password": "your-password",\n  "transport": "reality",\n  "fingerprint": "chrome",\n  "server_name": "www.microsoft.com",\n  "reality": { "enabled": true, "public_key": "PUBKEY", "short_id": "0123abcd" }\n}')}
    `
  },
  'cfg-route': {
    title: '路由与 .srs 规则集',
    lead: '直接兼容社区 transparent proxy 二进制 .srs (v1–v3)、Clash/Surge .list 与 JSONC source。',
    html: `
      ${codeBlock('jsonc', '"route": {\n  "rule_set": [\n    { "tag": "geosite-cn", "type": "local", "format": "binary", "path": "./rules/geosite-cn.srs" },\n    { "tag": "geoip-cn", "type": "remote", "format": "binary", "url": "https://.../geoip-cn.srs", "cache_path": "./rules/geoip-cn.srs" }\n  ],\n  "rules": [\n    { "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" },\n    { "type": "logical", "mode": "and", "rules": [{ "network": ["udp"] }, { "port": [443] }], "outbound": "block" }\n  ],\n  "final": "kpp-auto"\n}')}
    `
  },
  'cfg-dns': {
    title: 'Fake-IP DNS',
    lead: '启用 TUN 时自动挂载，也可单独配置。',
    html: `
      ${codeBlock('jsonc', '"dns": {\n  "fakeip_enabled": true,\n  "fakeip_cidr": "198.18.0.0/15",\n  "upstream": "223.5.5.5:53",\n  "direct_domains": ["local", "lan"]\n}')}
    `
  },
  'cfg-kwikr': {
    title: '内置 Kwikr (KTP/1)',
    lead: '在同一进程内开启 KTP/1 房间中继、无头 EdgePeer、WOL 与 /tcp 网关。',
    html: `
      ${codeBlock('jsonc', '"kwikr": {\n  "enabled": true,\n  "listen": "127.0.0.1:8787",\n  "name": "Kwik Edge Node",\n  "join_lan": true,\n  "route_via_kwik": true,\n  "drive_dir": "",\n  "drive_writable": false\n}')}
    `
  },
  'cfg-api': {
    title: '控制与测试 API',
    lead: '默认推荐监听 127.0.0.1:10811，方便脚本、桌面端 GUI 与 AI Agent 调用诊断。',
    html: `
      <div class="table-wrap"><table>
        <thead><tr><th>端点</th><th>作用</th></tr></thead>
        <tbody>
          <tr><td><code>GET /health</code></td><td>返回版本号、运行模式、入站/出站列表</td></tr>
          <tr><td><code>GET /match?host=&amp;port=&amp;net=&amp;proto=</code></td><td>实时检查路由命中结果</td></tr>
          <tr><td><code>GET /probe?outbound=&amp;url=</code></td><td>发起真实出站探活并返回延迟、状态码与响应摘要</td></tr>
        </tbody>
      </table></div>
    `
  },
  'proto-kpp': {
    title: 'KPP/1 原生协议',
    lead: 'TCP (TLS 1.3 / uTLS / REALITY) + UDP (QUIC/H3) 双外层可组合传输。',
    html: `<p>控制流采用双向 PSK HMAC-SHA256 认证与防重放窗口；未授权探测会被透明回落到 decoy 站点；QUIC 路径利用独立流与 RFC 9221 数据报避免队头阻塞。</p>`
  },
  'proto-reality': {
    title: 'XTLS REALITY',
    lead: '纯 Go 基于 uTLS HelloCustom 实现的标准客户端握手。',
    html: `<p>支持 Base64URL 或 Hex 32 字节 X25519 公钥与短 ID，通过 HKDF-SHA256 派生 authKey 并校验服务端临时 Ed25519 证书 HMAC-SHA512。</p>`
  },
  'proto-ktp': {
    title: 'KTP/1 与 Tailscale 区别',
    lead: '明确区分 L3 Mesh VPN 与应用层 E2EE 设备互联。',
    html: `<p>Tailscale 是 L3 层 WireGuard 虚拟网段（<code>100.64.0.0/10</code>）组网 VPN；Kwikr 的 <code>KTP/1</code> 是抗代理的应用层端到端加密（P-256 ECDH + AES-256-GCM）文件/网盘/WOL/WebSSH 协议。二者定位互补，不能等同替代。</p>`
  },
  'roadmap-alpha': {
    title: '0.x Alpha → Beta 规划',
    lead: '内测阶段持续停留在 0.x，稳定后再推进 Beta 标签。',
    html: `
      <ul>
        <li><strong>Alpha（当前）</strong>：Core 多协议 + TUN/Fake-IP + <code>.srs</code> + <code>KTP/1</code> + <code>kwik test</code> + Linux 验证。</li>
        <li><strong>Beta</strong>：完整 IPv6 TUN、订阅自动拉取与节点测速选优、Windows/Android/macOS/iOS 外壳。</li>
      </ul>
    `
  },
  'roadmap-ai': {
    title: 'AI 时代代理新特性',
    lead: '面向 AI Agent 与开发者工作流的差异化方向。',
    html: `
      <ul>
        <li><strong>MCP 诊断与自愈控制面</strong>：把 <code>/health</code>、<code>/match</code>、<code>/probe</code> 暴露为 MCP 工具，AI 可自动排查断流并切换节点。</li>
        <li><strong>按模型/API 域名的智能分流与并发熔断</strong>：针对 LLM 流式 SSE/WebSocket 优化长连接保活与 429/地区拦截自动切换。</li>
        <li><strong>自然语言写规则</strong>：直接输入意图编译为 <code>.jsonc</code> 路由与 <code>.srs</code> 规则片段。</li>
        <li><strong>Agent 沙箱出口隔离</strong>：给不同本地 AI Agent 分配独立代理策略与域名白名单，防止越权访问内网。</li>
      </ul>
    `
  }
};

function codeBlock(lang, text) {
  const esc = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<div class="code-block"><div class="code-head"><span>${lang}</span><button class="copy-btn" data-copy>复制</button></div><pre><code>${esc}</code></pre></div>`;
}

const sidebar = document.getElementById('sidebar');
const docContent = document.getElementById('docContent');
const tocList = document.getElementById('tocList');
const searchInput = document.getElementById('searchInput');

function renderSidebar(filter = '') {
  const q = filter.trim().toLowerCase();
  sidebar.innerHTML = '';
  for (const g of DOC_GROUPS) {
    const items = q
      ? g.items.filter(it => it.title.toLowerCase().includes(q) || (PAGES[it.id]?.lead + PAGES[it.id]?.html).toLowerCase().includes(q))
      : g.items;
    if (!items.length) continue;
    const sec = document.createElement('div');
    sec.className = 'nav-group';
    sec.innerHTML = `<button class="nav-group-btn" type="button"><span>${g.title}</span><span>▾</span></button><div class="nav-group-items">${items.map(it => `<a class="nav-link" data-id="${it.id}" href="#${it.id}">${it.title}</a>`).join('')}</div>`;
    sec.querySelector('.nav-group-btn').onclick = () => sec.classList.toggle('collapsed');
    sidebar.appendChild(sec);
  }
  highlightActive();
}

function renderPage(id) {
  const key = PAGES[id] ? id : 'overview-intro';
  const page = PAGES[key];
  docContent.innerHTML = `<h1>${page.title}</h1><p class="lead">${page.lead}</p>${page.html}`;
  docContent.querySelectorAll('[data-copy]').forEach(btn => {
    btn.onclick = () => {
      const code = btn.closest('.code-block').querySelector('code').textContent;
      navigator.clipboard?.writeText(code);
      const prev = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => btn.textContent = prev, 1000);
    };
  });
  const heads = [...docContent.querySelectorAll('h2, h3')];
  tocList.innerHTML = heads.map((h, i) => {
    const hid = `sec-${i}`;
    h.id = hid;
    return `<li><a href="#${hid}" onclick="event.preventDefault();document.getElementById('${hid}').scrollIntoView({behavior:'smooth'})">${h.textContent}</a></li>`;
  }).join('') || '<li><a href="#docContent">顶部</a></li>';
  highlightActive(key);
  sidebar.classList.remove('open');
  window.scrollTo({ top: 0 });
}

function highlightActive(id = location.hash.slice(1) || 'overview-intro') {
  sidebar.querySelectorAll('.nav-link').forEach(a => a.classList.toggle('active', a.dataset.id === id));
}

window.addEventListener('hashchange', () => renderPage(location.hash.slice(1)));
searchInput.addEventListener('input', () => renderSidebar(searchInput.value));
document.getElementById('menuToggle').onclick = () => sidebar.classList.toggle('open');
document.getElementById('themeToggle').onclick = () => {
  const html = document.documentElement;
  html.dataset.theme = html.dataset.theme === 'dark' ? 'light' : 'dark';
};

renderSidebar();
renderPage(location.hash.slice(1) || 'overview-intro');
