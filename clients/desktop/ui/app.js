(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = {
    api: localStorage.getItem('kwik_board_api') || 'http://127.0.0.1:10811',
    secret: localStorage.getItem('kwik_board_secret') || '',
    demo: false,
    connected: false,
    es: null,
    timer: null,
    prevUp: 0,
    prevDown: 0,
    prevTs: 0,
    txSeries: new Array(60).fill(0),
    rxSeries: new Array(60).fill(0),
    conns: [],
    reqs: [],
    sbEvents: [],
    gatewayOn: false,
    desktopMode: false,
    demoTimer: null,
  };

  function lang() { return document.documentElement.getAttribute('data-lang') || 'zh'; }
  function t(zh, en) { return lang() === 'zh' ? zh : en; }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._tid);
    toast._tid = setTimeout(() => { el.hidden = true; }, 2200);
  }

  function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function fmtBytes(b) {
    const n = Number(b) || 0;
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GiB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MiB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
    return Math.round(n) + ' B';
  }

  function setConnState(mode, zh, en) {
    $('connDot').className = 'status-dot ' + (mode || '');
    $('connLabel').textContent = zh;
    $('connLabelEn').textContent = en;
  }

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    if (state.secret) h['X-Kwik-Secret'] = state.secret;
    return h;
  }

  async function apiFetch(path, opts) {
    const base = state.api.replace(/\/+$/, '');
    const res = await fetch(base + path, Object.assign({
      headers: authHeaders(opts && opts.body ? { 'Content-Type': 'application/json' } : {}),
    }, opts || {}));
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
    return data;
  }

  /* ---------------- Demo Mode ---------------- */
  function startDemo() {
    disconnect();
    state.demo = true;
    state.connected = true;
    setConnState('demo', '演示模式', 'Demo Mode');
    state.txSeries = Array.from({ length: 60 }, (_, i) => 120000 + Math.sin(i / 4) * 55000 + Math.random() * 22000);
    state.rxSeries = Array.from({ length: 60 }, (_, i) => 540000 + Math.cos(i / 3) * 190000 + Math.random() * 70000);
    state.gatewayOn = true;
    renderHealth({
      version: '0.6.1-alpha.4', mode: 'client', uptime_sec: 4820, reload_count: 3,
      active_connections: 4, total_connections: 1284, total_up_bytes: 184220190, total_down_bytes: 1923441200,
      gateway_active: true,
      tun_stats: [{ active_tcp: 3, active_udp: 2, dns_queries: 612, ipv6_packets: 148, dropped_ipv6: 0 }],
      groups: [
        { tag: 'auto-group', type: 'urltest', selected: 'edge-jp', members: ['edge-jp', 'edge-sg', 'direct'] },
        { tag: 'remote-exit', type: 'selector', selected: 'home-ktp', members: ['home-ktp', 'direct'] },
      ],
    });
    state.conns = [
      { id: 'c-101', network: 'tcp', host: 'api.github.com', port: 443, outbound: 'edge-jp', up_bytes: 18420, down_bytes: 142910, duration_ms: 8200 },
      { id: 'c-102', network: 'tcp', host: 'api.openai.com', port: 443, outbound: 'edge-jp', up_bytes: 6420, down_bytes: 49201, duration_ms: 3400 },
      { id: 'c-103', network: 'udp', host: '2001:db8::42', port: 443, outbound: 'edge-sg', up_bytes: 9120, down_bytes: 28411, duration_ms: 12100 },
      { id: 'c-104', network: 'tcp', host: 'home-nas.lan', port: 22, outbound: 'home-ktp', up_bytes: 3102, down_bytes: 12900, duration_ms: 29400 },
    ];
    state.reqs = [
      { time: new Date().toISOString(), status: 'open', host: 'api.github.com', port: 443, outbound: 'edge-jp', rule_summary: 'preset:github', up_bytes: 18420, down_bytes: 142910 },
      { time: new Date().toISOString(), status: 'closed', host: 'nas.lan', port: 80, outbound: 'direct', rule_summary: 'ip_cidr:192.168.0.0/16', up_bytes: 1200, down_bytes: 88200 },
      { time: new Date().toISOString(), status: 'error', host: '169.254.169.254', port: 80, outbound: 'block', rule_summary: 'sandbox_private_guard', up_bytes: 0, down_bytes: 0 },
    ];
    state.sbEvents = [
      { time: new Date().toISOString(), allowed: true, target: 'api.openai.com:443', reason: 'preset:openai' },
      { time: new Date().toISOString(), allowed: false, target: '169.254.169.254:80', reason: 'blocked_private_or_metadata_ip' },
      { time: new Date().toISOString(), allowed: true, target: 'api.github.com:443', reason: 'preset:github' },
    ];
    renderConns(); renderReqs(); renderSandbox();
    renderKtp({
      enabled: true, activeStreams: 2, directUpgraded: 14,
      capabilities: { exitNode: true, exitUdp: true, directUdp: true, grants: true, funnel: true, ssh: true, wol: true, drive: true },
      grants: [
        { id: 'laptop-ssh', scopes: ['ssh', 'funnel'], allowedCidrs: ['127.0.0.1/32'], allowedPorts: [22], expiresAt: '2027-01-01T00:00:00Z', expired: false },
        { id: 'mobile-exit', scopes: ['exit', 'exit-udp'], allowedCidrs: [], allowedPorts: [], expiresAt: '2027-06-01T00:00:00Z', expired: false },
      ],
      funnels: [{ name: 'notes', path: '/ktp-funnel/notes/', requireAuth: true }],
      sshTargets: ['home-box', 'nas-lab'],
    });
    $('metricsBox').textContent = [
      'kwik_connections_active 4',
      'kwik_connections_total 1284',
      'kwik_bytes_tx_total 184220190',
      'kwik_bytes_rx_total 1923441200',
      'kwik_tun_active_tcp 3',
      'kwik_tun_dns_queries_total 612',
      'kwik_tun_ipv6_packets_total 148',
      'kwik_rule_reloads_total 3',
    ].join('\n');
    drawSpark();
    state.demoTimer = setInterval(() => {
      state.txSeries.push(Math.max(10000, 110000 + (Math.random() - 0.5) * 90000));
      state.rxSeries.push(Math.max(20000, 520000 + (Math.random() - 0.5) * 260000));
      state.txSeries.shift(); state.rxSeries.shift();
      const tx = state.txSeries[state.txSeries.length - 1];
      const rx = state.rxSeries[state.rxSeries.length - 1];
      $('stRate').textContent = `${fmtBytes(tx)}/s · ${fmtBytes(rx)}/s`;
      drawSpark();
    }, 1000);
    toast(t('已进入演示预览模式', 'Demo preview active'));
  }

  /* ---------------- Live Connection & SSE ---------------- */
  function disconnect() {
    if (state.es) { state.es.close(); state.es = null; }
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    if (state.demoTimer) { clearInterval(state.demoTimer); state.demoTimer = null; }
    state.demo = false;
    state.connected = false;
  }

  async function connect() {
    disconnect();
    state.api = $('inpApi').value.trim() || 'http://127.0.0.1:10811';
    state.secret = $('inpSecret').value.trim();
    localStorage.setItem('kwik_board_api', state.api);
    localStorage.setItem('kwik_board_secret', state.secret);
    try {
      const h = await apiFetch('/health');
      state.connected = true;
      setConnState('ok', '已连接', 'Connected');
      renderHealth(h);
      await Promise.allSettled([refreshConns(), refreshReqs(), refreshMetrics(), refreshKtp(), refreshSandbox()]);
      openSSE();
      state.timer = setInterval(() => {
        if (!state.connected || state.demo) return;
        refreshConns().catch(() => {});
      }, 2000);
      toast(t('已连接 Kwik 内核', 'Connected to Kwik core'));
    } catch (err) {
      setConnState('err', '连接失败', 'Error');
      toast(t('连接失败: ', 'Connect failed: ') + err.message);
    }
  }

  function openSSE() {
    const base = state.api.replace(/\/+$/, '');
    const qs = state.secret ? '?secret=' + encodeURIComponent(state.secret) : '';
    const es = new EventSource(base + '/events' + qs);
    es.addEventListener('metrics', (e) => {
      try { renderHealth(JSON.parse(e.data)); } catch (_) {}
    });
    es.addEventListener('request', (e) => {
      try {
        const entry = JSON.parse(e.data);
        state.reqs.unshift(entry);
        if (state.reqs.length > 120) state.reqs.pop();
        renderReqs();
      } catch (_) {}
    });
    es.addEventListener('reload', () => { refreshMetrics().catch(() => {}); });
    es.addEventListener('gateway', (e) => {
      try {
        const g = JSON.parse(e.data);
        state.gatewayOn = Boolean(g.enabled);
        updateGatewayBtn();
      } catch (_) {}
    });
    es.addEventListener('mode', (e) => {
      try {
        const m = JSON.parse(e.data);
        renderModes(m.mode, m.modes);
      } catch (_) {}
    });
    es.onerror = () => setConnState('err', 'SSE 重连中', 'SSE Reconnecting');
    es.onopen = () => setConnState('ok', '已连接', 'Connected');
    state.es = es;
  }

  /* ---------------- Renderers ---------------- */
  function updateGatewayBtn() {
    $('btnToggleGateway').innerHTML = state.gatewayOn
      ? '<span data-zh>网关模式: 开</span><span data-en>Gateway: ON</span>'
      : '<span data-zh>网关模式: 关</span><span data-en>Gateway: OFF</span>';
  }

  function renderModes(activeMode, modes) {
    const wrap = $('modeButtons');
    if (!wrap) return;
    const list = Array.isArray(modes) && modes.length ? modes : ['rule', 'global', 'direct'];
    const cur = String(activeMode || 'rule').trim().toLowerCase();
    wrap.innerHTML = list.map((m) => {
      const lbl = String(m || '').trim();
      const disp = /^[a-z]/.test(lbl) && lbl === lbl.toLowerCase() ? lbl[0].toUpperCase() + lbl.slice(1) : lbl;
      const cls = lbl.toLowerCase() === cur ? 'btn primary' : 'btn';
      return `<button class="${cls}" type="button" data-kwik-mode="${esc(lbl)}">${esc(disp)}</button>`;
    }).join('');
    wrap.querySelectorAll('[data-kwik-mode]').forEach((btn) => {
      btn.onclick = async () => {
        const mode = btn.dataset.kwikMode;
        if (!mode || state.demo || !state.connected) return;
        try {
          const r = await apiFetch('/mode', { method: 'POST', body: JSON.stringify({ mode }) });
          renderModes(r?.mode || mode, r?.modes || list);
          toast(`Mode: ${r?.mode || mode}`);
        } catch (err) {
          toast(err.message);
        }
      };
    });
  }

  function renderHealth(h) {
    const now = Date.now();
    const up = Number(h.total_up_bytes) || 0;
    const down = Number(h.total_down_bytes) || 0;
    if (state.prevTs > 0 && now > state.prevTs) {
      const dt = (now - state.prevTs) / 1000;
      const txR = Math.max(0, (up - state.prevUp) / dt);
      const rxR = Math.max(0, (down - state.prevDown) / dt);
      state.txSeries.push(txR); state.txSeries.shift();
      state.rxSeries.push(rxR); state.rxSeries.shift();
      $('stRate').textContent = `${fmtBytes(txR)}/s · ${fmtBytes(rxR)}/s`;
    }
    state.prevUp = up; state.prevDown = down; state.prevTs = now;
    $('stTotal').textContent = `Total ${fmtBytes(up)} / ${fmtBytes(down)}`;
    $('stConns').textContent = String(h.active_connections || 0);
    $('stConnsSub').textContent = `${h.total_connections || 0} total observed`;

    const ts = (h.tun_stats && h.tun_stats[0]) || { active_tcp: 0, active_udp: 0, dns_queries: 0, ipv6_packets: 0 };
    $('stTun').textContent = `${ts.active_tcp || 0} / ${ts.active_udp || 0}`;
    $('stTunSub').textContent = `DNS ${ts.dns_queries || 0} · IPv6 pkts ${ts.ipv6_packets || 0}`;
    $('stVer').textContent = h.version || '—';
    $('stUptime').textContent = `uptime ${h.uptime_sec || 0}s · reloads ${h.reload_count || 0}`;
    state.gatewayOn = Boolean(h.gateway_active);
    updateGatewayBtn();
    renderModes(h.outbound_mode, h.outbound_modes);
    renderGroups(h.groups || []);
    drawSpark();
  }

  function drawSpark() {
    const c = $('sparkCanvas');
    if (!c) return;
    const ctx = c.getContext('2d');
    const w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    const maxVal = Math.max(1024, ...state.txSeries, ...state.rxSeries) * 1.15;
    const styles = getComputedStyle(document.documentElement);
    const lineCol = styles.getPropertyValue('--line').trim();
    const txCol = styles.getPropertyValue('--accent').trim();
    const rxCol = styles.getPropertyValue('--blue').trim();

    ctx.strokeStyle = lineCol; ctx.lineWidth = 1;
    for (let i = 1; i < 4; i++) {
      const y = (h / 4) * i;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    const drawLine = (arr, color) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 10 - (v / maxVal) * (h - 24);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color; ctx.lineWidth = 2.2; ctx.stroke();
    };
    drawLine(state.rxSeries, rxCol);
    drawLine(state.txSeries, txCol);
  }

  function renderGroups(groups) {
    const el = $('groupGrid');
    if (!groups.length) {
      el.innerHTML = `<div class="card muted">${t('当前未配置策略分组', 'No policy groups configured')}</div>`;
      return;
    }
    el.innerHTML = groups.map((g) => `
      <div class="card">
        <div class="card-head" style="margin-bottom:4px;">
          <h3>${esc(g.tag)}</h3>
          <span class="badge info">${esc(g.type)}</span>
        </div>
        <div class="muted">${t('当前激活', 'Active')}: <strong class="mono">${esc(g.active || g.selected || '—')}</strong></div>
        <div class="member-list">
          ${(g.members || []).map((m) => {
            const name = typeof m === 'string' ? m : (m && (m.tag || m.name) || '');
            const act = name === (g.active || g.selected);
            return `<button class="member-btn ${act ? 'active' : ''}" data-grp="${esc(g.tag)}" data-mem="${esc(name)}" type="button">${esc(name)}</button>`;
          }).join('')}
        </div>
      </div>
    `).join('');
    el.querySelectorAll('.member-btn').forEach((btn) => {
      btn.onclick = async () => {
        if (state.demo) { toast(`Demo: ${btn.dataset.grp} -> ${btn.dataset.mem}`); return; }
        try {
          await apiFetch('/select', { method: 'POST', body: JSON.stringify({ group: btn.dataset.grp, outbound: btn.dataset.mem }) });
          toast(`${btn.dataset.grp} → ${btn.dataset.mem}`);
          const h = await apiFetch('/health'); renderHealth(h);
        } catch (err) { toast(err.message); }
      };
    });
  }

  function renderConns() {
    const q = ($('connFilter').value || '').toLowerCase();
    const list = state.conns.filter((c) => !q || `${c.host}:${c.port} ${c.outbound}`.toLowerCase().includes(q));
    $('connBody').innerHTML = list.length ? list.map((c) => `
      <tr>
        <td class="mono">${esc(c.id)}</td>
        <td><span class="badge info">${esc(c.network)}</span></td>
        <td class="mono">${esc(c.host)}:${esc(c.port)}</td>
        <td class="mono">${esc(c.outbound)}</td>
        <td class="mono">${fmtBytes(c.up_bytes)}</td>
        <td class="mono">${fmtBytes(c.down_bytes)}</td>
        <td class="mono">${Math.round((c.duration_ms || 0) / 1000)}s</td>
        <td><button class="btn danger sm" data-kill="${esc(c.id)}" type="button">Kill</button></td>
      </tr>
    `).join('') : `<tr><td colspan="8" class="muted">${t('暂无活跃连接', 'No active connections')}</td></tr>`;
    $('connBody').querySelectorAll('[data-kill]').forEach((b) => {
      b.onclick = async () => {
        if (state.demo) {
          state.conns = state.conns.filter((x) => x.id !== b.dataset.kill);
          renderConns(); return;
        }
        try { await apiFetch('/connections/' + encodeURIComponent(b.dataset.kill), { method: 'DELETE' }); refreshConns(); }
        catch (err) { toast(err.message); }
      };
    });
  }

  function renderReqs() {
    $('reqBody').innerHTML = state.reqs.length ? state.reqs.slice(0, 80).map((r) => {
      const cls = r.status === 'error' ? 'err' : r.status === 'killed' ? 'warn' : r.status === 'open' ? 'info' : 'ok';
      return `<tr>
        <td class="mono">${esc((r.time || '').slice(11, 19))}</td>
        <td><span class="badge ${cls}">${esc(r.status)}</span></td>
        <td class="mono">${esc(r.host)}:${esc(r.port)}</td>
        <td class="mono">${esc(r.outbound)}</td>
        <td class="muted mono">${esc(r.rule_summary || r.error || '—')}</td>
        <td class="mono">${fmtBytes(r.up_bytes)} / ${fmtBytes(r.down_bytes)}</td>
      </tr>`;
    }).join('') : `<tr><td colspan="6" class="muted">${t('暂无请求记录', 'No request records')}</td></tr>`;
  }

  function renderKtp(d) {
    if (!d || !d.enabled) {
      $('ktpCaps').innerHTML = `<span class="muted">${t('内嵌 KTP/1 子系统未启用', 'Embedded KTP/1 subsystem is disabled')}</span>`;
      $('ktpGrantsBody').innerHTML = '';
      $('ktpFunnelList').innerHTML = '';
      $('ktpSshList').innerHTML = '';
      return;
    }
    const caps = d.capabilities || {};
    $('ktpCaps').innerHTML = Object.entries(caps).map(([k, v]) => `<span class="badge ${v ? 'ok' : 'warn'}">${esc(k)}: ${v ? 'on' : 'off'}</span>`).join('') +
      `<span class="badge info">streams: ${d.activeStreams || 0}</span><span class="badge info">directUpgraded: ${d.directUpgraded || 0}</span>`;
    $('ktpGrantsBody').innerHTML = (d.grants || []).length ? d.grants.map((g) => `
      <tr>
        <td class="mono">${esc(g.id)}</td>
        <td class="mono">${esc((g.scopes || []).join(', '))}</td>
        <td class="mono muted">${esc((g.allowedCidrs || []).join(',') || '*')} / ${esc((g.allowedPorts || []).join(',') || '*')}</td>
        <td><span class="badge ${g.expired ? 'err' : 'ok'}">${esc(g.expiresAt ? g.expiresAt.slice(0, 10) : 'never')}</span></td>
      </tr>
    `).join('') : `<tr><td colspan="4" class="muted">None</td></tr>`;
    $('ktpFunnelList').innerHTML = (d.funnels || []).map((f) => `
      <div class="stack-item"><span class="mono">${esc(f.name)} → ${esc(f.path)}</span><span class="badge ${f.requireAuth ? 'ok' : 'warn'}">${f.requireAuth ? 'auth' : 'open'}</span></div>
    `).join('') || `<div class="muted">${t('无 Funnel 规则', 'No Funnel rules')}</div>`;
    $('ktpSshList').innerHTML = (d.sshTargets || []).map((n) => {
      const cmd = `ssh -o ProxyCommand="kwik ssh-proxy -server HOST:8787 -target ${n} -token TOKEN" user@local`;
      return `<div class="stack-item"><span class="mono">SSH: ${esc(n)}</span><button class="btn sm" data-copy="${esc(cmd)}" type="button">${t('复制命令', 'Copy SSH')}</button></div>`;
    }).join('') || `<div class="muted">${t('无 SSH 目标', 'No SSH targets')}</div>`;
    $('ktpSshList').querySelectorAll('[data-copy]').forEach((b) => {
      b.onclick = () => { navigator.clipboard?.writeText(b.dataset.copy); toast(t('已复制 ProxyCommand', 'ProxyCommand copied')); };
    });
  }

  function renderSandbox() {
    const q = ($('sbFilter').value || '').toLowerCase();
    const list = state.sbEvents.filter((e) => !q || `${e.target} ${e.reason}`.toLowerCase().includes(q));
    $('sbBody').innerHTML = list.length ? list.map((e) => `
      <tr>
        <td class="mono">${esc((e.time || '').slice(11, 19))}</td>
        <td><span class="badge ${e.allowed ? 'ok' : 'err'}">${e.allowed ? 'ALLOW' : 'DENY'}</span></td>
        <td class="mono">${esc(e.target)}</td>
        <td class="muted mono">${esc(e.reason || '—')}</td>
      </tr>
    `).join('') : `<tr><td colspan="4" class="muted">${t('暂无审计事件', 'No audit events')}</td></tr>`;
  }

  async function refreshConns() {
    if (state.demo) return renderConns();
    const d = await apiFetch('/connections');
    state.conns = d.connections || []; renderConns();
  }
  async function refreshReqs() {
    if (state.demo) return renderReqs();
    const d = await apiFetch('/requests?limit=80');
    state.reqs = d.requests || []; renderReqs();
  }
  async function refreshMetrics() {
    if (state.demo) return;
    $('metricsBox').textContent = await apiFetch('/metrics');
  }
  async function refreshKtp() {
    if (state.demo) return;
    renderKtp(await apiFetch('/ktp/status'));
  }
  async function refreshSandbox() {
    if (state.demo) return renderSandbox();
    const d = await apiFetch('/sandbox/audit?limit=100');
    state.sbEvents = d.events || []; renderSandbox();
  }

  /* ---------------- Profiles ---------------- */
  function loadProfiles() {
    try { return JSON.parse(localStorage.getItem('kwik_board_profiles') || '[]'); } catch (_) { return []; }
  }
  function saveProfiles(p) { localStorage.setItem('kwik_board_profiles', JSON.stringify(p)); }
  function renderProfiles() {
    const list = loadProfiles();
    $('profList').innerHTML = list.length ? list.map((p, i) => `
      <div class="stack-item">
        <div><strong>${esc(p.name)}</strong><div class="muted mono">${esc(p.url)}</div></div>
        <div class="row-actions">
          <button class="btn sm primary" data-use="${i}" type="button">${t('使用', 'Use')}</button>
          <button class="btn sm danger" data-del="${i}" type="button">×</button>
        </div>
      </div>
    `).join('') : `<div class="muted">${t('尚无保存的节点', 'No saved backends yet')}</div>`;
    $('profList').querySelectorAll('[data-use]').forEach((b) => {
      b.onclick = () => {
        const p = loadProfiles()[Number(b.dataset.use)];
        if (!p) return;
        $('inpApi').value = p.url; $('inpSecret').value = p.secret || '';
        $('modalProfiles').hidden = true; connect();
      };
    });
    $('profList').querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = () => {
        const arr = loadProfiles(); arr.splice(Number(b.dataset.del), 1); saveProfiles(arr); renderProfiles();
      };
    });
  }

  /* ---------------- Event Wiring ---------------- */
  $('inpApi').value = state.api;
  $('inpSecret').value = state.secret;
  $('btnConnect').onclick = connect;
  $('btnDemo').onclick = startDemo;
  $('btnRefreshMetrics').onclick = () => refreshMetrics().catch((e) => toast(e.message));
  $('btnRefreshReq').onclick = () => refreshReqs().catch((e) => toast(e.message));
  $('btnRefreshKtp').onclick = () => refreshKtp().catch((e) => toast(e.message));
  $('btnRefreshSb').onclick = () => refreshSandbox().catch((e) => toast(e.message));
  $('connFilter').oninput = renderConns;
  $('sbFilter').oninput = renderSandbox;

  $('btnKillAll').onclick = async () => {
    if (state.demo) { state.conns = []; renderConns(); return; }
    try { await apiFetch('/connections/kill', { method: 'POST', body: JSON.stringify({ id: 'all' }) }); refreshConns(); }
    catch (err) { toast(err.message); }
  };
  $('btnReloadRules').onclick = async () => {
    if (state.demo) { toast(t('演示模式：规则已模拟重载', 'Demo: rules reloaded')); return; }
    try {
      const r = await apiFetch('/reload', { method: 'POST', body: '{}' });
      toast(`Reloaded #${r.reload_count} (${r.duration_ms}ms)`);
      refreshMetrics().catch(() => {});
    } catch (err) { toast(err.message); }
  };
  $('btnToggleGateway').onclick = async () => {
    const next = !state.gatewayOn;
    if (state.demo) { state.gatewayOn = next; updateGatewayBtn(); return; }
    try {
      const r = await apiFetch('/gateway', { method: 'POST', body: JSON.stringify({ enabled: next }) });
      state.gatewayOn = Boolean(r.enabled); updateGatewayBtn();
    } catch (err) { toast(err.message); }
  };
  $('btnExplain').onclick = async () => {
    const host = $('expHost').value.trim(), port = Number($('expPort').value) || 443;
    if (state.demo) {
      $('expOut').textContent = JSON.stringify({ host, port, outbound: 'edge-jp', rule_index: 2, rule_summary: 'preset:openai' }, null, 2);
      return;
    }
    try { $('expOut').textContent = JSON.stringify(await apiFetch(`/explain?host=${encodeURIComponent(host)}&port=${port}`), null, 2); }
    catch (err) { $('expOut').textContent = err.message; }
  };
  $('btnNL').onclick = async () => {
    const intent = $('nlIntent').value.trim();
    if (state.demo) {
      $('nlOut').textContent = JSON.stringify({ domain_suffix: ['github.com'], outbound: 'direct' }, null, 2);
      return;
    }
    try {
      const r = await apiFetch('/nl-rule', { method: 'POST', body: JSON.stringify({ intent }) });
      $('nlOut').textContent = r.jsonc || JSON.stringify(r, null, 2);
    } catch (err) { $('nlOut').textContent = err.message; }
  };

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-' + btn.dataset.tab));
      if (btn.dataset.tab === 'overview') drawSpark();
    };
  });

  $('btnLang').onclick = () => {
    const next = lang() === 'zh' ? 'en' : 'zh';
    document.documentElement.setAttribute('data-lang', next);
    document.documentElement.lang = next === 'zh' ? 'zh-CN' : 'en';
    localStorage.setItem('kwik_board_lang', next);
    renderConns(); renderReqs(); renderSandbox();
  };
  $('btnTheme').onclick = () => {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    $('metaTheme').setAttribute('content', next === 'dark' ? '#0B0D12' : '#F7F6F2');
    localStorage.setItem('kwik_board_theme', next);
    drawSpark();
  };
  $('btnProfiles').onclick = () => { renderProfiles(); $('modalProfiles').hidden = false; };
  $('closeProfiles').onclick = () => { $('modalProfiles').hidden = true; };
  $('btnAddProf').onclick = () => {
    const name = $('profName').value.trim(), url = $('profUrl').value.trim(), secret = $('profSecret').value.trim();
    if (!name || !url) return;
    const arr = loadProfiles(); arr.push({ name, url, secret }); saveProfiles(arr);
    $('profName').value = ''; $('profUrl').value = ''; $('profSecret').value = '';
    renderProfiles();
  };

  /* Desktop Embedded Mode detection */
  fetch('/desktop/config', { method: 'GET' }).then(async (r) => {
    if (!r.ok) return;
    const meta = await r.json();
    state.desktopMode = true;
    $('btnDesktopCfg').hidden = false;
    if (meta.api_url) { $('inpApi').value = meta.api_url; state.api = meta.api_url; }
    $('cfgEditor').value = meta.content || '';
    connect();
  }).catch(() => {});

  $('btnDesktopCfg').onclick = async () => {
    try {
      const meta = await fetch('/desktop/config').then((r) => r.json());
      $('cfgEditor').value = meta.content || '';
      $('modalCfg').hidden = false;
    } catch (e) { toast(e.message); }
  };
  $('closeCfg').onclick = () => { $('modalCfg').hidden = true; };
  function setCfgDiag(msg, ok) {
    const el = $('cfgDiag');
    if (!el) return;
    el.textContent = msg || '';
    el.style.color = ok === true ? 'var(--ok, #10b981)' : ok === false ? 'var(--err, #ef4444)' : '';
  }
  $('btnFmtCfg').onclick = async () => {
    const raw = $('cfgEditor').value;
    try {
      const r = await apiFetch('/config/format', { method: 'POST', body: JSON.stringify({ content: raw }) });
      if (r && typeof r.content === 'string') {
        $('cfgEditor').value = r.content;
        setCfgDiag(t('已格式化 JSONC（保留注释）', 'Formatted JSONC (comments preserved)'), true);
      }
    } catch (e) {
      try {
        const parsed = JSON.parse(raw);
        $('cfgEditor').value = JSON.stringify(parsed, null, 2) + '\n';
        setCfgDiag(t('离线回退：已格式化 JSON', 'Offline fallback: formatted JSON'), true);
      } catch (je) {
        setCfgDiag((e && e.message) || je.message, false);
      }
    }
  };
  $('btnValCfg').onclick = async () => {
    const raw = $('cfgEditor').value;
    try {
      const r = await apiFetch('/config/validate', { method: 'POST', body: JSON.stringify({ content: raw }) });
      if (r && r.valid) {
        setCfgDiag(t('配置校验通过', 'Config valid'), true);
      } else {
        const loc = r && r.line ? `L${r.line}:C${r.column || 1} ` : '';
        setCfgDiag(`${loc}${(r && r.error) || 'invalid config'}`, false);
      }
    } catch (e) {
      try {
        JSON.parse(raw);
        setCfgDiag(t('离线回退：JSON 语法有效', 'Offline fallback: valid JSON syntax'), true);
      } catch (je) {
        setCfgDiag(je.message, false);
      }
    }
  };
  $('btnSaveCfg').onclick = async () => {
    try {
      const r = await fetch('/desktop/config', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: $('cfgEditor').value }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
      $('modalCfg').hidden = true;
      toast(t('配置已保存并热重载', 'Config saved & reloaded'));
    } catch (e) { toast(e.message); }
  };

  drawSpark();
})();
