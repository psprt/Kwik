(function () {
  'use strict';

  const API = 'http://127.0.0.1:10811';
  const Native = window.KwikNative || null;
  const $ = (id) => document.getElementById(id);
  const isZh = () => document.documentElement.getAttribute('data-lang') !== 'en';
  const t = (z, e) => (isZh() ? z : e);
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const fmtBytes = (n) => {
    n = Number(n) || 0;
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
  };

  const state = {
    page: 'home',
    vpnState: 'STOPPED',
    vpnError: '',
    mode: 'rule',
    modes: ['rule', 'global', 'direct'],
    health: null,
    trafficTab: 'active',
    paused: false,
    conns: [],
    reqs: [],
    mitmStatus: null,
    mitmCaptures: [],
    profiles: [],
    activeProfileId: 'default',
    editingProfileId: '',
    tx: new Array(40).fill(0),
    rx: new Array(40).fill(0),
    prevUp: 0,
    prevDown: 0,
    prevTs: 0,
  };

  let toastTimer = null;
  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = String(msg || '');
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2400);
  }

  function applyTheme(pref) {
    const p = pref || localStorage.getItem('km_theme') || 'system';
    localStorage.setItem('km_theme', p);
    const dark = p === 'dark' || (p === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    if (Native && Native.setStatusBarAppearance) Native.setStatusBarAppearance(dark);
    document.querySelectorAll('#themeSeg button').forEach((b) => b.classList.toggle('active', b.dataset.th === p));
    drawSpark();
  }

  function applyLang(lang) {
    const l = lang || localStorage.getItem('km_lang') || 'zh';
    localStorage.setItem('km_lang', l);
    document.documentElement.setAttribute('data-lang', l);
    document.documentElement.lang = l === 'zh' ? 'zh-CN' : 'en';
    document.querySelectorAll('#langSeg button').forEach((b) => b.classList.toggle('active', b.dataset.lg === l));
    renderVpnState();
    renderNodes();
    renderTraffic();
    renderProfiles();
    if ($('trafficSearch')) $('trafficSearch').placeholder = t('搜索域名 / 规则 / 节点…', 'Search host / rule / node…');
  }

  function switchPage(page) {
    state.page = page;
    document.querySelectorAll('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + page));
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.page === page));
    if (page === 'home') drawSpark();
    if (page === 'traffic') refreshTraffic();
    if (page === 'nodes') renderNodes();
    if (page === 'config') loadProfiles();
  }

  window.__kwikHandleBack = function () {
    const openSheet = document.querySelector('.sheet-bg.open');
    if (openSheet) { openSheet.classList.remove('open'); return true; }
    if (state.page !== 'home') { switchPage('home'); return true; }
    return false;
  };

  function openSheet(id) { $(id)?.classList.add('open'); }
  function closeSheet(id) { $(id)?.classList.remove('open'); }
  document.querySelectorAll('[data-close]').forEach((b) => {
    b.onclick = () => closeSheet(b.dataset.close);
  });
  document.querySelectorAll('.sheet-bg').forEach((bg) => {
    bg.onclick = (e) => { if (e.target === bg) bg.classList.remove('open'); };
  });

  function showInfo(title, obj) {
    $('infoTitle').textContent = title;
    $('infoPre').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    openSheet('sheetInfo');
  }

  function renderVpnState() {
    const st = state.vpnState || 'STOPPED';
    const btn = $('btnPower');
    const dot = $('chipDot');
    const hs = $('heroStatus');
    const sub = $('heroSub');
    if (btn) btn.setAttribute('data-state', st);
    if (dot) dot.className = 'chip-dot' + (st === 'RUNNING' ? ' on' : (st === 'CONNECTING' ? ' busy' : ''));
    if (hs) {
      if (st === 'RUNNING') hs.textContent = t('已连接', 'Connected');
      else if (st === 'CONNECTING') hs.textContent = t('连接中…', 'Connecting…');
      else if (st === 'ERROR') hs.textContent = t('启动失败', 'Start Failed');
      else hs.textContent = t('未连接', 'Disconnected');
    }
    if (sub) {
      if (st === 'RUNNING') sub.textContent = t('Kwik VPN 正在接管设备流量', 'Routing traffic via Kwik engine');
      else if (st === 'CONNECTING') sub.textContent = t('正在初始化内核与 TUN 接口…', 'Initializing engine & TUN…');
      else if (st === 'ERROR') sub.textContent = state.vpnError || t('请检查配置文件', 'Check configuration');
      else sub.textContent = t('点击上方按钮启动本地 VPN', 'Tap above to start Kwik VPN');
    }
  }

  window.__kwikOnVpnState = function (st, err) {
    state.vpnState = st || 'STOPPED';
    state.vpnError = err || '';
    renderVpnState();
    if (st === 'ERROR' && err) toast(err);
    if (st === 'RUNNING') setTimeout(pollHealth, 500);
  };

  function drawSpark() {
    const c = $('homeSpark');
    if (!c) return;
    const ctx = c.getContext('2d');
    const w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    const max = Math.max(1024, ...state.tx, ...state.rx);
    const draw = (arr, color) => {
      ctx.beginPath();
      ctx.strokeStyle = color;
      ctx.lineWidth = 3;
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 6 - (v / max) * (h - 14);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };
    draw(state.rx, '#0284C7');
    draw(state.tx, '#10B981');
  }

  function renderModes() {
    const seg = $('modeSeg');
    if (!seg) return;
    seg.innerHTML = '';
    const labels = {
      rule: t('规则', 'Rule'),
      global: t('全局', 'Global'),
      direct: t('直连', 'Direct'),
    };
    state.modes.forEach((m) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = labels[m.toLowerCase()] || m;
      b.className = m.toLowerCase() === state.mode.toLowerCase() ? 'active' : '';
      b.onclick = async () => {
        try {
          if (Native && Native.setOutboundMode) {
            const r = JSON.parse(Native.setOutboundMode(m));
            if (!r.ok) throw new Error(r.error);
          } else {
            await fetch(API + '/mode', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: m }) });
          }
          state.mode = m;
          renderModes();
          toast(`${t('已切换模式', 'Mode')}: ${b.textContent}`);
        } catch (err) { toast(err.message || String(err)); }
      };
      seg.appendChild(b);
    });
  }

  function renderNodes() {
    const box = $('nodesContainer');
    const empty = $('nodesEmpty');
    const groups = (state.health && Array.isArray(state.health.groups)) ? state.health.groups : [];
    const homeCard = $('homeActiveGroupCard');
    if (homeCard) {
      if (groups.length) {
        homeCard.style.display = 'block';
        $('homeGroupSummary').innerHTML = `<div class="row-between" style="margin-top:6px;"><strong>${esc(groups[0].tag)}</strong><span class="group-meta">${esc(groups[0].selected || '—')}</span></div>`;
      } else {
        homeCard.style.display = 'none';
      }
    }
    if (!box) return;
    if (!groups.length) {
      box.innerHTML = '';
      if (empty) empty.style.display = 'block';
      return;
    }
    if (empty) empty.style.display = 'none';
    box.innerHTML = '';
    groups.forEach((g) => {
      const card = document.createElement('div');
      card.className = 'card group-card';
      card.innerHTML = `<div class="group-head"><span class="group-name">${esc(g.tag)}</span><span class="group-meta">${esc(g.type)} · ${esc(g.selected || '—')}</span></div>`;
      const grid = document.createElement('div');
      grid.className = 'node-grid';
      (g.members || []).forEach((m) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'node-card' + (m === g.selected ? ' sel' : '');
        const delay = g.delays && g.delays[m];
        const dTxt = typeof delay === 'number' ? (delay > 0 ? delay + ' ms' : 'timeout') : '—';
        b.innerHTML = `<div class="node-name">${esc(m)}</div><div class="node-sub"><span>${esc(g.type)}</span><span>${dTxt}</span></div>`;
        b.onclick = () => {
          try {
            if (Native && Native.selectOutbound) {
              const r = JSON.parse(Native.selectOutbound(g.tag, m));
              if (!r.ok) throw new Error(r.error);
            }
            g.selected = m;
            renderNodes();
            toast(`${g.tag} → ${m}`);
          } catch (err) { toast(err.message || String(err)); }
        };
        grid.appendChild(b);
      });
      card.appendChild(grid);
      box.appendChild(card);
    });
  }

  async function pollHealth() {
    let h = null;
    try {
      if (Native && Native.getHealth) {
        h = JSON.parse(Native.getHealth());
      } else {
        const res = await fetch(API + '/health');
        h = await res.json();
      }
    } catch (_) {}
    if (!h || !h.ok) return;
    state.health = h;
    const now = Date.now();
    const up = Number(h.total_up_bytes) || 0;
    const down = Number(h.total_down_bytes) || 0;
    if (state.prevTs > 0 && now > state.prevTs) {
      const dt = (now - state.prevTs) / 1000;
      const rUp = Math.max(0, (up - state.prevUp) / dt);
      const rDown = Math.max(0, (down - state.prevDown) / dt);
      state.tx.push(rUp); state.tx.shift();
      state.rx.push(rDown); state.rx.shift();
      $('speedTx').textContent = fmtBytes(rUp) + '/s';
      $('speedRx').textContent = fmtBytes(rDown) + '/s';
    }
    state.prevUp = up; state.prevDown = down; state.prevTs = now;
    $('totalTx').textContent = fmtBytes(up);
    $('totalRx').textContent = fmtBytes(down);
    $('homeConns').textContent = String(h.active_connections || 0);
    $('homeUptime').textContent = `${h.uptime_sec || 0}s`;
    if (h.outbound_mode) state.mode = String(h.outbound_mode);
    if (Array.isArray(h.outbound_modes) && h.outbound_modes.length) state.modes = h.outbound_modes;
    renderModes();
    renderNodes();
    if (state.page === 'home') drawSpark();
    if ($('engineInfo')) {
      $('engineInfo').textContent = `Kwik ${h.version || ''} · up ${h.uptime_sec || 0}s · MITM ${h.mitm_enabled ? 'ON' : 'OFF'}`;
    }
  }

  async function refreshTraffic() {
    if (state.paused) return;
    try {
      if (state.trafficTab === 'active') {
        const r = await fetch(API + '/connections').then((x) => x.json());
        state.conns = (r && r.connections) || [];
      } else if (state.trafficTab === 'history') {
        const r = await fetch(API + '/requests?limit=80').then((x) => x.json());
        state.reqs = (r && r.requests) || [];
      } else if (state.trafficTab === 'mitm') {
        const [st, caps] = await Promise.all([
          fetch(API + '/mitm/status').then((x) => x.json()),
          fetch(API + '/mitm/captures?limit=80').then((x) => x.json()),
        ]);
        state.mitmStatus = st;
        state.mitmCaptures = (caps && caps.captures) || [];
      }
    } catch (_) {}
    renderTraffic();
  }

  function renderTraffic() {
    const list = $('trafficList');
    const mitmBar = $('mitmBar');
    if (!list) return;
    const q = ($('trafficSearch')?.value || '').trim().toLowerCase();
    mitmBar.style.display = state.trafficTab === 'mitm' ? 'block' : 'none';

    if (state.trafficTab === 'mitm') {
      const st = state.mitmStatus;
      $('mitmSub').textContent = st && st.configured
        ? `${st.enabled ? t('已启用', 'Enabled') : t('已暂停', 'Paused')} · ${st.captures_count || 0} ${t('条抓包', 'captures')}`
        : t('当前配置未启用 MITM', 'MITM not configured in active profile');
      $('btnToggleMitm').textContent = st && st.enabled ? t('暂停', 'Pause') : t('开启', 'Enable');
      const items = state.mitmCaptures.filter((c) => !q || `${c.method} ${c.url} ${c.host} ${c.rule_name}`.toLowerCase().includes(q));
      list.innerHTML = items.length ? items.map((c, idx) => `
        <div class="conn-card" data-cap="${idx}">
          <div class="conn-host">${esc(c.method)} ${esc(c.url)}</div>
          <div class="conn-meta">
            <span class="badge ${c.status >= 400 ? 'bad' : 'ok'}">${c.status}</span>
            ${c.rewritten ? `<span class="badge acc">${t('已重写', 'Rewritten')}</span>` : ''}
            <span>${c.duration_ms || 0}ms</span>
            ${c.rule_name ? `<span>${esc(c.rule_name)}</span>` : ''}
          </div>
        </div>
      `).join('') : `<div class="empty-box"><div class="empty-sub">${t('暂无抓包记录', 'No MITM captures yet')}</div></div>`;
      list.querySelectorAll('[data-cap]').forEach((el) => {
        el.onclick = () => showInfo('MITM Capture', items[Number(el.dataset.cap)]);
      });
      return;
    }

    const src = state.trafficTab === 'active' ? state.conns : state.reqs;
    const filtered = src.filter((c) => !q || `${c.host} ${c.outbound} ${c.rule_summary}`.toLowerCase().includes(q));
    list.innerHTML = filtered.length ? filtered.map((c, idx) => `
      <div class="conn-card" data-idx="${idx}">
        <div class="conn-host">${esc(c.host)}:${esc(c.port)}</div>
        <div class="conn-meta">
          <span class="badge acc">${esc(c.outbound || '—')}</span>
          <span class="badge">${esc(c.network || 'tcp')}</span>
          <span>↑ ${fmtBytes(c.up_bytes)} · ↓ ${fmtBytes(c.down_bytes)}</span>
          ${c.rule_summary ? `<span>${esc(c.rule_summary)}</span>` : ''}
        </div>
      </div>
    `).join('') : `<div class="empty-box"><div class="empty-sub">${t('暂无流量记录', 'No traffic records')}</div></div>`;
    list.querySelectorAll('[data-idx]').forEach((el) => {
      el.onclick = () => showInfo('Connection Detail', filtered[Number(el.dataset.idx)]);
    });
  }

  function loadProfiles() {
    if (Native && Native.listProfiles) {
      const res = JSON.parse(Native.listProfiles());
      state.profiles = res.profiles || [];
      state.activeProfileId = res.activeId || 'default';
    } else if (!state.profiles.length) {
      state.profiles = [{ id: 'default', name: 'Default', config: '{\n  "mode": "client",\n  "api_listen": "127.0.0.1:10811"\n}' }];
    }
    renderProfiles();
  }

  function activeProfile() {
    return state.profiles.find((p) => p.id === state.activeProfileId) || state.profiles[0] || { id: 'default', name: 'Default', config: '{}' };
  }

  function renderProfiles() {
    const ap = activeProfile();
    if ($('activeProfName')) $('activeProfName').textContent = ap.name || 'Default';
    const list = $('profList');
    if (!list) return;
    list.innerHTML = '';
    state.profiles.forEach((p) => {
      const row = document.createElement('div');
      row.className = 'prof-item' + (p.id === state.activeProfileId ? ' active' : '');
      row.innerHTML = `
        <div style="min-width:0;flex:1;">
          <div style="font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(p.name)}</div>
          <div class="muted mono">${esc(p.id)}</div>
        </div>
        <div class="row-gap">
          <button type="button" class="pill-ghost" data-edit>${t('编辑', 'Edit')}</button>
          <button type="button" class="pill-ghost danger" data-del>×</button>
        </div>
      `;
      row.onclick = (e) => {
        if (e.target.closest('button')) return;
        state.activeProfileId = p.id;
        if (Native && Native.setActiveProfile) Native.setActiveProfile(p.id);
        renderProfiles();
        toast(`${t('已切换配置', 'Active')}: ${p.name}`);
      };
      row.querySelector('[data-edit]').onclick = () => {
        state.editingProfileId = p.id;
        $('inpProfName').value = p.name;
        $('inpJsonc').value = p.config || '{}';
        openSheet('sheetEditor');
      };
      row.querySelector('[data-del]').onclick = () => {
        if (!Native || !Native.deleteProfile) return;
        const r = JSON.parse(Native.deleteProfile(p.id));
        if (!r.ok) { toast(r.error); return; }
        loadProfiles();
      };
      list.appendChild(row);
    });
  }

  function stripJsonc(src) {
    let out = '';
    let inStr = false;
    let esc = false;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      const next = src[i + 1];
      if (inStr) {
        out += ch;
        if (esc) { esc = false; }
        else if (ch === '\\') { esc = true; }
        else if (ch === '"') { inStr = false; }
        continue;
      }
      if (ch === '"') { inStr = true; out += ch; continue; }
      if (ch === '/' && next === '/') {
        while (i < src.length && src[i] !== '\n') i++;
        out += '\n';
        continue;
      }
      if (ch === '/' && next === '*') {
        i += 2;
        while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
        i++;
        continue;
      }
      out += ch;
    }
    return out;
  }

  async function importNodeUri(raw) {
    const uri = String(raw || '').trim();
    if (!uri) { toast(t('请输入节点 URI', 'Enter a node URI')); return; }
    try {
      let outbound;
      if (Native && Native.importUri) {
        const r = JSON.parse(Native.importUri(uri));
        if (!r.ok) throw new Error(r.error);
        outbound = r.outbound;
      } else {
        throw new Error('Requires Android runtime');
      }
      const ap = activeProfile();
      const cfg = JSON.parse(stripJsonc(ap.config || '{}'));
      cfg.outbounds = Array.isArray(cfg.outbounds) ? cfg.outbounds : [];
      const tag = outbound.tag || ('node-' + (cfg.outbounds.length + 1));
      outbound.tag = tag;
      cfg.outbounds.push(outbound);
      const grp = cfg.outbounds.find((o) => o.type === 'selector');
      if (grp) {
        grp.outbounds = Array.isArray(grp.outbounds) ? grp.outbounds : [];
        if (!grp.outbounds.includes(tag)) grp.outbounds.push(tag);
      }
      const nextJson = JSON.stringify(cfg, null, 2);
      Native.saveProfile(ap.id, ap.name, nextJson);
      loadProfiles();
      closeSheet('sheetImport');
      $('inpUri').value = '';
      toast(`${t('已导入节点', 'Imported')}: ${tag}`);
    } catch (err) {
      toast(err.message || String(err));
    }
  }

  // Event wiring
  document.querySelectorAll('.tab-btn').forEach((b) => { b.onclick = () => switchPage(b.dataset.page); });
  $('btnProfileChip').onclick = () => switchPage('config');
  $('btnGoNodes').onclick = () => switchPage('nodes');
  $('btnLang').onclick = () => applyLang(isZh() ? 'en' : 'zh');
  $('btnTheme').onclick = () => applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  document.querySelectorAll('#themeSeg button').forEach((b) => { b.onclick = () => applyTheme(b.dataset.th); });
  document.querySelectorAll('#langSeg button').forEach((b) => { b.onclick = () => applyLang(b.dataset.lg); });

  $('btnPower').onclick = () => {
    if (state.vpnState === 'RUNNING' || state.vpnState === 'CONNECTING') {
      if (Native && Native.stopVpn) Native.stopVpn();
      else { state.vpnState = 'STOPPED'; renderVpnState(); }
    } else {
      const ap = activeProfile();
      const bypass = $('chkBypassLan') ? $('chkBypassLan').checked : true;
      if (Native && Native.startVpn) Native.startVpn(ap.config, bypass);
      else { state.vpnState = 'RUNNING'; renderVpnState(); }
    }
  };

  $('qaTest').onclick = async () => {
    if (state.vpnState !== 'RUNNING') { toast(t('请先启动 VPN', 'Start VPN first')); return; }
    try {
      const r = await fetch(API + '/probe').then((x) => x.json());
      showInfo(t('延迟测速结果', 'Latency Probe'), r);
    } catch (err) { toast(err.message); }
  };
  $('qaReload').onclick = () => {
    if (Native && Native.reloadRules) {
      const r = JSON.parse(Native.reloadRules());
      toast(r.ok ? t('规则已热重载', 'Rules reloaded') : r.error);
    }
  };
  $('qaDoctor').onclick = () => {
    if (Native && Native.runDoctor) {
      showInfo(t('网络诊断', 'Doctor'), JSON.parse(Native.runDoctor('cloudflare.com', 443)));
    }
  };
  $('qaImport').onclick = () => {
    if (Native && Native.readClipboard) {
      const txt = Native.readClipboard() || '';
      $('inpUri').value = txt;
    }
    openSheet('sheetImport');
  };
  $('btnOpenImport').onclick = () => openSheet('sheetImport');
  $('btnPasteUri').onclick = () => {
    if (Native && Native.readClipboard) $('inpUri').value = Native.readClipboard() || '';
  };
  $('btnDoImport').onclick = () => importNodeUri($('inpUri').value);

  document.querySelectorAll('#trafficSeg button').forEach((b) => {
    b.onclick = () => {
      state.trafficTab = b.dataset.ttab;
      document.querySelectorAll('#trafficSeg button').forEach((x) => x.classList.toggle('active', x === b));
      refreshTraffic();
    };
  });
  $('trafficSearch').oninput = renderTraffic;
  $('btnTrafficPause').onclick = () => {
    state.paused = !state.paused;
    $('btnTrafficPause').textContent = state.paused ? t('继续', 'Resume') : t('暂停', 'Pause');
  };
  $('btnKillAll').onclick = async () => {
    try {
      await fetch(API + '/connections/kill', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'all' }) });
      refreshTraffic();
      toast(t('已断开全部连接', 'All connections killed'));
    } catch (_) {}
  };
  $('btnToggleMitm').onclick = async () => {
    const next = !(state.mitmStatus && state.mitmStatus.enabled);
    try {
      await fetch(API + '/mitm/toggle', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: next }) });
      refreshTraffic();
    } catch (err) { toast(err.message); }
  };
  const doExportCA = () => {
    if (Native && Native.exportMitmCA) {
      const r = JSON.parse(Native.exportMitmCA());
      toast(r.ok ? t('已导出 kwik-ca.crt 到下载目录', 'Saved kwik-ca.crt to Downloads') : r.error);
    }
  };
  $('btnExportCA').onclick = doExportCA;
  $('btnSettingsExportCA').onclick = doExportCA;

  $('btnNewProf').onclick = () => {
    state.editingProfileId = '';
    $('inpProfName').value = 'Profile ' + (state.profiles.length + 1);
    $('inpJsonc').value = activeProfile().config || '{}';
    openSheet('sheetEditor');
  };
  $('btnFmtCfg').onclick = () => {
    if (!Native || !Native.formatConfig) return;
    const r = JSON.parse(Native.formatConfig($('inpJsonc').value));
    if (r.ok) { $('inpJsonc').value = r.config; toast(t('已格式化', 'Formatted')); }
    else toast(r.error);
  };
  $('btnValCfg').onclick = () => {
    if (!Native || !Native.validateConfig) return;
    const r = JSON.parse(Native.validateConfig($('inpJsonc').value));
    toast(r.ok ? t('配置校验通过', 'Valid configuration') : r.error);
  };
  $('btnSaveCfg').onclick = () => {
    const name = $('inpProfName').value.trim() || 'Profile';
    const jsonc = $('inpJsonc').value;
    if (Native && Native.validateConfig) {
      const vr = JSON.parse(Native.validateConfig(jsonc));
      if (!vr.ok) { toast(vr.error); return; }
    }
    if (Native && Native.saveProfile) {
      Native.saveProfile(state.editingProfileId || '', name, jsonc);
      loadProfiles();
    }
    closeSheet('sheetEditor');
    toast(t('配置已保存', 'Profile saved'));
  };
  $('chkBypassLan').onchange = () => {
    if (Native && Native.setBypassLan) Native.setBypassLan($('chkBypassLan').checked);
  };

  // Init
  loadProfiles();
  if (Native && Native.getBypassLan) $('chkBypassLan').checked = Native.getBypassLan();
  applyTheme();
  applyLang();
  renderModes();
  if (Native && Native.getVpnState) {
    const vs = JSON.parse(Native.getVpnState());
    state.vpnState = vs.state || 'STOPPED';
    state.vpnError = vs.error || '';
  }
  renderVpnState();
  setInterval(() => {
    pollHealth();
    if (state.page === 'traffic') refreshTraffic();
  }, 1500);
})();
