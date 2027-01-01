(function () {
  'use strict';

  var API = 'http://127.0.0.1:10811';
  var Native = window.KwikNative || null;
  var $ = function (id) { return document.getElementById(id); };
  var isZh = function () { return document.documentElement.getAttribute('data-lang') !== 'en'; };
  var t = function (z, e) { return isZh() ? z : e; };
  var esc = function (s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  };
  var fmtBytes = function (n) {
    n = Number(n) || 0;
    var u = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
  };

  function storeGet(key, defVal) {
    try {
      if (Native && Native.getPref) {
        var nv = Native.getPref(key, '');
        if (nv) return nv;
      }
    } catch (_) {}
    try {
      var lv = localStorage.getItem(key);
      if (lv !== null && lv !== undefined && lv !== '') return lv;
    } catch (_) {}
    return defVal;
  }

  function storeSet(key, val) {
    var s = String(val);
    try {
      if (Native && Native.setPref) Native.setPref(key, s);
    } catch (_) {}
    try {
      localStorage.setItem(key, s);
    } catch (_) {}
  }

  var STARTER_CONFIG = [
    '{',
    '  "mode": "client",',
    '  "api_listen": "127.0.0.1:10811",',
    '  "dns": {',
    '    "fakeip_enabled": true',
    '  },',
    '  "inbounds": [',
    '    {',
    '      "tag": "mixed-in",',
    '      "type": "mixed",',
    '      "listen": "127.0.0.1:10810"',
    '    }',
    '  ],',
    '  "outbounds": [',
    '    { "tag": "direct", "type": "direct" },',
    '    { "tag": "block", "type": "block" },',
    '    {',
    '      "tag": "proxy",',
    '      "type": "selector",',
    '      "outbounds": ["direct", "block"],',
    '      "default": "direct"',
    '    }',
    '  ],',
    '  "route": {',
    '    "rules": [],',
    '    "final": "proxy"',
    '  }',
    '}'
  ].join('\n');

  var state = {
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

  var toastTimer = null;
  function toast(msg) {
    var el = $('toast');
    if (!el) return;
    el.textContent = String(msg || '');
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove('show'); }, 2600);
  }

  window.onerror = function (msg) {
    toast('UI Error: ' + String(msg || 'unknown'));
    return false;
  };
  window.addEventListener('unhandledrejection', function (e) {
    var r = e && e.reason ? (e.reason.message || String(e.reason)) : 'Promise rejected';
    toast('Error: ' + r);
  });

  // Async clipboard bridge (never blocks UI thread)
  var clipCallbacks = {};
  var clipSeq = 0;
  window.__kwikOnClipboard = function (reqId, text) {
    var cb = clipCallbacks[reqId];
    if (cb) {
      delete clipCallbacks[reqId];
      cb(typeof text === 'string' ? text : '');
    }
  };
  function requestClipboard(cb) {
    if (Native && Native.requestClipboard) {
      var id = 'c' + (++clipSeq);
      clipCallbacks[id] = cb;
      try {
        Native.requestClipboard(id);
      } catch (e) {
        delete clipCallbacks[id];
        cb('');
      }
      setTimeout(function () {
        if (clipCallbacks[id]) {
          delete clipCallbacks[id];
          cb('');
        }
      }, 1500);
      return;
    }
    if (navigator.clipboard && navigator.clipboard.readText) {
      navigator.clipboard.readText().then(function (txt) { cb(txt || ''); }, function () { cb(''); });
      return;
    }
    cb('');
  }

  function stripExt(name) {
    return String(name || '').replace(/\.(jsonc|json|txt)$/i, '').trim() || 'Imported';
  }

  function uniqueProfileName(base) {
    var name = base;
    var i = 2;
    while (state.profiles.some(function (p) { return p.name === name; })) {
      name = base + ' ' + (i++);
    }
    return name;
  }

  // Native file picker callback
  window.__kwikOnPickedFile = function (name, content, err) {
    if (err) {
      toast(t('读取文件失败: ', 'File read failed: ') + err);
      return;
    }
    if (!content) {
      toast(t('文件内容为空', 'Selected file is empty'));
      return;
    }
    var editorEl = $('sheetEditor');
    if (editorEl && editorEl.classList.contains('open')) {
      var nameInp = $('inpProfName');
      if (nameInp && (!nameInp.value.trim() || /^Profile \d+$/.test(nameInp.value.trim()))) {
        nameInp.value = stripExt(name);
      }
      $('inpJsonc').value = content;
      toast(t('已载入文件: ', 'Loaded: ') + name);
      return;
    }
    // Validate & save as a new active profile
    var trimmed = content.trim();
    if (trimmed.charAt(0) === '{') {
      if (Native && Native.validateConfig) {
        try {
          var vr = JSON.parse(Native.validateConfig(content));
          if (!vr.ok) {
            toast(vr.error || t('配置校验失败', 'Invalid config'));
            return;
          }
        } catch (e) {
          toast(e.message || String(e));
          return;
        }
      }
      var profName = uniqueProfileName(stripExt(name));
      if (Native && Native.saveProfile) {
        try {
          var sr = JSON.parse(Native.saveProfile('', profName, content));
          if (!sr.ok) { toast(sr.error || 'Save failed'); return; }
          state.activeProfileId = sr.id;
        } catch (e) {
          toast(e.message || String(e));
          return;
        }
      } else {
        var newId = 'f_' + Date.now();
        state.profiles.push({ id: newId, name: profName, config: content });
        state.activeProfileId = newId;
      }
      loadProfiles();
      renderNodes();
      closeSheet('sheetImport');
      toast(t('已导入配置: ', 'Imported: ') + profName);
      return;
    }
    // Otherwise treat file content as URIs / Base64 subscription
    importInput(content);
  };

  function applyTheme(pref) {
    var p = pref || storeGet('km_theme', 'system');
    storeSet('km_theme', p);
    var prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    var dark = p === 'dark' || (p === 'system' && prefersDark);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    if (Native && Native.setStatusBarAppearance) {
      try { Native.setStatusBarAppearance(dark); } catch (_) {}
    }
    var btns = document.querySelectorAll('#themeSeg button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('active', btns[i].getAttribute('data-th') === p);
    }
    drawSpark();
  }

  function applyLang(lang) {
    var l = lang || storeGet('km_lang', 'zh');
    storeSet('km_lang', l);
    document.documentElement.setAttribute('data-lang', l);
    document.documentElement.lang = l === 'zh' ? 'zh-CN' : 'en';
    var btns = document.querySelectorAll('#langSeg button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('active', btns[i].getAttribute('data-lg') === l);
    }
    renderVpnState();
    renderModes();
    renderNodes();
    renderTraffic();
    renderProfiles();
    var sInp = $('trafficSearch');
    if (sInp) sInp.placeholder = t('搜索域名 / 规则 / 节点…', 'Search host / rule / node…');
    var pInp = $('inpProfName');
    if (pInp) pInp.placeholder = t('配置名称', 'Profile name');
    var uInp = $('inpUri');
    if (uInp) {
      uInp.placeholder = t(
        '粘贴节点 URI（支持多行/Base64）或完整 JSONC 配置\nss:// | hy2:// | tuic:// | anytls:// | vless:// | kpp:// | ktp:// | { ... }',
        'Paste node URI (multi-line/Base64) or full JSONC config\nss:// | hy2:// | tuic:// | anytls:// | vless:// | kpp:// | ktp:// | { ... }'
      );
    }
  }

  function switchPage(page) {
    state.page = page;
    var pages = document.querySelectorAll('.page');
    for (var i = 0; i < pages.length; i++) {
      pages[i].classList.toggle('active', pages[i].id === 'page-' + page);
    }
    var tabs = document.querySelectorAll('.tab-btn');
    for (var j = 0; j < tabs.length; j++) {
      tabs[j].classList.toggle('active', tabs[j].getAttribute('data-page') === page);
    }
    if (page === 'home') drawSpark();
    if (page === 'traffic') refreshTraffic();
    if (page === 'nodes') renderNodes();
    if (page === 'config') loadProfiles();
  }

  window.__kwikHandleBack = function () {
    var openSheetEl = document.querySelector('.sheet-bg.open');
    if (openSheetEl) { openSheetEl.classList.remove('open'); return true; }
    if (state.page !== 'home') { switchPage('home'); return true; }
    return false;
  };

  function openSheet(id) {
    var el = $(id);
    if (el) el.classList.add('open');
  }
  function closeSheet(id) {
    var el = $(id);
    if (el) el.classList.remove('open');
  }
  var closeBtns = document.querySelectorAll('[data-close]');
  for (var ci = 0; ci < closeBtns.length; ci++) {
    (function (b) {
      b.onclick = function () { closeSheet(b.getAttribute('data-close')); };
    })(closeBtns[ci]);
  }
  var sheetBgs = document.querySelectorAll('.sheet-bg');
  for (var si = 0; si < sheetBgs.length; si++) {
    (function (bg) {
      bg.onclick = function (e) { if (e.target === bg) bg.classList.remove('open'); };
    })(sheetBgs[si]);
  }

  function showInfo(title, obj) {
    $('infoTitle').textContent = title;
    $('infoPre').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    openSheet('sheetInfo');
  }

  function renderVpnState() {
    var st = state.vpnState || 'STOPPED';
    var btn = $('btnPower');
    var dot = $('chipDot');
    var hs = $('heroStatus');
    var sub = $('heroSub');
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
    var c = $('homeSpark');
    if (!c) return;
    var ctx = c.getContext('2d');
    if (!ctx) return;
    var w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    var max = 1024;
    for (var m = 0; m < state.tx.length; m++) {
      if (state.tx[m] > max) max = state.tx[m];
      if (state.rx[m] > max) max = state.rx[m];
    }
    var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    var drawLine = function (arr, color) {
      ctx.beginPath();
      ctx.strokeStyle = color;
      ctx.lineWidth = 3;
      ctx.lineJoin = 'round';
      for (var i = 0; i < arr.length; i++) {
        var x = (i / (arr.length - 1)) * w;
        var y = h - 6 - (arr[i] / max) * (h - 14);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke();
    };
    drawLine(state.rx, isDark ? '#38BDF8' : '#0284C7');
    drawLine(state.tx, '#10B981');
  }

  function renderModes() {
    var seg = $('modeSeg');
    if (!seg) return;
    seg.innerHTML = '';
    var labels = {
      rule: t('规则', 'Rule'),
      global: t('全局', 'Global'),
      direct: t('直连', 'Direct'),
    };
    state.modes.forEach(function (m) {
      var b = document.createElement('button');
      b.type = 'button';
      b.textContent = labels[String(m).toLowerCase()] || m;
      b.className = String(m).toLowerCase() === String(state.mode).toLowerCase() ? 'active' : '';
      b.onclick = function () {
        if (state.vpnState !== 'RUNNING') {
          state.mode = m;
          renderModes();
          toast(t('已选择模式（启动 VPN 后生效）: ', 'Selected mode (start VPN to apply): ') + b.textContent);
          return;
        }
        try {
          if (Native && Native.setOutboundMode) {
            var r = JSON.parse(Native.setOutboundMode(m));
            if (!r.ok) throw new Error(r.error);
            state.mode = m;
            renderModes();
            toast(t('已切换模式: ', 'Mode: ') + b.textContent);
          } else {
            fetch(API + '/mode', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: m }),
            }).then(function () {
              state.mode = m;
              renderModes();
              toast(t('已切换模式: ', 'Mode: ') + b.textContent);
            }, function (err) { toast(err.message || String(err)); });
          }
        } catch (err) { toast(err.message || String(err)); }
      };
      seg.appendChild(b);
    });
  }

  function stripJsonc(src) {
    var out = '';
    var inStr = false;
    var escaped = false;
    for (var i = 0; i < src.length; i++) {
      var ch = src[i];
      var next = src[i + 1];
      if (inStr) {
        out += ch;
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') inStr = false;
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

  function stripTrailingCommas(src) {
    var out = '';
    var inStr = false;
    var escaped = false;
    for (var i = 0; i < src.length; i++) {
      var ch = src[i];
      if (inStr) {
        out += ch;
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') { inStr = true; out += ch; continue; }
      if (ch === ',') {
        var j = i + 1;
        while (j < src.length && (src[j] === ' ' || src[j] === '\t' || src[j] === '\r' || src[j] === '\n')) j++;
        if (src[j] === '}' || src[j] === ']') continue;
      }
      out += ch;
    }
    return out;
  }

  function parseJsoncLoose(src) {
    var clean = stripTrailingCommas(stripJsonc(String(src || '{}')));
    return JSON.parse(clean);
  }

  function buildOfflineGroups() {
    var ap = activeProfile();
    if (!ap || !ap.config) return [];
    var cfg;
    try { cfg = parseJsoncLoose(ap.config); } catch (_) { return []; }
    if (!cfg || !Array.isArray(cfg.outbounds)) return [];
    var typeMap = {};
    cfg.outbounds.forEach(function (o) {
      if (o && o.tag) typeMap[o.tag] = o.type || 'proxy';
    });
    var groups = [];
    cfg.outbounds.forEach(function (o) {
      if (!o || !o.tag) return;
      if (o.type === 'selector' || o.type === 'urltest' || o.type === 'fallback' || o.type === 'smart' || o.type === 'load-balance' || o.type === 'loadbalance') {
        groups.push({
          tag: o.tag,
          type: o.type,
          active: o.default || (Array.isArray(o.outbounds) && o.outbounds[0]) || '',
          members: Array.isArray(o.outbounds) ? o.outbounds : [],
          delays: {},
          types: typeMap,
        });
      }
    });
    if (!groups.length) {
      var nodes = cfg.outbounds.filter(function (o) {
        return o && o.tag && o.type !== 'direct' && o.type !== 'block';
      });
      if (nodes.length) {
        groups.push({
          tag: 'outbounds',
          type: 'list',
          selected: nodes[0].tag,
          members: nodes.map(function (o) { return o.tag; }),
          delays: {},
          types: typeMap,
        });
      }
    }
    return groups;
  }

  function normalizeGroup(g) {
    var activeTag = g.active || g.selected || '';
    var rawMembers = Array.isArray(g.members) ? g.members : [];
    var members = rawMembers.map(function (m) {
      if (typeof m === 'string') {
        var d = g.delays && typeof g.delays[m] === 'number' ? g.delays[m] : 0;
        return { tag: m, healthy: true, latency_ms: d, type: (g.types && g.types[m]) || g.type };
      }
      return {
        tag: m.tag || '',
        healthy: m.healthy !== false,
        latency_ms: typeof m.latency_ms === 'number' ? m.latency_ms : 0,
        score: typeof m.score === 'number' ? m.score : 0,
        type: (g.types && g.types[m.tag]) || g.type,
      };
    });
    return { tag: g.tag, type: g.type, active: activeTag, members: members };
  }

  function renderNodes() {
    var box = $('nodesContainer');
    var empty = $('nodesEmpty');
    var banner = $('nodesPreviewBanner');
    var liveGroups = (state.health && Array.isArray(state.health.groups) && state.health.groups.length)
      ? state.health.groups
      : null;
    var isPreview = !liveGroups;
    var groups = (liveGroups || buildOfflineGroups()).map(normalizeGroup);

    var homeCard = $('homeActiveGroupCard');
    if (homeCard) {
      if (groups.length) {
        homeCard.style.display = 'block';
        $('homeGroupSummary').innerHTML =
          '<div class="row-between" style="margin-top:6px;">' +
          '<strong>' + esc(groups[0].tag) + '</strong>' +
          '<span class="group-meta">' + esc(groups[0].active || '—') + '</span>' +
          '</div>';
      } else {
        homeCard.style.display = 'none';
      }
    }
    if (banner) banner.style.display = (isPreview && groups.length) ? 'block' : 'none';
    if (!box) return;
    if (!groups.length) {
      box.innerHTML = '';
      if (empty) empty.style.display = 'block';
      return;
    }
    if (empty) empty.style.display = 'none';
    box.innerHTML = '';
    groups.forEach(function (g) {
      var card = document.createElement('div');
      card.className = 'card group-card';
      var head = document.createElement('div');
      head.className = 'group-head';
      head.innerHTML =
        '<span class="group-name">' + esc(g.tag) + '</span>' +
        '<div class="row-gap">' +
        '<span class="group-meta">' + esc(g.type) + ' · ' + esc(g.active || '—') + '</span>' +
        (!isPreview ? '<button type="button" class="pill-ghost sm" data-probe-grp>' + t('测速', 'Test') + '</button>' : '') +
        '</div>';
      if (!isPreview) {
        head.querySelector('[data-probe-grp]').onclick = function () {
          toast(t('正在测速 ', 'Probing ') + g.tag + '…');
          fetch(API + '/group/' + encodeURIComponent(g.tag) + '/delay').then(function (r) { return r.json(); }).then(function () {
            pollHealth();
            toast(t('测速完成', 'Probe done'));
          }, function () {
            toast(t('测速失败', 'Probe failed'));
          });
        };
      }
      card.appendChild(head);

      var grid = document.createElement('div');
      grid.className = 'node-grid';
      var members = g.members.slice();
      if (state.sortNodesByDelay) {
        members.sort(function (a, b) {
          var la = a.latency_ms > 0 ? a.latency_ms : 999999;
          var lb = b.latency_ms > 0 ? b.latency_ms : 999999;
          return la - lb;
        });
      }
      members.forEach(function (m) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'node-card' + (m.tag === g.active ? ' sel' : '');
        var dTxt = isPreview ? t('设为默认', 'default') : (!m.healthy ? 'err' : (m.latency_ms > 0 ? m.latency_ms + ' ms' : '—'));
        var dColor = '';
        if (!isPreview) {
          if (!m.healthy) dColor = 'color:var(--danger);';
          else if (m.latency_ms > 0 && m.latency_ms < 150) dColor = 'color:var(--ok);';
          else if (m.latency_ms >= 150 && m.latency_ms < 350) dColor = 'color:var(--warn);';
          else if (m.latency_ms >= 350) dColor = 'color:var(--danger);';
        }
        b.innerHTML =
          '<div class="node-name">' + esc(m.tag) + '</div>' +
          '<div class="node-sub"><span>' + esc(m.type) + '</span><span style="' + dColor + '">' + esc(dTxt) + '</span></div>';
        b.onclick = function () {
          if (isPreview) {
            try {
              var ap = activeProfile();
              var cfg = parseJsoncLoose(ap.config || STARTER_CONFIG);
              if (Array.isArray(cfg.outbounds)) {
                cfg.outbounds.forEach(function (o) {
                  if (o && o.tag === g.tag) o.default = m.tag;
                });
                var nextJson = JSON.stringify(cfg, null, 2);
                if (Native && Native.saveProfile) Native.saveProfile(ap.id, ap.name, nextJson);
                else ap.config = nextJson;
                loadProfiles();
                renderNodes();
                toast(g.tag + ' → ' + m.tag + ' (' + t('已存为默认', 'default saved') + ')');
              }
            } catch (err) { toast(err.message || String(err)); }
            return;
          }
          try {
            if (Native && Native.selectOutbound) {
              var r = JSON.parse(Native.selectOutbound(g.tag, m.tag));
              if (!r.ok) throw new Error(r.error);
            } else {
              fetch(API + '/proxies/' + encodeURIComponent(g.tag), {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: m.tag }),
              });
            }
            pollHealth();
            toast(g.tag + ' → ' + m.tag);
          } catch (err) { toast(err.message || String(err)); }
        };
        grid.appendChild(b);
      });
      card.appendChild(grid);
      box.appendChild(card);
    });
  }

  function pollHealth() {
    var handle = function (h) {
      if (!h || !h.ok) return;
      state.health = h;
      var now = Date.now();
      var up = Number(h.total_up_bytes) || 0;
      var down = Number(h.total_down_bytes) || 0;
      if (state.prevTs > 0 && now > state.prevTs) {
        var dt = (now - state.prevTs) / 1000;
        var rUp = Math.max(0, (up - state.prevUp) / dt);
        var rDown = Math.max(0, (down - state.prevDown) / dt);
        state.tx.push(rUp); state.tx.shift();
        state.rx.push(rDown); state.rx.shift();
        $('speedTx').textContent = fmtBytes(rUp) + '/s';
        $('speedRx').textContent = fmtBytes(rDown) + '/s';
      }
      state.prevUp = up; state.prevDown = down; state.prevTs = now;
      $('totalTx').textContent = fmtBytes(up);
      $('totalRx').textContent = fmtBytes(down);
      $('homeConns').textContent = String(h.active_connections || 0);
      $('homeUptime').textContent = (h.uptime_sec || 0) + 's';
      if (h.outbound_mode) state.mode = String(h.outbound_mode);
      if (Array.isArray(h.outbound_modes) && h.outbound_modes.length) state.modes = h.outbound_modes;
      renderModes();
      renderNodes();
      if (state.page === 'home') drawSpark();
      var info = $('engineInfo');
      if (info) {
        info.textContent = 'Kwik ' + (h.version || '') + ' · up ' + (h.uptime_sec || 0) + 's · MITM ' + (h.mitm_enabled ? 'ON' : 'OFF');
      }
    };
    try {
      if (Native && Native.getHealth) {
        handle(JSON.parse(Native.getHealth()));
        return;
      }
    } catch (_) {}
    if (state.vpnState === 'RUNNING') {
      fetch(API + '/health').then(function (r) { return r.json(); }).then(handle, function () {});
    }
  }

  function refreshTraffic() {
    if (state.paused || state.vpnState !== 'RUNNING') {
      renderTraffic();
      return;
    }
    if (state.trafficTab === 'active') {
      fetch(API + '/connections').then(function (x) { return x.json(); }).then(function (r) {
        state.conns = (r && r.connections) || [];
        renderTraffic();
      }, function () { renderTraffic(); });
    } else if (state.trafficTab === 'history') {
      fetch(API + '/requests?limit=80').then(function (x) { return x.json(); }).then(function (r) {
        state.reqs = (r && r.requests) || [];
        renderTraffic();
      }, function () { renderTraffic(); });
    } else if (state.trafficTab === 'mitm') {
      Promise.all([
        fetch(API + '/mitm/status').then(function (x) { return x.json(); }),
        fetch(API + '/mitm/captures?limit=80').then(function (x) { return x.json(); }),
      ]).then(function (arr) {
        state.mitmStatus = arr[0];
        state.mitmCaptures = (arr[1] && arr[1].captures) || [];
        renderTraffic();
      }, function () { renderTraffic(); });
    }
  }

  function renderTraffic() {
    var list = $('trafficList');
    var mitmBar = $('mitmBar');
    if (!list) return;
    var sInp = $('trafficSearch');
    var q = (sInp ? sInp.value : '').trim().toLowerCase();
    mitmBar.style.display = state.trafficTab === 'mitm' ? 'block' : 'none';

    if (state.trafficTab === 'mitm') {
      var st = state.mitmStatus;
      $('mitmSub').textContent = (st && st.configured)
        ? ((st.enabled ? t('已启用', 'Enabled') : t('已暂停', 'Paused')) + ' · ' + (st.captures_count || 0) + ' ' + t('条抓包', 'captures'))
        : t('当前配置未启用 MITM', 'MITM not configured in active profile');
      $('btnToggleMitm').textContent = (st && st.enabled) ? t('暂停', 'Pause') : t('开启', 'Enable');
      var items = state.mitmCaptures.filter(function (c) {
        return !q || (c.method + ' ' + c.url + ' ' + c.host + ' ' + c.rule_name).toLowerCase().indexOf(q) >= 0;
      });
      list.innerHTML = items.length ? items.map(function (c, idx) {
        return '<div class="conn-card" data-cap="' + idx + '">' +
          '<div class="conn-host">' + esc(c.method) + ' ' + esc(c.url) + '</div>' +
          '<div class="conn-meta">' +
          '<span class="badge ' + (c.status >= 400 ? 'bad' : 'ok') + '">' + esc(c.status) + '</span>' +
          (c.rewritten ? '<span class="badge acc">' + t('已重写', 'Rewritten') + '</span>' : '') +
          '<span>' + (c.duration_ms || 0) + 'ms</span>' +
          (c.rule_name ? '<span>' + esc(c.rule_name) + '</span>' : '') +
          '</div></div>';
      }).join('') : '<div class="empty-box"><div class="empty-sub">' + t('暂无抓包记录', 'No MITM captures yet') + '</div></div>';
      var capEls = list.querySelectorAll('[data-cap]');
      for (var ci = 0; ci < capEls.length; ci++) {
        (function (el) {
          el.onclick = function () { showInfo('MITM Capture', items[Number(el.getAttribute('data-cap'))]); };
        })(capEls[ci]);
      }
      return;
    }

    var src = state.trafficTab === 'active' ? state.conns : state.reqs;
    var filtered = src.filter(function (c) {
      return !q || (c.host + ' ' + c.outbound + ' ' + c.rule_summary).toLowerCase().indexOf(q) >= 0;
    });
    list.innerHTML = filtered.length ? filtered.map(function (c, idx) {
      return '<div class="conn-card" data-idx="' + idx + '">' +
        '<div class="conn-host">' + esc(c.host) + ':' + esc(c.port) + '</div>' +
        '<div class="conn-meta">' +
        '<span class="badge acc">' + esc(c.outbound || '—') + '</span>' +
        '<span class="badge">' + esc(c.network || 'tcp') + '</span>' +
        '<span>↑ ' + fmtBytes(c.up_bytes) + ' · ↓ ' + fmtBytes(c.down_bytes) + '</span>' +
        (c.rule_summary ? '<span>' + esc(c.rule_summary) + '</span>' : '') +
        '</div></div>';
    }).join('') : '<div class="empty-box"><div class="empty-sub">' + t('暂无流量记录', 'No traffic records') + '</div></div>';
    var idxEls = list.querySelectorAll('[data-idx]');
    for (var ii = 0; ii < idxEls.length; ii++) {
      (function (el) {
        el.onclick = function () { showInfo('Connection Detail', filtered[Number(el.getAttribute('data-idx'))]); };
      })(idxEls[ii]);
    }
  }

  function loadProfiles() {
    try {
      if (Native && Native.listProfiles) {
        var res = JSON.parse(Native.listProfiles());
        state.profiles = Array.isArray(res.profiles) ? res.profiles : [];
        state.activeProfileId = res.activeId || 'default';
      } else if (!state.profiles.length) {
        state.profiles = [{ id: 'default', name: 'Default', config: STARTER_CONFIG }];
      }
    } catch (e) {
      if (!state.profiles.length) {
        state.profiles = [{ id: 'default', name: 'Default', config: STARTER_CONFIG }];
      }
    }
    renderProfiles();
  }

  function activeProfile() {
    for (var i = 0; i < state.profiles.length; i++) {
      if (state.profiles[i].id === state.activeProfileId) return state.profiles[i];
    }
    return state.profiles[0] || { id: 'default', name: 'Default', config: STARTER_CONFIG };
  }

  function renderProfiles() {
    var ap = activeProfile();
    if ($('activeProfName')) $('activeProfName').textContent = ap.name || 'Default';
    var list = $('profList');
    if (!list) return;
    list.innerHTML = '';
    state.profiles.forEach(function (p) {
      var row = document.createElement('div');
      row.className = 'prof-item' + (p.id === state.activeProfileId ? ' active' : '');
      row.innerHTML =
        '<div class="prof-info">' +
        '<div class="prof-name">' + esc(p.name) + '</div>' +
        '<div class="prof-id">' + esc(p.id) + '</div>' +
        '</div>' +
        '<div class="row-gap">' +
        '<button type="button" class="pill-ghost sm" data-edit>' + t('编辑', 'Edit') + '</button>' +
        '<button type="button" class="icon-btn-circle danger" data-del aria-label="Delete">' +
        '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>' +
        '</button>' +
        '</div>';
      row.onclick = function (e) {
        if (e.target && e.target.closest && e.target.closest('button')) return;
        state.activeProfileId = p.id;
        if (Native && Native.setActiveProfile) {
          try { Native.setActiveProfile(p.id); } catch (_) {}
        }
        renderProfiles();
        renderNodes();
        toast(t('已切换配置: ', 'Active: ') + p.name);
      };
      row.querySelector('[data-edit]').onclick = function () {
        state.editingProfileId = p.id;
        $('inpProfName').value = p.name;
        $('inpJsonc').value = p.config || STARTER_CONFIG;
        openSheet('sheetEditor');
      };
      row.querySelector('[data-del]').onclick = function () {
        if (!Native || !Native.deleteProfile) {
          if (state.profiles.length <= 1) { toast(t('不能删除最后一个配置', 'Cannot delete last profile')); return; }
          state.profiles = state.profiles.filter(function (x) { return x.id !== p.id; });
          if (state.activeProfileId === p.id) state.activeProfileId = state.profiles[0].id;
          renderProfiles();
          renderNodes();
          toast(t('已删除配置', 'Deleted'));
          return;
        }
        try {
          var r = JSON.parse(Native.deleteProfile(p.id));
          if (!r.ok) { toast(r.error || t('不能删除最后一个配置', 'Cannot delete last profile')); return; }
          loadProfiles();
          renderNodes();
          toast(t('已删除配置', 'Deleted'));
        } catch (err) { toast(err.message || String(err)); }
      };
      list.appendChild(row);
    });
  }

  function decodeMaybeBase64(text) {
    if (text.indexOf('://') >= 0) return text;
    var compact = text.replace(/\s+/g, '');
    if (compact.length < 12 || !/^[A-Za-z0-9+/=_-]+$/.test(compact)) return text;
    try {
      var norm = compact.replace(/-/g, '+').replace(/_/g, '/');
      while (norm.length % 4) norm += '=';
      var decoded = atob(norm);
      if (decoded.indexOf('://') >= 0) return decoded;
    } catch (_) {}
    return text;
  }

  function importInput(raw) {
    var input = String(raw || '').trim();
    if (!input) {
      toast(t('请输入节点 URI 或 JSONC 配置', 'Enter a node URI or JSONC config'));
      return;
    }

    // Case 1: Full JSON / JSONC config
    if (input.charAt(0) === '{') {
      try {
        if (Native && Native.validateConfig) {
          var vr = JSON.parse(Native.validateConfig(input));
          if (!vr.ok) throw new Error(vr.error || 'Invalid config');
        } else {
          parseJsoncLoose(input);
        }
        var profName = uniqueProfileName('Imported');
        if (Native && Native.saveProfile) {
          var sr = JSON.parse(Native.saveProfile('', profName, input));
          if (!sr.ok) throw new Error(sr.error || 'Save failed');
          state.activeProfileId = sr.id;
        } else {
          var id = 'imp_' + Date.now();
          state.profiles.push({ id: id, name: profName, config: input });
          state.activeProfileId = id;
        }
        loadProfiles();
        renderNodes();
        closeSheet('sheetImport');
        $('inpUri').value = '';
        toast(t('已导入完整配置并设为当前配置', 'Imported config & activated'));
      } catch (err) {
        toast(err.message || String(err));
      }
      return;
    }

    // Case 2: Single / multi-line node URIs (or Base64 URI list)
    var expanded = decodeMaybeBase64(input);
    var lines = expanded.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(function (s) { return s.length > 0 && s.indexOf('://') > 0; });
    if (!lines.length) {
      toast(t('未识别到有效 URI 或 JSONC 配置', 'No valid URI or JSONC config found'));
      return;
    }
    if (!Native || !Native.importUri) {
      toast(t('请在 Android 客户端中导入节点 URI', 'Node URI import requires Android runtime'));
      return;
    }

    try {
      var ap = activeProfile();
      var cfg = parseJsoncLoose(ap.config || STARTER_CONFIG);
      cfg.outbounds = Array.isArray(cfg.outbounds) ? cfg.outbounds : [];
      var existing = {};
      cfg.outbounds.forEach(function (o) { if (o && o.tag) existing[o.tag] = true; });
      var grp = null;
      for (var gi = 0; gi < cfg.outbounds.length; gi++) {
        if (cfg.outbounds[gi] && cfg.outbounds[gi].type === 'selector') { grp = cfg.outbounds[gi]; break; }
      }
      if (grp && !Array.isArray(grp.outbounds)) grp.outbounds = [];

      var added = 0;
      var lastErr = '';
      lines.forEach(function (line) {
        try {
          var r = JSON.parse(Native.importUri(line));
          if (!r.ok || !r.outbound) { lastErr = r.error || 'invalid URI'; return; }
          var ob = r.outbound;
          var baseTag = ob.tag || ('node-' + (cfg.outbounds.length + 1));
          var tag = baseTag;
          var n = 2;
          while (existing[tag]) tag = baseTag + '-' + (n++);
          ob.tag = tag;
          existing[tag] = true;
          cfg.outbounds.push(ob);
          if (grp && grp.outbounds.indexOf(tag) < 0) grp.outbounds.push(tag);
          added++;
        } catch (e) {
          lastErr = e.message || String(e);
        }
      });

      if (!added) {
        toast(lastErr || t('节点解析失败', 'Failed to parse URI'));
        return;
      }

      var nextJson = JSON.stringify(cfg, null, 2);
      Native.saveProfile(ap.id, ap.name, nextJson);
      loadProfiles();
      renderNodes();
      closeSheet('sheetImport');
      $('inpUri').value = '';
      toast(t('已导入 ' + added + ' 个节点', 'Imported ' + added + ' node(s)'));
    } catch (err) {
      toast(err.message || String(err));
    }
  }

  function triggerPickFile() {
    if (Native && Native.pickConfigFile) {
      Native.pickConfigFile();
    } else {
      toast(t('请在 Android 客户端中选择本地文件', 'File picker requires Android runtime'));
    }
  }

  // Event wiring
  var tabBtns = document.querySelectorAll('.tab-btn');
  for (var ti = 0; ti < tabBtns.length; ti++) {
    (function (b) {
      b.onclick = function () { switchPage(b.getAttribute('data-page')); };
    })(tabBtns[ti]);
  }
  $('btnProfileChip').onclick = function () { switchPage('config'); };
  $('btnGoNodes').onclick = function () { switchPage('nodes'); };
  $('btnLang').onclick = function () { applyLang(isZh() ? 'en' : 'zh'); };
  $('btnTheme').onclick = function () {
    applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  };
  var thBtns = document.querySelectorAll('#themeSeg button');
  for (var thi = 0; thi < thBtns.length; thi++) {
    (function (b) {
      b.onclick = function () { applyTheme(b.getAttribute('data-th')); };
    })(thBtns[thi]);
  }
  var lgBtns = document.querySelectorAll('#langSeg button');
  for (var lgi = 0; lgi < lgBtns.length; lgi++) {
    (function (b) {
      b.onclick = function () { applyLang(b.getAttribute('data-lg')); };
    })(lgBtns[lgi]);
  }

  $('btnPower').onclick = function () {
    if (state.vpnState === 'RUNNING' || state.vpnState === 'CONNECTING') {
      if (Native && Native.stopVpn) Native.stopVpn();
      else { state.vpnState = 'STOPPED'; renderVpnState(); }
    } else {
      var ap = activeProfile();
      var bypass = $('chkBypassLan') ? $('chkBypassLan').checked : true;
      if (Native && Native.startVpn) Native.startVpn(ap.config, bypass);
      else { state.vpnState = 'RUNNING'; renderVpnState(); }
    }
  };

  $('qaTest').onclick = function () {
    if (state.vpnState !== 'RUNNING') { toast(t('请先启动 VPN', 'Start VPN first')); return; }
    fetch(API + '/probe').then(function (x) { return x.json(); }).then(function (r) {
      showInfo(t('延迟测速结果', 'Latency Probe'), r);
    }, function (err) { toast(err.message || String(err)); });
  };
  $('qaReload').onclick = function () {
    if (state.vpnState !== 'RUNNING') { toast(t('请先启动 VPN', 'Start VPN first')); return; }
    if (Native && Native.reloadRules) {
      try {
        var r = JSON.parse(Native.reloadRules());
        toast(r.ok ? t('规则已热重载', 'Rules reloaded') : (r.error || 'Reload failed'));
      } catch (err) { toast(err.message || String(err)); }
    }
  };
  $('qaDoctor').onclick = function () {
    if (state.vpnState !== 'RUNNING') { toast(t('请先启动 VPN', 'Start VPN first')); return; }
    if (Native && Native.runDoctor) {
      try {
        showInfo(t('网络诊断', 'Doctor'), JSON.parse(Native.runDoctor('cloudflare.com', 443)));
      } catch (err) { toast(err.message || String(err)); }
    }
  };
  $('qaImport').onclick = function () {
    openSheet('sheetImport');
    requestClipboard(function (txt) {
      if (txt && txt.trim()) {
        $('inpUri').value = txt;
        toast(t('已粘贴剪贴板内容', 'Pasted from clipboard'));
      } else {
        toast(t('剪贴板为空，可手动粘贴或选文件', 'Clipboard empty — paste or pick a file'));
      }
    });
  };
  $('btnOpenImport').onclick = function () { openSheet('sheetImport'); };
  $('btnPasteUri').onclick = function () {
    requestClipboard(function (txt) {
      if (txt && txt.trim()) {
        $('inpUri').value = txt;
        toast(t('已粘贴剪贴板内容', 'Pasted from clipboard'));
      } else {
        toast(t('剪贴板为空', 'Clipboard is empty'));
      }
    });
  };
  $('btnPickFileImport').onclick = triggerPickFile;
  $('btnPickFileConfig').onclick = triggerPickFile;
  $('btnEditorPickFile').onclick = triggerPickFile;
  $('btnDoImport').onclick = function () { importInput($('inpUri').value); };

  var trBtns = document.querySelectorAll('#trafficSeg button');
  for (var tri = 0; tri < trBtns.length; tri++) {
    (function (b) {
      b.onclick = function () {
        state.trafficTab = b.getAttribute('data-ttab');
        for (var k = 0; k < trBtns.length; k++) {
          trBtns[k].classList.toggle('active', trBtns[k] === b);
        }
        refreshTraffic();
      };
    })(trBtns[tri]);
  }
  $('trafficSearch').oninput = renderTraffic;
  $('btnTrafficPause').onclick = function () {
    state.paused = !state.paused;
    $('btnTrafficPause').textContent = state.paused ? t('继续', 'Resume') : t('暂停', 'Pause');
  };
  $('btnKillAll').onclick = function () {
    if (state.vpnState !== 'RUNNING') { toast(t('VPN 未运行', 'VPN not running')); return; }
    fetch(API + '/connections/kill', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'all' }),
    }).then(function () {
      refreshTraffic();
      toast(t('已断开全部连接', 'All connections killed'));
    }, function (err) { toast(err.message || String(err)); });
  };
  $('btnToggleMitm').onclick = function () {
    if (state.vpnState !== 'RUNNING') { toast(t('请先启动 VPN', 'Start VPN first')); return; }
    var next = !(state.mitmStatus && state.mitmStatus.enabled);
    fetch(API + '/mitm/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: next }),
    }).then(function () { refreshTraffic(); }, function (err) { toast(err.message || String(err)); });
  };
  var doExportCA = function () {
    if (Native && Native.exportMitmCA) {
      try {
        var r = JSON.parse(Native.exportMitmCA());
        toast(r.ok ? t('已导出 kwik-ca.crt 到下载目录', 'Saved kwik-ca.crt to Downloads') : (r.error || 'Export failed'));
      } catch (err) { toast(err.message || String(err)); }
    } else {
      toast(t('请在 Android 客户端中导出 CA', 'Requires Android runtime'));
    }
  };
  $('btnExportCA').onclick = doExportCA;
  $('btnSettingsExportCA').onclick = doExportCA;

  $('btnNewProf').onclick = function () {
    state.editingProfileId = '';
    $('inpProfName').value = uniqueProfileName('Profile ' + (state.profiles.length + 1));
    $('inpJsonc').value = STARTER_CONFIG;
    openSheet('sheetEditor');
  };
  $('btnEditorPaste').onclick = function () {
    requestClipboard(function (txt) {
      if (txt && txt.trim()) {
        $('inpJsonc').value = txt;
        toast(t('已粘贴剪贴板内容', 'Pasted from clipboard'));
      } else {
        toast(t('剪贴板为空', 'Clipboard is empty'));
      }
    });
  };
  $('btnFmtCfg').onclick = function () {
    if (Native && Native.formatConfig) {
      try {
        var r = JSON.parse(Native.formatConfig($('inpJsonc').value));
        if (r.ok) { $('inpJsonc').value = r.config; toast(t('已格式化', 'Formatted')); }
        else toast(r.error || 'Format error');
      } catch (err) { toast(err.message || String(err)); }
      return;
    }
    try {
      $('inpJsonc').value = JSON.stringify(parseJsoncLoose($('inpJsonc').value), null, 2);
      toast(t('已格式化', 'Formatted'));
    } catch (err) { toast(err.message || String(err)); }
  };
  $('btnValCfg').onclick = function () {
    if (Native && Native.validateConfig) {
      try {
        var r = JSON.parse(Native.validateConfig($('inpJsonc').value));
        toast(r.ok ? t('配置校验通过', 'Valid configuration') : (r.error || 'Invalid'));
      } catch (err) { toast(err.message || String(err)); }
      return;
    }
    try {
      parseJsoncLoose($('inpJsonc').value);
      toast(t('JSONC 语法正确', 'Valid JSONC syntax'));
    } catch (err) { toast(err.message || String(err)); }
  };
  $('btnSaveCfg').onclick = function () {
    var name = $('inpProfName').value.trim() || 'Profile';
    var jsonc = $('inpJsonc').value;
    if (Native && Native.validateConfig) {
      try {
        var vr = JSON.parse(Native.validateConfig(jsonc));
        if (!vr.ok) { toast(vr.error || t('配置校验失败', 'Invalid config')); return; }
      } catch (err) { toast(err.message || String(err)); return; }
    } else {
      try { parseJsoncLoose(jsonc); } catch (err) { toast(err.message || String(err)); return; }
    }
    if (Native && Native.saveProfile) {
      try {
        var sr = JSON.parse(Native.saveProfile(state.editingProfileId || '', name, jsonc));
        if (!sr.ok) { toast(sr.error || 'Save failed'); return; }
        state.activeProfileId = sr.id;
        loadProfiles();
      } catch (err) { toast(err.message || String(err)); return; }
    } else {
      if (state.editingProfileId) {
        state.profiles.forEach(function (p) {
          if (p.id === state.editingProfileId) { p.name = name; p.config = jsonc; }
        });
      } else {
        var nid = 'p_' + Date.now();
        state.profiles.push({ id: nid, name: name, config: jsonc });
        state.activeProfileId = nid;
      }
      renderProfiles();
    }
    renderNodes();
    closeSheet('sheetEditor');
    toast(state.vpnState === 'RUNNING'
      ? t('配置已保存，重启 VPN 后生效', 'Saved — restart VPN to apply')
      : t('配置已保存', 'Profile saved'));
  };
  $('chkBypassLan').onchange = function () {
    if (Native && Native.setBypassLan) {
      try { Native.setBypassLan($('chkBypassLan').checked); } catch (_) {}
    }
  };

  // Init
  loadProfiles();
  if (Native && Native.getBypassLan) {
    try { $('chkBypassLan').checked = Native.getBypassLan(); } catch (_) {}
  }
  applyTheme();
  applyLang();
  if (Native && Native.getVpnState) {
    try {
      var vs = JSON.parse(Native.getVpnState());
      state.vpnState = vs.state || 'STOPPED';
      state.vpnError = vs.error || '';
    } catch (_) {}
  }
  renderVpnState();
  setInterval(function () {
    if (state.vpnState === 'RUNNING') {
      pollHealth();
      if (state.page === 'traffic') refreshTraffic();
    }
  }, 1500);
})();
