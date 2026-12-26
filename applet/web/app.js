(function () {
  'use strict';

  var sdk = window.ZTEPlusSDK || null;

  var state = {
    status: null,
    loaded: false,
    tab: 'cert',
    clearFlags: {},
    pollTimer: null,
    logsTimer: null,
    clearArmedUntil: 0
  };

  var SECRETS = [
    { key: 'cloudflare_token', input: 'in-cf-token', hint: 'hint-cloudflare_token', setField: 'cloudflare_token_set', hintField: 'cloudflare_token_hint', label: 'API Token' },
    { key: 'ali_access_secret', input: 'in-ali-secret', hint: 'hint-ali_access_secret', setField: 'ali_access_secret_set', hintField: 'ali_access_secret_hint', label: 'AccessKey Secret' },
    { key: 'dnspod_secret_key', input: 'in-dnspod-key', hint: 'hint-dnspod_secret_key', setField: 'dnspod_secret_key_set', hintField: 'dnspod_secret_key_hint', label: 'SecretKey' },
    { key: 'basic_auth_pass', input: 'in-basic-pass', hint: 'hint-basic_auth_pass', setField: 'basic_auth_pass_set', hintField: 'basic_auth_pass_hint', label: '密码' }
  ];

  function el(id) {
    return document.getElementById(id);
  }

  function rawVal(id) {
    var e = el(id);
    return e ? String(e.value == null ? '' : e.value) : '';
  }

  function val(id) {
    return rawVal(id).trim();
  }

  function intVal(id, fallback) {
    var n = parseInt(val(id), 10);
    return isNaN(n) ? fallback : n;
  }

  function lines(id) {
    return val(id).split(/[\s,]+/).map(function (s) {
      return s.trim();
    }).filter(function (s) {
      return s.length > 0;
    });
  }

  function pad2(n) {
    return n < 10 ? '0' + n : '' + n;
  }

  function fmtTime(iso) {
    if (!iso) return '-';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' +
      pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtClock(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso || '');
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function apiRequest(relPath, opts) {
    // Always omit the leading slash so ZTEPlusSDK routes to THIS plugin's own API.
    var clean = String(relPath || '').replace(/^\/+/, '');
    if (sdk && typeof sdk.api === 'function') {
      return sdk.api(clean, opts);
    }
    return fetch(clean, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      var isJSON = (res.headers.get('content-type') || '').indexOf('json') >= 0;
      return (isJSON ? res.json() : res.text()).then(function (data) {
        if (!res.ok) {
          throw new Error((data && (data.message || data.error)) || ('HTTP ' + res.status));
        }
        return data;
      });
    });
  }

  function setMsg(node, text, kind) {
    if (!node) return;
    node.textContent = text || '';
    node.className = 'muted' + (kind === 'ok' ? ' hg-msg-ok' : kind === 'error' ? ' hg-msg-err' : '');
  }

  function syncHeight() {
    if (sdk && typeof sdk.syncHeight === 'function') sdk.syncHeight();
  }

  function toast(message, tone) {
    var msg = String(message || '').trim();
    if (!msg) return;
    if (sdk && typeof sdk.toast === 'function') {
      sdk.toast(msg, tone || 'ok');
      return;
    }
    showNotice(msg, tone === 'warn' || tone === 'error' ? 'amber' : 'blue');
  }

  function showNotice(text, tone) {
    var area = el('banner-area');
    if (!area) return;
    var div = document.createElement('div');
    div.className = 'hint ' + (tone === 'red' ? 'red' : tone === 'amber' ? 'amber' : 'blue');
    div.textContent = text;
    area.appendChild(div);
    setTimeout(function () {
      if (div.parentNode) div.parentNode.removeChild(div);
    }, 6000);
  }

  /* ---------- rendering ---------- */

  function collectBanners(st) {
    var out = [];
    var c = st.cert || {};
    var cfg = st.config || {};
    var ls = st.listen || {};

    if (st.issuing) {
      out.push({ tone: 'blue', text: '正在申请 / 续期证书… DNS 验证通常需要 10–60 秒，页面会自动刷新进度。' });
    }
    if (st.last_error && !st.issuing) {
      out.push({ tone: 'red', text: '最近一次证书申请失败：' + st.last_error + (st.last_attempt ? '（' + fmtTime(st.last_attempt) + '）' : '') });
    }
    if (c.present && !c.valid) {
      out.push({ tone: 'red', text: '当前证书已过期，请立即重新申请或导入手动证书，否则浏览器会拦截 HTTPS 访问。' });
    }
    if (c.present && c.valid && c.covers_domains === false && (c.missing_domains || []).length) {
      out.push({ tone: 'amber', text: '当前证书未覆盖以下已配置域名：' + c.missing_domains.join('、') + '。请重新申请证书，或从域名列表中移除它们。' });
    }
    if (c.present && c.is_staging) {
      out.push({ tone: 'amber', text: '当前证书由 Let\'s Encrypt 测试环境签发，浏览器不会信任。正式使用请在「申请与续期」中切换为生产环境并重新申请。' });
    }
    if (ls.https_listen_error) {
      out.push({ tone: 'red', text: ls.https_listen_error });
    } else if (c.present && !ls.https_active && !st.issuing) {
      out.push({ tone: 'amber', text: '证书已就绪，但 HTTPS 服务尚未启动，请稍候片刻或点击「刷新状态」重试。' });
    }
    if (ls.http_listen_error) {
      out.push({ tone: 'amber', text: ls.http_listen_error });
    }
    if (cfg.cert_mode === 'acme' && !c.present && !st.issuing && (st.acme_issues || []).length) {
      out.push({ tone: 'blue', text: '尚未申请证书。请在「申请与续期」中完成：' + st.acme_issues.join('；') + '。' });
    }
    return out;
  }

  function renderBanners(st) {
    var area = el('banner-area');
    if (!area) return;
    area.textContent = '';
    collectBanners(st).forEach(function (b) {
      var div = document.createElement('div');
      div.className = 'hint ' + b.tone;
      div.textContent = b.text;
      area.appendChild(div);
    });
  }

  function renderMetrics(st) {
    var c = st.cert || {};
    var cfg = st.config || {};
    var ls = st.listen || {};

    el('m-cert-state').textContent = !c.present ? '未配置' : (c.valid ? '有效' : '已过期');
    el('m-days').textContent = c.present ? (c.days_left + ' 天') : '—';
    el('m-listen').textContent = ls.https_active ? ('监听 :' + ls.https_port) : (ls.https_listen_error ? '监听失败' : (c.present ? '启动中' : '未启动'));
    el('m-domains').textContent = c.present ? ((c.dns_names || []).length + ' 个') : '—';
    el('m-renew').textContent = (cfg.cert_mode === 'acme' && cfg.auto_renew) ? ('已开启 · 提前 ' + cfg.renew_days + ' 天') : '未开启';
    el('hg-version').textContent = 'v' + (st.version || '1.0.0');
  }

  function renderCert(st) {
    var c = st.cert || {};
    var detail = el('cert-detail');
    var empty = el('cert-empty');

    if (!c.present) {
      empty.hidden = false;
      detail.hidden = true;
    } else {
      empty.hidden = true;
      detail.hidden = false;

      var stateEl = el('c-state');
      if (c.valid) {
        stateEl.textContent = '有效';
        stateEl.className = 'badge green';
      } else {
        var notBefore = c.not_before ? new Date(c.not_before) : null;
        var pending = notBefore && !isNaN(notBefore.getTime()) && notBefore.getTime() > Date.now();
        stateEl.textContent = pending ? '尚未生效' : '已过期';
        stateEl.className = 'badge red';
      }

      var src = c.source === 'acme'
        ? ('ACME 自动签发' + (c.is_staging ? '（测试环境）' : '（Let\'s Encrypt）'))
        : '手动导入';
      el('c-source').textContent = src;

      var issuer = c.issuer_org || '';
      if (c.issuer) issuer = issuer ? (issuer + ' · ' + c.issuer) : c.issuer;
      el('c-issuer').textContent = issuer || '-';
      el('c-subject').textContent = c.subject || '-';
      el('c-sans').textContent = (c.dns_names && c.dns_names.length) ? c.dns_names.join(', ') : '-';
      el('c-notbefore').textContent = fmtTime(c.not_before);
      el('c-notafter').textContent = fmtTime(c.not_after);
      el('c-days').textContent = c.days_left + ' 天';
      el('c-keytype').textContent = c.key_type || '-';
      el('c-serial').textContent = c.serial || '-';
      el('c-updated').textContent = fmtTime(c.updated_at);

      var showDir = c.source === 'acme' && !!c.acme_directory;
      el('row-directory').hidden = !showDir;
      el('c-directory').textContent = showDir ? c.acme_directory : '';

      var missing = c.missing_domains || [];
      var missEl = el('cert-missing');
      if (missing.length) {
        missEl.hidden = false;
        missEl.textContent = '当前证书未覆盖以下已配置域名：' + missing.join('、') + '。请重新申请证书，或从域名列表中移除它们。';
      } else {
        missEl.hidden = true;
      }
      var stagEl = el('cert-staging');
      stagEl.hidden = !c.is_staging;
      stagEl.textContent = c.is_staging ? '此证书由测试环境签发，浏览器不会信任。正式使用请切换为生产环境并重新申请。' : '';
    }

    var issueBtns = [el('btn-issue-top'), el('btn-issue')];
    issueBtns.forEach(function (b) {
      if (!b) return;
      b.disabled = !!st.issuing;
      b.textContent = st.issuing ? '申请中…' : '立即申请 / 续期证书';
    });
    var clearBtn = el('btn-clear-cert');
    if (clearBtn && !state.clearArmedUntil) clearBtn.disabled = !c.present;
  }

  function renderAcmeHints(st) {
    var issues = st.acme_issues || [];
    var box = el('acme-issues');
    if (!box) return;
    if (issues.length && st.config && st.config.cert_mode === 'acme') {
      box.hidden = false;
      box.textContent = '申请前还需：' + issues.join('；') + '。';
    } else {
      box.hidden = true;
    }
  }

  function renderStatus(st) {
    renderBanners(st);
    renderMetrics(st);
    renderCert(st);
    renderAcmeHints(st);
    syncHeight();
  }

  /* ---------- form ---------- */

  function updateProviderVisibility() {
    var provider = val('in-dns-provider') || 'cloudflare';
    var blocks = document.querySelectorAll('.hg-provider');
    for (var i = 0; i < blocks.length; i++) {
      blocks[i].hidden = blocks[i].getAttribute('data-provider') !== provider;
    }
  }

  function updateEnvVisibility() {
    var env = val('in-acme-env');
    el('row-acme-dir').hidden = env !== 'custom';
  }

  function setRadio(name, value) {
    var radios = document.querySelectorAll('input[name="' + name + '"]');
    for (var i = 0; i < radios.length; i++) {
      radios[i].checked = radios[i].value === value;
    }
  }

  function getRadio(name) {
    var radios = document.querySelectorAll('input[name="' + name + '"]');
    for (var i = 0; i < radios.length; i++) {
      if (radios[i].checked) return radios[i].value;
    }
    return '';
  }

  function populateForm(cfg) {
    if (!cfg) return;
    setRadio('cert-mode', cfg.cert_mode === 'manual' ? 'manual' : 'acme');
    el('in-domains').value = (cfg.domains || []).join('\n');
    el('in-acme-env').value = cfg.acme_env || 'production';
    el('in-acme-dir').value = cfg.acme_directory || '';
    el('in-acme-email').value = cfg.acme_email || '';
    el('in-renew-days').value = cfg.renew_days || 30;
    el('in-auto-renew').checked = !!cfg.auto_renew;
    el('in-dns-provider').value = cfg.dns_provider || 'cloudflare';

    el('in-cf-zone').value = cfg.cloudflare_zone || '';
    el('in-cf-zoneid').value = cfg.cloudflare_zone_id || '';
    el('in-ali-ak').value = cfg.ali_access_key || '';
    el('in-ali-zone').value = cfg.ali_zone || '';
    el('in-dnspod-sid').value = cfg.dnspod_secret_id || '';
    el('in-dnspod-zone').value = cfg.dnspod_zone || '';

    el('in-https-port').value = cfg.https_port || 443;
    el('in-http-port').value = (cfg.http_redirect_port === undefined || cfg.http_redirect_port === null) ? 0 : cfg.http_redirect_port;
    el('in-upstream').value = cfg.upstream || '';
    el('in-allowed-cidrs').value = (cfg.allowed_cidrs || []).join('\n');
    el('in-basic-user').value = cfg.basic_auth_user || '';
    el('in-hsts').checked = !!cfg.hsts;
    el('in-secure-cookie').checked = !!cfg.secure_cookie;

    SECRETS.forEach(function (s) {
      var input = el(s.input);
      if (input) input.value = '';
      state.clearFlags[s.key] = false;
      var isSet = !!cfg[s.setField];
      var hint = el(s.hint);
      if (hint) {
        hint.textContent = isSet
          ? ('已保存：' + (cfg[s.hintField] || '••••') + '（留空保持不变）')
          : '尚未设置';
      }
      var btn = document.querySelector('[data-clear="' + s.key + '"]');
      if (btn) btn.hidden = !isSet;
    });

    updateProviderVisibility();
    updateEnvVisibility();
  }

  function collectConfig() {
    var out = {
      cert_mode: getRadio('cert-mode') === 'manual' ? 'manual' : 'acme',
      domains: lines('in-domains'),
      acme_env: val('in-acme-env') || 'production',
      acme_directory: val('in-acme-dir'),
      acme_email: val('in-acme-email'),
      renew_days: intVal('in-renew-days', 30),
      auto_renew: !!el('in-auto-renew').checked,
      dns_provider: val('in-dns-provider') || 'cloudflare',

      cloudflare_token: '',
      cloudflare_zone_id: val('in-cf-zoneid'),
      cloudflare_zone: val('in-cf-zone'),

      ali_access_key: val('in-ali-ak'),
      ali_access_secret: '',
      ali_zone: val('in-ali-zone'),

      dnspod_secret_id: val('in-dnspod-sid'),
      dnspod_secret_key: '',
      dnspod_zone: val('in-dnspod-zone'),

      https_port: intVal('in-https-port', 443),
      http_redirect_port: intVal('in-http-port', 0),
      upstream: val('in-upstream'),

      allowed_cidrs: lines('in-allowed-cidrs'),
      basic_auth_user: val('in-basic-user'),
      basic_auth_pass: '',
      hsts: !!el('in-hsts').checked,
      secure_cookie: !!el('in-secure-cookie').checked
    };

    SECRETS.forEach(function (s) {
      var raw = rawVal(s.input);
      if (raw.trim() !== '') {
        out[s.key] = s.key === 'basic_auth_pass' ? raw : raw.trim();
      } else if (state.clearFlags[s.key]) {
        out[s.key] = '__clear__';
      } else {
        out[s.key] = '';
      }
    });
    return out;
  }

  /* ---------- actions ---------- */

  function refreshStatus() {
    return apiRequest('api/status').then(function (st) {
      state.status = st;
      renderStatus(st);
      if (!state.loaded) {
        state.loaded = true;
        populateForm(st.config || {});
      }
    }).catch(function (err) {
      showNotice('无法获取插件状态：' + ((err && err.message) || String(err)), 'red');
    });
  }

  function saveAll(btn, msgEl, done) {
    var payload = collectConfig();
    if (btn) btn.disabled = true;
    setMsg(msgEl, '正在保存…', 'info');
    return apiRequest('api/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (res) {
      setMsg(msgEl, (res && res.message) || '配置已保存', 'ok');
      if (res && res.config) populateForm(res.config);
      return refreshStatus().then(function () {
        if (btn) btn.disabled = false;
        if (typeof done === 'function') done(null);
      });
    }, function (err) {
      setMsg(msgEl, (err && err.message) || String(err), 'error');
      if (btn) btn.disabled = false;
      if (typeof done === 'function') done(err);
    });
  }

  function issueNow() {
    if (state.status && state.status.issuing) return;
    var topBtn = el('btn-issue-top');
    var tabBtn = el('btn-issue');
    if (topBtn) topBtn.disabled = true;
    if (tabBtn) tabBtn.disabled = true;
    apiRequest('api/cert/issue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    }).then(function (res) {
      toast((res && res.message) || '已开始申请/续期证书', 'ok');
      return refreshStatus();
    }, function (err) {
      var msg = (err && err.message) || String(err);
      toast(msg, 'warn');
      showNotice('无法开始申请：' + msg, 'red');
      return refreshStatus();
    });
  }

  function doImport() {
    var cert = rawVal('in-cert-pem');
    var key = rawVal('in-key-pem');
    var msg = el('import-msg');
    var btn = el('btn-import');
    if (!cert.trim() || !key.trim()) {
      setMsg(msg, '请同时粘贴证书和私钥内容', 'error');
      return;
    }
    btn.disabled = true;
    setMsg(msg, '正在校验并导入…', 'info');
    apiRequest('api/cert/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cert_pem: cert, key_pem: key })
    }).then(function (res) {
      setMsg(msg, (res && res.message) || '导入成功', 'ok');
      el('in-cert-pem').value = '';
      el('in-key-pem').value = '';
      btn.disabled = false;
      return refreshStatus().then(function () {
        if (state.status) populateForm(state.status.config || {});
      });
    }, function (err) {
      setMsg(msg, (err && err.message) || String(err), 'error');
      btn.disabled = false;
    });
  }

  function doClearCert() {
    var btn = el('btn-clear-cert');
    var msg = el('clear-msg');
    var now = Date.now();
    if (now > state.clearArmedUntil) {
      state.clearArmedUntil = now + 5000;
      btn.classList.add('hg-armed');
      btn.textContent = '再次点击确认清除';
      setMsg(msg, '清除后 HTTPS 访问会立即中断，请在 5 秒内再次点击确认。', 'info');
      setTimeout(function () {
        if (state.clearArmedUntil && Date.now() >= state.clearArmedUntil) {
          state.clearArmedUntil = 0;
          btn.classList.remove('hg-armed');
          btn.textContent = '清除当前证书';
          setMsg(msg, '', 'info');
        }
      }, 5200);
      return;
    }
    state.clearArmedUntil = 0;
    btn.classList.remove('hg-armed');
    btn.textContent = '清除当前证书';
    btn.disabled = true;
    apiRequest('api/cert', { method: 'DELETE' }).then(function (res) {
      setMsg(msg, (res && res.message) || '证书已清除', 'ok');
      return refreshStatus();
    }, function (err) {
      setMsg(msg, (err && err.message) || String(err), 'error');
      btn.disabled = false;
    });
  }

  function testDNS() {
    var btn = el('btn-test-dns');
    var msg = el('dns-test-msg');
    btn.disabled = true;
    setMsg(msg, '正在保存配置并创建测试记录…', 'info');
    apiRequest('api/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(collectConfig())
    }).then(function (res) {
      if (res && res.config) populateForm(res.config);
      return apiRequest('api/dns/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
    }).then(function (res) {
      setMsg(msg, (res && res.message) || 'DNS 凭据有效', 'ok');
      btn.disabled = false;
      return refreshStatus();
    }, function (err) {
      setMsg(msg, (err && err.message) || String(err), 'error');
      btn.disabled = false;
    });
  }

  /* ---------- logs ---------- */

  function renderLogs(logs) {
    var box = el('log-list');
    if (!box) return;
    box.textContent = '';
    if (!logs || !logs.length) {
      var empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = '暂无日志';
      box.appendChild(empty);
      return;
    }
    logs.forEach(function (entry) {
      var row = document.createElement('div');
      row.className = 'hg-log-row';

      var t = document.createElement('span');
      t.className = 'hg-log-time';
      t.textContent = fmtClock(entry.time);

      var b = document.createElement('span');
      b.className = 'badge ' + (entry.level === 'error' ? 'red' : entry.level === 'warn' ? 'amber' : 'blue');
      b.textContent = entry.level === 'error' ? '错误' : entry.level === 'warn' ? '警告' : '信息';

      var m = document.createElement('span');
      m.className = 'hg-log-msg';
      m.textContent = entry.message;

      row.appendChild(t);
      row.appendChild(b);
      row.appendChild(m);
      box.appendChild(row);
    });
  }

  function loadLogs() {
    return apiRequest('api/logs').then(function (res) {
      renderLogs((res && res.logs) || []);
    }).catch(function () { /* 忽略轮询错误 */ });
  }

  function startLogsPolling() {
    stopLogsPolling();
    state.logsTimer = setInterval(function () {
      if (state.tab === 'logs') loadLogs();
    }, 4000);
  }

  function stopLogsPolling() {
    if (state.logsTimer) {
      clearInterval(state.logsTimer);
      state.logsTimer = null;
    }
  }

  /* ---------- tabs & polling ---------- */

  function switchTab(name) {
    state.tab = name;
    var btns = document.querySelectorAll('#tabs button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', btns[i].getAttribute('data-tab') === name ? 'true' : 'false');
    }
    var panels = document.querySelectorAll('.tab-panel');
    for (var j = 0; j < panels.length; j++) {
      panels[j].hidden = panels[j].getAttribute('data-panel') !== name;
    }
    if (name === 'logs') {
      loadLogs();
      startLogsPolling();
    } else {
      stopLogsPolling();
    }
    syncHeight();
  }

  function schedulePoll() {
    if (state.pollTimer) clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(function () {
      refreshStatus().then(schedulePoll);
    }, 4000);
  }

  function initSecrets() {
    SECRETS.forEach(function (s) {
      var input = el(s.input);
      var btn = document.querySelector('[data-clear="' + s.key + '"]');
      if (input) {
        input.addEventListener('input', function () {
          state.clearFlags[s.key] = false;
          var hint = el(s.hint);
          if (!hint) return;
          var cfg = state.status && state.status.config ? state.status.config : null;
          if (input.value.trim() !== '') {
            hint.textContent = '保存后将更新为新值';
          } else if (cfg && cfg[s.setField]) {
            hint.textContent = '已保存：' + (cfg[s.hintField] || '••••') + '（留空保持不变）';
          } else {
            hint.textContent = '尚未设置';
          }
          if (btn) btn.hidden = !(cfg && cfg[s.setField]);
        });
      }
      if (btn) {
        btn.addEventListener('click', function () {
          state.clearFlags[s.key] = true;
          if (input) input.value = '';
          var hint = el(s.hint);
          if (hint) hint.textContent = '保存后将清除已保存的' + (s.key === 'basic_auth_pass' ? '密码' : '密钥');
          btn.hidden = true;
        });
      }
    });
  }

  function init() {
    var tabs = document.querySelectorAll('#tabs button');
    for (var i = 0; i < tabs.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () {
          switchTab(btn.getAttribute('data-tab'));
        });
      })(tabs[i]);
    }

    el('btn-refresh').addEventListener('click', function () {
      refreshStatus().then(function () {
        if (state.tab === 'logs') loadLogs();
        toast('状态已刷新', 'ok');
      });
    });
    el('btn-issue-top').addEventListener('click', issueNow);
    el('btn-issue').addEventListener('click', issueNow);
    el('btn-save-acme').addEventListener('click', function () {
      saveAll(el('btn-save-acme'), el('acme-save-msg'));
    });
    el('btn-save-access').addEventListener('click', function () {
      saveAll(el('btn-save-access'), el('access-save-msg'));
    });
    el('btn-test-dns').addEventListener('click', testDNS);
    el('btn-import').addEventListener('click', doImport);
    el('btn-clear-cert').addEventListener('click', doClearCert);
    el('btn-logs-refresh').addEventListener('click', loadLogs);
    el('in-acme-env').addEventListener('change', updateEnvVisibility);
    el('in-dns-provider').addEventListener('change', updateProviderVisibility);

    initSecrets();
    updateProviderVisibility();
    updateEnvVisibility();

    // Optional deep link: /#acme, /#access, /#logs
    var initial = String(location.hash || '').replace(/^#/, '');
    if (initial === 'acme' || initial === 'access' || initial === 'logs' || initial === 'cert') {
      switchTab(initial);
    }

    refreshStatus().then(schedulePoll);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
