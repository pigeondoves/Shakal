/**
 * main-hook.js — работает в MAIN-мире страницы (до её скриптов).
 * Считает сетевой трафик треда, следит за DOM, режет историю, отпускает медиа
 * и в критический момент перестаёт пускать запросы догрузки.
 */
(function () {
  'use strict';

  var C = globalThis.__TG_CORE;
  if (!C) return; // core.js не загрузился — ничего не ломаем

  var cfg = Object.assign({}, C.DEFAULTS);
  var MB = 1024 * 1024;

  var S = {
    frozen: false,
    freezeReason: '',
    netBytes: 0,
    reqCount: 0,
    byKind: { stream: 0, batch: 0, search: 0 },
    longTasks: [],          // timestamps
    trimmed: 0,
    released: 0,
    mediaBytes: 0,
    nodes: 0,
    turns: 0,
    lastTrim: 0,
    root: null,
    rootAge: 0,
    overlay: null
  };

  function now() { return Date.now(); }

  /* ---------- сеть ---------- */

  var origFetch = window.fetch;
  if (typeof origFetch === 'function') {
    window.fetch = function (input, init) {
      var url = '';
      try {
        url = typeof input === 'string' ? input : (input && input.url) || String(input);
      } catch (e) { /* ignore */ }

      var cls = C.classifyUrl(url);
      if (!cls.thread) return origFetch.apply(this, arguments);

      if (S.frozen) {
        return Promise.reject(new DOMException('ThreadGuard: догрузка остановлена', 'AbortError'));
      }
      S.reqCount++;
      S.byKind[cls.kind] = (S.byKind[cls.kind] || 0) + 1;

      var self = this, args = arguments;
      return origFetch.apply(self, args).then(function (resp) {
        trackResponse(resp, cls.kind);
        return resp;
      });
    };
  }

  var XHR = window.XMLHttpRequest;
  if (XHR && XHR.prototype) {
    var origOpen = XHR.prototype.open;
    var origSend = XHR.prototype.send;

    XHR.prototype.open = function (method, url) {
      try { this.__tg = C.classifyUrl(url); } catch (e) { this.__tg = null; }
      return origOpen.apply(this, arguments);
    };

    XHR.prototype.send = function () {
      var cls = this.__tg;
      if (cls && cls.thread) {
        if (S.frozen) throw new DOMException('ThreadGuard: догрузка остановлена', 'AbortError');
        S.reqCount++;
        S.byKind[cls.kind] = (S.byKind[cls.kind] || 0) + 1;
        var xhr = this;
        xhr.addEventListener('loadend', function () {
          var n = 0;
          try {
            if (xhr.responseType === '' || xhr.responseType === 'text') n = (xhr.responseText || '').length;
            else if (xhr.responseType === 'arraybuffer') n = xhr.response ? xhr.response.byteLength : 0;
            else if (xhr.responseType === 'json') n = JSON.stringify(xhr.response || '').length;
            else if (xhr.responseType === 'blob') n = xhr.response ? xhr.response.size : 0;
          } catch (e) { n = 0; }
          S.netBytes += n;
        });
      }
      return origSend.apply(this, arguments);
    };
  }

  /** Считаем тело ответа, не мешая странице: читаем клон в фоне. */
  function trackResponse(resp, kind) {
    var len = 0;
    try { len = Number(resp.headers.get('content-length')) || 0; } catch (e) { len = 0; }
    if (len > 0) {
      S.netBytes += len;
      return;
    }
    try {
      var clone = resp.clone();
      if (!clone.body || typeof clone.body.getReader !== 'function') return;
      var reader = clone.body.getReader();
      (function pump() {
        reader.read().then(function (r) {
          if (r.done) return;
          S.netBytes += r.value ? r.value.byteLength : 0;
          pump();
        }).catch(function () { /* поток оборван — нормально */ });
      })();
    } catch (e) { /* ignore */ }
  }

  /* ---------- длинные задачи ---------- */

  try {
    if (typeof PerformanceObserver === 'function') {
      new PerformanceObserver(function (list) {
        var t = now();
        list.getEntries().forEach(function () { S.longTasks.push(t); });
        if (S.longTasks.length > 500) S.longTasks = S.longTasks.slice(-500);
      }).observe({ entryTypes: ['longtask'] });
    }
  } catch (e) { /* Firefox без longtask — обойдёмся таймингом проверок */ }

  function longTasksIn5s() {
    var t = now() - 5000;
    return S.longTasks.filter(function (x) { return x >= t; }).length;
  }

  /* ---------- поиск контейнера треда ---------- */

  function textLen(el) {
    var t = el.innerText;
    return t ? t.length : 0;
  }

  function findThreadRoot() {
    if (S.root && S.root.isConnected && S.rootAge < 12) {
      S.rootAge++;
      return S.root;
    }
    var best = null, bestScore = 0;
    var all = document.querySelectorAll('main div, main section, main ol, main ul, body > div > div, [role="main"] div');
    for (var i = 0; i < all.length; i++) {
      var el = all[i];
      if (el.childElementCount < 3) continue;
      var score = 0;
      for (var j = 0; j < el.children.length; j++) {
        if (textLen(el.children[j]) > 120) score++;
      }
      if (score > bestScore) { bestScore = score; best = el; }
    }
    S.rootAge = 0;
    S.root = bestScore >= 3 ? best : null;
    return S.root;
  }

  function collectTurns(root) {
    var out = [];
    if (!root) return out;
    for (var i = 0; i < root.children.length; i++) {
      var ch = root.children[i];
      if (ch.dataset && ch.dataset.tgCollapsed) { out.push(ch); continue; }
      if (textLen(ch) > 120) out.push(ch);
    }
    return out;
  }

  /* ---------- обрезка ---------- */

  function collapse(node) {
    var text = '';
    try { text = node.innerText || node.textContent || ''; } catch (e) { text = ''; }
    var ph = document.createElement('div');
    ph.dataset.tgCollapsed = '1';
    ph.style.cssText = [
      'contain:content', 'content-visibility:auto', 'contain-intrinsic-size:auto 96px',
      'margin:6px 0', 'padding:8px 12px', 'border:1px dashed #9aa0a6', 'border-radius:10px',
      'color:#5f6368', 'font:12px/1.4 system-ui,sans-serif', 'white-space:pre-wrap',
      'max-height:96px', 'overflow:hidden', 'cursor:zoom-in'
    ].join(';');
    ph.textContent = 'Thread Guard: сообщение свёрнуто (' + text.length + ' симв.). Нажмите, чтобы развернуть текстом.\n' +
      text.slice(0, 220).replace(/\s+/g, ' ');
    ph.addEventListener('click', function () {
      var pre = document.createElement('pre');
      pre.dataset.tgCollapsed = '1';
      pre.textContent = text.slice(0, 20000);
      pre.style.cssText = 'white-space:pre-wrap;margin:6px 0;padding:8px 12px;border:1px solid #dadce0;border-radius:10px;font:12px/1.4 ui-monospace,monospace;max-height:50vh;overflow:auto';
      ph.replaceWith(pre);
    }, { once: true });
    try { node.replaceWith(ph); } catch (e) { return; }
    S.trimmed++;
  }

  function trimNow(force) {
    if (!cfg.autoTrim && !force) return 0;
    var root = findThreadRoot();
    if (!root) return 0;
    var turns = collectTurns(root);
    S.turns = turns.length;
    var n = C.planTrim(turns.length, cfg.keepTurns);
    if (!n) return 0;
    for (var i = 0; i < n; i++) collapse(turns[i]);
    S.lastTrim = now();
    return n;
  }

  /* ---------- медиа ---------- */

  function collectMedia() {
    var bytes = 0;
    var imgs = document.images;
    for (var i = 0; i < imgs.length; i++) {
      var im = imgs[i];
      if (!im.currentSrc && !im.getAttribute('src')) continue;
      bytes += (im.naturalWidth || 0) * (im.naturalHeight || 0) * 4;
    }
    var cs = document.querySelectorAll('canvas');
    for (var k = 0; k < cs.length; k++) {
      bytes += (cs[k].width || 0) * (cs[k].height || 0) * 4;
    }
    S.mediaBytes = bytes;
    return bytes;
  }

  function offscreen(el, margin) {
    var r = el.getBoundingClientRect();
    var m = margin || 0;
    return r.bottom < -m || r.top > window.innerHeight + m || r.width === 0 || r.height === 0;
  }

  function releaseMedia() {
    var n = 0;
    var imgs = document.images;
    for (var i = 0; i < imgs.length; i++) {
      var im = imgs[i];
      var src = im.getAttribute('src');
      if (!src || src.indexOf('data:') === 0 || !offscreen(im, window.innerHeight)) continue;
      im.dataset.tgSrc = src;
      im.removeAttribute('srcset');
      im.removeAttribute('src');
      n++;
    }
    var cs = document.querySelectorAll('canvas');
    for (var k = 0; k < cs.length; k++) {
      var c = cs[k];
      if (c.width * c.height < 2e6 || !offscreen(c, 200)) continue;
      c.dataset.tgSize = c.width + 'x' + c.height;
      c.width = 1; c.height = 1;
      n++;
    }
    var vs = document.querySelectorAll('video');
    for (var v = 0; v < vs.length; v++) {
      if (!offscreen(vs[v], 200)) continue;
      try { vs[v].pause(); } catch (e) { /* ignore */ }
      if (vs[v].getAttribute('src')) { vs[v].dataset.tgSrc = vs[v].getAttribute('src'); vs[v].removeAttribute('src'); n++; }
    }
    S.released += n;
    return n;
  }

  function restoreMedia() {
    var imgs = document.querySelectorAll('img[data-tg-src]');
    for (var i = 0; i < imgs.length; i++) {
      var im = imgs[i];
      if (offscreen(im, 0)) continue;
      im.setAttribute('src', im.dataset.tgSrc);
      delete im.dataset.tgSrc;
    }
  }

  /* ---------- панель ---------- */

  function ui() {
    if (S.overlay) return S.overlay;
    var host = document.createElement('div');
    host.style.cssText = 'position:fixed;right:12px;bottom:12px;z-index:2147483647;font:12px/1.35 system-ui,sans-serif';
    var sh = host.attachShadow({ mode: 'open' });
    sh.innerHTML = [
      '<style>',
      '.box{background:#202124ee;color:#e8eaed;border:1px solid #5f6368;border-radius:10px;padding:8px 10px;max-width:280px;box-shadow:0 4px 16px #0006}',
      '.row{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}',
      'button{font:inherit;background:#3c4043;color:#e8eaed;border:1px solid #5f6368;border-radius:6px;padding:2px 8px;cursor:pointer}',
      'button:hover{background:#4a4e51}',
      '.warn{color:#fdd663}',
      '.bad{color:#f28b82}',
      '</style>',
      '<div class="box"><div id="t">Thread Guard</div><div id="s"></div>',
      '<div class="row"><button data-a="trim">обрезать</button><button data-a="media">медиа</button>',
      '<button data-a="freeze">стоп</button><button data-a="unfreeze">продолжить</button></div></div>'
    ].join('');
    sh.addEventListener('click', function (e) {
      var a = e.target && e.target.dataset && e.target.dataset.a;
      if (!a) return;
      if (a === 'trim') trimNow(true);
      if (a === 'media') { if (!releaseMedia()) restoreMedia(); }
      if (a === 'freeze') freeze('вручную');
      if (a === 'unfreeze') unfreeze();
      tick();
    });
    S.overlay = { host: host, title: sh.getElementById('t'), sub: sh.getElementById('s') };
    (document.body || document.documentElement).appendChild(host);
    return S.overlay;
  }

  function paint() {
    var o = S.overlay;
    if (!o) return;
    var mb = C.estimateMB({ nodes: S.nodes, mediaBytes: S.mediaBytes, netBytes: S.netBytes });
    o.title.innerHTML = S.frozen
      ? '<span class="bad">Thread Guard — стоп</span>'
      : 'Thread Guard';
    o.sub.innerHTML =
      'узлов ' + S.nodes + ' · ~' + mb + ' МБ · ходов ' + S.turns +
      '<br>запросов ' + S.reqCount + ' · обрезано ' + S.trimmed + ' · медиа ' + S.released +
      (S.frozen ? '<br><span class="bad">' + S.freezeReason + '</span>' : '');
  }

  /* ---------- предохранитель ---------- */

  function freeze(reason) {
    if (S.frozen) return;
    S.frozen = true;
    S.freezeReason = reason;
    post({ __tg: 'event', event: 'freeze', reason: reason });
    paint();
    ui();
  }

  function unfreeze() {
    S.frozen = false;
    S.freezeReason = '';
    post({ __tg: 'event', event: 'unfreeze' });
    paint();
  }

  function tick() {
    S.nodes = document.getElementsByTagName('*').length;
    collectMedia();
    var root = findThreadRoot();
    S.turns = collectTurns(root).length;

    var verdict = C.decide({
      nodes: S.nodes, turns: S.turns, mediaBytes: S.mediaBytes,
      netBytes: S.netBytes, longTasks5s: longTasksIn5s(), frozen: S.frozen
    }, cfg);

    if (verdict.action === 'trim') {
      var n = trimNow();
      if (!n) {
        if (S.mediaBytes > 100 * MB) releaseMedia();
        else freeze('DOM растёт, но ходы не найдены: ' + verdict.reason);
      }
    } else if (verdict.action === 'release-media') {
      releaseMedia();
    } else if (verdict.action === 'freeze') {
      freeze(verdict.reason);
    } else if (S.frozen === false) {
      restoreMedia();
    }
    S.rootAge++;
    paint();

    // Доступ к состоянию из любого мира/автоматизации: атрибут на <html>.
    try {
      document.documentElement.dataset.tgStats = JSON.stringify({
        nodes: S.nodes, turns: S.turns, trimmed: S.trimmed, released: S.released,
        requests: S.reqCount, netBytes: S.netBytes, mediaBytes: S.mediaBytes,
        frozen: S.frozen, reason: S.freezeReason,
        mb: C.estimateMB({ nodes: S.nodes, mediaBytes: S.mediaBytes, netBytes: S.netBytes })
      });
    } catch (e) { /* ignore */ }
  }

  /* ---------- связь с content-скриптом ---------- */

  function post(msg) {
    try { window.postMessage(msg, location.origin); } catch (e) { /* ignore */ }
  }

  function applyConfig(inc) {
    if (!inc || typeof inc !== 'object') return;
    Object.keys(C.DEFAULTS).forEach(function (k) {
      if (inc[k] !== undefined && inc[k] !== null) cfg[k] = inc[k];
    });
    cfg.keepTurns = Math.max(4, Number(cfg.keepTurns) || C.DEFAULTS.keepTurns);
    cfg.maxNodes = Math.max(500, Number(cfg.maxNodes) || C.DEFAULTS.maxNodes);
    cfg.emergencyNodes = Math.max(cfg.maxNodes + 100, Number(cfg.emergencyNodes) || C.DEFAULTS.emergencyNodes);
  }

  window.addEventListener('message', function (e) {
    if (e.source !== window) return;
    var d = e.data;
    if (!d || typeof d !== 'object') return;
    if (d.__tg === 'config') applyConfig(d.cfg);
    else if (d.__tg === 'cmd') {
      if (d.cmd === 'trim') trimNow(true);
      if (d.cmd === 'freeze') freeze('вручную');
      if (d.cmd === 'unfreeze') unfreeze();
      if (d.cmd === 'panel') ui() && paint();
      tick();
    }
  });

  var timer = setInterval(function () {
    try { tick(); } catch (e) { /* не ломаем страницу */ }
    post({
      __tg: 'stats',
      nodes: S.nodes, turns: S.turns, trimmed: S.trimmed, released: S.released,
      requests: S.reqCount, netBytes: S.netBytes, mediaBytes: S.mediaBytes,
      frozen: S.frozen, reason: S.freezeReason, mb: C.estimateMB({
        nodes: S.nodes, mediaBytes: S.mediaBytes, netBytes: S.netBytes
      })
    });
  }, Math.max(500, Number(cfg.checkMs) || 1500));

  window.addEventListener('pagehide', function () { clearInterval(timer); });

  // Стартовая панель — чтобы предохранитель был виден сразу.
  post({ __tg: 'ready' });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { ui(); tick(); }, { once: true });
  } else {
    ui(); tick();
  }
})();
