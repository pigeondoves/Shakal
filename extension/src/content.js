/** content.js — изолированный мир: настройки из storage, бейдж, горячие клавиши. */
(function () {
  'use strict';

  var DEFAULT_LIMITS = {
    keepTurns: 60,
    maxNodes: 14000,
    emergencyNodes: 22000,
    maxNetMB: 300,
    maxMediaMB: 250,
    maxLongTasks: 12,
    checkMs: 1500,
    autoTrim: true,
    releaseMedia: true
  };

  function toPage(msg) {
    try { window.postMessage(msg, location.origin); } catch (e) { /* ignore */ }
  }

  function loadConfig() {
    var api = (typeof browser !== 'undefined' && browser.storage) ? browser : null;
    if (!api) {
      toPage({ __tg: 'config', cfg: DEFAULT_LIMITS });
      return;
    }
    api.storage.local.get({ limits: DEFAULT_LIMITS }).then(function (res) {
      toPage({ __tg: 'config', cfg: Object.assign({}, DEFAULT_LIMITS, res.limits || {}) });
    }).catch(function () {
      toPage({ __tg: 'config', cfg: DEFAULT_LIMITS });
    });
  }

  window.addEventListener('message', function (e) {
    if (e.source !== window) return;
    var d = e.data;
    if (!d) return;
    if (d.__tg === 'ready') { loadConfig(); return; }
    if (d.__tg !== 'stats') return;
    try {
      var api = (typeof browser !== 'undefined') ? browser : null;
      if (api && api.runtime && api.runtime.sendMessage) {
        api.runtime.sendMessage({ type: 'tg-stats', stats: d });
      }
    } catch (err) { /* ignore */ }
    if (d.frozen) document.documentElement.setAttribute('data-tg-frozen', '1');
    else document.documentElement.removeAttribute('data-tg-frozen');
  });

  try {
    var b = (typeof browser !== 'undefined') ? browser : null;
    if (b && b.runtime && b.runtime.onMessage) {
      b.runtime.onMessage.addListener(function (msg) {
        if (msg && msg.cmd) toPage({ __tg: 'cmd', cmd: msg.cmd });
      });
      if (b.storage && b.storage.onChanged) {
        b.storage.onChanged.addListener(function (changes) {
          if (changes.limits) loadConfig();
        });
      }
    }
  } catch (e) { /* ignore */ }

  loadConfig();
  // main-hook стартует в MAIN-мире следом за нами и может ещё не слушать —
  // на его 'ready' ответим конфигом повторно, плюс продублируем после DOMContentLoaded.
  toPage({ __tg: 'cmd', cmd: 'panel' });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', loadConfig, { once: true });
  } else {
    setTimeout(loadConfig, 0);
  }
})();
