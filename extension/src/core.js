/**
 * core.js — чистая логика предохранителя, без DOM и API браузера.
 * Грузится первым content-скриптом в MAIN-мире и кладёт функции в globalThis.__TG_CORE.
 * Отдельный файл нужен, чтобы логику можно было тестировать в node без браузера.
 */
(function (root) {
  'use strict';

  /** Эндпоинты, через которые Google догружает историю треда и ответы. */
  var THREAD_PATTERNS = [
    /\/async\//i,
    /batchexecute/i,
    /StreamGenerate/i,
    /BardChatUi/i,
    /\/_\/[A-Za-z]+\/data\//i,
    /udm=50/i,
    /aim\//i
  ];

  function classifyUrl(url) {
    var u = String(url || '');
    if (!u) return { thread: false, kind: 'other' };
    var isThread = THREAD_PATTERNS.some(function (re) { return re.test(u); });
    if (!isThread) return { thread: false, kind: 'other' };
    if (/StreamGenerate|text\/event-stream/i.test(u)) return { thread: true, kind: 'stream' };
    if (/batchexecute|\/async\//i.test(u)) return { thread: true, kind: 'batch' };
    return { thread: true, kind: 'search' };
  }

  /** Сколько ходов оставить при обрезке. Возвращает 0, если резать нечего. */
  function planTrim(turnCount, keepTurns) {
    var keep = Math.max(0, Math.floor(keepTurns));
    if (!Number.isFinite(turnCount) || turnCount <= keep) return 0;
    return turnCount - keep;
  }

  /** Грубая оценка занимаемой памяти, МБ: узлы DOM + раскодированные медиа. */
  function estimateMB(stats) {
    var nodes = Number(stats && stats.nodes) || 0;
    var media = Number(stats && stats.mediaBytes) || 0;
    var net = Number(stats && stats.netBytes) || 0;
    // ~0.9 КБ на узел — эмпирика для тяжёлых SPA-страниц с текстом и разметкой.
    return Math.round((nodes * 0.9 * 1024 + media + net * 0.5) / (1024 * 1024) * 10) / 10;
  }

  /**
   * Главное решение. stats: {nodes, turns, mediaBytes, netBytes, longTasks5s, frozen}
   * cfg: {maxNodes, emergencyNodes, keepTurns, maxNetMB, maxLongTasks}
   * Возвращает {action: 'none'|'trim'|'freeze'|'release-media', remove, reason}
   */
  function decide(stats, cfg) {
    var s = stats || {};
    var c = cfg || {};
    var nodes = Number(s.nodes) || 0;
    var emergency = Number(c.emergencyNodes) || 22000;
    var maxNodes = Number(c.maxNodes) || 14000;
    var maxNetMB = Number(c.maxNetMB) || 300;
    var maxLong = Number(c.maxLongTasks) || 12;

    if (s.frozen) return { action: 'none', remove: 0, reason: 'frozen' };

    var netMB = (Number(s.netBytes) || 0) / (1024 * 1024);
    if (nodes >= emergency) {
      return { action: 'freeze', remove: 0, reason: 'узлов ' + nodes + ' >= ' + emergency };
    }
    if (netMB >= maxNetMB) {
      return { action: 'freeze', remove: 0, reason: 'скачано ' + Math.round(netMB) + ' МБ >= ' + maxNetMB };
    }
    var mediaMB = (Number(s.mediaBytes) || 0) / (1024 * 1024);
    var maxMediaMB = Number(c.maxMediaMB) || 250;
    if (mediaMB >= maxMediaMB) {
      return { action: 'release-media', remove: 0, reason: 'медиа ' + Math.round(mediaMB) + ' МБ >= ' + maxMediaMB };
    }
    if ((Number(s.longTasks5s) || 0) > maxLong && nodes > maxNodes) {
      return { action: 'freeze', remove: 0, reason: 'тормоза: ' + s.longTasks5s + ' длинных задач за 5 с' };
    }
    if (nodes > maxNodes) {
      var remove = planTrim(Number(s.turns) || 0, Number(c.keepTurns) || 60);
      return { action: 'trim', remove: remove, reason: 'узлов ' + nodes + ' > ' + maxNodes };
    }
    return { action: 'none', remove: 0, reason: 'ok' };
  }

  var api = {
    THREAD_PATTERNS: THREAD_PATTERNS,
    classifyUrl: classifyUrl,
    planTrim: planTrim,
    estimateMB: estimateMB,
    decide: decide,
    DEFAULTS: {
      keepTurns: 60,
      maxNodes: 14000,
      emergencyNodes: 22000,
      maxNetMB: 300,
      maxMediaMB: 250,
      maxLongTasks: 12,
      checkMs: 1500,
      autoTrim: true,
      releaseMedia: true
    }
  };

  root.__TG_CORE = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
