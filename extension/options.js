/** options.js — хранение порогов в storage.local.limits */
'use strict';

var DEFAULTS = {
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

var NUMERIC = ['keepTurns', 'maxNodes', 'emergencyNodes', 'maxNetMB', 'maxMediaMB', 'maxLongTasks', 'checkMs'];
var BOOLEAN = ['autoTrim', 'releaseMedia'];

function show(cfg) {
  NUMERIC.forEach(function (k) {
    var el = document.getElementById(k);
    if (el) el.value = cfg[k];
  });
  BOOLEAN.forEach(function (k) {
    var el = document.getElementById(k);
    if (el) el.checked = !!cfg[k];
  });
}

function read() {
  var cfg = {};
  NUMERIC.forEach(function (k) {
    var el = document.getElementById(k);
    var v = Number(el && el.value);
    cfg[k] = Number.isFinite(v) && v > 0 ? Math.round(v) : DEFAULTS[k];
  });
  BOOLEAN.forEach(function (k) {
    var el = document.getElementById(k);
    cfg[k] = !!(el && el.checked);
  });
  if (cfg.emergencyNodes <= cfg.maxNodes) cfg.emergencyNodes = cfg.maxNodes + 500;
  return cfg;
}

function status(text) {
  var el = document.getElementById('status');
  el.textContent = text;
  setTimeout(function () { el.textContent = ''; }, 1800);
}

browser.storage.local.get({ limits: DEFAULTS }).then(function (res) {
  show(Object.assign({}, DEFAULTS, res.limits || {}));
});

document.getElementById('save').addEventListener('click', function () {
  var cfg = read();
  browser.storage.local.set({ limits: cfg }).then(function () {
    show(cfg);
    status('сохранено');
  });
});

document.getElementById('reset').addEventListener('click', function () {
  browser.storage.local.set({ limits: DEFAULTS }).then(function () {
    show(DEFAULTS);
    status('сброшено');
  });
});
