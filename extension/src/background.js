/** background.js — бейдж с давлением на память и ретрансляция команд в активную вкладку. */
'use strict';

var action = (typeof browser !== 'undefined' && (browser.action || browser.browserAction)) || null;
var tabsApi = (typeof browser !== 'undefined' && browser.tabs) || null;

function setBadge(tabId, stats) {
  if (!action || tabId == null) return;
  var mb = Math.round(stats.mb || 0);
  var text = stats.frozen ? 'STOP' : (mb >= 1000 ? (mb / 1024).toFixed(1) + 'G' : mb + 'M');
  try {
    action.setBadgeText({ tabId: tabId, text: text }).catch(function () {});
    action.setBadgeBackgroundColor({
      tabId: tabId,
      color: stats.frozen ? '#c5221f' : (mb > 600 ? '#e37400' : '#1e8e3e')
    }).catch(function () {});
    action.setTitle({
      tabId: tabId,
      title: 'Thread Guard: узлов ' + stats.nodes + ', ~' + mb + ' МБ, запросов ' + stats.requests +
        (stats.frozen ? ' — загрузка остановлена (' + stats.reason + ')' : '')
    }).catch(function () {});
  } catch (e) { /* ignore */ }
}

if (typeof browser !== 'undefined' && browser.runtime && browser.runtime.onMessage) {
  browser.runtime.onMessage.addListener(function (msg, sender) {
    if (!msg || msg.type !== 'tg-stats' || !sender || sender.tab == null) return;
    setBadge(sender.tab.id, msg.stats || {});
  });
}

if (typeof browser !== 'undefined' && browser.commands && browser.commands.onCommand) {
  browser.commands.onCommand.addListener(function (cmd) {
    if (!tabsApi) return;
    tabsApi.query({ active: true, currentWindow: true }).then(function (tabs) {
      if (!tabs.length) return;
      tabsApi.sendMessage(tabs[0].id, { cmd: cmd === 'trim-now' ? 'trim' : cmd }).catch(function () {});
    }).catch(function () {});
  });
}
