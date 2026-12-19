/**
 * PhishShield MV3 Background Service Worker.
 * Monitors tab navigations, risky downloads, and context-menu link scans locally.
 */
importScripts("analyzer.js");

const MAX_ALERTS = 50;

function badgeStyle(level) {
  switch (level) {
    case "CRITICAL":
      return { text: "CRIT", color: "#991b1b" };
    case "HIGH":
      return { text: "HIGH", color: "#dc2626" };
    case "CAUTION":
      return { text: "WARN", color: "#d97706" };
    default:
      return { text: "OK", color: "#0f766e" };
  }
}

async function getSettings() {
  const res = await chrome.storage.local.get({ strictMode: false });
  return { strictMode: Boolean(res.strictMode) };
}

async function recordAlert(alert) {
  const res = await chrome.storage.local.get({ alerts: [] });
  const list = Array.isArray(res.alerts) ? res.alerts : [];
  const next = [{ ...alert, timestamp: new Date().toISOString() }, ...list].slice(0, MAX_ALERTS);
  await chrome.storage.local.set({ alerts: next });
}

async function evaluateTab(tabId, url) {
  if (!url || !/^https?:/i.test(url)) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  const settings = await getSettings();
  const result = PhishShieldAnalyzer.analyzeUrl(url, { strict: settings.strictMode });
  const style = badgeStyle(result.level);
  chrome.action.setBadgeText({ tabId, text: style.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: style.color });

  if (result.level === "HIGH" || result.level === "CRITICAL") {
    await recordAlert({
      type: "URL",
      target: result.url,
      level: result.level,
      score: result.score,
      reasons: result.reasons
    });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "phishshield-scan-link",
      title: "Scan link with PhishShield",
      contexts: ["link"]
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "phishshield-scan-link" || !info.linkUrl) return;
  const settings = await getSettings();
  const result = PhishShieldAnalyzer.analyzeUrl(info.linkUrl, { strict: settings.strictMode });
  await recordAlert({
    type: "LINK_SCAN",
    target: result.url,
    level: result.level,
    score: result.score,
    reasons: result.reasons.length ? result.reasons : ["No heuristic threats detected"]
  });
  if (tab && tab.id) {
    chrome.tabs.sendMessage(tab.id, { type: "PHISHSHIELD_SCAN_RESULT", result }).catch(() => {});
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && tab.url) {
    evaluateTab(tabId, tab.url);
  }
});

chrome.downloads.onCreated.addListener(async (item) => {
  const filename = item.filename || item.url || "";
  const sourceUrl = item.finalUrl || item.url || "";
  const result = PhishShieldAnalyzer.analyzeDownload(filename, sourceUrl);
  if (result.level !== "SAFE") {
    await recordAlert({
      type: "DOWNLOAD",
      target: result.filename || sourceUrl,
      level: result.level,
      score: result.score,
      reasons: result.reasons
    });
    const style = badgeStyle(result.level);
    chrome.action.setBadgeText({ text: style.text });
    chrome.action.setBadgeBackgroundColor({ color: style.color });
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "PHISHSHIELD_RECORD_ALERT" && msg.alert) {
    recordAlert(msg.alert).then(() => sendResponse({ ok: true }));
    return true;
  }
  return false;
});
