(async function () {
  "use strict";
  const $ = (id) => document.getElementById(id);

  function setBadge(el, level) {
    el.textContent = level;
    el.className = "badge " + level.toLowerCase();
  }

  function renderActiveTab(res) {
    $("tabScore").textContent = String(res.score);
    setBadge($("tabBadge"), res.level);
    $("tabHost").textContent = res.hostname || "—";
    $("tabReasons").replaceChildren();
    const list = res.reasons.length ? res.reasons : ["No heuristic threats detected."];
    for (const r of list) {
      const li = document.createElement("li");
      li.textContent = r;
      $("tabReasons").appendChild(li);
    }
  }

  function renderAlerts(alerts) {
    $("alertsList").replaceChildren();
    if (!alerts || !alerts.length) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "No alerts recorded yet.";
      $("alertsList").appendChild(li);
      return;
    }
    for (const a of alerts.slice(0, 15)) {
      const li = document.createElement("li");
      const top = document.createElement("div");
      top.textContent = `[${a.level}] ${a.type} (${a.score}/100)`;
      top.style.fontWeight = "600";
      const tgt = document.createElement("div");
      tgt.className = "muted";
      tgt.textContent = String(a.target || "").slice(0, 90);
      li.append(top, tgt);
      $("alertsList").appendChild(li);
    }
  }

  const state = await chrome.storage.local.get({ strictMode: false, alerts: [] });
  $("strictMode").checked = Boolean(state.strictMode);
  renderAlerts(state.alerts);

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    renderActiveTab(PhishShieldAnalyzer.analyzeUrl(tab.url, { strict: state.strictMode }));
  }

  $("strictMode").addEventListener("change", async () => {
    const strict = $("strictMode").checked;
    await chrome.storage.local.set({ strictMode: strict });
    if (tab && tab.url) {
      renderActiveTab(PhishShieldAnalyzer.analyzeUrl(tab.url, { strict }));
    }
  });

  $("scanBtn").addEventListener("click", () => {
    const raw = $("manualUrl").value.trim();
    if (!raw) return;
    const candidate = /^https?:/i.test(raw) ? raw : "https://" + raw;
    const res = PhishShieldAnalyzer.analyzeUrl(candidate, { strict: $("strictMode").checked });
    const msg = res.reasons.length ? res.reasons.join(" • ") : "No heuristic threats detected.";
    $("manualResult").textContent = `${res.level} (${res.score}/100) — ${msg}`;
  });

  $("clearBtn").addEventListener("click", async () => {
    await chrome.storage.local.set({ alerts: [] });
    renderAlerts([]);
  });
})();
