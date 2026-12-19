/**
 * PhishShield Content Script:
 * - Warns on insecure HTTP password forms
 * - Flags suspicious phishing links inline (including inside Gmail messages)
 * - Displays context-menu scan toast notifications
 */
(function () {
  "use strict";

  const MARK_ATTR = "data-phishshield-checked";

  function showBanner(text, level) {
    if (document.getElementById("phishshield-banner")) return;
    const bar = document.createElement("div");
    bar.id = "phishshield-banner";
    const bg = level === "CRITICAL" ? "#7f1d1d" : "#9a3412";
    bar.style.cssText = [
      "position:fixed", "top:0", "left:0", "right:0", "z-index:2147483647",
      `background:${bg}`, "color:#fff", "font:600 13px/1.4 system-ui,sans-serif",
      "padding:10px 16px", "display:flex", "justify-content:space-between",
      "align-items:center", "box-shadow:0 4px 12px rgba(0,0,0,0.3)"
    ].join(";");
    const msg = document.createElement("span");
    msg.textContent = text;
    const close = document.createElement("button");
    close.textContent = "Dismiss";
    close.style.cssText = "background:rgba(255,255,255,0.2);color:#fff;border:none;border-radius:6px;padding:4px 10px;cursor:pointer;font:600 12px system-ui,sans-serif;";
    close.onclick = () => bar.remove();
    bar.append(msg, close);
    (document.body || document.documentElement).appendChild(bar);
  }

  function showToast(result) {
    const existing = document.getElementById("phishshield-toast");
    if (existing) existing.remove();
    const toast = document.createElement("div");
    toast.id = "phishshield-toast";
    const colors = { CRITICAL: "#991b1b", HIGH: "#dc2626", CAUTION: "#b45309", SAFE: "#0f766e" };
    toast.style.cssText = [
      "position:fixed", "bottom:20px", "right:20px", "z-index:2147483647",
      `background:${colors[result.level] || "#1e293b"}`, "color:#fff",
      "max-width:340px", "border-radius:10px", "padding:12px 14px",
      "font:13px/1.4 system-ui,sans-serif", "box-shadow:0 10px 25px rgba(0,0,0,0.35)"
    ].join(";");
    const title = document.createElement("div");
    title.style.fontWeight = "700";
    title.textContent = `PhishShield: ${result.level} (${result.score}/100)`;
    const detail = document.createElement("div");
    detail.style.cssText = "margin-top:4px;font-size:12px;opacity:0.95;";
    detail.textContent = result.reasons.length ? result.reasons[0] : "No heuristic threats detected.";
    toast.append(title, detail);
    (document.body || document.documentElement).appendChild(toast);
    setTimeout(() => toast.remove(), 5500);
  }

  function checkInsecurePasswordForms() {
    if (location.protocol !== "http:" || location.hostname === "localhost" || location.hostname === "127.0.0.1") {
      return;
    }
    if (document.querySelector('input[type="password"]')) {
      showBanner(
        "PhishShield Warning: This page asks for a password over an unencrypted HTTP connection.",
        "CRITICAL"
      );
      chrome.runtime.sendMessage({
        type: "PHISHSHIELD_RECORD_ALERT",
        alert: {
          type: "FORM",
          target: location.href,
          level: "CRITICAL",
          score: 85,
          reasons: ["Password input detected on unencrypted HTTP page"]
        }
      }).catch(() => {});
    }
  }

  function checkTransportAndMixedContent() {
    if (location.protocol !== "https:") return;
    const mixed = [];
    for (const el of document.querySelectorAll('script[src^="http://"], iframe[src^="http://"], link[rel="stylesheet"][href^="http://"]')) {
      mixed.push(el.getAttribute("src") || el.getAttribute("href") || "");
    }
    const insecureForms = document.querySelectorAll('form[action^="http://"]');
    if (mixed.length || insecureForms.length) {
      const reasons = [];
      if (mixed.length) reasons.push(`${mixed.length} mixed-content HTTP resource(s) loaded on HTTPS page`);
      if (insecureForms.length) reasons.push(`${insecureForms.length} form(s) submit credentials/data over unencrypted HTTP`);
      showBanner(
        `PhishShield Transport Warning: ${reasons.join(" • ")}.`,
        insecureForms.length ? "CRITICAL" : "HIGH"
      );
      chrome.runtime.sendMessage({
        type: "PHISHSHIELD_RECORD_ALERT",
        alert: {
          type: "TLS_TRANSPORT",
          target: location.hostname,
          level: insecureForms.length ? "CRITICAL" : "HIGH",
          score: insecureForms.length ? 80 : 55,
          reasons
        }
      }).catch(() => {});
    }
  }

  function annotateSuspiciousLinks() {
    if (!window.PhishShieldAnalyzer) return;
    const links = document.querySelectorAll(`a[href]:not([${MARK_ATTR}])`);
    const isGmail = location.hostname === "mail.google.com";
    let flagged = 0;

    for (const a of links) {
      if (flagged >= 25) break;
      a.setAttribute(MARK_ATTR, "1");
      const href = a.getAttribute("href") || "";
      if (!/^https?:/i.test(href)) continue;

      const res = window.PhishShieldAnalyzer.analyzeUrl(href);
      if (res.level === "HIGH" || res.level === "CRITICAL" || (isGmail && res.level === "CAUTION")) {
        flagged++;
        const pill = document.createElement("span");
        pill.textContent = res.level === "CAUTION" ? " ⚠" : ` ⚠ ${res.level}`;
        pill.title = `PhishShield (${res.score}/100): ${res.reasons.join(" • ")}`;
        pill.style.cssText = [
          "display:inline-block", "margin-left:4px", "padding:1px 5px",
          "border-radius:4px", "font:700 10px/1.3 system-ui,sans-serif",
          res.level === "CAUTION"
            ? "background:#fef3c7;color:#92400e;border:1px solid #f59e0b;"
            : "background:#fee2e2;color:#991b1b;border:1px solid #ef4444;"
        ].join(";");
        a.insertAdjacentElement("afterend", pill);

        if (res.level === "HIGH" || res.level === "CRITICAL") {
          a.addEventListener("click", (ev) => {
            const ok = window.confirm(
              `PhishShield flagged this link as ${res.level} (${res.score}/100):\n\n` +
              `${res.hostname || href}\n\n` +
              `${res.reasons.map((r) => "• " + r).join("\n")}\n\nOpen anyway?`
            );
            if (!ok) {
              ev.preventDefault();
              ev.stopPropagation();
            }
          });
        }
      }
    }
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "PHISHSHIELD_SCAN_RESULT" && msg.result) {
      showToast(msg.result);
    }
  });

  checkInsecurePasswordForms();
  checkTransportAndMixedContent();
  annotateSuspiciousLinks();

  // Re-scan dynamically loaded Gmail / SPA content
  let timer = null;
  const obs = new MutationObserver(() => {
    if (timer) return;
    timer = setTimeout(() => {
      timer = null;
      annotateSuspiciousLinks();
    }, 900);
  });
  if (document.body) {
    obs.observe(document.body, { childList: true, subtree: true });
  }
})();
