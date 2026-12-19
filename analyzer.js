/**
 * PhishShield Local Threat Analyzer (100% offline, zero external API calls).
 * Shared by MV3 service worker, content script, popup, and Node unit tests.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.PhishShieldAnalyzer = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const BRAND_DOMAINS = [
    { brand: "google", domains: ["google.com", "gmail.com", "youtube.com", "googleapis.com"] },
    { brand: "microsoft", domains: ["microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com"] },
    { brand: "apple", domains: ["apple.com", "icloud.com"] },
    { brand: "amazon", domains: ["amazon.com", "amazon.jobs", "aws.amazon.com"] },
    { brand: "paypal", domains: ["paypal.com"] },
    { brand: "github", domains: ["github.com"] },
    { brand: "linkedin", domains: ["linkedin.com"] },
    { brand: "dropbox", domains: ["dropbox.com"] },
    { brand: "docusign", domains: ["docusign.com", "docusign.net"] },
    { brand: "chase", domains: ["chase.com"] },
    { brand: "bankofamerica", domains: ["bankofamerica.com"] },
    { brand: "wellsfargo", domains: ["wellsfargo.com"] },
    { brand: "netflix", domains: ["netflix.com"] },
    { brand: "stripe", domains: ["stripe.com"] },
    { brand: "workday", domains: ["myworkday.com", "myworkdayjobs.com", "myworkdaysite.com"] }
  ];

  const SUSPICIOUS_TLDS = new Set([
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "click", "xyz",
    "support", "cam", "buzz", "rest", "icu", "monster", "quest", "work"
  ]);

  const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "ow.ly", "cutt.ly", "shorturl.at"
  ]);

  const LURE_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "password", "reset", "unlock", "suspend", "suspended",
    "billing", "invoice", "payment", "confirm", "wallet", "mfa", "otp", "auth"
  ];

  const RISKY_DOWNLOAD_EXTS = new Set([
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm", ".pptm", ".jar"
  ]);

  const DOUBLE_EXT_BAIT = /\.(pdf|docx?|xlsx?|pptx?|png|jpg|jpeg|txt|csv)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|msi|lnk|iso|jar)$/i;

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let last = prev[0];
      prev[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const tmp = prev[j];
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, last + cost);
        last = tmp;
      }
    }
    return prev[b.length];
  }

  function isTrustedDomain(hostname, trustedList) {
    const h = hostname.toLowerCase();
    return trustedList.some((d) => h === d || h.endsWith("." + d));
  }

  function isIpLiteral(hostname) {
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || /^\[[0-9a-f:]+\]$/i.test(hostname);
  }

  function baseLabel(hostname) {
    const parts = hostname.toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 1) return parts[0] || "";
    return parts[parts.length - 2];
  }

  function classifyScore(score) {
    if (score >= 70) return "CRITICAL";
    if (score >= 45) return "HIGH";
    if (score >= 20) return "CAUTION";
    return "SAFE";
  }

  /**
   * Analyzes a URL string for phishing, impersonation, and obfuscation signals.
   * Returns { url, hostname, score, level, reasons }.
   */
  function analyzeUrl(rawUrl, options = {}) {
    const strict = Boolean(options.strict);
    const reasons = [];
    let score = 0;

    let parsed;
    try {
      parsed = new URL(String(rawUrl || "").trim());
    } catch {
      return { url: String(rawUrl || ""), hostname: "", score: 0, level: "SAFE", reasons: [] };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      if (parsed.protocol === "javascript:" || parsed.protocol === "data:") {
        return {
          url: parsed.href,
          hostname: "",
          score: 80,
          level: "CRITICAL",
          reasons: [`Executable URI scheme (${parsed.protocol}) detected`]
        };
      }
      return { url: parsed.href, hostname: "", score: 0, level: "SAFE", reasons: [] };
    }

    const hostname = parsed.hostname.toLowerCase();
    const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
    const tld = hostname.split(".").pop() || "";
    const labels = hostname.split(".").filter(Boolean);
    const allOfficialDomains = BRAND_DOMAINS.flatMap((b) => b.domains);
    const officialHost = isTrustedDomain(hostname, allOfficialDomains);

    // 1. Userinfo "@" deception (https://google.com@evil.example)
    if (parsed.username || parsed.password || parsed.href.includes("@") && parsed.href.indexOf("@") < parsed.href.indexOf(hostname)) {
      score += 45;
      reasons.push("URL uses '@' credential/userinfo syntax that can hide the real destination host");
    }

    // 2. Punycode / IDN homograph check
    if (hostname.includes("xn--") || /[^\x00-\x7F]/.test(hostname)) {
      score += 35;
      reasons.push("Internationalized / punycode domain detected (possible homograph lookalike)");
    }

    // 3. Raw IP address host
    if (isIpLiteral(hostname)) {
      score += 30;
      reasons.push("Direct IP address used instead of a domain name");
    }

    // 4. Excessive subdomains (e.g., login.paypal.com.verify-user.xyz)
    if (labels.length >= 4 && !officialHost) {
      score += 20;
      reasons.push(`Unusually deep subdomain nesting (${labels.length} labels)`);
    }

    // 5. Suspicious / abused TLD
    if (SUSPICIOUS_TLDS.has(tld) && !officialHost) {
      score += 20;
      reasons.push(`High-risk / frequently abused TLD (.${tld})`);
    }

    // 6. URL shortener hiding real destination
    if (SHORTENER_DOMAINS.has(hostname)) {
      score += strict ? 25 : 15;
      reasons.push(`Shortened URL (${hostname}) obscures the true destination`);
    }

    // 7. Brand impersonation & typosquatting
    if (!officialHost) {
      const mainLbl = baseLabel(hostname).replace(/[^a-z0-9]/g, "");
      const normHost = hostname.replace(/[^a-z0-9.-]/g, "");
      for (const entry of BRAND_DOMAINS) {
        if (normHost.includes(entry.brand)) {
          score += 35;
          reasons.push(`Mentions brand '${entry.brand}' on an unofficial domain (${hostname})`);
          break;
        }
        if (mainLbl.length >= 5 && entry.brand.length >= 5) {
          const dist = levenshtein(mainLbl, entry.brand);
          if (dist === 1 || (entry.brand.length >= 8 && dist === 2)) {
            score += 40;
            reasons.push(`Domain '${mainLbl}' closely mimics '${entry.brand}' (edit distance ${dist})`);
            break;
          }
        }
      }
    }

    // 8. Phishing lure keywords on unofficial hosts
    const matchedKeywords = LURE_KEYWORDS.filter((kw) => hostname.includes(kw) || pathAndQuery.includes(kw));
    if (!officialHost && matchedKeywords.length > 0) {
      const kwPts = Math.min(30, matchedKeywords.length * (strict ? 12 : 10));
      score += kwPts;
      reasons.push(`Contains credential/urgency keywords: ${matchedKeywords.slice(0, 4).join(", ")}`);
    }

    // 9. Insecure HTTP
    if (parsed.protocol === "http:" && hostname !== "localhost" && hostname !== "127.0.0.1") {
      score += matchedKeywords.length > 0 ? 25 : 10;
      reasons.push("Unencrypted HTTP connection (no TLS)");
    }

    // 10. Non-standard port on web link
    if (parsed.port && !["80", "443"].includes(parsed.port) && hostname !== "localhost" && hostname !== "127.0.0.1") {
      score += 10;
      reasons.push(`Non-standard web port (:${parsed.port})`);
    }

    const capped = Math.min(100, score);
    return {
      url: parsed.href,
      hostname,
      score: capped,
      level: classifyScore(capped),
      reasons
    };
  }

  /**
   * Analyzes a downloaded filename + optional source URL for malware-lure signals.
   */
  function analyzeDownload(filename, sourceUrl = "") {
    const cleanName = String(filename || "").split(/[\\/]/).pop() || "";
    const low = cleanName.toLowerCase();
    const reasons = [];
    let score = 0;

    if (DOUBLE_EXT_BAIT.test(low)) {
      score += 65;
      reasons.push(`Double-extension lure detected ('${cleanName}')`);
    } else {
      const dotIdx = low.lastIndexOf(".");
      const ext = dotIdx >= 0 ? low.slice(dotIdx) : "";
      if (RISKY_DOWNLOAD_EXTS.has(ext)) {
        score += 35;
        reasons.push(`Potentially executable/script download (${ext})`);
      }
    }

    if (sourceUrl) {
      const urlRes = analyzeUrl(sourceUrl);
      if (urlRes.score >= 20) {
        score = Math.min(100, score + Math.round(urlRes.score * 0.6));
        reasons.push(`Download originated from ${urlRes.level} risk URL (${urlRes.hostname})`);
      }
    }

    const capped = Math.min(100, score);
    return {
      filename: cleanName,
      score: capped,
      level: classifyScore(capped),
      reasons
    };
  }

  return {
    analyzeUrl,
    analyzeDownload,
    levenshtein,
    classifyScore
  };
});
