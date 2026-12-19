const test = require("node:test");
const assert = require("node:assert/strict");
const { analyzeUrl, analyzeDownload } = require("../analyzer.js");

test("official brand domains score SAFE", () => {
  for (const url of [
    "https://github.com/shadman1996/phishshield-mv3",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://dow.wd1.myworkdayjobs.com/ExternalCareers",
  ]) {
    const res = analyzeUrl(url);
    assert.equal(res.level, "SAFE", `${url} should be SAFE, got ${res.level} (${res.score})`);
  }
});

test("detects brand impersonation, typosquatting, and suspicious TLD", () => {
  const res = analyzeUrl("http://paypa1-secure-login.xyz/verify/account");
  assert.ok(res.score >= 70, `expected CRITICAL, got ${res.score}`);
  assert.equal(res.level, "CRITICAL");
  assert.ok(res.reasons.length >= 3);
});

test("detects @ userinfo deception and punycode homograph", () => {
  const at = analyzeUrl("https://google.com@evil-login.tk/signin");
  assert.equal(at.level, "CRITICAL");
  assert.ok(at.reasons.some((r) => r.includes("@")));

  const idn = analyzeUrl("https://xn--pple-43d.com/login");
  assert.ok(idn.score >= 45);
  assert.ok(idn.reasons.some((r) => r.toLowerCase().includes("punycode")));
});

test("detects IP literal host and javascript URI scheme", () => {
  const ip = analyzeUrl("http://192.168.1.55/login/verify");
  assert.ok(ip.score >= 45);
  assert.ok(ip.reasons.some((r) => r.toLowerCase().includes("ip address")));

  const js = analyzeUrl("javascript:alert(1)");
  assert.equal(js.level, "CRITICAL");
});

test("detects double-extension bait and risky executables in downloads", () => {
  const bait = analyzeDownload("C:\\Users\\demo\\Downloads\\invoice.pdf.exe", "https://login-billing.xyz/dl");
  assert.equal(bait.level, "CRITICAL");
  assert.ok(bait.reasons.some((r) => r.toLowerCase().includes("double-extension")));

  const safe = analyzeDownload("resume.pdf", "https://github.com/shadman1996");
  assert.equal(safe.level, "SAFE");
});
