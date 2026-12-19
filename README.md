# PhishShield — Local Browser Threat Guard (MV3)

**Privacy-first Manifest V3 Chrome extension that detects phishing links, homograph domains, risky downloads, and insecure login forms — 100% offline with zero telemetry.**

![Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white)
![Zero Telemetry](https://img.shields.io/badge/privacy-100%25%20local-0f766e)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-5646bc)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

> **Security note (defense in depth):** A browser extension **does not replace OS antivirus / EDR** (keep Windows Defender / macOS XProtect / endpoint protection enabled). PhishShield hardens the **browser layer** where most phishing and credential-theft attacks begin.

## Features

- **Real-time navigation monitoring** — Scores every visited `http/https` tab (`0–100`) and updates the toolbar badge (`OK`, `WARN`, `HIGH`, `CRIT`).
- **Gmail & web link guardian** — Flags suspicious links inline (including inside dynamically loaded `mail.google.com` threads) with risk-reason tooltips and a click-confirmation prompt on `HIGH`/`CRITICAL` links.
- **Homograph & typosquatting detection** — Catches punycode/IDN domains (`xn--...`), `@` credential-hiding URLs, raw IP hosts, deep subdomain nesting, high-risk TLDs (`.zip`, `.tk`, `.xyz`, etc.), URL shorteners, and brand lookalikes (Google, Microsoft, Apple, Amazon, PayPal, GitHub, LinkedIn, DocuSign, Workday, Chase, etc.).
- **Risky download alerts** — Flags executable/script downloads (`.exe`, `.msi`, `.ps1`, `.vbs`, `.iso`, `.docm`, etc.) and double-extension lures (`invoice.pdf.exe`).
- **Insecure password-form & mixed-content warnings** — Displays a banner when a page asks for a password over unencrypted `http://`, loads mixed-content HTTP scripts/iframes/stylesheets inside HTTPS, or submits `<form action="http://...">`.
- **Companion TLS/SSL Certificate Auditor (`tls_audit.py`)** — Zero-dependency Python CLI checking TLS version (flags TLS 1.0/1.1, rewards TLS 1.3), weak cipher suites (`RC4`, `3DES`, `NULL`, `EXPORT`, `MD5`), certificate expiration, SAN/hostname mismatch, and untrusted chains with **A+–F grading** *(needed because Chrome MV3 extensions cannot read raw X.509 handshake bytes directly)*.
- **Right-click context scanner** — Right-click any link → **Scan link with PhishShield**.
- **Dark popup UI** — Live active-tab score, manual URL scanner, Strict mode toggle, and local rolling alert log (last 50 events stored strictly in `chrome.storage.local`).

## Install Locally in Chrome (Developer Mode)

1. Download or clone this repository.
2. Open `chrome://extensions/` in Chrome (or Edge/Brave).
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select this folder (`phishshield-mv3`).

## Run Unit Tests

Requires Node.js 20+ (zero npm packages needed):

```sh
npm test
```

## License

[MIT](LICENSE) © 2026 Shadman Ahsan
