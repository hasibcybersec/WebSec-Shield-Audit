# 🛡️ WebSec Shield Audit

> **An interactive Web Application Security Auditing & Hardening Suite featuring a CSP Policy Bypass Detector, HTTP Security Headers / CORS / Cookie Auditor, Static DOM XSS Sink Scanner, and SRI / RFC 9116 `security.txt` Generator.**

🔗 **Live Web App:** [https://hasibcybersec.github.io/WebSec-Shield-Audit/](https://hasibcybersec.github.io/WebSec-Shield-Audit/)  
📦 **Repository:** [https://github.com/hasibcybersec/WebSec-Shield-Audit](https://github.com/hasibcybersec/WebSec-Shield-Audit)  
👤 **Author:** [Hasib Hossain (@hasibcybersec)](https://github.com/hasibcybersec)

---

## 📌 Project Overview

**WebSec Shield Audit** is a client-side Web Application Security (AppSec) toolkit engineered for Web Security Specialists, Ethical Hackers, and full-stack developers. It parses real **Content-Security-Policy (CSP)** headers, raw **HTTP response headers / CORS / Set-Cookie** directives, and **JavaScript DOM XSS** code snippets locally in the browser—producing actionable vulnerability findings, A–F security grades, and production-ready **Nginx / CSP / SRI / `security.txt`** hardening configurations.

---

## 📸 Screenshots

### 1. CSP Policy Analyzer & Bypass Detector
![CSP Analyzer Screenshot](./assets/screenshots/csp-analyzer.png)

### 2. HTTP Headers, CORS & Cookie Security Auditor
![HTTP Headers & CORS Auditor Screenshot](./assets/screenshots/headers-audit.png)

---

## 🚀 Main Features

1. **Live Website URL Security Scanner (Top Scan Bar)**
   - Enter any website URL or domain (e.g. `https://github.com`) to fetch live HTTP response headers, extract and audit its live **Content-Security-Policy**, check **MDN HTTP Observatory v2** grade & test pass ratio, and verify **DNS CAA & DMARC** records via Google DoH.
2. **CSP (Content-Security-Policy) Analyzer & Hardening Builder**
   - Parses directives and assigns an **A–F Security Grade** (`0–100` score).
   - Flags `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`, `http:`/`data:` script sources, missing `default-src`, missing `object-src 'none'`, `frame-ancestors`, and `base-uri` bypass vectors.
   - Generates a hardened baseline CSP policy.
2. **HTTP Security Headers, CORS & Cookie Flag Auditor**
   - Audits raw `curl -I` / Burp Suite response headers for **CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy**.
   - Detects critical **CORS misconfigurations** (`Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`), missing `HttpOnly`/`Secure`/`SameSite` cookie flags, and exposed `Server`/`X-Powered-By` fingerprint banners.
   - Generates copy-ready **Nginx security header directives**.
3. **Static DOM XSS Sink & Untrusted Source Scanner**
   - Scans JS/HTML snippets line-by-line for dangerous DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval()`, `new Function()`, unsafe redirects) and untrusted sources (`location.search`, `location.hash`, `document.URL`, `window.name`) with line-specific remediation guidance.
4. **SRI Integrity Hash & RFC 9116 `security.txt` Generator**
   - Uses **Web Crypto API (`SubtleCrypto`)** to generate `SHA-384` and `SHA-256` Subresource Integrity `<script>` attributes.
   - Generates RFC 9116 compliant `/.well-known/security.txt` vulnerability disclosure files.

---

## 🛠️ Technologies Used

- **Frontend:** HTML5, CSS3 (Responsive Dark AppSec Dashboard), Vanilla ES6 Modules
- **Browser APIs:** Web Crypto API (`SubtleCrypto` SHA-256 / SHA-384), DOM APIs
- **Testing & Tooling:** Node.js (`node:assert/strict` ESM unit test suite)
- **Hosting:** GitHub Pages

---

## 📦 Dependencies

- **Browser Runtime:** Zero external frontend runtime dependencies (pure ES6 modules + native Web Crypto API).
- **Development Dependency (`package.json`):**
  - `serve` (`^14.2.4`) — Local static HTTP server (`npm run dev`).
- **Node.js (`>=18`):** Used to execute the automated security engine test suite (`npm test`).

---

## 💻 How to Run Locally

### 1. Clone the Repository
```bash
git clone https://github.com/hasibcybersec/WebSec-Shield-Audit.git
cd WebSec-Shield-Audit
```

### 2. Run the Web Application
Using Node.js:
```bash
npm install
npm run dev
```
Or using Python 3 (zero install needed):
```bash
python -m http.server 4178
```
Then open **`http://localhost:4178`** in your browser.

### 3. Run Automated Unit Tests
```bash
npm test
```

---

## 🔗 Live & Relevant Links

- **Live Web App:** [https://hasibcybersec.github.io/WebSec-Shield-Audit/](https://hasibcybersec.github.io/WebSec-Shield-Audit/)
- **Source Code:** [https://github.com/hasibcybersec/WebSec-Shield-Audit](https://github.com/hasibcybersec/WebSec-Shield-Audit)
- **Author GitHub:** [https://github.com/hasibcybersec](https://github.com/hasibcybersec)
- **LinkedIn:** [https://www.linkedin.com/in/hasibcybersec/](https://www.linkedin.com/in/hasibcybersec/)
- **Contact:** [hasib.cyber.etarnity@gmail.com](mailto:hasib.cyber.etarnity@gmail.com)
